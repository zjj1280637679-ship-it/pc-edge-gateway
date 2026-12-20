"""Zero-Secret, HMAC-Signed Route Change Email Notifier (D:\\pc-edge-gateway\\route_notifier.py).

Design invariants:
- NEVER puts any Bearer token / secret key into any email header or body.
- Signs the announced public URLs with per-key truncated HMAC-SHA256 indexed by key fingerprint
  (sha256(key)[:8]) so every agent can cryptographically verify the new URL using its unchanged
  local key — blocking spoofed-email SSRF / prompt-injection hijacks.
- Debounced & deduplicated: sends ONLY when healthy public URLs actually change (after public
  /_gateway/health == 200 verification) and respects min_interval_s cooldown.
- Fault-bulkheaded: SMTP errors are recorded cleanly and NEVER crash or block tunnel supervision.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
NOTIFY_CONFIG_PATH = BASE_DIR / "notify_mail.json"
STATE_DIR = BASE_DIR / "state"
LAST_MAIL_STATE_PATH = STATE_DIR / "last_mailed_route.json"
MODULES_PATH = BASE_DIR / "modules.json"

SMTP_PRESETS: dict[str, dict[str, Any]] = {
    "gmail": {"smtp_host": "smtp.gmail.com", "smtp_port": 465, "security": "ssl"},
    "qq": {"smtp_host": "smtp.qq.com", "smtp_port": 465, "security": "ssl"},
    "163": {"smtp_host": "smtp.163.com", "smtp_port": 465, "security": "ssl"},
    "outlook": {"smtp_host": "smtp.office365.com", "smtp_port": 587, "security": "starttls"},
    "custom": {"smtp_host": "", "smtp_port": 465, "security": "ssl"},
}

BEGIN_MARKER = "---BEGIN-EDGEDOCK-ROUTE---"
END_MARKER = "---END-EDGEDOCK-ROUTE---"

_NOTIFY_LOCK = threading.Lock()
_IN_FLIGHT_STALE_S = 60.0
_FAILURE_BACKOFF_BASE_S = 30.0
_FAILURE_BACKOFF_MAX_S = 600.0


def _default_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "preset": "gmail",
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 465,
        "security": "ssl",
        "username": "",
        "password": "",
        "from_addr": "",
        "recipients": [],
        "subject_prefix": "[EdgeDock-Route]",
        "min_interval_s": 60,
    }


def load_mail_config(path: Path | None = None) -> dict[str, Any]:
    cfg = _default_config()
    p = path or NOTIFY_CONFIG_PATH
    if p.exists():
        try:
            raw = json.loads(p.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                cfg.update(raw)
        except Exception:
            pass
    # Normalize recipients list
    recs = cfg.get("recipients") or []
    if isinstance(recs, str):
        recs = [x.strip() for x in recs.replace(";", ",").split(",") if x.strip()]
    elif isinstance(recs, list):
        recs = [str(x).strip() for x in recs if str(x).strip()]
    else:
        recs = []
    cfg["recipients"] = recs
    cfg["smtp_port"] = int(cfg.get("smtp_port") or 465)
    cfg["min_interval_s"] = max(10, int(cfg.get("min_interval_s") or 60))
    return cfg


def save_mail_config(patch: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    p = path or NOTIFY_CONFIG_PATH
    cur = load_mail_config(p)
    preset = str(patch.get("preset") or cur.get("preset") or "gmail").strip().lower()
    if preset not in SMTP_PRESETS:
        preset = "custom"
    cur["preset"] = preset
    if preset != "custom" and not str(patch.get("smtp_host") or "").strip():
        cur.update(SMTP_PRESETS[preset])

    for k in ("smtp_host", "security", "username", "from_addr", "subject_prefix"):
        if k in patch and patch[k] is not None:
            cur[k] = str(patch[k]).strip()
    if "smtp_port" in patch and patch["smtp_port"] is not None:
        cur["smtp_port"] = max(1, min(65535, int(patch["smtp_port"])))
    if "enabled" in patch:
        cur["enabled"] = bool(patch["enabled"])
    if "min_interval_s" in patch and patch["min_interval_s"] is not None:
        cur["min_interval_s"] = max(10, min(86400, int(patch["min_interval_s"])))
    # Preserve existing password when UI sends empty string (blank = keep existing)
    if "password" in patch and str(patch.get("password") or "").strip():
        cur["password"] = str(patch["password"]).strip()
    if "recipients" in patch:
        raw_r = patch["recipients"]
        if isinstance(raw_r, str):
            cur["recipients"] = [x.strip() for x in raw_r.replace(";", ",").split(",") if x.strip()]
        elif isinstance(raw_r, list):
            cur["recipients"] = [str(x).strip() for x in raw_r if str(x).strip()]

    tmp = p.with_name(f".notify_mail.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(cur, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)
    return get_sanitized_mail_config(p)


def _read_last_state(path: Path | None = None) -> dict[str, Any]:
    p = path or LAST_MAIL_STATE_PATH
    if not p.exists():
        return {}
    try:
        raw = json.loads(p.read_text(encoding="utf-8-sig"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def _write_last_state(data: dict[str, Any], path: Path | None = None) -> None:
    p = path or LAST_MAIL_STATE_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".last_mail.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def _canonical_url_set(urls: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    cleaned = {
        str(u or "").strip().rstrip("/")
        for u in (urls or [])
        if str(u or "").strip().rstrip("/")
    }
    return tuple(sorted(cleaned))


def get_sanitized_mail_config(path: Path | None = None) -> dict[str, Any]:
    """Return UI-safe config (NEVER exposes SMTP password)."""
    cfg = load_mail_config(path)
    last = _read_last_state()
    return {
        "enabled": bool(cfg.get("enabled")),
        "preset": cfg.get("preset") or "gmail",
        "smtp_host": cfg.get("smtp_host") or "",
        "smtp_port": int(cfg.get("smtp_port") or 465),
        "security": cfg.get("security") or "ssl",
        "username": cfg.get("username") or "",
        "has_password": bool(str(cfg.get("password") or "").strip()),
        "from_addr": cfg.get("from_addr") or "",
        "recipients": list(cfg.get("recipients") or []),
        "subject_prefix": cfg.get("subject_prefix") or "[EdgeDock-Route]",
        "min_interval_s": int(cfg.get("min_interval_s") or 60),
        "last_sent_at": last.get("last_sent_at") or "",
        "last_urls": list(last.get("urls") or []),
        "last_error": last.get("last_error") or "",
        "presets": SMTP_PRESETS,
    }


def collect_active_agent_tokens() -> list[str]:
    """Collect active Bearer tokens from configured compute modules strictly for local HMAC signing (never emitted)."""
    tokens: list[str] = []
    if not MODULES_PATH.exists():
        return tokens
    try:
        raw = json.loads(MODULES_PATH.read_text(encoding="utf-8-sig"))
        mods = raw.get("modules") if isinstance(raw, dict) else []
    except Exception:
        return tokens
    for mod in mods or []:
        if not isinstance(mod, dict):
            continue
        cfg_path = str(mod.get("config_path") or "").strip()
        if not cfg_path or not Path(cfg_path).is_file():
            continue
        try:
            mc = json.loads(Path(cfg_path).read_text(encoding="utf-8-sig"))
            auth = mc.get("auth") if isinstance(mc, dict) else {}
            if not isinstance(auth, dict):
                continue
            cand = []
            if auth.get("token"):
                cand.append(str(auth["token"]).strip())
            if isinstance(auth.get("agents"), dict):
                for v in auth["agents"].values():
                    if v:
                        cand.append(str(v).strip())
            for t in cand:
                if t and t not in tokens:
                    tokens.append(t)
        except Exception:
            continue
    return tokens


def key_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:8]


def canonical_route_message(ts: str, urls: list[str]) -> str:
    clean = [u.strip().rstrip("/") for u in urls if u and u.strip()]
    return f"v1|{ts}|" + ",".join(clean)


def sign_route_payload(urls: list[str], tokens: list[str], *, ts: str | None = None) -> dict[str, Any]:
    """Build zero-secret signed route beacon payload."""
    clean_urls: list[str] = []
    for u in urls:
        s = str(u or "").strip().rstrip("/")
        if s and s.startswith(("https://", "http://")) and s not in clean_urls:
            clean_urls.append(s)
    ts_val = ts or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    msg = canonical_route_message(ts_val, clean_urls).encode("utf-8")
    sigs: dict[str, str] = {}
    for tok in tokens:
        if not tok:
            continue
        fp = key_fingerprint(tok)
        sig = hmac.new(tok.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:16]
        sigs[fp] = sig
    return {
        "v": 1,
        "ts": ts_val,
        "primary_url": clean_urls[0] if clean_urls else "",
        "urls": clean_urls,
        "sigs": sigs,
    }


def verify_route_payload(payload: dict[str, Any], token: str) -> tuple[bool, str, list[str]]:
    """Verify signed route payload using the agent's local unchanged token."""
    if not isinstance(payload, dict) or not token:
        return False, "invalid_payload_or_token", []
    if int(payload.get("v") or 0) != 1:
        return False, "unsupported_version", []
    ts = str(payload.get("ts") or "").strip()
    urls = [str(u).strip().rstrip("/") for u in (payload.get("urls") or []) if str(u).strip()]
    if not ts or not urls:
        return False, "missing_ts_or_urls", []
    for u in urls:
        if not u.startswith(("https://", "http://")) or any(ch.isspace() for ch in u):
            return False, f"rejected_unsafe_url:{u[:60]}", []
    sigs = payload.get("sigs")
    if not isinstance(sigs, dict):
        return False, "missing_sigs", []
    fp = key_fingerprint(token)
    got = str(sigs.get(fp) or "").strip().lower()
    if not got:
        return False, f"no_signature_for_key_fp:{fp}", []
    msg = canonical_route_message(ts, urls).encode("utf-8")
    expected = hmac.new(token.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(got, expected):
        return False, "signature_mismatch", []
    return True, "ok", urls


def format_route_email(payload: dict[str, Any], *, reason: str = "route_changed") -> tuple[str, str]:
    """Format human + machine readable route email containing ZERO plaintext secrets."""
    urls = payload.get("urls") or []
    primary = payload.get("primary_url") or (urls[0] if urls else "")
    ts = payload.get("ts") or ""
    body_lines = [
        "EdgeDock 公网连接地址已更新（本邮件不含任何密钥，请使用既有密钥验签后连接）。",
        "",
        f"更新时间 (UTC): {ts}",
        f"触发原因: {reason}",
        f"推荐主入口: {primary}",
        "全部可用入口:",
        *[f"  - {u}" for u in urls],
        "",
        "Agent 自动验签与更新命令（保持原密钥不变）：",
        '  python3 scripts/pc_bridge.py --action verify-route-mail --mail-text "<粘贴下方区块>" --save',
        "",
        BEGIN_MARKER,
        json.dumps(payload, ensure_ascii=False, indent=2),
        END_MARKER,
    ]
    return f"{primary[:48]} ({ts})", "\n".join(body_lines) + "\n"


def send_smtp_mail(cfg: dict[str, Any], subject: str, body: str) -> tuple[bool, str]:
    host = str(cfg.get("smtp_host") or "").strip()
    port = int(cfg.get("smtp_port") or 465)
    sec = str(cfg.get("security") or "ssl").strip().lower()
    user = str(cfg.get("username") or "").strip()
    pwd = str(cfg.get("password") or "").strip()
    sender = str(cfg.get("from_addr") or user).strip()
    recipients = [str(r).strip() for r in (cfg.get("recipients") or []) if str(r).strip()]
    if not host or not user or not pwd or not recipients:
        return False, "SMTP 配置不完整（请填写发件邮箱、授权码/应用密码与收件邮箱）"

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(body, charset="utf-8")

    ctx = ssl.create_default_context()
    try:
        if sec == "ssl":
            with smtplib.SMTP_SSL(host, port, timeout=15, context=ctx) as s:
                s.login(user, pwd)
                s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=15) as s:
                s.ehlo()
                if sec == "starttls":
                    s.starttls(context=ctx)
                    s.ehlo()
                s.login(user, pwd)
                s.send_message(msg)
        return True, f"sent_to_{len(recipients)}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"[:180]


def notify_routes_if_changed(
    urls: list[str],
    *,
    reason: str = "tunnel_updated",
    force: bool = False,
    config_path: Path | None = None,
    state_path: Path | None = None,
    sender_fn: Any = None,
) -> dict[str, Any]:
    """Send zero-secret signed route beacon when healthy public URLs change (or force=True for test)."""
    cfg = load_mail_config(config_path)
    if not force and not cfg.get("enabled"):
        return {"ok": True, "skipped": "disabled"}

    clean_urls: list[str] = []
    for u in urls:
        s = str(u or "").strip().rstrip("/")
        if s.startswith(("https://", "http://")) and s not in clean_urls:
            clean_urls.append(s)
    if not clean_urls:
        return {"ok": False, "error": "当前暂无已验证可用的公网入口"}

    with _NOTIFY_LOCK:
        last = _read_last_state(state_path)
        now_ts = time.time()
        if not force:
            if _canonical_url_set(list(last.get("urls") or [])) == _canonical_url_set(clean_urls):
                return {"ok": True, "skipped": "unchanged"}
            last_attempt_ts = float(last.get("last_attempt_epoch") or 0.0)
            if bool(last.get("in_flight")) and last_attempt_ts and (now_ts - last_attempt_ts) < _IN_FLIGHT_STALE_S:
                return {"ok": True, "skipped": "in_flight"}
            next_retry_ts = float(last.get("next_retry_epoch") or 0.0)
            if next_retry_ts and now_ts < next_retry_ts:
                return {
                    "ok": True,
                    "skipped": "backoff",
                    "retry_after_s": round(next_retry_ts - now_ts, 2),
                }
            last_ts = float(last.get("last_sent_epoch") or 0.0)
            if last_ts and (now_ts - last_ts) < float(cfg.get("min_interval_s") or 60):
                return {"ok": True, "skipped": "debounced"}

        tokens = collect_active_agent_tokens()
        payload = sign_route_payload(clean_urls, tokens)
        sub_tail, body = format_route_email(payload, reason=reason)
        prefix = str(cfg.get("subject_prefix") or "[EdgeDock-Route]").strip() or "[EdgeDock-Route]"
        subject = f"{prefix} {sub_tail}"

        # Safety belt: verify ZERO active plaintext tokens ever appear in subject or body!
        for tok in tokens:
            if tok and (tok in subject or tok in body):
                return {"ok": False, "error": "SAFETY_ABORT: secret detected in outgoing mail"}

        attempt_state = {
            "urls": list(last.get("urls") or []),
            "last_sent_at": last.get("last_sent_at") or "",
            "last_sent_epoch": float(last.get("last_sent_epoch") or 0.0),
            "last_attempt_epoch": now_ts,
            "in_flight": True,
            "fail_count": int(last.get("fail_count") or 0),
            "next_retry_epoch": float(last.get("next_retry_epoch") or 0.0),
            "last_error": last.get("last_error") or "",
        }
        _write_last_state(attempt_state, state_path)

        fn = sender_fn or send_smtp_mail
        try:
            ok, detail = fn(cfg, subject, body)
        except Exception as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"[:180]

        done_ts = time.time()
        if ok:
            new_state = {
                "urls": clean_urls,
                "last_sent_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "last_sent_epoch": done_ts,
                "last_attempt_epoch": now_ts,
                "in_flight": False,
                "fail_count": 0,
                "next_retry_epoch": 0.0,
                "last_error": "",
            }
        else:
            fail_count = int(last.get("fail_count") or 0) + 1
            cooldown_s = min(_FAILURE_BACKOFF_MAX_S, _FAILURE_BACKOFF_BASE_S * (2 ** (fail_count - 1)))
            new_state = {
                "urls": list(last.get("urls") or []),
                "last_sent_at": last.get("last_sent_at") or "",
                "last_sent_epoch": float(last.get("last_sent_epoch") or 0.0),
                "last_attempt_epoch": now_ts,
                "in_flight": False,
                "fail_count": fail_count,
                "next_retry_epoch": done_ts + cooldown_s,
                "last_error": detail,
            }
        _write_last_state(new_state, state_path)
        return {"ok": ok, "detail": detail, "urls": clean_urls, "signed_keys_count": len(payload["sigs"])}
