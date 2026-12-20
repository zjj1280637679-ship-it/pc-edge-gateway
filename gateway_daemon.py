"""Shared tunnel/discovery primitives & backward-compatible parallel plane CLI (D:\\pc-edge-gateway).

Decoupled architecture:
- Tunnel supervision lives in standalone tunnel_coordinator.py (independent fault domain).
- Data-plane HTTP/SSE proxy lives in standalone gateway_server.py (:18080).
- Control/UI console lives in standalone console_server.py (:18081, loopback-only).
- Running `python gateway_daemon.py` starts missing planes in parallel without a shared-fate parent.
"""

from __future__ import annotations

import argparse
import ctypes
import email.utils
import hashlib
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from ctypes import wintypes
from pathlib import Path
from typing import Any

TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.I)

MIN_HEARTBEAT_TTL_S = 60
MAX_HEARTBEAT_TTL_S = 3600
DEFAULT_HEARTBEAT_TTL_S = 1800
DEFAULT_429_CIRCUIT_COOLDOWN_S = 300.0
MAX_429_CIRCUIT_COOLDOWN_S = 3600.0

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ROUTES_PATH = BASE_DIR / "routes.json"
RUNTIME_PATH = BASE_DIR / "runtime.json"
DISCOVERY_TELEMETRY_PATH = BASE_DIR / "state" / "discovery_telemetry.json"
SERVER_PY = BASE_DIR / "gateway_server.py"
MUTEX_NAME = "Local\\PcEdgeGateway_Daemon"
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200

_K32 = ctypes.WinDLL("kernel32", use_last_error=True)
_K32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
_K32.CreateMutexW.restype = wintypes.HANDLE
_K32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_K32.OpenProcess.restype = wintypes.HANDLE
_K32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_K32.GetExitCodeProcess.restype = wintypes.BOOL
_K32.CloseHandle.argtypes = [wintypes.HANDLE]
_K32.CloseHandle.restype = wintypes.BOOL


def is_pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    h = _K32.OpenProcess(0x1000, False, int(pid))
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        return bool(_K32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259
    finally:
        _K32.CloseHandle(h)


def kill_tree(pid: int | None) -> None:
    if pid and pid != os.getpid() and is_pid_alive(pid):
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )


def write_runtime(data: dict[str, Any]) -> None:
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    tmp = RUNTIME_PATH.with_name(f".runtime.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, RUNTIME_PATH)


def read_runtime() -> dict[str, Any]:
    if not RUNTIME_PATH.exists():
        return {"status": "offline"}
    try:
        rt = json.loads(RUNTIME_PATH.read_text(encoding="utf-8-sig"))
    except Exception:
        return {"status": "offline"}
    # Lazy PID validation: never report stale "online" after hard reboot/crash
    pid = rt.get("pid")
    if rt.get("status") in ("online", "starting") and not is_pid_alive(pid):
        return {
            "status": "offline",
            "pid": None,
            "server_pid": None,
            "tunnel_pid": None,
            "extra_tunnels": [],
            "stale_detected": True,
        }
    return rt


def stop_existing(routes_path: Path | None = None) -> None:
    import plane_manager

    # Stop independent planes cleanly without touching unrelated apps
    plane_manager.stop_tunnels_plane()
    plane_manager.stop_gateway_plane()
    # Also clean any legacy runtime.json PIDs if present
    rt = read_runtime()
    for et in rt.get("extra_tunnels") or []:
        if isinstance(et, dict):
            kill_tree(et.get("pid"))
    for k in ("tunnel_pid", "server_pid", "pid"):
        kill_tree(rt.get(k))
    rp = routes_path or DEFAULT_ROUTES_PATH
    if rp.exists():
        try:
            cfg = json.loads(rp.read_text(encoding="utf-8-sig"))
            for spec in cfg.get("extra_tunnels") or []:
                if isinstance(spec, dict) and isinstance(spec.get("discovery"), dict):
                    unregister_discovery_target(spec["discovery"], timeout_s=3.0)
        except Exception:
            pass
    write_runtime({"status": "offline", "pid": None, "server_pid": None, "tunnel_pid": None, "extra_tunnels": []})


def find_binary(name: str, winget_glob: str = "", extra_paths: tuple[str, ...] = ()) -> str:
    p = shutil.which(name)
    if p:
        return p
    for ep in extra_paths:
        cand = Path(ep)
        if cand.exists():
            return str(cand)
    if winget_glob:
        winget = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Packages"
        for cand in winget.glob(winget_glob):
            if cand.exists():
                return str(cand)
    raise FileNotFoundError(f"{name} not found on PATH")


def find_ngrok() -> str:
    return find_binary("ngrok", "Ngrok.Ngrok_*/ngrok.exe")


def find_cloudflared() -> str:
    return find_binary(
        "cloudflared",
        "Cloudflare.cloudflared_*/cloudflared.exe",
        (
            r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
            r"C:\Program Files\cloudflared\cloudflared.exe",
        ),
    )


def build_tunnel_cmd(tunnel_cfg: dict[str, Any], host: str, port: int) -> tuple[str, list[str] | None]:
    provider = str(tunnel_cfg.get("provider") or "none").strip().lower()
    if provider == "none":
        return "none", None
    if provider == "ngrok":
        domain = str(tunnel_cfg.get("ngrok_domain") or "").strip()
        if not domain:
            return "none", None
        ngrok_bin = find_ngrok()
        return "ngrok", [ngrok_bin, "http", f"--url={domain}", f"{host}:{port}", "--log=stdout", "--log-format=logfmt"]
    if provider == "cloudflared":
        cf_bin = find_cloudflared()
        mode = str(tunnel_cfg.get("cloudflared_mode") or "quick").strip().lower()
        named = str(tunnel_cfg.get("cloudflared_named") or "").strip()
        proto = str(tunnel_cfg.get("protocol") or "").strip().lower()
        proto_args = ["--protocol", proto] if proto in ("http2", "quic") else []
        if mode == "named" and named:
            return "cloudflared", [cf_bin, "tunnel", "--no-autoupdate", *proto_args, "run", named]
        return "cloudflared", [cf_bin, "tunnel", "--no-autoupdate", *proto_args, "--url", f"http://{host}:{port}"]
    return "none", None


def extract_trycloudflare_url(line: str) -> str | None:
    m = TRYCLOUDFLARE_RE.search(line or "")
    return m.group(0).rstrip("/") if m else None


def clamp_heartbeat_ttl_s(ttl_s: Any) -> int:
    """Single source of truth for discovery heartbeat TTL bounds [60, 3600] seconds."""
    try:
        val = int(round(float(ttl_s)))
    except Exception:
        val = DEFAULT_HEARTBEAT_TTL_S
    if val <= 0:
        val = DEFAULT_HEARTBEAT_TTL_S
    return max(MIN_HEARTBEAT_TTL_S, min(MAX_HEARTBEAT_TTL_S, val))


def compute_heartbeat_interval_s(ttl_s: Any) -> float:
    """Compute keepalive renewal interval as 50% of clamped TTL within [60.0, 1800.0] (no 75s/90s ceiling)."""
    eff_ttl = clamp_heartbeat_ttl_s(ttl_s)
    return max(float(MIN_HEARTBEAT_TTL_S), min(float(MAX_HEARTBEAT_TTL_S) * 0.5, float(eff_ttl) * 0.5))


def discovery_payload_fingerprint(
    target: str,
    relay_origin: str,
    token_hashes: list[str],
    ttl_s: int,
) -> str:
    """Deterministic SHA-256 fingerprint of discovery payload (contains no plaintext secrets)."""
    canon = json.dumps(
        {
            "target": str(target or "").strip().rstrip("/"),
            "relay_origin": str(relay_origin or "").strip().rstrip("/"),
            "token_hashes": sorted({str(h).strip().lower() for h in (token_hashes or []) if str(h).strip()}),
            "ttl_s": clamp_heartbeat_ttl_s(ttl_s),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def parse_retry_after_s(
    raw: str | None,
    *,
    default_s: float = DEFAULT_429_CIRCUIT_COOLDOWN_S,
    max_s: float = MAX_429_CIRCUIT_COOLDOWN_S,
) -> float:
    """Parse HTTP Retry-After header (delta-seconds or HTTP-date), clamped conservatively."""
    s = str(raw or "").strip()
    if not s:
        return min(max(1.0, float(default_s)), float(max_s))
    try:
        secs = float(s)
        if secs > 0:
            return min(max(1.0, secs), float(max_s))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(s)
        delta = dt.timestamp() - time.time()
        if delta > 0:
            return min(max(1.0, delta), float(max_s))
    except Exception:
        pass
    return min(max(1.0, float(default_s)), float(max_s))


_DISC_LOCK = threading.Lock()
_DISC_CIRCUIT_OPEN_UNTIL: float = 0.0
_DISC_TELEMETRY_DEFAULT: dict[str, Any] = {
    "total_attempts": 0,
    "ok_count": 0,
    "skipped_unchanged": 0,
    "status_429_count": 0,
    "error_count": 0,
    "last_status": "",
    "last_error": "",
    "last_attempt_ts": 0.0,
    "circuit_open_until": 0.0,
}


def _read_telemetry_locked(path: Path) -> dict[str, Any]:
    data = dict(_DISC_TELEMETRY_DEFAULT)
    try:
        if path.exists():
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                for k in _DISC_TELEMETRY_DEFAULT:
                    if k in loaded:
                        data[k] = loaded[k]
    except Exception:
        pass
    return data


def _write_telemetry_locked(path: Path, data: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except Exception:
        pass


def record_discovery_telemetry(
    *,
    attempts: int = 0,
    ok: int = 0,
    skipped_unchanged: int = 0,
    status_429: int = 0,
    errors: int = 0,
    last_status: str | None = None,
    last_error: str | None = None,
    circuit_open_until: float | None = None,
    telemetry_path: Path | None = None,
) -> dict[str, Any]:
    """Atomically increment persistent discovery telemetry counters (no secrets stored)."""
    path = telemetry_path or DISCOVERY_TELEMETRY_PATH
    with _DISC_LOCK:
        data = _read_telemetry_locked(path)
        data["total_attempts"] = int(data.get("total_attempts") or 0) + int(attempts)
        data["ok_count"] = int(data.get("ok_count") or 0) + int(ok)
        data["skipped_unchanged"] = int(data.get("skipped_unchanged") or 0) + int(skipped_unchanged)
        data["status_429_count"] = int(data.get("status_429_count") or 0) + int(status_429)
        data["error_count"] = int(data.get("error_count") or 0) + int(errors)
        if attempts > 0 or ok > 0 or status_429 > 0 or errors > 0:
            data["last_attempt_ts"] = round(time.time(), 3)
        if last_status is not None:
            data["last_status"] = str(last_status)[:64]
        if last_error is not None:
            data["last_error"] = str(last_error)[:240]
        if circuit_open_until is not None:
            data["circuit_open_until"] = round(float(circuit_open_until), 3)
        _write_telemetry_locked(path, data)
        return dict(data)


def get_discovery_circuit_open_until() -> float:
    with _DISC_LOCK:
        return _DISC_CIRCUIT_OPEN_UNTIL


def is_discovery_circuit_open(now_wall: float | None = None) -> bool:
    ts = time.time() if now_wall is None else float(now_wall)
    with _DISC_LOCK:
        return _DISC_CIRCUIT_OPEN_UNTIL > ts


def set_discovery_circuit_open_until(until_wall: float) -> None:
    global _DISC_CIRCUIT_OPEN_UNTIL
    with _DISC_LOCK:
        _DISC_CIRCUIT_OPEN_UNTIL = max(_DISC_CIRCUIT_OPEN_UNTIL, float(until_wall))


def reset_discovery_circuit_breaker() -> None:
    global _DISC_CIRCUIT_OPEN_UNTIL
    with _DISC_LOCK:
        _DISC_CIRCUIT_OPEN_UNTIL = 0.0


def register_discovery_target(
    discovery_cfg: dict[str, Any],
    origin_url: str = "",
    *,
    retries: int = 3,
    ttl_s: int = DEFAULT_HEARTBEAT_TTL_S,
    relay_origin: str = "",
    keep_target: bool = False,
    bypass_circuit: bool = False,
    telemetry_path: Path | None = None,
) -> tuple[bool, str]:
    reg_url = str(discovery_cfg.get("register_url") or "").strip()
    reg_secret = str(discovery_cfg.get("register_secret") or "").strip()
    target_path = str(discovery_cfg.get("target_path") or "").strip()
    raw_hashes = discovery_cfg.get("token_hashes") or []
    hashes = [str(h).strip().lower() for h in raw_hashes if str(h).strip()]
    clean_origin = str(origin_url or "").strip().rstrip("/")
    clean_relay = str(relay_origin or "").strip().rstrip("/")
    if not reg_url or not reg_secret or (not clean_origin and not clean_relay) or not hashes:
        return False, "incomplete discovery config"

    now_wall = time.time()
    if not bypass_circuit and is_discovery_circuit_open(now_wall):
        rem = int(max(1.0, get_discovery_circuit_open_until() - now_wall))
        record_discovery_telemetry(
            last_status="circuit_open",
            last_error=f"circuit_open ({rem}s remaining)",
            circuit_open_until=get_discovery_circuit_open_until(),
            telemetry_path=telemetry_path,
        )
        return False, f"circuit_open: retry in {rem}s"

    eff_ttl = clamp_heartbeat_ttl_s(ttl_s)
    if target_path and not target_path.startswith("/"):
        target_path = "/" + target_path
    full_target = (clean_origin + target_path.rstrip("/")) if clean_origin else ""
    body_obj: dict[str, Any] = {
        "target": full_target,
        "token_hashes": hashes,
        "ttl_s": eff_ttl,
    }
    if clean_relay:
        body_obj["relay_origin"] = clean_relay
        body_obj["target_path"] = target_path or "/pc-bridge/mcp"
        body_obj["keep_target"] = bool(keep_target)
    payload = json.dumps(body_obj).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Register-Token": reg_secret,
        "User-Agent": "pc-edge-gateway/1.0.0",
    }

    last_err = ""
    max_attempts = max(1, int(retries))
    for attempt in range(max_attempts):
        req = urllib.request.Request(reg_url, data=payload, method="PUT", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                status_code = int(getattr(resp, "status", 200))
                if 200 <= status_code < 300:
                    reset_discovery_circuit_breaker()
                    record_discovery_telemetry(
                        attempts=1,
                        ok=1,
                        last_status=f"HTTP {status_code}",
                        last_error="",
                        circuit_open_until=0.0,
                        telemetry_path=telemetry_path,
                    )
                    return True, full_target or clean_relay
                last_err = f"HTTP {status_code}"
                record_discovery_telemetry(
                    attempts=1,
                    errors=1,
                    last_status=last_err,
                    last_error=last_err,
                    telemetry_path=telemetry_path,
                )
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code}"
            if exc.code == 429:
                ra_hdr = exc.headers.get("Retry-After") if exc.headers else None
                wait_s = parse_retry_after_s(ra_hdr)
                open_until = time.time() + wait_s
                set_discovery_circuit_open_until(open_until)
                record_discovery_telemetry(
                    attempts=1,
                    status_429=1,
                    errors=1,
                    last_status="HTTP 429",
                    last_error=f"HTTP 429 (circuit open {int(wait_s)}s)",
                    circuit_open_until=open_until,
                    telemetry_path=telemetry_path,
                )
                return False, f"HTTP 429 (circuit open {int(wait_s)}s)"
            record_discovery_telemetry(
                attempts=1,
                errors=1,
                last_status=last_err,
                last_error=last_err,
                telemetry_path=telemetry_path,
            )
            if 400 <= exc.code < 500:
                break
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            record_discovery_telemetry(
                attempts=1,
                errors=1,
                last_status=type(exc).__name__,
                last_error=last_err,
                telemetry_path=telemetry_path,
            )
        if attempt + 1 < max_attempts:
            base_sleep = min(1.0 * (2**attempt), 8.0)
            time.sleep(base_sleep * random.uniform(0.8, 1.2))
    return False, last_err


def _probe_health_via_ip(host: str, ip_addr: str, path: str = "/_gateway/health?shallow=1", timeout_s: float = 8.0) -> tuple[bool, str]:
    """Verify HTTPS health directly against a DoH-resolved Cloudflare edge IP (bypasses stale local Windows/VPN DNS)."""
    import http.client
    import ssl

    ctx = ssl.create_default_context()
    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.create_connection((ip_addr, 443), timeout=timeout_s)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        conn = http.client.HTTPSConnection(host, 443, timeout=timeout_s, context=ctx)
        conn.sock = tls_sock
        conn.request("GET", path, headers={"Host": host, "User-Agent": "pc-edge-gateway/1.0.0", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(2048).decode("utf-8", errors="replace")
        conn.close()
        if resp.status == 200:
            data = json.loads(body)
            if data.get("service") == "pc-edge-gateway":
                return True, "ok"
        return False, f"health_http_{resp.status}"
    except Exception as exc:
        return False, f"health_err_{type(exc).__name__}"
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def wait_public_dns_ready(
    origin_url: str,
    stop_event: threading.Event,
    *,
    timeout_s: float = 75.0,
    poll_interval_s: float = 4.0,
    warmup_s: float = 15.0,
    verify_http: bool = True,
) -> tuple[bool, str]:
    """Wait via Cloudflare authoritative DoH (1.1.1.1 -> fallback dns.google) + real /_gateway/health == 200.

    Queries cloudflare-dns.com FIRST to avoid poisoning dns.google's 60-300s NXDOMAIN negative cache,
    and falls back to direct SNI health probe against the DoH-resolved IP if local Windows/VPN DNS lags.
    """
    host = (urllib.parse.urlsplit(origin_url).hostname or "").strip().lower()
    if not host:
        return False, "empty_host"
    if warmup_s > 0 and stop_event.wait(warmup_s):
        return False, "stopped"

    doh_endpoints = (
        f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(host)}&type=A",
        f"https://dns.google/resolve?name={urllib.parse.quote(host)}&type=A",
    )
    health_url = origin_url.rstrip("/") + "/_gateway/health?shallow=1"
    deadline = time.monotonic() + max(1.0, timeout_s)
    last_reason = "doh_nxdomain"
    cur_poll_s = max(0.5, float(poll_interval_s))
    max_poll_s = max(cur_poll_s, 8.0)

    while time.monotonic() < deadline:
        if stop_event.is_set():
            return False, "stopped"
        dns_ok = False
        resolved_ips: list[str] = []
        for doh_url in doh_endpoints:
            req = urllib.request.Request(
                doh_url,
                headers={"Accept": "application/dns-json", "User-Agent": "pc-edge-gateway/1.0.0"},
            )
            try:
                with urllib.request.urlopen(req, timeout=6) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    if data.get("Status") == 0 and data.get("Answer"):
                        dns_ok = True
                        for ans in data.get("Answer") or []:
                            if int(ans.get("type") or 0) == 1 and ans.get("data"):
                                resolved_ips.append(str(ans["data"]).strip())
                        break
                    last_reason = f"doh_status_{data.get('Status')}"
                    # If Cloudflare's own 1.1.1.1 answered NXDOMAIN cleanly, do NOT query dns.google
                    # yet (prevents poisoning Google's 60-300s negative cache while record propagates).
                    break
            except Exception as exc:
                last_reason = f"doh_err_{type(exc).__name__}"

        if dns_ok:
            if not verify_http:
                return True, "ok"
            # Try standard HTTPS first; if local OS/VPN DNS lags (URLError), probe resolved Cloudflare IP directly with SNI
            try:
                hreq = urllib.request.Request(health_url, headers={"User-Agent": "pc-edge-gateway/1.0.0"})
                with urllib.request.urlopen(hreq, timeout=8) as hresp:
                    if hresp.status == 200:
                        hdata = json.loads(hresp.read().decode("utf-8", errors="replace"))
                        if hdata.get("service") == "pc-edge-gateway":
                            return True, "ok"
                    last_reason = f"health_http_{hresp.status}"
            except urllib.error.HTTPError as exc:
                last_reason = f"health_http_{exc.code}"
            except Exception as exc:
                last_reason = f"health_err_{type(exc).__name__}"
                if resolved_ips:
                    ok_ip, ip_reason = _probe_health_via_ip(host, resolved_ips[0], timeout_s=8.0)
                    if ok_ip:
                        return True, "ok"
                    last_reason = ip_reason

        if stop_event.wait(min(cur_poll_s, max(0.1, deadline - time.monotonic()))):
            return False, "stopped"
        cur_poll_s = min(cur_poll_s * 1.35, max_poll_s)
    return False, last_reason


def unregister_discovery_target(discovery_cfg: dict[str, Any], *, timeout_s: float = 3.0) -> tuple[bool, str]:
    """Send DELETE /_register on graceful shutdown so clients immediately see 503 Origin offline."""
    reg_url = str(discovery_cfg.get("register_url") or "").strip()
    reg_secret = str(discovery_cfg.get("register_secret") or "").strip()
    if not reg_url or not reg_secret:
        return False, "incomplete discovery config"
    req = urllib.request.Request(
        reg_url,
        method="DELETE",
        headers={"X-Register-Token": reg_secret, "User-Agent": "pc-edge-gateway/1.0.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def wait_gateway_health(host: str, port: int, timeout_s: float = 25.0) -> bool:
    end = time.monotonic() + timeout_s
    url = f"http://{host}:{port}/_gateway/health"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    while time.monotonic() < end:
        try:
            with opener.open(url, timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.3)
    return False


def _hidden_popen(
    cmd: list[str],
    cwd: str,
    env: dict[str, str] | None = None,
    *,
    pipe_output: bool = False,
) -> subprocess.Popen[Any]:
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if pipe_output else subprocess.DEVNULL,
        stderr=subprocess.STDOUT if pipe_output else subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        startupinfo=si,
        close_fds=True,
    )


class ExtraTunnelRunner:
    """Supervises one auxiliary tunnel (e.g., cloudflared quick tunnel) with live-reloaded discovery config."""

    def __init__(
        self,
        spec: dict[str, Any],
        host: str,
        port: int,
        on_change: Any,
        *,
        routes_path: Path | None = None,
        relay_origin_provider: Any = None,
    ) -> None:
        self.id = str(spec.get("id") or "extra").strip()
        self.spec = spec
        self._routes_path = routes_path
        self._relay_origin_provider = relay_origin_provider
        self.provider, self.cmd = build_tunnel_cmd(spec, host, port)
        self.discovery = spec.get("discovery") if isinstance(spec.get("discovery"), dict) else None
        self._on_change = on_change
        self.proc: subprocess.Popen[Any] | None = None
        self.public_url: str = ""
        self.registered_target: str = ""
        self.registered_ok: bool = False
        self.relay_fallback_ok: bool = False
        self.relay_origin: str = ""
        self._last_relay_hb: float = 0.0
        self._relay_hb_inflight: bool = False
        self._last_sync_fp: str = ""
        self._last_sync_mono: float = 0.0
        self.last_error: str = ""
        self._gen: int = 0
        self._stop_event = threading.Event()
        self._started_at: float = 0.0
        self._next_restart_at: float = 0.0
        self._cooldown_until: float = 0.0
        self._backoff_s: float = 10.0
        self._rate_limit_cooldown_s: float = float(spec.get("rate_limit_cooldown_s") or 600.0)
        self._lock = threading.Lock()

    def _current_relay_origin(self) -> str:
        if not callable(self._relay_origin_provider):
            return ""
        try:
            return str(self._relay_origin_provider() or "").strip().rstrip("/")
        except Exception:
            return ""

    def _build_full_target(self, disc: dict[str, Any], origin_url: str) -> str:
        clean_origin = str(origin_url or "").strip().rstrip("/")
        if not clean_origin:
            return ""
        tp = str(disc.get("target_path") or "").strip()
        if tp and not tp.startswith("/"):
            tp = "/" + tp
        return clean_origin + tp.rstrip("/")

    def _maybe_sync_discovery(
        self,
        disc: dict[str, Any],
        origin_url: str,
        *,
        ttl_s: int,
        relay_url: str = "",
        keep_target: bool = False,
        retries: int = 1,
        force: bool = False,
        telemetry_path: Path | None = None,
    ) -> tuple[bool, bool, str]:
        """Send PUT /_register only when fingerprint changed or renewal interval elapsed.

        Returns (ok, skipped, detail).
        """
        eff_ttl = clamp_heartbeat_ttl_s(ttl_s)
        interval = compute_heartbeat_interval_s(eff_ttl)
        hashes = [str(h).strip().lower() for h in (disc.get("token_hashes") or []) if str(h).strip()]
        full_target = self._build_full_target(disc, origin_url)
        fp = discovery_payload_fingerprint(full_target, relay_url, hashes, eff_ttl)
        now_mono = time.monotonic()
        with self._lock:
            if not force and fp == self._last_sync_fp and self._last_sync_mono and (now_mono - self._last_sync_mono) < interval:
                record_discovery_telemetry(skipped_unchanged=1, telemetry_path=telemetry_path)
                return True, True, "unchanged_within_interval"
        if is_discovery_circuit_open():
            rem = int(max(1.0, get_discovery_circuit_open_until() - time.time()))
            return False, False, f"circuit_open: retry in {rem}s"
        ok, detail = register_discovery_target(
            disc,
            origin_url,
            retries=retries,
            ttl_s=eff_ttl,
            relay_origin=relay_url,
            keep_target=keep_target,
            telemetry_path=telemetry_path,
        )
        if ok:
            with self._lock:
                self._last_sync_fp = fp
                self._last_sync_mono = time.monotonic()
        return ok, False, detail

    def ensure_relay_heartbeat(self, now: float | None = None, *, force: bool = False) -> None:
        """Keep Cloudflare Worker edge-relay alive via live ngrok origin whenever trycloudflare is connecting/429-cooling."""
        if self._stop_event.is_set():
            return
        disc = self._fresh_discovery()
        if not disc:
            return
        relay_url = self._current_relay_origin()
        if not relay_url:
            return
        if not force and is_discovery_circuit_open():
            return
        ts = time.monotonic() if now is None else now
        ttl_s = clamp_heartbeat_ttl_s(disc.get("heartbeat_ttl_s") or DEFAULT_HEARTBEAT_TTL_S)
        interval = compute_heartbeat_interval_s(ttl_s)
        with self._lock:
            if self._relay_hb_inflight:
                return
            if not force and self.registered_ok and self.proc is not None and self.proc.poll() is None:
                return
            if not force and self._last_relay_hb and (ts - self._last_relay_hb) < interval:
                return
            self._relay_hb_inflight = True

        def _run() -> None:
            try:
                ok, _skipped, _detail = self._maybe_sync_discovery(
                    disc,
                    "",
                    ttl_s=ttl_s,
                    relay_url=relay_url,
                    keep_target=False,
                    retries=1,
                    force=force,
                )
                changed = False
                with self._lock:
                    self._last_relay_hb = time.monotonic()
                    if ok != self.relay_fallback_ok or (ok and self.relay_origin != relay_url):
                        changed = True
                    self.relay_fallback_ok = ok
                    self.relay_origin = relay_url if ok else ""
                if changed:
                    self._on_change()
            finally:
                with self._lock:
                    self._relay_hb_inflight = False

        threading.Thread(target=_run, daemon=True).start()

    def _fresh_discovery(self) -> dict[str, Any] | None:
        """Hot-read latest discovery config (especially token_hashes) from routes.json on every register/heartbeat."""
        base = self.discovery
        if not self._routes_path or not self._routes_path.exists():
            return base
        try:
            raw = json.loads(self._routes_path.read_text(encoding="utf-8-sig"))
            for item in raw.get("extra_tunnels") or []:
                if isinstance(item, dict) and str(item.get("id") or "").strip() == self.id:
                    disc = item.get("discovery")
                    if isinstance(disc, dict):
                        self.discovery = disc
                        return disc
        except Exception:
            pass
        return base

    def start(self) -> None:
        if not self.cmd or self._stop_event.is_set():
            return
        need_pipe = self.provider == "cloudflared"
        proc = _hidden_popen(self.cmd, str(BASE_DIR), pipe_output=need_pipe)
        with self._lock:
            self._gen += 1
            gen = self._gen
            self.proc = proc
            self.public_url = ""
            self.registered_target = ""
            self.registered_ok = False
            self._last_sync_fp = ""
            self._last_sync_mono = 0.0
            self._started_at = time.monotonic()
        if need_pipe and proc.stdout is not None:
            threading.Thread(target=self._watch_output, args=(proc, gen), daemon=True).start()

    def _notify_change(self, *, notify: bool = True) -> None:
        if notify:
            self._on_change()
            return
        try:
            self._on_change(notify=False)
        except TypeError:
            self._on_change()

    def _do_register(self, url: str, gen: int) -> None:
        disc = self._fresh_discovery()
        if not disc:
            return
        ready_ok, reason = wait_public_dns_ready(url, self._stop_event, timeout_s=75.0, poll_interval_s=2.5, warmup_s=2.0, verify_http=True)
        if self._stop_event.is_set():
            return
        with self._lock:
            if self._gen != gen or self.public_url != url:
                return
            zombie_pid = self.proc.pid if (not ready_ok and self.proc) else None
        if not ready_ok:
            with self._lock:
                if self._gen == gen:
                    self.registered_ok = False
                    self.registered_target = ""
                    self.last_error = f"zombie_tunnel_rebuilding ({reason})"
            self._on_change()
            if zombie_pid:
                kill_tree(zombie_pid)
            return

        disc = self._fresh_discovery() or disc
        ttl_s = clamp_heartbeat_ttl_s(disc.get("heartbeat_ttl_s") or DEFAULT_HEARTBEAT_TTL_S)
        relay_url = self._current_relay_origin()
        ok, _skipped, detail = self._maybe_sync_discovery(disc, url, ttl_s=ttl_s, relay_url=relay_url, retries=2, force=True)
        with self._lock:
            if self._gen != gen:
                return
            self.registered_ok = ok
            self.registered_target = detail if ok else ""
            if ok and relay_url:
                self.relay_fallback_ok = True
                self.relay_origin = relay_url
            self.last_error = "" if ok else f"register_failed: {detail}"
        self._on_change()
        if ok:
            threading.Thread(target=self._heartbeat_loop, args=(url, gen, ttl_s), daemon=True).start()

    def _heartbeat_loop(self, url: str, gen: int, ttl_s: int) -> None:
        live_ttl = clamp_heartbeat_ttl_s(ttl_s)
        while not self._stop_event.wait(compute_heartbeat_interval_s(live_ttl)):
            with self._lock:
                if self._gen != gen or self.public_url != url or not self.registered_ok or self.proc is None or self.proc.poll() is not None:
                    return
            disc = self._fresh_discovery()
            if not disc:
                return
            live_ttl = clamp_heartbeat_ttl_s(disc.get("heartbeat_ttl_s") or live_ttl)
            if is_discovery_circuit_open():
                continue
            relay_url = self._current_relay_origin()
            ok, _skipped, detail = self._maybe_sync_discovery(disc, url, ttl_s=live_ttl, relay_url=relay_url, retries=1)
            if not ok:
                with self._lock:
                    if self._gen == gen:
                        self.last_error = f"heartbeat_failed: {detail}"
                self._notify_change(notify=False)

    def restart_now(self) -> None:
        with self._lock:
            pid = self.proc.pid if self.proc else None
            self.registered_ok = False
            self.registered_target = ""
            self._last_sync_fp = ""
            self._last_sync_mono = 0.0
            self.last_error = ""
            self._cooldown_until = 0.0
            self._next_restart_at = 0.0
            self._backoff_s = 10.0
        if pid:
            kill_tree(pid)
        self._on_change()

    def _watch_output(self, proc: subprocess.Popen[Any], gen: int) -> None:
        assert proc.stdout is not None
        seen_url = ""
        registered_url = ""
        try:
            for raw_line in proc.stdout:
                if self._stop_event.is_set():
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                found = extract_trycloudflare_url(line)
                if found and found != seen_url:
                    seen_url = found
                    with self._lock:
                        if self._gen != gen:
                            return
                        self.public_url = found
                    self._on_change()
                low = line.lower()
                if "provisioning failed" in low or "status 429" in low or "too many requests" in low:
                    now = time.monotonic()
                    with self._lock:
                        if self._gen == gen:
                            self._cooldown_until = max(self._cooldown_until, now + self._rate_limit_cooldown_s)
                            self._next_restart_at = max(self._next_restart_at, self._cooldown_until)
                            self.last_error = f"429 临时限流，自动冷却 {int(self._rate_limit_cooldown_s // 60)} 分钟（可点换新立即重试）"
                    self.ensure_relay_heartbeat(now, force=True)
                    self._on_change()
                if seen_url and seen_url != registered_url and "Registered tunnel connection" in line:
                    registered_url = seen_url
                    threading.Thread(target=self._do_register, args=(seen_url, gen), daemon=True).start()
        except Exception as exc:
            with self._lock:
                if self._gen == gen and not self._stop_event.is_set():
                    self.last_error = f"watcher_error: {type(exc).__name__}"
            self._on_change()

    def poll_and_restart(self) -> bool:
        if not self.cmd or self._stop_event.is_set():
            return False
        now = time.monotonic()
        with self._lock:
            alive = self.proc is not None and self.proc.poll() is None
            if not alive and self.proc is not None:
                # Clear dead process handle so snapshot never leaks stale dead PIDs
                self.proc = None
            if alive:
                if self._started_at and (now - self._started_at) > 60.0:
                    self._backoff_s = 10.0
                    self._cooldown_until = 0.0
                return False
            wait_until = max(self._next_restart_at, self._cooldown_until)
            if now < wait_until:
                return False
            self._next_restart_at = now + self._backoff_s
            self._backoff_s = min(self._backoff_s * 2.0, 90.0)
        self.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            self._gen += 1
            pid = self.proc.pid if self.proc else None
            was_registered = self.registered_ok
            self.proc = None
            self.registered_ok = False
            self.registered_target = ""
            self._cooldown_until = 0.0
        if pid:
            kill_tree(pid)
        disc = self._fresh_discovery()
        if was_registered and disc:
            unregister_discovery_target(disc, timeout_s=3.0)

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            alive = self.proc is not None and self.proc.poll() is None
            live_pid = self.proc.pid if alive and self.proc else None
            cd_rem = max(0, int(self._cooldown_until - now)) if self._cooldown_until > now else 0
            if self._stop_event.is_set():
                st = "stopped"
            elif alive and (self.registered_ok or not self.discovery):
                st = "online"
            elif self.relay_fallback_ok:
                st = "relay"
            elif cd_rem > 0:
                st = "cooldown"
            elif alive:
                st = "connecting"
            else:
                st = "retrying"
            return {
                "id": self.id,
                "provider": self.provider,
                "state": st,
                "pid": live_pid,
                "alive": alive,
                "public_url": self.public_url if alive else "",
                "registered_ok": self.registered_ok and alive,
                "registered_target": self.registered_target if (self.registered_ok and alive) else "",
                "relay_fallback_ok": self.relay_fallback_ok,
                "relay_origin": self.relay_origin if self.relay_fallback_ok else "",
                "cooldown_remaining_s": cd_rem,
                "last_error": self.last_error,
            }


def main() -> None:
    ap = argparse.ArgumentParser(description="EdgeDock Parallel Plane Launcher")
    ap.add_argument("--stop", action="store_true")
    ap.add_argument("--no-tunnel", action="store_true")
    ap.add_argument("--routes", type=str, default=str(DEFAULT_ROUTES_PATH))
    args = ap.parse_args()

    if args.stop:
        stop_existing(Path(args.routes).resolve())
        return

    import plane_manager

    res = plane_manager.ensure_boot_planes(start_tunnels=(not args.no_tunnel), start_modules=False)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
