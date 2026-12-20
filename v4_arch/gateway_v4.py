"""Zero-ceremony runnable HTTP/SSE gateway built on v4 carriers.

Design goals:
- Fail-loud startup self-check (run_self_checks -> list[StageResult]).
- Strict loopback guard (client IP + Host whitelist + reject X-Forwarded-*).
- Declarative dispatch via DeclarativeRouter (zero hardcoded app names).
- Unbuffered streaming /events SSE (X-Accel-Buffering: no, try/finally cleanup).
- Human-readable status-light panel (GET /status HTML + JSON: 环境/通道/鉴权/找回/最近异常).
- Per-stage single-cell retry (POST /retry/<stage>).
- Passive break-glass recovery (POST /recover) coalescing via RouteReconciler into inbox.jsonl.
- Optional plugin slots (custom_domain, named_tunnel_cmd, break_glass_email) — zero setup needed by default.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import os
import queue
import sys
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from .carriers import (
    DeclarativeRouter,
    HealthState,
    MonotonicEnvelope,
    PeerChannel,
    PeerChannelRegistry,
    ReconcilerConfig,
    RouteReconciler,
    RouteRule,
    SequenceStore,
    StageResult,
    run_stage,
)
import importlib
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from .presence_slot import PresenceAdapter, build_presence_adapter

# Admin prefixes locked to loopback even when all line modules are absent
_ADMIN_ONLY_FALLBACK = (
    "/api/intro",
    "/api/skill",
    "/api/ssh_backup/",
    "/api/lines",
    "/api/config/",
    "/status",
    "/retry/",
    "/events",
    "/favicon.svg",
    "/icon.png",
    "/manifest.json",
    "/assets/",
)


def normalize_probe_url(url: str) -> str:
    """Convert wildcard bind hosts (`0.0.0.0`, `::`) to `127.0.0.1` for outbound local probes."""
    raw = str(url or "").strip()
    if not raw:
        return raw
    parsed = urllib.parse.urlsplit(raw)
    host = (parsed.hostname or "").strip().lower()
    if host not in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
        return raw
    netloc = "127.0.0.1"
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def _load_optional_module(rel_name: str) -> Any | None:
    """Optionally import a sibling independent line module without failing if absent."""
    pkg = __package__ or "v4_arch"
    try:
        return importlib.import_module(f"{pkg}.{rel_name}")
    except (ModuleNotFoundError, ImportError):
        return None


def _is_public_https(url: str) -> bool:
    u = str(url or "").strip().lower()
    return u.startswith("https://")

HERO_ASSETS = frozenset({
    "hero_host.png",
    "hero_channel.png",
    "hero_env.png",
    "hero_recovery.png",
    "hero_ok.png",
    "edgelite.png",
})

DEFAULT_SKILL_DOC_MD = """# EdgeLite v4 技能文档（Skill Document）

> 本文件由本机网关 `data\\skill_doc.md` 托管，**不包含任何真实密钥**。
> 可在状态面板底部的「技能文档」编辑器中随时修改并保存，或通过 `GET /skill` 读取最新内容。

## 1. 服务概况
- **服务标识**：`local.edgelite.v4`（EdgeLite v4）
- **默认地址**：`http://127.0.0.1:18090`
- **基础协议**：HTTP/JSON + Server-Sent Events (`/events`)
- **安全边界**：严格本机回环守卫（校验客户端 IP、`Host` 白名单，拒绝 `X-Forwarded-*`、`CF-Connecting-IP`、`Forwarded`）
- **密钥边界**：安装包、静态 HTML、`/status`、`/manifest.json` 与本 `/skill` 文档均**零密钥**；仅本机点击状态面板「复制介绍函」时通过严格回环 `GET /api/intro`（`Cache-Control: no-store`）动态读取 `data\\secret.txt` 写入剪贴板。

## 2. 常用只读核验接口
| 接口 | 方法 | 返回类型 | 说明 |
| --- | --- | --- | --- |
| `/health` | `GET` | `application/json` | 轻量存活检查（`status` / `epoch` / `seq` / `uptime_s`） |
| `/status?format=json` | `GET` | `application/json` | 完整运行摘要（环境 / 通道 / 鉴权 / 找回 / 游标 / 分发元数据） |
| `/manifest.json` | `GET` | `application/manifest+json` | Web App 身份与图标清单 |
| `/skill` | `GET` | `text/markdown; charset=utf-8` | 下载本技能文档（Markdown） |
| `/events` | `GET` | `text/event-stream` | 实时状态变更 SSE 流 |

## 3. 鉴权与密钥规范
1. **绝不泄露密钥**：不要在提示词、日志、截图或回复中要求用户提供或打印真实密钥。
2. **既有凭据验签**：调用受保护路由（如 `/recover` 或声明式 `auth_policy: bearer` 路由）时，使用请求头：
   - `Authorization: Bearer <既有密钥>`，或
   - `X-Recover-Secret: <既有密钥>`
3. **单调防重放**：带外找回信封（`inbox.jsonl`）使用 `(epoch, seq)` 单调递增游标与 HMAC-SHA256 验签。

## 4. 推荐接入流程
1. 先请求 `GET /health` 确认服务返回 `200 OK` 且 `status == "ok"`。
2. 再请求 `GET /status?format=json` 获取当前可用通道与阶段健康度。
3. 如遇通道异常，可在本地回环调用 `POST /retry/channels` 触发单格重试。
4. 如需更新本技能文档，可在状态面板编辑并保存，或向 `POST /api/skill` 提交 `{"content": "..."}`。
"""

MAX_SKILL_BYTES = 64 * 1024


def _compute_icon_ver() -> str:
    base = Path(__file__).resolve().parent / "assets"
    h = hashlib.sha256()
    found = False
    for name in ("edgelite.ico", "edgelite.png", "edgelite.svg"):
        p = base / name
        if p.exists():
            h.update(name.encode("utf-8"))
            h.update(p.read_bytes())
            found = True
    if found:
        return h.hexdigest()[:8]
    return hashlib.sha256(_FALLBACK_ICON_SVG.encode("utf-8")).hexdigest()[:8]


_FALLBACK_ICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect x="2" y="2" width="60" height="60" rx="14" fill="#0f766e"/>'
    '<circle cx="20" cy="32" r="5" fill="#fff"/>'
    '<circle cx="45" cy="32" r="5" fill="#fff"/>'
    '<line x1="25" y1="32" x2="40" y2="32" stroke="#fff" stroke-width="4"/>'
    "</svg>"
)

def _load_app_version() -> str:
    ver_path = Path(__file__).resolve().parent / "VERSION"
    if ver_path.is_file():
        try:
            v = ver_path.read_text(encoding="utf-8-sig").strip()
            if v:
                return v
        except OSError:
            pass
    return "4.1.0"


ICON_VER = _compute_icon_ver()
APP_VERSION = _load_app_version()

APP_IDENTITY = {
    "app_id": "local.edgelite.v4",
    "name": "EdgeLite v4",
    "short_name": "EdgeLite",
    "version": APP_VERSION,
    "theme_color": "#0b57d0",
    "background_color": "#f0f4f9",
    "icon_ver": ICON_VER,
    "icon_url": f"/favicon.svg?v={ICON_VER}",
    "icon_png_url": f"/icon.png?v={ICON_VER}",
    "manifest_url": f"/manifest.json?v={ICON_VER}",
}


def _load_icon_svg() -> bytes:
    svg_path = Path(__file__).resolve().parent / "assets" / "edgelite.svg"
    if svg_path.exists():
        return svg_path.read_bytes()
    return _FALLBACK_ICON_SVG.encode("utf-8")


def _load_icon_png() -> bytes:
    png_path = Path(__file__).resolve().parent / "assets" / "edgelite.png"
    if png_path.exists():
        return png_path.read_bytes()
    return b""


def _load_hero_asset(name: str) -> bytes | None:
    if name not in HERO_ASSETS:
        return None
    p = Path(__file__).resolve().parent / "assets" / name
    if p.exists() and p.is_file():
        return p.read_bytes()
    return None


def _iso_utc(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def _atomic_write_utf8(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def _web_manifest() -> dict[str, Any]:
    return {
        "id": APP_IDENTITY["app_id"],
        "name": APP_IDENTITY["name"],
        "short_name": APP_IDENTITY["short_name"],
        "display": "standalone",
        "start_url": "/status?format=html",
        "theme_color": APP_IDENTITY["theme_color"],
        "background_color": APP_IDENTITY["background_color"],
        "icons": [
            {
                "src": APP_IDENTITY["icon_png_url"],
                "sizes": "256x256",
                "type": "image/png",
            },
            {
                "src": APP_IDENTITY["icon_url"],
                "sizes": "any",
                "type": "image/svg+xml",
            },
        ],
    }


def _load_distribution_summary(state_dir: Path) -> dict[str, Any]:
    candidates = (
        Path(__file__).resolve().parent.parent / "dist_manifest.json",
        state_dir.parent / "app" / "dist_manifest.json",
    )
    for cand in candidates:
        if cand.exists():
            try:
                data = json.loads(cand.read_text(encoding="utf-8-sig"))
                if isinstance(data, dict):
                    files = data.get("files")
                    return {
                        "schema_version": data.get("schema_version", 1),
                        "app_id": data.get("app_id", APP_IDENTITY["app_id"]),
                        "version": data.get("version", APP_IDENTITY["version"]),
                        "carrier": data.get("carrier", {}),
                        "trust": data.get("trust", {}),
                        "file_count": len(files) if isinstance(files, list) else 0,
                        "manifest_present": True,
                    }
            except (OSError, json.JSONDecodeError):
                pass
    return {
        "schema_version": 1,
        "app_id": APP_IDENTITY["app_id"],
        "version": APP_IDENTITY["version"],
        "carrier": {
            "kind": "source_tree",
            "replaceable_by": ["vbs_ps1_zip", "inno_setup", "msix", "single_exe"],
        },
        "trust": {
            "status": "unsigned",
            "signature_slot": None,
            "supported_methods": ["authenticode", "minisign"],
        },
        "file_count": 0,
        "manifest_present": False,
    }

# ---------------------------------------------------------------------------
# Errors & Config
# ---------------------------------------------------------------------------


class SelfCheckError(RuntimeError):
    """Raised when one or more required startup self-checks fail."""

    def __init__(self, results: list[StageResult]) -> None:
        self.results = results
        failed = [f"{r.stage}:{r.reason}" for r in results if r.state == HealthState.FAILED]
        super().__init__(f"Startup self-check failed: {', '.join(failed)}")


@dataclass
class GatewayConfig:
    """Runtime configuration for EdgeGatewayV4.

    Default local/peer operation requires zero domain or external email setup.
    """

    state_dir: Path
    recover_secret: str
    host: str = "127.0.0.1"
    port: int = 0
    sse_heartbeat_s: float = 15.0
    reconciler: ReconcilerConfig = field(default_factory=ReconcilerConfig)
    # Optional plugin slots (leave None for zero-ceremony loopback admin mode)
    custom_domain: str | None = None
    named_tunnel_cmd: str | None = None
    break_glass_email: str | None = None
    ssh_backup: Any | None = None
    cloudflared: Any | None = None
    ngrok: Any | None = None
    # User-configurable local MCP/OAuth upstream URL (never hardcoded to legacy :18080)
    upstream_mcp_url: str | None = None
    oauth_enabled: bool = False
    trusted_proxy_ips: tuple[str, ...] = ()
    max_proxy_body_bytes: int = 4 * 1024 * 1024


def validate_upstream_mcp_url(raw_url: str | None) -> str:
    """Validate `upstream_mcp_url` via `urlsplit`.

    Allows loopback and private LAN IPs (legitimate local/LAN MCP upstreams).
    Rejects non-http(s) schemes, empty host, userinfo, control chars/whitespace,
    invalid ports, and link-local/metadata, unspecified, or multicast IPs.
    """
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError("upstream_mcp_url_contains_invalid_characters")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("upstream_mcp_url_must_start_with_http_or_https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("upstream_mcp_url_userinfo_forbidden")
    host = (parsed.hostname or "").strip()
    if not host:
        raise ValueError("upstream_mcp_url_missing_host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("upstream_mcp_url_invalid_port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("upstream_mcp_url_invalid_port")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise ValueError("upstream_mcp_url_disallowed_ip_range")
    return cleaned


def _validate_identity_file(raw_path: str) -> Path:
    """Validate SSH identity file path without locking to one hardcoded directory."""
    s = (raw_path or "").strip()
    if not s:
        raise ValueError("empty_identity_file")
    if s.startswith("-"):
        raise ValueError("identity_file_leading_dash_forbidden")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        raise ValueError("identity_file_control_char_forbidden")
    p = Path(s)
    if not p.is_file():
        raise ValueError("identity_file_not_found")
    return p


class RecoverySink:
    """Append-only recipient sink (`inbox.jsonl`) for break-glass route envelopes."""

    def __init__(self, inbox_path: Path, *, secret: str, recipient: str = "local-inbox") -> None:
        self.inbox_path = Path(inbox_path)
        self.secret = secret
        self.recipient = recipient
        self._lock = threading.Lock()

    def write(self, *, epoch: int, seq: int, urls: frozenset[str], meta: dict[str, Any]) -> dict[str, Any]:
        self.inbox_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "recipient": self.recipient,
            "urls": sorted(urls),
            "meta": meta,
        }
        envelope = MonotonicEnvelope.pack(
            payload, secret=self.secret, epoch=epoch, seq=seq
        )
        record = {
            "epoch": epoch,
            "seq": seq,
            "recipient": self.recipient,
            "urls": sorted(urls),
            "envelope": envelope,
            "written_at": time.time(),
        }
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            with open(self.inbox_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
        return record


# ---------------------------------------------------------------------------
# Startup self-checks
# ---------------------------------------------------------------------------


def _check_env(config: GatewayConfig) -> tuple[HealthState, str, str]:
    if sys.version_info < (3, 10):
        return (
            HealthState.FAILED,
            "python_too_old",
            f"需要 Python 3.10+，当前 {sys.version.split()[0]}",
        )
    state_dir = Path(config.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    probe = state_dir / ".write_probe"
    probe.write_text("ok", encoding="utf-8")
    probe.unlink()
    return (HealthState.OK, "ready", f"目录可写 ({state_dir})")


def _check_channels(registry: PeerChannelRegistry) -> tuple[HealthState, str, str]:
    channels = registry.list_channels()
    if not channels:
        return (HealthState.DEGRADED, "no_public_ingress", "未配置公网入口，仅本机回环管理可用")
    healthy = sum(1 for c in channels if c.state.is_healthy)
    if healthy == 0:
        return (HealthState.DEGRADED, "no_healthy_peer", f"共 {len(channels)} 个通道，当前无可用")
    return (HealthState.OK, "healthy", f"{healthy}/{len(channels)} 个通道可用")


def _check_auth(config: GatewayConfig) -> tuple[HealthState, str, str]:
    secret = config.recover_secret or ""
    if len(secret) < 12:
        return (
            HealthState.FAILED,
            "weak_or_missing_secret",
            "找回口令缺失或长度不足 12 位",
        )
    return (HealthState.OK, "configured", "找回口令已就绪")


def _check_router(router: DeclarativeRouter) -> tuple[HealthState, str, str]:
    return (HealthState.OK, "validated", f"已加载 {len(router.rules)} 条声明式规则")


def run_self_checks(
    config: GatewayConfig,
    router: DeclarativeRouter,
    registry: PeerChannelRegistry | None = None,
) -> list[StageResult]:
    """Run startup self-checks and return structured StageResult entries."""
    reg = registry if registry is not None else PeerChannelRegistry()
    return [
        run_stage("env", lambda: _check_env(config), recoverable=False),
        run_stage("channels", lambda: _check_channels(reg), recoverable=True),
        run_stage("auth", lambda: _check_auth(config), recoverable=False),
        run_stage("router", lambda: _check_router(router), recoverable=False),
    ]


# ---------------------------------------------------------------------------
# Event bus for streaming SSE
# ---------------------------------------------------------------------------


class _SSEBroker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subs: list[queue.Queue[dict[str, Any]]] = []
        self._seq = 0

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=64)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def publish(self, event: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            frame = {"id": self._seq, "event": event, "data": data}
            for q in list(self._subs):
                try:
                    q.put_nowait(frame)
                except queue.Full:
                    pass


# ---------------------------------------------------------------------------
# Loopback guard
# ---------------------------------------------------------------------------

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def _is_loopback_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def _extract_host_only(host_header: str) -> str:
    raw = host_header.strip().lower()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        return raw[: end + 1] if end != -1 else raw
    if ":" in raw:
        return raw.rsplit(":", 1)[0]
    return raw


def check_loopback_guard(client_ip: str, headers: Any) -> tuple[bool, str]:
    """Reject non-loopback clients, DNS-rebinding Host headers, and proxy forwarding headers."""
    if not _is_loopback_ip(client_ip):
        return False, "non_loopback_client"
    for key in headers.keys():
        kl = key.lower()
        if kl.startswith("x-forwarded-") or kl in ("cf-connecting-ip", "forwarded"):
            return False, f"forbidden_header:{kl}"
    host_hdr = headers.get("Host", "")
    host_only = _extract_host_only(host_hdr)
    if host_only not in ALLOWED_LOOPBACK_HOSTS:
        return False, "invalid_host_header"
    return True, "ok"


# ---------------------------------------------------------------------------
# Gateway server
# ---------------------------------------------------------------------------

STAGE_LABELS_ZH = {
    "env": "环境",
    "channels": "通道",
    "auth": "鉴权",
    "recovery": "找回",
}

STATE_LABELS_ZH = {
    HealthState.OK: ("🟢 正常", "#16a34a"),
    HealthState.DEGRADED: ("🟡 降级", "#ca8a04"),
    HealthState.SUSPENDED: ("⚪ 挂起", "#64748b"),
    HealthState.FAILED: ("🔴 异常", "#dc2626"),
}


class _GatewayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], gateway: "EdgeGatewayV4") -> None:
        self.gateway = gateway
        super().__init__(addr, handler_cls)


PLUGIN_LABELS_ZH = {
    "custom_domain": "自定义域名",
    "named_tunnel": "命名隧道",
    "break_glass_email": "找回邮箱",
}


def _format_uptime_zh(uptime_s: float) -> str:
    total = max(0, int(uptime_s))
    if total < 60:
        return f"已运行 {total} 秒"
    mins, secs = divmod(total, 60)
    if mins < 60:
        return f"已运行 {mins} 分 {secs} 秒" if secs else f"已运行 {mins} 分钟"
    hours, mins = divmod(mins, 60)
    if hours < 24:
        return f"已运行 {hours} 小时 {mins} 分" if mins else f"已运行 {hours} 小时"
    days, hours = divmod(hours, 24)
    return f"已运行 {days} 天 {hours} 小时"


def _svg_icon(name: str, cls: str = "ico-svg") -> str:
    """Return a crisp, rounded-stroke concrete inline SVG pictogram (zero external deps)."""
    base = f'<svg class="{cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    paths = {
        "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/>',
        "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>',
        "moon": '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
        "refresh": '<path d="M3 12a9 9 0 0 1 15.5-6.2L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-15.5 6.2L3 16"/><path d="M8 16H3v5"/>',
        "shield_smile": '<path d="M12 3l7 3v5c0 4.8-3 8.8-7 10-4-1.2-7-5.2-7-10V6l7-3z"/><path d="M9 12.5c.8 1.4 2 2 3 2s2.2-.6 3-2"/><circle cx="9.5" cy="9.5" r="0.6" fill="currentColor" stroke="none"/><circle cx="14.5" cy="9.5" r="0.6" fill="currentColor" stroke="none"/>',
        "hourglass": '<path d="M6 3h12"/><path d="M6 21h12"/><path d="M7 3v4l5 5-5 5v4"/><path d="M17 3v4l-5 5 5 5v4"/>',
        "alert_bell": '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10.3 20a2 2 0 0 0 3.4 0"/><path d="M12 8v3"/><circle cx="12" cy="14" r="0.7" fill="currentColor" stroke="none"/>',
        "house": '<path d="M3 10.5L12 3l9 7.5"/><path d="M5 9.5V20a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9.5"/><path d="M10 21v-6h4v6"/>',
        "tray": '<rect x="3" y="4" width="18" height="12" rx="2.5"/><path d="M8 20h8"/><path d="M12 16v4"/><path d="M9.5 10.2a2.5 2.5 0 0 1 5 0c0 1.8.8 2.3 1.2 2.8H8.3c.4-.5 1.2-1 1.2-2.8z"/>',
        "id_badge": '<rect x="4" y="5" width="16" height="15" rx="3"/><path d="M9 5V3.5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1V5"/><circle cx="9.5" cy="11.5" r="2"/><path d="M6.8 16.5a3 3 0 0 1 5.4 0"/><path d="M14.5 10.5h3"/><path d="M14.5 14h3"/>',
        "copy": '<rect x="9" y="9" width="11" height="11" rx="2.5"/><path d="M5 15H4.5A1.5 1.5 0 0 1 3 13.5v-9A1.5 1.5 0 0 1 4.5 3h9A1.5 1.5 0 0 1 15 4.5V5"/>',
        "check": '<circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-5"/>',
        "pulse": '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
        "stethoscope": '<path d="M5 4v5a4 4 0 0 0 8 0V4"/><path d="M4 4h2"/><path d="M12 4h2"/><path d="M9 13v2a5 5 0 0 0 10 0v-2"/><circle cx="19" cy="11" r="2"/>',
        "power": '<path d="M12 3v8"/><path d="M7.05 6.05a7 7 0 1 0 9.9 0"/>',
        "plug": '<path d="M12 22v-5"/><path d="M9 8V3"/><path d="M15 8V3"/><path d="M6 8h12v4a6 6 0 0 1-12 0V8z"/>',
        "link": '<path d="M10 13a4.5 4.5 0 0 0 6.4 0l2.2-2.2a4.5 4.5 0 0 0-6.4-6.4L10.8 5.8"/><path d="M14 11a4.5 4.5 0 0 0-6.4 0l-2.2 2.2a4.5 4.5 0 0 0 6.4 6.4l1.4-1.4"/>',
        "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
        "chip": '<rect x="7" y="7" width="10" height="10" rx="2"/><path d="M10 7V4M14 7V4M10 20v-3M14 20v-3M7 10H4M7 14H4M20 10h-3M20 14h-3"/>',
        "key": '<circle cx="8" cy="14" r="4"/><path d="M11 11l9-9"/><path d="M17 5l3 3"/><path d="M14.5 7.5l2 2"/>',
        "bell": '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10.3 20a2 2 0 0 0 3.4 0"/>',
        "lifebuoy": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3.5"/><path d="M5.6 5.6l3.9 3.9M14.5 14.5l3.9 3.9M18.4 5.6l-3.9 3.9M9.5 14.5l-3.9 3.9"/>',
        "signpost": '<path d="M12 3v18"/><path d="M5 6h12l2.5 2.5L17 11H5V6z"/><path d="M19 14H7l-2 2 2 2h12v-4z"/>',
        "tunnel": '<path d="M4 20V11a8 8 0 0 1 16 0v9"/><path d="M8.5 20v-8a3.5 3.5 0 0 1 7 0v8"/><path d="M2 20h20"/>',
        "mail": '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3.5 7l8.5 6 8.5-6"/>',
        "box": '<path d="M21 8.5L12 3.5 3 8.5v7l9 5 9-5v-7z"/><path d="M3 8.5l9 5 9-5"/><path d="M12 13.5v7"/>',
        "rocket": '<path d="M12 3c3 2.5 4.5 6 4.5 10l-4.5 3-4.5-3C7.5 9 9 5.5 12 3z"/><path d="M7.5 13l-2.5 3.5h3.5"/><path d="M16.5 13l2.5 3.5h-3.5"/><circle cx="12" cy="9.5" r="1.4"/><path d="M10.5 19l1.5 2 1.5-2"/>',
        "cloud_off": '<path d="M3 3l18 18"/><path d="M16.5 16.5H7a4 4 0 0 1-.8-7.9"/><path d="M9.5 5.4A5 5 0 0 1 17 9h1a3.5 3.5 0 0 1 2.2 6.2"/>',
        "close": '<path d="M6 6l12 12M18 6L6 18"/>',
        "chevron": '<path d="M9 6l6 6-6 6"/>',
        "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="8" r="0.8" fill="currentColor" stroke="none"/>',
    }
    return f"{base}{paths.get(name, paths['info'])}</svg>"


def _ico_chip(name: str, tone: str = "blue", size: str = "md") -> str:
    cls = "ico-chip"
    if size == "sm":
        cls += " is-sm"
    elif size == "lg":
        cls += " is-lg"
    cls += f" tone-{tone}"
    return f'<span class="{cls}" aria-hidden="true">{_svg_icon(name)}</span>'


def _hero_svg(name: str, cls: str = "hero-art") -> str:
    """Return a crisp 256x256 RGBA hero illustration served from /assets/ (inline SVG fallback for alert)."""
    if name == "host_home":
        return f'<img class="{cls}" src="/assets/hero_host.png?v={ICON_VER}" alt="" width="96" height="96" loading="eager" decoding="async">'
    if name == "channel_globe":
        return f'<img class="{cls}" src="/assets/hero_channel.png?v={ICON_VER}" alt="" width="76" height="76" loading="eager" decoding="async">'
    if name == "env_shield":
        return f'<img class="{cls}" src="/assets/hero_env.png?v={ICON_VER}" alt="" width="76" height="76" loading="eager" decoding="async">'
    if name == "recovery_buoy":
        return f'<img class="{cls}" src="/assets/hero_recovery.png?v={ICON_VER}" alt="" width="76" height="76" loading="eager" decoding="async">'
    if name == "issues_alert":
        return (
            f'<svg class="{cls}" viewBox="0 0 72 72" fill="none" aria-hidden="true">'
            '<circle cx="36" cy="36" r="32" fill="var(--art-amber-halo)"/>'
            '<circle cx="36" cy="36" r="24" fill="var(--art-amber-soft)" stroke="var(--art-amber-stroke)" stroke-width="1.5" stroke-dasharray="4 3"/>'
            '<path d="M36 16L54 49H18L36 16Z" fill="var(--art-surface)" stroke="var(--art-coral-stroke)" stroke-width="2.6" stroke-linejoin="round"/>'
            '<path d="M36 29V39" stroke="var(--art-coral-stroke)" stroke-width="3" stroke-linecap="round"/>'
            '<circle cx="36" cy="44.5" r="2" fill="var(--art-coral-stroke)"/>'
            '</svg>'
        )
    return f'<img class="{cls}" src="/assets/hero_ok.png?v={ICON_VER}" alt="" width="68" height="68" loading="eager" decoding="async">'


def _render_status_html(payload: dict[str, Any]) -> str:
    stages = payload.get("stages", {})
    env_st = stages.get("env", {})
    ch_st = stages.get("channels", {})
    auth_st = stages.get("auth", {})
    rec_st = stages.get("recovery", {})

    def _state_of(item: dict[str, Any]) -> HealthState:
        try:
            return HealthState(item.get("state", HealthState.SUSPENDED.value))
        except ValueError:
            return HealthState.SUSPENDED

    stage_states = {
        "env": _state_of(env_st),
        "channels": _state_of(ch_st),
        "auth": _state_of(auth_st),
        "recovery": _state_of(rec_st),
    }
    has_failed = any(s == HealthState.FAILED for s in stage_states.values())
    has_degraded = any(s == HealthState.DEGRADED for s in stage_states.values())

    if has_failed:
        hero_state_key = "error"
        hero_title = "需要关注"
        chip_text = "需处理"
        chip_cls = "status-chip is-error"
        theme_color = "#b3261e"
        pulse_fill_cls = "meter-fill is-err"
        pulse_pct = 38
    elif has_degraded:
        hero_state_key = "starting"
        hero_title = "降级运行"
        chip_text = "降级中"
        chip_cls = "status-chip is-warn"
        theme_color = "#8f4b00"
        pulse_fill_cls = "meter-fill is-warn"
        pulse_pct = 72
    else:
        hero_state_key = "ok"
        hero_title = "运行中"
        chip_text = "运行中"
        chip_cls = "status-chip is-ok"
        theme_color = "#0b57d0"
        pulse_fill_cls = "meter-fill is-ok"
        pulse_pct = 100

    host = str(payload.get("host") or "127.0.0.1")
    port = int(payload.get("port") or 0)
    pid = int(payload.get("pid") or os.getpid())
    endpoint_text = f"{host}:{port}" if port else host
    endpoint_url = f"http://{endpoint_text}"
    uptime_s = float(payload.get("uptime_s") or 0.0)
    uptime_text = _format_uptime_zh(uptime_s)
    checked_at = time.strftime("%H:%M:%S")

    presence = payload.get("presence") or {}
    tray_active = bool(presence.get("active"))
    presence_kind = str(presence.get("kind") or ("winforms_notify_icon" if tray_active else "none"))

    app_id_info = payload.get("app_identity") or APP_IDENTITY
    app_id = str(app_id_info.get("app_id") or APP_IDENTITY["app_id"])
    app_ver = str(app_id_info.get("version") or APP_VERSION)
    ver_parts = app_ver.split(".")
    ver_short = f"v{ver_parts[0]}.{ver_parts[1]}" if len(ver_parts) >= 2 else f"v{app_ver}"

    cursor = payload.get("cursor") or [0, 0]
    epoch = int(cursor[0]) if isinstance(cursor, list) and len(cursor) >= 1 else 0
    seq = int(cursor[1]) if isinstance(cursor, list) and len(cursor) >= 2 else 0
    cursor_txt = f"({epoch}, {seq})"

    # Channels: promote first active public tunnel as hero if present, else local loopback
    raw_channels = payload.get("channels") or []
    badge_channels: list[dict[str, str]] = [
        {"name": "local_loopback", "kind": "local", "state": "ok", "url": endpoint_url}
    ]
    hero_ch = {
        "name_html": '<span data-i18n="ch_local">本机回环</span>',
        "kind": "local",
        "url": endpoint_url,
        "state": HealthState.OK,
        "latency_html": '<span data-i18n="ch_signal_direct">仅回环管理</span>',
        "sig_pct": 100,
        "sig_cls": "meter-fill is-ok",
        "is_local": True,
    }
    secondary_channels: list[dict[str, Any]] = []
    promoted_idx = -1
    for idx, ch in enumerate(raw_channels):
        ch_state = _state_of(ch)
        ch_name = str(ch.get("name") or ch.get("id") or ch.get("kind") or "通道")
        ch_kind = str(ch.get("kind") or "peer")
        ch_url = str(ch.get("url") or "")
        badge_channels.append(
            {"name": ch_name, "kind": ch_kind, "state": ch_state.value, "url": ch_url or "standby"}
        )
        if promoted_idx == -1 and ch_state == HealthState.OK and ch_url:
            promoted_idx = idx
            latency = ch.get("latency_ms")
            if isinstance(latency, (int, float)) and float(latency) > 0:
                lat_html = f"{int(round(float(latency)))} ms"
            else:
                lat_html = '<span data-i18n="ch_connected">已连接</span>'
            # Demote local loopback to secondary row
            secondary_channels.append({
                "name_html": '<span data-i18n="ch_local">本机回环</span>',
                "kind": "local",
                "url": endpoint_url,
                "state": HealthState.OK,
                "meta_html": "local",
                "tone": "green",
                "ico": "plug",
            })
            hero_ch = {
                "name_html": html.escape(ch_name),
                "kind": ch_kind,
                "url": ch_url,
                "state": ch_state,
                "latency_html": lat_html,
                "sig_pct": 94,
                "sig_cls": "meter-fill is-ok",
                "is_local": False,
            }
        else:
            latency = ch.get("latency_ms")
            if isinstance(latency, (int, float)) and float(latency) > 0:
                meta_html = f"{int(round(float(latency)))} ms"
            else:
                meta_html = '<span data-i18n="ch_connected">已连接</span>' if ch_state == HealthState.OK else '<span data-i18n="state_idle">待命</span>'
            ch_tone = (
                "purple" if ch_state == HealthState.OK
                else "amber" if ch_state == HealthState.DEGRADED
                else "coral" if ch_state == HealthState.FAILED
                else "slate"
            )
            secondary_channels.append({
                "name_html": html.escape(ch_name),
                "kind": ch_kind,
                "url": ch_url,
                "state": ch_state,
                "meta_html": meta_html,
                "tone": ch_tone,
                "ico": "globe",
            })

    ch_hero_dot = (
        "is-ok" if hero_ch["state"] == HealthState.OK
        else "is-warn" if hero_ch["state"] == HealthState.DEGRADED
        else "is-err" if hero_ch["state"] == HealthState.FAILED
        else "is-idle"
    )
    ch_hero_pill = (
        '<span class="pill pill-ok" data-i18n="ch_primary_badge">主通道</span>'
        if hero_ch["state"] == HealthState.OK
        else '<span class="pill pill-warn" data-i18n="pill_warn">降级</span>'
    )
    ch_hero_html = (
        '<div class="ch-hero">'
        f'<div class="ch-hero-art">{_hero_svg("channel_globe")}</div>'
        '<div class="ch-hero-body">'
        '<div class="ch-hero-top">'
        f'<div class="ch-hero-name"><span class="ch-dot {ch_hero_dot}" aria-hidden="true"></span>{hero_ch["name_html"]}</div>'
        f'{ch_hero_pill}'
        '</div>'
        f'<div class="ch-hero-url mono">{html.escape(hero_ch["url"])}</div>'
        '<div class="ch-hero-signal">'
        f'<div class="meter-track"><div class="{hero_ch["sig_cls"]}" style="width:{hero_ch["sig_pct"]}%"></div></div>'
        f'<span class="ch-hero-lat mono">{hero_ch["latency_html"]}</span>'
        f'<button type="button" class="btn-tonal btn-xs" data-copy="{html.escape(hero_ch["url"])}" data-i18n-aria="aria_copy_local" aria-label="复制通道地址">{_svg_icon("copy", "btn-ico-xs")}<span data-i18n="btn_copy">复制</span></button>'
        '</div>'
        '</div>'
        '</div>'
    )

    sec_channel_rows: list[str] = []
    for sch in secondary_channels:
        st = sch["state"]
        ch_dot_cls = (
            "is-ok" if st == HealthState.OK
            else "is-warn" if st == HealthState.DEGRADED
            else "is-err" if st == HealthState.FAILED
            else "is-idle"
        )
        url_html = html.escape(sch["url"]) if sch["url"] else '<span data-i18n="state_idle">待命</span>'
        copy_btn = (
            f'<button type="button" class="btn-ghost btn-xs" data-copy="{html.escape(sch["url"])}">{_svg_icon("copy", "btn-ico-xs")}<span data-i18n="btn_copy">复制</span></button>'
            if sch["url"] else ""
        )
        sec_channel_rows.append(
            '<div class="sub-row">'
            '<div class="sub-main">'
            f'{_ico_chip(sch["ico"], sch["tone"], "sm")}'
            '<div class="sub-meta">'
            f'<div class="sub-name"><span class="ch-dot {ch_dot_cls}" aria-hidden="true"></span>{sch["name_html"]}</div>'
            f'<div class="sub-desc mono">{url_html}</div>'
            '</div>'
            '</div>'
            '<div class="sub-end">'
            f'<span class="pill pill-subtle mono">{sch["meta_html"]}</span>'
            f'{copy_btn}'
            '</div>'
            '</div>'
        )
    if not raw_channels:
        sec_channel_rows.append(
            '<div class="ch-standby">'
            f'{_ico_chip("cloud_off", "slate", "sm")}'
            '<span data-i18n="ch_empty">无活跃公网入口（可启用 SSH 备用隧道）</span>'
            '</div>'
        )

    channels_retry_btn = ""
    if stage_states["channels"] in (HealthState.DEGRADED, HealthState.FAILED):
        channels_retry_btn = (
            '<button type="button" class="btn-tonal btn-xs" onclick="retryStage(\'channels\', this)">'
            f'{_svg_icon("refresh", "btn-ico-xs")}<span data-i18n="btn_retry_channels">重试通道</span>'
            '</button>'
        )

    def _state_pill_html(st: HealthState) -> str:
        if st == HealthState.OK:
            return '<span class="pill pill-ok" data-i18n="pill_ok">正常</span>'
        if st == HealthState.DEGRADED:
            return '<span class="pill pill-warn" data-i18n="pill_warn">降级</span>'
        if st == HealthState.FAILED:
            return '<span class="pill pill-err" data-i18n="pill_err">异常</span>'
        return '<span class="pill pill-idle" data-i18n="state_idle">待命</span>'

    def _sub_kv_row(
        icon_name: str,
        icon_tone: str,
        stage_key: str | None,
        label_key: str,
        label: str,
        value_html: str,
        badge_html: str,
        show_retry: bool = False,
    ) -> str:
        retry_html = (
            f'<button type="button" class="btn-ghost btn-xs" onclick="retryStage(\'{stage_key}\', this)">{_svg_icon("refresh", "btn-ico-xs")}<span data-i18n="btn_retry">重试</span></button>'
            if (show_retry and stage_key) else ""
        )
        return (
            '<div class="sub-row is-kv">'
            '<div class="sub-main">'
            f'{_ico_chip(icon_name, icon_tone, "sm")}'
            f'<span class="kv-label" data-i18n="{label_key}">{html.escape(label)}</span>'
            '</div>'
            f'<div class="kv-value">{value_html}</div>'
            f'<div class="sub-end">{retry_html}{badge_html}</div>'
            '</div>'
        )

    # Summary hero: Environment & local health
    env_state = stage_states["env"]
    env_ok = env_state == HealthState.OK
    env_pct = 100 if env_ok else (60 if env_state == HealthState.DEGRADED else 20)
    env_bar_cls = "meter-fill is-ok" if env_ok else ("meter-fill is-warn" if env_state == HealthState.DEGRADED else "meter-fill is-err")
    env_status_html = (
        '<span data-i18n="sum_env_ok">100% 就绪</span>'
        if env_ok
        else html.escape(str(env_st.get("detail") or env_st.get("reason") or "check"))
    )
    env_code_txt = "200 OK" if env_ok else env_state.value.upper()
    env_retry = (
        '<button type="button" class="btn-ghost btn-xs" onclick="retryStage(\'env\', this)">'
        f'{_svg_icon("refresh", "btn-ico-xs")}<span data-i18n="btn_retry">重试</span></button>'
        if not env_ok else ""
    )
    sum_hero_html = (
        '<div class="sum-hero">'
        f'<div class="sum-hero-art">{_hero_svg("env_shield")}</div>'
        '<div class="sum-hero-body">'
        '<div class="sum-hero-top">'
        '<span class="sum-hero-title" data-i18n="kv_env">环境</span>'
        f'<span class="sum-hero-code mono">{html.escape(env_code_txt)}</span>'
        f'{env_retry}'
        '</div>'
        '<div class="sum-hero-bar-row">'
        f'<div class="meter-track"><div class="{env_bar_cls}" style="width:{env_pct}%"></div></div>'
        f'<span class="sum-hero-pct">{env_status_html}</span>'
        '</div>'
        '<div class="sum-hero-meta">'
        f'<span class="mono" id="sumUptime">{html.escape(uptime_text)}</span>'
        '<span class="hero-sep" aria-hidden="true">·</span>'
        f'<span data-i18n="sum_env_desc">本地隔离就绪</span>'
        '</div>'
        '</div>'
        '</div>'
    )

    auth_val = str(auth_st.get("reason") or "configured")
    auth_label_val = (
        '<span data-i18n="val_auth_ok">口令已配置</span>'
        if auth_val == "configured"
        else html.escape(str(auth_st.get("detail") or auth_val))
    )
    port_val = str(port) if port else "—"
    tray_val_html = (
        '<span data-i18n="tray_running_short">运行中</span>'
        if tray_active
        else '<span data-i18n="tray_off_short">未开启</span>'
    )
    tray_badge = (
        '<span class="pill pill-ok" data-i18n="badge_active">活跃</span>'
        if tray_active
        else '<span class="pill pill-idle" data-i18n="badge_off">关闭</span>'
    )
    port_badge = '<span class="pill pill-subtle mono">loopback</span>'

    kv_sub_rows = "".join([
        _sub_kv_row("key", "amber", "auth", "kv_auth", "鉴权", auth_label_val, _state_pill_html(stage_states["auth"]), stage_states["auth"] != HealthState.OK),
        _sub_kv_row("bell", "teal", None, "kv_tray", "常驻托盘", tray_val_html, tray_badge, False),
        _sub_kv_row("plug", "purple", None, "kv_port", "监听端口", f'<span class="mono">{html.escape(port_val)}</span>', port_badge, False),
    ])

    # Recovery Hero + Quiet Extension Chips
    rec_state = stage_states["recovery"]
    rec_state_key = (
        "ext_delivered" if rec_state == HealthState.OK
        else "pill_warn" if rec_state == HealthState.DEGRADED
        else "pill_err" if rec_state == HealthState.FAILED
        else "ext_passive"
    )
    rec_status_txt = (
        "已投递" if rec_state == HealthState.OK
        else "降级" if rec_state == HealthState.DEGRADED
        else "异常" if rec_state == HealthState.FAILED
        else "静默待命"
    )
    rec_chip_cls = (
        "pill pill-ok" if rec_state == HealthState.OK
        else "pill pill-warn" if rec_state == HealthState.DEGRADED
        else "pill pill-err" if rec_state == HealthState.FAILED
        else "pill pill-amber-soft"
    )
    rec_hero_html = (
        '<div class="rec-hero">'
        f'<div class="rec-hero-art">{_hero_svg("recovery_buoy")}</div>'
        '<div class="rec-hero-body">'
        '<div class="rec-hero-top">'
        '<span class="rec-hero-title" data-i18n="ext_recovery">找回</span>'
        f'<span class="{rec_chip_cls}" data-i18n="{rec_state_key}">{html.escape(rec_status_txt)}</span>'
        '</div>'
        '<div class="rec-hero-desc" data-i18n="rec_desc">被动带外找回通道，仅在需要时投递路由摘要，绝不泄露任何密钥。</div>'
        '</div>'
        '</div>'
    )

    plugins = payload.get("optional_plugins") or {}
    ext_items: list[str] = []
    plugin_meta = (
        ("custom_domain", "signpost", "ext_domain", "自定义域名"),
        ("named_tunnel", "tunnel", "ext_tunnel", "命名隧道"),
        ("break_glass_email", "mail", "ext_email", "找回邮箱"),
    )
    for k, ico_name, i18n_key, label in plugin_meta:
        enabled = bool(plugins.get(k))
        cls = "ext-item is-on" if enabled else "ext-item"
        state_key = "ext_enabled" if enabled else "ext_ondemand"
        state_txt = "已启用" if enabled else "按需开启"
        ext_items.append(
            f'<div class="{cls}">'
            '<div class="ext-item-left">'
            f'{_ico_chip(ico_name, "green" if enabled else "slate", "sm")}'
            f'<span class="ext-item-name" data-i18n="{i18n_key}">{html.escape(label)}</span>'
            '</div>'
            f'<span class="pill {"pill-ok" if enabled else "pill-subtle"}" data-i18n="{state_key}">{state_txt}</span>'
            '</div>'
        )

    # Recent Issues Focal Banner
    last_err = str(payload.get("last_exception") or "").strip()
    is_err_clean = last_err in ("", "无", "None")
    if is_err_clean:
        exc_block = (
            '<div class="exc-hero is-clean">'
            f'<div class="exc-hero-art">{_hero_svg("issues_ok")}</div>'
            '<div class="exc-hero-body">'
            '<div class="exc-hero-kicker" data-i18n="exc_title">最近异常</div>'
            '<div class="exc-hero-title" data-i18n="exc_none">一切正常，暂无异常</div>'
            f'<div class="exc-hero-meta"><span data-i18n="exc_checked_at">最后检查</span> · <span class="mono">{html.escape(checked_at)}</span></div>'
            '</div>'
            '<span class="pill pill-ok" data-i18n="pill_ok">正常</span>'
            '</div>'
        )
    else:
        exc_block = (
            '<details class="exc-hero is-alert" open>'
            '<summary class="exc-hero-summary">'
            f'<div class="exc-hero-art">{_hero_svg("issues_alert")}</div>'
            '<div class="exc-hero-body">'
            '<div class="exc-hero-kicker" data-i18n="exc_title">最近异常</div>'
            '<div class="exc-hero-title" data-i18n="exc_detected">检测到待处理异常</div>'
            f'<div class="exc-hero-meta"><span data-i18n="exc_checked_at">最后检查</span> · <span class="mono">{html.escape(checked_at)}</span></div>'
            '</div>'
            '<div class="exc-hero-actions">'
            f'<button type="button" class="btn-primary btn-sm" onclick="event.preventDefault();retryStage(\'channels\', this)">{_svg_icon("refresh", "btn-ico-xs")}<span data-i18n="hot_recheck">重新检查</span></button>'
            '</div>'
            '</summary>'
            f'<div class="exc-body mono">{html.escape(last_err)}</div>'
            '</details>'
        )

    # Collapsed distribution & architecture footer
    dist = payload.get("distribution") or {}
    dist_app_id = str(dist.get("app_id") or app_id)
    carrier = dist.get("carrier") or {}
    carrier_kind = str(carrier.get("kind") or "source_tree")
    trust = dist.get("trust") or {}
    trust_status = str(trust.get("status") or "unsigned")
    manifest_count = int(dist.get("file_count") or 0)

    tray_hot_state_key = "tray_running_short" if tray_active else "tray_off_short"
    tray_hot_tone = "teal" if tray_active else "slate"
    tray_hot_badge_cls = "hot-badge is-on" if tray_active else "hot-badge"
    tray_hot_badge_txt = "运行中" if tray_active else "未开启"

    # Zero-secret static HTML context (real key is ONLY read on local click via loopback-only GET /api/intro)
    badge_ctx = {
        "heroState": hero_state_key,
        "serviceName": f"EdgeLite {ver_short}",
        "appId": app_id,
        "version": app_ver,
        "endpoint": endpoint_url,
        "endpointText": endpoint_text,
        "pid": pid,
        "port": port,
        "epoch": epoch,
        "seq": seq,
        "uptimeS": int(max(0, int(uptime_s))),
        "trayActive": tray_active,
        "presenceKind": presence_kind,
        "authMode": "bearer_or_recover_secret" if auth_val == "configured" else auth_val,
        "channels": badge_channels,
        "channelCount": len(raw_channels) + 1,
    }

    installed_lines = payload.get("lines") or {}
    config_upstream_url = str((payload.get("upstream_mcp_url") or ""))
    ssh_card_html = ""
    if "ssh_backup" in installed_lines:
        ssh_card_html = f"""
    <!-- 4.5 SSH BACKUP LINE (rendered only when ssh_backup.py is installed) -->
    <section class="card" id="sshBackupCard" aria-label="SSH 备用隧道">
      <div class="card-head">
        <div class="head-title-wrap">
          {_ico_chip("tunnel", "blue", "sm")}
          <h2 class="card-title" data-i18n="sec_ssh_backup">SSH 备用隧道</h2>
        </div>
        <span class="card-meta" data-i18n="sec_ssh_meta">白名单节点 · 钉死 host key · 短期独立令牌</span>
      </div>
      <div class="ssh-badges">
        <span class="pill pill-idle" id="sshStatePill" data-i18n="ssh_state_stopped">未启动</span>
        <span class="pill pill-warn" id="sshKhPill" data-i18n="ssh_kh_missing">known_hosts 未钉死</span>
        <span class="pill pill-subtle mono" id="sshTokPill" data-i18n="ssh_tok_none">令牌: 无活跃</span>
      </div>
      <div class="ssh-controls">
        <label class="card-meta" for="sshProviderSelect" data-i18n="ssh_provider_label">节点</label>
        <select class="ssh-select" id="sshProviderSelect">
          <option value="localhost.run">localhost.run</option>
          <option value="a.pinggy.io">a.pinggy.io</option>
          <option value="custom_vps">custom_vps</option>
        </select>
        <button type="button" class="btn-ghost btn-sm" id="sshPinBtn" data-i18n="btn_ssh_pin">固定 Host Key</button>
        <button type="button" class="btn-save-tonal" id="sshStartBtn" data-i18n="btn_ssh_start">启动隧道</button>
        <button type="button" class="btn-ghost btn-sm" id="sshStopBtn" data-i18n="btn_ssh_stop">停止</button>
        <button type="button" class="btn-ghost btn-sm" id="sshRevokeBtn" data-i18n="btn_ssh_revoke">撤销令牌</button>
      </div>
      <div class="ssh-extra-row" id="sshCustomVpsRow" hidden>
        <input type="text" class="ssh-input" id="vpsHost" placeholder="host (e.g. vps.example.com)">
        <input type="number" class="ssh-input ssh-input-sm" id="vpsPort" value="22" min="1" max="65535" placeholder="22">
        <input type="text" class="ssh-input" id="vpsUser" placeholder="user (e.g. tunnel)">
        <input type="number" class="ssh-input ssh-input-sm" id="vpsRemotePort" value="80" min="1" max="65535" placeholder="80">
        <input type="text" class="ssh-input" id="vpsIdentity" placeholder="identity file (optional)">
      </div>
      <div class="pin-preview" id="sshPinPreview" hidden>
        <div id="sshPinList" class="mono"></div>
        <div class="ssh-extra-row">
          <button type="button" class="btn-save-tonal btn-sm" id="sshPinConfirmBtn" data-i18n="btn_ssh_pin_confirm">确认固定</button>
          <button type="button" class="btn-ghost btn-sm" id="sshPinCancelBtn" data-i18n="btn_cancel">取消</button>
        </div>
      </div>
      <div class="url-out-row" id="sshUrlRow" hidden>
        <span class="card-meta" data-i18n="lbl_public_url">公网 URL</span>
        <span class="url-out-val mono" id="sshPublicUrl"></span>
        <button type="button" class="btn-ghost btn-sm" id="sshCopyUrlBtn" data-i18n="btn_copy">复制</button>
      </div>
      <div class="url-out-row" id="sshTokBox" hidden>
        <span class="card-meta" data-i18n="lbl_one_time_tok">一次性令牌</span>
        <span class="url-out-val mono" id="sshTokValue"></span>
        <button type="button" class="btn-ghost btn-sm" id="sshTokRevealBtn" data-i18n="btn_reveal">显示</button>
        <button type="button" class="btn-ghost btn-sm" id="sshTokCopyBtn" data-i18n="btn_copy">复制</button>
      </div>
      <div class="ssh-feedback" id="sshFeedback"></div>
    </section>
    <section class="card" id="upstreamCard" aria-label="Upstream MCP">
      <div class="card-head">
        <div class="head-title-wrap">
          {_ico_chip("signpost", "blue", "sm")}
          <h2 class="card-title" data-i18n="sec_upstream">上游 MCP 服务</h2>
        </div>
        <span class="pill pill-idle" id="upstreamPill" data-i18n="up_unconfigured">未配置</span>
      </div>
      <div class="ssh-extra-row">
        <input type="text" class="ssh-input mono" id="upstreamUrlInput" placeholder="http://127.0.0.1:18765" value="{html.escape(config_upstream_url)}">
        <button type="button" class="btn-save-tonal btn-sm" id="upstreamSaveBtn" data-i18n="btn_save">保存</button>
        <button type="button" class="btn-ghost btn-sm" id="upstreamProbeBtn" data-i18n="btn_probe">测试连通</button>
      </div>
      <div class="ssh-feedback" id="upstreamFeedback"></div>
    </section>"""

    extra_line_cards: list[str] = []
    for lname in ("cloudflared", "ngrok"):
        if lname not in installed_lines:
            continue
        lst = installed_lines[lname] or {}
        running = bool(lst.get("running"))
        pill_cls = "pill-ok" if running else "pill-idle"
        pill_i18n = "ssh_state_running" if running else "ssh_state_stopped"
        pill_txt = "运行中" if running else "未启动"
        extra_line_cards.append(f"""
    <section class="card" id="lineCard_{lname}" aria-label="{lname}">
      <div class="card-head">
        <div class="head-title-wrap">
          {_ico_chip("tunnel", "blue", "sm")}
          <h2 class="card-title">{lname}</h2>
        </div>
        <span class="pill {pill_cls}" id="lineState_{lname}" data-i18n="{pill_i18n}">{pill_txt}</span>
      </div>
      <div class="ssh-controls">
        <button type="button" class="btn-save-tonal" onclick="window.lineAction('{lname}', 'start', this)" data-i18n="btn_ssh_start">启动隧道</button>
        <button type="button" class="btn-ghost btn-sm" onclick="window.lineAction('{lname}', 'stop', this)" data-i18n="btn_ssh_stop">停止</button>
      </div>
      <div class="url-out-row" id="lineUrlRow_{lname}" hidden>
        <span class="card-meta" data-i18n="lbl_public_url">公网 URL</span>
        <span class="url-out-val mono" id="lineUrl_{lname}"></span>
        <button type="button" class="btn-ghost btn-sm" onclick="window.copyTextEl('lineUrl_{lname}', this)" data-i18n="btn_copy">复制</button>
      </div>
      <div class="ssh-feedback" id="lineFeedback_{lname}"></div>
    </section>""")

    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="{theme_color}">
<link rel="icon" type="image/svg+xml" href="/favicon.svg?v={ICON_VER}">
<link rel="icon" type="image/png" sizes="256x256" href="/icon.png?v={ICON_VER}">
<link rel="apple-touch-icon" href="/icon.png?v={ICON_VER}">
<link rel="manifest" href="/manifest.json?v={ICON_VER}">
<title>EdgeLite {html.escape(ver_short)}</title>
<script>
  (function () {{
    try {{
      var ALLOWED = ['white', 'warm', 'glass'];
      var saved = localStorage.getItem('edgelite_skin');
      if (ALLOWED.indexOf(saved) === -1) {{
        var legacy = localStorage.getItem('edgelite_theme');
        if (ALLOWED.indexOf(legacy) !== -1) {{
          saved = legacy;
          localStorage.setItem('edgelite_skin', legacy);
        }} else {{
          saved = 'white';
        }}
      }}
      document.documentElement.setAttribute('data-skin', saved);
      var lang = localStorage.getItem('edgelite_lang');
      if (lang === 'en' || lang === 'ja' || lang === 'zh-CN') {{
        document.documentElement.setAttribute('lang', lang);
      }}
    }} catch (e) {{}}
  }})();
</script>
<style>
  :root,
  :root[data-skin="white"] {{
    color-scheme: light;
    --md-sys-color-canvas: #F8FAFC;
    --wallpaper-bg:
      radial-gradient(960px 540px at 12% -8%, rgba(211, 227, 253, 0.42), transparent 62%),
      radial-gradient(840px 520px at 92% 6%, rgba(216, 243, 225, 0.34), transparent 60%),
      radial-gradient(720px 480px at 52% 108%, rgba(236, 227, 254, 0.28), transparent 65%),
      #F8FAFC;
    --wallpaper-size: auto;
    --md-sys-color-surface: #FFFFFF;
    --md-sys-color-surface-tonal: #EEF2F7;
    --md-sys-color-surface-hover: #E3E9F2;
    --md-sys-color-on-surface: #1F2328;
    --md-sys-color-on-surface-variant: #5A6577;
    --md-sys-color-outline-subtle: rgba(15, 23, 42, 0.08);
    --md-sys-color-outline-hairline: rgba(15, 23, 42, 0.06);
    --md-sys-color-primary: #0B57D0;
    --md-sys-color-primary-hover: #0842A0;
    --md-sys-color-on-primary: #FFFFFF;
    --md-sys-color-primary-container: #D3E3FD;
    --md-sys-color-on-primary-container: #041E49;
    --md-sys-color-primary-glow: rgba(11, 87, 208, 0.22);
    --md-sys-color-success: #146C2E;
    --md-sys-color-success-container: #E6F4EA;
    --md-sys-color-warning: #8F4B00;
    --md-sys-color-warning-container: #FEF0DB;
    --md-sys-color-error: #B3261E;
    --md-sys-color-error-container: #FCE8E6;
    /* Floating Chrome & Light Liquid Glass Polish (White Paper) */
    --topbar-glass-bg: rgba(248, 250, 252, 0.72);
    --topbar-glass-bg-scrolled: rgba(255, 255, 255, 0.80);
    --topbar-glass-border: rgba(15, 23, 42, 0.07);
    --topbar-glass-shadow: 0 6px 20px rgba(15, 23, 42, 0.05), inset 0 1px 0 rgba(255, 255, 255, 0.85);
    --chrome-pill-bg: rgba(255, 255, 255, 0.86);
    --chrome-pill-border: rgba(15, 23, 42, 0.08);
    --chrome-pill-highlight: inset 0 1px 0 rgba(255, 255, 255, 0.90);
    --chrome-blur: blur(12px) saturate(135%);
    --card-bg: #FFFFFF;
    --card-inner-bg: #FFFFFF;
    --card-blur: none;
    --card-rim: none;
    --cta-bg: var(--md-sys-color-primary);
    --cta-rim: inset 0 1px 0 rgba(255, 255, 255, 0.28);
    /* Icon & Artwork Tokens (White Paper) */
    --ico-blue-bg: #DCEAFF; --ico-blue-fg: #0B57D0;
    --ico-green-bg: #D8F3E1; --ico-green-fg: #146C2E;
    --ico-amber-bg: #FDEBC8; --ico-amber-fg: #9A5400;
    --ico-purple-bg: #ECE3FE; --ico-purple-fg: #673AB7;
    --ico-teal-bg: #D4F1F0; --ico-teal-fg: #006B6B;
    --ico-coral-bg: #FDE0DC; --ico-coral-fg: #B3261E;
    --ico-slate-bg: #E6EBF2; --ico-slate-fg: #546070;
    --art-surface: #FFFFFF;
    --art-green-halo: rgba(20, 108, 46, 0.08);
    --art-green-soft: #DDF5E5;
    --art-green-ring: rgba(20, 108, 46, 0.28);
    --art-green-stroke: #146C2E;
    --art-blue-halo: rgba(11, 87, 208, 0.08);
    --art-blue-soft: #E0ECFF;
    --art-blue-stroke: #0B57D0;
    --art-purple-halo: rgba(103, 58, 183, 0.09);
    --art-purple-soft: #EFE7FE;
    --art-purple-ring: rgba(103, 58, 183, 0.34);
    --art-purple-stroke: #673AB7;
    --art-amber-halo: rgba(154, 84, 0, 0.09);
    --art-amber-soft: #FEF0D2;
    --art-amber-stroke: #9A5400;
    --art-coral-stroke: #B3261E;
    /* Hero Elevation & Gradients */
    --hot-surface: linear-gradient(155deg, rgba(244, 248, 255, 0.96) 0%, #FFFFFF 55%, rgba(242, 250, 244, 0.96) 100%);
    --hot-border: rgba(11, 87, 208, 0.14);
    --ch-hero-bg: linear-gradient(135deg, #F6F8FF 0%, #F3FAF6 100%);
    --sum-hero-bg: linear-gradient(135deg, #F2F7FF 0%, #F8FAFC 100%);
    --rec-hero-bg: linear-gradient(135deg, #FFF9EE 0%, #FFFFFF 100%);
    --exc-clean-bg: linear-gradient(135deg, #F3FBF5 0%, #FFFFFF 100%);
    --exc-alert-bg: linear-gradient(135deg, #FFF7EC 0%, #FFF2F0 100%);
    --editor-bg: #F8FAFC;
    --md-sys-elevation-1: 0 2px 8px rgba(15, 23, 42, 0.04);
    --md-sys-elevation-hot: 0 10px 30px rgba(11, 87, 208, 0.07), 0 1px 3px rgba(15, 23, 42, 0.04);
    --meter-track-bg: rgba(15, 23, 42, 0.08);
    --md-sys-shape-corner-lg: 22px;
    --md-sys-shape-corner-md: 16px;
    --md-sys-shape-corner-sm: 12px;
    --md-sys-shape-corner-full: 9999px;
  }}

  :root[data-skin="warm"] {{
    color-scheme: light;
    --md-sys-color-canvas: #FBF2DF;
    --wallpaper-bg:
      radial-gradient(920px 540px at 8% -6%, rgba(255, 250, 234, 0.85), transparent 60%),
      radial-gradient(780px 480px at 94% 12%, rgba(244, 217, 170, 0.42), transparent 62%),
      radial-gradient(640px 420px at 45% 96%, rgba(235, 209, 165, 0.34), transparent 64%),
      radial-gradient(rgba(120, 82, 32, 0.032) 1px, transparent 1px),
      linear-gradient(165deg, #FBF2DF 0%, #F4E5C6 100%);
    --wallpaper-size: auto, auto, auto, 18px 18px, auto;
    --md-sys-color-surface: #FFFDF6;
    --md-sys-color-surface-tonal: #F5EBD6;
    --md-sys-color-surface-hover: #EDE0C6;
    --md-sys-color-on-surface: #3B2E20;
    --md-sys-color-on-surface-variant: #73604A;
    --md-sys-color-outline-subtle: rgba(120, 82, 32, 0.12);
    --md-sys-color-outline-hairline: rgba(120, 82, 32, 0.10);
    --md-sys-color-primary: #9A5A1A;
    --md-sys-color-primary-hover: #7D4612;
    --md-sys-color-on-primary: #FFFDF6;
    --md-sys-color-primary-container: #F6E0BF;
    --md-sys-color-on-primary-container: #4E2C0A;
    --md-sys-color-primary-glow: rgba(154, 90, 26, 0.24);
    --md-sys-color-success: #2A6E3B;
    --md-sys-color-success-container: #E5F1E3;
    --md-sys-color-warning: #8C4E00;
    --md-sys-color-warning-container: #FBEBD0;
    --md-sys-color-error: #A63223;
    --md-sys-color-error-container: #FBE7E1;
    /* Floating Chrome & Light Liquid Glass Polish (Warm Parchment) */
    --topbar-glass-bg: rgba(251, 242, 223, 0.72);
    --topbar-glass-bg-scrolled: rgba(255, 252, 243, 0.82);
    --topbar-glass-border: rgba(120, 82, 32, 0.12);
    --topbar-glass-shadow: 0 6px 20px rgba(96, 66, 26, 0.08), inset 0 1px 0 rgba(255, 253, 244, 0.90);
    --chrome-pill-bg: rgba(255, 252, 243, 0.84);
    --chrome-pill-border: rgba(120, 82, 32, 0.13);
    --chrome-pill-highlight: inset 0 1px 0 rgba(255, 255, 248, 0.92);
    --chrome-blur: blur(12px) saturate(128%);
    --card-bg: #FFFDF6;
    --card-inner-bg: #FFFDF6;
    --card-blur: none;
    --card-rim: none;
    --cta-bg: var(--md-sys-color-primary);
    --cta-rim: inset 0 1px 0 rgba(255, 246, 224, 0.34);
    /* Icon & Artwork Tokens (Warm Parchment — zero black) */
    --ico-blue-bg: #EFE3CE; --ico-blue-fg: #8B541B;
    --ico-green-bg: #E2EFE0; --ico-green-fg: #2A6E3B;
    --ico-amber-bg: #F9E5BE; --ico-amber-fg: #9A5A1A;
    --ico-purple-bg: #EFE4D6; --ico-purple-fg: #7D5333;
    --ico-teal-bg: #E0ECE4; --ico-teal-fg: #2E6454;
    --ico-coral-bg: #F9E0D8; --ico-coral-fg: #A63223;
    --ico-slate-bg: #EFE5D3; --ico-slate-fg: #6E5A45;
    --art-surface: #FFFDF6;
    --art-green-halo: rgba(42, 110, 59, 0.08);
    --art-green-soft: #E2EFE0;
    --art-green-ring: rgba(42, 110, 59, 0.28);
    --art-green-stroke: #2A6E3B;
    --art-blue-halo: rgba(154, 90, 26, 0.08);
    --art-blue-soft: #F6E5C9;
    --art-blue-stroke: #9A5A1A;
    --art-purple-halo: rgba(125, 83, 51, 0.09);
    --art-purple-soft: #F2E4D1;
    --art-purple-ring: rgba(125, 83, 51, 0.30);
    --art-purple-stroke: #7D5333;
    --art-amber-halo: rgba(154, 90, 26, 0.10);
    --art-amber-soft: #F9E5BE;
    --art-amber-stroke: #9A5A1A;
    --art-coral-stroke: #A63223;
    /* Hero Elevation & Gradients (Warm) */
    --hot-surface: linear-gradient(155deg, rgba(255, 252, 240, 0.98) 0%, #FFFDF6 55%, rgba(250, 241, 220, 0.96) 100%);
    --hot-border: rgba(154, 90, 26, 0.22);
    --ch-hero-bg: linear-gradient(135deg, #FAF3E3 0%, #F2F4EA 100%);
    --sum-hero-bg: linear-gradient(135deg, #FAF1DF 0%, #FFFDF6 100%);
    --rec-hero-bg: linear-gradient(135deg, #FCF0D6 0%, #FFFDF6 100%);
    --exc-clean-bg: linear-gradient(135deg, #EFF5EA 0%, #FFFDF6 100%);
    --exc-alert-bg: linear-gradient(135deg, #FBF0DF 0%, #FBE7E1 100%);
    --editor-bg: #FAF2E1;
    --md-sys-elevation-1: 0 2px 8px rgba(96, 66, 26, 0.06);
    --md-sys-elevation-hot: 0 10px 30px rgba(120, 82, 32, 0.10), 0 1px 3px rgba(96, 66, 26, 0.05);
    --meter-track-bg: rgba(120, 82, 32, 0.12);
  }}

  :root[data-skin="glass"] {{
    color-scheme: light;
    --md-sys-color-canvas: #F2F7FF;
    /* Luminous bright pastel mesh — zero dark mode! */
    --wallpaper-bg:
      radial-gradient(960px 560px at 8% -4%, #E2F2FF 0%, rgba(226, 242, 255, 0.62) 45%, transparent 72%),
      radial-gradient(880px 540px at 94% 8%, #EEF0FF 0%, rgba(238, 240, 255, 0.58) 46%, transparent 72%),
      radial-gradient(780px 500px at 82% 94%, #FFF1E8 0%, rgba(255, 241, 232, 0.55) 48%, transparent 72%),
      radial-gradient(820px 520px at 14% 90%, #E7FAF3 0%, rgba(231, 250, 243, 0.56) 46%, transparent 72%),
      linear-gradient(155deg, #F4F9FF 0%, #F7F5FF 48%, #F4FCF9 100%);
    --wallpaper-size: auto;
    --md-sys-color-surface: rgba(255, 255, 255, 0.82);
    --md-sys-color-surface-tonal: rgba(240, 246, 255, 0.72);
    --md-sys-color-surface-hover: rgba(226, 238, 255, 0.84);
    --md-sys-color-on-surface: #1A2332;
    --md-sys-color-on-surface-variant: #4B5B73;
    --md-sys-color-outline-subtle: rgba(255, 255, 255, 0.72);
    --md-sys-color-outline-hairline: rgba(30, 58, 95, 0.08);
    --md-sys-color-primary: #0066CC;
    --md-sys-color-primary-hover: #0051A8;
    --md-sys-color-on-primary: #FFFFFF;
    --md-sys-color-primary-container: rgba(212, 233, 255, 0.88);
    --md-sys-color-on-primary-container: #003366;
    --md-sys-color-primary-glow: rgba(0, 102, 204, 0.24);
    --md-sys-color-success: #0F6E32;
    --md-sys-color-success-container: rgba(222, 246, 232, 0.88);
    --md-sys-color-warning: #924D00;
    --md-sys-color-warning-container: rgba(254, 240, 214, 0.90);
    --md-sys-color-error: #B42318;
    --md-sys-color-error-container: rgba(253, 231, 229, 0.90);
    /* Apple HIG Liquid Glass Chrome Tokens (ONLY on floating chrome & pill controls) */
    --topbar-glass-bg: linear-gradient(180deg, rgba(255, 255, 255, 0.72) 0%, rgba(255, 255, 255, 0.50) 100%);
    --topbar-glass-bg-scrolled: linear-gradient(180deg, rgba(255, 255, 255, 0.82) 0%, rgba(246, 250, 255, 0.62) 100%);
    --topbar-glass-border: rgba(255, 255, 255, 0.65);
    --topbar-glass-shadow: 0 10px 28px rgba(31, 61, 107, 0.08), 0 1px 3px rgba(31, 61, 107, 0.05), inset 0 1px 0 rgba(255, 255, 255, 0.85);
    --chrome-pill-bg: linear-gradient(180deg, rgba(255, 255, 255, 0.76) 0%, rgba(246, 250, 255, 0.56) 100%);
    --chrome-pill-border: rgba(255, 255, 255, 0.65);
    --chrome-pill-highlight: inset 0 1px 0 rgba(255, 255, 255, 0.85), inset 0 -1px 0 rgba(31, 61, 107, 0.05);
    --chrome-blur: blur(18px) saturate(165%);
    /* Content Cards stay milky high-opacity frosted (NO nested glass-on-glass) */
    --card-bg: rgba(255, 255, 255, 0.82);
    --card-inner-bg: rgba(255, 255, 255, 0.90);
    --card-blur: none;
    --card-rim: inset 0 1px 0 rgba(255, 255, 255, 0.88);
    --cta-bg: linear-gradient(180deg, #1E82F0 0%, #0066CC 100%);
    --cta-rim: inset 0 1px 0 rgba(255, 255, 255, 0.52), 0 4px 16px rgba(0, 102, 204, 0.28);
    /* Icon & Artwork Tokens (Liquid Glass) */
    --ico-blue-bg: #DCEBFF; --ico-blue-fg: #0066CC;
    --ico-green-bg: #D5F3E2; --ico-green-fg: #0F6E32;
    --ico-amber-bg: #FDEBC8; --ico-amber-fg: #9A5400;
    --ico-purple-bg: #EAE4FF; --ico-purple-fg: #5B3CC4;
    --ico-teal-bg: #D2F1EF; --ico-teal-fg: #006B6B;
    --ico-coral-bg: #FDE0DC; --ico-coral-fg: #B42318;
    --ico-slate-bg: #E6EDF6; --ico-slate-fg: #4B5B73;
    --art-surface: #FFFFFF;
    --art-green-halo: rgba(15, 110, 50, 0.08);
    --art-green-soft: #DCF5E6;
    --art-green-ring: rgba(15, 110, 50, 0.26);
    --art-green-stroke: #0F6E32;
    --art-blue-halo: rgba(0, 102, 204, 0.08);
    --art-blue-soft: #E0EEFF;
    --art-blue-stroke: #0066CC;
    --art-purple-halo: rgba(91, 60, 196, 0.09);
    --art-purple-soft: #ECE7FF;
    --art-purple-ring: rgba(91, 60, 196, 0.30);
    --art-purple-stroke: #5B3CC4;
    --art-amber-halo: rgba(154, 84, 0, 0.09);
    --art-amber-soft: #FEF0D2;
    --art-amber-stroke: #9A5400;
    --art-coral-stroke: #B42318;
    /* Milky Frosted Hero Surfaces (High Contrast > 4.5:1) */
    --hot-surface: linear-gradient(155deg, rgba(255, 255, 255, 0.88) 0%, rgba(255, 255, 255, 0.82) 55%, rgba(242, 251, 248, 0.86) 100%);
    --hot-border: rgba(255, 255, 255, 0.80);
    --ch-hero-bg: linear-gradient(135deg, rgba(242, 248, 255, 0.92) 0%, rgba(239, 250, 246, 0.92) 100%);
    --sum-hero-bg: linear-gradient(135deg, rgba(241, 247, 255, 0.92) 0%, rgba(247, 246, 255, 0.92) 100%);
    --rec-hero-bg: linear-gradient(135deg, rgba(255, 248, 238, 0.92) 0%, rgba(255, 255, 255, 0.92) 100%);
    --exc-clean-bg: linear-gradient(135deg, rgba(239, 251, 244, 0.90) 0%, rgba(255, 255, 255, 0.86) 100%);
    --exc-alert-bg: linear-gradient(135deg, rgba(255, 246, 236, 0.92) 0%, rgba(255, 241, 240, 0.92) 100%);
    /* Skill Doc textarea stays clean solid-white readable */
    --editor-bg: #FFFFFF;
    --md-sys-elevation-1: 0 6px 20px rgba(31, 61, 107, 0.06), 0 1px 2px rgba(31, 61, 107, 0.04);
    --md-sys-elevation-hot: 0 14px 36px rgba(31, 61, 107, 0.09), 0 1px 3px rgba(31, 61, 107, 0.05);
    --meter-track-bg: rgba(30, 58, 95, 0.10);
  }}

  *, *::before, *::after {{ box-sizing: border-box; }}
  html, body {{ min-height: 100%; margin: 0; padding: 0; }}
  body {{
    font-family: 'Google Sans Text', 'Segoe UI Variable Text', 'Segoe UI', 'Microsoft YaHei UI', 'Hiragino Sans', 'Yu Gothic UI', system-ui, -apple-system, sans-serif;
    font-size: 13.5px;
    line-height: 1.5;
    color: var(--md-sys-color-on-surface);
    background: var(--wallpaper-bg);
    background-size: var(--wallpaper-size);
    background-attachment: fixed;
    -webkit-font-smoothing: antialiased;
    overflow-x: hidden;
    transition: background-color 220ms ease, color 180ms ease;
  }}
  .mono {{
    font-family: 'Cascadia Code', 'JetBrains Mono', ui-monospace, SFMono-Regular, Consolas, monospace;
    font-variant-numeric: tabular-nums;
  }}
  .app {{
    width: 100%;
    max-width: 960px;
    margin: 0 auto;
    padding: 0 24px 28px;
    display: flex;
    flex-direction: column;
    gap: 16px;
    min-height: 100vh;
  }}

  /* Shared Icon Chips */
  .ico-chip {{
    width: 32px; height: 32px; border-radius: 10px;
    display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }}
  .ico-chip .ico-svg {{ width: 18px; height: 18px; display: block; }}
  .ico-chip.is-sm {{ width: 28px; height: 28px; border-radius: 9px; }}
  .ico-chip.is-sm .ico-svg {{ width: 15px; height: 15px; }}
  .tone-blue {{ background: var(--ico-blue-bg); color: var(--ico-blue-fg); }}
  .tone-green {{ background: var(--ico-green-bg); color: var(--ico-green-fg); }}
  .tone-amber {{ background: var(--ico-amber-bg); color: var(--ico-amber-fg); }}
  .tone-purple {{ background: var(--ico-purple-bg); color: var(--ico-purple-fg); }}
  .tone-teal {{ background: var(--ico-teal-bg); color: var(--ico-teal-fg); }}
  .tone-coral {{ background: var(--ico-coral-bg); color: var(--ico-coral-fg); }}
  .tone-slate {{ background: var(--ico-slate-bg); color: var(--ico-slate-fg); }}

  .btn-ico-xs {{ width: 14px; height: 14px; flex-shrink: 0; }}
  .btn-ico-md {{ width: 18px; height: 18px; flex-shrink: 0; }}
  .icon-sm {{ width: 17px; height: 17px; flex-shrink: 0; }}
  .hero-art {{ width: 100%; height: 100%; display: block; object-fit: contain; }}

  /* Floating Sticky Topbar (Light Liquid Glass polish harmonized across all 3 skins) */
  .topbar {{
    position: sticky; top: 10px; z-index: 35;
    min-height: 54px; display: flex; align-items: center; justify-content: space-between;
    gap: 12px; padding: 8px 14px; margin: 10px 0 2px;
    border-radius: 9999px;
    background: var(--topbar-glass-bg);
    border: 1px solid var(--topbar-glass-border);
    box-shadow: var(--topbar-glass-shadow);
    -webkit-backdrop-filter: var(--chrome-blur);
    backdrop-filter: var(--chrome-blur);
    transition: background 180ms ease, box-shadow 180ms ease, border-color 180ms ease;
  }}
  .topbar.is-scrolled {{
    background: var(--topbar-glass-bg-scrolled);
  }}
  :root[data-skin="glass"] .topbar::before {{
    content: ""; position: absolute; inset: 0; border-radius: inherit; pointer-events: none;
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.55) 0%, rgba(255, 255, 255, 0.06) 52%, transparent 100%);
    filter: url(#lg-edge-sheen);
    opacity: 0.55;
  }}
  .topbar > * {{ position: relative; z-index: 1; }}
  .brand {{ display: flex; align-items: center; gap: 10px; min-width: 0; }}
  .brand-mark {{ width: 30px; height: 30px; border-radius: 8px; object-fit: cover; flex-shrink: 0; display: block; }}
  .brand-name {{ font-size: 16.5px; font-weight: 700; letter-spacing: -0.015em; }}
  .ver-pill {{
    font-size: 11px; font-weight: 600; color: var(--md-sys-color-on-surface-variant);
    background: var(--md-sys-color-surface-tonal); padding: 2px 8px; border-radius: 9999px;
  }}
  .topbar-actions {{ display: flex; align-items: center; gap: 8px; flex-shrink: 0; }}
  .status-chip {{
    display: inline-flex; align-items: center; gap: 6px; height: 32px; padding: 0 12px;
    border-radius: 9999px; font-size: 12px; font-weight: 600; white-space: nowrap;
  }}
  .status-chip .live-dot {{ width: 7px; height: 7px; border-radius: 50%; background: currentColor; }}
  .status-chip.is-ok {{ color: var(--md-sys-color-success); background: var(--md-sys-color-success-container); }}
  .status-chip.is-ok .live-dot {{ animation: pulse-dot 2s ease-in-out infinite; }}
  .status-chip.is-warn {{ color: var(--md-sys-color-warning); background: var(--md-sys-color-warning-container); }}
  .status-chip.is-error {{ color: var(--md-sys-color-error); background: var(--md-sys-color-error-container); }}
  @keyframes pulse-dot {{
    0%, 100% {{ transform: scale(1); opacity: 1; }}
    50% {{ transform: scale(1.35); opacity: 0.55; }}
  }}
  @keyframes shimmer {{
    0% {{ background-position: -160% 0; }}
    100% {{ background-position: 220% 0; }}
  }}

  /* Buttons */
  button {{
    font-family: inherit; cursor: pointer; border: none; outline: none;
    transition: background-color 140ms ease, color 140ms ease, transform 90ms ease, border-color 140ms ease, box-shadow 140ms ease;
  }}
  button:focus-visible {{ box-shadow: 0 0 0 2px var(--md-sys-color-primary); }}
  button:active {{ transform: scale(0.975); }}
  .btn-primary {{
    height: 44px; padding: 0 20px; border-radius: 9999px;
    background: var(--cta-bg); color: var(--md-sys-color-on-primary);
    font-size: 13.5px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center;
    gap: 8px; white-space: nowrap;
    box-shadow: var(--cta-rim), 0 4px 14px var(--md-sys-color-primary-glow);
  }}
  .btn-primary:hover {{ background: var(--md-sys-color-primary-hover); transform: translateY(-1px); }}
  .btn-primary.is-copied {{
    background: var(--md-sys-color-success) !important;
    color: #FFFFFF !important;
    box-shadow: 0 4px 14px rgba(20, 108, 46, 0.28);
  }}
  .btn-primary.btn-sm {{ height: 34px; padding: 0 14px; font-size: 12.5px; }}
  .btn-icon {{
    width: 34px; height: 34px; border-radius: 9999px;
    background: var(--chrome-pill-bg); border: 1px solid var(--chrome-pill-border);
    color: var(--md-sys-color-on-surface-variant); display: inline-flex; align-items: center; justify-content: center;
    box-shadow: var(--chrome-pill-highlight), var(--md-sys-elevation-1);
    -webkit-backdrop-filter: var(--chrome-blur);
    backdrop-filter: var(--chrome-blur);
  }}
  .btn-icon:hover {{ background: var(--md-sys-color-surface-tonal); color: var(--md-sys-color-on-surface); }}
  .btn-tonal {{
    height: 32px; padding: 0 12px; border-radius: 9999px;
    background: var(--chrome-pill-bg); border: 1px solid var(--chrome-pill-border);
    color: var(--md-sys-color-on-surface);
    font-size: 12px; font-weight: 600; display: inline-flex; align-items: center; gap: 6px; white-space: nowrap;
    box-shadow: var(--chrome-pill-highlight), 0 1px 4px rgba(15, 23, 42, 0.04);
    -webkit-backdrop-filter: var(--chrome-blur);
    backdrop-filter: var(--chrome-blur);
  }}
  .btn-tonal:hover {{ background: var(--md-sys-color-surface-hover); }}
  .btn-ghost {{
    height: 26px; padding: 0 8px; border-radius: 9999px; background: transparent;
    color: var(--md-sys-color-primary); font-size: 12px; font-weight: 600;
    display: inline-flex; align-items: center; gap: 4px; white-space: nowrap;
  }}
  .btn-ghost:hover {{ background: var(--md-sys-color-surface-tonal); }}
  .btn-xs {{ height: 26px; padding: 0 10px; font-size: 11.5px; }}

  /* Language Dropdown */
  .lang-wrap {{ position: relative; }}
  .lang-btn {{
    height: 34px; padding: 0 11px; border-radius: 9999px;
    background: var(--chrome-pill-bg); border: 1px solid var(--chrome-pill-border);
    color: var(--md-sys-color-on-surface); font-size: 12.5px; font-weight: 600;
    display: inline-flex; align-items: center; gap: 6px; white-space: nowrap;
    box-shadow: var(--chrome-pill-highlight), var(--md-sys-elevation-1);
    -webkit-backdrop-filter: var(--chrome-blur);
    backdrop-filter: var(--chrome-blur);
  }}
  .lang-btn:hover {{ background: var(--md-sys-color-surface-tonal); }}
  .lang-btn .lang-ico {{ width: 15px; height: 15px; color: var(--ico-purple-fg); }}
  .lang-menu {{
    position: absolute; top: calc(100% + 6px); right: 0; min-width: 128px;
    background: var(--md-sys-color-surface); border: 1px solid var(--md-sys-color-outline-subtle);
    border-radius: 14px; padding: 5px; box-shadow: 0 12px 28px rgba(0, 0, 0, 0.16);
    z-index: 40; display: none; flex-direction: column; gap: 2px;
  }}
  .lang-menu.is-open {{ display: flex; }}
  .lang-opt {{
    width: 100%; text-align: left; padding: 7px 10px; border-radius: 9px; background: transparent;
    color: var(--md-sys-color-on-surface); font-size: 12.5px; font-weight: 500;
    display: flex; align-items: center; justify-content: space-between;
  }}
  .lang-opt:hover {{ background: var(--md-sys-color-surface-tonal); }}
  .lang-opt.is-active {{ background: var(--ico-blue-bg); color: var(--ico-blue-fg); font-weight: 600; }}

  /* Declarative Skin Switcher Pill (白纸 / 暖黄 / 液态玻璃 — Zero Black) */
  .skin-switch {{
    position: relative;
    display: inline-flex; align-items: center; gap: 2px; padding: 3px;
    border-radius: 9999px; background: var(--chrome-pill-bg);
    border: 1px solid var(--chrome-pill-border);
    box-shadow: var(--chrome-pill-highlight), var(--md-sys-elevation-1);
    -webkit-backdrop-filter: var(--chrome-blur);
    backdrop-filter: var(--chrome-blur);
  }}
  :root[data-skin="glass"] .skin-switch::before {{
    content: ""; position: absolute; inset: 0; border-radius: inherit; pointer-events: none;
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.58) 0%, transparent 60%);
    filter: url(#lg-edge-sheen);
    opacity: 0.45;
  }}
  .skin-opt {{
    position: relative; z-index: 1;
    height: 26px; padding: 0 10px; border-radius: 9999px; background: transparent;
    color: var(--md-sys-color-on-surface-variant); font-size: 11.5px; font-weight: 600;
    display: inline-flex; align-items: center; gap: 5px; white-space: nowrap;
  }}
  .skin-opt:hover {{ color: var(--md-sys-color-on-surface); }}
  .skin-opt.is-active {{
    background: #FFFFFF;
    color: var(--md-sys-color-primary);
    box-shadow: 0 1px 4px rgba(15, 23, 42, 0.10), inset 0 1px 0 rgba(255, 255, 255, 0.95);
  }}
  .skin-swatch {{
    width: 10px; height: 10px; border-radius: 50%; border: 1px solid rgba(15, 23, 42, 0.14);
    flex-shrink: 0;
  }}
  .skin-swatch.is-white {{ background: #FFFFFF; }}
  .skin-swatch.is-warm {{ background: linear-gradient(135deg, #FBF2DF 0%, #E9CFA0 100%); border-color: rgba(120, 82, 32, 0.28); }}
  .skin-swatch.is-glass {{
    background: linear-gradient(135deg, #CDEAFF 0%, #E4E6FF 48%, #FFE6D8 78%, #CCF5E8 100%);
    border-color: rgba(0, 102, 204, 0.30);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.9);
  }}

  /* Skill Document Editor Card */
  .skill-card {{ gap: 10px; }}
  .skill-actions {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .skill-link {{
    font-size: 12px; font-weight: 600; color: var(--md-sys-color-primary);
    text-decoration: none; display: inline-flex; align-items: center; gap: 4px;
    padding: 4px 10px; border-radius: 9999px; background: var(--chrome-pill-bg);
    border: 1px solid var(--chrome-pill-border);
    box-shadow: var(--chrome-pill-highlight);
    transition: background-color 140ms ease;
  }}
  .skill-link:hover {{ background: var(--md-sys-color-surface-hover); }}
  .skill-editor {{
    width: 100%; min-height: 196px; resize: vertical;
    padding: 13px 15px; border-radius: 14px;
    border: 1px solid var(--md-sys-color-outline-subtle);
    background: var(--editor-bg); color: var(--md-sys-color-on-surface);
    font-family: 'Cascadia Code', 'JetBrains Mono', ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 12.2px; line-height: 1.62; outline: none;
    transition: border-color 140ms ease, box-shadow 140ms ease, background-color 200ms ease;
  }}
  .skill-editor:focus {{
    border-color: var(--md-sys-color-primary);
    box-shadow: 0 0 0 2px var(--md-sys-color-primary-glow);
  }}
  .skill-footer {{
    display: flex; align-items: center; justify-content: space-between;
    gap: 10px; flex-wrap: wrap;
  }}
  .skill-meta {{ font-size: 11.5px; color: var(--md-sys-color-on-surface-variant); }}
  .skill-btns {{ display: flex; align-items: center; gap: 8px; }}
  .btn-save-tonal {{
    height: 34px; padding: 0 15px; border-radius: 9999px;
    background: var(--md-sys-color-primary-container);
    color: var(--md-sys-color-on-primary-container);
    font-size: 12.5px; font-weight: 700;
    display: inline-flex; align-items: center; gap: 6px; white-space: nowrap;
  }}
  .btn-save-tonal:hover {{ filter: brightness(0.96); }}
  .btn-save-tonal.is-saved {{
    background: var(--md-sys-color-success) !important;
    color: #FFFFFF !important;
  }}

  /* Shared Meters & Bars */
  .meter-track {{
    flex: 1; height: 8px; border-radius: 9999px;
    background: var(--meter-track-bg); overflow: hidden; min-width: 60px;
  }}
  .meter-fill {{
    height: 100%; border-radius: 9999px; transition: width 240ms ease;
  }}
  .meter-fill.is-ok {{
    background: linear-gradient(90deg, var(--md-sys-color-success) 0%, #34A853 55%, var(--md-sys-color-success) 100%);
    background-size: 220% 100%;
    animation: shimmer 3.6s linear infinite;
  }}
  .meter-fill.is-warn {{ background: var(--md-sys-color-warning); }}
  .meter-fill.is-err {{ background: var(--md-sys-color-error); }}

  /* CARD 1: Hot Zone — Anti-Egalitarian Hero + Subordinate Action Row */
  .hotspot {{
    background: var(--hot-surface);
    border: 1.5px solid var(--hot-border);
    border-radius: var(--md-sys-shape-corner-lg);
    padding: 18px 22px 16px;
    box-shadow: var(--card-rim), var(--md-sys-elevation-hot);
    display: flex; flex-direction: column; gap: 14px;
  }}
  .head-title-wrap {{ display: flex; align-items: center; gap: 9px; min-width: 0; }}
  .card-title {{ margin: 0; font-size: 15px; font-weight: 700; letter-spacing: -0.01em; }}
  .card-meta {{ font-size: 12px; color: var(--md-sys-color-on-surface-variant); font-variant-numeric: tabular-nums; }}
  .hotspot-head {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; }}

  /* Protagonist block inside Hot Zone (~55%+ visual weight) */
  .hot-hero {{
    display: grid;
    grid-template-columns: 96px minmax(0, 1fr) auto;
    align-items: center;
    gap: 18px;
    padding: 18px 20px;
    background: var(--card-inner-bg);
    border: 1px solid var(--md-sys-color-outline-subtle);
    border-radius: 18px;
    box-shadow: var(--card-rim), var(--md-sys-elevation-1);
  }}
  .hot-hero-art {{ width: 96px; height: 96px; flex-shrink: 0; }}
  .hot-hero-main {{ display: flex; flex-direction: column; gap: 7px; min-width: 0; }}
  .hot-hero-kicker {{
    font-size: 12px; font-weight: 600; color: var(--md-sys-color-on-surface-variant);
    display: flex; align-items: center; gap: 6px;
  }}
  .hot-hero-title-row {{ display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }}
  .hot-hero-title {{
    margin: 0; font-size: 28px; font-weight: 800; line-height: 1.1; letter-spacing: -0.025em;
    color: var(--md-sys-color-on-surface);
  }}
  .hot-hero-meta {{
    font-size: 12.5px; color: var(--md-sys-color-on-surface-variant);
    display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px;
  }}
  .hero-sep {{ opacity: 0.45; }}
  .hot-hero-bar {{ display: flex; align-items: center; gap: 10px; max-width: 390px; }}
  .hot-hero-bar .meter-track {{ height: 9px; }}
  .hot-hero-bar-lbl {{ font-size: 11.5px; font-weight: 700; color: var(--md-sys-color-success); white-space: nowrap; }}
  .hot-hero-cta {{ display: flex; flex-direction: column; align-items: flex-end; gap: 6px; flex-shrink: 0; }}
  .hot-hero-cta-hint {{ font-size: 11px; color: var(--md-sys-color-on-surface-variant); white-space: nowrap; }}

  /* Quiet Secondary Supporting Row */
  .hot-secondary {{
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
  }}
  .sec-pill {{
    height: 36px; padding: 0 13px; border-radius: 9999px;
    background: var(--chrome-pill-bg); border: 1px solid var(--chrome-pill-border);
    color: var(--md-sys-color-on-surface); font-size: 12.5px; font-weight: 600;
    display: inline-flex; align-items: center; gap: 7px; white-space: nowrap;
    box-shadow: var(--chrome-pill-highlight), 0 2px 6px rgba(15, 23, 42, 0.04);
    -webkit-backdrop-filter: var(--chrome-blur);
    backdrop-filter: var(--chrome-blur);
  }}
  .sec-pill:hover {{ background: var(--md-sys-color-surface-tonal); }}
  .sec-pill.is-danger {{
    margin-left: auto;
    border-color: rgba(179, 38, 30, 0.28);
    color: var(--ico-coral-fg);
    background: transparent;
  }}
  .sec-pill.is-danger:hover {{ background: var(--ico-coral-bg); }}
  .hot-badge {{
    font-size: 10.5px; font-weight: 700; padding: 1px 7px; border-radius: 9999px;
    background: var(--md-sys-color-surface-tonal); color: var(--md-sys-color-on-surface-variant);
  }}
  .hot-badge.is-on {{ background: var(--md-sys-color-success-container); color: var(--md-sys-color-success); }}

  /* Safe Stop Guide */
  .stop-guide {{
    display: none; align-items: flex-start; justify-content: space-between; gap: 12px;
    padding: 12px 14px; border-radius: 13px; background: var(--ico-coral-bg);
    border: 1px solid rgba(179, 38, 30, 0.2); font-size: 12.5px; line-height: 1.5;
  }}
  .stop-guide.is-open {{ display: flex; }}
  .stop-guide-main {{ display: flex; align-items: flex-start; gap: 10px; min-width: 0; }}
  .stop-guide-title {{ font-weight: 700; color: var(--ico-coral-fg); margin-bottom: 2px; }}
  .stop-guide-close {{
    width: 26px; height: 26px; border-radius: 50%; background: transparent;
    color: var(--md-sys-color-on-surface-variant); display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }}
  .stop-guide-close:hover {{ background: rgba(0, 0, 0, 0.08); }}

  /* Middle Asymmetric Grid: Channels + Summary */
  .grid {{ display: grid; grid-template-columns: 1.18fr 1fr; gap: 16px; align-items: stretch; }}
  .card {{
    background: var(--card-bg); border: 1px solid var(--md-sys-color-outline-subtle);
    border-radius: var(--md-sys-shape-corner-lg); padding: 18px 20px;
    box-shadow: var(--card-rim), var(--md-sys-elevation-1); display: flex; flex-direction: column; gap: 12px; min-width: 0;
  }}
  .card-head {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}

  /* CARD 2: Channels Hero Banner + Compact Hairline Rows */
  .ch-hero {{
    display: flex; align-items: center; gap: 14px; padding: 14px 15px;
    border-radius: 16px; background: var(--ch-hero-bg);
    border: 1px solid var(--md-sys-color-outline-subtle);
  }}
  .ch-hero-art {{ width: 72px; height: 72px; flex-shrink: 0; }}
  .ch-hero-body {{ display: flex; flex-direction: column; gap: 5px; min-width: 0; flex: 1; }}
  .ch-hero-top {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
  .ch-hero-name {{ font-size: 15px; font-weight: 700; display: flex; align-items: center; gap: 7px; }}
  .ch-hero-url {{
    font-size: 13px; font-weight: 600; color: var(--md-sys-color-on-surface);
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }}
  .ch-hero-signal {{ display: flex; align-items: center; gap: 9px; margin-top: 2px; }}
  .ch-hero-lat {{ font-size: 11.5px; color: var(--md-sys-color-on-surface-variant); white-space: nowrap; }}

  /* CARD 3: Summary Hero Block + Subordinate Hairline Rows */
  .sum-hero {{
    display: flex; align-items: center; gap: 14px; padding: 14px 15px;
    border-radius: 16px; background: var(--sum-hero-bg);
    border: 1px solid var(--md-sys-color-outline-subtle);
  }}
  .sum-hero-art {{ width: 72px; height: 72px; flex-shrink: 0; }}
  .sum-hero-body {{ display: flex; flex-direction: column; gap: 5px; min-width: 0; flex: 1; }}
  .sum-hero-top {{ display: flex; align-items: center; gap: 8px; }}
  .sum-hero-title {{ font-size: 15px; font-weight: 700; }}
  .sum-hero-code {{
    font-size: 11.5px; font-weight: 700; color: var(--md-sys-color-success);
    background: var(--md-sys-color-success-container); padding: 1px 7px; border-radius: 9999px;
  }}
  .sum-hero-bar-row {{ display: flex; align-items: center; gap: 9px; }}
  .sum-hero-pct {{ font-size: 12px; font-weight: 700; color: var(--md-sys-color-on-surface); white-space: nowrap; }}
  .sum-hero-meta {{ font-size: 11.5px; color: var(--md-sys-color-on-surface-variant); display: flex; gap: 6px; }}

  /* Shared Subordinate Hairline Rows */
  .sub-list {{ display: flex; flex-direction: column; }}
  .sub-row {{
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 8px 0; border-top: 1px solid var(--md-sys-color-outline-hairline); min-height: 40px;
  }}
  .sub-row.is-kv {{ display: grid; grid-template-columns: 110px minmax(0, 1fr) auto; }}
  .sub-row:last-child {{ padding-bottom: 0; }}
  .sub-main {{ display: flex; align-items: center; gap: 9px; min-width: 0; }}
  .sub-meta {{ min-width: 0; }}
  .sub-name {{ font-size: 12.5px; font-weight: 600; display: flex; align-items: center; gap: 6px; }}
  .sub-desc {{ font-size: 11.5px; color: var(--md-sys-color-on-surface-variant); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .sub-end {{ display: flex; align-items: center; gap: 6px; flex-shrink: 0; }}
  .kv-label {{ font-size: 12.5px; color: var(--md-sys-color-on-surface-variant); white-space: nowrap; }}
  .kv-value {{ font-size: 12.5px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .ch-standby {{
    display: flex; align-items: center; gap: 9px; padding: 10px 0 0;
    border-top: 1px solid var(--md-sys-color-outline-hairline);
    font-size: 12px; color: var(--md-sys-color-on-surface-variant);
  }}
  .ch-dot {{ width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }}
  .ch-dot.is-ok {{ background: var(--md-sys-color-success); }}
  .ch-dot.is-warn {{ background: var(--md-sys-color-warning); }}
  .ch-dot.is-err {{ background: var(--md-sys-color-error); }}
  .ch-dot.is-idle {{ background: var(--md-sys-color-on-surface-variant); opacity: 0.45; }}

  /* CARD 4: Recovery Asymmetric Hero + Stacked Extension Chips */
  .rec-layout {{ display: grid; grid-template-columns: 1.38fr 1fr; gap: 12px; align-items: stretch; }}
  .rec-hero {{
    display: flex; align-items: center; gap: 16px; padding: 15px 18px;
    border-radius: 16px; background: var(--rec-hero-bg);
    border: 1px solid var(--md-sys-color-outline-subtle);
  }}
  .rec-hero-art {{ width: 76px; height: 76px; flex-shrink: 0; }}
  .rec-hero-body {{ display: flex; flex-direction: column; gap: 6px; min-width: 0; }}
  .rec-hero-top {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .rec-hero-title {{ font-size: 16px; font-weight: 700; }}
  .rec-hero-desc {{ font-size: 12.5px; color: var(--md-sys-color-on-surface-variant); line-height: 1.45; }}
  .ext-stack {{ display: flex; flex-direction: column; justify-content: center; gap: 7px; }}
  .ext-item {{
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 7px 12px; border-radius: 12px; background: var(--md-sys-color-surface-tonal);
  }}
  .ext-item.is-on {{ background: var(--md-sys-color-success-container); }}
  .ext-item-left {{ display: flex; align-items: center; gap: 8px; min-width: 0; }}
  .ext-item-name {{ font-size: 12.5px; font-weight: 600; color: var(--md-sys-color-on-surface); }}

  /* CARD 5: Recent Issues Focal Banner */
  .exc-hero {{
    border-radius: var(--md-sys-shape-corner-lg);
    border: 1px solid var(--md-sys-color-outline-subtle);
    padding: 15px 20px; box-shadow: var(--md-sys-elevation-1);
    display: flex; align-items: center; gap: 16px;
  }}
  .exc-hero.is-clean {{ background: var(--exc-clean-bg); }}
  details.exc-hero.is-alert {{ display: block; background: var(--exc-alert-bg); border-color: rgba(179, 38, 30, 0.22); }}
  .exc-hero-summary {{
    list-style: none; cursor: pointer; display: flex; align-items: center; gap: 16px;
  }}
  .exc-hero-summary::-webkit-details-marker {{ display: none; }}
  .exc-hero-art {{ width: 64px; height: 64px; flex-shrink: 0; }}
  .exc-hero-body {{ display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }}
  .exc-hero-kicker {{ font-size: 11.5px; font-weight: 600; color: var(--md-sys-color-on-surface-variant); }}
  .exc-hero-title {{ font-size: 16px; font-weight: 700; color: var(--md-sys-color-on-surface); }}
  .exc-hero-meta {{ font-size: 11.5px; color: var(--md-sys-color-on-surface-variant); }}
  .exc-hero-actions {{ display: flex; align-items: center; gap: 8px; flex-shrink: 0; }}
  .exc-body {{
    margin-top: 12px; padding: 10px 12px; border-radius: 12px;
    background: var(--md-sys-color-error-container); color: var(--md-sys-color-error);
    font-size: 12px; line-height: 1.5; word-break: break-word;
  }}

  /* Pills */
  .pill {{
    display: inline-flex; align-items: center; gap: 4px; height: 22px; padding: 0 9px;
    border-radius: 9999px; font-size: 11.5px; font-weight: 600; white-space: nowrap;
  }}
  .pill-ok {{ color: var(--md-sys-color-success); background: var(--md-sys-color-success-container); }}
  .pill-warn {{ color: var(--md-sys-color-warning); background: var(--md-sys-color-warning-container); }}
  .pill-amber-soft {{ color: var(--ico-amber-fg); background: var(--ico-amber-bg); }}
  .pill-err {{ color: var(--md-sys-color-error); background: var(--md-sys-color-error-container); }}
  .pill-idle, .pill-subtle {{ color: var(--md-sys-color-on-surface-variant); background: var(--md-sys-color-surface-tonal); }}

  /* SSH Backup Card (uses active bright skin tokens only) */
  .ssh-badges {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 12px; }}
  .ssh-controls {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
  .ssh-select {{
    height: 32px; padding: 0 10px; border-radius: 10px; font-size: 12.5px; font-weight: 500;
    border: 1px solid var(--md-sys-color-outline-variant); background: var(--md-sys-color-surface);
    color: var(--md-sys-color-on-surface); cursor: pointer;
  }}
  .ssh-feedback {{
    margin-top: 10px; font-size: 12px; line-height: 1.45;
    color: var(--md-sys-color-on-surface-variant); min-height: 18px;
  }}
  .ssh-feedback.is-err {{ color: var(--md-sys-color-error); }}
  .ssh-feedback.is-ok {{ color: var(--md-sys-color-success); }}
  .ssh-extra-row {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 8px; }}
  .ssh-extra-row[hidden] {{ display: none !important; }}
  .ssh-input {{ flex: 1 1 140px; min-width: 110px; padding: 6px 10px; border-radius: 10px; border: 1px solid var(--md-sys-color-outline-variant, #c4c7c5); background: var(--md-sys-color-surface, #fff); color: var(--md-sys-color-on-surface, #1f1f1f); font-size: 12px; }}
  .ssh-input-sm {{ flex: 0 1 82px; min-width: 68px; }}
  .pin-preview {{ margin-top: 8px; padding: 8px 10px; border-radius: 10px; border: 1px solid var(--md-sys-color-outline-variant, #c4c7c5); background: var(--md-sys-color-surface-container-low, #f8f9fa); font-size: 11px; word-break: break-all; white-space: pre-wrap; }}
  .pin-preview[hidden] {{ display: none !important; }}
  .url-out-row {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 8px; padding: 6px 10px; border-radius: 10px; border: 1px solid var(--md-sys-color-outline-variant, #c4c7c5); background: var(--md-sys-color-surface-container-low, #f8f9fa); font-size: 12px; }}
  .url-out-row[hidden] {{ display: none !important; }}
  .url-out-val {{ flex: 1 1 auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}

  /* Collapsed Footer Disclosure */
  .arch-details {{ margin-top: auto; padding-top: 2px; }}
  .arch-details summary {{
    list-style: none; cursor: pointer; display: inline-flex; align-items: center; gap: 8px;
    font-size: 12px; color: var(--md-sys-color-on-surface-variant); padding: 4px 2px; user-select: none;
  }}
  .arch-details summary::-webkit-details-marker {{ display: none; }}
  .arch-details summary:hover {{ color: var(--md-sys-color-on-surface); }}
  .arch-chevron {{ width: 14px; height: 14px; transition: transform 150ms ease; }}
  .arch-details[open] .arch-chevron {{ transform: rotate(90deg); }}
  .arch-grid {{
    margin-top: 8px; padding: 11px 15px; background: var(--md-sys-color-surface-tonal);
    border-radius: 12px; display: flex; flex-wrap: wrap; gap: 8px 22px;
    font-size: 11.5px; color: var(--md-sys-color-on-surface-variant);
  }}
  .arch-item strong {{ font-weight: 600; color: var(--md-sys-color-on-surface); margin-left: 5px; }}

  /* Toast */
  .toast {{
    position: fixed; left: 50%; bottom: 20px; transform: translate(-50%, 16px);
    background: var(--md-sys-color-on-surface); color: var(--md-sys-color-surface);
    padding: 8px 16px; border-radius: 9999px; font-size: 12.5px; font-weight: 600;
    display: inline-flex; align-items: center; gap: 6px; opacity: 0; pointer-events: none;
    transition: opacity 180ms ease, transform 180ms ease; box-shadow: 0 8px 24px rgba(0, 0, 0, 0.22); z-index: 60;
  }}
  .toast.is-show {{ opacity: 1; transform: translate(-50%, 0); }}

  @media (max-width: 780px) {{
    .app {{ padding: 0 16px 20px; }}
    .hot-hero {{ grid-template-columns: 72px minmax(0, 1fr); }}
    .hot-hero-art {{ width: 72px; height: 72px; }}
    .hot-hero-cta {{ grid-column: 1 / -1; align-items: stretch; }}
    .grid, .rec-layout {{ grid-template-columns: 1fr; }}
    .sec-pill.is-danger {{ margin-left: 0; }}
    .hot-hero-title {{ font-size: 24px; }}
  }}
</style>
</head>
<body>
  <!-- Single subtle SVG displacement filter for Chromium Liquid Glass pill rim sheen (sRGB) -->
  <svg width="0" height="0" style="position:absolute;pointer-events:none" aria-hidden="true" focusable="false">
    <defs>
      <filter id="lg-edge-sheen" x="-5%" y="-5%" width="110%" height="110%" color-interpolation-filters="sRGB">
        <feTurbulence type="fractalNoise" baseFrequency="0.014 0.028" numOctaves="1" seed="7" result="noise"/>
        <feGaussianBlur in="noise" stdDeviation="2.5" result="softNoise"/>
        <feDisplacementMap in="SourceGraphic" in2="softNoise" scale="3" xChannelSelector="R" yChannelSelector="G"/>
      </filter>
    </defs>
  </svg>
  <main class="app">
    <header class="topbar">
      <div class="brand">
        <img class="brand-mark" src="/icon.png?v={ICON_VER}" alt="EdgeLite" width="30" height="30">
        <span class="brand-name">EdgeLite</span>
        <span class="ver-pill">{html.escape(ver_short)}</span>
      </div>
      <div class="topbar-actions">
        <span class="{chip_cls}"><span class="live-dot" aria-hidden="true"></span><span id="statusChipText">{html.escape(chip_text)}</span></span>
        <div class="lang-wrap">
          <button type="button" class="lang-btn" id="langBtn" aria-haspopup="menu" aria-expanded="false" data-i18n-title="aria_lang" title="切换界面语言">
            {_svg_icon("globe", "lang-ico")}
            <span id="langLabel">中文</span>
          </button>
          <div class="lang-menu" id="langMenu" role="menu">
            <button type="button" class="lang-opt is-active" data-lang="zh-CN" role="menuitem"><span>简体中文</span><span>✓</span></button>
            <button type="button" class="lang-opt" data-lang="en" role="menuitem"><span>English</span><span></span></button>
            <button type="button" class="lang-opt" data-lang="ja" role="menuitem"><span>日本語</span><span></span></button>
          </div>
        </div>
        <div class="skin-switch" role="group" id="skinSwitch" data-i18n-aria="aria_skin" aria-label="切换界面皮肤">
          <button type="button" class="skin-opt is-active" data-set-skin="white">
            <span class="skin-swatch is-white" aria-hidden="true"></span>
            <span data-i18n="skin_white">白纸</span>
          </button>
          <button type="button" class="skin-opt" data-set-skin="warm">
            <span class="skin-swatch is-warm" aria-hidden="true"></span>
            <span data-i18n="skin_warm">暖黄</span>
          </button>
          <button type="button" class="skin-opt" data-set-skin="glass">
            <span class="skin-swatch is-glass" aria-hidden="true"></span>
            <span data-i18n="skin_glass">液态玻璃</span>
          </button>
        </div>
      </div>
    </header>

    <!-- 1. HOT ZONE: Dominant Protagonist Tile + Quieter Secondary Row -->
    <section class="hotspot" aria-label="后台托管与快捷操作">
      <div class="hotspot-head">
        <div class="head-title-wrap">
          {_ico_chip("rocket", "blue", "sm")}
          <h1 class="card-title" data-i18n="hot_title">后台托管与快捷操作</h1>
        </div>
        <span class="card-meta" data-i18n="hot_sub">核心服务与常用控制</span>
      </div>

      <div class="hot-hero">
        <div class="hot-hero-art">{_hero_svg("host_home")}</div>
        <div class="hot-hero-main">
          <div class="hot-hero-kicker">
            <span data-i18n="hot_host">后台托管</span>
            <span class="hero-sep" aria-hidden="true">·</span>
            <span class="mono">{html.escape(app_id)}</span>
          </div>
          <div class="hot-hero-title-row">
            <div class="hot-hero-title" id="heroTitle">{html.escape(hero_title)}</div>
          </div>
          <div class="hot-hero-bar">
            <div class="meter-track"><div class="{pulse_fill_cls}" style="width:{pulse_pct}%"></div></div>
            <span class="hot-hero-bar-lbl mono">PID {pid}{f' · :{port}' if port else ''}</span>
          </div>
          <div class="hot-hero-meta">
            <span id="heroUptime">{html.escape(uptime_text)}</span>
            <span class="hero-sep" aria-hidden="true">·</span>
            <span class="mono">{html.escape(endpoint_text)}</span>
          </div>
        </div>
        <div class="hot-hero-cta">
          <button type="button" class="btn-primary" id="hotBadgeBtn" data-copy-badge="1" data-i18n-title="hot_badge_tip" title="仅本机点击时写入剪贴板，请勿公开分享">
            <span id="hotBadgeIco">{_svg_icon("id_badge", "btn-ico-md")}</span>
            <span data-i18n="btn_copy_badge">复制介绍函</span>
          </button>
          <span class="hot-hero-cta-hint" data-i18n="hot_badge_desc">含网址与密钥 · 接入后读 /skill</span>
        </div>
      </div>

      <div class="hot-secondary">
        <button type="button" class="sec-pill" id="hotTrayBtn">
          {_ico_chip("tray", tray_hot_tone, "sm")}
          <span data-i18n="hot_tray">托盘常驻</span>
          <span class="{tray_hot_badge_cls}" data-i18n="{tray_hot_state_key}">{html.escape(tray_hot_badge_txt)}</span>
        </button>
        <button type="button" class="sec-pill" onclick="location.reload()">
          {_ico_chip("refresh", "blue", "sm")}
          <span data-i18n="btn_refresh">刷新状态</span>
        </button>
        <button type="button" class="sec-pill" onclick="retryStage('channels', this)">
          {_ico_chip("stethoscope", "teal", "sm")}
          <span data-i18n="hot_recheck">重新检查</span>
        </button>
        <button type="button" class="sec-pill is-danger" id="hotStopBtn" aria-expanded="false" aria-controls="stopGuide">
          {_svg_icon("power", "btn-ico-xs")}
          <span data-i18n="hot_stop">停止 / 卸载指引</span>
        </button>
      </div>

      <div class="stop-guide" id="stopGuide" role="region" aria-live="polite">
        <div class="stop-guide-main">
          {_ico_chip("info", "coral", "sm")}
          <div>
            <div class="stop-guide-title" data-i18n="stop_guide_title">不会因误点直接停止后台服务</div>
            <div data-i18n="stop_guide_body">如需停止或卸载：请右键点击右下角系统托盘中的 EdgeLite 图标选择退出，或在 Windows“已安装的应用”中管理 / 运行 Uninstall_EdgeLite_v4.vbs。</div>
          </div>
        </div>
        <button type="button" class="stop-guide-close" id="stopGuideClose" data-i18n-aria="aria_close_hint" aria-label="关闭提示">{_svg_icon("close", "btn-ico-xs")}</button>
      </div>
    </section>

    <!-- 2 & 3. CHANNELS + RUNNING SUMMARY -->
    <section class="grid">
      <div class="card">
        <div class="card-head">
          <div class="head-title-wrap">
            {_ico_chip("globe", "purple", "sm")}
            <h2 class="card-title" data-i18n="sec_channels">通道</h2>
          </div>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="card-meta" id="chCount">{len(raw_channels) + 1} 项</span>
            {channels_retry_btn}
          </div>
        </div>
        {ch_hero_html}
        <div class="sub-list">
          {''.join(sec_channel_rows)}
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="head-title-wrap">
            {_ico_chip("pulse", "teal", "sm")}
            <h2 class="card-title" data-i18n="sec_summary">运行摘要</h2>
          </div>
          <span class="card-meta" data-i18n="sec_summary_meta">本机隔离</span>
        </div>
        {sum_hero_html}
        <div class="sub-list">
          {kv_sub_rows}
        </div>
      </div>
    </section>

    <!-- 4. RECOVERY & EXTENSIONS -->
    <section class="card">
      <div class="card-head">
        <div class="head-title-wrap">
          {_ico_chip("lifebuoy", "amber", "sm")}
          <h2 class="card-title" data-i18n="sec_ext">找回与扩展</h2>
        </div>
        <span class="card-meta" data-i18n="sec_ext_meta">按需开启，默认零配置</span>
      </div>
      <div class="rec-layout">
        {rec_hero_html}
        <div class="ext-stack">
          {''.join(ext_items)}
        </div>
      </div>
    </section>

    {''.join(extra_line_cards)}
    {ssh_card_html}

    <!-- 5. RECENT ISSUES -->
    <section aria-label="最近异常">
      {exc_block}
    </section>

    <!-- 5.5 SKILL DOCUMENT EDITOR -->
    <section class="card skill-card" aria-label="技能文档">
      <div class="card-head">
        <div class="head-title-wrap">
          {_ico_chip("id_badge", "amber", "sm")}
          <h2 class="card-title" data-i18n="sec_skill">技能文档（Skill Document）</h2>
        </div>
        <div class="skill-actions">
          <a class="skill-link" href="/skill" target="_blank" rel="noopener">
            {_svg_icon("link", "btn-ico-xs")}
            <span data-i18n="btn_open_skill">打开 /skill</span>
          </a>
        </div>
      </div>
      <textarea class="skill-editor" id="skillEditor" spellcheck="false" placeholder="正在加载技能文档…"></textarea>
      <div class="skill-footer">
        <span class="skill-meta mono" id="skillMeta">data/skill_doc.md</span>
        <div class="skill-btns">
          <button type="button" class="btn-ghost btn-sm" id="skillResetBtn">
            {_svg_icon("refresh", "btn-ico-xs")}
            <span data-i18n="btn_reset_skill">恢复默认</span>
          </button>
          <button type="button" class="btn-save-tonal" id="skillSaveBtn">
            {_svg_icon("check", "btn-ico-xs")}
            <span data-i18n="btn_save_skill">保存技能文档</span>
          </button>
        </div>
      </div>
    </section>

    <!-- 6. FOOTER DISCLOSURE -->
    <details class="arch-details">
      <summary>
        {_ico_chip("box", "slate", "sm")}
        <span data-i18n="sec_footer">分发与架构详情</span>
        {_svg_icon("chevron", "arch-chevron")}
      </summary>
      <div class="arch-grid mono">
        <span class="arch-item">app_id<strong>{html.escape(dist_app_id)}</strong></span>
        <span class="arch-item">carrier<strong>{html.escape(carrier_kind)}</strong></span>
        <span class="arch-item">trust<strong>{html.escape(trust_status)}</strong></span>
        <span class="arch-item">manifest<strong>{manifest_count} files</strong></span>
        <span class="arch-item">cursor<strong>{html.escape(cursor_txt)}</strong></span>
      </div>
    </details>
  </main>

  <div class="toast" id="toast" role="status" aria-live="polite">
    {_svg_icon("check", "btn-ico-xs")}
    <span id="toastText">已复制</span>
  </div>

  <script>
    (function () {{
      var CTX = {json.dumps(badge_ctx, ensure_ascii=False)};

      var I18N = {{
        "zh-CN": {{
          lang_short: "中文",
          aria_lang: "切换界面语言",
          aria_skin: "切换界面皮肤",
          skin_white: "白纸",
          skin_warm: "暖黄",
          skin_glass: "液态玻璃",
          aria_copy_local: "复制通道地址",
          aria_close_hint: "关闭提示",
          btn_refresh: "刷新状态",
          btn_copy: "复制",
          btn_copied: "已复制",
          btn_copy_badge: "复制介绍函",
          btn_badge_copied: "已复制介绍函",
          sec_skill: "技能文档（Skill Document）",
          btn_open_skill: "打开 /skill",
          btn_save_skill: "保存技能文档",
          btn_reset_skill: "恢复默认",
          skill_saved: "已保存",
          skill_reset_ok: "已恢复默认技能文档",
          skill_save_err: "保存失败",
          skill_default_tag: "默认模板",
          skill_custom_tag: "已自定义",
          btn_retry: "重试",
          btn_retry_channels: "重试通道",
          hero_ok: "运行中",
          hero_starting: "降级运行",
          hero_error: "需要关注",
          chip_ok: "运行中",
          chip_starting: "降级中",
          chip_error: "需处理",
          tray_running_long: "常驻托盘运行中",
          tray_off_long: "无托盘模式",
          tray_running_short: "运行中",
          tray_off_short: "未开启",
          hot_title: "后台托管与快捷操作",
          hot_sub: "核心服务与常用控制",
          hot_host: "后台托管",
          hot_tray: "托盘常驻",
          hot_badge_desc: "含网址与密钥 · 接入后读 /skill",
          hot_badge_tip: "仅本机点击时写入剪贴板，请勿公开分享",
          toast_intro_no_secret: "已复制（未检测到 data\\secret.txt，请检查密钥文件）",
          toast_intro_err: "读取介绍函失败（仅限本机回环访问）",
          hot_recheck: "重新检查",
          hot_stop: "停止 / 卸载指引",
          stop_guide_title: "不会因误点直接停止后台服务",
          stop_guide_body: "如需停止或卸载：请右键点击右下角系统托盘中的 EdgeLite 图标选择退出，或在 Windows“已安装的应用”中管理 / 运行 Uninstall_EdgeLite_v4.vbs。",
          sec_channels: "通道",
          sec_summary: "运行摘要",
          sec_summary_meta: "本机隔离",
          sec_ext: "找回与扩展",
          sec_ext_meta: "按需开启，默认零配置",
          sec_ssh_backup: "SSH 备用隧道",
          sec_ssh_meta: "白名单节点 · 钉死 host key · 短期独立令牌",
          ssh_provider_label: "节点",
          ssh_state_running: "运行中",
          ssh_state_stopped: "未启动",
          ssh_kh_pinned: "known_hosts 已钉死",
          ssh_kh_missing: "known_hosts 未钉死",
          ssh_tok_none: "令牌: 无活跃",
          btn_ssh_start: "启动隧道",
          btn_ssh_stop: "停止",
          btn_ssh_revoke: "撤销令牌",
          btn_ssh_pin: "固定 Host Key",
          btn_ssh_pin_confirm: "确认固定",
          btn_cancel: "取消",
          btn_copy: "复制",
          btn_reveal: "显示",
          btn_hide: "隐藏",
          btn_save: "保存",
          btn_probe: "测试连通",
          lbl_public_url: "公网 URL",
          lbl_one_time_tok: "一次性令牌",
          sec_upstream: "上游 MCP 服务",
          up_unconfigured: "未配置",
          up_configured: "已配置",
          sec_footer: "分发与架构详情",
          ch_local: "本机回环",
          ch_primary_badge: "主通道",
          ch_signal_direct: "仅回环管理",
          ch_connected: "已连接",
          ch_empty: "无活跃公网入口（可启用 SSH 备用隧道）",
          sum_env_ok: "100% 就绪",
          sum_env_desc: "本地隔离就绪",
          kv_env: "环境",
          kv_auth: "鉴权",
          kv_tray: "常驻托盘",
          kv_port: "监听端口",
          val_auth_ok: "口令已配置",
          badge_active: "活跃",
          badge_off: "关闭",
          pill_ok: "正常",
          pill_warn: "降级",
          pill_err: "异常",
          state_idle: "待命",
          ext_recovery: "找回",
          rec_desc: "被动带外找回通道，仅在需要时投递路由摘要，绝不泄露任何密钥。",
          ext_domain: "自定义域名",
          ext_tunnel: "命名隧道",
          ext_email: "找回邮箱",
          ext_delivered: "已投递",
          ext_passive: "静默待命",
          ext_enabled: "已启用",
          ext_ondemand: "按需开启",
          exc_title: "最近异常",
          exc_none: "一切正常，暂无异常",
          exc_detected: "检测到待处理异常",
          exc_checked_at: "最后检查",
          toast_tray_on: "系统托盘常驻运行中（右下角可右键管理）",
          toast_tray_off: "当前为无托盘模式，可在桌面快捷方式随时打开面板",
          toast_recheck: "正在重新检查通道连通性…",
          fmt_count: function (n) {{ return n + " 项"; }},
          fmt_uptime: function (s) {{
            if (s < 60) return "已运行 " + s + " 秒";
            var m = Math.floor(s / 60), rs = s % 60;
            if (m < 60) return rs ? ("已运行 " + m + " 分 " + rs + " 秒") : ("已运行 " + m + " 分钟");
            var h = Math.floor(m / 60), rm = m % 60;
            if (h < 24) return rm ? ("已运行 " + h + " 小时 " + rm + " 分") : ("已运行 " + h + " 小时");
            var d = Math.floor(h / 24), rh = h % 24;
            return "已运行 " + d + " 天 " + rh + " 小时";
          }}
        }},
        "en": {{
          lang_short: "EN",
          aria_lang: "Switch language",
          aria_skin: "Switch skin",
          skin_white: "White",
          skin_warm: "Warm",
          skin_glass: "Glass",
          aria_copy_local: "Copy channel address",
          aria_close_hint: "Close hint",
          btn_refresh: "Refresh",
          btn_copy: "Copy",
          btn_copied: "Copied",
          btn_copy_badge: "Copy Intro Letter",
          btn_badge_copied: "Intro Letter Copied",
          sec_skill: "Skill Document",
          btn_open_skill: "Open /skill",
          btn_save_skill: "Save Skill Doc",
          btn_reset_skill: "Reset Default",
          skill_saved: "Saved",
          skill_reset_ok: "Restored default skill doc",
          skill_save_err: "Save failed",
          skill_default_tag: "Default template",
          skill_custom_tag: "Custom",
          btn_retry: "Retry",
          btn_retry_channels: "Retry",
          hero_ok: "Running",
          hero_starting: "Degraded",
          hero_error: "Needs Attention",
          chip_ok: "Running",
          chip_starting: "Degraded",
          chip_error: "Issue",
          tray_running_long: "Tray icon active",
          tray_off_long: "No-tray mode",
          tray_running_short: "Active",
          tray_off_short: "Off",
          hot_title: "Hosting & Quick Controls",
          hot_sub: "Core service & everyday actions",
          hot_host: "Background Host",
          hot_tray: "System Tray",
          hot_badge_desc: "Includes URL & key · read /skill after connect",
          hot_badge_tip: "Copied to clipboard on local click only; do not share publicly",
          toast_intro_no_secret: "Copied (data\\secret.txt not found; check key file)",
          toast_intro_err: "Failed to load intro letter (loopback only)",
          hot_recheck: "Re-check",
          hot_stop: "Stop / Uninstall",
          stop_guide_title: "Stray clicks won't stop the gateway",
          stop_guide_body: "To stop or uninstall: right-click the EdgeLite tray icon in the bottom-right corner and quit, or manage it in Windows Installed Apps / Uninstall_EdgeLite_v4.vbs.",
          sec_channels: "Channels",
          sec_summary: "Summary",
          sec_summary_meta: "Local only",
          sec_ext: "Recovery & Extensions",
          sec_ext_meta: "Optional, zero setup by default",
          sec_ssh_backup: "SSH Backup Tunnel",
          sec_ssh_meta: "Allowlisted hosts · Pinned host key · Ephemeral token",
          ssh_provider_label: "Provider",
          ssh_state_running: "Running",
          ssh_state_stopped: "Stopped",
          ssh_kh_pinned: "known_hosts pinned",
          ssh_kh_missing: "known_hosts unpinned",
          ssh_tok_none: "Token: none",
          btn_ssh_start: "Start Tunnel",
          btn_ssh_stop: "Stop",
          btn_ssh_revoke: "Revoke Token",
          btn_ssh_pin: "Pin Host Key",
          btn_ssh_pin_confirm: "Confirm Pin",
          btn_cancel: "Cancel",
          btn_copy: "Copy",
          btn_reveal: "Reveal",
          btn_hide: "Hide",
          btn_save: "Save",
          btn_probe: "Probe",
          lbl_public_url: "Public URL",
          lbl_one_time_tok: "One-time Token",
          sec_upstream: "Upstream MCP",
          up_unconfigured: "Unconfigured",
          up_configured: "Configured",
          sec_footer: "Distribution & Architecture",
          ch_local: "Local Loopback",
          ch_primary_badge: "Primary",
          ch_signal_direct: "Loopback only",
          ch_connected: "Connected",
          ch_empty: "No active public ingress (SSH backup tunnel available)",
          sum_env_ok: "100% Ready",
          sum_env_desc: "Local sandbox ready",
          kv_env: "Environment",
          kv_auth: "Auth Key",
          kv_tray: "System Tray",
          kv_port: "Listen Port",
          val_auth_ok: "Configured",
          badge_active: "On",
          badge_off: "Off",
          pill_ok: "Healthy",
          pill_warn: "Degraded",
          pill_err: "Error",
          state_idle: "Standby",
          ext_recovery: "Recovery",
          rec_desc: "Passive out-of-band recovery channel; delivers route summaries only when needed and never exposes secrets.",
          ext_domain: "Custom Domain",
          ext_tunnel: "Named Tunnel",
          ext_email: "Backup Email",
          ext_delivered: "Delivered",
          ext_passive: "Standby",
          ext_enabled: "On",
          ext_ondemand: "On demand",
          exc_title: "Recent Issues",
          exc_none: "All clear, no recent issues",
          exc_detected: "Pending issue detected",
          exc_checked_at: "Checked at",
          toast_tray_on: "System tray icon is active in your taskbar corner",
          toast_tray_off: "Running without tray icon; use desktop shortcut anytime",
          toast_recheck: "Re-checking channel connectivity…",
          fmt_count: function (n) {{ return n + (n === 1 ? " item" : " items"); }},
          fmt_uptime: function (s) {{
            if (s < 60) return "Up " + s + "s";
            var m = Math.floor(s / 60), rs = s % 60;
            if (m < 60) return rs ? ("Up " + m + "m " + rs + "s") : ("Up " + m + "m");
            var h = Math.floor(m / 60), rm = m % 60;
            if (h < 24) return rm ? ("Up " + h + "h " + rm + "m") : ("Up " + h + "h");
            var d = Math.floor(h / 24), rh = h % 24;
            return "Up " + d + "d " + rh + "h";
          }}
        }},
        "ja": {{
          lang_short: "日本語",
          aria_lang: "言語を切り替え",
          aria_skin: "スキンを切替",
          skin_white: "白紙",
          skin_warm: "暖黄",
          skin_glass: "液体ガラス",
          aria_copy_local: "チャンネルアドレスをコピー",
          aria_close_hint: "ヒントを閉じる",
          btn_refresh: "更新",
          btn_copy: "コピー",
          btn_copied: "コピー済",
          btn_copy_badge: "紹介状をコピー",
          btn_badge_copied: "紹介状をコピー済",
          sec_skill: "スキル文書（Skill Document）",
          btn_open_skill: "/skill を開く",
          btn_save_skill: "スキル文書を保存",
          btn_reset_skill: "既定に戻す",
          skill_saved: "保存しました",
          skill_reset_ok: "既定テンプレートに復元しました",
          skill_save_err: "保存に失敗しました",
          skill_default_tag: "既定テンプレート",
          skill_custom_tag: "カスタム",
          btn_retry: "再試行",
          btn_retry_channels: "再試行",
          hero_ok: "稼働中",
          hero_starting: "低下中",
          hero_error: "要確認",
          chip_ok: "稼働中",
          chip_starting: "低下中",
          chip_error: "異常",
          tray_running_long: "トレイ常駐中",
          tray_off_long: "トレイなし",
          tray_running_short: "稼働中",
          tray_off_short: "オフ",
          hot_title: "バックグラウンド & クイック操作",
          hot_sub: "主要サービスとよく使う操作",
          hot_host: "常駐ホスト",
          hot_tray: "トレイ常駐",
          hot_badge_desc: "URLと鍵を含む · 接続後に /skill を参照",
          hot_badge_tip: "ローカル操作時のみクリップボードへ保存します。公開共有しないでください",
          toast_intro_no_secret: "コピー済（data\\secret.txt が見つかりません）",
          toast_intro_err: "紹介状の取得に失敗しました（ローカル回線のみ）",
          hot_recheck: "再チェック",
          hot_stop: "停止 / 削除案内",
          stop_guide_title: "誤クリックで停止しない安全設計です",
          stop_guide_body: "停止または削除する場合：画面右下のトレイアイコンを右クリックして終了するか、Windows の「インストールされているアプリ」/ Uninstall_EdgeLite_v4.vbs を使用してください。",
          sec_channels: "チャンネル",
          sec_summary: "稼働サマリー",
          sec_summary_meta: "ローカル隔離",
          sec_ext: "復旧と拡張機能",
          sec_ext_meta: "必要時のみ有効化",
          sec_ssh_backup: "SSH 予備トンネル",
          sec_ssh_meta: "許可リスト · host key 固定 · 短期独立トークン",
          ssh_provider_label: "ノード",
          ssh_state_running: "稼働中",
          ssh_state_stopped: "停止中",
          ssh_kh_pinned: "known_hosts 固定済",
          ssh_kh_missing: "known_hosts 未固定",
          ssh_tok_none: "トークン: なし",
          btn_ssh_start: "トンネル開始",
          btn_ssh_stop: "停止",
          btn_ssh_revoke: "トークン失効",
          btn_ssh_pin: "Host Key 固定",
          btn_ssh_pin_confirm: "固定を確定",
          btn_cancel: "キャンセル",
          btn_copy: "コピー",
          btn_reveal: "表示",
          btn_hide: "非表示",
          btn_save: "保存",
          btn_probe: "疎通確認",
          lbl_public_url: "公開 URL",
          lbl_one_time_tok: "ワンタイムトークン",
          sec_upstream: "上流 MCP サービス",
          up_unconfigured: "未設定",
          up_configured: "設定済み",
          sec_footer: "配布と構成の詳細",
          ch_local: "ローカル回線",
          ch_primary_badge: "メイン",
          ch_signal_direct: "ループバックのみ",
          ch_connected: "接続済",
          ch_empty: "公開入口なし（SSH予備トンネル利用可）",
          sum_env_ok: "100% 準備OK",
          sum_env_desc: "ローカル隔離で稼働",
          kv_env: "環境",
          kv_auth: "認証鍵",
          kv_tray: "トレイ常駐",
          kv_port: "待受ポート",
          val_auth_ok: "設定済",
          badge_active: "有効",
          badge_off: "オフ",
          pill_ok: "正常",
          pill_warn: "低下",
          pill_err: "異常",
          state_idle: "待機",
          ext_recovery: "復旧",
          rec_desc: "受動的な帯域外復旧チャンネル。必要時のみ経路要約を送信し、秘密鍵は絶対に露出しません。",
          ext_domain: "独自ドメイン",
          ext_tunnel: "名前付トンネル",
          ext_email: "復旧メール",
          ext_delivered: "送信済",
          ext_passive: "静穏待機",
          ext_enabled: "有効",
          ext_ondemand: "必要時",
          exc_title: "最近の異常",
          exc_none: "すべて正常、異常はありません",
          exc_detected: "要確認の異常があります",
          exc_checked_at: "最終確認",
          toast_tray_on: "システムトレイに常駐しています（右クリックで管理）",
          toast_tray_off: "トレイなしモードです（デスクトップから開けます）",
          toast_recheck: "チャンネル接続を再確認しています…",
          fmt_count: function (n) {{ return n + " 件"; }},
          fmt_uptime: function (s) {{
            if (s < 60) return "稼働 " + s + " 秒";
            var m = Math.floor(s / 60), rs = s % 60;
            if (m < 60) return rs ? ("稼働 " + m + " 分 " + rs + " 秒") : ("稼働 " + m + " 分");
            var h = Math.floor(m / 60), rm = m % 60;
            if (h < 24) return rm ? ("稼働 " + h + " 時間 " + rm + " 分") : ("稼働 " + h + " 時間");
            var d = Math.floor(h / 24), rh = h % 24;
            return "稼働 " + d + " 日 " + rh + " 時間";
          }}
        }}
      }};

      var currentLang = "zh-CN";
      try {{
        var savedLang = localStorage.getItem('edgelite_lang');
        if (savedLang && I18N[savedLang]) currentLang = savedLang;
      }} catch (e) {{}}

      function applyLang(lang) {{
        if (!I18N[lang]) lang = "zh-CN";
        currentLang = lang;
        var dict = I18N[lang];
        document.documentElement.setAttribute('lang', lang);
        var langLabel = document.getElementById('langLabel');
        if (langLabel) langLabel.textContent = dict.lang_short;

        var nodes = document.querySelectorAll('[data-i18n]');
        for (var i = 0; i < nodes.length; i++) {{
          var k = nodes[i].getAttribute('data-i18n');
          if (k && typeof dict[k] === 'string') nodes[i].textContent = dict[k];
        }}
        var titles = document.querySelectorAll('[data-i18n-title]');
        for (var j = 0; j < titles.length; j++) {{
          var tk = titles[j].getAttribute('data-i18n-title');
          if (tk && typeof dict[tk] === 'string') titles[j].setAttribute('title', dict[tk]);
        }}
        var arias = document.querySelectorAll('[data-i18n-aria]');
        for (var a = 0; a < arias.length; a++) {{
          var ak = arias[a].getAttribute('data-i18n-aria');
          if (ak && typeof dict[ak] === 'string') arias[a].setAttribute('aria-label', dict[ak]);
        }}

        var heroTitle = document.getElementById('heroTitle');
        var chipText = document.getElementById('statusChipText');
        if (heroTitle) heroTitle.textContent = dict['hero_' + CTX.heroState] || dict.hero_ok;
        if (chipText) chipText.textContent = dict['chip_' + CTX.heroState] || dict.chip_ok;

        var heroUptime = document.getElementById('heroUptime');
        var sumUptime = document.getElementById('sumUptime');
        var upText = dict.fmt_uptime(CTX.uptimeS);
        if (heroUptime) heroUptime.textContent = upText;
        if (sumUptime) sumUptime.textContent = upText;

        var chCount = document.getElementById('chCount');
        if (chCount) chCount.textContent = dict.fmt_count(CTX.channelCount);

        var opts = document.querySelectorAll('.lang-opt');
        for (var o = 0; o < opts.length; o++) {{
          var ol = opts[o].getAttribute('data-lang');
          var isAct = ol === lang;
          opts[o].classList.toggle('is-active', isAct);
          var spans = opts[o].querySelectorAll('span');
          if (spans.length >= 2) spans[1].textContent = isAct ? '✓' : '';
        }}
        try {{ localStorage.setItem('edgelite_lang', lang); }} catch (e) {{}}
      }}

      var toastTimer = null;
      function showToast(msg) {{
        var t = document.getElementById('toast');
        var tt = document.getElementById('toastText');
        if (!t || !tt) return;
        tt.textContent = msg;
        t.classList.add('is-show');
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {{ t.classList.remove('is-show'); }}, 2000);
      }}

      var langBtn = document.getElementById('langBtn');
      var langMenu = document.getElementById('langMenu');
      if (langBtn && langMenu) {{
        langBtn.addEventListener('click', function (ev) {{
          ev.stopPropagation();
          var open = langMenu.classList.toggle('is-open');
          langBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }});
        var langOpts = langMenu.querySelectorAll('.lang-opt');
        for (var lo = 0; lo < langOpts.length; lo++) {{
          langOpts[lo].addEventListener('click', function () {{
            applyLang(this.getAttribute('data-lang') || 'zh-CN');
            langMenu.classList.remove('is-open');
            langBtn.setAttribute('aria-expanded', 'false');
          }});
        }}
        document.addEventListener('click', function () {{
          langMenu.classList.remove('is-open');
          langBtn.setAttribute('aria-expanded', 'false');
        }});
        document.addEventListener('keydown', function (ev) {{
          if (ev.key === 'Escape') {{
            langMenu.classList.remove('is-open');
            langBtn.setAttribute('aria-expanded', 'false');
          }}
        }});
      }}

      var SKINS = [
        {{ id: 'white', labelKey: 'skin_white', swatchClass: 'is-white' }},
        {{ id: 'warm',  labelKey: 'skin_warm',  swatchClass: 'is-warm' }},
        {{ id: 'glass', labelKey: 'skin_glass', swatchClass: 'is-glass' }}
      ];
      var SKIN_IDS = SKINS.map(function (s) {{ return s.id; }});
      function applySkin(skinId) {{
        var norm = SKIN_IDS.indexOf(skinId) !== -1 ? skinId : 'white';
        document.documentElement.setAttribute('data-skin', norm);
        var btns = document.querySelectorAll('[data-set-skin]');
        for (var i = 0; i < btns.length; i++) {{
          btns[i].classList.toggle('is-active', btns[i].getAttribute('data-set-skin') === norm);
        }}
        try {{
          localStorage.setItem('edgelite_skin', norm);
          localStorage.removeItem('edgelite_theme');
        }} catch (e) {{}}
      }}
      (function () {{
        var sw = document.getElementById('skinSwitch');
        if (sw) {{
          var dict = I18N[currentLang] || I18N['zh-CN'];
          sw.innerHTML = '';
          for (var si = 0; si < SKINS.length; si++) {{
            var def = SKINS[si];
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'skin-opt';
            btn.setAttribute('data-set-skin', def.id);
            var dot = document.createElement('span');
            dot.className = 'skin-swatch ' + def.swatchClass;
            dot.setAttribute('aria-hidden', 'true');
            var lbl = document.createElement('span');
            lbl.setAttribute('data-i18n', def.labelKey);
            lbl.textContent = dict[def.labelKey] || def.id;
            btn.appendChild(dot);
            btn.appendChild(lbl);
            btn.addEventListener('click', (function (id) {{
              return function () {{ applySkin(id); }};
            }})(def.id));
            sw.appendChild(btn);
          }}
        }}
        var cur = 'white';
        try {{
          var s = localStorage.getItem('edgelite_skin');
          if (SKIN_IDS.indexOf(s) !== -1) {{
            cur = s;
          }} else {{
            var legacy = localStorage.getItem('edgelite_theme');
            if (SKIN_IDS.indexOf(legacy) !== -1) cur = legacy;
          }}
        }} catch (e) {{}}
        applySkin(cur);
      }})();
      (function () {{
        var tb = document.querySelector('.topbar');
        if (!tb) return;
        function syncScroll() {{
          tb.classList.toggle('is-scrolled', (window.scrollY || 0) > 8);
        }}
        window.addEventListener('scroll', syncScroll, {{ passive: true }});
        syncScroll();
      }})();

      var skillEditor = document.getElementById('skillEditor');
      var skillMeta = document.getElementById('skillMeta');
      var skillSaveBtn = document.getElementById('skillSaveBtn');
      var skillResetBtn = document.getElementById('skillResetBtn');
      function updateSkillMeta(isDefault, updatedAt) {{
        if (!skillMeta) return;
        var d = I18N[currentLang];
        var tag = isDefault ? d.skill_default_tag : d.skill_custom_tag;
        skillMeta.textContent = 'data/skill_doc.md · ' + tag + (updatedAt ? (' · ' + updatedAt) : '');
      }}
      function loadSkillDoc() {{
        if (!skillEditor) return;
        fetch('/api/skill')
          .then(function (r) {{ return r.json(); }})
          .then(function (data) {{
            if (data && typeof data.content === 'string') {{
              skillEditor.value = data.content;
              updateSkillMeta(!!data.is_default, data.updated_at || '');
            }}
          }})
          .catch(function () {{}});
      }}
      if (skillSaveBtn && skillEditor) {{
        skillSaveBtn.addEventListener('click', function () {{
          var d = I18N[currentLang];
          skillSaveBtn.disabled = true;
          fetch('/api/skill', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{ content: skillEditor.value }})
          }})
            .then(function (r) {{ return r.json().then(function (j) {{ return {{ ok: r.ok, j: j }}; }}); }})
            .then(function (res) {{
              if (res.ok && res.j && res.j.ok) {{
                skillSaveBtn.classList.add('is-saved');
                updateSkillMeta(false, res.j.updated_at || '');
                showToast(d.skill_saved);
                setTimeout(function () {{ skillSaveBtn.classList.remove('is-saved'); }}, 1600);
              }} else {{
                showToast(d.skill_save_err);
              }}
            }})
            .catch(function () {{ showToast(d.skill_save_err); }})
            .finally(function () {{ skillSaveBtn.disabled = false; }});
        }});
      }}
      if (skillResetBtn && skillEditor) {{
        skillResetBtn.addEventListener('click', function () {{
          var d = I18N[currentLang];
          skillResetBtn.disabled = true;
          fetch('/api/skill/reset', {{ method: 'POST' }})
            .then(function (r) {{ return r.json(); }})
            .then(function (data) {{
              if (data && typeof data.content === 'string') {{
                skillEditor.value = data.content;
                updateSkillMeta(true, data.updated_at || '');
                showToast(d.skill_reset_ok);
              }}
            }})
            .catch(function () {{ showToast(d.skill_save_err); }})
            .finally(function () {{ skillResetBtn.disabled = false; }});
        }});
      }}
      loadSkillDoc();

      var hotTrayBtn = document.getElementById('hotTrayBtn');
      if (hotTrayBtn) {{
        hotTrayBtn.addEventListener('click', function () {{
          var d = I18N[currentLang];
          showToast(CTX.trayActive ? d.toast_tray_on : d.toast_tray_off);
        }});
      }}

      var hotStopBtn = document.getElementById('hotStopBtn');
      var stopGuide = document.getElementById('stopGuide');
      var stopGuideClose = document.getElementById('stopGuideClose');
      if (hotStopBtn && stopGuide) {{
        hotStopBtn.addEventListener('click', function () {{
          var open = stopGuide.classList.toggle('is-open');
          hotStopBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }});
      }}
      if (stopGuideClose && stopGuide && hotStopBtn) {{
        stopGuideClose.addEventListener('click', function () {{
          stopGuide.classList.remove('is-open');
          hotStopBtn.setAttribute('aria-expanded', 'false');
        }});
      }}

      function writeClipboard(text, cb) {{
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          navigator.clipboard.writeText(text).then(cb, function () {{
            fallbackCopy(text);
            cb();
          }});
        }} else {{
          fallbackCopy(text);
          cb();
        }}
      }}

      function fallbackCopy(text) {{
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {{ document.execCommand('copy'); }} catch (e) {{}}
        document.body.removeChild(ta);
      }}

      var copyBtns = document.querySelectorAll('[data-copy]');
      for (var c = 0; c < copyBtns.length; c++) {{
        copyBtns[c].addEventListener('click', function () {{
          var btn = this;
          var text = btn.getAttribute('data-copy') || '';
          var d = I18N[currentLang];
          var labelEl = btn.querySelector('[data-i18n="btn_copy"]') || btn.querySelector('span');
          writeClipboard(text, function () {{
            if (labelEl) labelEl.textContent = d.btn_copied;
            showToast(d.btn_copied + ': ' + text);
            setTimeout(function () {{
              if (labelEl) labelEl.textContent = I18N[currentLang].btn_copy;
            }}, 1500);
          }});
        }});
      }}

      var checkSvg = '<svg class="btn-ico-md" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-5"/></svg>';
      var badgeBtns = document.querySelectorAll('[data-copy-badge]');
      for (var b = 0; b < badgeBtns.length; b++) {{
        badgeBtns[b].addEventListener('click', function () {{
          var btn = this;
          var d = I18N[currentLang];
          var labelEl = btn.querySelector('[data-i18n="btn_copy_badge"]');
          var icoWrap = document.getElementById('hotBadgeIco');
          var origIco = icoWrap ? icoWrap.innerHTML : '';
          btn.disabled = true;
          fetch('/api/intro', {{ cache: 'no-store' }})
            .then(function (r) {{
              if (!r.ok) throw new Error('http_' + r.status);
              return r.json();
            }})
            .then(function (data) {{
              if (!data || typeof data.intro !== 'string') throw new Error('bad_payload');
              writeClipboard(data.intro, function () {{
                if (labelEl) labelEl.textContent = d.btn_badge_copied;
                btn.classList.add('is-copied');
                if (icoWrap) icoWrap.innerHTML = checkSvg;
                showToast(data.has_secret ? d.btn_badge_copied : d.toast_intro_no_secret);
                setTimeout(function () {{
                  if (labelEl) labelEl.textContent = I18N[currentLang].btn_copy_badge;
                  btn.classList.remove('is-copied');
                  if (icoWrap) icoWrap.innerHTML = origIco;
                }}, 1800);
              }});
            }})
            .catch(function () {{
              showToast(d.toast_intro_err);
            }})
            .finally(function () {{
              btn.disabled = false;
            }});
        }});
      }}

      window.retryStage = function (stage, btn) {{
        if (btn) btn.disabled = true;
        showToast(I18N[currentLang].toast_recheck);
        fetch('/retry/' + stage, {{ method: 'POST' }})
          .then(function () {{ location.reload(); }})
          .catch(function () {{ if (btn) btn.disabled = false; }});
      }};

      // SSH Backup Tunnel controls (secret-free status only)
      var sshStatePill = document.getElementById('sshStatePill');
      var sshKhPill = document.getElementById('sshKhPill');
      var sshTokPill = document.getElementById('sshTokPill');
      var sshProviderSelect = document.getElementById('sshProviderSelect');
      var sshFeedback = document.getElementById('sshFeedback');
      var sshStartBtn = document.getElementById('sshStartBtn');
      var sshStopBtn = document.getElementById('sshStopBtn');
      var sshRevokeBtn = document.getElementById('sshRevokeBtn');
      var sshPinBtn = document.getElementById('sshPinBtn');
      var sshPinPreview = document.getElementById('sshPinPreview');
      var sshPinList = document.getElementById('sshPinList');
      var sshPinConfirmBtn = document.getElementById('sshPinConfirmBtn');
      var sshPinCancelBtn = document.getElementById('sshPinCancelBtn');
      var sshCustomVpsRow = document.getElementById('sshCustomVpsRow');
      var sshUrlRow = document.getElementById('sshUrlRow');
      var sshPublicUrl = document.getElementById('sshPublicUrl');
      var sshCopyUrlBtn = document.getElementById('sshCopyUrlBtn');
      var sshTokBox = document.getElementById('sshTokBox');
      var sshTokValue = document.getElementById('sshTokValue');
      var sshTokRevealBtn = document.getElementById('sshTokRevealBtn');
      var sshTokCopyBtn = document.getElementById('sshTokCopyBtn');
      var _oneTimeToken = '';
      var _tokRevealed = false;
      var _pendingPinLines = [];
      var _pollTimers = {{}};

      window.copyTextEl = function (elId, btn) {{
        var el = document.getElementById(elId);
        if (!el || !el.textContent) return;
        navigator.clipboard && navigator.clipboard.writeText(el.textContent).then(function () {{
          if (btn) {{ var old = btn.textContent; btn.textContent = 'OK'; setTimeout(function () {{ btn.textContent = old; }}, 1200); }}
        }}).catch(function () {{}});
      }};

      function _lineErr(st) {{
        if (!st) return '';
        var tel = st.telemetry || {{}};
        return st.last_error || tel.last_error_code || '';
      }}

      function _syncCustomVpsRow() {{
        if (!sshCustomVpsRow || !sshProviderSelect) return;
        sshCustomVpsRow.hidden = (sshProviderSelect.value !== 'custom_vps');
      }}

      function _getVpsPayload() {{
        if (!sshProviderSelect || sshProviderSelect.value !== 'custom_vps') return {{}};
        return {{
          private_vps_host: (document.getElementById('vpsHost') || {{}}).value || '',
          private_vps_port: Number((document.getElementById('vpsPort') || {{}}).value || 22),
          private_vps_user: (document.getElementById('vpsUser') || {{}}).value || '',
          private_vps_remote_port: Number((document.getElementById('vpsRemotePort') || {{}}).value || 80),
          identity_file: (document.getElementById('vpsIdentity') || {{}}).value || ''
        }};
      }}

      function _renderOneTimeTok() {{
        if (!sshTokBox || !sshTokValue) return;
        if (!_oneTimeToken) {{
          sshTokBox.hidden = true;
          sshTokValue.textContent = '';
          return;
        }}
        sshTokBox.hidden = false;
        sshTokValue.textContent = _tokRevealed ? _oneTimeToken : '********************';
        if (sshTokRevealBtn) {{
          var d = I18N[currentLang];
          sshTokRevealBtn.textContent = _tokRevealed ? d.btn_hide : d.btn_reveal;
        }}
      }}

      function _clearOneTimeTok() {{
        _oneTimeToken = '';
        _tokRevealed = false;
        _renderOneTimeTok();
      }}

      function _stopPoll(name) {{
        if (_pollTimers[name]) {{ clearInterval(_pollTimers[name]); delete _pollTimers[name]; }}
      }}

      function _startPoll(name) {{
        _stopPoll(name);
        var ticks = 0;
        _pollTimers[name] = setInterval(function () {{
          ticks++;
          fetch('/status?format=json', {{ cache: 'no-store' }})
            .then(function (r) {{ return r.json(); }})
            .then(function (data) {{
              if (!data) return;
              if (name === 'ssh_backup' && data.ssh_backup) {{
                renderSshStatus(data.ssh_backup);
                var st = data.ssh_backup;
                if (st.public_url) {{
                  setSshFeedback('online: ' + st.public_url, 'ok');
                  _stopPoll(name);
                }} else if (!st.running) {{
                  var e = _lineErr(st);
                  setSshFeedback(e ? ('failed: ' + e) : 'stopped', 'err');
                  _stopPoll(name);
                }}
              }} else if (data.lines && data.lines[name]) {{
                renderLineCard(name, data.lines[name]);
                var lst = data.lines[name];
                var fb = document.getElementById('lineFeedback_' + name);
                if (lst.public_url) {{
                  if (fb) {{ fb.textContent = 'online: ' + lst.public_url; fb.className = 'ssh-feedback is-ok'; }}
                  _stopPoll(name);
                }} else if (!lst.running) {{
                  var le = _lineErr(lst);
                  if (fb) {{ fb.textContent = le ? ('failed: ' + le) : 'stopped'; fb.className = 'ssh-feedback is-err'; }}
                  _stopPoll(name);
                }}
              }}
              if (ticks >= 20) _stopPoll(name);
            }})
            .catch(function () {{ if (ticks >= 20) _stopPoll(name); }});
        }}, 1000);
      }}

      function renderLineCard(name, st) {{
        if (!st) return;
        var pill = document.getElementById('lineState_' + name);
        var d = I18N[currentLang];
        if (pill) {{
          pill.textContent = st.running ? d.ssh_state_running : d.ssh_state_stopped;
          pill.className = 'pill ' + (st.running ? 'pill-ok' : 'pill-idle');
        }}
        var row = document.getElementById('lineUrlRow_' + name);
        var val = document.getElementById('lineUrl_' + name);
        if (row && val) {{
          if (st.running && st.public_url) {{
            val.textContent = st.public_url;
            row.hidden = false;
          }} else {{
            val.textContent = '';
            row.hidden = true;
          }}
        }}
        var err = _lineErr(st);
        var fb = document.getElementById('lineFeedback_' + name);
        if (fb && err && !st.running) {{
          fb.textContent = err;
          fb.className = 'ssh-feedback is-err';
        }}
      }}

      function renderSshStatus(st) {{
        if (!st) return;
        var d = I18N[currentLang];
        if (sshStatePill) {{
          sshStatePill.textContent = st.running ? d.ssh_state_running : d.ssh_state_stopped;
          sshStatePill.className = 'pill ' + (st.running ? 'pill-ok' : 'pill-idle');
        }}
        if (sshKhPill) {{
          sshKhPill.textContent = st.known_hosts_configured ? d.ssh_kh_pinned : d.ssh_kh_missing;
          sshKhPill.className = 'pill ' + (st.known_hosts_configured ? 'pill-ok' : 'pill-warn');
        }}
        if (sshTokPill) {{
          var tok = st.token || {{}};
          if (tok.active) {{
            sshTokPill.textContent = 'TTL: ' + (tok.remaining_s || 0) + 's';
            sshTokPill.className = 'pill pill-ok mono';
          }} else {{
            sshTokPill.textContent = d.ssh_tok_none;
            sshTokPill.className = 'pill pill-subtle mono';
          }}
        }}
        if (sshProviderSelect && st.provider) {{
          sshProviderSelect.value = st.provider;
          _syncCustomVpsRow();
        }}
        if (sshUrlRow && sshPublicUrl) {{
          if (st.running && st.public_url) {{
            sshPublicUrl.textContent = st.public_url;
            sshUrlRow.hidden = false;
          }} else {{
            sshPublicUrl.textContent = '';
            sshUrlRow.hidden = true;
          }}
        }}
        var err = _lineErr(st);
        if (err && !st.running && sshFeedback && !sshFeedback.textContent) {{
          setSshFeedback(err, 'err');
        }}
      }}

      function setSshFeedback(msg, kind) {{
        if (!sshFeedback) return;
        sshFeedback.textContent = msg || '';
        sshFeedback.className = 'ssh-feedback' + (kind === 'err' ? ' is-err' : (kind === 'ok' ? ' is-ok' : ''));
      }}

      function refreshSshStatus() {{
        fetch('/status?format=json', {{ cache: 'no-store' }})
          .then(function (r) {{ return r.json(); }})
          .then(function (data) {{
            if (!data) return;
            if (data.ssh_backup) renderSshStatus(data.ssh_backup);
            if (data.lines) {{
              Object.keys(data.lines).forEach(function (k) {{
                if (k !== 'ssh_backup') renderLineCard(k, data.lines[k]);
              }});
            }}
            var upPill = document.getElementById('upstreamPill');
            var upInput = document.getElementById('upstreamUrlInput');
            if (upPill) {{
              var d = I18N[currentLang];
              upPill.textContent = data.upstream_configured ? d.up_configured : d.up_unconfigured;
              upPill.className = 'pill ' + (data.upstream_configured ? 'pill-ok' : 'pill-idle');
            }}
            if (upInput && data.upstream_mcp_url && !upInput.value) {{
              upInput.value = data.upstream_mcp_url;
            }}
          }})
          .catch(function () {{}});
      }}

      if (sshProviderSelect) sshProviderSelect.addEventListener('change', _syncCustomVpsRow);
      if (sshCopyUrlBtn) sshCopyUrlBtn.addEventListener('click', function () {{ window.copyTextEl('sshPublicUrl', sshCopyUrlBtn); }});
      if (sshTokRevealBtn) sshTokRevealBtn.addEventListener('click', function () {{ _tokRevealed = !_tokRevealed; _renderOneTimeTok(); }});
      if (sshTokCopyBtn) sshTokCopyBtn.addEventListener('click', function () {{
        if (!_oneTimeToken) return;
        navigator.clipboard && navigator.clipboard.writeText(_oneTimeToken).then(function () {{
          var old = sshTokCopyBtn.textContent; sshTokCopyBtn.textContent = 'OK'; setTimeout(function () {{ sshTokCopyBtn.textContent = old; }}, 1200);
        }}).catch(function () {{}});
      }});

      if (sshPinBtn) {{
        sshPinBtn.addEventListener('click', function () {{
          var payload = _getVpsPayload();
          payload.mode = 'preview';
          payload.provider = sshProviderSelect ? sshProviderSelect.value : 'localhost.run';
          sshPinBtn.disabled = true;
          setSshFeedback('scanning host key...', '');
          fetch('/api/ssh_backup/pin_host_key', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify(payload)
          }})
            .then(function (r) {{ return r.json().then(function (d) {{ return {{ ok: r.ok, data: d }}; }}); }})
            .then(function (res) {{
              if (res.ok && res.data && res.data.keys && res.data.keys.length) {{
                _pendingPinLines = res.data.keys.map(function (k) {{ return k.line; }});
                if (sshPinList) {{
                  sshPinList.textContent = res.data.keys.map(function (k) {{
                    return k.host + ':' + k.port + ' [' + k.type + '] ' + k.fingerprint;
                  }}).join('\\n');
                }}
                if (sshPinPreview) sshPinPreview.hidden = false;
                setSshFeedback('Review fingerprint and confirm pin', '');
              }} else {{
                setSshFeedback((res.data && (res.data.detail || res.data.error)) || 'keyscan failed', 'err');
              }}
            }})
            .catch(function () {{ setSshFeedback('keyscan request failed', 'err'); }})
            .finally(function () {{ sshPinBtn.disabled = false; }});
        }});
      }}

      if (sshPinCancelBtn) {{
        sshPinCancelBtn.addEventListener('click', function () {{
          _pendingPinLines = [];
          if (sshPinPreview) sshPinPreview.hidden = true;
        }});
      }}

      if (sshPinConfirmBtn) {{
        sshPinConfirmBtn.addEventListener('click', function () {{
          if (!_pendingPinLines.length) return;
          sshPinConfirmBtn.disabled = true;
          fetch('/api/ssh_backup/pin_host_key', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{ mode: 'confirm', key_lines: _pendingPinLines }})
          }})
            .then(function (r) {{ return r.json().then(function (d) {{ return {{ ok: r.ok, data: d }}; }}); }})
            .then(function (res) {{
              if (res.data && res.data.ssh_backup) renderSshStatus(res.data.ssh_backup);
              if (res.ok) {{
                _pendingPinLines = [];
                if (sshPinPreview) sshPinPreview.hidden = true;
                setSshFeedback('Host key pinned', 'ok');
              }} else {{
                setSshFeedback((res.data && (res.data.detail || res.data.error)) || 'pin failed', 'err');
              }}
            }})
            .catch(function () {{ setSshFeedback('pin request failed', 'err'); }})
            .finally(function () {{ sshPinConfirmBtn.disabled = false; }});
        }});
      }}

      if (sshStartBtn) {{
        sshStartBtn.addEventListener('click', function () {{
          var payload = _getVpsPayload();
          var provider = sshProviderSelect ? sshProviderSelect.value : 'localhost.run';
          payload.provider = provider;
          sshStartBtn.disabled = true;
          fetch('/api/ssh_backup/start', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify(payload)
          }})
            .then(function (r) {{ return r.json().then(function (d) {{ return {{ ok: r.ok, data: d }}; }}); }})
            .then(function (res) {{
              if (res.data && res.data.ssh_backup) renderSshStatus(res.data.ssh_backup);
              if (res.ok) {{
                if (res.data && res.data.ephemeral_token) {{
                  _oneTimeToken = res.data.ephemeral_token;
                  _tokRevealed = false;
                  _renderOneTimeTok();
                }}
                setSshFeedback('starting ' + provider + '...', '');
                _startPoll('ssh_backup');
              }} else {{
                _clearOneTimeTok();
                setSshFeedback((res.data && (res.data.detail || res.data.error)) || 'Start refused', 'err');
              }}
            }})
            .catch(function () {{ setSshFeedback('Request failed', 'err'); }})
            .finally(function () {{ sshStartBtn.disabled = false; }});
        }});
      }}

      if (sshStopBtn) {{
        sshStopBtn.addEventListener('click', function () {{
          _stopPoll('ssh_backup');
          sshStopBtn.disabled = true;
          fetch('/api/ssh_backup/stop', {{ method: 'POST' }})
            .then(function (r) {{ return r.json(); }})
            .then(function (d) {{
              _clearOneTimeTok();
              if (d && d.ssh_backup) renderSshStatus(d.ssh_backup);
              setSshFeedback('Stopped & token revoked', 'ok');
            }})
            .catch(function () {{ setSshFeedback('Stop failed', 'err'); }})
            .finally(function () {{ sshStopBtn.disabled = false; }});
        }});
      }}

      if (sshRevokeBtn) {{
        sshRevokeBtn.addEventListener('click', function () {{
          sshRevokeBtn.disabled = true;
          fetch('/api/ssh_backup/revoke', {{ method: 'POST' }})
            .then(function (r) {{ return r.json(); }})
            .then(function (d) {{
              _clearOneTimeTok();
              if (d && d.ssh_backup) renderSshStatus(d.ssh_backup);
              setSshFeedback(d && d.revoked ? 'Ephemeral token revoked' : 'No active token', 'ok');
            }})
            .catch(function () {{ setSshFeedback('Revoke failed', 'err'); }})
            .finally(function () {{ sshRevokeBtn.disabled = false; }});
        }});
      }}

      var upSaveBtn = document.getElementById('upstreamSaveBtn');
      var upProbeBtn = document.getElementById('upstreamProbeBtn');
      var upFb = document.getElementById('upstreamFeedback');
      function _setUpFb(msg, kind) {{
        if (!upFb) return;
        upFb.textContent = msg || '';
        upFb.className = 'ssh-feedback' + (kind === 'err' ? ' is-err' : (kind === 'ok' ? ' is-ok' : ''));
      }}
      if (upSaveBtn) {{
        upSaveBtn.addEventListener('click', function () {{
          var url = ((document.getElementById('upstreamUrlInput') || {{}}).value || '').trim();
          upSaveBtn.disabled = true;
          fetch('/api/config/upstream', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{ upstream_mcp_url: url }})
          }})
            .then(function (r) {{ return r.json().then(function (d) {{ return {{ ok: r.ok, data: d }}; }}); }})
            .then(function (res) {{
              if (res.ok) {{
                _setUpFb(res.data.configured ? ('saved: ' + res.data.upstream_mcp_url) : 'cleared', 'ok');
                refreshSshStatus();
              }} else {{
                _setUpFb((res.data && (res.data.detail || res.data.error)) || 'save failed', 'err');
              }}
            }})
            .catch(function () {{ _setUpFb('request failed', 'err'); }})
            .finally(function () {{ upSaveBtn.disabled = false; }});
        }});
      }}
      if (upProbeBtn) {{
        upProbeBtn.addEventListener('click', function () {{
          var url = ((document.getElementById('upstreamUrlInput') || {{}}).value || '').trim();
          upProbeBtn.disabled = true;
          fetch('/api/config/upstream', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{ action: 'probe', upstream_mcp_url: url }})
          }})
            .then(function (r) {{ return r.json().then(function (d) {{ return {{ ok: r.ok, data: d }}; }}); }})
            .then(function (res) {{
              var d = res.data || {{}};
              _setUpFb(d.ok ? ('reachable HTTP ' + d.status_code) : ('unreachable: ' + (d.error || 'failed')), d.ok ? 'ok' : 'err');
            }})
            .catch(function () {{ _setUpFb('probe request failed', 'err'); }})
            .finally(function () {{ upProbeBtn.disabled = false; }});
        }});
      }}

      window.lineAction = function (lineName, action, btn) {{
        if (btn) btn.disabled = true;
        if (action === 'stop') _stopPoll(lineName);
        var fb = document.getElementById('lineFeedback_' + lineName);
        fetch('/api/lines/' + encodeURIComponent(lineName) + '/' + encodeURIComponent(action), {{ method: 'POST' }})
          .then(function (r) {{ return r.json().then(function (d) {{ return {{ ok: r.ok, data: d }}; }}); }})
          .then(function (res) {{
            var st = (res.data && res.data.status) || {{}};
            renderLineCard(lineName, st);
            if (res.ok) {{
              if (action === 'start') {{
                if (fb) {{ fb.textContent = 'starting...'; fb.className = 'ssh-feedback'; }}
                _startPoll(lineName);
              }} else {{
                if (fb) {{ fb.textContent = action + ': ok'; fb.className = 'ssh-feedback is-ok'; }}
              }}
            }} else {{
              if (fb) {{
                fb.textContent = (res.data && (res.data.detail || res.data.error)) || 'failed';
                fb.className = 'ssh-feedback is-err';
              }}
            }}
          }})
          .catch(function () {{ if (fb) {{ fb.textContent = 'request failed'; fb.className = 'ssh-feedback is-err'; }} }})
          .finally(function () {{ if (btn) btn.disabled = false; }});
      }};

      refreshSshStatus();
      applyLang(currentLang);
    }})();
  </script>
</body>
</html>
"""

class _GatewayHandler(BaseHTTPRequestHandler):
    server: _GatewayHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, code: int, obj: dict[str, Any], *, extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, code: int, content_type: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, code: int, body: str) -> None:
        self._send_bytes(code, "text/html; charset=utf-8", body.encode("utf-8"))

    def _guard(self) -> bool:
        client_ip = self.client_address[0] if self.client_address else ""
        ok, reason = check_loopback_guard(client_ip, self.headers)
        if not ok:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden", "reason": reason})
            return False
        return True

    def _is_proxied_request(self) -> bool:
        for key in self.headers.keys():
            kl = key.lower()
            if kl.startswith("x-forwarded-") or kl in ("cf-connecting-ip", "forwarded"):
                return True
        host_hdr = self.headers.get("Host", "")
        if host_hdr and _extract_host_only(host_hdr) not in ALLOWED_LOOPBACK_HOSTS:
            return True
        return False

    def _extract_bearer_only(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _proxy_to_upstream(self, method: str, path: str, *, strip_auth_token: str | None = None) -> None:
        gw = self.server.gateway
        raw_base = (gw.config.upstream_mcp_url or "").strip().rstrip("/")
        if not raw_base:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "upstream_not_configured", "plane": "public"},
                extra_headers={"Cache-Control": "no-store"},
            )
            return
        try:
            validated_base = validate_upstream_mcp_url(raw_base)
        except ValueError as exc:
            self._send_json(
                HTTPStatus.BAD_GATEWAY,
                {"error": "upstream_url_invalid", "detail": str(exc)},
                extra_headers={"Cache-Control": "no-store"},
            )
            return
        base = normalize_probe_url(validated_base)
        target_url = f"{base}{path}"
        max_body = max(1024, int(getattr(gw.config, "max_proxy_body_bytes", 4 * 1024 * 1024)))
        body_bytes: bytes | None = None
        if method in ("POST", "PUT", "PATCH"):
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                return
            if length < 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                return
            if length > max_body:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {"error": "payload_too_large", "max_bytes": max_body},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            if length > 0:
                body_bytes = self.rfile.read(length)
        hdrs = {"Accept": self.headers.get("Accept", "application/json")}
        if self.headers.get("Content-Type"):
            hdrs["Content-Type"] = self.headers["Content-Type"]
        # Strip/isolate gateway ephemeral ssh_token before forwarding Authorization upstream
        auth_hdr = self.headers.get("Authorization", "")
        if auth_hdr:
            fwd_auth = True
            if strip_auth_token and auth_hdr.lower().startswith("bearer "):
                cand = auth_hdr[7:].strip()
                if hmac.compare_digest(cand, strip_auth_token):
                    fwd_auth = False
            if fwd_auth:
                hdrs["Authorization"] = auth_hdr
        req = urllib.request.Request(target_url, data=body_bytes, headers=hdrs, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=30.0) as resp:
                ctype = resp.headers.get("Content-Type", "application/json; charset=utf-8")
                is_sse = "text/event-stream" in ctype.lower()
                is_chunked = (resp.headers.get("Transfer-Encoding") or "").lower() == "chunked"
                if is_sse or is_chunked:
                    self.send_response(resp.status)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Cache-Control", "no-cache, no-store")
                    self.send_header("X-Accel-Buffering", "no")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    while True:
                        chunk = resp.read(8192)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
                else:
                    raw = resp.read(max_body + 1)
                    if len(raw) > max_body:
                        self._send_json(
                            HTTPStatus.BAD_GATEWAY,
                            {"error": "upstream_response_too_large"},
                            extra_headers={"Cache-Control": "no-store"},
                        )
                        return
                    self._send_bytes(resp.status, ctype, raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read(max_body) if exc.fp else b'{"error":"upstream_error"}'
            self._send_bytes(exc.code, exc.headers.get("Content-Type", "application/json; charset=utf-8"), raw)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:
            self._send_json(
                HTTPStatus.BAD_GATEWAY,
                {"error": "upstream_unreachable", "detail": type(exc).__name__},
                extra_headers={"Cache-Control": "no-store"},
            )

    def _handle_public_plane(self, method: str, path: str) -> None:
        gw = self.server.gateway
        ssh = gw.ssh_backup
        m = (method or "").upper()
        p = (path or "").split("?", 1)[0]

        # Even if ssh_backup.py is uninstalled, lock admin prefixes (403) and serve sanitized /health (200)
        if ssh is None:
            if p == "/" or any(p == pref or p.startswith(pref) for pref in _ADMIN_ONLY_FALLBACK):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden", "reason": "admin_route_forbidden_on_public_plane"},
                )
                return
            if p == "/health" and m == "GET":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "plane": "public",
                        "uptime_s": round(time.monotonic() - gw._started_mono, 3),
                    },
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            if p == "/mcp" or p.startswith("/.well-known/oauth-") or p.startswith("/oauth/"):
                if p.startswith("/.well-known/oauth-") or p.startswith("/oauth/"):
                    if not gw.config.oauth_enabled:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "oauth_disabled"})
                        return
                handler = gw.upstream_handlers.get("mcp")
                if handler is not None and p == "/mcp":
                    body: dict[str, Any] = {}
                    if m in ("POST", "PUT", "PATCH"):
                        try:
                            body = self._read_json_body()
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                            return
                    code, resp = handler(path, m, body)
                    self._send_json(code, resp, extra_headers={"Cache-Control": "no-store"})
                    return
                self._proxy_to_upstream(m, path)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_allowlisted"})
            return

        peer_ip = self.client_address[0] if self.client_address else "unknown"
        trusted_proxies = set(getattr(gw.config, "trusted_proxy_ips", ()) or ())
        if peer_ip in trusted_proxies:
            client_key = (
                self.headers.get("CF-Connecting-IP")
                or (self.headers.get("X-Forwarded-For", "").split(",")[0].strip())
                or peer_ip
            )
        else:
            client_key = peer_ip
        allowed, retry_after = ssh.rate_limiter.allow(client_key)
        if not allowed:
            ssh.telemetry.inc("rate_limited")
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "rate_limited", "retry_after_s": retry_after},
                extra_headers={"Retry-After": str(retry_after)},
            )
            return

        dec = ssh.route_policy.evaluate(m, path)
        if not dec.allowed:
            ssh.telemetry.inc("route_denied")
            self._send_json(
                HTTPStatus(dec.status_code),
                {"error": "forbidden" if dec.status_code == 403 else dec.reason, "reason": dec.reason},
            )
            return

        if dec.route_kind == "health":
            ssh.telemetry.inc("route_allowed")
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "plane": "ssh_backup",
                    "uptime_s": round(time.monotonic() - gw._started_mono, 3),
                },
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        verified_tok: str | None = None
        if dec.requires_token:
            tok = self._extract_bearer_only()
            ok, reason = ssh.token_manager.verify(tok, required_scope="ssh_backup:mcp")
            if not ok:
                ssh.telemetry.inc("auth_denied")
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "unauthorized", "reason": reason},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            verified_tok = tok
            ssh.telemetry.inc("auth_ok")

        ssh.telemetry.inc("route_allowed")
        if dec.route_kind == "mcp":
            handler = gw.upstream_handlers.get("mcp")
            if handler is not None:
                body = {}
                if m in ("POST", "PUT", "PATCH"):
                    try:
                        body = self._read_json_body()
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                code, resp = handler(path, m, body)
                self._send_json(code, resp, extra_headers={"Cache-Control": "no-store"})
                return
            if gw.config.upstream_mcp_url:
                self._proxy_to_upstream(m, path, strip_auth_token=verified_tok)
                return
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "mcp_upstream_not_registered", "plane": "ssh_backup"},
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if dec.route_kind == "oauth_discovery":
            if gw.config.upstream_mcp_url:
                self._proxy_to_upstream(m, path)
                return
            self._send_json(
                HTTPStatus.OK,
                {"issuer": "ssh_backup", "token_endpoint": "/oauth/token"},
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if dec.route_kind == "oauth_token" and gw.config.upstream_mcp_url:
            self._proxy_to_upstream(m, path)
            return

        self._send_json(HTTPStatus.NOT_IMPLEMENTED, {"error": "not_implemented"})

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _extract_secret(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return self.headers.get("X-Recover-Secret", "").strip()

    def _handle_sse(self) -> None:
        gw = self.server.gateway
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        sub = gw._sse.subscribe()
        try:
            init_frame = (
                f"event: ready\n"
                f"data: {json.dumps({'epoch': gw.seq_store.current()[0], 'seq': gw.seq_store.current()[1]})}\n\n"
            )
            self.wfile.write(init_frame.encode("utf-8"))
            self.wfile.flush()

            max_wait = gw.config.sse_heartbeat_s
            while not gw._stopping.is_set():
                try:
                    msg = sub.get(timeout=min(0.25, max_wait))
                    frame = (
                        f"id: {msg['id']}\n"
                        f"event: {msg['event']}\n"
                        f"data: {json.dumps(msg['data'], ensure_ascii=False)}\n\n"
                    )
                    self.wfile.write(frame.encode("utf-8"))
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return
        finally:
            gw._sse.unsubscribe(sub)

    def _dispatch_declarative(self, method: str, path: str) -> None:
        gw = self.server.gateway
        rule, err = gw.router.match(path, method)
        if rule is None:
            code = HTTPStatus.METHOD_NOT_ALLOWED if err == "method_not_allowed" else HTTPStatus.NOT_FOUND
            self._send_json(code, {"error": err})
            return
        if rule.auth_policy == "bearer":
            provided = self._extract_secret()
            if not provided or not hmac.compare_digest(provided, gw.config.recover_secret):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return
        handler = gw.upstream_handlers.get(rule.upstream_id)
        if handler is None:
            self._send_json(
                HTTPStatus.BAD_GATEWAY,
                {"error": "upstream_not_registered", "upstream_id": rule.upstream_id},
            )
            return
        upstream_path = gw.router.resolve_upstream_path(rule, path)
        body = {}
        if method in ("POST", "PUT", "PATCH"):
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
        code, resp = handler(upstream_path, method, body)
        self._send_json(code, resp)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if self._is_proxied_request():
            self._handle_public_plane("GET", path)
            return
        if not self._guard():
            return
        qs = parse_qs(parsed.query)
        gw = self.server.gateway

        if path == "/health":
            gw.sync_channels_from_lines()
            epoch, seq = gw.seq_store.current()
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "epoch": epoch,
                    "seq": seq,
                    "active_channels": len(gw.registry.active_url_set()),
                    "uptime_s": round(time.monotonic() - gw._started_mono, 3),
                },
            )
            return

        if path == "/status":
            payload = gw.status_payload()
            fmt = (qs.get("format", [""])[0] or "").lower()
            accept = self.headers.get("Accept", "").lower()
            wants_html = fmt == "html" or (fmt != "json" and "text/html" in accept)
            if wants_html:
                self._send_html(HTTPStatus.OK, _render_status_html(payload))
            else:
                self._send_json(HTTPStatus.OK, payload)
            return

        if path == "/favicon.svg":
            self._send_bytes(HTTPStatus.OK, "image/svg+xml; charset=utf-8", _load_icon_svg())
            return

        if path == "/icon.png":
            png_bytes = _load_icon_png()
            if png_bytes:
                self._send_bytes(HTTPStatus.OK, "image/png", png_bytes)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "icon_not_found"})
            return

        if path == "/manifest.json":
            raw = json.dumps(_web_manifest(), ensure_ascii=False).encode("utf-8")
            self._send_bytes(HTTPStatus.OK, "application/manifest+json; charset=utf-8", raw)
            return

        if path == "/skill":
            doc = gw.get_skill_doc()
            raw = doc["content"].encode("utf-8")
            self._send_bytes(HTTPStatus.OK, "text/markdown; charset=utf-8", raw)
            return

        if path == "/api/config/upstream":
            self._send_json(
                HTTPStatus.OK,
                {
                    "upstream_mcp_url": gw.config.upstream_mcp_url or "",
                    "configured": bool(gw.config.upstream_mcp_url),
                },
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if path == "/api/lines":
            self._send_json(
                HTTPStatus.OK,
                {"lines": gw.lines_status()},
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if path == "/api/skill":
            self._send_json(HTTPStatus.OK, gw.get_skill_doc())
            return

        if path == "/api/intro":
            # Extra strict loopback check: never allow proxy headers or non-loopback IPs
            client_ip = self.client_address[0] if self.client_address else ""
            if not _is_loopback_ip(client_ip):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden", "reason": "non_loopback_client"},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            for hk in self.headers.keys():
                hkl = hk.lower()
                if hkl in ("x-forwarded-for", "cf-connecting-ip", "forwarded") or hkl.startswith("x-forwarded-"):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"error": "forbidden", "reason": f"forbidden_header:{hkl}"},
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return
            self._send_json(
                HTTPStatus.OK,
                gw.build_intro_payload(),
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if path.startswith("/assets/"):
            asset_name = path[len("/assets/") :]
            data = _load_hero_asset(asset_name)
            if data is not None:
                self._send_bytes(HTTPStatus.OK, "image/png", data)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "asset_not_found"})
            return

        if path == "/events":
            self._handle_sse()
            return

        self._dispatch_declarative("GET", path)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if self._is_proxied_request():
            self._handle_public_plane("POST", path)
            return
        if not self._guard():
            return
        gw = self.server.gateway

        if path == "/api/skill":
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            content = body.get("content")
            if not isinstance(content, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "content must be a string"})
                return
            raw_bytes = content.encode("utf-8")
            if len(raw_bytes) > MAX_SKILL_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "skill doc exceeds 64KB limit"})
                return
            saved = gw.save_skill_doc(content)
            self._send_json(HTTPStatus.OK, saved)
            return

        if path == "/api/skill/reset":
            self._send_json(HTTPStatus.OK, gw.reset_skill_doc())
            return

        if path.startswith("/api/lines/"):
            parts = [p for p in path[len("/api/lines/") :].split("/") if p]
            if len(parts) != 2:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "invalid_line_endpoint"})
                return
            lname, action = parts
            line_obj = gw.lines.get(lname)
            if line_obj is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "line_not_installed", "line": lname})
                return
            if action == "start":
                try:
                    res = line_obj.start()
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": str(exc), "detail": str(exc), "status": line_obj.status()},
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "line": lname, "result": res, "status": line_obj.status()},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            if action == "stop":
                line_obj.stop()
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "line": lname, "status": line_obj.status()},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            if action == "revoke":
                rev_fn = getattr(line_obj, "revoke", None)
                if not callable(rev_fn):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "revoke_not_supported", "line": lname})
                    return
                revoked = bool(rev_fn())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "line": lname, "revoked": revoked, "status": line_obj.status()},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_action", "action": action})
            return

        if path == "/api/ssh_backup/revoke":
            if gw.ssh_backup is None or gw.ssh_token_manager is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "line_not_installed", "line": "ssh_backup"})
                return
            revoked = gw.ssh_token_manager.revoke()
            if revoked:
                gw.ssh_backup.telemetry.inc("tokens_revoked")
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "revoked": revoked, "ssh_backup": gw.ssh_backup.status()},
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if path == "/api/ssh_backup/stop":
            if gw.ssh_backup is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "line_not_installed", "line": "ssh_backup"})
                return
            gw.ssh_backup.stop()
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "ssh_backup": gw.ssh_backup.status()},
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if path == "/api/config/upstream":
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            action = str(body.get("action") or "save").strip().lower()
            raw_url = str(body.get("upstream_mcp_url") or "").strip()
            if action == "probe":
                result = gw.probe_upstream_mcp_url(raw_url or gw.config.upstream_mcp_url)
                self._send_json(HTTPStatus.OK, result, extra_headers={"Cache-Control": "no-store"})
                return
            try:
                saved = gw.set_upstream_mcp_url(raw_url)
            except ValueError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": str(exc), "detail": str(exc)},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "upstream_mcp_url": saved or "", "configured": bool(saved)},
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if path == "/api/ssh_backup/pin_host_key":
            if gw.ssh_backup is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "line_not_installed", "line": "ssh_backup"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            _ssh_mod = _load_optional_module("ssh_backup")
            if _ssh_mod is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "line_not_installed", "line": "ssh_backup"})
                return
            mode = str(body.get("mode") or "preview").strip().lower()
            if mode == "confirm":
                lines_in = body.get("key_lines") or []
                if not isinstance(lines_in, list) or not lines_in:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "key_lines_required"}, extra_headers={"Cache-Control": "no-store"})
                    return
                kh_path = gw.ssh_backup.config.known_hosts_path or (gw.state_dir / "state" / "known_hosts")
                try:
                    pin_res = _ssh_mod.pin_host_keys(kh_path, lines_in)
                    gw.ssh_backup.config.known_hosts_path = Path(kh_path)
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": str(exc), "detail": str(exc), "ssh_backup": gw.ssh_backup.status()},
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, **pin_res, "ssh_backup": gw.ssh_backup.status()},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            provider = str(body.get("provider") or gw.ssh_backup.config.provider or "").strip()
            try:
                vps_port = int(body.get("private_vps_port") or gw.ssh_backup.config.private_vps_port or 22)
                vps_rport = int(body.get("private_vps_remote_port") or gw.ssh_backup.config.private_vps_remote_port or 80)
                prev = _ssh_mod.preview_host_keys(
                    provider,
                    private_vps_host=str(body.get("private_vps_host") or gw.ssh_backup.config.private_vps_host or "").strip() or None,
                    private_vps_port=vps_port,
                    private_vps_user=str(body.get("private_vps_user") or gw.ssh_backup.config.private_vps_user or "").strip() or None,
                    private_vps_remote_port=vps_rport,
                )
            except Exception as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": str(exc), "detail": str(exc), "ssh_backup": gw.ssh_backup.status()},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True, **prev}, extra_headers={"Cache-Control": "no-store"})
            return

        if path == "/api/ssh_backup/start":
            if gw.ssh_backup is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "line_not_installed", "line": "ssh_backup"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            _ssh_mod = _load_optional_module("ssh_backup")
            if _ssh_mod is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "line_not_installed", "line": "ssh_backup"})
                return
            import dataclasses as _dc

            provider = str(body.get("provider") or gw.ssh_backup.config.provider or "").strip()
            cur_cfg = gw.ssh_backup.config
            try:
                staged_cfg = _dc.replace(cur_cfg, provider=provider)
                if provider == "custom_vps":
                    vps_port = int(body.get("private_vps_port") or cur_cfg.private_vps_port or 22)
                    vps_rport = int(body.get("private_vps_remote_port") or cur_cfg.private_vps_remote_port or 80)
                    vps_host = str(body.get("private_vps_host") or cur_cfg.private_vps_host or "").strip() or None
                    vps_user = str(body.get("private_vps_user") or cur_cfg.private_vps_user or "").strip() or None
                    raw_id = str(body.get("identity_file") or "").strip()
                    id_path = _validate_identity_file(raw_id) if raw_id else cur_cfg.identity_file
                    staged_cfg = _dc.replace(
                        staged_cfg,
                        private_vps_host=vps_host,
                        private_vps_port=vps_port,
                        private_vps_user=vps_user,
                        private_vps_remote_port=vps_rport,
                        identity_file=id_path,
                    )
                _ssh_mod.validate_ssh_target(
                    staged_cfg.provider,
                    private_vps_host=staged_cfg.private_vps_host,
                    private_vps_port=staged_cfg.private_vps_port,
                    private_vps_user=staged_cfg.private_vps_user,
                    private_vps_remote_port=staged_cfg.private_vps_remote_port,
                )
            except Exception as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "error": str(exc),
                        "detail": f"Invalid SSH backup configuration: {exc}",
                        "ssh_backup": gw.ssh_backup.status(),
                    },
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            # Atomic commit: only mutate live config after full staged validation passes
            gw.ssh_backup.config = staged_cfg
            try:
                res = gw.ssh_backup.start()
            except Exception as exc:
                gw.ssh_backup.config = cur_cfg
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "error": str(exc),
                        "detail": f"Refused to start SSH backup: {exc}",
                        "ssh_backup": gw.ssh_backup.status(),
                    },
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            resp_payload = {
                "ok": True,
                "provider": res.get("provider"),
                "token": res.get("token"),
                "ssh_backup": gw.ssh_backup.status(),
            }
            if res.get("ephemeral_token"):
                resp_payload["ephemeral_token"] = res["ephemeral_token"]
            self._send_json(
                HTTPStatus.OK,
                resp_payload,
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if path.startswith("/retry/"):
            stage = path[len("/retry/") :].strip("/")
            result = gw.retry_stage(stage)
            if result is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_stage", "stage": stage})
                return
            self._send_json(HTTPStatus.OK, result.to_dict())
            return

        if path == "/recover":
            provided = self._extract_secret()
            if not provided or not hmac.compare_digest(provided, gw.config.recover_secret):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            urls = body.get("urls")
            if urls is None:
                urls = sorted(gw.registry.active_url_set())
            if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "urls must be a list of strings"})
                return
            reason = str(body.get("reason", "manual_recover"))
            gw.reconciler.submit(urls, meta={"reason": reason})
            gw.reconciler.force_reconcile(meta={"reason": reason})
            gw._sse.publish("recover_requested", {"urls": urls, "reason": reason})
            self._send_json(
                HTTPStatus.ACCEPTED,
                {
                    "accepted": True,
                    "coalesced_urls": sorted(set(urls)),
                    "sink": gw.sink.inbox_path.name,
                },
            )
            return

        self._dispatch_declarative("POST", path)


UpstreamHandler = Callable[[str, str, dict[str, Any]], tuple[int, dict[str, Any]]]


class EdgeGatewayV4:
    """Runnable v4 gateway orchestrating all 6 carriers."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        router: DeclarativeRouter | None = None,
        registry: PeerChannelRegistry | None = None,
        upstream_handlers: dict[str, UpstreamHandler] | None = None,
        presence: PresenceAdapter | None = None,
    ) -> None:
        self.config = config
        self.router = router if router is not None else DeclarativeRouter()
        self.registry = registry if registry is not None else PeerChannelRegistry()
        self.upstream_handlers: dict[str, UpstreamHandler] = dict(upstream_handlers or {})
        self.state_dir = Path(config.state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.presence: PresenceAdapter = (
            presence if presence is not None else build_presence_adapter(self.state_dir)
        )
        self.seq_store = SequenceStore(self.state_dir / "sequence.json")
        self.sink = RecoverySink(
            self.state_dir / "inbox.jsonl",
            secret=config.recover_secret,
            recipient=config.break_glass_email or "local-inbox",
        )
        self._sse = _SSEBroker()
        self._stopping = threading.Event()
        self._started_mono = time.monotonic()
        self._last_exception = ""
        self._stages: dict[str, StageResult] = {}
        self._server: _GatewayHTTPServer | None = None
        self._thread: threading.Thread | None = None

        self.reconciler = RouteReconciler(
            dispatch_fn=self._dispatch_recovery,
            config=config.reconciler,
        )
        # Dynamic optional discovery of independent channel lines (zero crash if deleted)
        self.lines: dict[str, Any] = {}
        self.ssh_token_manager: Any | None = None
        self.ssh_backup: Any | None = None

        _cf_mod = _load_optional_module("cloudflared_line")
        if _cf_mod is not None:
            cf_cfg = config.cloudflared or _cf_mod.CloudflaredConfig()
            self.lines["cloudflared"] = _cf_mod.CloudflaredLine(
                state_dir=self.state_dir,
                local_port=config.port or 18090,
                config=cf_cfg,
            )

        _ng_mod = _load_optional_module("ngrok_line")
        if _ng_mod is not None:
            ng_cfg = config.ngrok or _ng_mod.NgrokConfig()
            self.lines["ngrok"] = _ng_mod.NgrokLine(
                state_dir=self.state_dir,
                local_port=config.port or 18090,
                config=ng_cfg,
            )

        self.config_path = self.state_dir / "config.json"
        if not self.config.upstream_mcp_url and self.config_path.is_file():
            try:
                _loaded = json.loads(self.config_path.read_text(encoding="utf-8-sig"))
                if isinstance(_loaded, dict) and _loaded.get("upstream_mcp_url"):
                    _cand = validate_upstream_mcp_url(str(_loaded["upstream_mcp_url"]))
                    self.config.upstream_mcp_url = _cand or None
            except Exception:
                self.config.upstream_mcp_url = None

        _ssh_mod = _load_optional_module("ssh_backup")
        if _ssh_mod is not None:
            ssh_cfg = config.ssh_backup or _ssh_mod.SshBackupConfig()
            if ssh_cfg.known_hosts_path is None:
                ssh_cfg.known_hosts_path = self.state_dir / "state" / "known_hosts"
            self.ssh_token_manager = _ssh_mod.EphemeralTokenManager(
                default_ttl_s=ssh_cfg.token_ttl_s,
                forbidden_secrets=lambda: [self.config.recover_secret],
            )
            self.ssh_backup = _ssh_mod.SshBackupTunnelRunner(
                state_dir=self.state_dir,
                local_port=config.port or 18090,
                config=ssh_cfg,
                token_manager=self.ssh_token_manager,
            )
            self.lines["ssh_backup"] = self.ssh_backup

    def set_upstream_mcp_url(self, raw_url: str | None) -> str | None:
        cleaned = validate_upstream_mcp_url(raw_url)
        self.config.upstream_mcp_url = cleaned or None
        existing: dict[str, Any] = {}
        if self.config_path.is_file():
            try:
                loaded = json.loads(self.config_path.read_text(encoding="utf-8-sig"))
                if isinstance(loaded, dict):
                    existing = loaded
            except Exception:
                existing = {}
        if cleaned:
            existing["upstream_mcp_url"] = cleaned
        else:
            existing.pop("upstream_mcp_url", None)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, self.config_path)
        return self.config.upstream_mcp_url

    def probe_upstream_mcp_url(self, raw_url: str | None, timeout_s: float = 3.0) -> dict[str, Any]:
        import urllib.error as _ue
        import urllib.request as _ur

        raw = (raw_url or "").strip()
        if not raw:
            return {"ok": False, "error": "upstream_not_configured", "probed_url": ""}
        try:
            cleaned = validate_upstream_mcp_url(raw)
        except ValueError as exc:
            return {"ok": False, "error": str(exc), "probed_url": raw}
        probed = normalize_probe_url(cleaned)
        opener = _ur.build_opener(_ur.ProxyHandler({}))
        req = _ur.Request(probed, method="GET")
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                return {"ok": True, "status_code": int(resp.status), "probed_url": probed}
        except _ue.HTTPError as exc:
            return {"ok": True, "status_code": int(exc.code), "probed_url": probed}
        except Exception as exc:
            return {"ok": False, "error": type(exc).__name__, "probed_url": probed}

    def sync_channels_from_lines(self) -> dict[str, dict[str, Any]]:
        """Mirror real line state/URLs into `PeerChannelRegistry`.

        Strictly distinguishes `running` (process alive -> DEGRADED until verified)
        from `ready_verified` (end-to-end reachability probe succeeded -> OK).
        """
        out: dict[str, dict[str, Any]] = {}
        for name, obj in self.lines.items():
            try:
                st = obj.status()
            except Exception as exc:
                st = {"line": name, "running": False, "ready_verified": False, "last_error": type(exc).__name__}
            out[name] = st
            running = bool(st.get("running"))
            ready_verified = bool(st.get("ready_verified"))
            pub_url = (st.get("public_url") or "").strip()
            last_err = str(st.get("last_error") or "")
            if running and pub_url:
                health = HealthState.OK if ready_verified else HealthState.DEGRADED
                self.registry.register(
                    PeerChannel(
                        id=name,
                        kind=name,
                        url=pub_url,
                        caps=frozenset({"mcp", "public_ingress"}),
                        state=health,
                        last_error=last_err,
                    )
                )
            else:
                self.registry.remove(name)
        return out

    def lines_status(self) -> dict[str, dict[str, Any]]:
        return self.sync_channels_from_lines()

    @property
    def port(self) -> int:
        if self._server is None:
            return 0
        return int(self._server.server_address[1])

    def _dispatch_recovery(self, urls: frozenset[str], meta: dict[str, Any]) -> bool:
        epoch, seq = self.seq_store.next_seq()
        record = self.sink.write(epoch=epoch, seq=seq, urls=urls, meta=meta)
        self._stages["recovery"] = StageResult(
            stage="recovery",
            state=HealthState.OK,
            reason="delivered",
            detail=f"已投递序号 ({epoch}, {seq})",
        )
        self._sse.publish(
            "route_recovered",
            {"epoch": epoch, "seq": seq, "urls": record["urls"]},
        )
        return True

    def start(self) -> "EdgeGatewayV4":
        results = run_self_checks(self.config, self.router, self.registry)
        for r in results:
            self._stages[r.stage] = r
            if r.state == HealthState.FAILED:
                self._last_exception = f"{r.stage}: {r.reason} ({r.detail})"
        if any(r.state == HealthState.FAILED for r in results):
            raise SelfCheckError(results)

        self._stages["recovery"] = StageResult(
            stage="recovery",
            state=HealthState.SUSPENDED,
            reason="passive_idle",
            detail="被动待命（仅在授权请求后投递）",
        )

        self._stopping.clear()
        self.reconciler.start()
        self._server = _GatewayHTTPServer(
            (self.config.host, self.config.port), _GatewayHandler, self
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="v4-gateway-http", daemon=True
        )
        self._thread.start()
        return self

    def stop(self, timeout_s: float = 5.0) -> None:
        self._stopping.set()
        for line_obj in self.lines.values():
            try:
                line_obj.stop(timeout_s=min(3.0, timeout_s))
            except Exception:
                pass
        self.reconciler.stop(timeout_s=timeout_s)
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=timeout_s)
            self._thread = None

    def retry_stage(self, stage: str) -> StageResult | None:
        if stage == "env":
            res = run_stage("env", lambda: _check_env(self.config), recoverable=False)
        elif stage == "channels":
            self.sync_channels_from_lines()
            res = run_stage("channels", lambda: _check_channels(self.registry), recoverable=True)
        elif stage == "auth":
            res = run_stage("auth", lambda: _check_auth(self.config), recoverable=False)
        elif stage == "recovery":
            snap = self.reconciler.snapshot()
            if snap["last_error"]:
                res = StageResult(
                    stage="recovery",
                    state=HealthState.DEGRADED,
                    reason="retry_scheduled",
                    detail=f"已触发重试：{snap['last_error']}",
                )
            else:
                res = StageResult(
                    stage="recovery",
                    state=HealthState.OK,
                    reason="ready",
                    detail="投递队列正常",
                )
            self.reconciler.force_reconcile(meta={"reason": "manual_retry"})
        else:
            return None
        self._stages[stage] = res
        if res.state == HealthState.FAILED:
            self._last_exception = f"{stage}: {res.reason} ({res.detail})"
        return res

    def _skill_doc_path(self) -> Path:
        return self.state_dir / "skill_doc.md"

    def get_skill_doc(self) -> dict[str, Any]:
        p = self._skill_doc_path()
        if p.exists() and p.is_file():
            try:
                txt = p.read_text(encoding="utf-8-sig")
                ts = _iso_utc(p.stat().st_mtime)
                return {"content": txt, "updated_at": ts, "is_default": False}
            except OSError:
                pass
        return {"content": DEFAULT_SKILL_DOC_MD, "updated_at": "", "is_default": True}

    def save_skill_doc(self, content: str) -> dict[str, Any]:
        p = self._skill_doc_path()
        _atomic_write_utf8(p, content)
        raw_len = len(content.encode("utf-8"))
        return {"ok": True, "updated_at": _iso_utc(p.stat().st_mtime), "bytes": raw_len}

    def reset_skill_doc(self) -> dict[str, Any]:
        p = self._skill_doc_path()
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
        return {"ok": True, "is_default": True, "content": DEFAULT_SKILL_DOC_MD, "updated_at": ""}

    def build_intro_payload(self) -> dict[str, Any]:
        """Build loopback-only intro letter payload reading live URL and data\\secret.txt."""
        endpoint = f"http://127.0.0.1:{self.port or 18090}"
        loopback_only = True
        for ch in self.registry.list_channels():
            snap = ch.snapshot()
            try:
                st = HealthState(snap.get("state", HealthState.SUSPENDED.value))
            except ValueError:
                st = HealthState.SUSPENDED
            ch_url = str(snap.get("url") or "").strip().rstrip("/")
            if st == HealthState.OK and _is_public_https(ch_url):
                endpoint = ch_url
                loopback_only = False
                break
        if loopback_only:
            for line_st in self.lines_status().values():
                if line_st.get("running") and _is_public_https(str(line_st.get("public_url") or "")):
                    endpoint = str(line_st["public_url"]).strip().rstrip("/")
                    loopback_only = False
                    break

        secret_path = self.state_dir / "secret.txt"
        secret_val = ""
        if secret_path.exists() and secret_path.is_file():
            try:
                secret_val = secret_path.read_text(encoding="utf-8-sig").strip()
            except OSError:
                secret_val = ""

        has_secret = bool(secret_val)
        if has_secret:
            auth_line = f"密钥: Authorization: Bearer {secret_val}"
        else:
            auth_line = "密钥: [错误] 未找到本机 data\\secret.txt，请检查安装目录或重新初始化服务"

        mode_note = (
            "公网状态: 仅本机回环可用（loopback_only=true，无活跃公网入口）"
            if loopback_only
            else "公网状态: 活跃公网 HTTPS 入口已就绪"
        )
        lines = [
            "=== EdgeLite v4.1 介绍函 ===",
            f"服务标识: EdgeLite v4.1 (app_id: {APP_IDENTITY['app_id']})",
            f"URL: {endpoint}",
            mode_note,
            auth_line,
            "基础协议: HTTP/JSON, /health 健康检查",
            f"下一步: 接入后请携带上述密钥访问 {endpoint}/skill 获取完整操作技能文档",
            "安全提示: 此介绍函含访问密钥，仅发送给你信任的客户端或智能体，请勿公开分享",
        ]
        return {
            "intro": "\n".join(lines),
            "has_secret": has_secret,
            "endpoint": endpoint,
            "loopback_only": loopback_only,
        }

    def status_payload(self) -> dict[str, Any]:
        default_recovery = StageResult(
            stage="recovery",
            state=HealthState.SUSPENDED,
            reason="passive_idle",
            detail="被动待命",
        )
        snap = self.reconciler.snapshot()
        last_exc = self._last_exception or snap.get("last_error") or ""
        lstatus = self.lines_status()
        ssh_st = lstatus.get("ssh_backup")
        return {
            "host": self.config.host,
            "port": self.port,
            "pid": os.getpid(),
            "uptime_s": round(time.monotonic() - self._started_mono, 3),
            "stages": {
                "env": self._stages.get("env", default_recovery).to_dict(),
                "channels": self._stages.get("channels", default_recovery).to_dict(),
                "auth": self._stages.get("auth", default_recovery).to_dict(),
                "recovery": self._stages.get("recovery", default_recovery).to_dict(),
            },
            "last_exception": last_exc,
            "cursor": list(self.seq_store.current()),
            "reconciler": snap,
            "channels": [c.snapshot() for c in self.registry.list_channels()],
            "optional_plugins": {
                "custom_domain": bool(self.config.custom_domain),
                "named_tunnel": bool(self.config.named_tunnel_cmd),
                "break_glass_email": bool(self.config.break_glass_email),
                "ssh_backup": bool(ssh_st and ssh_st.get("running")),
            },
            "lines": lstatus,
            "ssh_backup": ssh_st,
            "upstream_configured": bool(self.config.upstream_mcp_url),
            "upstream_mcp_url": self.config.upstream_mcp_url or "",
            "app_identity": dict(APP_IDENTITY),
            "presence": self.presence.describe(),
            "distribution": _load_distribution_summary(self.state_dir),
        }
