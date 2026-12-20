"""Physically Isolated Control & UI Plane (D:\\pc-edge-gateway\\console_server.py, 127.0.0.1:18081).

Strict fault-domain & security isolation:
- Runs as an independent process bound strictly to loopback 127.0.0.1:18081 (NEVER forwarded by ngrok/cloudflared).
- Hosts /_console, /_console/icon*, and /_api/* completely separate from gateway_server.py (:18080).
- Restarting or crashing console_server.py NEVER interrupts public proxy traffic, tunnels, or PC Bridge.
- Conversely, if gateway_server.py (:18080) or tunnels crash, this console remains 100% reachable to inspect & recover them.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import ingress_setup  # noqa: E402
import module_manager  # noqa: E402
import plane_manager  # noqa: E402
import route_notifier  # noqa: E402

CONSOLE_VERSION = "1.2.0"
SERVICE_REGISTRY_PATH = BASE_DIR / "state" / "service_registry.json"
_TASKHUB_PROXY_RESP_HDRS = frozenset(
    {
        "content-type",
        "content-disposition",
        "x-content-type-options",
        "content-security-policy",
        "referrer-policy",
        "x-file-sha256",
        "etag",
    }
)


def _read_service_registry(reg_path: Path | None = None) -> dict[str, Any]:
    p = reg_path or SERVICE_REGISTRY_PATH
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_service_registry(data: dict[str, Any], reg_path: Path | None = None) -> None:
    p = reg_path or SERVICE_REGISTRY_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".service_registry.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def _resolve_taskhub_registration(reg_path: Path | None = None) -> dict[str, Any]:
    """Resolve formal Task Hub service registration (zero implicit cross-service filesystem reads)."""
    env_url = str(os.environ.get("TASKHUB_BASE_URL") or "").strip().rstrip("/")
    env_tok = str(os.environ.get("TASKHUB_ADMIN_TOKEN") or "").strip()
    if env_url and env_tok:
        return {"registered": True, "source": "env", "base_url": env_url, "admin_token": env_tok}

    reg = _read_service_registry(reg_path)
    th = reg.get("task-hub") if isinstance(reg.get("task-hub"), dict) else {}
    reg_url = str(th.get("base_url") or "").strip().rstrip("/")
    reg_tok = str(th.get("admin_token") or "").strip()
    if reg_url and reg_tok:
        return {"registered": True, "source": "registry", "base_url": reg_url, "admin_token": reg_tok}

    return {"registered": False, "source": "none", "base_url": reg_url, "admin_token": ""}


def _is_allowed_taskhub_embed_subpath(subpath: str) -> tuple[bool, str]:
    clean = str(subpath or "").lstrip("/")
    if not clean or any(ord(c) < 32 or ord(c) == 127 for c in clean):
        return False, ""
    low = clean.lower()
    if ".." in clean or "\\" in clean or "%2e" in low or "%2f" in low or "%5c" in low:
        return False, ""
    if clean in ("admin", "board", "submit"):
        return True, clean
    if clean.startswith(("tasks/", "artifacts/", "internal/admin/")):
        return True, clean
    return False, ""


def _validate_service_base_url(raw: str) -> tuple[bool, str]:
    s = str(raw or "").strip()
    if not s or any(ord(c) < 32 or ord(c) == 127 for c in s):
        return False, "服务地址不能为空或包含控制字符"
    if not s.startswith(("http://", "https://")):
        return False, "服务地址必须以 http:// 或 https:// 开头"
    parsed = urlsplit(s)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "服务地址格式无效"
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return False, "禁止在服务地址中内嵌凭据"
    return True, s.rstrip("/")


def _normalize_route_prefix(raw: str) -> str:
    s = str(raw or "").strip()
    if not s or s == "/":
        return ""
    if not s.startswith("/"):
        s = "/" + s
    return s.rstrip("/")


def _console_host_url() -> str:
    try:
        ep = plane_manager.load_plane_endpoints()
        h = ep.get("console_host") if ep.get("console_host") in ("127.0.0.1", "localhost", "::1") else "127.0.0.1"
        p = int(ep.get("console_port") or 18081)
        return f"http://{h}:{p}"
    except Exception:
        return "http://127.0.0.1:18081"


def _build_host_protocol_context(app_entry: dict[str, Any]) -> dict[str, Any]:
    """Build strictly sanitized Host-App Protocol v1 context (zero SMTP passwords, zero PC Bridge agents)."""
    app_id = str(app_entry.get("app_id") or "task-hub").strip()
    route_prefix = _normalize_route_prefix(str(app_entry.get("route_prefix") or "/task-hub"))

    entries: list[dict[str, str]] = []
    seen_origins: set[str] = set()

    def _add_origin(tier: int, kind: str, raw_origin: str) -> None:
        s = str(raw_origin or "").strip().rstrip("/")
        if not s.startswith(("https://", "http://")):
            return
        parsed = urlsplit(s)
        origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else s
        if not origin or origin in seen_origins:
            return
        seen_origins.add(origin)
        entries.append({"tier": str(tier), "kind": kind, "origin": origin, "app_url": f"{origin}{route_prefix}"})

    # Tier 1: Direct ingress
    try:
        import direct_ingress

        di = direct_ingress.probe_direct_ingress()
        if di.get("online") and di.get("public_url"):
            _add_origin(1, "direct", str(di["public_url"]))
    except Exception:
        pass

    # Read EdgeDock's own routes.json & tunnels state (never PC Bridge config!)
    rcfg: dict[str, Any] = {}
    routes_p = BASE_DIR / "routes.json"
    if routes_p.is_file():
        try:
            parsed_r = json.loads(routes_p.read_text(encoding="utf-8-sig"))
            if isinstance(parsed_r, dict):
                rcfg = parsed_r
        except Exception:
            rcfg = {}

    # Tier 2: Primary public_url (e.g. ngrok)
    if rcfg.get("public_url"):
        _add_origin(2, "primary", str(rcfg["public_url"]))
    try:
        ts = plane_manager.read_tunnels_state()
        if ts.get("public_url"):
            _add_origin(2, "primary", str(ts["public_url"]))
    except Exception:
        ts = {}

    # Tier 3: Cloudflare permanent Worker & live quick tunnel
    fixed_worker_origin = ""
    for et in rcfg.get("extra_tunnels") or []:
        disc = et.get("discovery") if isinstance(et, dict) else None
        if isinstance(disc, dict):
            reg_u = str(disc.get("register_url") or "").strip()
            if reg_u:
                w_base = reg_u[: -len("/_register")] if reg_u.endswith("/_register") else reg_u
                if w_base.startswith("https://"):
                    if not fixed_worker_origin:
                        fixed_worker_origin = w_base.rstrip("/")
                    _add_origin(3, "cf_worker", w_base)
    for et in (ts.get("extra_tunnels") or []) if isinstance(ts, dict) else []:
        if isinstance(et, dict) and et.get("alive") and et.get("registered_ok") and et.get("public_url"):
            _add_origin(3, "cf_quick", str(et["public_url"]))

    # Tier 4: Enabled custom domains
    for ci in rcfg.get("custom_ingress") or []:
        if isinstance(ci, dict) and ci.get("enabled", True) and ci.get("url"):
            _add_origin(4, "custom", str(ci["url"]))

    primary_origin = entries[0]["origin"] if entries else ""
    watch_origin = fixed_worker_origin or primary_origin

    mcfg = route_notifier.load_mail_config()
    mail_avail = bool(str(mcfg.get("smtp_host") or "").strip() and str(mcfg.get("username") or "").strip() and str(mcfg.get("password") or "").strip())

    return {
        "protocol_version": "1.0",
        "host_name": "EdgeDock",
        "app_id": app_id,
        "route_prefix": route_prefix,
        "public_origins": {
            "primary_url": primary_origin,
            "fixed_watch_origin": watch_origin,
            "effective_app_url": f"{primary_origin}{route_prefix}" if primary_origin else "",
            "effective_watch_origin": f"{watch_origin}{route_prefix}" if watch_origin else "",
            "entries": entries,
        },
        "mail_capability": {
            "available": mail_avail,
            "sender": str(mcfg.get("from_addr") or mcfg.get("username") or ""),
            "default_recipients": list(mcfg.get("recipients") or []),
            "relay_endpoint": "/_api/host/protocol/v1/mail/send",
        },
        "ui_prefs": {"language": "zh"},
    }


def _sanitize_host_app(app_id: str, entry: dict[str, Any], *, online: bool = False) -> dict[str, Any]:
    embed_path = str(entry.get("embed_path") or "admin").strip().lstrip("/") or "admin"
    return {
        "app_id": app_id,
        "display_name": str(entry.get("display_name") or ("任务发布与收件口" if app_id == "task-hub" else app_id)),
        "base_url": str(entry.get("base_url") or ""),
        "route_prefix": _normalize_route_prefix(str(entry.get("route_prefix") or "/task-hub")),
        "embed_path": embed_path,
        "embed_url": f"/_embed/{app_id}/{embed_path}?embed=1",
        "connected": bool(entry.get("connected", True)),
        "online": bool(online),
        "protocol_version": str(entry.get("protocol_version") or "1.0"),
        "connected_at": str(entry.get("connected_at") or ""),
        "reuse_host_origin": bool(entry.get("reuse_host_origin", True)),
        "reuse_host_mail": bool(entry.get("reuse_host_mail", False)),
        "has_admin_token": bool(str(entry.get("admin_token") or "").strip()),
        "has_host_token": bool(str(entry.get("host_token_hash") or "").strip()),
    }


def _authenticate_host_app_token(request: Request) -> tuple[str, dict[str, Any]] | None:
    """Authenticate an external connected app calling back into EdgeDock via X-EdgeDock-App-Token."""
    if not _is_pure_loopback(request) or not _is_loopback_host_header(request.headers.get("host") or ""):
        return None
    raw_tok = str(request.headers.get("x-edgedock-app-token") or "").strip()
    if not raw_tok.startswith("edk_") or len(raw_tok) < 20:
        return None
    got_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    reg_all = _read_service_registry()
    for aid, entry in reg_all.items():
        if not isinstance(entry, dict) or not entry.get("connected", True):
            continue
        stored_hash = str(entry.get("host_token_hash") or "").strip()
        if stored_hash and hmac.compare_digest(got_hash, stored_hash):
            return str(aid), entry
    return None


def _is_pure_loopback(request: Request) -> bool:
    for h in ("x-forwarded-for", "x-forwarded-host", "forwarded", "cf-connecting-ip", "cf-ray", "true-client-ip"):
        if request.headers.get(h):
            return False
    client_host = (request.client.host if request.client else "") or ""
    return client_host in ("127.0.0.1", "::1", "localhost", "testclient")


def _is_loopback_host_header(host_val: str) -> bool:
    raw = (host_val or "").strip().lower()
    if not raw:
        return False
    parsed = urlsplit(f"http://{raw}")
    hn = (parsed.hostname or "").strip().lower()
    return hn in ("127.0.0.1", "localhost", "::1", "testserver")


def _is_strict_local_console(request: Request, *, require_csrf: bool = False) -> bool:
    if not _is_pure_loopback(request):
        return False
    if not _is_loopback_host_header(request.headers.get("host") or ""):
        return False
    # Negative denial on browser Fetch Metadata: block cross-site <img>/<script>/fetch to local APIs (e.g. PNG card export)
    sfs = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sfs and sfs not in ("none", "same-origin", "same-site"):
        return False
    if require_csrf:
        if request.headers.get("x-edgedock-local") != "1":
            return False
        origin = (request.headers.get("origin") or "").strip()
        if origin:
            ohost = (urlsplit(origin).hostname or "").strip().lower()
            if ohost not in ("127.0.0.1", "localhost", "::1"):
                return False
    return True


def create_console_app() -> FastAPI:
    app = FastAPI(title="EdgeDock Control & UI Plane", version=CONSOLE_VERSION)

    @app.get("/_console/health")
    async def console_health(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        return JSONResponse(
            {
                "ok": True,
                "status": "online",
                "service": "edgedock-console",
                "plane": "console-ui",
                "version": CONSOLE_VERSION,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/")
    @app.get("/_console")
    @app.get("/_console/")
    async def edgedock_console_page(request: Request) -> Response:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        ui_path = BASE_DIR / "console_ui.html"
        if not ui_path.is_file():
            return HTMLResponse("<h1>EdgeDock Console UI missing</h1>", status_code=500)
        return HTMLResponse(ui_path.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    @app.get("/_console/icon.png")
    @app.get("/_console/icon-64.png")
    @app.get("/_console/favicon.ico")
    async def edgedock_console_icon(request: Request) -> Response:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        p = request.url.path
        if p.endswith("favicon.ico"):
            fp, mt = BASE_DIR / "edgedock.ico", "image/x-icon"
        elif p.endswith("icon-64.png"):
            fp, mt = BASE_DIR / "edgedock_64.png", "image/png"
        else:
            fp, mt = BASE_DIR / "edgedock_256.png", "image/png"
        if not fp.is_file():
            return Response(status_code=404)
        return Response(content=fp.read_bytes(), media_type=mt, headers={"Cache-Control": "no-store"})

    @app.get("/_api/overview")
    async def edgedock_api_overview(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        data = await asyncio.to_thread(module_manager.read_sanitized_overview)
        return JSONResponse(data, headers={"Cache-Control": "no-store"})

    @app.post("/_api/planes/{plane_id}/action")
    async def edgedock_api_plane_action(plane_id: str, request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        action = str((body or {}).get("action") or "")
        res = await asyncio.to_thread(plane_manager.run_plane_action, plane_id, action)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/modules/{module_id}/action")
    async def edgedock_api_module_action(module_id: str, request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        action = str((body or {}).get("action") or "")
        res = await asyncio.to_thread(module_manager.run_module_action, module_id, action, body if isinstance(body, dict) else {})
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/modules/{module_id}/agents")
    async def edgedock_api_create_agent(module_id: str, request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        code, res = await asyncio.to_thread(module_manager.create_module_agent, module_id, body if isinstance(body, dict) else {})
        return JSONResponse(res, status_code=code, headers={"Cache-Control": "no-store"})

    @app.patch("/_api/modules/{module_id}/agents/{agent_id}")
    async def edgedock_api_update_agent(module_id: str, agent_id: str, request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        code, res = await asyncio.to_thread(module_manager.update_module_agent, module_id, agent_id, body if isinstance(body, dict) else {})
        return JSONResponse(res, status_code=code, headers={"Cache-Control": "no-store"})

    @app.delete("/_api/modules/{module_id}/agents/{agent_id}")
    async def edgedock_api_delete_agent(module_id: str, agent_id: str, request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        code, res = await asyncio.to_thread(module_manager.delete_module_agent, module_id, agent_id)
        return JSONResponse(res, status_code=code, headers={"Cache-Control": "no-store"})

    @app.get("/_api/modules/{module_id}/agents/{agent_id}/export")
    async def edgedock_api_export_agent(
        module_id: str,
        agent_id: str,
        request: Request,
        format: str = "json",
        entry_url: str = "",
    ) -> Response:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        code, ct, cd, raw = await asyncio.to_thread(module_manager.export_module_agent, module_id, agent_id, format, entry_url)
        hdrs = {"Cache-Control": "no-store"}
        if cd:
            hdrs["Content-Disposition"] = cd
        return Response(content=raw, status_code=code, media_type=ct, headers=hdrs)

    @app.post("/_api/tunnels/{tunnel_id}/restart")
    async def edgedock_api_tunnel_restart(tunnel_id: str, request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        res = await asyncio.to_thread(module_manager.trigger_tunnel_restart, tunnel_id)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/autostart")
    async def edgedock_api_autostart(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        enabled = bool((body or {}).get("enabled", False))
        res = await asyncio.to_thread(module_manager.set_autostart, enabled)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.get("/_api/mail/config")
    async def edgedock_api_mail_get(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        data = await asyncio.to_thread(route_notifier.get_sanitized_mail_config)
        return JSONResponse({"ok": True, "mail": data}, headers={"Cache-Control": "no-store"})

    @app.post("/_api/mail/config")
    async def edgedock_api_mail_save(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        data = await asyncio.to_thread(route_notifier.save_mail_config, body if isinstance(body, dict) else {})
        return JSONResponse({"ok": True, "mail": data}, headers={"Cache-Control": "no-store"})

    @app.post("/_api/mail/test")
    async def edgedock_api_mail_test(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        urls = await asyncio.to_thread(module_manager.collect_public_entry_urls)
        res = await asyncio.to_thread(route_notifier.notify_routes_if_changed, urls, reason="manual_test", force=True)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.get("/_api/ingress/config")
    async def edgedock_api_ingress_config(request: Request, refresh: int = 0) -> JSONResponse:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        data = await asyncio.to_thread(ingress_setup.get_sanitized_ingress_config, None, force_direct_probe=bool(refresh))
        return JSONResponse(data, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/direct/save")
    async def edgedock_api_ingress_direct_save(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        res = await asyncio.to_thread(ingress_setup.save_direct_config, body if isinstance(body, dict) else {})
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/direct/probe")
    async def edgedock_api_ingress_direct_probe(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        res = await asyncio.to_thread(ingress_setup.auto_probe_direct)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/direct/oneclick")
    async def edgedock_api_ingress_direct_oneclick(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        res = await asyncio.to_thread(ingress_setup.oneclick_setup_direct, body if isinstance(body, dict) else {})
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/custom/save")
    async def edgedock_api_ingress_custom_save(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        res = await asyncio.to_thread(ingress_setup.save_custom_ingress, body if isinstance(body, dict) else {})
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/custom/delete")
    async def edgedock_api_ingress_custom_delete(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        cid = str((body or {}).get("id") or "")
        res = await asyncio.to_thread(ingress_setup.delete_custom_ingress, cid)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/custom/probe")
    async def edgedock_api_ingress_custom_probe(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        cid = str((body or {}).get("id") or "")
        res = await asyncio.to_thread(ingress_setup.probe_custom_ingress, cid)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/custom/restart")
    async def edgedock_api_ingress_custom_restart(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        cid = str((body or {}).get("id") or "")
        res = await asyncio.to_thread(ingress_setup.restart_custom_ingress, cid)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/ngrok/save")
    async def edgedock_api_ingress_ngrok_save(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        res = await asyncio.to_thread(ingress_setup.save_ngrok_config, body if isinstance(body, dict) else {})
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/cloudflare/save")
    async def edgedock_api_ingress_cf_save(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        res = await asyncio.to_thread(ingress_setup.save_cloudflare_config, body if isinstance(body, dict) else {})
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.get("/_api/ingress/cloudflare/worker_kit")
    async def edgedock_api_ingress_cf_worker_kit(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        res = await asyncio.to_thread(ingress_setup.generate_cloudflare_worker_kit)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.post("/_api/ingress/install_cli")
    async def edgedock_api_ingress_install_cli(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        provider = str((body or {}).get("provider") or "")
        res = await asyncio.to_thread(ingress_setup.install_tunnel_cli, provider)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    @app.get("/_api/host/protocol/v1/apps")
    async def edgedock_host_v1_list_apps(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        reg_all = _read_service_registry()
        connected_items = [
            (str(aid), entry)
            for aid, entry in reg_all.items()
            if isinstance(entry, dict) and entry.get("connected", True) and str(entry.get("base_url") or "").strip() and str(entry.get("admin_token") or "").strip()
        ]
        if not connected_items:
            return JSONResponse({"ok": True, "apps": []}, headers={"Cache-Control": "no-store"})

        async def _probe_one(aid: str, entry: dict[str, Any]) -> dict[str, Any]:
            burl = str(entry.get("base_url") or "").rstrip("/")
            is_up = False
            try:
                async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=httpx.Timeout(1.2)) as cli:
                    r = await cli.get(f"{burl}/health")
                    is_up = r.status_code == 200
            except Exception:
                is_up = False
            return _sanitize_host_app(aid, entry, online=is_up)

        apps = await asyncio.gather(*(_probe_one(aid, ent) for aid, ent in connected_items))
        return JSONResponse({"ok": True, "apps": list(apps)}, headers={"Cache-Control": "no-store"})

    @app.post("/_api/host/protocol/v1/connect")
    async def edgedock_host_v1_connect(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}

        app_id = str(body.get("app_id") or "task-hub").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", app_id):
            return JSONResponse({"ok": False, "error": "无效的 app_id"}, status_code=400, headers={"Cache-Control": "no-store"})

        ok_u, res_u = _validate_service_base_url(str(body.get("base_url") or ""))
        if not ok_u:
            return JSONResponse({"ok": False, "error": res_u}, status_code=400, headers={"Cache-Control": "no-store"})

        reg_all = _read_service_registry()
        old = reg_all.get(app_id) if isinstance(reg_all.get(app_id), dict) else {}
        tok = str(body.get("admin_token") or "").strip() or str(old.get("admin_token") or "").strip()
        if not tok or any(ord(c) < 32 or ord(c) == 127 for c in tok):
            return JSONResponse({"ok": False, "error": "请提供有效的目标应用管理令牌 (admin_token)"}, status_code=400, headers={"Cache-Control": "no-store"})

        route_prefix = _normalize_route_prefix(str(body.get("route_prefix") if "route_prefix" in body else old.get("route_prefix") or f"/{app_id}"))
        if ".." in route_prefix or any(ord(c) < 32 or ord(c) == 127 for c in route_prefix):
            return JSONResponse({"ok": False, "error": "无效的 route_prefix"}, status_code=400, headers={"Cache-Control": "no-store"})

        embed_path = str(body.get("embed_path") or old.get("embed_path") or "admin").strip().lstrip("/") or "admin"
        display_name = str(body.get("display_name") or old.get("display_name") or ("任务发布与收件口" if app_id == "task-hub" else app_id)).strip()[:64]
        reuse_origin = bool(body.get("reuse_host_origin", old.get("reuse_host_origin", True)))
        reuse_mail = bool(body.get("reuse_host_mail", old.get("reuse_host_mail", False)))

        # Live verification probe: reject fake/offline connections or invalid admin_token
        try:
            async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=httpx.Timeout(4.0)) as cli:
                probe_r = await cli.get(f"{res_u}/internal/admin/overview", headers={"X-TaskHub-Admin-Token": tok})
        except (httpx.ConnectError, httpx.ConnectTimeout):
            return JSONResponse(
                {"ok": False, "error": f"无法连接到目标应用 ({res_u})，请先启动该独立程序后再连接"},
                status_code=502,
                headers={"Cache-Control": "no-store"},
            )
        except Exception as exc:
            return JSONResponse(
                {"ok": False, "error": f"探活目标应用失败：{type(exc).__name__}"},
                status_code=502,
                headers={"Cache-Control": "no-store"},
            )
        if probe_r.status_code in (401, 403):
            return JSONResponse(
                {"ok": False, "error": "目标应用拒绝了管理令牌（401/403），请核对 admin_token"},
                status_code=401,
                headers={"Cache-Control": "no-store"},
            )
        if probe_r.status_code != 200:
            return JSONResponse(
                {"ok": False, "error": f"目标应用探活返回异常状态 (HTTP {probe_r.status_code})"},
                status_code=502,
                headers={"Cache-Control": "no-store"},
            )

        host_token = "edk_" + secrets.token_urlsafe(32)
        host_token_hash = hashlib.sha256(host_token.encode("utf-8")).hexdigest()
        entry = {
            "app_id": app_id,
            "display_name": display_name,
            "base_url": res_u,
            "admin_token": tok,
            "route_prefix": route_prefix,
            "embed_path": embed_path,
            "connected": True,
            "protocol_version": "1.0",
            "connected_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "host_token_hash": host_token_hash,
            "reuse_host_origin": reuse_origin,
            "reuse_host_mail": reuse_mail,
        }
        reg_all[app_id] = entry
        _write_service_registry(reg_all)

        req_host_url = f"{request.url.scheme}://{request.url.netloc}".rstrip("/") if request.url.netloc else _console_host_url()
        ctx = await asyncio.to_thread(_build_host_protocol_context, entry)
        handshake_pushed = False
        try:
            async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=httpx.Timeout(4.0)) as cli:
                hl_r = await cli.post(
                    f"{res_u}/internal/admin/host_link",
                    headers={"X-TaskHub-Admin-Token": tok, "Content-Type": "application/json"},
                    json={
                        "connected": True,
                        "host_url": req_host_url,
                        "host_name": "EdgeDock",
                        "host_token": host_token,
                        "context": ctx,
                        "reuse_host_origin": reuse_origin,
                        "reuse_host_mail": reuse_mail,
                    },
                )
                handshake_pushed = hl_r.status_code == 200
        except Exception:
            handshake_pushed = False

        return JSONResponse(
            {
                "ok": True,
                "app": _sanitize_host_app(app_id, entry, online=True),
                "context": ctx,
                "handshake_pushed": handshake_pushed,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.delete("/_api/host/protocol/v1/apps/{app_id}")
    async def edgedock_host_v1_disconnect(app_id: str, request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        reg_all = _read_service_registry()
        entry = reg_all.get(app_id)
        if isinstance(entry, dict) and entry.get("base_url") and entry.get("admin_token"):
            try:
                async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=httpx.Timeout(2.5)) as cli:
                    await cli.post(
                        f"{str(entry['base_url']).rstrip('/')}/internal/admin/host_link",
                        headers={"X-TaskHub-Admin-Token": str(entry["admin_token"]), "Content-Type": "application/json"},
                        json={"connected": False},
                    )
            except Exception:
                pass
        reg_all.pop(app_id, None)
        _write_service_registry(reg_all)
        return JSONResponse({"ok": True, "app_id": app_id, "disconnected": True}, headers={"Cache-Control": "no-store"})

    @app.post("/_api/host/protocol/v1/apps/{app_id}/sync")
    async def edgedock_host_v1_sync(app_id: str, request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        reg_all = _read_service_registry()
        entry = reg_all.get(app_id)
        if not isinstance(entry, dict) or not entry.get("connected", True) or not entry.get("base_url") or not entry.get("admin_token"):
            return JSONResponse({"ok": False, "error": f"App '{app_id}' is not connected"}, status_code=404, headers={"Cache-Control": "no-store"})
        req_host_url = f"{request.url.scheme}://{request.url.netloc}".rstrip("/") if request.url.netloc else _console_host_url()
        ctx = await asyncio.to_thread(_build_host_protocol_context, entry)
        synced = False
        try:
            async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=httpx.Timeout(4.0)) as cli:
                hl_r = await cli.post(
                    f"{str(entry['base_url']).rstrip('/')}/internal/admin/host_link",
                    headers={"X-TaskHub-Admin-Token": str(entry["admin_token"]), "Content-Type": "application/json"},
                    json={
                        "connected": True,
                        "host_url": req_host_url,
                        "host_name": "EdgeDock",
                        "context": ctx,
                        "reuse_host_origin": bool(entry.get("reuse_host_origin", True)),
                        "reuse_host_mail": bool(entry.get("reuse_host_mail", False)),
                    },
                )
                synced = hl_r.status_code == 200
        except Exception:
            synced = False
        return JSONResponse({"ok": True, "app_id": app_id, "synced": synced, "context": ctx}, headers={"Cache-Control": "no-store"})

    @app.get("/_api/host/protocol/v1/context")
    async def edgedock_host_v1_context(request: Request) -> JSONResponse:
        auth_res = _authenticate_host_app_token(request)
        if not auth_res:
            return JSONResponse({"ok": False, "error": "Invalid or missing X-EdgeDock-App-Token"}, status_code=401, headers={"Cache-Control": "no-store"})
        _aid, entry = auth_res
        ctx = await asyncio.to_thread(_build_host_protocol_context, entry)
        return JSONResponse({"ok": True, **ctx}, headers={"Cache-Control": "no-store"})

    @app.post("/_api/host/protocol/v1/mail/send")
    async def edgedock_host_v1_mail_send(request: Request) -> JSONResponse:
        auth_res = _authenticate_host_app_token(request)
        if not auth_res:
            return JSONResponse({"ok": False, "error": "Invalid or missing X-EdgeDock-App-Token"}, status_code=401, headers={"Cache-Control": "no-store"})
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers={"Cache-Control": "no-store"})

        subject = str(body.get("subject") or "").strip()
        mail_body = str(body.get("body") or "")
        if not subject or len(subject) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in subject):
            return JSONResponse({"ok": False, "error": "Invalid email subject"}, status_code=400, headers={"Cache-Control": "no-store"})
        if len(mail_body) > 65536:
            return JSONResponse({"ok": False, "error": "Email body exceeds 64KB limit"}, status_code=400, headers={"Cache-Control": "no-store"})

        mcfg = await asyncio.to_thread(route_notifier.load_mail_config)
        raw_recs = body.get("recipients")
        if raw_recs is not None:
            if isinstance(raw_recs, str):
                recs = [x.strip() for x in raw_recs.replace(";", ",").split(",") if x.strip()]
            elif isinstance(raw_recs, list):
                recs = [str(x).strip() for x in raw_recs if str(x).strip()]
            else:
                return JSONResponse({"ok": False, "error": "Invalid recipients format"}, status_code=400, headers={"Cache-Control": "no-store"})
            for raddr in recs:
                if any(ord(c) < 32 or ord(c) == 127 for c in raddr) or "@" not in raddr or len(raddr) > 160:
                    return JSONResponse({"ok": False, "error": f"Invalid recipient address: {raddr[:40]}"}, status_code=400, headers={"Cache-Control": "no-store"})
            mcfg = {**mcfg, "recipients": recs[:20]}

        eff_recs = list(mcfg.get("recipients") or [])
        ok, detail = await asyncio.to_thread(route_notifier.send_smtp_mail, mcfg, subject, mail_body)
        pwd = str(mcfg.get("password") or "")
        safe_detail = str(detail or "").replace(pwd, "***") if pwd else str(detail or "")
        return JSONResponse(
            {"ok": bool(ok), "sent": bool(ok), "recipients": eff_recs, "error": "" if ok else safe_detail},
            status_code=200 if ok else 502,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/_api/modules/task-hub/registration")
    async def edgedock_api_taskhub_reg_get(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        reg = _resolve_taskhub_registration()
        return JSONResponse(
            {
                "ok": True,
                "registered": bool(reg["registered"]),
                "source": reg["source"],
                "base_url": reg["base_url"],
                "has_admin_token": bool(reg["admin_token"]),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/_api/modules/task-hub/register")
    async def edgedock_api_taskhub_reg_save(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        if bool(body.get("unregister")):
            reg_all = _read_service_registry()
            reg_all.pop("task-hub", None)
            _write_service_registry(reg_all)
            return JSONResponse({"ok": True, "registered": False, "base_url": "", "has_admin_token": False}, headers={"Cache-Control": "no-store"})

        ok_u, res_u = _validate_service_base_url(str(body.get("base_url") or ""))
        if not ok_u:
            return JSONResponse({"ok": False, "error": res_u}, status_code=400, headers={"Cache-Control": "no-store"})
        reg_all = _read_service_registry()
        old = reg_all.get("task-hub") if isinstance(reg_all.get("task-hub"), dict) else {}
        tok = str(body.get("admin_token") or "").strip() or str(old.get("admin_token") or "").strip()
        if not tok or any(ord(c) < 32 or ord(c) == 127 for c in tok):
            return JSONResponse({"ok": False, "error": "请提供有效的 Task Hub 管理令牌 (admin_token)"}, status_code=400, headers={"Cache-Control": "no-store"})
        reg_all["task-hub"] = {"base_url": res_u, "admin_token": tok}
        _write_service_registry(reg_all)
        return JSONResponse(
            {"ok": True, "registered": True, "base_url": res_u, "has_admin_token": True},
            headers={"Cache-Control": "no-store"},
        )

    @app.delete("/_api/modules/task-hub/register")
    async def edgedock_api_taskhub_reg_delete(request: Request) -> JSONResponse:
        if not _is_strict_local_console(request, require_csrf=True):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        reg_all = _read_service_registry()
        reg_all.pop("task-hub", None)
        _write_service_registry(reg_all)
        return JSONResponse({"ok": True, "registered": False, "base_url": "", "has_admin_token": False}, headers={"Cache-Control": "no-store"})

    @app.api_route("/_api/tasks/{subpath:path}", methods=["GET", "POST", "PATCH", "DELETE"])
    async def edgedock_api_taskhub_proxy(subpath: str, request: Request) -> Response:
        need_csrf = request.method != "GET"
        if not _is_strict_local_console(request, require_csrf=need_csrf):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        clean_sub = str(subpath or "").lstrip("/")
        if ".." in clean_sub or any(ord(c) < 32 or ord(c) == 127 for c in clean_sub):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)

        reg = _resolve_taskhub_registration()
        if not reg["registered"]:
            return JSONResponse(
                {
                    "ok": False,
                    "unregistered": True,
                    "offline": True,
                    "error": "Task Hub service is not formally registered. Register base_url and admin_token via POST /_api/modules/task-hub/register.",
                },
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )

        target_url = f"{reg['base_url']}/internal/admin/{clean_sub}"
        if request.url.query:
            target_url += "?" + request.url.query

        fwd_hdrs: dict[str, str] = {"X-TaskHub-Admin-Token": reg["admin_token"]}
        for k in ("content-type", "accept", "idempotency-key", "if-none-match"):
            v = request.headers.get(k)
            if v:
                fwd_hdrs[k] = v

        body_bytes = await request.body() if request.method in ("POST", "PATCH", "DELETE") else None
        timeout = httpx.Timeout(connect=3.0, read=60.0, write=60.0, pool=5.0)
        client = httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=timeout)
        try:
            req = client.build_request(
                method=request.method,
                url=target_url,
                headers=fwd_hdrs,
                content=body_bytes,
            )
            up = await client.send(req, stream=True)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            await client.aclose()
            return JSONResponse(
                {"ok": False, "unregistered": False, "offline": True, "error": "Registered Task Hub service is offline"},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        except Exception as exc:
            await client.aclose()
            return JSONResponse(
                {"ok": False, "error": f"Task Hub proxy error: {type(exc).__name__}"},
                status_code=502,
                headers={"Cache-Control": "no-store"},
            )

        out_hdrs: dict[str, str] = {"Cache-Control": "no-store"}
        for k, v in up.headers.items():
            if k.lower() in _TASKHUB_PROXY_RESP_HDRS:
                out_hdrs[k] = v

        async def _stream():
            try:
                async for chunk in up.aiter_raw():
                    if chunk:
                        yield chunk
            finally:
                await up.aclose()
                await client.aclose()

        return StreamingResponse(
            _stream(),
            status_code=up.status_code,
            headers=out_hdrs,
            media_type=up.headers.get("content-type"),
        )

    @app.api_route("/_embed/task-hub/{subpath:path}", methods=["GET", "POST", "PATCH", "PUT", "DELETE"])
    async def edgedock_embed_taskhub_proxy(subpath: str, request: Request) -> Response:
        need_csrf = request.method != "GET"
        if not _is_strict_local_console(request, require_csrf=need_csrf):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        raw_scope = request.scope.get("raw_path")
        if raw_scope:
            raw_s = raw_scope.decode("latin-1") if isinstance(raw_scope, (bytes, bytearray)) else str(raw_scope)
            raw_low = raw_s.lower()
            if ".." in raw_s or "%2e" in raw_low or "%2f" in raw_low or "%5c" in raw_low:
                return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        ok_sub, clean_sub = _is_allowed_taskhub_embed_subpath(subpath)
        if not ok_sub:
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)

        reg = _resolve_taskhub_registration()
        if not reg["registered"]:
            return JSONResponse(
                {
                    "ok": False,
                    "unregistered": True,
                    "offline": True,
                    "error": "Task Hub service is not formally registered. Register base_url and admin_token via POST /_api/modules/task-hub/register.",
                },
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )

        target_url = f"{reg['base_url']}/{clean_sub}"
        if request.url.query:
            target_url += "?" + request.url.query

        fwd_hdrs: dict[str, str] = {"X-TaskHub-Admin-Token": reg["admin_token"]}
        for k in ("content-type", "accept", "idempotency-key", "if-none-match"):
            v = request.headers.get(k)
            if v:
                fwd_hdrs[k] = v

        body_bytes = await request.body() if request.method in ("POST", "PATCH", "PUT", "DELETE") else None
        timeout = httpx.Timeout(connect=3.0, read=60.0, write=60.0, pool=5.0)
        client = httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=timeout)
        try:
            req = client.build_request(
                method=request.method,
                url=target_url,
                headers=fwd_hdrs,
                content=body_bytes,
            )
            up = await client.send(req, stream=True)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            await client.aclose()
            return JSONResponse(
                {"ok": False, "unregistered": False, "offline": True, "error": "Registered Task Hub service is offline"},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        except Exception as exc:
            await client.aclose()
            return JSONResponse(
                {"ok": False, "error": f"Task Hub embed proxy error: {type(exc).__name__}"},
                status_code=502,
                headers={"Cache-Control": "no-store"},
            )

        out_hdrs: dict[str, str] = {"Cache-Control": "no-store"}
        for k, v in up.headers.items():
            kl = k.lower()
            if kl in _TASKHUB_PROXY_RESP_HDRS:
                out_hdrs[k] = v
            elif kl == "x-frame-options":
                out_hdrs["X-Frame-Options"] = "SAMEORIGIN" if v.strip().upper() == "DENY" else v
        if clean_sub == "admin" and not any(k.lower() == "x-frame-options" for k in out_hdrs):
            out_hdrs["X-Frame-Options"] = "SAMEORIGIN"

        async def _stream():
            try:
                async for chunk in up.aiter_raw():
                    if chunk:
                        yield chunk
            finally:
                await up.aclose()
                await client.aclose()

        return StreamingResponse(
            _stream(),
            status_code=up.status_code,
            headers=out_hdrs,
            media_type=up.headers.get("content-type"),
        )

    return app


app = create_console_app()


if __name__ == "__main__":
    import uvicorn

    ep = plane_manager.load_plane_endpoints()
    # Hard loopback enforcement: console plane MUST NEVER bind 0.0.0.0
    host = ep["console_host"] if ep["console_host"] in ("127.0.0.1", "localhost", "::1") else "127.0.0.1"
    uvicorn.run(app, host=host, port=ep["console_port"], log_level="warning")
