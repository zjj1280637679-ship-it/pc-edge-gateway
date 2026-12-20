"""Pure Edge Data-Plane Kernel (D:\\pc-edge-gateway\\gateway_server.py, 127.0.0.1:18080).

Strictly isolated data plane:
- ZERO UI serving, ZERO module orchestration, ZERO imports of module_manager or console_server.
- Hot-reloads routes.json automatically via mtime_ns check (zero-downtime route/deny updates).
- Public / proxied requests to /_console or /_api/* ALWAYS receive 404 (never fall through to '/' catch-all).
- Direct loopback GET /_console redirects (307) to the physically isolated UI plane (127.0.0.1:18081/_console).
"""

from __future__ import annotations

import asyncio
import json
import os
import posixpath
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse

GATEWAY_VERSION = "1.2.0"
BASE_DIR = Path(__file__).resolve().parent

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
    }
)
_STRIP_REQ_FORWARDED = frozenset(
    {
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-forwarded-prefix",
        "x-forwarded-for",
    }
)
_PRESERVED_RESP_HDRS = frozenset(
    {
        "content-type",
        "content-encoding",
        "content-length",
        "content-range",
        "accept-ranges",
        "content-disposition",
        "etag",
        "vary",
        "cache-control",
        "pragma",
        "location",
        "www-authenticate",
        "mcp-session-id",
        "x-file-sha256",
        "x-content-type-options",
        "content-security-policy",
        "referrer-policy",
        "allow",
    }
)


def _normalize_path(raw_path: str) -> str:
    """Normalize URL path safely: up to 2 rounds of unquote, collapse '//', resolve '.'/'..', keep leading '/'."""
    s = str(raw_path or "/")
    for _ in range(2):
        dec = unquote(s)
        if dec == s:
            break
        s = dec
    s = s.replace("\\", "/")
    if not s.startswith("/"):
        s = "/" + s
    norm = posixpath.normpath(s)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def _norm_cmp(raw_path: str) -> str:
    """Case-insensitive normalized path without trailing slash (root stays '/')."""
    norm = _normalize_path(raw_path).lower()
    return norm if norm == "/" else norm.rstrip("/")


@dataclass(frozen=True)
class RouteRule:
    id: str
    prefix: str
    prefix_cmp: str
    upstream: str
    strip_prefix: bool
    deny_paths: tuple[str, ...]
    oauth_mcp_path: str
    sse_paths: tuple[str, ...]


@dataclass(frozen=True)
class GatewayConfig:
    listen_host: str
    listen_port: int
    public_url: str
    public_scheme: str
    public_netloc: str
    max_sse_clients: int
    routes: tuple[RouteRule, ...]
    console_host: str = "127.0.0.1"
    console_port: int = 18081


def _default_routes_path(path: Path | None = None) -> Path:
    return path or Path(os.environ.get("EDGE_GATEWAY_ROUTES") or (BASE_DIR / "routes.json"))


def load_gateway_config(path: Path | None = None) -> GatewayConfig:
    cfg_path = _default_routes_path(path)
    raw = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    pub_url = str(raw.get("public_url") or "").strip().rstrip("/")
    parsed = urlsplit(pub_url) if pub_url else None
    pub_scheme = parsed.scheme if parsed and parsed.scheme else ""
    pub_netloc = parsed.netloc if parsed and parsed.netloc else ""

    rules: list[RouteRule] = []
    for item in raw.get("routes") or []:
        rid = str(item.get("id") or "route").strip()
        raw_prefix = _normalize_path(str(item.get("prefix") or "/"))
        if raw_prefix != "/":
            raw_prefix = raw_prefix.rstrip("/")
        upstream = str(item.get("upstream") or "").strip().rstrip("/")
        if not upstream:
            continue
        deny = tuple(_norm_cmp(p) for p in (item.get("deny_paths") or []) if str(p).strip())
        sse = tuple(_norm_cmp(p) for p in (item.get("sse_paths") or []) if str(p).strip())
        mcp_path = _normalize_path(str(item.get("oauth_mcp_path") or "/mcp"))
        if mcp_path != "/":
            mcp_path = mcp_path.rstrip("/")
        rules.append(
            RouteRule(
                id=rid,
                prefix=raw_prefix,
                prefix_cmp=_norm_cmp(raw_prefix),
                upstream=upstream,
                strip_prefix=bool(item.get("strip_prefix", raw_prefix != "/")),
                deny_paths=deny,
                oauth_mcp_path=mcp_path,
                sse_paths=sse,
            )
        )
    rules.sort(key=lambda r: (0 if r.prefix == "/" else 1, len(r.prefix_cmp)), reverse=True)
    return GatewayConfig(
        listen_host=str(raw.get("listen_host") or "127.0.0.1"),
        listen_port=int(raw.get("listen_port") or 18080),
        public_url=pub_url,
        public_scheme=pub_scheme,
        public_netloc=pub_netloc,
        max_sse_clients=max(1, int(raw.get("max_sse_clients") or 16)),
        routes=tuple(rules),
        console_host=str(raw.get("console_host") or "127.0.0.1"),
        console_port=int(raw.get("console_port") or 18081),
    )


def resolve_route(cfg: GatewayConfig, raw_path: str) -> tuple[RouteRule | None, str, bool]:
    """Resolve an incoming request path to (route_rule, upstream_path, is_oauth_discovery)."""
    norm = _normalize_path(raw_path)
    norm_low = _norm_cmp(norm)

    if norm_low.startswith("/.well-known/"):
        for r in cfg.routes:
            if not r.strip_prefix or r.prefix == "/":
                continue
            seg = r.prefix_cmp.lstrip("/")
            mcp_low = r.oauth_mcp_path.lower()
            pr_prefix = f"/.well-known/oauth-protected-resource/{seg}"
            if norm_low == f"{pr_prefix}{mcp_low}":
                return r, f"/.well-known/oauth-protected-resource{r.oauth_mcp_path}", True
            if norm_low == pr_prefix:
                return r, "/.well-known/oauth-protected-resource", True
            if norm_low == f"/.well-known/oauth-authorization-server/{seg}":
                return r, "/.well-known/oauth-authorization-server", True
            if norm_low == f"/.well-known/openid-configuration/{seg}":
                return r, "/.well-known/openid-configuration", True
        # Bare-root RFC 9728 / RFC 8414 fallback (for MCP clients that probe /.well-known/* at origin root)
        if norm_low in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ):
            for r in cfg.routes:
                if r.strip_prefix and r.prefix != "/":
                    return r, norm_low, True

    for r in cfg.routes:
        if r.prefix == "/":
            return r, norm, False
        if norm_low == r.prefix_cmp or norm_low.startswith(r.prefix_cmp + "/"):
            if r.strip_prefix:
                tail = norm[len(r.prefix) :]
                upstream_path = tail if tail.startswith("/") else ("/" + tail if tail else "/")
                return r, _normalize_path(upstream_path), False
            return r, norm, False

    return None, norm, False


def is_path_denied(route: RouteRule, upstream_path: str) -> bool:
    up_cmp = _norm_cmp(upstream_path)
    for denied in route.deny_paths:
        if up_cmp == denied or up_cmp.startswith(denied + "/"):
            return True
    return False


def _is_pure_loopback(request: Request) -> bool:
    """True only for direct local loopback TCP connections without reverse-proxy forwarding headers."""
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
    if require_csrf:
        if request.headers.get("x-edgedock-local") != "1":
            return False
        origin = (request.headers.get("origin") or "").strip()
        if origin:
            ohost = (urlsplit(origin).hostname or "").strip().lower()
            if ohost not in ("127.0.0.1", "localhost", "::1"):
                return False
    return True


class _HotConfigHolder:
    """Lock-free mtime_ns hot-reloader for routes.json (keeps last known-good config on transient parse errors)."""

    def __init__(self, pinned: GatewayConfig | None = None, path: Path | None = None) -> None:
        self._pinned = pinned
        self._path = _default_routes_path(path)
        self._cfg: GatewayConfig = pinned if pinned is not None else load_gateway_config(self._path)
        self._mtime_ns: int = self._stat_mtime()
        self._last_check: float = time.monotonic()
        self.generation: int = 1

    def _stat_mtime(self) -> int:
        if self._pinned is not None:
            return 0
        try:
            return int(self._path.stat().st_mtime_ns)
        except Exception:
            return 0

    def get(self) -> GatewayConfig:
        if self._pinned is not None:
            return self._pinned
        now = time.monotonic()
        if (now - self._last_check) < 1.0:
            return self._cfg
        self._last_check = now
        mt = self._stat_mtime()
        if mt and mt != self._mtime_ns:
            try:
                new_cfg = load_gateway_config(self._path)
                self._cfg = new_cfg
                self._mtime_ns = mt
                self.generation += 1
            except Exception:
                # Keep last known-good config if routes.json is mid-write or temporarily invalid
                pass
        return self._cfg


def create_app(config: GatewayConfig | None = None, *, routes_path: Path | None = None) -> FastAPI:
    holder = _HotConfigHolder(pinned=config, path=routes_path)
    state: dict[str, Any] = {"client": None, "active_sse": 0}

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        limits = httpx.Limits(max_connections=128, max_keepalive_connections=32)
        client = httpx.AsyncClient(follow_redirects=False, timeout=None, limits=limits, trust_env=False)
        state["client"] = client
        try:
            yield
        finally:
            await client.aclose()
            state["client"] = None

    app = FastAPI(title="PC Edge Gateway (Data Plane)", version=GATEWAY_VERSION, lifespan=_lifespan)

    @app.get("/_gateway/health")
    async def gateway_health(request: Request) -> JSONResponse:
        cfg = holder.get()
        if not _is_pure_loopback(request):
            return JSONResponse(
                {
                    "ok": True,
                    "status": "online",
                    "service": "pc-edge-gateway",
                    "version": GATEWAY_VERSION,
                }
            )
        if request.query_params.get("shallow") == "1":
            return JSONResponse(
                {
                    "ok": True,
                    "status": "online",
                    "service": "pc-edge-gateway",
                    "plane": "gateway-data",
                    "version": GATEWAY_VERSION,
                    "config_generation": holder.generation,
                    "active_sse_clients": state["active_sse"],
                    "max_sse_clients": cfg.max_sse_clients,
                }
            )
        client: httpx.AsyncClient = state["client"]
        probe_timeout = httpx.Timeout(connect=0.45, read=1.2, write=0.5, pool=0.5)

        async def _probe(r: RouteRule) -> dict[str, Any]:
            healthy = False
            try:
                resp = await client.get(f"{r.upstream}/health", timeout=probe_timeout)
                healthy = resp.status_code == 200
            except Exception:
                healthy = False
            return {"id": r.id, "prefix": r.prefix, "healthy": healthy}

        results = await asyncio.gather(*(_probe(r) for r in cfg.routes))
        return JSONResponse(
            {
                "ok": True,
                "status": "online",
                "service": "pc-edge-gateway",
                "plane": "gateway-data",
                "version": GATEWAY_VERSION,
                "config_generation": holder.generation,
                "active_sse_clients": state["active_sse"],
                "max_sse_clients": cfg.max_sse_clients,
                "routes": list(results),
            }
        )

    # Reserved control prefixes NEVER fall through to '/' catch-all upstream.
    # Direct local browser opening :18080/_console gets redirected cleanly to the isolated UI plane (:18081).
    @app.get("/_console")
    @app.get("/_console/")
    async def legacy_console_redirect(request: Request) -> Response:
        if not _is_strict_local_console(request):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
        cfg = holder.get()
        return RedirectResponse(url=f"http://{cfg.console_host}:{cfg.console_port}/_console", status_code=307)

    @app.api_route("/_console/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
    @app.api_route("/_api", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
    @app.api_route("/_api/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
    async def reserved_control_plane_boundary(_request: Request, rest: str = "") -> JSONResponse:
        return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
    )
    async def edge_proxy(full_path: str, request: Request) -> Response:
        cfg = holder.get()
        raw_path = "/" + full_path if not full_path.startswith("/") else full_path
        route, upstream_path, _is_discovery = resolve_route(cfg, raw_path)
        if route is None or is_path_denied(route, upstream_path):
            return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)

        scope_raw = request.scope.get("raw_path")
        if scope_raw:
            try:
                raw_str = scope_raw.decode("latin-1") if isinstance(scope_raw, (bytes, bytearray)) else str(scope_raw)
                raw_route, raw_up, _ = resolve_route(cfg, raw_str)
                if raw_route is None or is_path_denied(raw_route, raw_up):
                    return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)
            except Exception:
                return JSONResponse({"ok": False, "error": "Not found"}, status_code=404)

        up_cmp = _norm_cmp(upstream_path)
        likely_sse = any(up_cmp == sp or up_cmp.startswith(sp + "/") for sp in route.sse_paths)
        if likely_sse and state["active_sse"] >= cfg.max_sse_clients:
            return JSONResponse({"ok": False, "error": "Too many concurrent SSE streams"}, status_code=429)

        fwd_headers: dict[str, str] = {}
        for k, v in request.headers.items():
            kl = k.lower()
            if kl in _HOP_BY_HOP or kl in _STRIP_REQ_FORWARDED:
                continue
            fwd_headers[k] = v

        if cfg.public_netloc:
            fwd_headers["X-Forwarded-Proto"] = cfg.public_scheme or "https"
            fwd_headers["X-Forwarded-Host"] = cfg.public_netloc
        else:
            fwd_headers["X-Forwarded-Proto"] = request.url.scheme or "http"
            fwd_headers["X-Forwarded-Host"] = request.headers.get("host") or request.url.netloc
        if route.strip_prefix and route.prefix != "/":
            fwd_headers["X-Forwarded-Prefix"] = route.prefix
        if likely_sse:
            fwd_headers["Accept-Encoding"] = "identity"

        target_url = f"{route.upstream}{upstream_path}"
        if request.url.query:
            target_url += "?" + request.url.query

        has_body = request.method in ("POST", "PUT", "PATCH")
        body_stream = request.stream() if has_body else None

        client: httpx.AsyncClient = state["client"]
        req_timeout = (
            httpx.Timeout(connect=10.0, read=None, write=60.0, pool=10.0)
            if likely_sse
            else httpx.Timeout(connect=10.0, read=180.0, write=180.0, pool=10.0)
        )
        upstream_req = client.build_request(
            method=request.method,
            url=target_url,
            headers=fwd_headers,
            content=body_stream,
            timeout=req_timeout,
        )

        try:
            upstream_resp = await client.send(upstream_req, stream=True)
        except httpx.ConnectError:
            return JSONResponse(
                {"ok": False, "error": f"Upstream '{route.id}' is currently offline"},
                status_code=503,
            )
        except httpx.TimeoutException:
            return JSONResponse(
                {"ok": False, "error": f"Upstream '{route.id}' timed out"},
                status_code=504,
            )
        except Exception as exc:
            return JSONResponse(
                {"ok": False, "error": f"Gateway proxy error: {exc}"},
                status_code=502,
            )

        resp_ct = (upstream_resp.headers.get("content-type") or "").lower()
        is_sse = upstream_resp.status_code == 200 and resp_ct.startswith("text/event-stream")
        if is_sse and state["active_sse"] >= cfg.max_sse_clients:
            await upstream_resp.aclose()
            return JSONResponse({"ok": False, "error": "Too many concurrent SSE streams"}, status_code=429)

        out_headers: dict[str, str] = {}
        for k, v in upstream_resp.headers.items():
            kl = k.lower()
            if kl in _HOP_BY_HOP:
                continue
            if kl in _PRESERVED_RESP_HDRS or kl.startswith("x-"):
                out_headers[k] = v

        if is_sse:
            out_headers["Cache-Control"] = "no-cache, no-transform"
            out_headers["X-Accel-Buffering"] = "no"
            out_headers["Content-Encoding"] = "identity"
            for ck in list(out_headers.keys()):
                if ck.lower() == "content-length":
                    out_headers.pop(ck, None)

        async def _stream_response():
            counted = False
            try:
                if is_sse:
                    state["active_sse"] += 1
                    counted = True
                async for chunk in upstream_resp.aiter_raw():
                    if chunk:
                        yield chunk
            finally:
                if counted:
                    state["active_sse"] = max(0, state["active_sse"] - 1)
                await upstream_resp.aclose()

        return StreamingResponse(
            _stream_response(),
            status_code=upstream_resp.status_code,
            headers=out_headers,
            media_type=upstream_resp.headers.get("content-type"),
        )

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    _cfg = load_gateway_config()
    uvicorn.run(app, host=_cfg.listen_host, port=_cfg.listen_port, log_level="warning")
