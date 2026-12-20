"""Red-team security & protocol regression suite for D:\\pc-edge-gateway (v1.0.0).

Covers:
1. Exact prefix boundary matching (/unit-a-evil MUST NOT match /unit-a).
2. Adversarial deny_paths bypass matrix: /unit-a/internal/ws, uppercase, trailing slash,
   double slash, dot-dot traversal, %2f / %2F / %252f / %2e%2e URL-encoded bypasses, and query strings.
3. Anti-spoofing: configured public_url overrides spoofed X-Forwarded-Host / X-Forwarded-Proto.
4. Data-driven RFC 9728 / RFC 8414 §3 / OpenID discovery routing for strip_prefix routes.
5. Critical response header passthrough: Location, WWW-Authenticate (with resource_metadata),
   Mcp-Session-Id, Allow, Content-Range, Accept-Ranges, X-File-SHA256, Content-Disposition,
   and zero-byte 202 / 204 streaming integrity.
6. SSE counter hygiene: non-200 and non-SSE responses NEVER increment active_sse_clients,
   real SSE increments during stream and returns strictly to 0 after completion.
7. /_gateway/health: public/proxied requests NEVER enumerate routes; pure loopback returns
   route health with zero internal 127.0.0.1:port leaks.
8. gateway_daemon.py pure CREATE_NO_WINDOW (no DETACHED_PROCESS) & start_gateway.ps1 zero hardcoded user paths.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.testclient import TestClient

GW_ROOT = Path(__file__).resolve().parent
if str(GW_ROOT) not in sys.path:
    sys.path.insert(0, str(GW_ROOT))

import console_server  # noqa: E402
import gateway_daemon  # noqa: E402
from gateway_server import GATEWAY_VERSION, GatewayConfig, RouteRule, create_app, is_path_denied, resolve_route  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_mock_backends() -> tuple[FastAPI, FastAPI]:
    unit_a = FastAPI()
    unit_b = FastAPI()

    @unit_a.get("/health")
    async def ua_health():
        return {"ok": True, "unit": "unit-a"}

    @unit_a.get("/.well-known/oauth-protected-resource/mcp")
    async def ua_pr(request: Request):
        proto = request.headers.get("x-forwarded-proto", "http")
        host = request.headers.get("x-forwarded-host", "127.0.0.1")
        prefix = request.headers.get("x-forwarded-prefix", "")
        base = f"{proto}://{host}{prefix}"
        return {"resource": f"{base}/mcp", "authorization_servers": [base]}

    @unit_a.get("/.well-known/oauth-authorization-server")
    @unit_a.get("/.well-known/openid-configuration")
    async def ua_as(request: Request):
        proto = request.headers.get("x-forwarded-proto", "http")
        host = request.headers.get("x-forwarded-host", "127.0.0.1")
        prefix = request.headers.get("x-forwarded-prefix", "")
        base = f"{proto}://{host}{prefix}"
        return {"issuer": base, "token_endpoint": f"{base}/oauth/token"}

    @unit_a.get("/mcp")
    async def ua_mcp_get():
        return JSONResponse({"error": "Method Not Allowed"}, status_code=405, headers={"Allow": "POST, DELETE, OPTIONS"})

    @unit_a.post("/mcp")
    async def ua_mcp_post(request: Request):
        if not request.headers.get("authorization"):
            proto = request.headers.get("x-forwarded-proto", "http")
            host = request.headers.get("x-forwarded-host", "127.0.0.1")
            prefix = request.headers.get("x-forwarded-prefix", "")
            www = f'Bearer resource_metadata="{proto}://{host}{prefix}/.well-known/oauth-protected-resource/mcp", scope="mcp"'
            return JSONResponse({"detail": "Missing Bearer"}, status_code=401, headers={"WWW-Authenticate": www})
        body = await request.json()
        if body.get("method") == "notifications/initialized":
            return Response(status_code=202, headers={"mcp-session-id": "sid-ua-1"})
        return JSONResponse({"ok": True, "unit": "unit-a"}, headers={"mcp-session-id": "sid-ua-1"})

    @unit_a.get("/oauth/redirect-test")
    async def ua_redir():
        return Response(status_code=302, headers={"Location": "https://callback.example.test/oauth-redirect?code=abc"})

    @unit_a.get("/files/download")
    async def ua_dl():
        return Response(
            content=b"0123456789",
            status_code=206,
            media_type="application/octet-stream",
            headers={
                "Content-Range": "bytes 0-9/100",
                "Accept-Ranges": "bytes",
                "X-File-SHA256": "deadbeef" * 8,
                "Content-Disposition": 'attachment; filename="demo.bin"',
            },
        )

    @unit_a.get("/events")
    async def ua_sse(request: Request):
        mode = request.query_params.get("mode", "ok")
        if mode == "401":
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
        if mode == "json":
            return JSONResponse({"ok": True, "not_sse": True})

        async def _gen():
            yield b"data: hello\n\n"
            await asyncio.sleep(0.02)
            yield b"data: bye\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream")

    @unit_a.get("/internal/ws")
    async def ua_ws_should_never_be_reached():
        return JSONResponse({"leaked": True}, status_code=200)

    @unit_b.get("/health")
    async def ub_health():
        return {"ok": True, "unit": "unit-b"}

    @unit_b.get("/{rest:path}")
    async def ub_catchall(rest: str):
        return {"unit": "unit-b", "path": "/" + rest}

    return unit_a, unit_b


class _LiveUvicorn:
    def __init__(self, app: FastAPI) -> None:
        self.port = _free_port()
        self._srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error"))
        self._thr = threading.Thread(target=self._srv.run, daemon=True)

    def start(self) -> None:
        self._thr.start()
        for _ in range(50):
            if self._srv.started:
                return
            time.sleep(0.05)
        raise RuntimeError("Mock upstream failed to start")

    def stop(self) -> None:
        self._srv.should_exit = True
        self._thr.join(timeout=3.0)


class TestPcEdgeGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ua_app, ub_app = _make_mock_backends()
        cls.ua_srv = _LiveUvicorn(ua_app)
        cls.ub_srv = _LiveUvicorn(ub_app)
        cls.ua_srv.start()
        cls.ub_srv.start()

        cls.cfg = GatewayConfig(
            listen_host="127.0.0.1",
            listen_port=18080,
            public_url="https://edge.example.test",
            public_scheme="https",
            public_netloc="edge.example.test",
            max_sse_clients=4,
            routes=(
                RouteRule(
                    id="unit-a",
                    prefix="/unit-a",
                    prefix_cmp="/unit-a",
                    upstream=f"http://127.0.0.1:{cls.ua_srv.port}",
                    strip_prefix=True,
                    deny_paths=("/internal/ws",),
                    oauth_mcp_path="/mcp",
                    sse_paths=("/events",),
                ),
                RouteRule(
                    id="unit-b",
                    prefix="/",
                    prefix_cmp="/",
                    upstream=f"http://127.0.0.1:{cls.ub_srv.port}",
                    strip_prefix=False,
                    deny_paths=(),
                    oauth_mcp_path="/mcp",
                    sse_paths=("/api/events",),
                ),
            ),
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.ua_srv.stop()
        cls.ub_srv.stop()

    def test_01_prefix_boundary_and_deny_paths_red_team_matrix(self) -> None:
        # Prefix boundary: /unit-a-evil MUST NOT match /unit-a!
        r_evil, up_evil, _ = resolve_route(self.cfg, "/unit-a-evil/health")
        assert r_evil is not None
        self.assertEqual(r_evil.id, "unit-b")
        self.assertEqual(up_evil, "/unit-a-evil/health")

        # Pure resolver deny_paths matrix (including URL-encoded %2f, %252f, %2e%2e, uppercase, trailing/double slash)
        attack_paths = [
            "/unit-a/internal/ws",
            "/unit-a/INTERNAL/WS",
            "/unit-a/internal/ws/",
            "/unit-a//internal//ws",
            "/unit-a/foo/../internal/ws",
            "/unit-a/internal%2fws",
            "/unit-a/internal%2Fws",
            "/unit-a/internal%252fws",
            "/unit-a/foo/%2e%2e/internal/ws",
            "/UNIT-A/internal/ws/sub",
        ]
        for ap in attack_paths:
            route, up, _ = resolve_route(self.cfg, ap)
            self.assertIsNotNone(route, f"Route missing for {ap}")
            assert route is not None
            self.assertEqual(route.id, "unit-a", f"Unexpected route for {ap}")
            self.assertTrue(is_path_denied(route, up), f"Attack path MUST be denied: {ap} -> {up}")

        # Live HTTP test via TestClient (including query params and encoded slashes)
        app = create_app(self.cfg)
        with TestClient(app) as client:
            for hp in (
                "/unit-a/internal/ws",
                "/unit-a/internal/ws?token=abc",
                "/unit-a/INTERNAL/WS/",
                "/unit-a//internal//ws",
                "/unit-a/foo/../internal/ws",
                "/unit-a/internal%2fws",
                "/unit-a/internal%252fws",
                "/unit-a/foo/%2e%2e/internal/ws",
            ):
                resp = client.get(hp)
                self.assertEqual(resp.status_code, 404, f"Live gateway MUST return 404 for {hp}, got {resp.status_code}")

            # /unit-a-evil/health routes to unit-b, NOT unit-a
            r_b = client.get("/unit-a-evil/health")
            self.assertEqual(r_b.status_code, 200)
            self.assertEqual(r_b.json()["unit"], "unit-b")

    def test_02_anti_spoofing_oauth_discovery_and_header_passthrough(self) -> None:
        app = create_app(self.cfg)
        spoof = {"X-Forwarded-Host": "attacker.evil.com", "X-Forwarded-Proto": "http", "X-Forwarded-Prefix": "/fake"}
        with TestClient(app) as client:
            # 1) Data-driven RFC 9728 / RFC 8414 §3 / OpenID discovery with anti-spoofing
            r_pr = client.get("/.well-known/oauth-protected-resource/unit-a/mcp", headers=spoof)
            self.assertEqual(r_pr.status_code, 200)
            self.assertEqual(r_pr.json()["resource"], "https://edge.example.test/unit-a/mcp")
            self.assertEqual(r_pr.json()["authorization_servers"], ["https://edge.example.test/unit-a"])

            for disc in (
                "/.well-known/oauth-authorization-server/unit-a",
                "/.well-known/openid-configuration/unit-a",
                "/unit-a/.well-known/oauth-authorization-server",
            ):
                r_as = client.get(disc, headers=spoof)
                self.assertEqual(r_as.status_code, 200, f"Discovery failed: {disc}")
                self.assertEqual(r_as.json()["issuer"], "https://edge.example.test/unit-a")
                self.assertNotIn("attacker.evil.com", json.dumps(r_as.json()))

            # 2) WWW-Authenticate + anti-spoofing passthrough on 401
            r_401 = client.post("/unit-a/mcp", headers=spoof, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(r_401.status_code, 401)
            self.assertIn(
                'resource_metadata="https://edge.example.test/unit-a/.well-known/oauth-protected-resource/mcp"',
                r_401.headers.get("www-authenticate", ""),
            )

            # 3) Allow header on 405 & zero-byte 202 + Mcp-Session-Id passthrough
            r_405 = client.get("/unit-a/mcp")
            self.assertEqual(r_405.status_code, 405)
            self.assertIn("POST", r_405.headers.get("allow", ""))

            r_202 = client.post(
                "/unit-a/mcp",
                headers={"Authorization": "Bearer ok"},
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            self.assertEqual(r_202.status_code, 202)
            self.assertEqual(r_202.headers.get("mcp-session-id"), "sid-ua-1")
            self.assertEqual(r_202.content, b"")

            # 4) Location 302 passthrough without following redirect
            r_302 = client.get("/unit-a/oauth/redirect-test", follow_redirects=False)
            self.assertEqual(r_302.status_code, 302)
            self.assertTrue(r_302.headers["location"].startswith("https://callback.example.test/oauth-redirect"))

            # 5) Range 206 + Content-Range + Accept-Ranges + X-File-SHA256 + Content-Disposition passthrough
            r_dl = client.get("/unit-a/files/download")
            self.assertEqual(r_dl.status_code, 206)
            self.assertEqual(r_dl.headers.get("content-range"), "bytes 0-9/100")
            self.assertEqual(r_dl.headers.get("accept-ranges"), "bytes")
            self.assertEqual(r_dl.headers.get("x-file-sha256"), "deadbeef" * 8)
            self.assertIn("demo.bin", r_dl.headers.get("content-disposition", ""))

    def test_03_sse_counter_hygiene_and_gateway_health_zero_route_leak(self) -> None:
        app = create_app(self.cfg)
        with TestClient(app) as client:
            # Non-200 and non-SSE responses on /events MUST NOT leak active_sse_clients
            self.assertEqual(client.get("/unit-a/events?mode=401").status_code, 401)
            self.assertEqual(client.get("/unit-a/events?mode=json").status_code, 200)
            h1 = client.get("/_gateway/health").json()
            self.assertEqual(h1["active_sse_clients"], 0)

            # Real SSE stream completes and returns active_sse_clients to 0
            r_sse = client.get("/unit-a/events?mode=ok")
            self.assertEqual(r_sse.status_code, 200)
            self.assertIn("data: hello", r_sse.text)
            self.assertEqual(r_sse.headers.get("x-accel-buffering"), "no")

            # Public/proxied /_gateway/health MUST NOT enumerate routes or active_sse_clients
            h_pub = client.get("/_gateway/health", headers={"X-Forwarded-For": "203.0.113.9"}).json()
            self.assertEqual(
                h_pub,
                {"ok": True, "status": "online", "service": "pc-edge-gateway", "version": GATEWAY_VERSION},
            )
            self.assertNotIn("routes", h_pub)
            self.assertNotIn("unit-a", json.dumps(h_pub))

            # Pure loopback /_gateway/health returns route health without 127.0.0.1:port leaks
            h2 = client.get("/_gateway/health").json()
            self.assertTrue(h2["ok"])
            self.assertEqual(h2["version"], GATEWAY_VERSION)
            self.assertEqual(h2["active_sse_clients"], 0)
            self.assertNotIn("127.0.0.1", json.dumps(h2))
            self.assertNotIn(str(self.ua_srv.port), json.dumps(h2))
            self.assertTrue(all(r["healthy"] for r in h2["routes"]))

    def test_04_daemon_flags_and_script_hygiene(self) -> None:
        # Pure CREATE_NO_WINDOW without DETACHED_PROCESS (0x8)
        self.assertEqual(gateway_daemon.CREATE_NO_WINDOW, 0x08000000)
        self.assertEqual(gateway_daemon.CREATE_NO_WINDOW & 0x00000008, 0)
        daemon_src = (GW_ROOT / "gateway_daemon.py").read_text(encoding="utf-8")
        self.assertNotIn("DETACHED_PROCESS", daemon_src)
        self.assertNotIn("0x00000008", daemon_src)

        # start_gateway.ps1 must have zero hardcoded C:\Users\asus paths
        ps_src = (GW_ROOT / "start_gateway.ps1").read_text(encoding="utf-8")
        self.assertNotRegex(ps_src, re.compile(r"C:\\Users\\asus", re.I))

    def test_05_cloudflared_url_extract_and_discovery_register(self) -> None:
        self.assertEqual(
            gateway_daemon.extract_trycloudflare_url("| https://demo-edge-123.trycloudflare.com  |"),
            "https://demo-edge-123.trycloudflare.com",
        )
        self.assertIsNone(gateway_daemon.extract_trycloudflare_url("no tunnel url here"))

        # Time baseline check: wait_gateway_health must use monotonic(), never wall-clock time.time()
        daemon_src = (GW_ROOT / "gateway_daemon.py").read_text(encoding="utf-8")
        self.assertNotIn("time.time()", daemon_src)

        reg_app = FastAPI()
        seen: dict[str, object] = {"deleted": False}

        @reg_app.put("/_register")
        async def _reg(request: Request):
            seen["secret"] = request.headers.get("x-register-token")
            seen["ua"] = request.headers.get("user-agent")
            seen["body"] = await request.json()
            return {"ok": True}

        @reg_app.delete("/_register")
        async def _unreg(request: Request):
            seen["deleted"] = request.headers.get("x-register-token") == "sec-test-123"
            return {"ok": True, "target": ""}

        reg_srv = _LiveUvicorn(reg_app)
        reg_srv.start()
        try:
            disc_cfg = {
                "register_url": f"http://127.0.0.1:{reg_srv.port}/_register",
                "register_secret": "sec-test-123",
                "target_path": "/unit-a/mcp",
                "token_hashes": ["a" * 64, "b" * 64],
            }
            ok, detail = gateway_daemon.register_discovery_target(
                disc_cfg,
                "https://demo-edge-123.trycloudflare.com",
                retries=1,
            )
            self.assertTrue(ok, detail)
            self.assertEqual(detail, "https://demo-edge-123.trycloudflare.com/unit-a/mcp")
            self.assertEqual(seen["secret"], "sec-test-123")
            self.assertEqual(
                seen["body"],
                {"target": "https://demo-edge-123.trycloudflare.com/unit-a/mcp", "token_hashes": ["a" * 64, "b" * 64], "ttl_s": 180},
            )

            # Graceful unregister (DELETE /_register)
            u_ok, u_detail = gateway_daemon.unregister_discovery_target(disc_cfg, timeout_s=3.0)
            self.assertTrue(u_ok, u_detail)
            self.assertTrue(seen["deleted"])

            # Cancelled stop_event aborts wait_public_dns_ready immediately (<0.2s)
            ev = threading.Event()
            ev.set()
            t0 = time.monotonic()
            ok_dns, reason_dns = gateway_daemon.wait_public_dns_ready(
                "https://demo-edge-123.trycloudflare.com",
                ev,
                timeout_s=10.0,
                warmup_s=5.0,
            )
            self.assertFalse(ok_dns)
            self.assertEqual(reason_dns, "stopped")
            self.assertLess(time.monotonic() - t0, 0.5)
        finally:
            reg_srv.stop()

    def test_06_console_loopback_firewall_and_dns_rebinding_protection(self) -> None:
        # 1) Gateway Data Plane (:18080) MUST return 404 for public /_console & ALL /_api/* (zero coupling!)
        gw_app = create_app(self.cfg)
        with TestClient(gw_app) as gw_client:
            for hdrs in (
                {"X-Forwarded-For": "203.0.113.5"},
                {"CF-RAY": "abc123-DFW"},
                {"CF-Connecting-IP": "203.0.113.5"},
                {"Host": "attacker.evil.com"},
            ):
                self.assertEqual(gw_client.get("/_console", headers=hdrs).status_code, 404, f"Leaked /_console with {hdrs}")
                self.assertEqual(gw_client.get("/_api/overview", headers=hdrs).status_code, 404, f"Leaked /_api/overview with {hdrs}")
            # Loopback /_api/* is also 404 on data plane (moved to isolated :18081 console plane)
            self.assertEqual(gw_client.get("/_api/overview").status_code, 404)
            # Loopback /_console on data plane redirects (307) cleanly to isolated console plane :18081
            r_redir = gw_client.get("/_console", follow_redirects=False)
            self.assertEqual(r_redir.status_code, 307)
            self.assertEqual(r_redir.headers.get("location"), "http://127.0.0.1:18081/_console")

        # 2) Isolated Console & UI Plane (:18081) enforces strict loopback + CSRF firewall
        con_app = console_server.create_console_app()
        with TestClient(con_app) as client:
            for hdrs in (
                {"X-Forwarded-For": "203.0.113.5"},
                {"CF-RAY": "abc123-DFW"},
                {"CF-Connecting-IP": "203.0.113.5"},
                {"Host": "attacker.evil.com"},
            ):
                self.assertEqual(client.get("/_console", headers=hdrs).status_code, 404, f"Leaked /_console with {hdrs}")
                self.assertEqual(client.get("/_api/overview", headers=hdrs).status_code, 404, f"Leaked /_api/overview with {hdrs}")
                self.assertEqual(
                    client.post("/_api/autostart", headers={**hdrs, "X-EdgeDock-Local": "1"}, json={"enabled": False}).status_code,
                    404,
                    f"Leaked POST /_api/autostart with {hdrs}",
                )
                self.assertEqual(
                    client.post("/_api/planes/gateway/action", headers={**hdrs, "X-EdgeDock-Local": "1"}, json={"action": "restart"}).status_code,
                    404,
                )

            # Loopback POST without CSRF header or with evil Origin MUST be blocked (404)
            self.assertEqual(client.post("/_api/autostart", json={"enabled": False}).status_code, 404)
            self.assertEqual(client.post("/_api/planes/gateway/action", json={"action": "restart"}).status_code, 404)
            self.assertEqual(
                client.post(
                    "/_api/autostart",
                    headers={"X-EdgeDock-Local": "1", "Origin": "https://evil.example"},
                    json={"enabled": False},
                ).status_code,
                404,
            )

            # Loopback GET with Sec-Fetch-Site: cross-site MUST be blocked (404) to prevent cross-site <img> PNG card load
            for cross_path in (
                "/_console",
                "/_api/overview",
                "/_api/modules/cloud-ai-control/agents/default/export?format=png",
            ):
                self.assertEqual(
                    client.get(cross_path, headers={"Sec-Fetch-Site": "cross-site"}).status_code,
                    404,
                    f"Cross-site GET leaked on {cross_path}",
                )
            self.assertEqual(client.get("/_api/overview", headers={"Sec-Fetch-Site": "same-origin"}).status_code, 200)
            self.assertEqual(client.get("/_console", headers={"Sec-Fetch-Site": "none"}).status_code, 200)

            # Direct loopback GET /_console, /_console/health, and /_api/overview succeed with 200
            self.assertEqual(client.get("/_console/health").status_code, 200)
            r_ui = client.get("/_console")
            self.assertEqual(r_ui.status_code, 200)
            self.assertIn("EdgeDock", r_ui.text)
            r_ov = client.get("/_api/overview")
            self.assertEqual(r_ov.status_code, 200)
            ov = r_ov.json()
            self.assertTrue(ov["ok"])
            self.assertEqual(ov["app"], "EdgeDock")
            self.assertEqual([p["id"] for p in ov.get("planes") or []], ["gateway", "tunnels", "console"])

    def test_07_runtime_lazy_pid_validation(self) -> None:
        orig_path = gateway_daemon.RUNTIME_PATH
        tmp_rt = GW_ROOT / ".test_stale_runtime.tmp"
        try:
            gateway_daemon.RUNTIME_PATH = tmp_rt
            tmp_rt.write_text(json.dumps({"status": "online", "pid": 99999999}), encoding="utf-8")
            rt = gateway_daemon.read_runtime()
            self.assertEqual(rt["status"], "offline")
            self.assertTrue(rt.get("stale_detected"))
        finally:
            gateway_daemon.RUNTIME_PATH = orig_path
            tmp_rt.unlink(missing_ok=True)

    def test_08_gateway_zero_ui_coupling_and_hot_reload_routes(self) -> None:
        # Data plane source MUST NOT import module_manager or console_server
        gw_src = (GW_ROOT / "gateway_server.py").read_text(encoding="utf-8")
        self.assertNotIn("import module_manager", gw_src)
        self.assertNotIn("import console_server", gw_src)

        tmp_routes = GW_ROOT / ".test_hot_routes.json"
        try:
            cfg1 = {
                "listen_host": "127.0.0.1",
                "listen_port": 18080,
                "public_url": "https://edge.example.test",
                "routes": [
                    {
                        "id": "unit-a",
                        "prefix": "/unit-a",
                        "upstream": f"http://127.0.0.1:{self.ua_srv.port}",
                        "strip_prefix": True,
                        "deny_paths": [],
                    }
                ],
            }
            tmp_routes.write_text(json.dumps(cfg1), encoding="utf-8")
            app = create_app(routes_path=tmp_routes)
            with TestClient(app) as client:
                h1 = client.get("/_gateway/health").json()
                self.assertEqual(h1["config_generation"], 1)
                self.assertEqual(client.get("/unit-a/health").status_code, 200)
                self.assertEqual(client.get("/unit-b/health").status_code, 404)

                # Mutate routes.json on disk -> must hot-reload without recreating/restarting app!
                time.sleep(1.1)
                cfg2 = dict(cfg1)
                cfg2["routes"] = [
                    *cfg1["routes"],
                    {
                        "id": "unit-b",
                        "prefix": "/unit-b",
                        "upstream": f"http://127.0.0.1:{self.ub_srv.port}",
                        "strip_prefix": True,
                        "deny_paths": [],
                    },
                ]
                tmp_routes.write_text(json.dumps(cfg2), encoding="utf-8")
                h2 = client.get("/_gateway/health").json()
                self.assertEqual(h2["config_generation"], 2)
                self.assertEqual(client.get("/unit-b/health").status_code, 200)
        finally:
            tmp_routes.unlink(missing_ok=True)

    def test_09_tunnel_runner_hot_reloads_token_hashes(self) -> None:
        tmp_routes = GW_ROOT / ".test_tunnel_hashes.json"
        try:
            spec = {
                "id": "cf_quick",
                "provider": "none",
                "discovery": {
                    "register_url": "https://example.workers.dev/_register",
                    "register_secret": "sec",
                    "target_path": "/pc-bridge/mcp",
                    "token_hashes": ["1" * 64],
                },
            }
            tmp_routes.write_text(json.dumps({"extra_tunnels": [spec]}), encoding="utf-8")
            runner = gateway_daemon.ExtraTunnelRunner(spec, "127.0.0.1", 18080, lambda: None, routes_path=tmp_routes)
            self.assertEqual(runner._fresh_discovery()["token_hashes"], ["1" * 64])

            # Simulate adding a new employee hash to routes.json while tunnel coordinator stays running
            spec2 = json.loads(json.dumps(spec))
            spec2["discovery"]["token_hashes"].append("2" * 64)
            tmp_routes.write_text(json.dumps({"extra_tunnels": [spec2]}), encoding="utf-8")
            self.assertEqual(runner._fresh_discovery()["token_hashes"], ["1" * 64, "2" * 64])
        finally:
            tmp_routes.unlink(missing_ok=True)

    def test_10_extra_tunnel_429_cooldown_and_manual_override(self) -> None:
        spec = {"id": "cf_quick", "provider": "none", "rate_limit_cooldown_s": 600}
        runner = gateway_daemon.ExtraTunnelRunner(spec, "127.0.0.1", 18080, lambda: None)
        runner.cmd = ["dummy"]  # allow poll_and_restart logic without spawning during cooldown
        now = time.monotonic()
        runner._cooldown_until = now + 500.0
        runner._next_restart_at = now + 500.0
        runner.last_error = "429 临时限流"
        snap = runner.snapshot()
        self.assertEqual(snap["state"], "cooldown")
        self.assertGreater(snap["cooldown_remaining_s"], 450)
        self.assertIsNone(snap["pid"])
        self.assertFalse(runner.poll_and_restart())

        # Manual restart clears cooldown (negative liberty)
        runner.cmd = None
        runner.restart_now()
        self.assertEqual(runner.snapshot()["cooldown_remaining_s"], 0)

    def test_11_route_notifier_zero_secret_hmac_and_anti_spoof(self) -> None:
        import route_notifier

        tok_a = "secret_agent_alpha_1234567890"
        tok_b = "secret_agent_beta_0987654321"
        urls = [
            "https://demo-123.trycloudflare.com/pc-bridge/mcp",
            "https://edge.example.test/pc-bridge/mcp",
        ]
        payload = route_notifier.sign_route_payload(urls, [tok_a, tok_b])
        sub, body = route_notifier.format_route_email(payload, reason="unit_test")

        # HARD INVARIANT: ZERO plaintext secrets ever appear in email subject or body!
        self.assertNotIn(tok_a, sub + body)
        self.assertNotIn(tok_b, sub + body)

        # Both agents verify cleanly using their unchanged local keys
        ok_a, _, out_a = route_notifier.verify_route_payload(payload, tok_a)
        ok_b, _, out_b = route_notifier.verify_route_payload(payload, tok_b)
        self.assertTrue(ok_a)
        self.assertTrue(ok_b)
        self.assertEqual(out_a, urls)
        self.assertEqual(out_b, urls)

        # Tampered URL (phishing/SSRF hijack) MUST fail HMAC verification
        tampered = json.loads(json.dumps(payload))
        tampered["urls"] = ["https://evil.attacker.example/pc-bridge/mcp"]
        ok_t, reason_t, _ = route_notifier.verify_route_payload(tampered, tok_a)
        self.assertFalse(ok_t)
        self.assertEqual(reason_t, "signature_mismatch")

        # Unknown key MUST fail verification
        ok_u, _, _ = route_notifier.verify_route_payload(payload, "wrong_key")
        self.assertFalse(ok_u)

        # Console /_api/mail/config NEVER returns SMTP password & enforces CSRF on POST
        con_app = console_server.create_console_app()
        with TestClient(con_app) as client:
            r_get = client.get("/_api/mail/config")
            self.assertEqual(r_get.status_code, 200)
            self.assertNotIn("password", r_get.json()["mail"])
            self.assertEqual(client.post("/_api/mail/config", json={"enabled": False}).status_code, 404)
            self.assertEqual(client.get("/_api/mail/config", headers={"Sec-Fetch-Site": "cross-site"}).status_code, 404)

    def test_12_three_tier_degradation_cascade(self) -> None:
        import direct_ingress
        import module_manager

        # CGNAT / RFC1918 MUST NOT be misreported as public IPv4
        self.assertFalse(direct_ingress._is_truly_public_ipv4("100.64.164.2"))
        self.assertFalse(direct_ingress._is_truly_public_ipv4("192.168.10.53"))
        self.assertTrue(direct_ingress._is_truly_public_ipv4("8.8.8.8"))

        # Custom direct URL takes Tier 1 priority cleanly; when disabled, degrades directly to Tier 2 -> Tier 3
        tmp_r = GW_ROOT / ".test_direct_routes.json"
        try:
            tmp_r.write_text(
                json.dumps(
                    {
                        "listen_port": 18080,
                        "direct": {"enabled": True, "public_url": "https://direct.example.test"},
                    }
                ),
                encoding="utf-8",
            )
            di = direct_ingress.probe_direct_ingress(tmp_r, force_refresh=True)
            self.assertTrue(di["online"])
            self.assertEqual(di["tier"], 1)
            self.assertEqual(di["public_url"], "https://direct.example.test")

            tmp_r.write_text(json.dumps({"listen_port": 18080, "direct": {"enabled": False}}), encoding="utf-8")
            di_off = direct_ingress.probe_direct_ingress(tmp_r, force_refresh=True)
            self.assertFalse(di_off["online"])
            self.assertEqual(di_off["state"], "disabled")
        finally:
            tmp_r.unlink(missing_ok=True)
            direct_ingress._CACHE_RESULT = None

        # Overview includes direct_ingress and ordered entry_cascade
        ov = module_manager.read_sanitized_overview()
        self.assertIn("direct_ingress", ov)
        self.assertIn("entry_cascade", ov)
        self.assertIsInstance(ov["entry_cascade"], list)

    def test_13_ingress_setup_and_console_api(self) -> None:
        import console_server
        import ingress_setup

        tmp_r = GW_ROOT / ".test_ingress_routes.json"
        try:
            tmp_r.write_text(
                json.dumps(
                    {
                        "listen_port": 18080,
                        "public_url": "https://old.ngrok-free.dev",
                        "tunnel": {"provider": "ngrok", "ngrok_domain": "old.ngrok-free.dev"},
                        "extra_tunnels": [
                            {
                                "id": "cf_quick",
                                "enabled": True,
                                "provider": "cloudflared",
                                "discovery": {
                                    "register_url": "https://w.example.workers.dev/_register",
                                    "register_secret": "super_secret_should_never_leak",
                                    "target_path": "/pc-bridge/mcp",
                                    "token_hashes": ["abc123"],
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # Sanitized read MUST NOT expose register_secret
            cfg = ingress_setup.get_sanitized_ingress_config(tmp_r)
            self.assertTrue(cfg["ok"])
            self.assertNotIn("super_secret_should_never_leak", json.dumps(cfg))
            self.assertTrue(cfg["cloudflare"]["register_secret_configured"])
            self.assertEqual(cfg["cloudflare"]["worker_url"], "https://w.example.workers.dev")

            # Tier 1 save normalizes URL
            r1 = ingress_setup.save_direct_config(
                {"enabled": True, "public_url": "home.dynv6.net:18080", "scheme": "https"},
                routes_path=tmp_r,
            )
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["direct"]["public_url"], "https://home.dynv6.net:18080")
            self.assertTrue(r1["probe"]["online"])

            # Tier 2 save normalizes full URL down to bare host
            r2 = ingress_setup.save_ngrok_config(
                {"domain": "https://clean-host.ngrok-free.dev/pc-bridge/mcp", "apply_now": False},
                routes_path=tmp_r,
            )
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["domain"], "clean-host.ngrok-free.dev")

            # Tier 3 save appends /_register and preserves existing secret when left blank
            r3 = ingress_setup.save_cloudflare_config(
                {"enabled": True, "worker_url": "https://new-w.example.workers.dev", "register_secret": "", "apply_now": False},
                routes_path=tmp_r,
            )
            self.assertTrue(r3["ok"])
            saved = json.loads(tmp_r.read_text(encoding="utf-8"))
            self.assertEqual(saved["extra_tunnels"][0]["discovery"]["register_url"], "https://new-w.example.workers.dev/_register")
            self.assertEqual(saved["extra_tunnels"][0]["discovery"]["register_secret"], "super_secret_should_never_leak")

            # Worker kit generates valid JS + random secret
            kit = ingress_setup.generate_cloudflare_worker_kit(tmp_r)
            self.assertTrue(kit["ok"])
            self.assertIn("RELAY_KV", kit["worker_code"])
            self.assertTrue(kit["suggested_secret"].startswith("edk_"))
        finally:
            tmp_r.unlink(missing_ok=True)
            import direct_ingress
            direct_ingress.invalidate_cache()

        # Console plane API enforces loopback + CSRF on ingress endpoints
        con_app = console_server.create_console_app()
        with TestClient(con_app) as client:
            r_get = client.get("/_api/ingress/config")
            self.assertEqual(r_get.status_code, 200)
            self.assertIn("direct", r_get.json())
            self.assertIn("ngrok", r_get.json())
            self.assertIn("cloudflare", r_get.json())
            self.assertEqual(client.get("/_api/ingress/cloudflare/worker_kit").status_code, 200)
            # Missing CSRF header -> 404
            self.assertEqual(client.post("/_api/ingress/direct/save", json={"enabled": True}).status_code, 404)
            self.assertEqual(client.get("/_api/ingress/config", headers={"Sec-Fetch-Site": "cross-site"}).status_code, 404)

    def test_14_worker_template_rfc6750_and_oauth_discovery(self) -> None:
        import hashlib
        import shutil
        import subprocess
        import ingress_setup

        js = ingress_setup.WORKER_TEMPLATE_JS
        # Static invariants on Worker template
        self.assertIn("www-authenticate", js)
        self.assertIn('resource_metadata="', js)
        self.assertIn('scope="mcp"', js)
        self.assertIn('error="', js)
        self.assertIn("invalid_token", js)
        self.assertIn("isWellKnownDiscovery", js)
        self.assertNotIn('status: 403, error: "Invalid token"', js)

        node_bin = shutil.which("node")
        if not node_bin:
            return

        tmp_worker = GW_ROOT / ".test_worker_template.mjs"
        tmp_runner = GW_ROOT / ".test_worker_runner.mjs"
        valid_token = "tok_worker_valid_test_123456"
        valid_hash = hashlib.sha256(valid_token.encode("utf-8")).hexdigest()
        try:
            tmp_worker.write_text(js, encoding="utf-8")
            runner_src = f"""
import assert from "node:assert/strict";
import worker from {json.dumps(tmp_worker.as_uri())};

const kvStore = new Map();
const env = {{
  REGISTER_SECRET: "sec-worker-test",
  RELAY_KV: {{
    async get(k) {{ return kvStore.has(k) ? kvStore.get(k) : null; }},
    async put(k, v) {{ kvStore.set(k, v); }},
    async delete(k) {{ kvStore.delete(k); }},
  }},
}};

const upstreamCalls = [];
globalThis.fetch = async (url, init) => {{
  upstreamCalls.push({{ url: String(url), method: init?.method || "GET" }});
  return new Response(JSON.stringify({{ ok: true, proxied_url: String(url) }}), {{
    status: 200,
    headers: {{ "content-type": "application/json" }},
  }});
}};

const ORIGIN = "https://edge.example.workers.dev";
const RELAY = "https://demo-relay.ngrok-free.dev";
const EXPECTED_META = `${{ORIGIN}}/unit-a/.well-known/oauth-protected-resource/mcp`;
const EXPECTED_WWW_MISSING = `Bearer resource_metadata="${{EXPECTED_META}}", scope="mcp"`;
const EXPECTED_WWW_INVALID = `Bearer resource_metadata="${{EXPECTED_META}}", scope="mcp", error="invalid_token"`;

// 1. Register state with relay_origin online
let resp = await worker.fetch(new Request(`${{ORIGIN}}/_register`, {{
  method: "PUT",
  headers: {{ "x-register-token": "sec-worker-test", "content-type": "application/json" }},
  body: JSON.stringify({{
    relay_origin: RELAY,
    target_path: "/unit-a/mcp",
    token_hashes: [{json.dumps(valid_hash)}],
    ttl_s: 180,
  }}),
}}), env);
assert.equal(resp.status, 200);

// 2. Missing Bearer on /_resolve and /unit-a/mcp -> 401 with WWW-Authenticate (no error=)
for (const [method, path] of [["GET", "/_resolve"], ["POST", "/unit-a/mcp"], ["GET", "/unit-a/health"]]) {{
  resp = await worker.fetch(new Request(`${{ORIGIN}}${{path}}`, {{ method }}), env);
  assert.equal(resp.status, 401, `Expected 401 for missing bearer on ${{method}} ${{path}}`);
  assert.equal(resp.headers.get("www-authenticate"), EXPECTED_WWW_MISSING);
}}

// 3. Invalid Bearer on /_resolve and /unit-a/mcp -> 401 (RFC 6750, NOT 403) with error="invalid_token"
for (const [method, path] of [["GET", "/_resolve"], ["POST", "/unit-a/mcp"]]) {{
  resp = await worker.fetch(new Request(`${{ORIGIN}}${{path}}`, {{
    method,
    headers: {{ authorization: "Bearer wrong_token_xyz" }},
  }}), env);
  assert.equal(resp.status, 401, `Expected 401 for invalid bearer on ${{method}} ${{path}}`);
  assert.equal(resp.headers.get("www-authenticate"), EXPECTED_WWW_INVALID);
}}

// 4. Valid Bearer succeeds on /_resolve and /unit-a/mcp
resp = await worker.fetch(new Request(`${{ORIGIN}}/_resolve`, {{
  method: "GET",
  headers: {{ authorization: "Bearer {valid_token}" }},
}}), env);
assert.equal(resp.status, 200);
const resData = await resp.json();
assert.equal(resData.relay_mode, true);
assert.equal(resData.target, `${{ORIGIN}}/unit-a/mcp`);

resp = await worker.fetch(new Request(`${{ORIGIN}}/unit-a/mcp`, {{
  method: "POST",
  headers: {{ authorization: "Bearer {valid_token}", "content-type": "application/json" }},
  body: JSON.stringify({{ jsonrpc: "2.0", id: 1, method: "ping" }}),
}}), env);
assert.equal(resp.status, 200);
assert.equal(resp.headers.get("x-edgedock-relay"), "cf-worker");

// 5. Unauthenticated GET /.well-known/* and <prefix>/.well-known/* pass through to relay_origin
for (const dpath of [
  "/unit-a/.well-known/oauth-protected-resource/mcp",
  "/.well-known/oauth-protected-resource/unit-a/mcp",
  "/.well-known/oauth-authorization-server/unit-a",
  "/.well-known/openid-configuration/unit-a",
]) {{
  resp = await worker.fetch(new Request(`${{ORIGIN}}${{dpath}}`, {{ method: "GET" }}), env);
  assert.equal(resp.status, 200, `Discovery GET failed for ${{dpath}}`);
  assert.equal(resp.headers.get("x-edgedock-relay"), "cf-worker");
  const body = await resp.json();
  // Same-origin OAuth rewrite: upstream RELAY origin MUST be rewritten to Worker ORIGIN
  assert.equal(body.proxied_url, `${{ORIGIN}}${{dpath}}`);
}}

// 5b. Unauthenticated OAuth 2.1 endpoints (/oauth/authorize, /oauth/token, /oauth/register) & dynamic pcb_at_* token passthrough
for (const [method, opath] of [
  ["GET", "/unit-a/oauth/authorize"],
  ["POST", "/unit-a/oauth/token"],
  ["POST", "/unit-a/oauth/register"],
]) {{
  resp = await worker.fetch(new Request(`${{ORIGIN}}${{opath}}`, {{ method }}), env);
  assert.equal(resp.status, 200, `OAuth endpoint failed for ${{method}} ${{opath}}`);
  const ob = await resp.json();
  assert.equal(ob.proxied_url, `${{ORIGIN}}${{opath}}`);
}}

resp = await worker.fetch(new Request(`${{ORIGIN}}/unit-a/mcp`, {{
  method: "POST",
  headers: {{ authorization: "Bearer pcb_at_0123456789abcdefghijklmnopqrstuvwxyzABC", "content-type": "application/json" }},
  body: JSON.stringify({{ jsonrpc: "2.0", id: 2, method: "ping" }}),
}}), env);
assert.equal(resp.status, 200, "Dynamic OAuth pcb_at_* token should pass through to upstream verifier");

// 6. Non-GET to .well-known/* and encoded traversal MUST NOT bypass auth
resp = await worker.fetch(new Request(`${{ORIGIN}}/unit-a/.well-known/oauth-protected-resource/mcp`, {{ method: "POST" }}), env);
assert.equal(resp.status, 401);
assert.equal(resp.headers.get("www-authenticate"), EXPECTED_WWW_MISSING);

resp = await worker.fetch(new Request(`${{ORIGIN}}/.well-known/oauth-protected-resource/unit-a/mcp`, {{ method: "POST" }}), env);
assert.equal(resp.status, 404);

resp = await worker.fetch(new Request(`${{ORIGIN}}/.well-known/%2e%2e/unit-a/mcp`, {{ method: "GET" }}), env);
assert.equal(resp.status, 401);
assert.equal(resp.headers.get("www-authenticate"), EXPECTED_WWW_MISSING);

resp = await worker.fetch(new Request(`${{ORIGIN}}/.well-known/oauth-protected-resource%2f..%2funit-a/mcp`, {{ method: "GET" }}), env);
assert.equal(resp.status, 404);

// 7. When relay_origin is offline (state deleted), discovery is NOT proxied
resp = await worker.fetch(new Request(`${{ORIGIN}}/_register`, {{
  method: "DELETE",
  headers: {{ "x-register-token": "sec-worker-test" }},
}}), env);
assert.equal(resp.status, 200);

resp = await worker.fetch(new Request(`${{ORIGIN}}/.well-known/oauth-protected-resource/unit-a/mcp`, {{ method: "GET" }}), env);
assert.equal(resp.status, 404);

console.log("WORKER_BEHAVIOR_OK");
"""
            tmp_runner.write_text(runner_src, encoding="utf-8")
            proc = subprocess.run(
                [node_bin, str(tmp_runner)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"Worker JS test failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")
            self.assertIn("WORKER_BEHAVIOR_OK", proc.stdout)
        finally:
            tmp_worker.unlink(missing_ok=True)
            tmp_runner.unlink(missing_ok=True)

    def test_15_profile_aware_entry_url_ordering(self) -> None:
        import module_manager
        from unittest import mock

        u_direct = "https://home.dynv6.net:18080/unit-a/mcp"
        u_ngrok = "https://demo-edge.ngrok-free.dev/unit-a/mcp"
        u_cf_worker = "https://edge-worker.example.workers.dev"
        u_cf_quick = "https://fast-tunnel.trycloudflare.com/unit-a/mcp"
        full_pool = [u_direct, u_ngrok, u_cf_worker, u_cf_quick]

        # 1. Gemini profile: Tier 1 (Direct) -> Tier 3 (Cloudflare) -> Tier 2 (ngrok), zero channels dropped
        gem_order = module_manager.order_entry_urls_for_profile(full_pool, profile="gemini")
        self.assertEqual(gem_order, [u_direct, u_cf_worker, u_cf_quick, u_ngrok])
        self.assertEqual(set(gem_order), set(full_pool))

        # 2. Universal profile: Tier 1 (Direct) -> Tier 2 (ngrok) -> Tier 3 (Cloudflare), zero channels dropped
        uni_order = module_manager.order_entry_urls_for_profile(full_pool, profile="universal")
        self.assertEqual(uni_order, [u_direct, u_ngrok, u_cf_worker, u_cf_quick])
        self.assertEqual(set(uni_order), set(full_pool))

        # 3. Without Tier 1 Direct: Gemini puts Cloudflare Worker first and keeps ngrok in fallbacks
        no_direct = [u_ngrok, u_cf_worker, u_cf_quick]
        self.assertEqual(
            module_manager.order_entry_urls_for_profile(no_direct, profile="gemini"),
            [u_cf_worker, u_cf_quick, u_ngrok],
        )
        self.assertEqual(
            module_manager.order_entry_urls_for_profile(no_direct, profile="universal"),
            [u_ngrok, u_cf_worker, u_cf_quick],
        )

        # 4. Fallback profile detection by agent_id naming convention
        self.assertEqual(module_manager._resolve_agent_profile({}, "gemini-2"), "gemini")
        self.assertEqual(module_manager._resolve_agent_profile({}, "default"), "universal")
        self.assertEqual(module_manager._resolve_agent_profile({}, "muse-1"), "universal")

        # 5. End-to-end export_module_agent() passes profile-ordered entry_url + fallback_urls
        mock_mod_app = FastAPI()
        seen_exports: dict[str, dict[str, str]] = {}

        @mock_mod_app.get("/v3/agents")
        async def _list_agents():
            return {
                "agents": [
                    {"agent_id": "custom-gem", "profile": "gemini"},
                    {"agent_id": "default", "profile": "universal"},
                ]
            }

        @mock_mod_app.get("/v3/agents/{aid}/export")
        async def _export_agent(aid: str, request: Request):
            seen_exports[aid] = {
                "entry_url": request.query_params.get("entry_url", ""),
                "fallback_urls": request.query_params.get("fallback_urls", ""),
            }
            return JSONResponse({"ok": True, "agent_id": aid, **seen_exports[aid]})

        srv = _LiveUvicorn(mock_mod_app)
        srv.start()
        try:
            fake_mod = {"id": "unit-a", "port": srv.port, "route_prefix": "/unit-a"}
            with (
                mock.patch.object(module_manager, "_find_module", return_value=fake_mod),
                mock.patch.object(module_manager, "_read_module_tokens", return_value={"default": "tok-test"}),
                mock.patch.object(module_manager, "collect_public_entry_urls", return_value=[u_direct, u_ngrok, u_cf_worker]),
            ):
                code_g, _, _, _ = module_manager.export_module_agent("unit-a", "custom-gem")
                self.assertEqual(code_g, 200)
                self.assertEqual(seen_exports["custom-gem"]["entry_url"], u_direct)
                self.assertEqual(seen_exports["custom-gem"]["fallback_urls"], f"{u_cf_worker},{u_ngrok}")

                code_u, _, _, _ = module_manager.export_module_agent("unit-a", "default")
                self.assertEqual(code_u, 200)
                self.assertEqual(seen_exports["default"]["entry_url"], u_direct)
                self.assertEqual(seen_exports["default"]["fallback_urls"], f"{u_ngrok},{u_cf_worker}")
        finally:
            srv.stop()

    def test_16_custom_ingress_crud_validation_probe_and_four_tier_cascade(self) -> None:
        import console_server
        import ingress_setup
        import module_manager
        from unittest import mock

        tmp_r = GW_ROOT / ".test_custom_ingress_routes.json"
        probe_app = FastAPI()

        @probe_app.get("/health")
        async def _p_health():
            return {"ok": True}

        @probe_app.get("/mcp-only")
        async def _p_mcp_get():
            return Response(status_code=405)

        srv = _LiveUvicorn(probe_app)
        srv.start()
        try:
            tmp_r.write_text(
                json.dumps(
                    {
                        "listen_host": "127.0.0.1",
                        "listen_port": 18080,
                        "public_url": "https://demo-edge.ngrok-free.dev",
                        "routes": [{"id": "unit-a", "prefix": "/unit-a", "upstream": "http://127.0.0.1:9001", "oauth_mcp_path": "/mcp"}],
                        "extra_tunnels": [
                            {
                                "id": "cf_quick",
                                "enabled": True,
                                "provider": "cloudflared",
                                "discovery": {
                                    "register_url": "https://edge-w.example.workers.dev/_register",
                                    "target_path": "/unit-a/mcp",
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # 1. Strict URL validation rejects bad schemes, embedded credentials, and control chars
            for bad_url in (
                "",
                "ftp://example.com",
                "https://user:pass@example.com/mcp",
                "https://user@example.com/mcp",
                "https://example.com/mcp\r\nX-Injected: 1",
                "https://example.com/\x00bad",
            ):
                res_bad = ingress_setup.save_custom_ingress({"label": "Bad", "url": bad_url}, routes_path=tmp_r)
                self.assertFalse(res_bad["ok"], f"Expected rejection for {bad_url!r}")

            # 2. Save valid custom domain (strips trailing slash, auto-generates id)
            r_save = ingress_setup.save_custom_ingress(
                {"label": "Home Proxy", "url": f"http://127.0.0.1:{srv.port}/", "enabled": True, "note": "Caddy TLS"},
                routes_path=tmp_r,
            )
            self.assertTrue(r_save["ok"])
            cid = r_save["entry"]["id"]
            self.assertTrue(cid.startswith("custom_"))
            self.assertEqual(r_save["entry"]["url"], f"http://127.0.0.1:{srv.port}")
            self.assertEqual(len(r_save["custom"]), 1)
            self.assertIn("custom", r_save["config"])

            # 3. Real read-only probe against /health succeeds
            r_probe = ingress_setup.probe_custom_ingress(cid, routes_path=tmp_r, timeout_s=5.0)
            self.assertTrue(r_probe["ok"])
            self.assertTrue(r_probe["probe"]["ok"])
            self.assertEqual(r_probe["probe"]["status"], 200)
            self.assertGreaterEqual(r_probe["probe"]["latency_ms"], 1)
            self.assertTrue(r_probe["probe"]["checked_at"])

            # 4. Probe fallback on /mcp-only (405 on GET proves endpoint alive)
            r_mcp = ingress_setup.save_custom_ingress(
                {"label": "MCP Only", "url": f"http://127.0.0.1:{srv.port}/mcp-only", "enabled": False},
                routes_path=tmp_r,
            )
            self.assertTrue(r_mcp["ok"])
            cid_mcp = r_mcp["entry"]["id"]
            r_probe2 = ingress_setup.probe_custom_ingress(cid_mcp, routes_path=tmp_r, timeout_s=5.0)
            self.assertTrue(r_probe2["ok"])
            self.assertTrue(r_probe2["probe"]["ok"])
            self.assertEqual(r_probe2["probe"]["status"], 405)

            # 5. 4-tier non-exclusive cascade preserves Tier 1/2/3 & Gemini/Connector Workers priority
            u_direct = "https://home.dynv6.net:18080/unit-a/mcp"
            u_ngrok = "https://demo-edge.ngrok-free.dev/unit-a/mcp"
            u_cf = "https://edge-w.example.workers.dev"
            u_custom = f"http://127.0.0.1:{srv.port}/unit-a/mcp"
            with (
                mock.patch.object(module_manager, "ROUTES_PATH", tmp_r),
                mock.patch.object(module_manager, "_find_default_module", return_value={"id": "unit-a", "route_prefix": "/unit-a"}),
                mock.patch("direct_ingress.probe_direct_ingress", return_value={"online": True, "public_url": "https://home.dynv6.net:18080"}),
                mock.patch("plane_manager.read_tunnels_state", return_value={"extra_tunnels": []}),
            ):
                uni = module_manager.collect_public_entry_urls(profile="universal")
                gem = module_manager.collect_public_entry_urls(profile="gemini")
                conn = module_manager.collect_public_entry_urls(profile="connector")
                self.assertEqual(uni, [u_direct, u_ngrok, u_cf, u_custom])
                self.assertEqual(gem, [u_direct, u_cf, u_ngrok, u_custom])
                self.assertEqual(conn, [u_cf, u_direct, u_ngrok, u_custom])
                # Disabled custom entry MUST NOT appear in cascade
                self.assertNotIn(f"http://127.0.0.1:{srv.port}/mcp-only", uni)

            # 6. Max 12 limit enforced
            for i in range(10):
                rx = ingress_setup.save_custom_ingress({"label": f"D{i}", "url": f"https://d{i}.example.test"}, routes_path=tmp_r)
                self.assertTrue(rx["ok"])
            r_over = ingress_setup.save_custom_ingress({"label": "Overflow", "url": "https://over.example.test"}, routes_path=tmp_r)
            self.assertFalse(r_over["ok"])

            # 7. Delete removes entry cleanly
            r_del = ingress_setup.delete_custom_ingress(cid, routes_path=tmp_r)
            self.assertTrue(r_del["ok"])
            self.assertTrue(r_del["deleted"])
            self.assertNotIn(cid, [x["id"] for x in r_del["custom"]])
        finally:
            srv.stop()
            tmp_r.unlink(missing_ok=True)
            ingress_setup._CUSTOM_PROBES.clear()

        # 8. Console endpoints enforce CSRF and expose custom_ingress + sanitized direct metadata
        con_app = console_server.create_console_app()
        with TestClient(con_app) as client:
            ov = client.get("/_api/overview").json()
            self.assertIn("custom_ingress", ov)
            icfg = client.get("/_api/ingress/config").json()
            self.assertIn("custom", icfg)
            self.assertIn("listen_host", icfg["direct"])
            self.assertIn("firewall_ready", icfg["direct"])
            self.assertIn("ddns", icfg["direct"])
            self.assertNotIn("token", icfg["direct"]["ddns"])
            for ep in ("/_api/ingress/custom/save", "/_api/ingress/custom/delete", "/_api/ingress/custom/probe", "/_api/ingress/direct/oneclick"):
                self.assertEqual(client.post(ep, json={}).status_code, 404, f"Missing CSRF must be 404 on {ep}")

    def test_17_direct_oneclick_setup_firewall_ddns_and_cgnat_fallback(self) -> None:
        import direct_ingress
        import ingress_setup
        from unittest import mock

        tmp_r = GW_ROOT / ".test_oneclick_routes.json"
        try:
            tmp_r.write_text(
                json.dumps({"listen_host": "127.0.0.1", "listen_port": 18080, "console_host": "127.0.0.1", "console_port": 18081}),
                encoding="utf-8",
            )

            # 1. save_direct_config saves DDNS token & preserves it when omitted on subsequent saves, never leaking plaintext
            r_ddns = ingress_setup.save_direct_config(
                {"ddns": {"provider": "duckdns", "domain": "myhome", "token": "secret_ddns_tok_999"}},
                routes_path=tmp_r,
            )
            self.assertTrue(r_ddns["ok"])
            self.assertNotIn("secret_ddns_tok_999", json.dumps(r_ddns))
            self.assertTrue(r_ddns["direct"]["ddns"]["has_token"])

            r_ddns2 = ingress_setup.save_direct_config(
                {"ddns": {"provider": "duckdns", "domain": "myhome2", "token": ""}},
                routes_path=tmp_r,
            )
            self.assertTrue(r_ddns2["direct"]["ddns"]["has_token"])
            raw_saved = json.loads(tmp_r.read_text(encoding="utf-8"))
            self.assertEqual(raw_saved["direct"]["ddns"]["token"], "secret_ddns_tok_999")

            # 2. One-click under CGNAT + non-admin firewall -> honest needs_admin + admin_cmd + enables cf_quick fallback
            with (
                mock.patch.object(
                    direct_ingress,
                    "ensure_windows_firewall_rule",
                    return_value={
                        "ok": False,
                        "status": "needs_admin",
                        "ready": False,
                        "detail": "需要管理员权限",
                        "admin_cmd": direct_ingress.firewall_admin_cmd(18080),
                    },
                ),
                mock.patch.object(direct_ingress, "check_windows_firewall_rule", return_value=False),
                mock.patch.object(direct_ingress, "detect_global_ipv6_addresses", return_value=[]),
                mock.patch.object(
                    direct_ingress,
                    "try_upnp_add_port_mapping",
                    return_value={"ok": False, "mapped": False, "external_ip": "100.64.1.2", "reason": "CGNAT"},
                ),
                mock.patch.object(direct_ingress, "_probe_upnp_external_ip", return_value=("100.64.1.2", "")),
                mock.patch.object(ingress_setup, "_find_cloudflared_bin", return_value="C:\\bin\\cloudflared.exe"),
            ):
                res = ingress_setup.oneclick_setup_direct(
                    {"bind_all": True, "enable_firewall": True, "ddns_provider": "none", "fallback_free_tunnel": True},
                    routes_path=tmp_r,
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["cgnat_detected"])
                step_map = {s["id"]: s for s in res["steps"]}
                self.assertEqual(step_map["listen_bind"]["status"], "ok")
                self.assertEqual(step_map["firewall"]["status"], "needs_admin")
                self.assertIn("EdgeDock-Gateway-18080", step_map["firewall"]["admin_cmd"])
                self.assertEqual(step_map["ipv6_upnp"]["status"], "warn")
                self.assertEqual(step_map["free_fallback"]["status"], "ok")

                saved = json.loads(tmp_r.read_text(encoding="utf-8"))
                self.assertEqual(saved["listen_host"], "0.0.0.0")
                self.assertEqual(saved["console_host"], "127.0.0.1")
                self.assertTrue(any(et.get("id") == "cf_quick" and et.get("enabled") for et in saved.get("extra_tunnels") or []))

            # 3. One-click with global IPv6 + DuckDNS DDNS update -> sets public_url & never leaks DDNS token
            with (
                mock.patch.object(
                    direct_ingress,
                    "ensure_windows_firewall_rule",
                    return_value={"ok": True, "status": "ok", "ready": True, "detail": "已就绪"},
                ),
                mock.patch.object(direct_ingress, "check_windows_firewall_rule", return_value=True),
                mock.patch.object(direct_ingress, "detect_global_ipv6_addresses", return_value=["2001:db8::1234"]),
                mock.patch.object(
                    direct_ingress,
                    "try_upnp_add_port_mapping",
                    return_value={"ok": False, "mapped": False, "external_ip": "", "reason": "no upnp"},
                ),
                mock.patch.object(
                    direct_ingress,
                    "update_ddns",
                    return_value={"ok": True, "provider": "duckdns", "fqdn": "myhome2.duckdns.org", "status": 200, "response": "OK"},
                ),
            ):
                res2 = ingress_setup.oneclick_setup_direct(
                    {"bind_all": True, "enable_firewall": True, "ddns_provider": "duckdns", "ddns_domain": "myhome2", "ddns_token": ""},
                    routes_path=tmp_r,
                )
                self.assertTrue(res2["ok"])
                self.assertFalse(res2["cgnat_detected"])
                self.assertEqual(res2["public_url"], "http://myhome2.duckdns.org:18080")
                self.assertNotIn("secret_ddns_tok_999", json.dumps(res2))
                step_map2 = {s["id"]: s for s in res2["steps"]}
                self.assertEqual(step_map2["ddns"]["status"], "ok")
                self.assertEqual(step_map2["free_fallback"]["status"], "skipped")
        finally:
            tmp_r.unlink(missing_ok=True)
            direct_ingress.invalidate_cache()

    def test_18_custom_ingress_modes_auth_headers_and_managed_supervision(self) -> None:
        import console_server
        import ingress_setup
        import tunnel_coordinator
        from unittest import mock

        tmp_r = GW_ROOT / ".test_custom_modes_routes.json"
        tmp_frp_dir = GW_ROOT / ".test_runtime_frp"
        seen_headers: dict[str, str] = {}

        probe_app = FastAPI()

        @probe_app.get("/health")
        async def _check_hdrs(request: Request):
            seen_headers.clear()
            for k, v in request.headers.items():
                seen_headers[k.lower()] = v
            if request.headers.get("cf-access-client-id") == "cid-abc" and request.headers.get("cf-access-client-secret") == "sec-cf-access-999":
                return {"ok": True, "auth": "cf_access"}
            if request.headers.get("x-edge-gate") == "gate-secret-777":
                return {"ok": True, "auth": "custom_header"}
            return JSONResponse({"ok": False}, status_code=403)

        srv = _LiveUvicorn(probe_app)
        srv.start()
        try:
            tmp_r.write_text(json.dumps({"listen_host": "127.0.0.1", "listen_port": 18080}), encoding="utf-8")

            # 1. Invalid mode & forbidden/malformed custom headers rejected
            self.assertFalse(
                ingress_setup.save_custom_ingress({"label": "BadMode", "mode": "ssh_hack", "url": "https://a.example.test"}, routes_path=tmp_r)["ok"]
            )
            for bad_hdr in ("Host", "Authorization", "Cookie", "Bad Header", "X-Bad\r\nInject"):
                res_bh = ingress_setup.save_custom_ingress(
                    {
                        "label": "BadHdr",
                        "url": "https://a.example.test",
                        "header_type": "custom_header",
                        "custom_header_name": bad_hdr,
                        "custom_header_value": "ok",
                    },
                    routes_path=tmp_r,
                )
                self.assertFalse(res_bh["ok"], f"Header {bad_hdr!r} MUST be rejected")
            self.assertFalse(
                ingress_setup.save_custom_ingress(
                    {
                        "label": "BadVal",
                        "url": "https://a.example.test",
                        "header_type": "custom_header",
                        "custom_header_name": "X-Edge-Gate",
                        "custom_header_value": "val\r\nX-Evil: 1",
                    },
                    routes_path=tmp_r,
                )["ok"]
            )

            # 2. Save cf_named with cf_tunnel_token + cf_access auth headers -> ZERO secret leaks in response
            cf_tok = "eyJ_SUPER_SECRET_CF_TUNNEL_TOKEN_123"
            cf_sec = "sec-cf-access-999"
            r_cf = ingress_setup.save_custom_ingress(
                {
                    "id": "my_cf",
                    "label": "CF Named",
                    "mode": "cf_named",
                    "url": f"http://127.0.0.1:{srv.port}",
                    "cf_tunnel_token": cf_tok,
                    "header_type": "cf_access",
                    "cf_access_client_id": "cid-abc",
                    "cf_access_client_secret": cf_sec,
                },
                routes_path=tmp_r,
            )
            self.assertTrue(r_cf["ok"])
            dumped = json.dumps(r_cf)
            self.assertNotIn(cf_tok, dumped)
            self.assertNotIn(cf_sec, dumped)
            self.assertEqual(r_cf["entry"]["mode"], "cf_named")
            self.assertTrue(r_cf["entry"]["tunnel_config_masked"]["has_cf_token"])
            self.assertEqual(r_cf["entry"]["auth_headers_masked"]["header_type"], "cf_access")
            self.assertTrue(r_cf["entry"]["auth_headers_masked"]["has_cf_access_secret"])

            # 3. Probe injects CF-Access headers cleanly
            p_cf = ingress_setup.probe_custom_ingress("my_cf", routes_path=tmp_r)
            self.assertTrue(p_cf["ok"])
            self.assertTrue(p_cf["probe"]["ok"])
            self.assertEqual(p_cf["probe"]["status"], 200)
            self.assertEqual(seen_headers.get("cf-access-client-id"), "cid-abc")
            self.assertNotIn(cf_sec, json.dumps(p_cf))

            # 4. Blank token preserves old secret; clear_* clears it
            r_cf2 = ingress_setup.save_custom_ingress(
                {"id": "my_cf", "label": "CF Named Updated", "mode": "cf_named", "url": f"http://127.0.0.1:{srv.port}", "cf_tunnel_token": ""},
                routes_path=tmp_r,
            )
            self.assertTrue(r_cf2["ok"])
            self.assertTrue(r_cf2["entry"]["tunnel_config_masked"]["has_cf_token"])

            r_cf3 = ingress_setup.save_custom_ingress(
                {
                    "id": "my_cf",
                    "label": "CF Cleared",
                    "mode": "cf_named",
                    "url": f"http://127.0.0.1:{srv.port}",
                    "clear_cf_token": True,
                    "clear_cf_access_secret": True,
                },
                routes_path=tmp_r,
            )
            self.assertTrue(r_cf3["ok"])
            self.assertFalse(r_cf3["entry"]["tunnel_config_masked"]["has_cf_token"])
            self.assertFalse(r_cf3["entry"]["auth_headers_masked"]["has_cf_access_secret"])

            # 5. Save FRP entry + custom_header auth + probe
            frp_tok = "frp_secret_tok_888"
            gate_val = "gate-secret-777"
            r_frp = ingress_setup.save_custom_ingress(
                {
                    "id": "my_frp",
                    "label": "My VPS FRP",
                    "mode": "frp",
                    "url": f"http://127.0.0.1:{srv.port}",
                    "frp_server_addr": "vps.example.test",
                    "frp_server_port": 7000,
                    "frp_token": frp_tok,
                    "frp_custom_domain": "edge.example.test",
                    "header_type": "custom_header",
                    "custom_header_name": "X-Edge-Gate",
                    "custom_header_value": gate_val,
                },
                routes_path=tmp_r,
            )
            self.assertTrue(r_frp["ok"])
            self.assertNotIn(frp_tok, json.dumps(r_frp))
            self.assertNotIn(gate_val, json.dumps(r_frp))
            self.assertTrue(r_frp["entry"]["tunnel_config_masked"]["has_frp_token"])

            p_frp = ingress_setup.probe_custom_ingress("my_frp", routes_path=tmp_r)
            self.assertTrue(p_frp["ok"])
            self.assertTrue(p_frp["probe"]["ok"])
            self.assertEqual(seen_headers.get("x-edge-gate"), gate_val)

            # 6. cf_named launch spec passes token ONLY in env TUNNEL_TOKEN (ZERO CLI --token leak!)
            cmd, env = tunnel_coordinator.build_cf_named_launch_spec(
                {"id": "my_cf", "tunnel_config": {"cf_tunnel_token": cf_tok}},
                "cloudflared.exe",
            )
            self.assertEqual(cmd, ["cloudflared.exe", "tunnel", "--no-autoupdate", "run"])
            self.assertNotIn("--token", cmd)
            self.assertNotIn(cf_tok, " ".join(cmd))
            self.assertEqual(env.get("TUNNEL_TOKEN"), cf_tok)

            # 7. frpc TOML generation & CustomTunnelSupervisor lifecycle + cleanup on disable/delete
            raw_frp = next(x for x in json.loads(tmp_r.read_text(encoding="utf-8"))["custom_ingress"] if x["id"] == "my_frp")
            toml_txt = tunnel_coordinator.build_frpc_toml(raw_frp, 18080)
            self.assertIn('serverAddr = "vps.example.test"', toml_txt)
            self.assertIn("serverPort = 7000", toml_txt)
            self.assertIn("localPort = 18080", toml_txt)
            self.assertIn('customDomains = ["edge.example.test"]', toml_txt)

            fake_proc = mock.MagicMock()
            fake_proc.pid = 42424
            fake_proc.poll.return_value = None
            sup = tunnel_coordinator.CustomTunnelSupervisor(tmp_r, 18080, frp_dir=tmp_frp_dir)
            with (
                mock.patch.object(tunnel_coordinator, "_find_frpc_bin", return_value="frpc.exe"),
                mock.patch.object(tunnel_coordinator, "_spawn_hidden_with_env", return_value=fake_proc),
                mock.patch.object(gateway_daemon, "kill_tree") as mock_kill,
            ):
                self.assertTrue(sup.sync())
                toml_file = tmp_frp_dir / "frpc_my_frp.toml"
                self.assertTrue(toml_file.is_file())
                snaps = sup.snapshots()
                self.assertNotIn(frp_tok, json.dumps(snaps))
                frp_snap = next(s for s in snaps if s["id"] == "my_frp")
                self.assertTrue(frp_snap["running"])
                self.assertEqual(frp_snap["state"], "running")

                # Disable entry -> supervisor kills process and removes toml immediately
                ingress_setup.save_custom_ingress(
                    {"id": "my_frp", "label": "My VPS FRP", "mode": "frp", "url": f"http://127.0.0.1:{srv.port}", "enabled": False},
                    routes_path=tmp_r,
                )
                self.assertTrue(sup.sync())
                mock_kill.assert_called_with(42424)
                self.assertFalse(toml_file.exists())

            # 8. restart_custom_ingress & install_tunnel_cli("frp") & console CSRF
            r_rst = ingress_setup.restart_custom_ingress("my_frp", routes_path=tmp_r)
            self.assertTrue(r_rst["ok"])
            (GW_ROOT / ".restart_custom_my_frp").unlink(missing_ok=True)
            frp_cli_res = ingress_setup.install_tunnel_cli("frp")
            self.assertIn("ok", frp_cli_res)

            con_app = console_server.create_console_app()
            with TestClient(con_app) as client:
                self.assertEqual(client.post("/_api/ingress/custom/restart", json={"id": "my_frp"}).status_code, 404)
        finally:
            srv.stop()
            tmp_r.unlink(missing_ok=True)
            if tmp_frp_dir.exists():
                for f in tmp_frp_dir.glob("*"):
                    f.unlink(missing_ok=True)
                tmp_frp_dir.rmdir()
            ingress_setup._CUSTOM_PROBES.clear()

    def test_19_taskhub_thin_mount_headers_worker_and_console_proxy(self) -> None:
        import hashlib
        import os
        import shutil
        import subprocess
        import console_server
        import ingress_setup
        from unittest import mock

        # 1. Mock Task Hub upstream (:18082)
        th_app = FastAPI()
        seen_admin: dict[str, object] = {}

        @th_app.get("/watch/demo")
        async def _th_watch():
            return Response(
                content="<html><body>OK</body></html>",
                media_type="text/html",
                headers={
                    "Content-Security-Policy": "default-src 'none'; sandbox",
                    "Referrer-Policy": "no-referrer",
                    "X-Content-Type-Options": "nosniff",
                },
            )

        @th_app.get("/internal/admin/overview")
        async def _th_admin_ov(request: Request):
            seen_admin["token"] = request.headers.get("x-taskhub-admin-token")
            return {"ok": True, "service": "edge-task-hub", "feed_seq": 7}

        @th_app.post("/internal/admin/tasks")
        async def _th_admin_create(request: Request):
            raw = await request.body()
            seen_admin["token"] = request.headers.get("x-taskhub-admin-token")
            seen_admin["ct"] = request.headers.get("content-type", "")
            seen_admin["body_len"] = len(raw)
            return {"ok": True, "received_bytes": len(raw)}

        @th_app.get("/internal/admin/artifacts/art_1")
        async def _th_admin_art(request: Request):
            return Response(
                content=b"BIN-DATA-123",
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": 'attachment; filename="report.bin"',
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'; sandbox",
                    "Referrer-Policy": "no-referrer",
                },
            )

        th_srv = _LiveUvicorn(th_app)
        th_srv.start()
        tmp_tok = GW_ROOT / ".test_taskhub_admin.token"
        tmp_worker = GW_ROOT / ".test_worker_taskhub.mjs"
        tmp_runner = GW_ROOT / ".test_runner_taskhub.mjs"
        try:
            # A. Gateway (:18080) preserves CSP & Referrer-Policy AND hard-denies /task-hub/internal/*
            th_cfg = GatewayConfig(
                listen_host="127.0.0.1",
                listen_port=18080,
                public_url="https://edge.example.test",
                public_scheme="https",
                public_netloc="edge.example.test",
                max_sse_clients=4,
                routes=(
                    RouteRule(
                        id="task-hub",
                        prefix="/task-hub",
                        prefix_cmp="/task-hub",
                        upstream=f"http://127.0.0.1:{th_srv.port}",
                        strip_prefix=True,
                        deny_paths=("/internal",),
                        oauth_mcp_path="/mcp",
                        sse_paths=(),
                    ),
                ),
            )
            with TestClient(create_app(th_cfg)) as gw_client:
                r_w = gw_client.get("/task-hub/watch/demo")
                self.assertEqual(r_w.status_code, 200)
                self.assertEqual(r_w.headers.get("content-security-policy"), "default-src 'none'; sandbox")
                self.assertEqual(r_w.headers.get("referrer-policy"), "no-referrer")
                self.assertEqual(r_w.headers.get("x-content-type-options"), "nosniff")

                for denied_path in (
                    "/task-hub/internal/admin/overview",
                    "/task-hub/INTERNAL/admin/overview",
                    "/task-hub/internal%2fadmin/overview",
                    "/task-hub/foo/../internal/admin/overview",
                ):
                    r_den = gw_client.get(denied_path)
                    self.assertIn(r_den.status_code, (403, 404), f"Must deny {denied_path}, got {r_den.status_code}")

            # B. Console (:18081) formal service registration (ZERO hardcoded cross-service paths!), CSRF, offline 503, and passthrough
            con_src = (GW_ROOT / "console_server.py").read_text(encoding="utf-8")
            self.assertNotIn("edge-task-hub", con_src)
            self.assertNotIn(".admin_token", con_src)

            tmp_reg = GW_ROOT / ".test_service_registry.json"
            con_app = console_server.create_console_app()
            with (
                mock.patch.object(console_server, "SERVICE_REGISTRY_PATH", tmp_reg),
                mock.patch.dict(os.environ, {"TASKHUB_BASE_URL": "", "TASKHUB_ADMIN_TOKEN": ""}),
                TestClient(con_app) as c_client,
            ):
                # CSRF & cross-site checks
                self.assertEqual(c_client.post("/_api/modules/task-hub/register", json={"base_url": "http://127.0.0.1:18082", "admin_token": "x"}).status_code, 404)
                self.assertEqual(c_client.post("/_api/tasks/tasks", json={"title": "x"}).status_code, 404)
                self.assertEqual(c_client.patch("/_api/tasks/tasks/t1", json={}).status_code, 404)
                self.assertEqual(c_client.delete("/_api/tasks/principals/p1").status_code, 404)
                self.assertEqual(c_client.get("/_api/tasks/overview", headers={"Sec-Fetch-Site": "cross-site"}).status_code, 404)

                # Unregistered -> clean 503 with unregistered: true, offline: true
                r_unreg = c_client.get("/_api/tasks/overview")
                self.assertEqual(r_unreg.status_code, 503)
                unreg_j = r_unreg.json()
                self.assertFalse(unreg_j["ok"])
                self.assertTrue(unreg_j["unregistered"])
                self.assertTrue(unreg_j["offline"])

                # Register to dead port -> unregistered: false, offline: true
                dead_port = _free_port()
                r_reg_dead = c_client.post(
                    "/_api/modules/task-hub/register",
                    headers={"X-EdgeDock-Local": "1"},
                    json={"base_url": f"http://127.0.0.1:{dead_port}", "admin_token": "th_admin_secret_test_token_xyz"},
                )
                self.assertEqual(r_reg_dead.status_code, 200)
                self.assertNotIn("th_admin_secret_test_token_xyz", json.dumps(r_reg_dead.json()))
                r_off = c_client.get("/_api/tasks/overview")
                self.assertEqual(r_off.status_code, 503)
                off_j = r_off.json()
                self.assertFalse(off_j["ok"])
                self.assertFalse(off_j["unregistered"])
                self.assertTrue(off_j["offline"])

                # Register to live mock Task Hub -> injects X-TaskHub-Admin-Token, multipart upload, binary download headers
                r_reg_live = c_client.post(
                    "/_api/modules/task-hub/register",
                    headers={"X-EdgeDock-Local": "1"},
                    json={"base_url": f"http://127.0.0.1:{th_srv.port}", "admin_token": ""},
                )
                self.assertEqual(r_reg_live.status_code, 200)
                self.assertTrue(r_reg_live.json()["has_admin_token"])

                r_reg_get = c_client.get("/_api/modules/task-hub/registration")
                self.assertEqual(r_reg_get.status_code, 200)
                self.assertTrue(r_reg_get.json()["registered"])
                self.assertNotIn("th_admin_secret_test_token_xyz", json.dumps(r_reg_get.json()))

                r_ov = c_client.get("/_api/tasks/overview")
                self.assertEqual(r_ov.status_code, 200)
                self.assertEqual(r_ov.json()["feed_seq"], 7)
                self.assertEqual(seen_admin["token"], "th_admin_secret_test_token_xyz")

                r_mp = c_client.post(
                    "/_api/tasks/tasks",
                    headers={"X-EdgeDock-Local": "1"},
                    data={"payload": json.dumps({"title": "Demo"})},
                    files={"attachments": ("a.txt", b"hello-attach", "text/plain")},
                )
                self.assertEqual(r_mp.status_code, 200)
                self.assertIn("multipart/form-data", str(seen_admin.get("ct")))
                self.assertGreater(int(seen_admin.get("body_len") or 0), 20)

                r_bin = c_client.get("/_api/tasks/artifacts/art_1")
                self.assertEqual(r_bin.status_code, 200)
                self.assertEqual(r_bin.content, b"BIN-DATA-123")
                self.assertIn("report.bin", r_bin.headers.get("content-disposition", ""))
                self.assertEqual(r_bin.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(r_bin.headers.get("content-security-policy"), "default-src 'none'; sandbox")

                # Unregister -> back to unregistered: true
                r_del_reg = c_client.delete("/_api/modules/task-hub/register", headers={"X-EdgeDock-Local": "1"})
                self.assertEqual(r_del_reg.status_code, 200)
                self.assertFalse(r_del_reg.json()["registered"])
                self.assertTrue(c_client.get("/_api/tasks/overview").json()["unregistered"])
            tmp_reg.unlink(missing_ok=True)

            # C. WORKER_TEMPLATE_JS Task Hub read-only whitelist & internal block (Node.js ESM execution)
            node_bin = shutil.which("node")
            if node_bin:
                tmp_worker.write_text(ingress_setup.WORKER_TEMPLATE_JS, encoding="utf-8")
                valid_hash = hashlib.sha256(b"tok_pc_bridge_only").hexdigest()
                watch_tok = "w" * 32
                runner_src = f"""
import assert from "node:assert/strict";
import worker from {json.dumps(tmp_worker.as_uri())};

const kvStore = new Map();
const env = {{
  REGISTER_SECRET: "sec-th",
  RELAY_KV: {{
    async get(k) {{ return kvStore.has(k) ? kvStore.get(k) : null; }},
    async put(k, v) {{ kvStore.set(k, v); }},
    async delete(k) {{ kvStore.delete(k); }},
  }},
}};
let lastReqHdrs = null;
globalThis.fetch = async (url, init) => {{
  lastReqHdrs = new Headers(init?.headers || {{}});
  return new Response(JSON.stringify({{ ok: true, proxied: String(url) }}), {{
    status: 200,
    headers: {{
      "content-type": "application/json",
      "content-security-policy": "default-src 'none'; sandbox",
      "referrer-policy": "no-referrer",
    }},
  }});
}};
const ORIGIN = "https://edge.example.workers.dev";
const RELAY = "https://demo-relay.ngrok-free.dev";
let r = await worker.fetch(new Request(`${{ORIGIN}}/_register`, {{
  method: "PUT",
  headers: {{ "x-register-token": "sec-th", "content-type": "application/json" }},
  body: JSON.stringify({{ relay_origin: RELAY, target_path: "/pc-bridge/mcp", token_hashes: [{json.dumps(valid_hash)}], ttl_s: 180 }}),
}}), env);
assert.equal(r.status, 200);

// Public read-only Task Hub whitelist passes without Authorization + sets ngrok-skip-browser-warning
for (const p of [
  "/task-hub/watch/{watch_tok}",
  "/task-hub/watch/{watch_tok}/feed.json",
  "/task-hub/watch/{watch_tok}/feed.xml",
  "/task-hub/board",
  "/task-hub/tasks/tsk_abc123",
  "/task-hub/feed.json",
  "/task-hub/feed.xml",
]) {{
  r = await worker.fetch(new Request(`${{ORIGIN}}${{p}}`, {{ method: "GET" }}), env);
  assert.equal(r.status, 200, `Expected 200 for GET ${{p}}`);
  assert.equal(lastReqHdrs.get("ngrok-skip-browser-warning"), "1");
  assert.equal(r.headers.get("referrer-policy"), "no-referrer");
}}

// Write methods on public read paths and short watch tokens MUST be rejected
assert.equal((await worker.fetch(new Request(`${{ORIGIN}}/task-hub/board`, {{ method: "POST" }}), env)).status, 404);
assert.equal((await worker.fetch(new Request(`${{ORIGIN}}/task-hub/watch/short123`, {{ method: "GET" }}), env)).status, 404);

// /task-hub/internal/* MUST be hard-blocked even with Authorization header
assert.equal((await worker.fetch(new Request(`${{ORIGIN}}/task-hub/internal/admin/overview`, {{ method: "GET", headers: {{ authorization: "Bearer thk_any" }} }}), env)).status, 404);

// /task-hub/api/v1/* and /task-hub/mcp require Authorization header and forward independently
assert.equal((await worker.fetch(new Request(`${{ORIGIN}}/task-hub/api/v1/tasks`, {{ method: "GET" }}), env)).status, 401);
assert.equal((await worker.fetch(new Request(`${{ORIGIN}}/task-hub/api/v1/tasks`, {{ method: "GET", headers: {{ authorization: "Bearer thk_worker_123" }} }}), env)).status, 200);
assert.equal((await worker.fetch(new Request(`${{ORIGIN}}/task-hub/mcp`, {{ method: "POST" }}), env)).status, 401);
assert.equal((await worker.fetch(new Request(`${{ORIGIN}}/task-hub/mcp`, {{ method: "POST", headers: {{ authorization: "Bearer thk_worker_123" }} }}), env)).status, 200);

console.log("WORKER_TASKHUB_OK");
"""
                tmp_runner.write_text(runner_src, encoding="utf-8")
                proc = subprocess.run([node_bin, str(tmp_runner)], capture_output=True, text=True, timeout=15)
                self.assertEqual(proc.returncode, 0, f"Worker TaskHub test failed:\n{proc.stdout}\n{proc.stderr}")
                self.assertIn("WORKER_TASKHUB_OK", proc.stdout)
        finally:
            th_srv.stop()
            tmp_tok.unlink(missing_ok=True)
            tmp_worker.unlink(missing_ok=True)
            tmp_runner.unlink(missing_ok=True)

    def test_20_taskhub_embed_proxy_and_public_admin_denial(self) -> None:
        import os
        import console_server
        from unittest import mock

        th_app = FastAPI()
        seen_embed: dict[str, object] = {}

        @th_app.get("/admin")
        async def _th_admin(request: Request):
            seen_embed["admin_tok"] = request.headers.get("x-taskhub-admin-token")
            return Response(
                content="<html><body>TaskHub Admin</body></html>",
                media_type="text/html",
                headers={"X-Frame-Options": "DENY"},
            )

        @th_app.get("/board")
        async def _th_board():
            return Response(content="<html><body>Public Board</body></html>", media_type="text/html")

        @th_app.post("/internal/admin/tasks")
        async def _th_create(request: Request):
            seen_embed["post_tok"] = request.headers.get("x-taskhub-admin-token")
            return {"ok": True}

        @th_app.get("/internal/admin/backup")
        async def _th_backup():
            return Response(
                content=b"PK\x03\x04BACKUP",
                media_type="application/zip",
                headers={
                    "Content-Disposition": 'attachment; filename="backup.zip"',
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'; sandbox",
                    "Referrer-Policy": "no-referrer",
                },
            )

        th_srv = _LiveUvicorn(th_app)
        th_srv.start()
        tmp_reg = GW_ROOT / ".test_embed_service_registry.json"
        try:
            # 1. Public gateway (:18080) denies /task-hub/admin & /task-hub/internal while allowing /task-hub/board
            th_cfg = GatewayConfig(
                listen_host="127.0.0.1",
                listen_port=18080,
                public_url="https://edge.example.test",
                public_scheme="https",
                public_netloc="edge.example.test",
                max_sse_clients=4,
                routes=(
                    RouteRule(
                        id="task-hub",
                        prefix="/task-hub",
                        prefix_cmp="/task-hub",
                        upstream=f"http://127.0.0.1:{th_srv.port}",
                        strip_prefix=True,
                        deny_paths=("/internal", "/admin"),
                        oauth_mcp_path="/mcp",
                        sse_paths=(),
                    ),
                ),
            )
            with TestClient(create_app(th_cfg)) as gw_client:
                self.assertEqual(gw_client.get("/task-hub/board").status_code, 200)
                for denied in ("/task-hub/admin", "/task-hub/ADMIN", "/task-hub/admin?boot=1", "/task-hub/foo/../admin", "/task-hub/internal/admin/backup"):
                    self.assertEqual(gw_client.get(denied).status_code, 404, f"Public gateway MUST deny {denied}")

            # 2. Console /_embed/task-hub/* formal registration, X-Frame-Options SAMEORIGIN, CSRF, and traversal protection
            con_app = console_server.create_console_app()
            with (
                mock.patch.object(console_server, "SERVICE_REGISTRY_PATH", tmp_reg),
                mock.patch.dict(os.environ, {"TASKHUB_BASE_URL": "", "TASKHUB_ADMIN_TOKEN": ""}),
                TestClient(con_app) as c_client,
            ):
                # Unregistered -> 503 with unregistered: true
                r_unreg = c_client.get("/_embed/task-hub/admin")
                self.assertEqual(r_unreg.status_code, 503)
                self.assertTrue(r_unreg.json()["unregistered"])

                # Disallowed paths & traversal -> 404
                for bad in (
                    "/_embed/task-hub/secret",
                    "/_embed/task-hub/internal/secret",
                    "/_embed/task-hub/admin/../secret",
                    "/_embed/task-hub/internal/admin/%2e%2e/secret",
                ):
                    self.assertEqual(c_client.get(bad).status_code, 404, f"Embed proxy MUST block {bad}")

                # Formal registration -> /_embed/task-hub/admin returns 200 & rewrites DENY -> SAMEORIGIN
                r_reg = c_client.post(
                    "/_api/modules/task-hub/register",
                    headers={"X-EdgeDock-Local": "1"},
                    json={"base_url": f"http://127.0.0.1:{th_srv.port}", "admin_token": "embed_tok_xyz"},
                )
                self.assertEqual(r_reg.status_code, 200)

                r_adm = c_client.get("/_embed/task-hub/admin?embed=1&lang=zh")
                self.assertEqual(r_adm.status_code, 200)
                self.assertIn("TaskHub Admin", r_adm.text)
                self.assertEqual(r_adm.headers.get("x-frame-options"), "SAMEORIGIN")
                self.assertEqual(seen_embed.get("admin_tok"), "embed_tok_xyz")

                # Write methods require X-EdgeDock-Local: 1 CSRF
                self.assertEqual(c_client.post("/_embed/task-hub/internal/admin/tasks", json={"title": "x"}).status_code, 404)
                r_post = c_client.post(
                    "/_embed/task-hub/internal/admin/tasks",
                    headers={"X-EdgeDock-Local": "1"},
                    json={"title": "x"},
                )
                self.assertEqual(r_post.status_code, 200)
                self.assertEqual(seen_embed.get("post_tok"), "embed_tok_xyz")

                # Backup download preserves security headers
                r_bak = c_client.get("/_embed/task-hub/internal/admin/backup")
                self.assertEqual(r_bak.status_code, 200)
                self.assertIn("backup.zip", r_bak.headers.get("content-disposition", ""))
                self.assertEqual(r_bak.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(r_bak.headers.get("content-security-policy"), "default-src 'none'; sandbox")
                self.assertEqual(r_bak.headers.get("referrer-policy"), "no-referrer")
        finally:
            th_srv.stop()
            tmp_reg.unlink(missing_ok=True)

    def test_21_host_app_protocol_v1_handshake_context_and_mail_relay(self) -> None:
        import os
        import console_server
        import route_notifier
        from unittest import mock

        th_app = FastAPI()
        handshake_log: list[dict[str, object]] = []
        valid_admin_tok = "th_adm_live_verify_999"

        @th_app.get("/health")
        async def _th_h():
            return {"ok": True}

        @th_app.get("/internal/admin/overview")
        async def _th_ov(request: Request):
            if request.headers.get("x-taskhub-admin-token") != valid_admin_tok:
                return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
            return {"ok": True, "service": "edge-task-hub"}

        @th_app.post("/internal/admin/host_link")
        async def _th_hl(request: Request):
            if request.headers.get("x-taskhub-admin-token") != valid_admin_tok:
                return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
            body = await request.json()
            handshake_log.append(body)
            return {"ok": True}

        th_srv = _LiveUvicorn(th_app)
        th_srv.start()
        tmp_reg = GW_ROOT / ".test_host_v1_registry.json"
        sent_mails: list[tuple[str, str, list[str]]] = []

        def _fake_send(cfg, subject, body):
            sent_mails.append((subject, body, list(cfg.get("recipients") or [])))
            return True, "sent_ok"

        fake_mail_cfg = {
            "enabled": True,
            "smtp_host": "smtp.example.test",
            "smtp_port": 465,
            "security": "ssl",
            "username": "bot@example.test",
            "password": "SUPER_SECRET_SMTP_PASSWORD_XYZ",
            "from_addr": "bot@example.test",
            "recipients": ["owner@example.test"],
        }
        try:
            con_app = console_server.create_console_app()
            with (
                mock.patch.object(console_server, "SERVICE_REGISTRY_PATH", tmp_reg),
                mock.patch.object(route_notifier, "load_mail_config", return_value=fake_mail_cfg),
                mock.patch.object(route_notifier, "send_smtp_mail", side_effect=_fake_send),
                mock.patch.dict(os.environ, {"TASKHUB_BASE_URL": "", "TASKHUB_ADMIN_TOKEN": ""}),
                TestClient(con_app) as c_client,
            ):
                # 1. Initially empty apps list
                r_empty = c_client.get("/_api/host/protocol/v1/apps")
                self.assertEqual(r_empty.status_code, 200)
                self.assertEqual(r_empty.json()["apps"], [])

                # 2. Fake/offline connect rejected (502) and invalid admin_token rejected (401)
                dead_port = _free_port()
                self.assertEqual(
                    c_client.post(
                        "/_api/host/protocol/v1/connect",
                        headers={"X-EdgeDock-Local": "1"},
                        json={"app_id": "task-hub", "base_url": f"http://127.0.0.1:{dead_port}", "admin_token": valid_admin_tok},
                    ).status_code,
                    502,
                )
                self.assertEqual(
                    c_client.post(
                        "/_api/host/protocol/v1/connect",
                        headers={"X-EdgeDock-Local": "1"},
                        json={"app_id": "task-hub", "base_url": f"http://127.0.0.1:{th_srv.port}", "admin_token": "wrong_tok"},
                    ).status_code,
                    401,
                )
                self.assertEqual(c_client.get("/_api/host/protocol/v1/apps").json()["apps"], [])

                # 3. Formal handshake succeeds, pushes host_link with edk_* token, stores only hash, leaks zero secrets
                r_conn = c_client.post(
                    "/_api/host/protocol/v1/connect",
                    headers={"X-EdgeDock-Local": "1"},
                    json={
                        "app_id": "task-hub",
                        "display_name": "Task Hub",
                        "base_url": f"http://127.0.0.1:{th_srv.port}",
                        "admin_token": valid_admin_tok,
                        "route_prefix": "/task-hub",
                        "reuse_host_origin": True,
                        "reuse_host_mail": True,
                    },
                )
                self.assertEqual(r_conn.status_code, 200)
                conn_j = r_conn.json()
                self.assertTrue(conn_j["ok"])
                self.assertTrue(conn_j["handshake_pushed"])
                self.assertNotIn(valid_admin_tok, json.dumps(conn_j))
                self.assertNotIn("SUPER_SECRET_SMTP_PASSWORD_XYZ", json.dumps(conn_j))
                self.assertEqual(len(handshake_log), 1)
                issued_host_tok = str(handshake_log[0].get("host_token") or "")
                self.assertTrue(issued_host_tok.startswith("edk_"))
                self.assertNotIn(issued_host_tok, json.dumps(conn_j))

                # Registry on disk stores ONLY hash of host_token, never plaintext
                disk_txt = tmp_reg.read_text(encoding="utf-8")
                self.assertNotIn(issued_host_tok, disk_txt)

                # 4. apps list now shows connected online app
                apps = c_client.get("/_api/host/protocol/v1/apps").json()["apps"]
                self.assertEqual(len(apps), 1)
                self.assertEqual(apps[0]["app_id"], "task-hub")
                self.assertTrue(apps[0]["online"])
                self.assertEqual(apps[0]["embed_url"], "/_embed/task-hub/admin?embed=1")
                self.assertNotIn(valid_admin_tok, json.dumps(apps))

                # 5. /context requires valid X-EdgeDock-App-Token & leaks zero SMTP password or PC Bridge agents
                self.assertEqual(c_client.get("/_api/host/protocol/v1/context").status_code, 401)
                self.assertEqual(
                    c_client.get("/_api/host/protocol/v1/context", headers={"X-EdgeDock-App-Token": "edk_wrong_token_1234567890"}).status_code,
                    401,
                )
                r_ctx = c_client.get("/_api/host/protocol/v1/context", headers={"X-EdgeDock-App-Token": issued_host_tok})
                self.assertEqual(r_ctx.status_code, 200)
                ctx_j = r_ctx.json()
                self.assertEqual(ctx_j["protocol_version"], "1.0")
                self.assertEqual(ctx_j["route_prefix"], "/task-hub")
                self.assertTrue(ctx_j["mail_capability"]["available"])
                self.assertEqual(ctx_j["mail_capability"]["relay_endpoint"], "/_api/host/protocol/v1/mail/send")
                self.assertNotIn("SUPER_SECRET_SMTP_PASSWORD_XYZ", json.dumps(ctx_j))
                self.assertNotIn("pcb_", json.dumps(ctx_j))

                # 6. /mail/send requires valid X-EdgeDock-App-Token, blocks CRLF injection, relays cleanly
                self.assertEqual(
                    c_client.post("/_api/host/protocol/v1/mail/send", json={"subject": "hi", "body": "b"}).status_code,
                    401,
                )
                self.assertEqual(
                    c_client.post(
                        "/_api/host/protocol/v1/mail/send",
                        headers={"X-EdgeDock-App-Token": issued_host_tok},
                        json={"subject": "bad\r\nBcc: evil@test", "body": "b"},
                    ).status_code,
                    400,
                )
                r_mail = c_client.post(
                    "/_api/host/protocol/v1/mail/send",
                    headers={"X-EdgeDock-App-Token": issued_host_tok},
                    json={"subject": "[TaskHub] New Task", "body": "Please check board.", "recipients": ["worker@example.test"]},
                )
                self.assertEqual(r_mail.status_code, 200)
                self.assertTrue(r_mail.json()["sent"])
                self.assertEqual(sent_mails[-1][0], "[TaskHub] New Task")
                self.assertEqual(sent_mails[-1][2], ["worker@example.test"])

                # 7. /sync refreshes context without resending host_token
                r_sync = c_client.post("/_api/host/protocol/v1/apps/task-hub/sync", headers={"X-EdgeDock-Local": "1"})
                self.assertEqual(r_sync.status_code, 200)
                self.assertTrue(r_sync.json()["synced"])
                self.assertEqual(len(handshake_log), 2)
                self.assertNotIn("host_token", handshake_log[-1])

                # 8. DELETE disconnects, notifies host_link {connected: False}, revokes host_token, clears apps
                r_disc = c_client.delete("/_api/host/protocol/v1/apps/task-hub", headers={"X-EdgeDock-Local": "1"})
                self.assertEqual(r_disc.status_code, 200)
                self.assertEqual(handshake_log[-1], {"connected": False})
                self.assertEqual(c_client.get("/_api/host/protocol/v1/apps").json()["apps"], [])
                self.assertEqual(
                    c_client.get("/_api/host/protocol/v1/context", headers={"X-EdgeDock-App-Token": issued_host_tok}).status_code,
                    401,
                )
        finally:
            th_srv.stop()
            tmp_reg.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
