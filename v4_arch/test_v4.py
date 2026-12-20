"""Comprehensive automated test suite for pc-edge-gateway v4_arch."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

# Ensure `v4_arch` is importable whether run as `python v4_arch\test_v4.py` or module.
THIS_DIR = Path(__file__).resolve().parent
PARENT_DIR = THIS_DIR.parent
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))

from v4_arch import (  # noqa: E402
    DEFAULT_LEGACY_BEGIN,
    DEFAULT_LEGACY_END,
    DeclarativeRouter,
    EdgeGatewayV4,
    EnvelopeError,
    GatewayConfig,
    HealthState,
    InstanceAlreadyRunningError,
    MonotonicEnvelope,
    PeerChannel,
    PeerChannelRegistry,
    ReconcilerConfig,
    RouteReconciler,
    RouteRule,
    SelfCheckError,
    SequenceStore,
    SingleInstanceLock,
    StageResult,
    atomic_write_text,
    run_self_checks,
    run_stage,
)

# Bypass system HTTP/HTTPS proxy for all loopback tests.
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def _wait_until(pred, *, timeout_s: float = 3.0, step_s: float = 0.01) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(step_s)
    return pred()


class TestCarrier1HealthAndStage(unittest.TestCase):
    def test_stage_result_ok_and_exception_capture(self) -> None:
        ok_res = run_stage("probe", lambda: (HealthState.OK, "ready", "all good"))
        self.assertTrue(ok_res.ok)
        self.assertEqual(ok_res.state, HealthState.OK)
        self.assertGreaterEqual(ok_res.elapsed_ms, 0.0)

        def boom() -> str:
            raise FileNotFoundError("missing helper binary")

        fail_res = run_stage("probe", boom)
        self.assertFalse(fail_res.ok)
        self.assertEqual(fail_res.state, HealthState.FAILED)
        self.assertEqual(fail_res.reason, "FileNotFoundError")
        self.assertIn("missing helper binary", fail_res.detail)
        d = fail_res.to_dict()
        self.assertEqual(d["state"], "failed")
        self.assertEqual(d["stage"], "probe")


class TestCarrier2PeerChannelRegistry(unittest.TestCase):
    def test_equal_peer_selection_and_failover(self) -> None:
        reg = PeerChannelRegistry(
            [
                PeerChannel("c1", "default_tunnel", "https://t1.example", {"http", "sse"}, HealthState.OK, 45.0),
                PeerChannel("c2", "named_tunnel", "https://t2.example", {"http", "sse"}, HealthState.OK, 18.0),
                PeerChannel("c3", "overlay", "http://100.64.0.2:8080", {"http"}, HealthState.OK, 6.0),
                PeerChannel("c4", "local_direct", "http://127.0.0.1:9000", {"http", "sse"}, HealthState.DEGRADED, 1.0),
                PeerChannel("c5", "upnp", "http://203.0.113.5:9000", {"http", "sse"}, HealthState.FAILED, 10.0),
            ]
        )
        # c3 is fastest overall (no vendor preference)
        self.assertEqual(reg.select_best({"http"}).id, "c3")
        # For sse capability, c2 (OK, 18ms) beats c1 (OK, 45ms) and c4 (DEGRADED, 1ms)
        order = [c.id for c in reg.failover_order({"http", "sse"})]
        self.assertEqual(order, ["c2", "c1", "c4"])
        # Mark c2 failed -> c1 becomes primary automatically
        reg.mark_failed("c2", "edge reset")
        self.assertEqual(reg.select_best({"http", "sse"}).id, "c1")
        # active_url_set excludes FAILED
        self.assertNotIn("https://t2.example", reg.active_url_set())
        self.assertNotIn("http://203.0.113.5:9000", reg.active_url_set())
        self.assertIn("https://t1.example", reg.active_url_set())


class TestCarrier3DeclarativeRouter(unittest.TestCase):
    def test_schema_validation_and_matching(self) -> None:
        cfg = {
            "routes": [
                {
                    "rule_id": "echo_api",
                    "upstream_id": "echo_svc",
                    "path_prefix": "/api/echo",
                    "auth_policy": "bearer",
                    "streaming_sse": False,
                    "allowed_methods": ["GET", "POST"],
                    "strip_prefix": True,
                    "priority": 10,
                },
                {
                    "rule_id": "rx_items",
                    "upstream_id": "item_svc",
                    "path_regex": r"^/v\d+/items/\d+$",
                    "auth_policy": "none",
                    "allowed_methods": ["GET"],
                    "priority": 20,
                },
            ]
        }
        router = DeclarativeRouter.from_config(cfg)
        rule, err = router.match("/api/echo/ping", "GET")
        self.assertIsNone(err)
        self.assertIsNotNone(rule)
        self.assertEqual(router.resolve_upstream_path(rule, "/api/echo/ping"), "/ping")

        rule2, err2 = router.match("/v2/items/42", "POST")
        self.assertIsNone(rule2)
        self.assertEqual(err2, "method_not_allowed")

        rule3, err3 = router.match("/unknown", "GET")
        self.assertIsNone(rule3)
        self.assertEqual(err3, "not_found")

        # Invalid schema cases must raise ValueError
        with self.assertRaises(ValueError):
            DeclarativeRouter.from_config({"routes": [{"rule_id": "bad", "upstream_id": "u", "path_prefix": "/a", "path_regex": ".*"}]})
        with self.assertRaises(ValueError):
            DeclarativeRouter.from_config({"routes": [{"rule_id": "bad2", "upstream_id": "u", "path_prefix": "/a", "auth_policy": "magic"}]})
        with self.assertRaises(ValueError):
            DeclarativeRouter.from_config({"routes": [{"rule_id": "bad3", "upstream_id": "u", "path_prefix": "/a", "extra_key": 1}]})

    def test_zero_hardcoded_legacy_app_names(self) -> None:
        for fname in ("carriers.py", "gateway_v4.py"):
            content = (THIS_DIR / fname).read_text(encoding="utf-8")
            self.assertNotIn("task-hub", content, f"Hardcoded task-hub found in {fname}")
            self.assertNotIn("/pc-bridge/mcp", content, f"Hardcoded /pc-bridge/mcp found in {fname}")


class TestCarrier4LockAndSequenceStore(unittest.TestCase):
    def test_single_instance_lock_dual_rejection_cross_process(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="v4_lock_"))
        try:
            lock_path = tmp / "gw.lock"
            with SingleInstanceLock(lock_path):
                # In-process rejection
                with self.assertRaises(InstanceAlreadyRunningError):
                    SingleInstanceLock(lock_path).acquire()
                # Real subprocess rejection
                code = (
                    "import sys; "
                    f"sys.path.insert(0, {str(PARENT_DIR)!r}); "
                    "from v4_arch import SingleInstanceLock, InstanceAlreadyRunningError; "
                    f"lock = SingleInstanceLock({str(lock_path)!r});\n"
                    "try:\n"
                    "    lock.acquire()\n"
                    "    sys.exit(0)\n"
                    "except InstanceAlreadyRunningError:\n"
                    "    sys.exit(42)\n"
                )
                proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 42, f"Expected exit 42, got {proc.returncode}: {proc.stderr}")
            # After release, re-acquire succeeds
            with SingleInstanceLock(lock_path) as lock2:
                self.assertTrue(lock2.locked)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_sequence_store_bom_atomic_retry_and_process_persistence(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="v4_seq_"))
        try:
            seq_path = tmp / "sequence.json"
            # Pre-seed with UTF-8 BOM
            seq_path.write_text('{"epoch": 1, "seq": 1}\n', encoding="utf-8-sig")
            store = SequenceStore(seq_path)
            self.assertEqual(store.current(), (1, 1))

            # Simulate transient WinError 32 on os.replace twice before succeeding
            real_replace = os.replace
            calls = {"n": 0}

            def flaky_replace(src, dst):
                calls["n"] += 1
                if calls["n"] <= 2:
                    err = PermissionError("sharing violation")
                    err.winerror = 32  # type: ignore[attr-defined]
                    raise err
                return real_replace(src, dst)

            with mock.patch("v4_arch.carriers.os.replace", side_effect=flaky_replace):
                atomic_write_text(seq_path, '{"epoch": 1, "seq": 1}\n')
            self.assertEqual(calls["n"], 3)

            # Real subprocess increments cursor to (1, 2)
            code = (
                "import sys; "
                f"sys.path.insert(0, {str(PARENT_DIR)!r}); "
                "from v4_arch import SequenceStore; "
                f"s = SequenceStore({str(seq_path)!r}); "
                "print(s.next_seq())"
            )
            proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "(1, 2)")

            # Reload in parent process sees persisted (1, 2)
            store2 = SequenceStore(seq_path)
            self.assertEqual(store2.current(), (1, 2))
            self.assertFalse(store2.advance_if_newer(1, 2))
            self.assertFalse(store2.advance_if_newer(1, 1))
            self.assertTrue(store2.advance_if_newer(2, 0))
            self.assertEqual(store2.current(), (2, 0))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestCarrier5MonotonicEnvelope(unittest.TestCase):
    def test_v1_pack_unpack_tamper_and_replay(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="v4_env_"))
        try:
            secret = "test-secret-key-0123456789"
            store = SequenceStore(tmp / "seq.json")
            tok = MonotonicEnvelope.pack(
                {"urls": ["https://a.example"]},
                secret=secret,
                epoch=1,
                seq=1,
                issued_at=1000.0,
            )
            self.assertTrue(tok.startswith("v1."))
            env = MonotonicEnvelope.unpack_monotonic(tok, secret=secret, store=store, max_age_s=60.0, now=1010.0)
            self.assertEqual(env.cursor, (1, 1))
            self.assertFalse(env.legacy)

            # Replay rejected
            with self.assertRaises(EnvelopeError):
                MonotonicEnvelope.unpack_monotonic(tok, secret=secret, store=store)

            # Wrong secret rejected
            with self.assertRaises(EnvelopeError):
                MonotonicEnvelope.unpack(tok, secret="wrong-secret")

            # Tampered signature rejected
            parts = tok.split(".")
            tampered = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
            with self.assertRaises(EnvelopeError):
                MonotonicEnvelope.unpack(tampered, secret=secret)

            # Expired rejected
            with self.assertRaises(EnvelopeError):
                MonotonicEnvelope.unpack(tok, secret=secret, max_age_s=5.0, now=1010.0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_legacy_dual_read_compatibility(self) -> None:
        secret = "legacy-secret-key-987654"
        unsigned = {"epoch": 1, "seq": 5, "issued_at": 1700000000.0, "payload": {"urls": ["https://old.example"]}}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        body = dict(unsigned, hmac=sig)
        raw_msg = f"Mail body\n{DEFAULT_LEGACY_BEGIN}\n{json.dumps(body)}\n{DEFAULT_LEGACY_END}\n"
        env = MonotonicEnvelope.unpack(raw_msg, secret=secret)
        self.assertTrue(env.legacy)
        self.assertEqual(env.cursor, (1, 5))
        self.assertEqual(env.payload["urls"], ["https://old.example"])

        # Tampered legacy signature rejected
        bad_body = dict(unsigned, hmac="0" * 64)
        bad_msg = f"{DEFAULT_LEGACY_BEGIN}\n{json.dumps(bad_body)}\n{DEFAULT_LEGACY_END}"
        with self.assertRaises(EnvelopeError):
            MonotonicEnvelope.unpack(bad_msg, secret=secret)


class TestCarrier6RouteReconciler(unittest.TestCase):
    def test_coalescing_order_independence_and_cooldown_no_lost_update(self) -> None:
        dispatched: list[frozenset[str]] = []
        lock = threading.Lock()

        def dispatch(urls: frozenset[str], meta: dict) -> bool:
            with lock:
                dispatched.append(urls)
            return True

        rec = RouteReconciler(
            dispatch,
            ReconcilerConfig(debounce_s=0.04, cooldown_s=0.18, backoff_base_s=0.03, in_flight_ttl_s=1.0),
        ).start()
        try:
            # Burst updates from multiple threads should coalesce
            def spammer(i: int) -> None:
                rec.submit([f"https://a.example", f"https://b.example"])
                if i % 2 == 0:
                    rec.submit([f"https://b.example", f"https://a.example"])

            threads = [threading.Thread(target=spammer, args=(i,)) for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertTrue(_wait_until(lambda: len(dispatched) == 1, timeout_s=2.0))
            # Submitting same set in different order must NOT trigger a second dispatch
            rec.submit(["https://b.example", "https://a.example"])
            time.sleep(0.12)
            self.assertEqual(len(dispatched), 1)

            # Submitting a NEW set during cooldown MUST NOT be lost
            rec.submit(["https://c.example"])
            self.assertTrue(_wait_until(lambda: len(dispatched) == 2, timeout_s=2.0))
            self.assertEqual(dispatched[-1], frozenset({"https://c.example"}))
            self.assertTrue(rec.snapshot()["in_sync"])
        finally:
            rec.stop()

    def test_backoff_and_in_flight_ttl_recovery(self) -> None:
        release_hang = threading.Event()
        attempts: list[int] = []

        def flaky(urls: frozenset[str], meta: dict) -> bool:
            idx = len(attempts) + 1
            attempts.append(idx)
            if idx == 1:
                # Hang longer than in_flight_ttl_s
                release_hang.wait(timeout=2.0)
                return False
            if idx == 2:
                return False
            return True

        rec = RouteReconciler(
            flaky,
            ReconcilerConfig(
                debounce_s=0.02,
                cooldown_s=0.05,
                backoff_base_s=0.04,
                backoff_max_s=0.2,
                in_flight_ttl_s=0.12,
            ),
        ).start()
        try:
            rec.submit(["https://recover.example"])
            self.assertTrue(_wait_until(lambda: rec.snapshot()["in_sync"], timeout_s=3.0))
            snap = rec.snapshot()
            self.assertGreaterEqual(snap["ttl_timeout_count"], 1)
            self.assertGreaterEqual(snap["failure_count"], 2)
            self.assertEqual(snap["ack_count"], 1)
        finally:
            release_hang.set()
            rec.stop()


class TestGatewayV4Live(unittest.TestCase):
    def test_self_check_fails_loud_on_weak_secret(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="v4_sc_"))
        try:
            cfg = GatewayConfig(state_dir=tmp, recover_secret="short")
            results = run_self_checks(cfg, DeclarativeRouter())
            self.assertTrue(any(r.state == HealthState.FAILED and r.stage == "auth" for r in results))
            gw = EdgeGatewayV4(cfg)
            with self.assertRaises(SelfCheckError):
                gw.start()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_live_http_sse_guard_and_restart_cursor(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="v4_gw_"))
        secret = "live-test-recover-secret-123456"
        router = DeclarativeRouter.from_config(
            {
                "routes": [
                    {
                        "rule_id": "echo",
                        "upstream_id": "echo_svc",
                        "path_prefix": "/api/echo",
                        "auth_policy": "bearer",
                        "allowed_methods": ["POST"],
                        "strip_prefix": True,
                    }
                ]
            }
        )
        reg = PeerChannelRegistry(
            [PeerChannel("local", "local_direct", "http://127.0.0.1:19999", {"http"}, HealthState.OK, 1.0)]
        )
        gw_cfg = GatewayConfig(
            state_dir=tmp,
            recover_secret=secret,
            port=0,
            reconciler=ReconcilerConfig(debounce_s=0.02, cooldown_s=0.05, in_flight_ttl_s=1.0),
        )
        gw = EdgeGatewayV4(
            gw_cfg,
            router=router,
            registry=reg,
            upstream_handlers={"echo_svc": lambda path, method, body: (200, {"path": path, "echo": body})},
        ).start()
        try:
            base = f"http://127.0.0.1:{gw.port}"

            # /health
            code, _, raw = _http_req(f"{base}/health")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)["status"], "ok")

            # /status JSON & HTML
            code, _, raw = _http_req(f"{base}/status?format=json")
            self.assertEqual(code, 200)
            st = json.loads(raw)
            self.assertEqual(set(st["stages"].keys()), {"env", "channels", "auth", "recovery"})

            code, hdrs, raw = _http_req(f"{base}/status?format=html")
            self.assertEqual(code, 200)
            self.assertIn("text/html", hdrs.get("content-type", ""))
            html_body = raw.decode("utf-8")
            for label in ("环境", "通道", "鉴权", "找回", "最近异常"):
                self.assertIn(label, html_body)

            # /retry/<stage>
            code, _, raw = _http_req(f"{base}/retry/channels", method="POST")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)["stage"], "channels")
            code, _, _ = _http_req(f"{base}/retry/no_such_stage", method="POST")
            self.assertEqual(code, 404)

            # Declarative dispatch auth & method enforcement
            code, _, _ = _http_req(f"{base}/api/echo/hi", method="POST", body={"k": "v"})
            self.assertEqual(code, 401)
            code, _, raw = _http_req(
                f"{base}/api/echo/hi",
                method="POST",
                headers={"Authorization": f"Bearer {secret}"},
                body={"k": "v"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw), {"path": "/hi", "echo": {"k": "v"}})

            # Admin listener strictly rejects DNS-rebinding Host & X-Forwarded-* (403);
            # dedicated per-line loopback listeners serve honest `plane` on /health.
            code, _, _ = _http_req(f"{base}/status", headers={"Host": "evil.example.com"})
            self.assertEqual(code, 403)
            code, _, _ = _http_req(f"{base}/status", headers={"X-Forwarded-For": "1.2.3.4"})
            self.assertEqual(code, 403)
            code, _, _ = _http_req(f"{base}/api/intro", headers={"X-Forwarded-Host": "evil.example.com"})
            self.assertEqual(code, 403)
            code, _, _ = _http_req(f"{base}/health", headers={"X-Forwarded-For": "1.2.3.4"})
            self.assertEqual(code, 403)
            for lname in ("cloudflared", "ngrok", "ssh_backup"):
                lsrv = gw._line_servers.get(lname)
                if lsrv is not None:
                    lport = int(lsrv.server_address[1])
                    code, _, raw_pub_h = _http_req(f"http://127.0.0.1:{lport}/health")
                    self.assertEqual(code, 200, lname)
                    pub_h = json.loads(raw_pub_h)
                    self.assertEqual(pub_h.get("plane"), lname)
                    self.assertNotIn("epoch", pub_h)
                    self.assertNotIn("seq", pub_h)
                    self.assertNotIn("pid", pub_h)
                    # Admin route unconditionally 403 on every public listener
                    acode, _, _ = _http_req(f"http://127.0.0.1:{lport}/status")
                    self.assertEqual(acode, 403, lname)

            # Streaming /events SSE (raw socket bypasses proxy)
            conn = http.client.HTTPConnection("127.0.0.1", gw.port, timeout=3.0)
            try:
                conn.request("GET", "/events")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.getheader("X-Accel-Buffering"), "no")
                self.assertIn("text/event-stream", resp.getheader("Content-Type", ""))
                first_chunk = resp.readline().decode("utf-8") + resp.readline().decode("utf-8")
                self.assertIn("event: ready", first_chunk)
                self.assertIn("data:", first_chunk)
            finally:
                conn.close()

            # /recover unauthorized (401)
            code, _, _ = _http_req(f"{base}/recover", method="POST", body={"urls": ["https://u1.example"]})
            self.assertEqual(code, 401)

            # /recover authorized -> inbox.jsonl cursor (1, 1)
            code, _, raw = _http_req(
                f"{base}/recover",
                method="POST",
                headers={"Authorization": f"Bearer {secret}"},
                body={"urls": ["https://u1.example"], "reason": "test_1"},
            )
            self.assertEqual(code, 202)
            inbox = tmp / "inbox.jsonl"
            self.assertTrue(_wait_until(lambda: inbox.exists() and len(inbox.read_text(encoding="utf-8").splitlines()) >= 1))
            rec1 = json.loads(inbox.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual((rec1["epoch"], rec1["seq"]), (1, 1))
            # Verify envelope signature inside sink
            unpacked = MonotonicEnvelope.unpack(rec1["envelope"], secret=secret)
            self.assertEqual(unpacked.cursor, (1, 1))
        finally:
            gw.stop()

        # Restart gateway on same state_dir -> cursor advances (1, 1) -> (1, 2)
        gw2 = EdgeGatewayV4(gw_cfg, router=router, registry=reg).start()
        try:
            base2 = f"http://127.0.0.1:{gw2.port}"
            code, _, _ = _http_req(
                f"{base2}/recover",
                method="POST",
                headers={"X-Recover-Secret": secret},
                body={"urls": ["https://u2.example"], "reason": "test_2"},
            )
            self.assertEqual(code, 202)
            inbox = tmp / "inbox.jsonl"
            self.assertTrue(_wait_until(lambda: len(inbox.read_text(encoding="utf-8").splitlines()) >= 2))
            rec2 = json.loads(inbox.read_text(encoding="utf-8").splitlines()[1])
            self.assertEqual((rec2["epoch"], rec2["seq"]), (1, 2))
        finally:
            gw2.stop()
            shutil.rmtree(tmp, ignore_errors=True)


class TestOpenPrimitiveSlots(unittest.TestCase):
    def test_presence_identity_and_distribution_slots(self) -> None:
        from v4_arch import NoopPresence, TrayPresence

        noop = NoopPresence().describe()
        self.assertEqual(noop["kind"], "none")
        self.assertFalse(noop["active"])

        tmp = Path(tempfile.mkdtemp(prefix="v4_slots_"))
        try:
            pid_file = tmp / "tray.pid"
            pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")
            tray_desc = TrayPresence(pid_file=pid_file).describe()
            self.assertEqual(tray_desc["kind"], "winforms_notify_icon")
            self.assertTrue(tray_desc["active"])
            self.assertEqual(tray_desc["pid"], os.getpid())

            gw_cfg = GatewayConfig(
                state_dir=tmp,
                recover_secret="slots-test-secret-0123456789",
                port=0,
            )
            gw = EdgeGatewayV4(gw_cfg).start()
            try:
                base = f"http://127.0.0.1:{gw.port}"

                code, hdrs, svg_raw = _http_req(f"{base}/favicon.svg")
                self.assertEqual(code, 200)
                self.assertIn("image/svg+xml", hdrs.get("content-type", ""))
                self.assertIn(b"<svg", svg_raw)

                code, hdrs, man_raw = _http_req(f"{base}/manifest.json")
                self.assertEqual(code, 200)
                self.assertIn("application/manifest+json", hdrs.get("content-type", ""))
                manifest = json.loads(man_raw)
                self.assertEqual(manifest["display"], "standalone")
                self.assertEqual(manifest["start_url"], "/status?format=html")

                code, _, html_raw = _http_req(f"{base}/status?format=html")
                self.assertEqual(code, 200)
                html_txt = html_raw.decode("utf-8")
                self.assertIn('href="/favicon.svg?v=', html_txt)
                self.assertIn('href="/icon.png?v=', html_txt)
                self.assertIn('href="/manifest.json?v=', html_txt)
                for hero_cls in ("hot-hero", "ch-hero", "sum-hero", "rec-hero", "exc-hero"):
                    self.assertIn(hero_cls, html_txt, f"Missing hero element: {hero_cls}")
                self.assertIn('class="btn-primary"', html_txt)
                self.assertIn("hero-art", html_txt)
                self.assertTrue(any("?v=" in ic.get("src", "") for ic in manifest.get("icons", [])))

                code, _, st_raw = _http_req(f"{base}/status?format=json")
                self.assertEqual(code, 200)
                st = json.loads(st_raw)
                self.assertIn("presence", st)
                self.assertIn("app_identity", st)
                self.assertIn("distribution", st)
                self.assertEqual(st["app_identity"]["app_id"], "local.edgelite.v4")
                self.assertTrue(st["presence"]["active"])
                self.assertEqual(st["distribution"]["trust"]["status"], "unsigned")

                # Skill document routes: GET /skill, GET /api/skill, POST /api/skill, POST /api/skill/reset
                code, hdrs, sk_raw = _http_req(f"{base}/skill")
                self.assertEqual(code, 200)
                self.assertIn("text/markdown", hdrs.get("content-type", ""))
                self.assertIn("EdgeLite", sk_raw.decode("utf-8"))

                code, _, api_raw = _http_req(f"{base}/api/skill")
                self.assertEqual(code, 200)
                api_obj = json.loads(api_raw)
                self.assertTrue(api_obj["is_default"])
                self.assertIn("/health", api_obj["content"])

                custom_md = "# Custom Skill Doc\nUse /health first.\n"
                code, _, save_raw = _http_req(f"{base}/api/skill", method="POST", body={"content": custom_md})
                self.assertEqual(code, 200)
                save_obj = json.loads(save_raw)
                self.assertTrue(save_obj["ok"])
                self.assertEqual(save_obj["bytes"], len(custom_md.encode("utf-8")))

                code, _, sk2_raw = _http_req(f"{base}/skill")
                self.assertEqual(code, 200)
                self.assertEqual(sk2_raw.decode("utf-8"), custom_md)

                code, _, api2_raw = _http_req(f"{base}/api/skill")
                self.assertFalse(json.loads(api2_raw)["is_default"])

                code, _, rst_raw = _http_req(f"{base}/api/skill/reset", method="POST")
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(rst_raw)["is_default"])

                # Strict allowlist for /assets/hero_*.png
                code, _, _ = _http_req(f"{base}/assets/../secret.txt")
                self.assertEqual(code, 404)
                for hname in ("hero_host.png", "hero_channel.png", "hero_env.png", "hero_recovery.png", "hero_ok.png"):
                    code, hdrs, hraw = _http_req(f"{base}/assets/{hname}")
                    self.assertEqual(code, 200, f"Missing hero asset: {hname}")
                    self.assertIn("image/png", hdrs.get("content-type", ""))
                    self.assertTrue(hraw.startswith(b"\x89PNG"))

                # Zero dark mode CSS remnants & pluggable 3-skin system verification
                self.assertNotIn('data-theme="dark"', html_txt)
                self.assertNotIn('data-skin="dark"', html_txt)
                self.assertNotIn("#131314", html_txt)
                self.assertNotIn("#1E1F20", html_txt)
                self.assertNotIn("#282A2C", html_txt)
                self.assertNotIn("prefers-color-scheme: dark", html_txt)
                self.assertIn('data-skin="white"', html_txt)
                self.assertIn('data-skin="warm"', html_txt)
                self.assertIn('data-skin="glass"', html_txt)
                self.assertIn("edgelite_skin", html_txt)
                self.assertIn('color-interpolation-filters="sRGB"', html_txt)
                self.assertIn('/dashboard.js', html_txt)
                js_code, _, js_raw = _http_req(f"{base}/dashboard.js")
                self.assertEqual(js_code, 200)
                self.assertIn("var SKINS =", js_raw.decode("utf-8"))
                self.assertIn("复制介绍函", html_txt)
                self.assertIn("保存技能文档", html_txt)
            finally:
                gw.stop()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_api_intro_loopback_only_and_zero_leak(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="v4_intro_"))
        test_secret = "unit-test-intro-secret-987654321"
        try:
            (tmp / "secret.txt").write_text(f"{test_secret}\n", encoding="utf-8")
            reg = PeerChannelRegistry()
            router = DeclarativeRouter([])
            gw = EdgeGatewayV4(
                GatewayConfig(state_dir=tmp, recover_secret=test_secret, port=0),
                router=router,
                registry=reg,
            ).start()
            try:
                base = f"http://127.0.0.1:{gw.port}"

                # Loopback GET /api/intro returns 200 with Cache-Control: no-store
                code, hdrs, raw = _http_req(f"{base}/api/intro")
                self.assertEqual(code, 200)
                self.assertIn("no-store", hdrs.get("cache-control", "").lower())
                obj = json.loads(raw)
                self.assertTrue(obj["has_secret"])
                self.assertEqual(obj["endpoint"], base)
                intro = obj["intro"]
                self.assertIn("EdgeLite v4.1", intro)
                self.assertIn("local.edgelite.v4", intro)
                self.assertIn(base, intro)
                self.assertIn(f"Authorization: Bearer {test_secret}", intro)
                self.assertIn(f"{base}/skill", intro)
                self.assertIn("请勿公开分享", intro)

                # Proxy headers must be rejected with 403
                for hdr_k, hdr_v in (
                    ("X-Forwarded-For", "203.0.113.9"),
                    ("CF-Connecting-IP", "203.0.113.10"),
                    ("Forwarded", "for=203.0.113.11"),
                ):
                    code_p, _, _ = _http_req(f"{base}/api/intro", headers={hdr_k: hdr_v})
                    self.assertEqual(code_p, 403, f"Expected 403 for {hdr_k}")

                # Public/panel endpoints must NEVER leak the secret
                for pub_path in ("/status?format=html", "/status?format=json", "/manifest.json", "/skill"):
                    code_s, _, raw_s = _http_req(f"{base}{pub_path}")
                    self.assertEqual(code_s, 200)
                    self.assertNotIn(test_secret, raw_s.decode("utf-8"), f"Secret leaked in {pub_path}")

                # Missing secret.txt -> has_secret=False with explicit error note
                (tmp / "secret.txt").unlink()
                code_m, _, raw_m = _http_req(f"{base}/api/intro")
                self.assertEqual(code_m, 200)
                obj_m = json.loads(raw_m)
                self.assertFalse(obj_m["has_secret"])
                self.assertNotIn(test_secret, obj_m["intro"])
                self.assertIn("secret.txt", obj_m["intro"])
            finally:
                gw.stop()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestV42RedesignBlocks(unittest.TestCase):
    """v4.2 Ready-Gate tests: Keep-Alive, per-line trust profiles, prober, static JS."""

    def test_persistent_keep_alive_and_per_line_auth_profiles(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        valid_upstream_tok = "upstream-bearer-unit-test-token-42"

        class _MockMcpHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {valid_upstream_tok}":
                    body = json.dumps({"error": "bad_upstream_auth"}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                req = json.loads(raw.decode("utf-8")) if raw else {}
                body = json.dumps({
                    "jsonrpc": "2.0",
                    "id": req.get("id", 1),
                    "result": {"serverInfo": {"name": "mock-mcp"}, "saw_auth": True},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockMcpHandler)
        mock_port = int(mock_srv.server_address[1])
        mock_thr = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        mock_thr.start()

        tmp = Path(tempfile.mkdtemp(prefix="v42_ka_"))
        try:
            gw = EdgeGatewayV4(
                GatewayConfig(
                    state_dir=tmp,
                    recover_secret="v42-test-recover-secret-123456",
                    port=0,
                    upstream_mcp_url=f"http://127.0.0.1:{mock_port}/mcp",
                )
            ).start()
            try:
                # 1. Verify status_payload() v4.2 contract
                sp = gw.status_payload()
                self.assertIn("loopback_only", sp)
                self.assertTrue(sp["loopback_only"])
                self.assertNotIn("ssh_backup", sp)
                self.assertIn("lines", sp)
                for lname in ("cloudflared", "ngrok", "ssh_backup"):
                    self.assertIn(lname, sp["lines"])
                    self.assertIn("ready_verified", sp["lines"][lname])
                    self.assertIn("latency_ms", sp["lines"][lname])

                # 2. Verify POST /api/config/upstream/probe returns latency_ms
                code, _, raw = _http_req(
                    f"http://127.0.0.1:{gw.port}/api/config/upstream/probe",
                    method="POST",
                    body={"upstream_mcp_url": f"http://127.0.0.1:{mock_port}/mcp"},
                )
                self.assertEqual(code, 200)
                pdata = json.loads(raw)
                self.assertTrue(pdata["ok"])
                self.assertIsInstance(pdata["latency_ms"], (int, float))

                # 3. Verify Keep-Alive on cloudflared listener: 401 bad token -> 200 valid upstream token
                cf_port = int(gw._line_servers["cloudflared"].server_address[1])
                conn = http.client.HTTPConnection("127.0.0.1", cf_port, timeout=5.0)
                try:
                    payload_1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode("utf-8")
                    conn.request("POST", "/mcp", body=payload_1, headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bearer wrong-token",
                    })
                    r1 = conn.getresponse()
                    _ = r1.read()
                    self.assertEqual(r1.status, 401)

                    payload_2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "initialize"}).encode("utf-8")
                    conn.request("POST", "/mcp", body=payload_2, headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {valid_upstream_tok}",
                    })
                    r2 = conn.getresponse()
                    b2 = json.loads(r2.read().decode("utf-8"))
                    self.assertEqual(r2.status, 200)
                    self.assertEqual(b2["result"]["serverInfo"]["name"], "mock-mcp")

                    # /dashboard.js must be 403 on public listener
                    conn.request("GET", "/dashboard.js")
                    r3 = conn.getresponse()
                    _ = r3.read()
                    self.assertEqual(r3.status, 403)
                finally:
                    conn.close()

                # 4. Verify Keep-Alive on admin listener: POST /api/lines/cloudflared/stop -> GET /health -> 200
                aconn = http.client.HTTPConnection("127.0.0.1", gw.port, timeout=5.0)
                try:
                    aconn.request("POST", "/api/lines/cloudflared/stop", body=b"{}", headers={"Content-Type": "application/json"})
                    ar1 = aconn.getresponse()
                    _ = ar1.read()
                    self.assertEqual(ar1.status, 200)

                    aconn.request("GET", "/health")
                    ar2 = aconn.getresponse()
                    ab2 = json.loads(ar2.read().decode("utf-8"))
                    self.assertEqual(ar2.status, 200)
                    self.assertEqual(ab2["status"], "ok")
                finally:
                    aconn.close()

                # 5. Verify ssh_backup listener requires isolated ssh_token (NOT upstream Bearer)
                ssh_port = int(gw._line_servers["ssh_backup"].server_address[1])
                s_code, _, s_raw = _http_req(
                    f"http://127.0.0.1:{ssh_port}/mcp",
                    method="POST",
                    headers={"Authorization": f"Bearer {valid_upstream_tok}"},
                    body={"jsonrpc": "2.0", "id": 3, "method": "initialize"},
                )
                self.assertEqual(s_code, 401)
                self.assertEqual(json.loads(s_raw).get("plane"), "ssh_backup")

                # 6. Verify 413 payload cap (send header without pushing 4MiB into closed Windows socket)
                hconn = http.client.HTTPConnection("127.0.0.1", cf_port, timeout=5.0)
                try:
                    hconn.putrequest("POST", "/mcp")
                    hconn.putheader("Content-Type", "application/json")
                    hconn.putheader("Content-Length", str(4 * 1024 * 1024 + 128))
                    hconn.endheaders()
                    hr = hconn.getresponse()
                    _ = hr.read()
                    self.assertEqual(hr.status, 413)
                    self.assertEqual((hr.getheader("Connection") or "").lower(), "close")
                finally:
                    hconn.close()

                # 7. Verify active readiness prober promotes starting_unverified -> ready_verified
                class _FakeLine:
                    def __init__(self, url: str) -> None:
                        self._url = url
                        self._rv = False

                    def status(self) -> dict:
                        return {"running": True, "public_url": self._url, "ready_verified": self._rv, "last_error": ""}

                    def set_ready_verified(self, v: bool) -> None:
                        self._rv = bool(v)

                fl = _FakeLine(f"http://127.0.0.1:{cf_port}")
                res_ok = gw._prober.probe_line_once("cloudflared", fl)
                self.assertTrue(res_ok["ready_verified"])
                self.assertEqual(res_ok["phase"], "ready_verified")
                self.assertIsInstance(res_ok["latency_ms"], (int, float))

                # Wrong plane fails verification
                res_bad = gw._prober.probe_line_once("ngrok", fl)
                self.assertFalse(res_bad["ready_verified"])
                self.assertEqual(res_bad["error"], "plane_mismatch")
            finally:
                gw.stop()
        finally:
            mock_srv.shutdown()
            mock_srv.server_close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_degraded_channel_keeps_stage_degraded(self) -> None:
        from v4_arch.gateway_v4 import _check_channels

        reg = PeerChannelRegistry()
        reg.register(
            PeerChannel(
                id="line:cloudflared",
                kind="cloudflared",
                url="https://example-pending.trycloudflare.com",
                state=HealthState.DEGRADED,
            )
        )
        state, code, _detail = _check_channels(reg)
        self.assertEqual(state, HealthState.DEGRADED)
        self.assertEqual(code, "no_healthy_peer")

        reg.update_health("line:cloudflared", HealthState.OK, latency_ms=42.0)
        state_ok, code_ok, _detail_ok = _check_channels(reg)
        self.assertEqual(state_ok, HealthState.OK)
        self.assertEqual(code_ok, "healthy")


if __name__ == "__main__":
    unittest.main(verbosity=2)
