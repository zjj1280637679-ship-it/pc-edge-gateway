"""AST isolation tests + unit tests for independent channel lines (zero external calls)."""

from __future__ import annotations

import ast
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
V4_DIR = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from v4_arch.cloudflared_line import (  # noqa: E402
    CloudflaredConfig,
    CloudflaredLine,
    CloudflaredLineError,
    compute_backoff_delay,
    is_rate_limit_line,
    parse_quick_tunnel_url,
)
from v4_arch.ngrok_line import (  # noqa: E402
    NgrokConfig,
    NgrokLine,
    NgrokLineError,
    normalize_probe_url,
    parse_ngrok_url,
    pick_isolated_web_port,
)
from v4_arch.ssh_backup import PublicRoutePolicy  # noqa: E402

LINE_MODULES = ("cloudflared_line", "ngrok_line", "ssh_backup")
LEGACY_MODULES = (
    "tunnel_coordinator",
    "gateway_daemon",
    "plane_manager",
    "console_server",
    "gateway_server",
    "direct_ingress",
)


class _FakeProc:
    def __init__(self, lines: list[str]) -> None:
        self.stdout = io.StringIO("".join(lines))
        self._rc: int | None = None

    def poll(self) -> int | None:
        return self._rc

    def wait(self, timeout: float | None = None) -> int:
        self._rc = 0
        return 0

    def terminate(self) -> None:
        self._rc = -15

    def kill(self) -> None:
        self._rc = -9


def _collect_imports(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".")[0])
                found.add(alias.name.split(".")[-1])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                found.add(node.module.split(".")[0])
                found.add(node.module.split(".")[-1])
    return found


class LineIsolationTests(unittest.TestCase):
    def test_ast_zero_cross_imports_and_zero_legacy_imports(self) -> None:
        for mod in LINE_MODULES:
            path = V4_DIR / f"{mod}.py"
            imports = _collect_imports(path)
            for other in LINE_MODULES:
                if other != mod:
                    self.assertNotIn(other, imports, f"{mod} must not import {other}")
            for leg in LEGACY_MODULES:
                self.assertNotIn(leg, imports, f"{mod} must not import legacy {leg}")

    def test_admin_only_prefixes_return_403(self) -> None:
        pol = PublicRoutePolicy(oauth_enabled=False)
        for p in ("/api/ssh_backup/revoke", "/api/ssh_backup/start", "/api/lines", "/api/lines/cloudflared/start"):
            dec = pol.evaluate("POST", p)
            self.assertFalse(dec.allowed, p)
            self.assertEqual(dec.status_code, 403, p)


class CloudflaredLineTests(unittest.TestCase):
    def test_url_parser_and_429_detection(self) -> None:
        self.assertEqual(
            parse_quick_tunnel_url("INF | https://calm-fox-123.trycloudflare.com |"),
            "https://calm-fox-123.trycloudflare.com",
        )
        self.assertIsNone(parse_quick_tunnel_url("https://example.com"))
        self.assertTrue(is_rate_limit_line("failed with status 429 Too Many Requests"))
        self.assertTrue(is_rate_limit_line("provisioning failed"))
        self.assertFalse(is_rate_limit_line("connection established"))

    def test_backoff_and_cooldown_circuit_breaker(self) -> None:
        d0 = compute_backoff_delay(0, base_s=2.0, max_s=60.0, jitter=0.0)
        d2 = compute_backoff_delay(2, base_s=2.0, max_s=60.0, jitter=0.0)
        d9 = compute_backoff_delay(9, base_s=2.0, max_s=60.0, jitter=0.0)
        self.assertEqual(d0, 2.0)
        self.assertEqual(d2, 8.0)
        self.assertEqual(d9, 60.0)

        now = [100.0]
        with tempfile.TemporaryDirectory() as td:
            fake = _FakeProc(["ERR status 429 Too Many Requests\n"])
            line = CloudflaredLine(
                state_dir=td,
                local_port=18099,
                config=CloudflaredConfig(cooldown_s=120.0),
                popen_fn=lambda *a, **kw: fake,
                binary_path="cloudflared.exe",
                clock=lambda: now[0],
            )
            res = line.start()
            self.assertTrue(res["started"])
            line._reader_thread.join(timeout=2.0)  # type: ignore[union-attr]
            with self.assertRaises(CloudflaredLineError):
                line.start()
            tel = json.loads((Path(td) / "state" / "cloudflared_telemetry.json").read_text(encoding="utf-8"))
            self.assertEqual(tel["rate_limit_trips"], 1)
            self.assertEqual(tel["starts"], 1)

    def test_named_mode_requires_token_and_passes_via_env_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            line = CloudflaredLine(
                state_dir=td,
                local_port=18099,
                config=CloudflaredConfig(mode="named", named_tunnel_token=""),
                binary_path="cloudflared.exe",
            )
            with self.assertRaises(CloudflaredLineError):
                line.start()

            captured: dict[str, object] = {}

            def _cap(argv, **kw):
                captured["argv"] = argv
                captured["env"] = kw.get("env")
                return _FakeProc([])

            line2 = CloudflaredLine(
                state_dir=td,
                local_port=18099,
                config=CloudflaredConfig(mode="named", named_tunnel_token="secret-tok-xyz"),
                popen_fn=_cap,
                binary_path="cloudflared.exe",
            )
            line2.start()
            line2._reader_thread.join(timeout=2.0)  # type: ignore[union-attr]
            self.assertNotIn("secret-tok-xyz", " ".join(captured["argv"]))  # type: ignore[arg-type]
            self.assertEqual(captured["env"]["TUNNEL_TOKEN"], "secret-tok-xyz")  # type: ignore[index]


class NgrokLineTests(unittest.TestCase):
    def test_port_4040_forbidden_and_normalize_probe_url(self) -> None:
        with self.assertRaises(NgrokLineError):
            pick_isolated_web_port(4040)
        wp = pick_isolated_web_port(0)
        self.assertNotEqual(wp, 4040)
        self.assertGreater(wp, 0)

        self.assertEqual(normalize_probe_url("http://0.0.0.0:18080/health"), "http://127.0.0.1:18080/health")
        self.assertEqual(normalize_probe_url("http://[::]:18080/api/tunnels"), "http://127.0.0.1:18080/api/tunnels")
        self.assertEqual(normalize_probe_url("https://example.com/health"), "https://example.com/health")

    def test_url_parser_and_telemetry(self) -> None:
        self.assertEqual(
            parse_ngrok_url("url=https://demo-site.ngrok-free.dev addr=127.0.0.1:18090"),
            "https://demo-site.ngrok-free.dev",
        )
        with tempfile.TemporaryDirectory() as td:
            fake = _FakeProc(["msg=started url=https://demo-site.ngrok-free.dev\n"])
            line = NgrokLine(
                state_dir=td,
                local_port=18099,
                config=NgrokConfig(static_url="https://demo-site.ngrok-free.dev"),
                popen_fn=lambda *a, **kw: fake,
                binary_path="ngrok.exe",
            )
            res = line.start()
            self.assertTrue(res["started"])
            self.assertFalse(res["inspect_enabled"])
            self.assertNotIn("web_port", res)
            line._reader_thread.join(timeout=2.0)  # type: ignore[union-attr]
            tel = json.loads((Path(td) / "state" / "ngrok_telemetry.json").read_text(encoding="utf-8"))
            self.assertEqual(tel["starts"], 1)
            self.assertEqual(tel["urls_discovered"], 1)
            self.assertNotIn("last_web_port", tel)
            self.assertFalse(tel["ready_verified"])


if __name__ == "__main__":
    unittest.main()
