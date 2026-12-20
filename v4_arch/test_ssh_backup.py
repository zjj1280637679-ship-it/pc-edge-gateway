"""Isolated unit tests for v4_arch.ssh_backup (zero external SSH calls)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from v4_arch.ssh_backup import (  # noqa: E402
    EphemeralTokenManager,
    FixedWindowRateLimiter,
    PublicRoutePolicy,
    SshAllowlistError,
    SshBackupConfig,
    SshBackupTelemetry,
    SshBackupTunnelRunner,
    SshHostKeyError,
    build_ssh_command,
    parse_public_tunnel_url,
    validate_ssh_target,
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


class SshBackupTests(unittest.TestCase):
    def test_allowlist_accept_and_reject(self) -> None:
        t1 = validate_ssh_target("localhost.run")
        self.assertEqual(t1.host, "localhost.run")
        self.assertEqual(t1.port, 22)

        t2 = validate_ssh_target("a.pinggy.io")
        self.assertEqual(t2.host, "a.pinggy.io")
        self.assertEqual(t2.port, 443)

        vps = validate_ssh_target(
            "custom_vps",
            private_vps_host="vps.example.com",
            private_vps_port=2222,
            private_vps_user="tunnel",
        )
        self.assertTrue(vps.is_private_vps)
        self.assertEqual(vps.priority, 0)

        for bad in ("serveo.net", "evil.example.org", "", "localhost.run;rm -rf"):
            with self.assertRaises(SshAllowlistError):
                validate_ssh_target(bad)

        with self.assertRaises(SshAllowlistError):
            validate_ssh_target("custom_vps", private_vps_host="127.0.0.1", private_vps_user="u")

    def test_host_key_guard_and_command_builder(self) -> None:
        target = validate_ssh_target("localhost.run")
        with tempfile.TemporaryDirectory() as td:
            kh = Path(td) / "known_hosts"
            # Missing known_hosts must refuse
            with self.assertRaises(SshHostKeyError):
                build_ssh_command(target, local_port=18090, known_hosts_path=kh, ssh_binary="ssh.exe")

            # Unpinned host must refuse
            kh.write_text("other.host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n", encoding="utf-8")
            with self.assertRaises(SshHostKeyError):
                build_ssh_command(target, local_port=18090, known_hosts_path=kh, ssh_binary="ssh.exe")

            # Pinned host builds hardened command
            kh.write_text("localhost.run ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n", encoding="utf-8")
            argv = build_ssh_command(target, local_port=18090, known_hosts_path=kh, ssh_binary="ssh.exe")
            joined = " ".join(argv)
            self.assertIn("StrictHostKeyChecking=yes", joined)
            self.assertNotIn("StrictHostKeyChecking=no", joined)
            self.assertIn("ExitOnForwardFailure=yes", joined)
            self.assertIn("ServerAliveInterval=30", joined)
            self.assertIn("ServerAliveCountMax=3", joined)
            self.assertIn("BatchMode=yes", joined)
            self.assertIn(f"UserKnownHostsFile={kh}", joined)
            self.assertIn("80:127.0.0.1:18090", argv)

    def test_ephemeral_token_lifecycle_and_main_secret_rejection(self) -> None:
        now = [1000.0]
        main_secret = "super-main-gateway-secret-123456"
        mgr = EphemeralTokenManager(
            default_ttl_s=900,
            clock=lambda: now[0],
            forbidden_secrets=lambda: [main_secret],
        )

        # No active token initially
        ok, reason = mgr.verify("anything")
        self.assertFalse(ok)
        self.assertEqual(reason, "no_active_token")

        tok, meta = mgr.issue(scope="ssh_backup:mcp", ttl_s=100)  # clamped to >= 900s
        self.assertEqual(meta["ttl_s"], 900)
        self.assertNotIn(tok, json.dumps(meta))
        self.assertNotIn(tok, json.dumps(mgr.status()))

        # Valid token succeeds
        self.assertEqual(mgr.verify(tok, required_scope="ssh_backup:mcp"), (True, "ok"))
        # Scope mismatch fails
        self.assertEqual(mgr.verify(tok, required_scope="other"), (False, "scope_mismatch"))
        # Main secret rejected
        self.assertEqual(mgr.verify(main_secret), (False, "main_secret_forbidden"))

        # Expiry
        now[0] += 901.0
        self.assertEqual(mgr.verify(tok), (False, "token_expired"))

        # Re-issue & immediate revoke
        tok2, _ = mgr.issue()
        self.assertTrue(mgr.verify(tok2)[0])
        self.assertTrue(mgr.revoke())
        self.assertEqual(mgr.verify(tok2), (False, "no_active_token"))

    def test_route_policy_allow_deny_matrix(self) -> None:
        policy = PublicRoutePolicy(oauth_enabled=False)
        self.assertTrue(policy.evaluate("GET", "/health").allowed)
        self.assertFalse(policy.evaluate("POST", "/health").allowed)
        self.assertTrue(policy.evaluate("POST", "/mcp").allowed)
        self.assertTrue(policy.evaluate("POST", "/mcp").requires_token)

        for admin_path in ("/", "/status", "/status?format=json", "/api/intro", "/api/skill", "/api/skill/reset", "/retry/channels", "/events"):
            dec = policy.evaluate("GET", admin_path)
            self.assertFalse(dec.allowed, admin_path)
            self.assertEqual(dec.status_code, 403, admin_path)

        # OAuth disabled by default -> 404
        self.assertEqual(policy.evaluate("GET", "/.well-known/oauth-protected-resource").status_code, 404)
        self.assertEqual(policy.evaluate("POST", "/oauth/token").status_code, 404)

        # OAuth enabled -> allowed
        p2 = PublicRoutePolicy(oauth_enabled=True)
        self.assertTrue(p2.evaluate("GET", "/.well-known/oauth-protected-resource").allowed)
        self.assertTrue(p2.evaluate("GET", "/.well-known/oauth-authorization-server").allowed)
        self.assertTrue(p2.evaluate("POST", "/oauth/token").allowed)
        self.assertEqual(p2.evaluate("GET", "/unknown").status_code, 404)

    def test_rate_limiter_fixed_window(self) -> None:
        now = [10.0]
        rl = FixedWindowRateLimiter(max_requests=2, window_s=60.0, clock=lambda: now[0])
        self.assertTrue(rl.allow("c1")[0])
        self.assertTrue(rl.allow("c1")[0])
        allowed, retry_after = rl.allow("c1")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)
        now[0] += 61.0
        self.assertTrue(rl.allow("c1")[0])

    def test_url_parser_regexes(self) -> None:
        self.assertEqual(
            parse_public_tunnel_url("abc123.lhr.life tunneled with tls termination, https://abc123.lhr.life"),
            "https://abc123.lhr.life",
        )
        self.assertEqual(
            parse_public_tunnel_url("https://xyz-99.a.free.pinggy.link"),
            "https://xyz-99.a.free.pinggy.link",
        )
        self.assertIsNone(parse_public_tunnel_url("https://evil.example.com"))

    def test_runner_lifecycle_and_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kh = Path(td) / "known_hosts"
            kh.write_text("localhost.run ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n", encoding="utf-8")
            fake = _FakeProc(["banner https://demo01.lhr.life\n"])
            runner = SshBackupTunnelRunner(
                state_dir=td,
                local_port=18099,
                config=SshBackupConfig(provider="localhost.run", known_hosts_path=kh),
                popen_fn=lambda *a, **kw: fake,
                ssh_binary="ssh.exe",
            )
            res = runner.start()
            self.assertTrue(res["started"])
            runner._reader_thread.join(timeout=2.0)  # type: ignore[union-attr]
            # Auto-revoked on exit
            self.assertFalse(runner.token_manager.status()["active"])
            snap = SshBackupTelemetry(td).snapshot()
            tel_file = Path(td) / "state" / "ssh_backup_telemetry.json"
            self.assertTrue(tel_file.is_file())
            data = json.loads(tel_file.read_text(encoding="utf-8"))
            self.assertEqual(data["starts"], 1)
            self.assertEqual(data["tokens_issued"], 1)
            self.assertEqual(data["tokens_revoked"], 1)
            self.assertEqual(data["last_public_url"], "https://demo01.lhr.life")
            self.assertIsInstance(snap, dict)


if __name__ == "__main__":
    unittest.main()
