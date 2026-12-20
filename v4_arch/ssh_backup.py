"""Windows OpenSSH Reverse-Tunnel Backup Channel for EdgeLite v4.

Design invariants:
- Strict allowlist (`ALLOWED_SSH_PROVIDERS` + optional validated private VPS).
- Mandatory pinned `known_hosts` check with `StrictHostKeyChecking=yes` (never `no`).
- Independent ephemeral scoped token (`ssh_token`), SHA-256 hashed in memory,
  TTL 900-3600s, revoked immediately on tunnel exit/stop, never reuses `data\\secret.txt`.
- Strict public route allowlist (`PublicRoutePolicy`) + `FixedWindowRateLimiter`.
- Secret-free atomic telemetry persisted to `<state_dir>/state/ssh_backup_telemetry.json`.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .carriers import atomic_write_text

# ---------------------------------------------------------------------------
# Provider allowlist & target validation
# ---------------------------------------------------------------------------

ALLOWED_SSH_PROVIDERS: dict[str, dict[str, Any]] = {
    "localhost.run": {
        "priority": 1,
        "host": "localhost.run",
        "port": 22,
        "user": "nokey",
        "remote_port": 80,
        "url_pattern": re.compile(r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.lhr\.life\b", re.IGNORECASE),
    },
    "a.pinggy.io": {
        "priority": 2,
        "host": "a.pinggy.io",
        "port": 443,
        "user": "qr",
        "remote_port": 0,
        "url_pattern": re.compile(
            r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:a\.free\.)?pinggy\.link\b",
            re.IGNORECASE,
        ),
    },
}

_HOST_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

MIN_TOKEN_TTL_S = 900
DEFAULT_TOKEN_TTL_S = 1800
MAX_TOKEN_TTL_S = 3600

# Admin paths explicitly forbidden on the public SSH backup plane (403)
ADMIN_ONLY_PREFIXES = (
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


class SshBackupError(ValueError):
    """Raised when an SSH backup target, host key, or command violates policy."""


class SshAllowlistError(SshBackupError):
    """Raised when a target SSH host is not allowlisted or fails validation."""


class SshHostKeyError(SshBackupError):
    """Raised when no pinned host key exists in the provided known_hosts file."""


@dataclass(frozen=True)
class SshTarget:
    provider: str
    host: str
    port: int
    user: str
    remote_port: int = 80
    priority: int = 0
    is_private_vps: bool = False


def _is_disallowed_vps_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast


def validate_ssh_target(
    provider: str,
    *,
    private_vps_host: str | None = None,
    private_vps_port: int = 22,
    private_vps_user: str | None = None,
    private_vps_remote_port: int = 80,
) -> SshTarget:
    """Validate and resolve an SSH backup target against the strict allowlist."""
    key = (provider or "").strip().lower()
    if key == "custom_vps":
        host = (private_vps_host or "").strip()
        user = (private_vps_user or "").strip()
        if not host or not _HOST_SAFE_RE.match(host):
            raise SshAllowlistError("invalid_private_vps_host")
        if host.lower() == "localhost" or _is_disallowed_vps_ip(host):
            raise SshAllowlistError("disallowed_private_vps_address")
        if not user or not _USER_SAFE_RE.match(user):
            raise SshAllowlistError("invalid_private_vps_user")
        port = int(private_vps_port)
        rport = int(private_vps_remote_port)
        if not (1 <= port <= 65535):
            raise SshAllowlistError("invalid_private_vps_port")
        if not (0 <= rport <= 65535):
            raise SshAllowlistError("invalid_remote_port")
        return SshTarget(
            provider="custom_vps",
            host=host,
            port=port,
            user=user,
            remote_port=rport,
            priority=0,
            is_private_vps=True,
        )

    spec = ALLOWED_SSH_PROVIDERS.get(key)
    if spec is None:
        raise SshAllowlistError(f"provider_not_allowlisted:{key or 'empty'}")
    return SshTarget(
        provider=key,
        host=str(spec["host"]),
        port=int(spec["port"]),
        user=str(spec["user"]),
        remote_port=int(spec["remote_port"]),
        priority=int(spec["priority"]),
        is_private_vps=False,
    )


def find_ssh_binary() -> str | None:
    """Locate Windows OpenSSH client (`ssh.exe`) without spawning a shell."""
    found = shutil.which("ssh")
    if found:
        return found
    candidates = [
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe",
        Path(r"C:\Program Files\Git\usr\bin\ssh.exe"),
    ]
    for c in candidates:
        if c.is_file():
            return str(c)
    return None


def _known_hosts_matches(host: str, port: int, entry_host_field: str) -> bool:
    h_low = host.lower()
    target_bracket = f"[{h_low}]:{port}"
    for tok in entry_host_field.split(","):
        t = tok.strip().lower()
        if not t:
            continue
        if port == 22 and t == h_low:
            return True
        if t == target_bracket:
            return True
    return False


def find_ssh_keyscan_binary() -> str | None:
    """Locate Windows/PATH OpenSSH `ssh-keyscan` binary."""
    found = shutil.which("ssh-keyscan")
    if found:
        return found
    sys32 = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh-keyscan.exe"
    if sys32.is_file():
        return str(sys32)
    return None


def compute_host_key_fingerprint(key_b64: str) -> str:
    """Compute OpenSSH-style `SHA256:<b64>` fingerprint from a base64 public key blob."""
    import base64 as _b64
    import hashlib as _hl

    raw = _b64.b64decode(key_b64.strip())
    digest = _hl.sha256(raw).digest()
    return "SHA256:" + _b64.b64encode(digest).decode("ascii").rstrip("=")


def preview_host_keys(
    provider: str,
    *,
    private_vps_host: str | None = None,
    private_vps_port: int = 22,
    private_vps_user: str | None = None,
    private_vps_remote_port: int = 80,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Run `ssh-keyscan` strictly for an allowlisted target and return parsed keys + SHA256 fingerprints."""
    target = validate_ssh_target(
        provider,
        private_vps_host=private_vps_host,
        private_vps_port=private_vps_port,
        private_vps_user=private_vps_user,
        private_vps_remote_port=private_vps_remote_port,
    )
    exe = find_ssh_keyscan_binary()
    if not exe:
        raise SshHostKeyError("ssh_keyscan_not_found")
    cmd = [exe, "-T", str(max(2, int(timeout_s))), "-p", str(target.port), target.host]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s + 5.0,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        raise SshHostKeyError("ssh_keyscan_timeout") from exc
    except OSError as exc:
        raise SshHostKeyError(f"ssh_keyscan_failed:{type(exc).__name__}") from exc

    keys: list[dict[str, str]] = []
    for raw in (proc.stdout or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        host_field, key_type, key_b64 = parts[0], parts[1], parts[2]
        if not _known_hosts_matches(target.host, target.port, host_field):
            continue
        try:
            fp = compute_host_key_fingerprint(key_b64)
        except Exception:
            continue
        keys.append({"host": target.host, "port": str(target.port), "type": key_type, "fingerprint": fp, "line": f"{host_field} {key_type} {key_b64}"})
    if not keys:
        raise SshHostKeyError(f"ssh_keyscan_empty:{target.host}:{target.port}")
    return {"provider": target.provider, "host": target.host, "port": target.port, "keys": keys}


ALLOWED_HOST_KEY_TYPES = frozenset({
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
})


def _validate_host_key_line(raw: str) -> str:
    """Validate a single OpenSSH known_hosts entry and return canonical `host type b64`."""
    import base64 as _b64

    ln = str(raw).strip()
    if not ln or ln.startswith("#") or "\n" in ln or "\r" in ln:
        raise SshHostKeyError("invalid_host_key_line")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in ln):
        raise SshHostKeyError("host_key_control_char_forbidden")
    parts = ln.split()
    if len(parts) < 3:
        raise SshHostKeyError("invalid_host_key_format")
    host_field, key_type, key_b64 = parts[0], parts[1], parts[2]
    hf_low = host_field.lower()
    if hf_low.startswith("@cert-authority") or hf_low.startswith("@revoked") or hf_low.startswith("@"):
        raise SshHostKeyError("host_key_marker_forbidden")
    if "*" in host_field or "?" in host_field:
        raise SshHostKeyError("host_key_wildcard_forbidden")
    if key_type not in ALLOWED_HOST_KEY_TYPES:
        raise SshHostKeyError(f"unsupported_host_key_type:{key_type}")
    try:
        blob = _b64.b64decode(key_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise SshHostKeyError("invalid_host_key_base64") from exc
    if not blob:
        raise SshHostKeyError("empty_host_key_blob")
    return f"{host_field} {key_type} {key_b64}"


def pin_host_keys(known_hosts_path: Path | str, key_lines: list[str]) -> dict[str, Any]:
    """Atomically append validated, deduplicated host-key lines into `known_hosts_path`."""
    kh = Path(known_hosts_path)
    kh.parent.mkdir(parents=True, exist_ok=True)
    existing: list[str] = []
    if kh.is_file():
        existing = [ln.strip() for ln in kh.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    seen = set(existing)
    added = 0
    for raw in key_lines:
        ln = str(raw).strip()
        if not ln or ln.startswith("#"):
            continue
        canon = _validate_host_key_line(ln)
        if canon not in seen:
            existing.append(canon)
            seen.add(canon)
            added += 1
    if added == 0 and not kh.is_file():
        raise SshHostKeyError("no_valid_host_keys_provided")
    tmp = kh.with_suffix(".tmp")
    tmp.write_text("\n".join(existing) + "\n", encoding="utf-8")
    os.replace(tmp, kh)
    return {"pinned": True, "added": added, "total": len(existing), "path": str(kh)}


def check_pinned_host_key(host: str, port: int, known_hosts_path: Path | str | None) -> Path:
    """Verify `known_hosts_path` exists and contains a pinned key for `(host, port)`."""
    if not known_hosts_path:
        raise SshHostKeyError("known_hosts_missing")
    kh = Path(known_hosts_path)
    if not kh.is_file():
        raise SshHostKeyError("known_hosts_not_found")
    try:
        lines = kh.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise SshHostKeyError(f"known_hosts_unreadable:{type(exc).__name__}") from exc

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("@revoked"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        if _known_hosts_matches(host, port, parts[0]):
            return kh
    raise SshHostKeyError(f"host_key_not_pinned:{host}:{port}")


def build_ssh_command(
    target: SshTarget,
    *,
    local_port: int,
    known_hosts_path: Path | str | None,
    ssh_binary: str | None = None,
    local_host: str = "127.0.0.1",
    identity_file: Path | str | None = None,
    server_alive_interval_s: int = 30,
    server_alive_count_max: int = 3,
) -> list[str]:
    """Build hardened OpenSSH reverse-tunnel argv. Refuses unpinned hosts."""
    if not (1 <= int(local_port) <= 65535):
        raise SshBackupError("invalid_local_port")
    kh_path = check_pinned_host_key(target.host, target.port, known_hosts_path)
    exe = ssh_binary or find_ssh_binary()
    if not exe:
        raise SshBackupError("ssh_binary_not_found")

    argv = [
        exe,
        "-N",
        "-T",
        "-p",
        str(target.port),
        "-o",
        "BatchMode=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        f"ServerAliveInterval={int(server_alive_interval_s)}",
        "-o",
        f"ServerAliveCountMax={int(server_alive_count_max)}",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={kh_path}",
    ]
    if identity_file:
        argv.extend(["-i", str(identity_file), "-o", "IdentitiesOnly=yes"])
    argv.extend(
        [
            "-R",
            f"{target.remote_port}:{local_host}:{int(local_port)}",
            f"{target.user}@{target.host}",
        ]
    )
    return argv


def parse_public_tunnel_url(line: str, provider: str | None = None) -> str | None:
    """Extract an allowlisted HTTPS public tunnel URL from SSH stdout/stderr."""
    text = (line or "").strip()
    if not text:
        return None
    if provider:
        spec = ALLOWED_SSH_PROVIDERS.get(provider.lower())
        if spec:
            m = spec["url_pattern"].search(text)
            return m.group(0).rstrip("/") if m else None
    for spec in ALLOWED_SSH_PROVIDERS.values():
        m = spec["url_pattern"].search(text)
        if m:
            return m.group(0).rstrip("/")
    return None


# ---------------------------------------------------------------------------
# Ephemeral scoped token store (isolated from data\secret.txt)
# ---------------------------------------------------------------------------


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass
class _TokenRecord:
    token_id: str
    token_hash: str
    scope: str
    issued_at: float
    expires_at: float


class EphemeralTokenManager:
    """Short-lived CSPRNG token manager storing SHA-256 hashes only."""

    def __init__(
        self,
        *,
        default_ttl_s: int = DEFAULT_TOKEN_TTL_S,
        clock: Callable[[], float] | None = None,
        forbidden_secrets: Callable[[], list[str]] | None = None,
    ) -> None:
        self._default_ttl_s = max(MIN_TOKEN_TTL_S, min(MAX_TOKEN_TTL_S, int(default_ttl_s)))
        self._clock = clock or time.time
        self._forbidden_secrets = forbidden_secrets
        self._lock = threading.Lock()
        self._active: _TokenRecord | None = None

    def issue(self, *, scope: str = "ssh_backup:mcp", ttl_s: int | None = None) -> tuple[str, dict[str, Any]]:
        """Issue a new ephemeral token (invalidating any prior token).

        Returns `(plaintext_token, safe_metadata)`. Caller must never log plaintext.
        """
        eff_ttl = self._default_ttl_s if ttl_s is None else max(MIN_TOKEN_TTL_S, min(MAX_TOKEN_TTL_S, int(ttl_s)))
        now = self._clock()
        token = secrets.token_urlsafe(32)
        token_id = secrets.token_hex(6)
        rec = _TokenRecord(
            token_id=token_id,
            token_hash=_sha256_hex(token),
            scope=scope,
            issued_at=now,
            expires_at=now + eff_ttl,
        )
        with self._lock:
            self._active = rec
        return token, {
            "token_id": rec.token_id,
            "scope": rec.scope,
            "issued_at": rec.issued_at,
            "expires_at": rec.expires_at,
            "ttl_s": eff_ttl,
        }

    def revoke(self) -> bool:
        """Immediately revoke any active ephemeral token."""
        with self._lock:
            had = self._active is not None
            self._active = None
            return had

    def verify(self, candidate: str | None, *, required_scope: str | None = None) -> tuple[bool, str]:
        """Constant-time verification against SHA-256 hash. Rejects main gateway secret."""
        raw = (candidate or "").strip()
        if not raw:
            return False, "missing_token"

        if self._forbidden_secrets is not None:
            cand_hash = _sha256_hex(raw)
            for forbidden in self._forbidden_secrets():
                if forbidden and hmac.compare_digest(cand_hash, _sha256_hex(forbidden)):
                    return False, "main_secret_forbidden"

        now = self._clock()
        with self._lock:
            rec = self._active
            if rec is None:
                return False, "no_active_token"
            if now >= rec.expires_at:
                self._active = None
                return False, "token_expired"
            if required_scope and rec.scope != required_scope:
                return False, "scope_mismatch"
            if not hmac.compare_digest(_sha256_hex(raw), rec.token_hash):
                return False, "invalid_token"
            return True, "ok"

    def status(self) -> dict[str, Any]:
        """Return secret-free token state snapshot."""
        now = self._clock()
        with self._lock:
            rec = self._active
            if rec is None:
                return {"active": False, "token_id": None, "scope": None, "remaining_s": 0}
            rem = max(0, int(rec.expires_at - now))
            if rem <= 0:
                self._active = None
                return {"active": False, "token_id": None, "scope": None, "remaining_s": 0}
            return {
                "active": True,
                "token_id": rec.token_id,
                "scope": rec.scope,
                "remaining_s": rem,
                "expires_at": rec.expires_at,
            }


# ---------------------------------------------------------------------------
# Public route policy & rate limiter
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RouteDecision:
    allowed: bool
    status_code: int
    reason: str
    requires_token: bool = False
    route_kind: str = "deny"


class PublicRoutePolicy:
    """Default-deny allowlist for the public SSH backup ingress plane."""

    def __init__(self, *, oauth_enabled: bool = False) -> None:
        self.oauth_enabled = bool(oauth_enabled)

    def evaluate(self, method: str, path: str) -> RouteDecision:
        m = (method or "").upper()
        p = (path or "").split("?", 1)[0]

        if p == "/" or any(p == pref or p.startswith(pref) for pref in ADMIN_ONLY_PREFIXES):
            return RouteDecision(False, 403, "admin_route_forbidden_on_public_plane")

        if p == "/health":
            if m == "GET":
                return RouteDecision(True, 200, "ok", requires_token=False, route_kind="health")
            return RouteDecision(False, 405, "method_not_allowed")

        if p == "/mcp":
            if m in ("POST", "DELETE", "GET"):
                return RouteDecision(True, 200, "ok", requires_token=True, route_kind="mcp")
            return RouteDecision(False, 405, "method_not_allowed")

        if p in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"):
            if not self.oauth_enabled:
                return RouteDecision(False, 404, "oauth_disabled")
            if m == "GET":
                return RouteDecision(True, 200, "ok", requires_token=False, route_kind="oauth_discovery")
            return RouteDecision(False, 405, "method_not_allowed")

        if p == "/oauth/token":
            if not self.oauth_enabled:
                return RouteDecision(False, 404, "oauth_disabled")
            if m == "POST":
                return RouteDecision(True, 200, "ok", requires_token=False, route_kind="oauth_token")
            return RouteDecision(False, 405, "method_not_allowed")

        return RouteDecision(False, 404, "not_allowlisted")


class FixedWindowRateLimiter:
    """Thread-safe per-key fixed-window rate limiter for the public plane."""

    def __init__(
        self,
        *,
        max_requests: int = 60,
        window_s: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_s = max(1.0, float(window_s))
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, int]] = {}

    def allow(self, key: str) -> tuple[bool, int]:
        """Return `(allowed, retry_after_s)`."""
        k = (key or "default").strip() or "default"
        now = self._clock()
        with self._lock:
            win_start, count = self._buckets.get(k, (now, 0))
            if now - win_start >= self.window_s:
                win_start, count = now, 0
            if count >= self.max_requests:
                retry_after = max(1, int(self.window_s - (now - win_start)) + 1)
                return False, retry_after
            self._buckets[k] = (win_start, count + 1)
            return True, 0


# ---------------------------------------------------------------------------
# Secret-free telemetry & tunnel runner
# ---------------------------------------------------------------------------


class SshBackupTelemetry:
    """Secret-free atomic audit counter store (`state/ssh_backup_telemetry.json`)."""

    _DEFAULT_COUNTERS = {
        "starts": 0,
        "stops": 0,
        "exits": 0,
        "allowlist_rejections": 0,
        "host_key_rejections": 0,
        "tokens_issued": 0,
        "tokens_revoked": 0,
        "auth_ok": 0,
        "auth_denied": 0,
        "route_allowed": 0,
        "route_denied": 0,
        "rate_limited": 0,
    }

    def __init__(self, state_dir: Path | str) -> None:
        self.path = Path(state_dir) / "state" / "ssh_backup_telemetry.json"
        self._lock = threading.Lock()
        self._data: dict[str, Any] = {
            **self._DEFAULT_COUNTERS,
            "last_provider": None,
            "last_public_url": None,
            "last_error_code": "",
            "ready_verified": False,
            "updated_at": None,
        }

    def inc(self, counter: str, amount: int = 1) -> None:
        with self._lock:
            if counter in self._DEFAULT_COUNTERS:
                self._data[counter] = int(self._data.get(counter, 0)) + int(amount)
            self._data["updated_at"] = time.time()
            self._persist_locked()

    def set_meta(
        self,
        *,
        last_provider: str | None = None,
        last_public_url: str | None = None,
        last_error_code: str | None = None,
        ready_verified: bool | None = None,
    ) -> None:
        with self._lock:
            if last_provider is not None:
                self._data["last_provider"] = last_provider
            if last_public_url is not None:
                self._data["last_public_url"] = last_public_url
            if last_error_code is not None:
                self._data["last_error_code"] = last_error_code
            if ready_verified is not None:
                self._data["ready_verified"] = bool(ready_verified)
            self._data["updated_at"] = time.time()
            self._persist_locked()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data)

    def _persist_locked(self) -> None:
        try:
            atomic_write_text(
                self.path,
                json.dumps(self._data, ensure_ascii=False, indent=2) + "\n",
            )
        except OSError:
            pass


@dataclass
class SshBackupConfig:
    provider: str = "localhost.run"
    known_hosts_path: Path | None = None
    private_vps_host: str | None = None
    private_vps_port: int = 22
    private_vps_user: str | None = None
    private_vps_remote_port: int = 80
    identity_file: Path | None = None
    token_ttl_s: int = DEFAULT_TOKEN_TTL_S
    rate_limit_max: int = 60
    rate_limit_window_s: float = 60.0
    oauth_enabled: bool = False


class SshBackupTunnelRunner:
    """Lifecycle wrapper for an allowlisted Windows OpenSSH reverse tunnel.

    Never auto-dials during construction; call `start()` explicitly.
    Automatically revokes the ephemeral SSH token on `stop()` or child exit.
    """

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int,
        config: SshBackupConfig | None = None,
        token_manager: EphemeralTokenManager | None = None,
        telemetry: SshBackupTelemetry | None = None,
        popen_fn: Callable[..., Any] | None = None,
        ssh_binary: str | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or SshBackupConfig()
        self.token_manager = token_manager or EphemeralTokenManager(
            default_ttl_s=self.config.token_ttl_s
        )
        self.telemetry = telemetry or SshBackupTelemetry(self.state_dir)
        self.route_policy = PublicRoutePolicy(oauth_enabled=self.config.oauth_enabled)
        self.rate_limiter = FixedWindowRateLimiter(
            max_requests=self.config.rate_limit_max,
            window_s=self.config.rate_limit_window_s,
        )
        self._popen_fn = popen_fn or subprocess.Popen
        self._ssh_binary = ssh_binary
        self._lock = threading.Lock()
        self._proc: Any = None
        self._reader_thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._public_url: str | None = None
        self._active_provider: str | None = None
        self._last_error: str = ""
        self._ready_verified: bool = False

    def _resolve_command(self) -> tuple[SshTarget, list[str]]:
        try:
            target = validate_ssh_target(
                self.config.provider,
                private_vps_host=self.config.private_vps_host,
                private_vps_port=self.config.private_vps_port,
                private_vps_user=self.config.private_vps_user,
                private_vps_remote_port=self.config.private_vps_remote_port,
            )
        except SshAllowlistError as exc:
            self._last_error = str(exc)
            self.telemetry.inc("allowlist_rejections")
            self.telemetry.set_meta(last_error_code=str(exc))
            raise

        try:
            argv = build_ssh_command(
                target,
                local_port=self.local_port,
                known_hosts_path=self.config.known_hosts_path,
                ssh_binary=self._ssh_binary,
                identity_file=self.config.identity_file,
            )
        except SshHostKeyError as exc:
            self._last_error = str(exc)
            self.telemetry.inc("host_key_rejections")
            self.telemetry.set_meta(last_error_code=str(exc))
            raise
        return target, argv

    def start(self) -> dict[str, Any]:
        """Validate target + host key, issue ephemeral token, and spawn ssh.exe."""
        target, argv = self._resolve_command()
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self.status()
            self._stopping.clear()
            self._public_url = None
            self._last_error = ""
            self._active_provider = target.provider

            _tok, tok_meta = self.token_manager.issue(
                scope="ssh_backup:mcp", ttl_s=self.config.token_ttl_s
            )
            self.telemetry.inc("tokens_issued")
            try:
                proc = self._popen_fn(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
            except Exception as exc:
                self.token_manager.revoke()
                self.telemetry.inc("tokens_revoked")
                self._last_error = type(exc).__name__
                self.telemetry.set_meta(last_provider=target.provider, last_error_code=self._last_error)
                raise

            self._proc = proc
            self._ready_verified = False
            self.telemetry.inc("starts")
            self.telemetry.set_meta(last_provider=target.provider, last_error_code="", ready_verified=False)
            self._reader_thread = threading.Thread(
                target=self._watch_output,
                args=(proc, target.provider),
                name="ssh-backup-watch",
                daemon=True,
            )
            self._reader_thread.start()
            return {
                "started": True,
                "provider": target.provider,
                "token": tok_meta,
                "ephemeral_token": _tok,
            }

    def _watch_output(self, proc: Any, provider: str) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            for line in stream:
                if self._stopping.is_set():
                    break
                url = parse_public_tunnel_url(line, provider=provider)
                if url:
                    with self._lock:
                        self._public_url = url
                    self.telemetry.set_meta(last_public_url=url)
        rc: int | None = None
        try:
            rc = proc.wait(timeout=1.0)
        except Exception:
            try:
                rc = proc.poll()
            except Exception:
                rc = None
        revoked = self.token_manager.revoke()
        if revoked:
            self.telemetry.inc("tokens_revoked")
        with self._lock:
            self._ready_verified = False
            if not self._stopping.is_set():
                self.telemetry.inc("exits")
                if rc not in (None, 0):
                    self._last_error = f"exit_code:{rc}"
                    self.telemetry.set_meta(last_error_code=self._last_error, ready_verified=False)
                else:
                    self.telemetry.set_meta(ready_verified=False)
            else:
                self.telemetry.set_meta(ready_verified=False)
            self._public_url = None
            self._proc = None

    def set_ready_verified(self, verified: bool) -> None:
        with self._lock:
            self._ready_verified = bool(verified)
        self.telemetry.set_meta(ready_verified=bool(verified))

    def stop(self, timeout_s: float = 3.0) -> None:
        """Terminate SSH child process and immediately revoke the ephemeral token."""
        self._stopping.set()
        with self._lock:
            proc = self._proc
            self._proc = None
            self._public_url = None
            self._ready_verified = False
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=timeout_s)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if self.token_manager.revoke():
            self.telemetry.inc("tokens_revoked")
        self.telemetry.inc("stops")
        self.telemetry.set_meta(ready_verified=False)

    def revoke(self) -> bool:
        """Immediately revoke any active ephemeral token for this line."""
        revoked = self.token_manager.revoke()
        if revoked:
            self.telemetry.inc("tokens_revoked")
        return revoked

    def status(self) -> dict[str, Any]:
        """Return secret-free status snapshot for UI / `/status?format=json`."""
        with self._lock:
            running = self._proc is not None and self._proc.poll() is None
            public_url = self._public_url if running else None
            ready_verified = bool(self._ready_verified and running and public_url)
            provider = self._active_provider or self.config.provider
            last_error = self._last_error
        return {
            "provider": provider,
            "allowed_providers": sorted(ALLOWED_SSH_PROVIDERS.keys()),
            "running": running,
            "ready_verified": ready_verified,
            "public_url": public_url,
            "ssh_binary_present": find_ssh_binary() is not None,
            "known_hosts_configured": bool(
                self.config.known_hosts_path and Path(self.config.known_hosts_path).is_file()
            ),
            "oauth_enabled": self.config.oauth_enabled,
            "token": self.token_manager.status(),
            "last_error": last_error,
            "telemetry": self.telemetry.snapshot(),
        }
