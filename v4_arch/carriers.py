"""Upstream v4 carriers that eliminate v3 defect classes by construction.

Six carriers:
1. HealthState + StageResult — structured stage outcomes, no silent swallow.
2. PeerChannel + PeerChannelRegistry — vendor-neutral equal-peer selection.
3. RouteRule + DeclarativeRouter — schema-validated config-driven routing.
4. SingleInstanceLock + SequenceStore — Windows-safe locking & atomic (epoch, seq).
5. MonotonicEnvelope — v1 HMAC-signed envelope + legacy dual-read hook.
6. RouteReconciler — single coordinator thread + Condition + dual time-base reconciler
   with non-blocking dispatch execution so in_flight TTL recovery works even on hangs.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable

# ---------------------------------------------------------------------------
# 1. HealthState + StageResult
# ---------------------------------------------------------------------------


class HealthState(str, Enum):
    """Canonical four-state health model for stages and peer channels."""

    OK = "ok"
    DEGRADED = "degraded"
    SUSPENDED = "suspended"
    FAILED = "failed"

    @property
    def is_healthy(self) -> bool:
        return self in (HealthState.OK, HealthState.DEGRADED)


@dataclass(frozen=True)
class StageResult:
    """Structured result for any startup self-check, probe, or retry step."""

    stage: str
    state: HealthState
    reason: str
    detail: str = ""
    elapsed_ms: float = 0.0
    recoverable: bool = True

    @property
    def ok(self) -> bool:
        return self.state == HealthState.OK

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "state": self.state.value,
            "reason": self.reason,
            "detail": self.detail,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "recoverable": self.recoverable,
        }


def run_stage(
    stage: str,
    fn: Callable[[], tuple[HealthState, str, str] | StageResult | str | None],
    *,
    recoverable: bool = True,
) -> StageResult:
    """Execute a stage callable and convert any exception into a failed StageResult.

    Never swallows exceptions silently: exception type and message are preserved.
    """
    t0 = time.perf_counter()
    try:
        out = fn()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if isinstance(out, StageResult):
            return StageResult(
                stage=stage,
                state=out.state,
                reason=out.reason,
                detail=out.detail,
                elapsed_ms=elapsed_ms if out.elapsed_ms == 0.0 else out.elapsed_ms,
                recoverable=out.recoverable,
            )
        if isinstance(out, tuple) and len(out) == 3:
            state, reason, detail = out
            return StageResult(
                stage=stage,
                state=state,
                reason=reason,
                detail=detail,
                elapsed_ms=elapsed_ms,
                recoverable=recoverable,
            )
        if isinstance(out, str):
            return StageResult(
                stage=stage,
                state=HealthState.OK,
                reason="ok",
                detail=out,
                elapsed_ms=elapsed_ms,
                recoverable=recoverable,
            )
        return StageResult(
            stage=stage,
            state=HealthState.OK,
            reason="ok",
            detail="",
            elapsed_ms=elapsed_ms,
            recoverable=recoverable,
        )
    except Exception as exc:  # noqa: BLE001 — intentionally converted to explicit FAILED result
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return StageResult(
            stage=stage,
            state=HealthState.FAILED,
            reason=type(exc).__name__,
            detail=str(exc),
            elapsed_ms=elapsed_ms,
            recoverable=recoverable,
        )


# ---------------------------------------------------------------------------
# 2. PeerChannel + PeerChannelRegistry
# ---------------------------------------------------------------------------


@dataclass
class PeerChannel:
    """Vendor-neutral ingress/egress peer channel descriptor."""

    id: str
    kind: str
    url: str
    caps: frozenset[str] = frozenset()
    state: HealthState = HealthState.OK
    latency_ms: float | None = None
    last_checked_mono: float = 0.0
    last_error: str = ""

    def __post_init__(self) -> None:
        if not self.id or not isinstance(self.id, str):
            raise ValueError("PeerChannel.id must be a non-empty string")
        if not self.kind or not isinstance(self.kind, str):
            raise ValueError("PeerChannel.kind must be a non-empty string")
        if not self.url or not isinstance(self.url, str):
            raise ValueError("PeerChannel.url must be a non-empty string")
        if not isinstance(self.caps, frozenset):
            self.caps = frozenset(self.caps)

    def snapshot(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "url": self.url,
            "caps": sorted(self.caps),
            "state": self.state.value,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "last_error": self.last_error,
        }


class PeerChannelRegistry:
    """Thread-safe equal-peer registry across tunnels, overlays, and direct paths."""

    def __init__(self, channels: list[PeerChannel] | None = None) -> None:
        self._lock = threading.RLock()
        self._channels: dict[str, PeerChannel] = {}
        if channels:
            for ch in channels:
                self.register(ch)

    def register(self, channel: PeerChannel) -> None:
        with self._lock:
            self._channels[channel.id] = PeerChannel(
                id=channel.id,
                kind=channel.kind,
                url=channel.url,
                caps=frozenset(channel.caps),
                state=channel.state,
                latency_ms=channel.latency_ms,
                last_checked_mono=channel.last_checked_mono or time.monotonic(),
                last_error=channel.last_error,
            )

    def remove(self, channel_id: str) -> bool:
        with self._lock:
            return self._channels.pop(channel_id, None) is not None

    def get(self, channel_id: str) -> PeerChannel | None:
        with self._lock:
            ch = self._channels.get(channel_id)
            if ch is None:
                return None
            return PeerChannel(**ch.__dict__)

    def update_health(
        self,
        channel_id: str,
        state: HealthState,
        *,
        latency_ms: float | None = None,
        error: str = "",
    ) -> PeerChannel:
        with self._lock:
            ch = self._channels.get(channel_id)
            if ch is None:
                raise KeyError(f"Unknown peer channel: {channel_id}")
            ch.state = state
            if latency_ms is not None:
                ch.latency_ms = float(latency_ms)
            ch.last_checked_mono = time.monotonic()
            ch.last_error = error
            return PeerChannel(**ch.__dict__)

    def mark_failed(self, channel_id: str, error: str = "") -> PeerChannel:
        return self.update_health(channel_id, HealthState.FAILED, error=error)

    def list_channels(self) -> list[PeerChannel]:
        with self._lock:
            return [PeerChannel(**ch.__dict__) for ch in self._channels.values()]

    def active_url_set(self) -> frozenset[str]:
        """Order-independent set of healthy/degraded peer URLs."""
        with self._lock:
            return frozenset(
                ch.url for ch in self._channels.values() if ch.state.is_healthy
            )

    def failover_order(
        self,
        required_caps: set[str] | frozenset[str] = frozenset(),
        *,
        exclude_ids: set[str] | frozenset[str] | None = None,
    ) -> list[PeerChannel]:
        """Equal-peer ordering: health level -> latency -> channel id.

        No vendor or kind preference is hardcoded.
        """
        req = frozenset(required_caps)
        excluded = exclude_ids or frozenset()
        with self._lock:
            candidates = [
                PeerChannel(**ch.__dict__)
                for ch in self._channels.values()
                if ch.state.is_healthy
                and ch.id not in excluded
                and req.issubset(ch.caps)
            ]
        candidates.sort(
            key=lambda c: (
                0 if c.state == HealthState.OK else 1,
                c.latency_ms if c.latency_ms is not None else float("inf"),
                c.id,
            )
        )
        return candidates

    def select_best(
        self,
        required_caps: set[str] | frozenset[str] = frozenset(),
        *,
        exclude_ids: set[str] | frozenset[str] | None = None,
    ) -> PeerChannel | None:
        ordered = self.failover_order(required_caps, exclude_ids=exclude_ids)
        return ordered[0] if ordered else None


# ---------------------------------------------------------------------------
# 3. RouteRule + DeclarativeRouter
# ---------------------------------------------------------------------------

VALID_AUTH_POLICIES = frozenset({"none", "bearer", "hmac", "loopback_only"})
VALID_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class RouteRule:
    """Declarative, schema-validated routing and auth rule."""

    rule_id: str
    upstream_id: str
    path_prefix: str = ""
    path_regex: str = ""
    auth_policy: str = "bearer"
    streaming_sse: bool = False
    allowed_methods: frozenset[str] = frozenset({"GET", "POST"})
    strip_prefix: bool = False
    priority: int = 100

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "upstream_id": self.upstream_id,
            "path_prefix": self.path_prefix,
            "path_regex": self.path_regex,
            "auth_policy": self.auth_policy,
            "streaming_sse": self.streaming_sse,
            "allowed_methods": sorted(self.allowed_methods),
            "strip_prefix": self.strip_prefix,
            "priority": self.priority,
        }


class DeclarativeRouter:
    """Config-driven router with strict schema validation and zero hardcoded apps."""

    def __init__(self, rules: list[RouteRule] | None = None) -> None:
        self._rules: list[RouteRule] = []
        self._compiled: dict[str, re.Pattern[str]] = {}
        if rules:
            self.replace_rules(rules)

    @staticmethod
    def validate_rule(rule: RouteRule) -> re.Pattern[str] | None:
        if not rule.rule_id or not isinstance(rule.rule_id, str):
            raise ValueError("rule_id must be a non-empty string")
        if not rule.upstream_id or not isinstance(rule.upstream_id, str):
            raise ValueError(f"Rule {rule.rule_id}: upstream_id must be a non-empty string")
        has_prefix = bool(rule.path_prefix)
        has_regex = bool(rule.path_regex)
        if has_prefix == has_regex:
            raise ValueError(
                f"Rule {rule.rule_id}: specify exactly one of path_prefix or path_regex"
            )
        if has_prefix and not rule.path_prefix.startswith("/"):
            raise ValueError(f"Rule {rule.rule_id}: path_prefix must start with '/'")
        compiled: re.Pattern[str] | None = None
        if has_regex:
            try:
                compiled = re.compile(rule.path_regex)
            except re.error as exc:
                raise ValueError(f"Rule {rule.rule_id}: invalid path_regex: {exc}") from exc
        if rule.auth_policy not in VALID_AUTH_POLICIES:
            raise ValueError(
                f"Rule {rule.rule_id}: invalid auth_policy {rule.auth_policy!r}; "
                f"expected one of {sorted(VALID_AUTH_POLICIES)}"
            )
        methods = frozenset(m.upper() for m in rule.allowed_methods)
        if not methods or not methods.issubset(VALID_HTTP_METHODS):
            raise ValueError(
                f"Rule {rule.rule_id}: invalid allowed_methods {sorted(methods)}"
            )
        if rule.strip_prefix and not has_prefix:
            raise ValueError(f"Rule {rule.rule_id}: strip_prefix requires path_prefix")
        return compiled

    def replace_rules(self, rules: list[RouteRule]) -> None:
        seen_ids: set[str] = set()
        compiled_map: dict[str, re.Pattern[str]] = {}
        normalized: list[RouteRule] = []
        for rule in rules:
            if rule.rule_id in seen_ids:
                raise ValueError(f"Duplicate rule_id: {rule.rule_id}")
            seen_ids.add(rule.rule_id)
            pat = self.validate_rule(rule)
            if pat is not None:
                compiled_map[rule.rule_id] = pat
            normalized.append(
                RouteRule(
                    rule_id=rule.rule_id,
                    upstream_id=rule.upstream_id,
                    path_prefix=rule.path_prefix,
                    path_regex=rule.path_regex,
                    auth_policy=rule.auth_policy,
                    streaming_sse=bool(rule.streaming_sse),
                    allowed_methods=frozenset(m.upper() for m in rule.allowed_methods),
                    strip_prefix=bool(rule.strip_prefix),
                    priority=int(rule.priority),
                )
            )
        normalized.sort(
            key=lambda r: (r.priority, -len(r.path_prefix), r.rule_id)
        )
        self._rules = normalized
        self._compiled = compiled_map

    @classmethod
    def from_config(cls, raw: dict[str, Any]) -> "DeclarativeRouter":
        if not isinstance(raw, dict):
            raise ValueError("Router config must be a dict")
        raw_rules = raw.get("routes")
        if not isinstance(raw_rules, list):
            raise ValueError("Router config must contain a 'routes' list")
        allowed_keys = {
            "rule_id",
            "upstream_id",
            "path_prefix",
            "path_regex",
            "auth_policy",
            "streaming_sse",
            "allowed_methods",
            "strip_prefix",
            "priority",
        }
        rules: list[RouteRule] = []
        for idx, item in enumerate(raw_rules):
            if not isinstance(item, dict):
                raise ValueError(f"routes[{idx}] must be an object")
            unknown = set(item.keys()) - allowed_keys
            if unknown:
                raise ValueError(f"routes[{idx}] has unknown keys: {sorted(unknown)}")
            methods_raw = item.get("allowed_methods", ["GET", "POST"])
            if not isinstance(methods_raw, list):
                raise ValueError(f"routes[{idx}].allowed_methods must be a list")
            rules.append(
                RouteRule(
                    rule_id=str(item.get("rule_id", "")),
                    upstream_id=str(item.get("upstream_id", "")),
                    path_prefix=str(item.get("path_prefix", "")),
                    path_regex=str(item.get("path_regex", "")),
                    auth_policy=str(item.get("auth_policy", "bearer")),
                    streaming_sse=bool(item.get("streaming_sse", False)),
                    allowed_methods=frozenset(str(m).upper() for m in methods_raw),
                    strip_prefix=bool(item.get("strip_prefix", False)),
                    priority=int(item.get("priority", 100)),
                )
            )
        return cls(rules)

    @property
    def rules(self) -> list[RouteRule]:
        return list(self._rules)

    def match(self, path: str, method: str) -> tuple[RouteRule | None, str | None]:
        """Match path and method.

        Returns (rule, None) on match, (None, 'method_not_allowed') if path matched
        but method is disallowed, or (None, 'not_found') if no rule matched.
        """
        m = method.upper()
        path_matched = False
        for rule in self._rules:
            matched = False
            if rule.path_prefix:
                matched = (
                    path == rule.path_prefix
                    or path.startswith(rule.path_prefix.rstrip("/") + "/")
                    or rule.path_prefix == "/"
                )
            else:
                pat = self._compiled[rule.rule_id]
                matched = pat.search(path) is not None
            if matched:
                path_matched = True
                if m in rule.allowed_methods:
                    return rule, None
        return None, ("method_not_allowed" if path_matched else "not_found")

    @staticmethod
    def resolve_upstream_path(rule: RouteRule, path: str) -> str:
        if rule.strip_prefix and rule.path_prefix:
            prefix = rule.path_prefix.rstrip("/")
            if path == prefix:
                return "/"
            if path.startswith(prefix + "/"):
                return path[len(prefix) :] or "/"
        return path


# ---------------------------------------------------------------------------
# 4. SingleInstanceLock + SequenceStore + Windows atomic write
# ---------------------------------------------------------------------------


class InstanceAlreadyRunningError(RuntimeError):
    """Raised when SingleInstanceLock is already held by another instance."""


def atomic_write_text(
    path: Path | str,
    text: str,
    *,
    encoding: str = "utf-8",
    retries: int = 10,
    base_delay_s: float = 0.02,
) -> None:
    """Atomically write text using fsync + os.replace with WinError 5/32 retry."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        last_exc: OSError | None = None
        for attempt in range(retries):
            try:
                os.replace(str(tmp_path), str(target))
                return
            except OSError as exc:
                winerr = getattr(exc, "winerror", None)
                if winerr in (5, 32) or exc.errno in (errno.EACCES, errno.EBUSY):
                    last_exc = exc
                    time.sleep(base_delay_s * (attempt + 1))
                    continue
                raise
        if last_exc is not None:
            raise last_exc
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


class SingleInstanceLock:
    """Cross-process advisory single-instance lock (msvcrt.locking on Windows)."""

    def __init__(self, lock_path: Path | str) -> None:
        self.lock_path = Path(lock_path)
        self._fd: int | None = None

    @property
    def locked(self) -> bool:
        return self._fd is not None

    def acquire(self) -> "SingleInstanceLock":
        if self._fd is not None:
            return self
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR)
        try:
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
            os.lseek(fd, 0, os.SEEK_SET)
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.lseek(fd, 0, os.SEEK_SET)
            payload = f"{os.getpid()}\n".encode("ascii")
            os.write(fd, payload)
            os.ftruncate(fd, len(payload))
            self._fd = fd
            return self
        except OSError as exc:
            os.close(fd)
            raise InstanceAlreadyRunningError(
                f"Lock already held: {self.lock_path}"
            ) from exc

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> "SingleInstanceLock":
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class SequenceStore:
    """Persisted monotonic (epoch, seq) cursor with BOM-safe read and atomic write."""

    def __init__(self, path: Path | str, *, default_epoch: int = 1) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._epoch = max(1, int(default_epoch))
        self._seq = 0
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        raw = self.path.read_text(encoding="utf-8-sig").strip()
        if not raw:
            return
        data = json.loads(raw)
        epoch = int(data["epoch"])
        seq = int(data["seq"])
        if epoch < 1 or seq < 0:
            raise ValueError(f"Invalid persisted cursor in {self.path}: {(epoch, seq)}")
        self._epoch = epoch
        self._seq = seq

    def _persist(self) -> None:
        body = json.dumps(
            {
                "epoch": self._epoch,
                "seq": self._seq,
                "updated_at": time.time(),
            },
            indent=2,
            sort_keys=True,
        )
        atomic_write_text(self.path, body + "\n", encoding="utf-8")

    def current(self) -> tuple[int, int]:
        with self._lock:
            return (self._epoch, self._seq)

    def next_seq(self) -> tuple[int, int]:
        with self._lock:
            self._seq += 1
            self._persist()
            return (self._epoch, self._seq)

    def bump_epoch(self) -> tuple[int, int]:
        with self._lock:
            self._epoch += 1
            self._seq = 0
            self._persist()
            return (self._epoch, self._seq)

    def advance_if_newer(self, epoch: int, seq: int) -> bool:
        """Accept strictly newer (epoch, seq) and persist; reject replays/regressions."""
        candidate = (int(epoch), int(seq))
        if candidate[0] < 1 or candidate[1] < 0:
            raise ValueError(f"Invalid cursor candidate: {candidate}")
        with self._lock:
            if candidate <= (self._epoch, self._seq):
                return False
            self._epoch, self._seq = candidate
            self._persist()
            return True


# ---------------------------------------------------------------------------
# 5. MonotonicEnvelope
# ---------------------------------------------------------------------------

DEFAULT_LEGACY_BEGIN = "---BEGIN-EDGEDOCK-ROUTE---"
DEFAULT_LEGACY_END = "---END-EDGEDOCK-ROUTE---"


class EnvelopeError(ValueError):
    """Raised when a route envelope fails parsing, signature, age, or monotonicity."""


@dataclass(frozen=True)
class EnvelopeData:
    epoch: int
    seq: int
    issued_at: float
    payload: dict[str, Any]
    legacy: bool = False

    @property
    def cursor(self) -> tuple[int, int]:
        return (self.epoch, self.seq)


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except Exception as exc:
        raise EnvelopeError(f"Invalid base64url encoding: {exc}") from exc


def _to_secret_bytes(secret: bytes | str) -> bytes:
    if isinstance(secret, bytes):
        if not secret:
            raise EnvelopeError("Secret must not be empty")
        return secret
    if isinstance(secret, str) and secret:
        return secret.encode("utf-8")
    raise EnvelopeError("Secret must be non-empty bytes or str")


class MonotonicEnvelope:
    """HMAC-SHA256 signed envelope (`v1.<b64url>.<hmac>`) with legacy dual-read."""

    PREFIX = "v1"

    @classmethod
    def pack(
        cls,
        payload: dict[str, Any],
        *,
        secret: bytes | str,
        epoch: int,
        seq: int,
        issued_at: float | None = None,
    ) -> str:
        key = _to_secret_bytes(secret)
        if epoch < 1 or seq < 0:
            raise EnvelopeError(f"Invalid cursor ({epoch}, {seq})")
        body = {
            "epoch": int(epoch),
            "seq": int(seq),
            "issued_at": float(time.time() if issued_at is None else issued_at),
            "payload": payload,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        encoded = _b64u_encode(canonical)
        sig = hmac.new(key, encoded.encode("ascii"), hashlib.sha256).digest()
        return f"{cls.PREFIX}.{encoded}.{_b64u_encode(sig)}"

    @classmethod
    def unpack(
        cls,
        token: str,
        *,
        secret: bytes | str,
        max_age_s: float | None = None,
        now: float | None = None,
        legacy_begin: str = DEFAULT_LEGACY_BEGIN,
        legacy_end: str = DEFAULT_LEGACY_END,
    ) -> EnvelopeData:
        key = _to_secret_bytes(secret)
        text = token.strip()
        if not text:
            raise EnvelopeError("Empty envelope")

        if text.startswith(f"{cls.PREFIX}."):
            parts = text.split(".")
            if len(parts) != 3:
                raise EnvelopeError("Malformed v1 envelope: expected 3 dot-separated parts")
            _, encoded, sig_b64 = parts
            expected_sig = _b64u_encode(
                hmac.new(key, encoded.encode("ascii"), hashlib.sha256).digest()
            )
            if not hmac.compare_digest(sig_b64, expected_sig):
                raise EnvelopeError("Invalid HMAC signature")
            raw = _b64u_decode(encoded)
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                raise EnvelopeError(f"Invalid envelope JSON: {exc}") from exc
            try:
                epoch = int(body["epoch"])
                seq = int(body["seq"])
                issued_at = float(body["issued_at"])
                payload = body["payload"]
            except (KeyError, TypeError, ValueError) as exc:
                raise EnvelopeError(f"Missing/invalid envelope fields: {exc}") from exc
            if not isinstance(payload, dict):
                raise EnvelopeError("Envelope payload must be a dict")
            if epoch < 1 or seq < 0:
                raise EnvelopeError(f"Invalid envelope cursor: {(epoch, seq)}")
            if max_age_s is not None:
                cur_now = time.time() if now is None else now
                if cur_now - issued_at > max_age_s:
                    raise EnvelopeError("Envelope expired")
            return EnvelopeData(
                epoch=epoch,
                seq=seq,
                issued_at=issued_at,
                payload=payload,
                legacy=False,
            )

        if legacy_begin in text and legacy_end in text:
            return cls._unpack_legacy(text, key=key, begin=legacy_begin, end=legacy_end)

        raise EnvelopeError("Unrecognized envelope format")

    @staticmethod
    def _unpack_legacy(
        text: str, *, key: bytes, begin: str, end: str
    ) -> EnvelopeData:
        start_idx = text.index(begin) + len(begin)
        end_idx = text.index(end, start_idx)
        inner = text[start_idx:end_idx].strip()
        try:
            data = json.loads(inner)
        except Exception as exc:
            raise EnvelopeError(f"Invalid legacy envelope JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise EnvelopeError("Legacy envelope body must be a JSON object")
        provided_sig = data.get("hmac") or data.get("sig")
        if provided_sig is not None:
            unsigned = {k: v for k, v in data.items() if k not in ("hmac", "sig")}
            canonical = json.dumps(
                unsigned, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            expected_hex = hmac.new(key, canonical, hashlib.sha256).hexdigest()
            expected_b64 = _b64u_encode(hmac.new(key, canonical, hashlib.sha256).digest())
            sig_str = str(provided_sig)
            if not (
                hmac.compare_digest(sig_str, expected_hex)
                or hmac.compare_digest(sig_str, expected_b64)
            ):
                raise EnvelopeError("Invalid legacy HMAC signature")
        epoch = int(data.get("epoch", 1))
        seq = int(data.get("seq", 0))
        issued_at = float(data.get("issued_at", data.get("ts", time.time())))
        payload = data.get("payload") if isinstance(data.get("payload"), dict) else data
        return EnvelopeData(
            epoch=epoch,
            seq=seq,
            issued_at=issued_at,
            payload=payload,
            legacy=True,
        )

    @classmethod
    def unpack_monotonic(
        cls,
        token: str,
        *,
        secret: bytes | str,
        store: SequenceStore,
        max_age_s: float | None = None,
        now: float | None = None,
    ) -> EnvelopeData:
        """Verify envelope AND enforce strict monotonic (epoch, seq) advance."""
        env = cls.unpack(token, secret=secret, max_age_s=max_age_s, now=now)
        if not store.advance_if_newer(env.epoch, env.seq):
            cur = store.current()
            raise EnvelopeError(
                f"Replay/stale envelope cursor {env.cursor} <= current {cur}"
            )
        return env


# ---------------------------------------------------------------------------
# 6. RouteReconciler (single coordinator thread + Condition + dual time-base)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReconcilerConfig:
    debounce_s: float = 0.05
    cooldown_s: float = 0.25
    backoff_base_s: float = 0.05
    backoff_max_s: float = 2.0
    in_flight_ttl_s: float = 5.0


class RouteReconciler:
    """Single coordinator thread, dual time-base reconciler.

    - Core invariant: desired_set != last_acked_set drives reconciliation.
    - time.monotonic() is used strictly for debounce, cooldown, backoff, and in_flight TTL.
    - time.time() (wall-clock) is used strictly for logs/metadata.
    - Dispatches run on an ephemeral daemon thread so the coordinator stays responsive
      and can evict hung dispatches once in_flight_ttl_s expires.
    """

    def __init__(
        self,
        dispatch_fn: Callable[[frozenset[str], dict[str, Any]], bool],
        config: ReconcilerConfig | None = None,
    ) -> None:
        self._dispatch_fn = dispatch_fn
        self._cfg = config or ReconcilerConfig()
        self._cond = threading.Condition()
        self._stop = False
        self._thread: threading.Thread | None = None

        # State (guarded by _cond)
        self._desired_set: frozenset[str] = frozenset()
        self._last_acked_set: frozenset[str] = frozenset()
        self._last_desired_change_mono: float = 0.0
        self._last_success_mono: float = -1e9
        self._next_retry_mono: float = 0.0
        self._consecutive_failures: int = 0

        # in_flight tracking (TTL-guarded via monotonic clock)
        self._in_flight: bool = False
        self._in_flight_gen: int = 0
        self._in_flight_started_mono: float = 0.0
        self._in_flight_set: frozenset[str] = frozenset()

        # Observability metrics (wall-clock strictly for metadata)
        self._dispatch_count: int = 0
        self._ack_count: int = 0
        self._failure_count: int = 0
        self._ttl_timeout_count: int = 0
        self._last_error: str = ""
        self._last_sent_wall_ts: float | None = None
        self._last_error_wall_ts: float | None = None
        self._last_meta: dict[str, Any] = {}

    def start(self) -> "RouteReconciler":
        with self._cond:
            if self._thread is not None and self._thread.is_alive():
                return self
            self._stop = False
            self._thread = threading.Thread(
                target=self._run, name="v4-route-reconciler", daemon=True
            )
            self._thread.start()
        return self

    def stop(self, timeout_s: float = 5.0) -> None:
        with self._cond:
            self._stop = True
            self._cond.notify_all()
            thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout_s)

    def submit(
        self,
        urls: set[str] | frozenset[str] | list[str],
        *,
        meta: dict[str, Any] | None = None,
    ) -> None:
        new_set = frozenset(str(u) for u in urls if u)
        now_mono = time.monotonic()
        with self._cond:
            if new_set != self._desired_set:
                self._desired_set = new_set
                self._last_desired_change_mono = now_mono
            if meta is not None:
                self._last_meta = dict(meta)
            self._cond.notify_all()

    def force_reconcile(self, *, meta: dict[str, Any] | None = None) -> None:
        """Reset last_acked_set so the current desired_set is re-dispatched once."""
        now_mono = time.monotonic()
        with self._cond:
            self._last_acked_set = frozenset()
            self._last_desired_change_mono = now_mono
            if meta is not None:
                self._last_meta = dict(meta)
            self._cond.notify_all()

    def snapshot(self) -> dict[str, Any]:
        with self._cond:
            return {
                "desired_count": len(self._desired_set),
                "desired_urls": sorted(self._desired_set),
                "last_acked_urls": sorted(self._last_acked_set),
                "in_sync": self._desired_set == self._last_acked_set,
                "in_flight": self._in_flight,
                "consecutive_failures": self._consecutive_failures,
                "dispatch_count": self._dispatch_count,
                "ack_count": self._ack_count,
                "failure_count": self._failure_count,
                "ttl_timeout_count": self._ttl_timeout_count,
                "last_error": self._last_error,
                "last_sent_wall_ts": self._last_sent_wall_ts,
                "last_error_wall_ts": self._last_error_wall_ts,
            }

    def _backoff_delay_locked(self) -> float:
        return min(
            self._cfg.backoff_max_s,
            self._cfg.backoff_base_s * (2 ** max(0, self._consecutive_failures - 1)),
        )

    def _launch_dispatch(
        self, dispatch_gen: int, target_set: frozenset[str], meta_copy: dict[str, Any]
    ) -> None:
        def _worker() -> None:
            ok = False
            err_msg = ""
            try:
                ok = bool(self._dispatch_fn(target_set, meta_copy))
                if not ok:
                    err_msg = "dispatch_returned_false"
            except Exception as exc:  # noqa: BLE001
                ok = False
                err_msg = f"{type(exc).__name__}: {exc}"

            done_mono = time.monotonic()
            done_wall = time.time()
            with self._cond:
                if self._stop or dispatch_gen != self._in_flight_gen:
                    # Stale completion after stop or TTL eviction; discard safely.
                    return
                self._in_flight = False
                if ok:
                    self._last_acked_set = target_set
                    self._last_success_mono = done_mono
                    self._next_retry_mono = 0.0
                    self._consecutive_failures = 0
                    self._ack_count += 1
                    self._last_sent_wall_ts = done_wall
                    self._last_error = ""
                else:
                    self._consecutive_failures += 1
                    self._failure_count += 1
                    self._last_error = err_msg
                    self._last_error_wall_ts = done_wall
                    self._next_retry_mono = done_mono + self._backoff_delay_locked()
                self._cond.notify_all()

        t = threading.Thread(
            target=_worker,
            name=f"v4-reconciler-dispatch-{dispatch_gen}",
            daemon=True,
        )
        t.start()

    def _run(self) -> None:
        while True:
            launch_args: tuple[int, frozenset[str], dict[str, Any]] | None = None
            with self._cond:
                if self._stop:
                    return

                now_mono = time.monotonic()

                if self._in_flight:
                    elapsed = now_mono - self._in_flight_started_mono
                    if elapsed >= self._cfg.in_flight_ttl_s:
                        self._in_flight = False
                        self._in_flight_gen += 1
                        self._ttl_timeout_count += 1
                        self._consecutive_failures += 1
                        self._failure_count += 1
                        self._last_error = f"in_flight_ttl_exceeded({elapsed:.2f}s)"
                        self._last_error_wall_ts = time.time()
                        self._next_retry_mono = now_mono + self._backoff_delay_locked()
                    else:
                        remaining = self._cfg.in_flight_ttl_s - elapsed
                        self._cond.wait(timeout=max(0.005, remaining))
                        continue

                if self._desired_set == self._last_acked_set:
                    self._cond.wait(timeout=0.5)
                    continue

                debounce_due = self._last_desired_change_mono + self._cfg.debounce_s
                cooldown_due = self._last_success_mono + self._cfg.cooldown_s
                retry_due = self._next_retry_mono
                ready_mono = max(debounce_due, cooldown_due, retry_due)

                if now_mono < ready_mono:
                    self._cond.wait(timeout=max(0.005, ready_mono - now_mono))
                    continue

                target_set = self._desired_set
                self._in_flight = True
                self._in_flight_gen += 1
                dispatch_gen = self._in_flight_gen
                self._in_flight_started_mono = now_mono
                self._in_flight_set = target_set
                self._dispatch_count += 1
                launch_args = (dispatch_gen, target_set, dict(self._last_meta))

            if launch_args is not None:
                self._launch_dispatch(*launch_args)
