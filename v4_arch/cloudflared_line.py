"""Standalone `cloudflared` independent channel line for EdgeLite v4.

Design invariants:
- Zero imports from sibling lines (`ngrok_line`, `ssh_backup`) or legacy EdgeDock.
- Owns both free Quick Tunnel (`trycloudflare.com`) and optional Named Tunnel.
- Single-source-of-truth timing constants (no hidden clamp ceilings).
- Monotonic exponential backoff with jitter + HTTP `429` circuit breaker.
- Atomic secret-free telemetry persisted to `<state_dir>/state/cloudflared_telemetry.json`.
"""

from __future__ import annotations

import json
import random
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .carriers import atomic_write_text

LINE_NAME = "cloudflared"

QUICK_URL_RE = re.compile(
    r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com\b",
    re.IGNORECASE,
)
RATE_LIMIT_RE = re.compile(
    r"(?:status\s*429|too many requests|rate\s*limit|provisioning failed)",
    re.IGNORECASE,
)

# Single-source-of-truth timing defaults
DEFAULT_BACKOFF_BASE_S = 2.0
DEFAULT_BACKOFF_MAX_S = 60.0
DEFAULT_BACKOFF_JITTER = 0.2
DEFAULT_COOLDOWN_S = 300.0


class CloudflaredLineError(RuntimeError):
    """Raised when the cloudflared line cannot start or violates config policy."""


def find_cloudflared_binary() -> str | None:
    """Locate `cloudflared` executable without spawning a shell."""
    found = shutil.which("cloudflared")
    if found:
        return found
    for candidate in (
        Path(r"C:\Program Files (x86)\cloudflared\cloudflared.exe"),
        Path(r"C:\Program Files\cloudflared\cloudflared.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def parse_quick_tunnel_url(line: str) -> str | None:
    """Extract a `https://*.trycloudflare.com` URL from cloudflared output."""
    m = QUICK_URL_RE.search(line or "")
    return m.group(0).rstrip("/") if m else None


def is_rate_limit_line(line: str) -> bool:
    """Detect HTTP 429 / provisioning rate-limit signals in cloudflared logs."""
    return bool(RATE_LIMIT_RE.search(line or ""))


def compute_backoff_delay(
    attempt: int,
    *,
    base_s: float = DEFAULT_BACKOFF_BASE_S,
    max_s: float = DEFAULT_BACKOFF_MAX_S,
    jitter: float = DEFAULT_BACKOFF_JITTER,
    rng: Callable[[], float] | None = None,
) -> float:
    """Compute monotonic exponential backoff with bounded symmetric jitter."""
    exp = min(max(0.0, float(max_s)), max(0.0, float(base_s)) * (2 ** max(0, int(attempt))))
    r = (rng or random.random)()
    factor = 1.0 + max(0.0, float(jitter)) * (2.0 * r - 1.0)
    return max(0.0, round(exp * factor, 3))


@dataclass
class CloudflaredConfig:
    mode: str = "quick"  # "quick" | "named"
    named_tunnel_token: str | None = None
    named_public_url: str | None = None
    protocol: str = "http2"
    backoff_base_s: float = DEFAULT_BACKOFF_BASE_S
    backoff_max_s: float = DEFAULT_BACKOFF_MAX_S
    backoff_jitter: float = DEFAULT_BACKOFF_JITTER
    cooldown_s: float = DEFAULT_COOLDOWN_S


class CloudflaredTelemetry:
    """Secret-free atomic counters (`state/cloudflared_telemetry.json`)."""

    _DEFAULT_COUNTERS = {
        "starts": 0,
        "stops": 0,
        "exits": 0,
        "rate_limit_trips": 0,
        "urls_discovered": 0,
    }

    def __init__(self, state_dir: Path | str) -> None:
        self.path = Path(state_dir) / "state" / "cloudflared_telemetry.json"
        self._lock = threading.Lock()
        self._data: dict[str, Any] = {
            **self._DEFAULT_COUNTERS,
            "last_mode": "quick",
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
        last_mode: str | None = None,
        last_public_url: str | None = None,
        last_error_code: str | None = None,
        ready_verified: bool | None = None,
    ) -> None:
        with self._lock:
            if last_mode is not None:
                self._data["last_mode"] = last_mode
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


class CloudflaredLine:
    """Thin contract line manager (`start`, `stop`, `status`)."""

    name = LINE_NAME

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int,
        config: CloudflaredConfig | None = None,
        popen_fn: Callable[..., Any] | None = None,
        binary_path: str | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or CloudflaredConfig()
        self.telemetry = CloudflaredTelemetry(self.state_dir)
        self._popen_fn = popen_fn or subprocess.Popen
        self._binary_override = binary_path
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._proc: Any = None
        self._reader_thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._public_url: str | None = None
        self._last_error: str = ""
        self._cooldown_until: float = 0.0
        self._failures: int = 0
        self._ready_verified: bool = False

    def _resolve_binary(self) -> str:
        exe = self._binary_override or find_cloudflared_binary()
        if not exe:
            self._last_error = "cloudflared_binary_not_found"
            self.telemetry.set_meta(last_mode=self.config.mode, last_error_code=self._last_error)
            raise CloudflaredLineError("cloudflared_binary_not_found")
        return exe

    def _build_argv_and_env(self, exe: str) -> tuple[list[str], dict[str, str] | None]:
        mode = (self.config.mode or "quick").strip().lower()
        if mode == "named":
            tok = (self.config.named_tunnel_token or "").strip()
            if not tok:
                self._last_error = "named_tunnel_token_missing"
                self.telemetry.set_meta(last_mode=mode, last_error_code=self._last_error)
                raise CloudflaredLineError("named_tunnel_token_missing")
            # Pass TUNNEL_TOKEN strictly via env, never in argv
            import os

            env = dict(os.environ)
            env["TUNNEL_TOKEN"] = tok
            return [exe, "tunnel", "--no-autoupdate", "run"], env
        if mode != "quick":
            err = f"unsupported_mode:{mode}"
            self._last_error = err
            self.telemetry.set_meta(last_mode=mode, last_error_code=err)
            raise CloudflaredLineError(err)
        return [
            exe,
            "tunnel",
            "--no-autoupdate",
            "--protocol",
            self.config.protocol or "http2",
            "--url",
            f"http://127.0.0.1:{self.local_port}",
        ], None

    def start(self) -> dict[str, Any]:
        now = self._clock()
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self.status()
            if now < self._cooldown_until:
                rem = int(self._cooldown_until - now) + 1
                err = f"rate_limit_cooldown:{rem}s"
                self._last_error = err
                self.telemetry.set_meta(last_mode=self.config.mode, last_error_code=err)
                raise CloudflaredLineError(err)

        exe = self._resolve_binary()
        argv, env = self._build_argv_and_env(exe)

        with self._lock:
            self._stopping.clear()
            self._last_error = ""
            self._public_url = (
                self.config.named_public_url.rstrip("/")
                if self.config.mode == "named" and self.config.named_public_url
                else None
            )
            try:
                proc = self._popen_fn(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    env=env,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
            except Exception as exc:
                self._failures += 1
                self._last_error = type(exc).__name__
                self.telemetry.set_meta(last_mode=self.config.mode, last_error_code=self._last_error)
                raise

            self._proc = proc
            self._ready_verified = False
            self.telemetry.inc("starts")
            self.telemetry.set_meta(last_mode=self.config.mode, last_error_code="", ready_verified=False)
            self._reader_thread = threading.Thread(
                target=self._watch_output,
                args=(proc,),
                name="cloudflared-line-watch",
                daemon=True,
            )
            self._reader_thread.start()
            return {"started": True, "line": self.name, "mode": self.config.mode}

    def _watch_output(self, proc: Any) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            for line in stream:
                if self._stopping.is_set():
                    break
                if is_rate_limit_line(line):
                    with self._lock:
                        self._cooldown_until = self._clock() + max(0.0, float(self.config.cooldown_s))
                        self._last_error = "http_429_rate_limited"
                    self.telemetry.inc("rate_limit_trips")
                    self.telemetry.set_meta(last_error_code="http_429_rate_limited")
                    continue
                url = parse_quick_tunnel_url(line)
                if url:
                    with self._lock:
                        self._public_url = url
                        self._failures = 0
                    self.telemetry.inc("urls_discovered")
                    self.telemetry.set_meta(last_public_url=url)
        rc: int | None = None
        try:
            rc = proc.wait(timeout=1.0)
        except Exception:
            try:
                rc = proc.poll()
            except Exception:
                rc = None
        with self._lock:
            self._ready_verified = False
            if not self._stopping.is_set():
                self.telemetry.inc("exits")
                if rc not in (None, 0):
                    self._failures += 1
                    err_code = f"exit_code:{rc}"
                    if self._last_error != "http_429_rate_limited":
                        self._last_error = err_code
                    self.telemetry.set_meta(last_error_code=self._last_error, ready_verified=False)
                else:
                    self.telemetry.set_meta(ready_verified=False)
            else:
                self.telemetry.set_meta(ready_verified=False)
            self._proc = None
            if self.config.mode == "quick":
                self._public_url = None

    def set_ready_verified(self, verified: bool) -> None:
        with self._lock:
            self._ready_verified = bool(verified)
        self.telemetry.set_meta(ready_verified=bool(verified))

    def stop(self, timeout_s: float = 3.0) -> None:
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
        self.telemetry.inc("stops")
        self.telemetry.set_meta(ready_verified=False)

    def status(self) -> dict[str, Any]:
        now = self._clock()
        with self._lock:
            running = self._proc is not None and self._proc.poll() is None
            cooldown_rem = max(0, int(self._cooldown_until - now)) if now < self._cooldown_until else 0
            public_url = self._public_url if running else None
            ready_verified = bool(self._ready_verified and running and public_url)
            last_error = self._last_error
            failures = self._failures
        return {
            "line": self.name,
            "mode": self.config.mode,
            "running": running,
            "ready_verified": ready_verified,
            "public_url": public_url,
            "binary_present": (self._binary_override is not None) or (find_cloudflared_binary() is not None),
            "cooldown_remaining_s": cooldown_rem,
            "next_backoff_s": compute_backoff_delay(
                failures,
                base_s=self.config.backoff_base_s,
                max_s=self.config.backoff_max_s,
                jitter=self.config.backoff_jitter,
            ),
            "last_error": last_error,
            "telemetry": self.telemetry.snapshot(),
        }
