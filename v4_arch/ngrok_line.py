"""Standalone optional `ngrok` independent channel line for EdgeLite v4.

Design invariants:
- Zero imports from sibling lines (`cloudflared_line`, `ssh_backup`) or legacy EdgeDock.
- Uses an isolated local inspection port (never legacy `:4040`).
- Normalizes wildcard bind hosts (`0.0.0.0`, `::`) to `127.0.0.1` for local probes.
- Atomic secret-free telemetry persisted to `<state_dir>/state/ngrok_telemetry.json`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .carriers import atomic_write_text

LINE_NAME = "ngrok"
FORBIDDEN_LEGACY_WEB_PORTS = frozenset({4040})
_NGROK_URL_RE = re.compile(r"https://[a-z0-9._-]+\.ngrok(?:-free)?\.(?:app|dev|io)\b", re.IGNORECASE)


class NgrokLineError(RuntimeError):
    """Raised when the ngrok line cannot start or violates isolation invariants."""


def normalize_probe_url(url: str) -> str:
    """Convert wildcard bind hosts (`0.0.0.0`, `::`) to `127.0.0.1` for local client probes."""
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


def find_ngrok_binary() -> str | None:
    """Locate `ngrok` executable without spawning a shell."""
    found = shutil.which("ngrok")
    if found:
        return found
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        winget_dir = Path(local_app) / "Microsoft" / "WinGet" / "Packages"
        if winget_dir.is_dir():
            for match in winget_dir.glob("Ngrok.Ngrok*/ngrok.exe"):
                if match.is_file():
                    return str(match)
    return None


def pick_isolated_web_port(preferred: int = 0) -> int:
    """Pick a loopback inspection port guaranteed not to collide with legacy `:4040`."""
    if preferred and int(preferred) in FORBIDDEN_LEGACY_WEB_PORTS:
        raise NgrokLineError("web_port_4040_reserved_for_legacy")
    if preferred and int(preferred) > 0:
        return int(preferred)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
        if port in FORBIDDEN_LEGACY_WEB_PORTS:
            return pick_isolated_web_port(0)
        return port


def parse_ngrok_url(line: str) -> str | None:
    """Extract an HTTPS ngrok URL from stdout/stderr log output."""
    m = _NGROK_URL_RE.search(line or "")
    return m.group(0).rstrip("/") if m else None


@dataclass
class NgrokConfig:
    static_url: str | None = None
    web_port: int = 0  # 0 = auto ephemeral port (never 4040)
    authtoken_env: str = "NGROK_AUTHTOKEN"  # read from env only, never argv/logs


class NgrokTelemetry:
    """Secret-free atomic counters (`state/ngrok_telemetry.json`)."""

    _DEFAULT_COUNTERS = {
        "starts": 0,
        "stops": 0,
        "exits": 0,
        "urls_discovered": 0,
    }

    def __init__(self, state_dir: Path | str) -> None:
        self.path = Path(state_dir) / "state" / "ngrok_telemetry.json"
        self._lock = threading.Lock()
        self._data: dict[str, Any] = {
            **self._DEFAULT_COUNTERS,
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
        last_web_port: int | None = None,
        last_public_url: str | None = None,
        last_error_code: str | None = None,
        ready_verified: bool | None = None,
    ) -> None:
        with self._lock:
            if last_web_port is not None:
                self._data["last_web_port"] = int(last_web_port)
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


class NgrokLine:
    """Thin contract line manager (`start`, `stop`, `status`)."""

    name = LINE_NAME

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int,
        config: NgrokConfig | None = None,
        popen_fn: Callable[..., Any] | None = None,
        binary_path: str | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or NgrokConfig()
        self.telemetry = NgrokTelemetry(self.state_dir)
        self._popen_fn = popen_fn or subprocess.Popen
        self._binary_override = binary_path
        self._lock = threading.Lock()
        self._proc: Any = None
        self._reader_thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._web_port: int | None = None
        self._public_url: str | None = None
        self._last_error: str = ""
        self._ready_verified: bool = False

    def _resolve_binary(self) -> str:
        exe = self._binary_override or find_ngrok_binary()
        if not exe:
            self._last_error = "ngrok_binary_not_found"
            self.telemetry.set_meta(last_error_code=self._last_error)
            raise NgrokLineError("ngrok_binary_not_found")
        return exe

    def build_argv(self, exe: str, web_port: int = 0) -> list[str]:
        if web_port in FORBIDDEN_LEGACY_WEB_PORTS:
            self._last_error = "web_port_4040_reserved_for_legacy"
            self.telemetry.set_meta(last_error_code=self._last_error)
            raise NgrokLineError("web_port_4040_reserved_for_legacy")
        argv = [
            exe,
            "http",
            "--inspect=false",
            "--log=stdout",
            "--log-format=logfmt",
            f"127.0.0.1:{self.local_port}",
        ]
        if self.config.static_url:
            argv.insert(2, f"--url={self.config.static_url}")
        return argv

    def start(self) -> dict[str, Any]:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self.status()
        exe = self._resolve_binary()
        argv = self.build_argv(exe)

        with self._lock:
            self._stopping.clear()
            self._web_port = None
            self._public_url = self.config.static_url.rstrip("/") if self.config.static_url else None
            self._last_error = ""
            self._ready_verified = False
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
                self._last_error = type(exc).__name__
                self.telemetry.set_meta(last_error_code=self._last_error, ready_verified=False)
                raise

            self._proc = proc
            self.telemetry.inc("starts")
            self.telemetry.set_meta(last_error_code="", ready_verified=False)
            self._reader_thread = threading.Thread(
                target=self._watch_output,
                args=(proc,),
                name="ngrok-line-watch",
                daemon=True,
            )
            self._reader_thread.start()
            return {"started": True, "line": self.name, "inspect_enabled": False}

    def set_ready_verified(self, verified: bool) -> None:
        with self._lock:
            self._ready_verified = bool(verified)
        self.telemetry.set_meta(ready_verified=bool(verified))

    def _watch_output(self, proc: Any) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            for line in stream:
                if self._stopping.is_set():
                    break
                url = parse_ngrok_url(line)
                if url:
                    with self._lock:
                        self._public_url = url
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
                    self._last_error = f"exit_code:{rc}"
                    self.telemetry.set_meta(last_error_code=self._last_error, ready_verified=False)
                else:
                    self.telemetry.set_meta(ready_verified=False)
            else:
                self.telemetry.set_meta(ready_verified=False)
            self._proc = None
            if not self.config.static_url:
                self._public_url = None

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
        with self._lock:
            running = self._proc is not None and self._proc.poll() is None
            public_url = self._public_url if running else None
            ready_verified = bool(self._ready_verified and running and public_url)
            last_error = self._last_error
        return {
            "line": self.name,
            "running": running,
            "ready_verified": ready_verified,
            "public_url": public_url,
            "inspect_enabled": False,
            "binary_present": (self._binary_override is not None) or (find_ngrok_binary() is not None),
            "last_error": last_error,
            "telemetry": self.telemetry.snapshot(),
        }
