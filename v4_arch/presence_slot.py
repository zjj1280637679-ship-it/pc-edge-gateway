"""Minimal, open-ended Presence Slot contract for EdgeLite v4.

Design intent ("原语占位但不闭合"):
- Keep the interface tiny, declarative, and zero-external-dependency.
- Future native shells (Rust/Go/Tauri tray, Windows service shell, macOS menu bar)
  implement the same `PresenceAdapter` contract without rewriting the gateway.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class PresenceAdapter(Protocol):
    """Contract for optional OS desktop presence indicators (tray icon, dock badge, etc.)."""

    kind: str
    capabilities: tuple[str, ...]

    def describe(self) -> dict[str, Any]:
        """Return a read-only JSON-serializable summary for `/status`."""


class NoopPresence:
    """Default zero-dependency fallback when no desktop presence helper is attached."""

    kind: str = "none"
    capabilities: tuple[str, ...] = ()

    def describe(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "active": False,
            "capabilities": list(self.capabilities),
            "replaceable_by": ["winforms_notify_icon", "tauri_tray", "rust_tray", "go_systray"],
        }


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return int(exit_code.value) == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class TrayPresence:
    """Lightweight descriptor for the built-in Windows WinForms NotifyIcon helper."""

    kind: str = "winforms_notify_icon"
    capabilities: tuple[str, ...] = ("status_dot", "tooltip", "double_click_open", "context_menu")

    def __init__(self, pid_file: Path | None = None) -> None:
        self.pid_file = Path(pid_file) if pid_file is not None else None

    def _read_active_pid(self) -> int | None:
        if self.pid_file is None or not self.pid_file.exists():
            return None
        try:
            raw = self.pid_file.read_text(encoding="utf-8-sig").strip()
            pid = int(raw)
        except (OSError, ValueError):
            return None
        return pid if _pid_is_alive(pid) else None

    def describe(self) -> dict[str, Any]:
        pid = self._read_active_pid()
        return {
            "kind": self.kind if pid is not None else "none",
            "configured_kind": self.kind,
            "active": pid is not None,
            "pid": pid,
            "capabilities": list(self.capabilities) if pid is not None else [],
            "replaceable_by": ["tauri_tray", "rust_tray", "go_systray", "native_shell"],
        }


def build_presence_adapter(state_dir: Path | None = None) -> PresenceAdapter:
    """Return a `TrayPresence` bound to `<state_dir>/tray.pid`, or `NoopPresence`."""
    if state_dir is not None:
        pid_file = Path(state_dir) / "tray.pid"
        if pid_file.exists():
            return TrayPresence(pid_file=pid_file)
        return TrayPresence(pid_file=pid_file)
    return NoopPresence()
