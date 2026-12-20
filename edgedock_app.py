"""EdgeDock Desktop Application Host (Windows System Tray + Edge/Chrome App-Mode Console).

Provides a true standalone Windows desktop software experience for D:\\pc-edge-gateway:
- Single-instance mutex (double-clicking shortcut while already running focuses/opens the console window)
- Auto-generates crisp multi-resolution edgedock.ico via Pillow
- Supervises gateway_daemon.py + any auto_start=true pluggable sub-modules from modules.json
- Pure 64-bit safe Win32 Shell_NotifyIconW system tray (zero extra pip dependencies)
- Launches lightweight frameless App-Mode desktop window via Edge/Chrome (--app=http://127.0.0.1:18080/_console)
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import threading
import time
import webbrowser
from ctypes import wintypes
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import module_manager  # noqa: E402
import plane_manager  # noqa: E402

APP_MUTEX_NAME = "Local\\EdgeDock_DesktopApp_v1"
ICON_PATH = BASE_DIR / "edgedock.ico"
CONSOLE_PROFILE_DIR = BASE_DIR / ".console_profile"
CREATE_NO_WINDOW = 0x08000000

# Win32 constants
WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_GETICON = 0x007F
WM_SETICON = 0x0080
ICON_SMALL = 0
ICON_BIG = 1
WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x00000010
LR_DEFAULTSIZE = 0x00000040

MF_STRING = 0x00000000
MF_CHECKED = 0x00000008
MF_SEPARATOR = 0x00000800
TPM_RIGHTBUTTON = 0x0002

IDM_OPEN = 1001
IDM_RESTART_CF = 1002
IDM_AUTOSTART = 1003
IDM_EXIT_TRAY = 1004
IDM_QUIT_ALL = 1005


ICON_PNG_256 = BASE_DIR / "edgedock_256.png"
ICON_PNG_64 = BASE_DIR / "edgedock_64.png"


def ensure_icon(*, force: bool = False) -> Path:
    if not force and ICON_PATH.is_file() and ICON_PNG_256.is_file() and ICON_PNG_64.is_file():
        return ICON_PATH
    try:
        from PIL import Image, ImageDraw, ImageFilter  # type: ignore

        # 4x supersampled 1024x1024 canvas for razor-sharp antialiased edges at every Windows DPI (16px..256px)
        S = 1024
        img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)

        # Soft warm paper drop shadow
        sh = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        sd = ImageDraw.Draw(sh)
        sd.rounded_rectangle((44, 148, 980, 908), radius=108, fill=(82, 42, 14, 72))
        sh = sh.filter(ImageFilter.GaussianBlur(radius=24))
        img = Image.alpha_composite(img, sh)
        d = ImageDraw.Draw(img)

        # Full-bleed warm cream stationery envelope (minimal outer margin -> large, crisp on taskbar)
        d.rounded_rectangle((36, 112, 988, 888), radius=104, fill=(252, 247, 236, 255), outline=(176, 68, 18, 255), width=42)
        # Subtle inner warm cream tint for lower fold depth
        d.polygon([(78, 846), (512, 496), (946, 846)], fill=(244, 234, 214, 255))
        # Diagonal fold creases
        d.line([(82, 838), (410, 540)], fill=(198, 154, 110, 235), width=26)
        d.line([(942, 838), (614, 540)], fill=(198, 154, 110, 235), width=26)
        # Top envelope flap (bold persimmon-orange stroke)
        d.polygon([(68, 156), (512, 544), (956, 156)], fill=(255, 251, 243, 255))
        d.line([(72, 162), (512, 546), (952, 162)], fill=(214, 90, 30, 255), width=44, joint="curve")

        # Persimmon-orange wax seal medallion (high contrast at 16px/32px/48px)
        d.ellipse((340, 384, 684, 728), fill=(214, 90, 30, 255), outline=(146, 46, 8, 255), width=24)
        # Crisp cream inner seal ring + warm highlight arc
        d.ellipse((404, 448, 620, 664), outline=(255, 245, 228, 245), width=18)
        d.ellipse((468, 512, 556, 600), fill=(255, 245, 228, 245))

        png_256 = img.resize((256, 256), Image.Resampling.LANCZOS)
        png_64 = img.resize((64, 64), Image.Resampling.LANCZOS)
        png_256.save(ICON_PNG_256, format="PNG", optimize=True)
        png_64.save(ICON_PNG_64, format="PNG", optimize=True)

        # Build crisp multi-resolution ICO from supersampled LANCZOS frames
        ico_sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
        frames = [img.resize(sz, Image.Resampling.LANCZOS) for sz in ico_sizes]
        frames[-1].save(ICON_PATH, format="ICO", append_images=frames[:-1])
    except Exception:
        pass
    return ICON_PATH


def _console_listen_url() -> str:
    return str(plane_manager.load_plane_endpoints()["console_url"])


def _find_app_browser() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    return None


def open_console_window() -> None:
    # Ensure isolated UI plane (:18081) is awake before opening window
    plane_manager.start_console_plane(wait_s=8.0)
    url = f"{_console_listen_url()}/_console"
    browser = _find_app_browser()
    if browser:
        CONSOLE_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        subprocess.Popen(
            [
                browser,
                f"--app={url}",
                "--window-size=1140,780",
                f"--user-data-dir={CONSOLE_PROFILE_DIR}",
                "--no-first-run",
                "--no-default-browser-check",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        threading.Thread(target=_burst_stamp_console_icons, daemon=True).start()
    else:
        webbrowser.open(url)


def ensure_services_running() -> dict[str, Any]:
    """Start missing parallel planes independently (failure in one plane NEVER blocks peers)."""
    return plane_manager.ensure_boot_planes(start_tunnels=True, start_modules=True)


# ---------------------------------------------------------------------------
# 64-bit safe Win32 System Tray (Shell_NotifyIconW)
# ---------------------------------------------------------------------------

if os.name == "nt":
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HICON),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
        ]

    _kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    _kernel32.CreateMutexW.restype = wintypes.HANDLE
    _kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    _user32.RegisterClassW.restype = wintypes.ATOM
    _user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    _user32.CreateWindowExW.restype = wintypes.HWND
    _user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.DefWindowProcW.restype = LRESULT
    _user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
    _user32.LoadImageW.restype = wintypes.HANDLE
    _user32.CreatePopupMenu.argtypes = []
    _user32.CreatePopupMenu.restype = wintypes.HMENU
    _user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.WPARAM, wintypes.LPCWSTR]
    _user32.AppendMenuW.restype = wintypes.BOOL
    _user32.DestroyMenu.argtypes = [wintypes.HMENU]
    _user32.DestroyMenu.restype = wintypes.BOOL
    _user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    _user32.GetCursorPos.restype = wintypes.BOOL
    _user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    _user32.SetForegroundWindow.restype = wintypes.BOOL
    _user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.LPVOID]
    _user32.TrackPopupMenu.restype = wintypes.BOOL
    _user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.PostMessageW.restype = wintypes.BOOL
    _user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.SendMessageW.restype = ctypes.c_void_p
    _user32.IsWindowVisible.argtypes = [wintypes.HWND]
    _user32.IsWindowVisible.restype = wintypes.BOOL
    _user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _user32.GetWindowTextW.restype = ctypes.c_int
    _user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _user32.GetClassNameW.restype = ctypes.c_int
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    _user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    _user32.EnumWindows.restype = wintypes.BOOL
    _user32.PostQuitMessage.argtypes = [ctypes.c_int]
    _user32.PostQuitMessage.restype = None
    _user32.DestroyWindow.argtypes = [wintypes.HWND]
    _user32.DestroyWindow.restype = wintypes.BOOL
    _user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    _user32.GetMessageW.restype = wintypes.BOOL
    _user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.TranslateMessage.restype = wintypes.BOOL
    _user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.DispatchMessageW.restype = LRESULT
    _shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    _shell32.Shell_NotifyIconW.restype = wintypes.BOOL

    try:
        # Declare Per-Monitor DPI Awareness V2 so taskbar/tray icons load at native physical pixels
        _user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        _user32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL
        _user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        pass

    _HICON_BIG_CACHE: int = 0
    _HICON_SMALL_CACHE: int = 0
    _ICON_STOP_EVENT = threading.Event()


def _get_hidpi_window_icons() -> tuple[int, int]:
    """Load and cache crisp 256x256 (taskbar/Alt-Tab) and 64x64 (titlebar) HICONs from edgedock.ico."""
    global _HICON_BIG_CACHE, _HICON_SMALL_CACHE
    if os.name != "nt":
        return 0, 0
    ensure_icon()
    if not _HICON_BIG_CACHE:
        _HICON_BIG_CACHE = int(_user32.LoadImageW(None, str(ICON_PATH), IMAGE_ICON, 256, 256, LR_LOADFROMFILE) or 0)
    if not _HICON_SMALL_CACHE:
        _HICON_SMALL_CACHE = int(_user32.LoadImageW(None, str(ICON_PATH), IMAGE_ICON, 64, 64, LR_LOADFROMFILE) or 0)
    return _HICON_BIG_CACHE, _HICON_SMALL_CACHE


def stamp_console_window_icons() -> int:
    """Replace Chromium's 16px-upscaled blurry taskbar icon on EdgeDock App windows with crisp 256x256 HICON."""
    if os.name != "nt":
        return 0
    hbig, hsmall = _get_hidpi_window_icons()
    if not hbig:
        return 0
    stamped = 0
    title_buf = ctypes.create_unicode_buffer(256)
    cls_buf = ctypes.create_unicode_buffer(128)

    def _cb(hwnd: int, _lp: int) -> bool:
        nonlocal stamped
        if not _user32.IsWindowVisible(hwnd):
            return True
        if _user32.GetWindowTextW(hwnd, title_buf, 256) <= 0:
            return True
        if "EdgeDock" not in title_buf.value:
            return True
        _user32.GetClassNameW(hwnd, cls_buf, 128)
        if not cls_buf.value.startswith("Chrome_WidgetWin"):
            return True
        cur_big = int(_user32.SendMessageW(hwnd, WM_GETICON, ICON_BIG, 0) or 0)
        cur_small = int(_user32.SendMessageW(hwnd, WM_GETICON, ICON_SMALL, 0) or 0)
        if cur_big != hbig:
            _user32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, hbig)
            stamped += 1
        if hsmall and cur_small != hsmall:
            _user32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, hsmall)
        return True

    try:
        _user32.EnumWindows(WNDENUMPROC(_cb), 0)
    except Exception:
        pass
    return stamped


def _burst_stamp_console_icons() -> None:
    """Re-apply crisp 256x256 icon right after Edge --app finishes loading and overriding its favicon."""
    for delay in (0.4, 0.8, 1.2, 1.8, 2.5):
        if _ICON_STOP_EVENT.wait(delay):
            return
        stamp_console_window_icons()


def _icon_guard_loop() -> None:
    """Keep EdgeDock taskbar icon crisp even after user presses F5 (when Chromium resets WM_SETICON)."""
    stamp_console_window_icons()
    while not _ICON_STOP_EVENT.wait(2.5):
        stamp_console_window_icons()


def run_tray_loop(*, open_on_start: bool = True) -> None:
    ensure_icon()
    hinst = _kernel32.GetModuleHandleW(None)
    cls_name = "EdgeDockTrayWindowClass"
    nid_box: list[NOTIFYICONDATAW] = []

    def _show_menu(hwnd: int) -> None:
        menu = _user32.CreatePopupMenu()
        auto_on = bool(module_manager.get_autostart().get("enabled"))
        _user32.AppendMenuW(menu, MF_STRING, IDM_OPEN, "打开 EdgeDock 控制台 (:18081)")
        _user32.AppendMenuW(menu, MF_STRING, IDM_RESTART_CF, "换新 Cloudflare 隧道")
        _user32.AppendMenuW(menu, MF_STRING | (MF_CHECKED if auto_on else 0), IDM_AUTOSTART, "随 Windows 登录托盘自启")
        _user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        _user32.AppendMenuW(menu, MF_STRING, IDM_EXIT_TRAY, "仅退出托盘图标（后台平面继续运行）")
        _user32.AppendMenuW(menu, MF_STRING, IDM_QUIT_ALL, "安全停止全部本地平面")
        pt = wintypes.POINT()
        _user32.GetCursorPos(ctypes.byref(pt))
        _user32.SetForegroundWindow(hwnd)
        _user32.TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, None)
        _user32.PostMessageW(hwnd, 0, 0, 0)
        _user32.DestroyMenu(menu)

    def _wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        if msg == WM_TRAYICON:
            ev = lparam & 0xFFFF
            if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                threading.Thread(target=open_console_window, daemon=True).start()
            elif ev == WM_RBUTTONUP:
                _show_menu(hwnd)
            return 0
        if msg == WM_COMMAND:
            cmd = wparam & 0xFFFF
            if cmd == IDM_OPEN:
                threading.Thread(target=open_console_window, daemon=True).start()
            elif cmd == IDM_RESTART_CF:
                threading.Thread(target=module_manager.trigger_tunnel_restart, args=("cf_quick",), daemon=True).start()
            elif cmd == IDM_AUTOSTART:
                cur = bool(module_manager.get_autostart().get("enabled"))
                threading.Thread(target=module_manager.set_autostart, args=(not cur,), daemon=True).start()
            elif cmd == IDM_EXIT_TRAY:
                # Decoupled shell exit: removes tray icon ONLY, leaves all backend planes untouched!
                if nid_box:
                    _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid_box[0]))
                _user32.DestroyWindow(hwnd)
                _user32.PostQuitMessage(0)
            elif cmd == IDM_QUIT_ALL:
                if nid_box:
                    _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid_box[0]))
                plane_manager.stop_all_planes(stop_modules=True)
                _user32.DestroyWindow(hwnd)
                _user32.PostQuitMessage(0)
            return 0
        if msg == WM_DESTROY:
            if nid_box:
                _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid_box[0]))
            _user32.PostQuitMessage(0)
            return 0
        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    wndproc_cb = WNDPROC(_wnd_proc)
    wc = WNDCLASSW()
    wc.lpfnWndProc = wndproc_cb
    wc.hInstance = hinst
    wc.lpszClassName = cls_name
    _user32.RegisterClassW(ctypes.byref(wc))

    hwnd = _user32.CreateWindowExW(0, cls_name, "EdgeDock", 0, 0, 0, 0, 0, None, None, hinst, None)
    hicon = _user32.LoadImageW(None, str(ICON_PATH), IMAGE_ICON, 64, 64, LR_LOADFROMFILE)
    if not hicon:
        hicon = _user32.LoadImageW(None, str(ICON_PATH), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)

    nid = NOTIFYICONDATAW()
    nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
    nid.hWnd = hwnd
    nid.uID = 1
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
    nid.uCallbackMessage = WM_TRAYICON
    nid.hIcon = hicon
    nid.szTip = "EdgeDock · 边缘穿透台"
    nid_box.append(nid)
    _shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))

    _ICON_STOP_EVENT.clear()
    threading.Thread(target=_icon_guard_loop, daemon=True).start()

    if open_on_start:
        threading.Thread(target=open_console_window, daemon=True).start()

    msg = wintypes.MSG()
    while _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        _user32.TranslateMessage(ctypes.byref(msg))
        _user32.DispatchMessageW(ctypes.byref(msg))
    _ICON_STOP_EVENT.set()


def main() -> None:
    ap = argparse.ArgumentParser(description="EdgeDock Standalone Desktop App")
    ap.add_argument("--tray-only", action="store_true", help="Start minimized in system tray without popping open the console window")
    ap.add_argument("--open-only", action="store_true", help="Only open the desktop console window")
    ap.add_argument("--generate-icon", action="store_true", help="Generate edgedock.ico and exit")
    args = ap.parse_args()

    if args.generate_icon:
        print(str(ensure_icon(force=True)))
        return
    if args.open_only:
        open_console_window()
        return

    mutex = _kernel32.CreateMutexW(None, False, APP_MUTEX_NAME)
    if ctypes.get_last_error() == 183:  # Already running -> just pop open the console window!
        if not args.tray_only:
            open_console_window()
        return

    try:
        ensure_services_running()
        run_tray_loop(open_on_start=(not args.tray_only))
    finally:
        if mutex:
            _kernel32.CloseHandle(mutex)


if __name__ == "__main__":
    main()
