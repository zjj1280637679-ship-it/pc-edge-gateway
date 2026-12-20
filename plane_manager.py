"""Independent Plane Lifecycle Manager for EdgeDock (D:\\pc-edge-gateway).

Architecture: 5 parallel, fault-isolated planes with zero parent-kill-child cascades:
  1. gateway  (gateway_server.py,  127.0.0.1:18080) - Pure public data-plane reverse proxy (hot-reloads routes.json)
  2. tunnels  (tunnel_coordinator.py)               - Independent ngrok + cloudflared + Worker KV heartbeat plane
  3. console  (console_server.py,  127.0.0.1:18081) - Physically isolated loopback-only UI & control API plane
  4. modules  (modules.json compute units, e.g. :18765 PC Bridge, :8130 Guild) - Independent compute units
  5. shell    (edgedock_app.py)                     - Thin Windows tray/window shell (exiting shell NEVER kills planes)

All spawned plane processes use CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP so crashing or
restarting any single plane (or the desktop shell) NEVER forces a serial restart of peer planes.
"""

from __future__ import annotations

import concurrent.futures
import ctypes
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from ctypes import wintypes
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
ROUTES_PATH = BASE_DIR / "routes.json"
STATE_DIR = BASE_DIR / "state"
TUNNELS_STATE_PATH = STATE_DIR / "tunnels.json"
GATEWAY_SERVER_PY = BASE_DIR / "gateway_server.py"
TUNNEL_COORDINATOR_PY = BASE_DIR / "tunnel_coordinator.py"
CONSOLE_SERVER_PY = BASE_DIR / "console_server.py"

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200
INDEPENDENT_CREATION_FLAGS = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP

DEFAULT_GATEWAY_HOST = "127.0.0.1"
DEFAULT_GATEWAY_PORT = 18080
DEFAULT_CONSOLE_HOST = "127.0.0.1"
DEFAULT_CONSOLE_PORT = 18081

_K32 = ctypes.WinDLL("kernel32", use_last_error=True)
_K32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_K32.OpenProcess.restype = wintypes.HANDLE
_K32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_K32.GetExitCodeProcess.restype = wintypes.BOOL
_K32.CloseHandle.argtypes = [wintypes.HANDLE]
_K32.CloseHandle.restype = wintypes.BOOL


def is_pid_alive(pid: int | None) -> bool:
    if not pid or int(pid) <= 0:
        return False
    h = _K32.OpenProcess(0x1000, False, int(pid))
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        return bool(_K32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259
    finally:
        _K32.CloseHandle(h)


def kill_tree(pid: int | None) -> None:
    if pid and int(pid) != os.getpid() and is_pid_alive(pid):
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(int(pid))],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )


def resolve_python_exe() -> str:
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe" and (exe.parent / "python.exe").exists():
        return str(exe.parent / "python.exe")
    return str(exe)


def load_plane_endpoints(routes_path: Path | None = None) -> dict[str, Any]:
    rp = routes_path or ROUTES_PATH
    gw_host = DEFAULT_GATEWAY_HOST
    gw_port = DEFAULT_GATEWAY_PORT
    con_host = DEFAULT_CONSOLE_HOST
    con_port = DEFAULT_CONSOLE_PORT
    public_url = ""
    if rp.exists():
        try:
            raw = json.loads(rp.read_text(encoding="utf-8-sig"))
            gw_host = str(raw.get("listen_host") or DEFAULT_GATEWAY_HOST)
            gw_port = int(raw.get("listen_port") or DEFAULT_GATEWAY_PORT)
            con_host = str(raw.get("console_host") or DEFAULT_CONSOLE_HOST)
            con_port = int(raw.get("console_port") or DEFAULT_CONSOLE_PORT)
            public_url = str(raw.get("public_url") or "").strip().rstrip("/")
        except Exception:
            pass
    return {
        "gateway_host": gw_host,
        "gateway_port": gw_port,
        "gateway_url": f"http://{gw_host}:{gw_port}",
        "console_host": con_host,
        "console_port": con_port,
        "console_url": f"http://{con_host}:{con_port}",
        "public_url": public_url,
    }


def find_pid_on_port(port: int) -> int | None:
    if not port or int(port) <= 0:
        return None
    try:
        import psutil  # type: ignore

        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port == int(port) and conn.pid:
                return int(conn.pid)
    except Exception:
        pass
    return None


def spawn_independent(
    cmd: list[str],
    cwd: str | Path = BASE_DIR,
    env: dict[str, str] | None = None,
) -> subprocess.Popen[Any]:
    """Spawn a process in its own hidden Windows process group (decoupled lifecycle, no cascade kill)."""
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=INDEPENDENT_CREATION_FLAGS,
        startupinfo=si,
        close_fds=True,
    )


def normalize_probe_url(url: str) -> str:
    """Convert wildcard bind hosts (`0.0.0.0`, `::`, `[::]`) to loopback `127.0.0.1` for client probes.

    Preserves scheme, port, path, query, and fragment; leaves non-wildcard/remote hosts untouched.
    """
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


def _probe_http_json(url: str, timeout_s: float = 2.0) -> tuple[bool, int, dict[str, Any]]:
    probe_url = normalize_probe_url(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(probe_url, headers={"Accept": "application/json", "User-Agent": "edgedock-plane-probe/1.0"})
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            txt = resp.read().decode("utf-8", errors="replace")
            data = json.loads(txt) if txt.strip() else {}
            return True, resp.status, (data if isinstance(data, dict) else {})
    except Exception as exc:
        return False, 0, {"error": f"{type(exc).__name__}: {exc}"}


def wait_http_ready(url: str, timeout_s: float = 15.0) -> bool:
    deadline = time.monotonic() + max(0.5, timeout_s)
    while time.monotonic() < deadline:
        ok, code, _ = _probe_http_json(url, timeout_s=1.2)
        if ok and code == 200:
            return True
        time.sleep(0.25)
    return False


def read_tunnels_state() -> dict[str, Any]:
    """Read independent tunnel coordinator state with lazy per-PID liveness verification."""
    ep = load_plane_endpoints()
    if not TUNNELS_STATE_PATH.exists():
        # Legacy fallback: check old runtime.json if tunnels.json has not been written yet
        legacy = BASE_DIR / "runtime.json"
        if not legacy.exists():
            return {
                "status": "offline",
                "coordinator_pid": None,
                "coordinator_alive": False,
                "public_url": ep["public_url"],
                "tunnel_provider": "none",
                "tunnel_pid": None,
                "tunnel_alive": False,
                "extra_tunnels": [],
            }
        try:
            rt = json.loads(legacy.read_text(encoding="utf-8-sig"))
        except Exception:
            return {
                "status": "offline",
                "coordinator_pid": None,
                "coordinator_alive": False,
                "public_url": ep["public_url"],
                "tunnel_provider": "none",
                "tunnel_pid": None,
                "tunnel_alive": False,
                "extra_tunnels": [],
            }
        cpid = rt.get("pid")
        calive = is_pid_alive(cpid)
        tpid = rt.get("tunnel_pid")
        talive = is_pid_alive(tpid)
        extras = []
        for et in rt.get("extra_tunnels") or []:
            if isinstance(et, dict):
                ealive = is_pid_alive(et.get("pid"))
                extras.append({**et, "alive": ealive, "registered_ok": bool(et.get("registered_ok")) and ealive})
        return {
            "status": "online" if calive else ("degraded" if (talive or any(e.get("alive") for e in extras)) else "offline"),
            "coordinator_pid": cpid if calive else None,
            "coordinator_alive": calive,
            "public_url": str(rt.get("public_url") or ep["public_url"]),
            "tunnel_provider": str(rt.get("tunnel_provider") or "none") if talive else "none",
            "tunnel_pid": tpid if talive else None,
            "tunnel_alive": talive,
            "extra_tunnels": extras,
            "stale_detected": not calive and rt.get("status") in ("online", "starting"),
        }

    try:
        raw = json.loads(TUNNELS_STATE_PATH.read_text(encoding="utf-8-sig"))
    except Exception:
        return {
            "status": "offline",
            "coordinator_pid": None,
            "coordinator_alive": False,
            "public_url": ep["public_url"],
            "tunnel_provider": "none",
            "tunnel_pid": None,
            "tunnel_alive": False,
            "extra_tunnels": [],
        }

    cpid = raw.get("coordinator_pid")
    calive = is_pid_alive(cpid)
    tpid = raw.get("tunnel_pid")
    talive = is_pid_alive(tpid)
    extras: list[dict[str, Any]] = []
    for et in raw.get("extra_tunnels") or []:
        if isinstance(et, dict):
            ealive = is_pid_alive(et.get("pid"))
            extras.append({**et, "alive": ealive, "registered_ok": bool(et.get("registered_ok")) and ealive})

    if calive:
        st = str(raw.get("status") or "online")
    elif talive or any(e.get("alive") for e in extras):
        st = "degraded"
    else:
        st = "offline"

    return {
        "status": st,
        "coordinator_pid": cpid if calive else None,
        "coordinator_alive": calive,
        "public_url": str(raw.get("public_url") or ep["public_url"]),
        "tunnel_provider": str(raw.get("tunnel_provider") or "none") if (talive or calive) else "none",
        "tunnel_pid": tpid if talive else None,
        "tunnel_alive": talive,
        "extra_tunnels": extras,
        "updated_at": raw.get("updated_at"),
        "stale_detected": (not calive) and raw.get("status") in ("online", "starting"),
    }


def _wait_pid_and_port_gone(pid: int | None, port: int | None = None, *, timeout_s: float = 4.5) -> bool:
    """Bounded monotonic wait until process exits AND listening port is actually released (never blind sleep)."""
    deadline = time.monotonic() + max(0.5, timeout_s)
    while time.monotonic() < deadline:
        pid_gone = (not pid) or (not is_pid_alive(pid))
        port_gone = (not port) or (find_pid_on_port(int(port)) is None)
        if pid_gone and port_gone:
            return True
        time.sleep(0.15)
    pid_gone = (not pid) or (not is_pid_alive(pid))
    port_gone = (not port) or (find_pid_on_port(int(port)) is None)
    return pid_gone and port_gone


def _count_expected_tunnels() -> tuple[bool, int]:
    """Return (primary_expected, total_expected_tunnels) from routes.json."""
    if not ROUTES_PATH.exists():
        return False, 0
    try:
        raw = json.loads(ROUTES_PATH.read_text(encoding="utf-8-sig"))
    except Exception:
        return False, 0
    tcfg = raw.get("tunnel") or {}
    pri_expected = str(tcfg.get("provider") or "none").strip().lower() not in ("", "none")
    extras_expected = sum(
        1
        for et in (raw.get("extra_tunnels") or [])
        if isinstance(et, dict) and et.get("enabled", True) and str(et.get("provider") or "none").strip().lower() not in ("", "none")
    )
    return pri_expected, (1 if pri_expected else 0) + extras_expected


def probe_gateway_plane() -> dict[str, Any]:
    ep = load_plane_endpoints()
    port = ep["gateway_port"]
    pid = find_pid_on_port(port)
    online = False
    state = "offline"
    probe_error = ""
    health: dict[str, Any] = {}
    if pid is not None:
        ok, code, payload = _probe_http_json(f"{ep['gateway_url']}/_gateway/health?shallow=1", timeout_s=2.0)
        if ok and code == 200 and payload.get("ok"):
            online = True
            state = "online"
            health = payload
        else:
            state = "degraded"
            probe_error = str(payload.get("error") or f"HTTP {code}")[:120]
    return {
        "id": "gateway",
        "name": "本地转发服务",
        "role": "把公网请求转给本机功能（可独立重启）",
        "port": port,
        "listen_url": ep["gateway_url"],
        "pid": pid,
        "process_alive": pid is not None,
        "online": online,
        "state": state,
        "probe_error": probe_error,
        "health": health,
    }


def probe_tunnels_plane() -> dict[str, Any]:
    ts = read_tunnels_state()
    cpid = ts.get("coordinator_pid")
    calive = bool(ts.get("coordinator_alive"))
    talive = bool(ts.get("tunnel_alive"))
    extras = list(ts.get("extra_tunnels") or [])
    pri_expected, expected_total = _count_expected_tunnels()

    active_count = (1 if (pri_expected and talive) else 0) + sum(
        1 for e in extras if (bool(e.get("alive")) and bool(e.get("registered_ok"))) or bool(e.get("relay_fallback_ok"))
    )
    if not calive:
        state = "degraded" if active_count > 0 else "offline"
    elif expected_total == 0 or active_count >= expected_total:
        state = "online"
    elif active_count > 0:
        state = "partial"
    else:
        state = "degraded"

    return {
        "id": "tunnels",
        "name": "公网通道服务",
        "role": "看护固定入口与永久入口连接（可独立重启）",
        "port": None,
        "pid": cpid,
        "process_alive": calive,
        "online": state == "online",
        "state": state,
        "active_tunnels": active_count,
        "expected_tunnels": expected_total,
        "tunnel_alive": talive,
        "tunnel_pid": ts.get("tunnel_pid"),
        "tunnel_provider": ts.get("tunnel_provider"),
        "public_url": ts.get("public_url"),
        "extra_tunnels": extras,
    }


def probe_console_plane() -> dict[str, Any]:
    ep = load_plane_endpoints()
    port = ep["console_port"]
    pid = find_pid_on_port(port)
    online = False
    state = "offline"
    probe_error = ""
    if pid is not None:
        ok, code, payload = _probe_http_json(f"{ep['console_url']}/_console/health", timeout_s=1.5)
        if ok and code == 200 and payload.get("ok"):
            online = True
            state = "online"
        else:
            state = "degraded"
            probe_error = str(payload.get("error") or f"HTTP {code}")[:120]
    return {
        "id": "console",
        "name": "本机控制台界面",
        "role": "仅本机可访问的操作窗口（重启不断公网）",
        "port": port,
        "listen_url": ep["console_url"],
        "pid": pid,
        "process_alive": pid is not None,
        "online": online,
        "state": state,
        "probe_error": probe_error,
    }


def list_core_planes() -> list[dict[str, Any]]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        f_gw = pool.submit(probe_gateway_plane)
        f_tn = pool.submit(probe_tunnels_plane)
        f_ui = pool.submit(probe_console_plane)
        return [f_gw.result(), f_tn.result(), f_ui.result()]


def start_gateway_plane(*, wait_s: float = 12.0) -> dict[str, Any]:
    ep = load_plane_endpoints()
    existing = find_pid_on_port(ep["gateway_port"])
    if existing:
        return {"ok": True, "plane": "gateway", "already_running": True, "pid": existing}
    env = os.environ.copy()
    env["EDGE_GATEWAY_ROUTES"] = str(ROUTES_PATH)
    proc = spawn_independent([resolve_python_exe(), str(GATEWAY_SERVER_PY)], cwd=BASE_DIR, env=env)
    ready = wait_http_ready(f"{ep['gateway_url']}/_gateway/health", timeout_s=wait_s) if wait_s > 0 else True
    return {"ok": ready, "plane": "gateway", "started": True, "pid": proc.pid, "ready": ready}


def stop_gateway_plane() -> dict[str, Any]:
    ep = load_plane_endpoints()
    port = ep["gateway_port"]
    pid = find_pid_on_port(port)
    if not pid:
        return {"ok": True, "plane": "gateway", "already_stopped": True}
    kill_tree(pid)
    gone = _wait_pid_and_port_gone(pid, port, timeout_s=4.5)
    return {"ok": gone, "plane": "gateway", "stopped_pid": pid, "port_released": gone}


def start_tunnels_plane(*, wait_s: float = 4.0) -> dict[str, Any]:
    ts = read_tunnels_state()
    if ts.get("coordinator_alive"):
        return {"ok": True, "plane": "tunnels", "already_running": True, "pid": ts.get("coordinator_pid")}
    env = os.environ.copy()
    env["EDGE_GATEWAY_ROUTES"] = str(ROUTES_PATH)
    proc = spawn_independent([resolve_python_exe(), str(TUNNEL_COORDINATOR_PY)], cwd=BASE_DIR, env=env)
    if wait_s > 0:
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            if read_tunnels_state().get("coordinator_alive"):
                break
            time.sleep(0.25)
    return {"ok": True, "plane": "tunnels", "started": True, "pid": proc.pid}


def stop_tunnels_plane() -> dict[str, Any]:
    ts = read_tunnels_state()
    cpid = ts.get("coordinator_pid")
    # Signal graceful stop first so tunnel_coordinator runs DELETE /_register cleanly
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    stop_sig = STATE_DIR / ".stop_tunnels"
    if cpid and is_pid_alive(cpid):
        try:
            stop_sig.write_text("stop\n", encoding="utf-8")
        except Exception:
            pass
        deadline = time.monotonic() + 4.5
        while time.monotonic() < deadline and is_pid_alive(cpid):
            time.sleep(0.2)
    stop_sig.unlink(missing_ok=True)
    # Clean up any leftover coordinator or tunnel child PIDs
    for et in ts.get("extra_tunnels") or []:
        if isinstance(et, dict):
            kill_tree(et.get("pid"))
    kill_tree(ts.get("tunnel_pid"))
    kill_tree(cpid)
    try:
        TUNNELS_STATE_PATH.write_text(
            json.dumps(
                {
                    "status": "offline",
                    "coordinator_pid": None,
                    "tunnel_pid": None,
                    "tunnel_provider": "none",
                    "extra_tunnels": [],
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    except Exception:
        pass
    return {"ok": True, "plane": "tunnels", "stopped_pid": cpid}


def start_console_plane(*, wait_s: float = 10.0) -> dict[str, Any]:
    ep = load_plane_endpoints()
    existing = find_pid_on_port(ep["console_port"])
    if existing:
        return {"ok": True, "plane": "console", "already_running": True, "pid": existing}
    env = os.environ.copy()
    env["EDGE_GATEWAY_ROUTES"] = str(ROUTES_PATH)
    proc = spawn_independent([resolve_python_exe(), str(CONSOLE_SERVER_PY)], cwd=BASE_DIR, env=env)
    ready = wait_http_ready(f"{ep['console_url']}/_console/health", timeout_s=wait_s) if wait_s > 0 else True
    return {"ok": ready, "plane": "console", "started": True, "pid": proc.pid, "ready": ready}


def stop_console_plane() -> dict[str, Any]:
    ep = load_plane_endpoints()
    port = ep["console_port"]
    pid = find_pid_on_port(port)
    if not pid:
        return {"ok": True, "plane": "console", "already_stopped": True}
    if pid == os.getpid():
        return {"ok": True, "plane": "console", "self_stop_scheduled": True, "pid": pid}
    kill_tree(pid)
    gone = _wait_pid_and_port_gone(pid, port, timeout_s=4.5)
    return {"ok": gone, "plane": "console", "stopped_pid": pid, "port_released": gone}


def restart_console_self_async() -> dict[str, Any]:
    """Detach a helper that kills current console PID, waits until port is actually free (monotonic <=4s), then starts fresh."""
    cur_pid = os.getpid()
    ep = load_plane_endpoints()
    cport = int(ep["console_port"])
    py = resolve_python_exe()
    helper = (
        "import socket, subprocess, time; "
        "time.sleep(0.35); "
        f"subprocess.run(['taskkill','/F','/T','/PID','{cur_pid}'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags={CREATE_NO_WINDOW}); "
        "dl = time.monotonic() + 4.0; "
        "while time.monotonic() < dl: "
        "  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); "
        "  busy = (s.connect_ex(('127.0.0.1', " + str(cport) + ")) == 0); "
        "  s.close(); "
        "  if not busy: break; "
        "  time.sleep(0.15); "
        f"subprocess.Popen([{py!r}, {str(CONSOLE_SERVER_PY)!r}], cwd={str(BASE_DIR)!r}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags={INDEPENDENT_CREATION_FLAGS}, close_fds=True)"
    )
    spawn_independent([py, "-c", helper], cwd=BASE_DIR)
    return {"ok": True, "plane": "console", "restarting": True, "old_pid": cur_pid}


def run_plane_action(plane_id: str, action: str) -> dict[str, Any]:
    pid = str(plane_id or "").strip().lower()
    act = str(action or "").strip().lower()
    if pid == "gateway":
        if act == "start":
            return start_gateway_plane()
        if act == "stop":
            return stop_gateway_plane()
        if act == "restart":
            st = stop_gateway_plane()
            if not st.get("ok"):
                return {"ok": False, "plane": "gateway", "error": "port_release_timeout"}
            return start_gateway_plane()
    elif pid == "tunnels":
        if act == "start":
            return start_tunnels_plane()
        if act == "stop":
            return stop_tunnels_plane()
        if act == "restart":
            stop_tunnels_plane()
            return start_tunnels_plane()
    elif pid == "console":
        if act == "start":
            return start_console_plane()
        if act == "stop":
            return stop_console_plane()
        if act == "restart":
            ep = load_plane_endpoints()
            cur = find_pid_on_port(ep["console_port"])
            if cur == os.getpid():
                return restart_console_self_async()
            st = stop_console_plane()
            if not st.get("ok"):
                return {"ok": False, "plane": "console", "error": "port_release_timeout"}
            return start_console_plane()
    return {"ok": False, "error": f"Unsupported plane/action: {plane_id}/{action}"}


def ensure_boot_planes(*, start_tunnels: bool = True, start_modules: bool = True) -> dict[str, Any]:
    """Start all missing core planes in parallel; failure in one plane NEVER blocks peers."""
    import module_manager

    results: dict[str, Any] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs: dict[str, concurrent.futures.Future[Any]] = {
            "console": pool.submit(start_console_plane, wait_s=10.0),
            "gateway": pool.submit(start_gateway_plane, wait_s=10.0),
        }
        if start_tunnels:
            futs["tunnels"] = pool.submit(start_tunnels_plane, wait_s=3.0)
        if start_modules:
            for mod in module_manager.load_modules_config():
                if mod.get("enabled", True) and mod.get("auto_start", False):
                    mid = str(mod["id"])
                    futs[f"module:{mid}"] = pool.submit(module_manager.start_module, mid)

        for key, fut in futs.items():
            try:
                results[key] = fut.result(timeout=15.0)
            except Exception as exc:
                results[key] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return results


def stop_all_planes(*, stop_modules: bool = True) -> dict[str, Any]:
    """Explicit nuclear stop of all local EdgeDock planes (only invoked when user explicitly chooses Stop All)."""
    import module_manager

    out: dict[str, Any] = {}
    if stop_modules:
        for mod in module_manager.load_modules_config():
            mid = str(mod.get("id") or "")
            if mid:
                try:
                    out[f"module:{mid}"] = module_manager.stop_module(mid)
                except Exception as exc:
                    out[f"module:{mid}"] = {"ok": False, "error": str(exc)}
    out["tunnels"] = stop_tunnels_plane()
    out["gateway"] = stop_gateway_plane()
    out["console"] = stop_console_plane()
    return out
