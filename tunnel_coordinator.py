"""Standalone Tunnel & Discovery Coordinator Plane (D:\\pc-edge-gateway\\tunnel_coordinator.py).

Strict fault-domain isolation:
- Supervises ONLY public tunnels (primary ngrok + extra_tunnels such as cloudflared + Worker KV heartbeat).
- NEVER spawns, monitors, or kills gateway_server.py (:18080), console_server.py (:18081), or compute modules.
- Hot-reads routes.json token_hashes on every registration and heartbeat so employee additions never require restart.
- Writes atomic state/tunnels.json (+ legacy runtime.json mirror) and exits cleanly on state/.stop_tunnels or SIGTERM.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import gateway_daemon  # noqa: E402
import plane_manager  # noqa: E402
import route_notifier  # noqa: E402

TUNNEL_MUTEX_NAME = "Local\\EdgeDock_TunnelCoordinator_v1"
STATE_DIR = BASE_DIR / "state"
FRP_RUNTIME_DIR = BASE_DIR / ".runtime_frp"
TUNNELS_STATE_PATH = STATE_DIR / "tunnels.json"
STOP_SIGNAL_PATH = STATE_DIR / ".stop_tunnels"
_HOST_OR_IP_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")

_K32 = ctypes.WinDLL("kernel32", use_last_error=True)
_K32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
_K32.CreateMutexW.restype = wintypes.HANDLE
_K32.CloseHandle.argtypes = [wintypes.HANDLE]
_K32.CloseHandle.restype = wintypes.BOOL


def _write_tunnels_state(data: dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    tmp = TUNNELS_STATE_PATH.with_name(f".tunnels.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, TUNNELS_STATE_PATH)

    # Mirror compatibility view into runtime.json (never authoritative over live plane probes)
    ep = plane_manager.load_plane_endpoints()
    gw_pid = plane_manager.find_pid_on_port(ep["gateway_port"])
    gateway_daemon.write_runtime(
        {
            "status": "online" if data.get("status") == "online" else "offline",
            "pid": data.get("coordinator_pid"),
            "server_pid": gw_pid,
            "tunnel_pid": data.get("tunnel_pid"),
            "listen_url": ep["gateway_url"],
            "public_url": data.get("public_url") or ep["public_url"],
            "tunnel_provider": data.get("tunnel_provider") or "none",
            "extra_tunnels": data.get("extra_tunnels") or [],
            "custom_tunnels": data.get("custom_tunnels") or [],
        }
    )


def _safe_custom_id(entry_id: str) -> str:
    return "".join(ch for ch in str(entry_id or "") if ch.isalnum() or ch in ("_", "-"))[:48]


def _toml_escape(val: str) -> str:
    return str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


def _find_cloudflared_bin() -> str:
    try:
        p = gateway_daemon.find_cloudflared()
        if p:
            return str(p)
    except Exception:
        pass
    return shutil.which("cloudflared") or ""


def _find_frpc_bin() -> str:
    found = shutil.which("frpc")
    if found:
        return found
    for cand in (BASE_DIR / "frpc.exe", BASE_DIR / "bin" / "frpc.exe", BASE_DIR / "frpc"):
        if cand.is_file():
            return str(cand)
    return ""


def build_cf_named_launch_spec(entry: dict[str, Any], cf_bin: str) -> tuple[list[str], dict[str, str]]:
    """Build secure launch spec for Cloudflare Named Tunnel: token is passed ONLY via TUNNEL_TOKEN env var."""
    tcfg = entry.get("tunnel_config") if isinstance(entry.get("tunnel_config"), dict) else {}
    token = str(tcfg.get("cf_tunnel_token") or "").strip()
    if not token or any(ord(c) < 32 or ord(c) == 127 for c in token):
        raise ValueError("Missing or invalid Cloudflare Tunnel Token")
    cmd = [cf_bin, "tunnel", "--no-autoupdate", "run"]
    env = dict(os.environ)
    env["TUNNEL_TOKEN"] = token
    return cmd, env


def build_frpc_toml(entry: dict[str, Any], local_port: int) -> str:
    """Validate FRP settings and build a minimal frpc TOML pointing to 127.0.0.1:<local_port>."""
    tcfg = entry.get("tunnel_config") if isinstance(entry.get("tunnel_config"), dict) else {}
    addr = str(tcfg.get("frp_server_addr") or "").strip()
    if not addr or not _HOST_OR_IP_RE.fullmatch(addr) or ".." in addr:
        raise ValueError("Invalid frp_server_addr")
    try:
        sport = int(tcfg.get("frp_server_port") or 7000)
    except Exception as exc:
        raise ValueError("Invalid frp_server_port") from exc
    if not (1 <= sport <= 65535):
        raise ValueError("frp_server_port out of range 1..65535")

    safe_id = _safe_custom_id(str(entry.get("id") or "custom")) or "custom"
    ftok = str(tcfg.get("frp_token") or "").strip()
    sub = str(tcfg.get("frp_subdomain") or "").strip()
    cdom = str(tcfg.get("frp_custom_domain") or "").strip()
    try:
        rport = int(tcfg.get("frp_remote_port") or 0)
    except Exception:
        rport = 0
    if rport and not (1 <= rport <= 65535):
        raise ValueError("frp_remote_port out of range 1..65535")

    lines = [
        f'serverAddr = "{_toml_escape(addr)}"',
        f"serverPort = {sport}",
    ]
    if ftok:
        lines.append('auth.method = "token"')
        lines.append(f'auth.token = "{_toml_escape(ftok)}"')
    lines.append("")
    lines.append("[[proxies]]")
    lines.append(f'name = "edgedock-{safe_id}"')
    if rport > 0 and not cdom and not sub:
        lines.append('type = "tcp"')
        lines.append('localIP = "127.0.0.1"')
        lines.append(f"localPort = {int(local_port)}")
        lines.append(f"remotePort = {rport}")
    else:
        lines.append('type = "http"')
        lines.append('localIP = "127.0.0.1"')
        lines.append(f"localPort = {int(local_port)}")
        if cdom:
            lines.append(f'customDomains = ["{_toml_escape(cdom)}"]')
        if sub:
            lines.append(f'subdomain = "{_toml_escape(sub)}"')
    return "\n".join(lines) + "\n"


def _spawn_hidden_with_env(cmd: list[str], cwd: str, env: dict[str, str] | None = None) -> subprocess.Popen[Any]:
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=gateway_daemon.CREATE_NO_WINDOW,
        startupinfo=si,
        close_fds=True,
    )


class CustomTunnelSupervisor:
    """Supervises managed Tier-4 custom_ingress tunnels (cf_named & frp) with zero secret leaks."""

    def __init__(self, routes_path: Path, local_port: int, *, frp_dir: Path | None = None) -> None:
        self.routes_path = routes_path
        self.local_port = int(local_port)
        self.frp_dir = frp_dir or FRP_RUNTIME_DIR
        self._procs: dict[str, subprocess.Popen[Any]] = {}
        self._sigs: dict[str, str] = {}
        self._modes: dict[str, str] = {}
        self._errors: dict[str, str] = {}
        self._backoff: dict[str, float] = {}
        self._next_try: dict[str, float] = {}
        self._started_at: dict[str, float] = {}
        self._last_entries: list[dict[str, Any]] = []

    def _toml_path(self, cid: str) -> Path:
        return self.frp_dir / f"frpc_{_safe_custom_id(cid)}.toml"

    def _entry_sig(self, entry: dict[str, Any]) -> str:
        raw = json.dumps(
            {
                "mode": entry.get("mode") or "external_proxy",
                "enabled": bool(entry.get("enabled", True)),
                "tunnel_config": entry.get("tunnel_config") or {},
                "local_port": self.local_port,
            },
            sort_keys=True,
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _stop_one(self, cid: str) -> None:
        proc = self._procs.pop(cid, None)
        if proc is not None:
            try:
                gateway_daemon.kill_tree(proc.pid)
            except Exception:
                pass
        self._sigs.pop(cid, None)
        self._modes.pop(cid, None)
        self._backoff.pop(cid, None)
        self._next_try.pop(cid, None)
        self._started_at.pop(cid, None)
        try:
            self._toml_path(cid).unlink(missing_ok=True)
        except Exception:
            pass

    def _start_one(self, entry: dict[str, Any], now: float) -> bool:
        cid = str(entry.get("id") or "").strip()
        mode = str(entry.get("mode") or "external_proxy").strip().lower()
        tcfg = entry.get("tunnel_config") if isinstance(entry.get("tunnel_config"), dict) else {}
        if mode == "cf_named":
            cf_bin = _find_cloudflared_bin()
            if not cf_bin:
                self._errors[cid] = "cloudflared 未安装"
                return False
            if not str(tcfg.get("cf_tunnel_token") or "").strip():
                self._errors[cid] = "缺少 Cloudflare Tunnel Token"
                return False
            try:
                cmd, env = build_cf_named_launch_spec(entry, cf_bin)
                proc = _spawn_hidden_with_env(cmd, str(BASE_DIR), env=env)
            except Exception as exc:
                self._errors[cid] = f"启动 cf_named 失败: {type(exc).__name__}"
                return False
        elif mode == "frp":
            frpc_bin = _find_frpc_bin()
            if not frpc_bin:
                self._errors[cid] = "frpc 未安装"
                return False
            if not str(tcfg.get("frp_server_addr") or "").strip():
                self._errors[cid] = "缺少 FRP 服务端地址"
                return False
            try:
                toml_txt = build_frpc_toml(entry, self.local_port)
                self.frp_dir.mkdir(parents=True, exist_ok=True)
                tpath = self._toml_path(cid)
                tmp = tpath.with_name(f".{tpath.name}.{os.getpid()}.tmp")
                tmp.write_text(toml_txt, encoding="utf-8")
                os.replace(tmp, tpath)
                proc = _spawn_hidden_with_env([frpc_bin, "-c", str(tpath)], str(BASE_DIR))
            except Exception as exc:
                self._errors[cid] = f"启动 frpc 失败: {type(exc).__name__}"
                return False
        else:
            return False

        self._procs[cid] = proc
        self._sigs[cid] = self._entry_sig(entry)
        self._modes[cid] = mode
        self._errors[cid] = ""
        self._started_at[cid] = now
        bo = self._backoff.get(cid, 5.0)
        self._next_try[cid] = now + bo
        self._backoff[cid] = min(bo * 2.0, 60.0)
        return True

    def sync(self) -> bool:
        """Hot-sync custom_ingress from routes.json; returns True if process state changed."""
        changed = False
        now = time.monotonic()
        try:
            cfg = json.loads(self.routes_path.read_text(encoding="utf-8-sig"))
        except Exception:
            cfg = {}
        raw_list = [x for x in (cfg.get("custom_ingress") or []) if isinstance(x, dict) and x.get("id")]
        self._last_entries = raw_list

        desired: dict[str, dict[str, Any]] = {}
        for item in raw_list:
            cid = str(item.get("id") or "").strip()
            mode = str(item.get("mode") or "external_proxy").strip().lower()
            if bool(item.get("enabled", True)) and mode in ("cf_named", "frp"):
                desired[cid] = item

        # Stop & clean up removed, disabled, or external_proxy entries
        for cid in list(self._procs.keys()):
            if cid not in desired:
                self._stop_one(cid)
                self._errors.pop(cid, None)
                changed = True

        # Clean up any orphaned toml files for disabled/deleted entries
        if self.frp_dir.is_dir():
            active_frp_names = {f"frpc_{_safe_custom_id(c)}.toml" for c, e in desired.items() if str(e.get("mode") or "").lower() == "frp"}
            for tf in self.frp_dir.glob("frpc_*.toml"):
                if tf.name not in active_frp_names:
                    try:
                        tf.unlink(missing_ok=True)
                    except Exception:
                        pass

        # Start / restart / monitor desired managed entries
        for cid, entry in desired.items():
            safe_id = _safe_custom_id(cid)
            sig_file = BASE_DIR / f".restart_custom_{safe_id}" if safe_id else None
            forced_restart = False
            if sig_file and sig_file.exists():
                try:
                    sig_file.unlink(missing_ok=True)
                except Exception:
                    pass
                forced_restart = True

            new_sig = self._entry_sig(entry)
            proc = self._procs.get(cid)
            if forced_restart or (cid in self._sigs and self._sigs[cid] != new_sig):
                self._stop_one(cid)
                self._next_try[cid] = 0.0
                self._backoff[cid] = 5.0
                proc = None
                changed = True

            if proc is None or proc.poll() is not None:
                if proc is not None:
                    self._procs.pop(cid, None)
                    changed = True
                if now >= self._next_try.get(cid, 0.0):
                    if self._start_one(entry, now):
                        changed = True
            elif (now - self._started_at.get(cid, now)) > 60.0:
                self._backoff[cid] = 5.0

        return changed

    def snapshots(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in self._last_entries:
            cid = str(item.get("id") or "").strip()
            mode = str(item.get("mode") or "external_proxy").strip().lower()
            if mode == "external_proxy":
                out.append(
                    {
                        "id": cid,
                        "mode": mode,
                        "managed": False,
                        "cli_installed": True,
                        "running": False,
                        "pid": None,
                        "state": "external",
                        "last_error": "",
                    }
                )
                continue
            proc = self._procs.get(cid)
            running = proc is not None and proc.poll() is None
            cli_ok = bool(_find_cloudflared_bin()) if mode == "cf_named" else bool(_find_frpc_bin())
            tcfg = item.get("tunnel_config") if isinstance(item.get("tunnel_config"), dict) else {}
            if running:
                st = "running"
            elif not cli_ok:
                st = "missing_cli"
            elif mode == "cf_named" and not str(tcfg.get("cf_tunnel_token") or "").strip():
                st = "missing_token"
            elif mode == "frp" and not str(tcfg.get("frp_server_addr") or "").strip():
                st = "missing_token"
            else:
                st = "stopped"
            out.append(
                {
                    "id": cid,
                    "mode": mode,
                    "managed": True,
                    "cli_installed": cli_ok,
                    "running": running,
                    "pid": proc.pid if running and proc else None,
                    "state": st,
                    "last_error": str(self._errors.get(cid) or ""),
                }
            )
        return out

    def stop_all(self) -> None:
        for cid in list(self._procs.keys()):
            self._stop_one(cid)
        if self.frp_dir.is_dir():
            for tf in self.frp_dir.glob("frpc_*.toml"):
                try:
                    tf.unlink(missing_ok=True)
                except Exception:
                    pass


def main() -> None:
    ap = argparse.ArgumentParser(description="EdgeDock Independent Tunnel Coordinator Plane")
    ap.add_argument("--routes", type=str, default=str(gateway_daemon.DEFAULT_ROUTES_PATH))
    args = ap.parse_args()

    mutex = _K32.CreateMutexW(None, False, TUNNEL_MUTEX_NAME)
    if ctypes.get_last_error() == 183:  # Already running
        return

    routes_path = Path(args.routes).resolve()
    cfg = json.loads(routes_path.read_text(encoding="utf-8-sig"))
    host = str(cfg.get("listen_host") or "127.0.0.1")
    port = int(cfg.get("listen_port") or 18080)
    public_url = str(cfg.get("public_url") or f"http://{host}:{port}").rstrip("/")
    tunnel_cfg = cfg.get("tunnel") or {}

    tunnel_provider, tunnel_cmd = gateway_daemon.build_tunnel_cmd(tunnel_cfg, host, port)
    tunnel_proc: subprocess.Popen[Any] | None = None
    extra_runners: list[gateway_daemon.ExtraTunnelRunner] = []
    custom_supervisor = CustomTunnelSupervisor(routes_path, port)
    running = True
    state_lock = threading.Lock()

    def _handle_sig(*_a: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    def _derive_primary_entry_suffix() -> str:
        try:
            fresh_cfg = json.loads(routes_path.read_text(encoding="utf-8-sig"))
        except Exception:
            fresh_cfg = cfg
        if isinstance(fresh_cfg, dict):
            for r in fresh_cfg.get("routes") or []:
                if not isinstance(r, dict):
                    continue
                prefix = str(r.get("prefix") or "").strip().rstrip("/")
                if prefix and prefix != "/":
                    raw_mcp = str(r.get("oauth_mcp_path") or "/mcp").strip()
                    mcp = "/" + raw_mcp.lstrip("/") if raw_mcp else ""
                    return f"{prefix}{mcp}"
            for et in fresh_cfg.get("extra_tunnels") or []:
                disc = et.get("discovery") if isinstance(et, dict) else None
                if isinstance(disc, dict):
                    tpath = str(disc.get("target_path") or "").strip()
                    if tpath:
                        return "/" + tpath.lstrip("/")
        return ""

    def _collect_healthy_public_urls() -> list[str]:
        urls: list[str] = []
        suffix = _derive_primary_entry_suffix()
        # Tier 1: Direct zero-external-service ingress (if globally reachable / configured)
        try:
            import direct_ingress

            di = direct_ingress.probe_direct_ingress(routes_path)
            if di.get("online") and di.get("public_url"):
                du = (str(di["public_url"]).rstrip("/") + suffix).rstrip("/")
                if du not in urls:
                    urls.append(du)
        except Exception:
            pass
        # Tier 2: Primary tunnel (e.g. ngrok fixed URL) if running
        if tunnel_proc is not None and tunnel_proc.poll() is None and public_url.startswith(("https://", "http://")):
            mcp_u = (public_url.rstrip("/") + suffix).rstrip("/")
            if mcp_u not in urls:
                urls.append(mcp_u)
        # Tier 3: Verified extra_tunnels (Cloudflare permanent Worker via direct tunnel OR live edge relay)
        for r in extra_runners:
            snap = r.snapshot()
            if (snap.get("alive") and snap.get("registered_ok")) or snap.get("relay_fallback_ok"):
                disc = r._fresh_discovery() or {}
                reg_url = str(disc.get("register_url") or "")
                fixed_w = reg_url[: -len("/_register")] if reg_url.endswith("/_register") else ""
                if fixed_w.startswith("https://") and fixed_w not in urls:
                    urls.append(fixed_w)
                reg_t = str(snap.get("registered_target") or "").strip().rstrip("/")
                if reg_t.startswith("https://") and reg_t not in urls:
                    urls.append(reg_t)
        return urls

    notify_lock = threading.Lock()
    notify_timer: threading.Timer | None = None
    notify_reason = "tunnel_updated"
    notify_debounce_s = 8.0

    def _cancel_notify_timer() -> None:
        nonlocal notify_timer
        with notify_lock:
            if notify_timer is not None:
                notify_timer.cancel()
                notify_timer = None

    def _flush_notify_mail() -> None:
        nonlocal notify_timer
        with notify_lock:
            notify_timer = None
            reason = notify_reason
        if not running:
            return
        urls = _collect_healthy_public_urls()
        if not urls:
            return
        route_notifier.notify_routes_if_changed(urls, reason=reason)

    def _maybe_notify_mail(reason: str = "tunnel_updated") -> None:
        nonlocal notify_timer, notify_reason
        if not running:
            return
        with notify_lock:
            if notify_timer is not None:
                notify_timer.cancel()
            notify_reason = reason
            timer = threading.Timer(notify_debounce_s, _flush_notify_mail)
            timer.daemon = True
            notify_timer = timer
            timer.start()

    def _sync_state(status: str = "online", *, notify: bool = True) -> None:
        with state_lock:
            _write_tunnels_state(
                {
                    "status": status,
                    "coordinator_pid": os.getpid() if status != "offline" else None,
                    "target_gateway_url": f"http://{host}:{port}",
                    "public_url": public_url,
                    "tunnel_provider": tunnel_provider if tunnel_proc else "none",
                    "tunnel_pid": tunnel_proc.pid if tunnel_proc else None,
                    "extra_tunnels": [r.snapshot() for r in extra_runners],
                    "custom_tunnels": custom_supervisor.snapshots(),
                }
            )
        if status == "online" and notify:
            _maybe_notify_mail("tunnel_state_change")

    def _live_relay_origin() -> str:
        if tunnel_proc is not None and tunnel_proc.poll() is None and public_url.startswith("https://") and "ngrok" in public_url.lower():
            return public_url
        return ""

    for spec in cfg.get("extra_tunnels") or []:
        if isinstance(spec, dict) and spec.get("enabled", True):
            extra_runners.append(
                gateway_daemon.ExtraTunnelRunner(
                    spec,
                    host,
                    port,
                    lambda notify=True: _sync_state("online", notify=notify),
                    routes_path=routes_path,
                    relay_origin_provider=_live_relay_origin,
                )
            )

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    STOP_SIGNAL_PATH.unlink(missing_ok=True)

    try:
        _sync_state("starting")
        if tunnel_cmd:
            tunnel_proc = gateway_daemon._hidden_popen(tunnel_cmd, str(BASE_DIR))
        for runner in extra_runners:
            runner.start()
        custom_supervisor.sync()
        _sync_state("online")

        primary_backoff = 5.0
        primary_next_at = 0.0
        primary_started_at = time.monotonic()

        while running:
            if STOP_SIGNAL_PATH.exists():
                STOP_SIGNAL_PATH.unlink(missing_ok=True)
                break

            changed = False
            now = time.monotonic()

            # Check manual primary tunnel restart signal
            pri_sig = BASE_DIR / ".restart_tunnel_primary"
            if pri_sig.exists():
                pri_sig.unlink(missing_ok=True)
                if tunnel_proc:
                    gateway_daemon.kill_tree(tunnel_proc.pid)
                    tunnel_proc = None
                primary_next_at = 0.0
                primary_backoff = 5.0

            if tunnel_cmd:
                if tunnel_proc is None or tunnel_proc.poll() is not None:
                    if now >= primary_next_at:
                        tunnel_proc = gateway_daemon._hidden_popen(tunnel_cmd, str(BASE_DIR))
                        primary_started_at = now
                        primary_next_at = now + primary_backoff
                        primary_backoff = min(primary_backoff * 2.0, 60.0)
                        changed = True
                elif (now - primary_started_at) > 60.0:
                    primary_backoff = 5.0

            for runner in extra_runners:
                sig_file = BASE_DIR / f".restart_tunnel_{runner.id}"
                if sig_file.exists():
                    try:
                        sig_file.unlink(missing_ok=True)
                    except Exception:
                        pass
                    runner.restart_now()
                    changed = True
                elif runner.poll_and_restart():
                    changed = True
                runner.ensure_relay_heartbeat(now)

            if custom_supervisor.sync():
                changed = True

            if changed:
                _sync_state("online")
            time.sleep(1.5)
    finally:
        _cancel_notify_timer()
        custom_supervisor.stop_all()
        for runner in extra_runners:
            runner.stop()
        if tunnel_proc:
            gateway_daemon.kill_tree(tunnel_proc.pid)
        tunnel_proc = None
        _sync_state("offline")
        if mutex:
            _K32.CloseHandle(mutex)


if __name__ == "__main__":
    main()
