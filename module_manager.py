"""Pluggable sub-module host & local Windows desktop helpers for EdgeDock (D:\\pc-edge-gateway).

Strictly data-driven via modules.json (zero hardcoded business logic or cross-repo imports).
All sub-module interactions flow strictly over declared local HTTP endpoints and process specs.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
MODULES_PATH = BASE_DIR / "modules.json"
ROUTES_PATH = BASE_DIR / "routes.json"
RUNTIME_PATH = BASE_DIR / "runtime.json"
CREATE_NO_WINDOW = 0x08000000
AUTOSTART_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "EdgeDock"


def _no_proxy_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _resolve_python_exe() -> str:
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe" and (exe.parent / "python.exe").exists():
        return str(exe.parent / "python.exe")
    return str(exe)


def load_modules_config() -> list[dict[str, Any]]:
    if not MODULES_PATH.exists():
        return []
    try:
        raw = json.loads(MODULES_PATH.read_text(encoding="utf-8-sig"))
        mods = raw.get("modules") if isinstance(raw, dict) else []
        return [m for m in mods if isinstance(m, dict) and m.get("id")]
    except Exception:
        return []


def _find_module(module_id: str) -> dict[str, Any] | None:
    mid = str(module_id or "").strip()
    for m in load_modules_config():
        if str(m.get("id")) == mid:
            return m
    return None


def _find_default_module() -> dict[str, Any] | None:
    enabled = [m for m in load_modules_config() if m.get("enabled", True)]
    for m in enabled:
        caps = m.get("capabilities") or []
        if str(m.get("category") or "").strip() == "ai_control" or "agents" in caps or "ai_control" in caps:
            return m
    return enabled[0] if enabled else None


def _read_routes_config() -> dict[str, Any]:
    if not ROUTES_PATH.exists():
        return {}
    try:
        parsed = json.loads(ROUTES_PATH.read_text(encoding="utf-8-sig"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _resolve_module_route_info(mod: dict[str, Any] | None, rcfg: dict[str, Any] | None) -> tuple[str, str]:
    route_prefix = str((mod or {}).get("route_prefix") or "").strip().rstrip("/")
    if route_prefix == "/":
        route_prefix = ""
    mcp_path = ""
    routes = (rcfg or {}).get("routes") if isinstance(rcfg, dict) else None
    matched_route: dict[str, Any] | None = None
    if isinstance(routes, list):
        mod_id = str((mod or {}).get("id") or "").strip()
        mod_port = int((mod or {}).get("port") or 0)
        if route_prefix:
            for r in routes:
                if isinstance(r, dict) and str(r.get("prefix") or "").strip().rstrip("/") == route_prefix:
                    matched_route = r
                    break
        if matched_route is None and (mod_id or mod_port > 0):
            for r in routes:
                if not isinstance(r, dict):
                    continue
                rid = str(r.get("id") or "").strip()
                upstream = str(r.get("upstream") or "").strip().rstrip("/")
                if (mod_id and rid == mod_id) or (mod_port > 0 and upstream.endswith(f":{mod_port}")):
                    matched_route = r
                    break
        if matched_route is None and not route_prefix:
            for r in routes:
                if not isinstance(r, dict):
                    continue
                p = str(r.get("prefix") or "").strip().rstrip("/")
                if p and p != "/":
                    matched_route = r
                    break
            if matched_route is None:
                for r in routes:
                    if isinstance(r, dict):
                        matched_route = r
                        break
    if matched_route is not None:
        if not route_prefix:
            p = str(matched_route.get("prefix") or "").strip().rstrip("/")
            route_prefix = "" if p == "/" else p
        raw_mcp = str(matched_route.get("oauth_mcp_path") or "").strip()
        if raw_mcp:
            mcp_path = "/" + raw_mcp.lstrip("/")
    if not mcp_path:
        mcp_path = "/mcp"
    return route_prefix, mcp_path


def _read_module_tokens(mod: dict[str, Any]) -> dict[str, str]:
    cfg_path = str(mod.get("config_path") or "").strip()
    if not cfg_path:
        return {}
    p = Path(cfg_path)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        auth = data.get("auth") if isinstance(data, dict) else {}
        if not isinstance(auth, dict):
            return {}
        out: dict[str, str] = {}
        if auth.get("token"):
            out["default"] = str(auth["token"])
        agents = auth.get("agents")
        if isinstance(agents, dict):
            for k, v in agents.items():
                if v:
                    out[str(k)] = str(v)
        return out
    except Exception:
        return {}


def _mask_secret(val: str) -> str:
    s = str(val or "")
    if len(s) <= 10:
        return "***"
    return f"{s[:6]}…{s[-4:]}"


def _find_pid_on_port(port: int) -> int | None:
    if not port or port <= 0:
        return None
    try:
        import psutil  # type: ignore

        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port == int(port) and conn.pid:
                return int(conn.pid)
    except Exception:
        pass
    return None


def _http_json_local(
    url: str,
    *,
    method: str = "GET",
    token: str = "",
    body: dict[str, Any] | None = None,
    timeout_s: float = 2.0,
) -> tuple[bool, int, Any]:
    hdrs = {"Accept": "application/json", "User-Agent": "edgedock-local/1.0"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    raw_body = None
    if body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=raw_body, method=method, headers=hdrs)
    opener = _no_proxy_opener()
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            txt = resp.read().decode("utf-8", errors="replace")
            return True, resp.status, (json.loads(txt) if txt.strip() else {})
    except urllib.error.HTTPError as exc:
        txt = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(txt) if txt.strip() else {"error": txt}
        except Exception:
            parsed = {"error": txt[:200]}
        return False, exc.code, parsed
    except Exception as exc:
        return False, 0, {"error": f"{type(exc).__name__}: {exc}"}


def get_module_status(mod: dict[str, Any]) -> dict[str, Any]:
    mid = str(mod.get("id"))
    port = int(mod.get("port") or 0)
    health_url = str(mod.get("health_url") or "").strip()
    caps = list(mod.get("capabilities") or [])
    pid = _find_pid_on_port(port) if port else None

    online = False
    state = "offline"
    probe_error = ""
    health_data: dict[str, Any] = {}
    if health_url and (pid is not None or not port):
        ok, code, payload = _http_json_local(health_url, timeout_s=3.5)
        if ok and code == 200 and isinstance(payload, dict):
            online = True
            state = "online"
            health_data = payload
        else:
            state = "degraded" if pid is not None else "offline"
            probe_error = str((payload or {}).get("error") if isinstance(payload, dict) else f"HTTP {code}")[:120]

    tokens = _read_module_tokens(mod) if ("keys" in caps or "leases" in caps or "kill_switch" in caps) else {}
    primary_tok = tokens.get("default") or next(iter(tokens.values()), "")

    leases: dict[str, Any] = {}
    desktop_state: dict[str, Any] = {}
    if online and "leases" in caps and port and primary_tok:
        ok_d, code_d, d_data = _http_json_local(
            f"http://127.0.0.1:{port}/v3/desktop/status",
            token=primary_tok,
            timeout_s=1.5,
        )
        if ok_d and code_d == 200 and isinstance(d_data, dict):
            leases = d_data.get("leases") or {}
            desktop_state = {
                "takeover_active": bool(d_data.get("takeover_active")),
                "kill_switch_active": bool(d_data.get("kill_switch_active")),
                "obs_epoch": d_data.get("obs_epoch", 0),
                "held_buttons": d_data.get("held_buttons") or [],
                "held_keys": d_data.get("held_keys") or [],
            }

    skill_files: list[dict[str, Any]] = []
    skill_dir = str(mod.get("skill_dir") or "").strip()
    if skill_dir and "skills" in caps:
        sd = Path(skill_dir)
        for zname in mod.get("skill_zips") or []:
            zp = sd / str(zname)
            skill_files.append(
                {
                    "name": str(zname),
                    "exists": zp.is_file(),
                    "size_bytes": zp.stat().st_size if zp.is_file() else 0,
                }
            )

    masked_keys = {k: _mask_secret(v) for k, v in tokens.items()} if "keys" in caps else {}
    agents_list: list[dict[str, Any]] = []
    if online and "agents" in caps and port and primary_tok:
        ok_a, code_a, a_data = _http_json_local(
            f"http://127.0.0.1:{port}/v3/agents",
            token=primary_tok,
            timeout_s=2.0,
        )
        if ok_a and code_a == 200 and isinstance(a_data, dict):
            agents_list = list(a_data.get("agents") or [])

    return {
        "id": mid,
        "name": str(mod.get("name") or mid),
        "subtitle": str(mod.get("subtitle") or ""),
        "category": str(mod.get("category") or "service"),
        "route_prefix": str(mod.get("route_prefix") or ""),
        "port": port,
        "pid": pid,
        "process_alive": pid is not None,
        "online": online,
        "state": state,
        "probe_error": probe_error,
        "capabilities": caps,
        "health": health_data,
        "desktop": desktop_state,
        "leases": leases,
        "skills": skill_files,
        "keys_masked": masked_keys,
        "agents": agents_list,
    }


def list_modules_status() -> list[dict[str, Any]]:
    mods = load_modules_config()
    if len(mods) <= 1:
        return [get_module_status(m) for m in mods]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(mods))) as pool:
        return list(pool.map(get_module_status, mods))


def start_module(module_id: str) -> dict[str, Any]:
    mod = _find_module(module_id)
    if not mod:
        return {"ok": False, "error": f"Unknown module: {module_id}"}
    port = int(mod.get("port") or 0)
    if port and _find_pid_on_port(port):
        return {"ok": True, "already_running": True, "pid": _find_pid_on_port(port)}
    script = str(mod.get("start_script") or "").strip()
    workdir = str(mod.get("workdir") or "").strip() or str(Path(script).parent)
    if not script or not Path(script).is_file():
        return {"ok": False, "error": f"Start script not found: {script}"}

    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    import plane_manager

    proc = subprocess.Popen(
        [_resolve_python_exe(), script],
        cwd=workdir,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=plane_manager.INDEPENDENT_CREATION_FLAGS,
        startupinfo=si,
        close_fds=True,
    )
    return {"ok": True, "started": True, "pid": proc.pid}


def stop_module(module_id: str) -> dict[str, Any]:
    mod = _find_module(module_id)
    if not mod:
        return {"ok": False, "error": f"Unknown module: {module_id}"}
    port = int(mod.get("port") or 0)
    pid = _find_pid_on_port(port) if port else None
    if not pid:
        return {"ok": True, "already_stopped": True}
    subprocess.run(
        ["taskkill", "/F", "/T", "/PID", str(pid)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW,
        timeout=5,
    )
    return {"ok": True, "stopped_pid": pid}


def run_module_action(module_id: str, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    mod = _find_module(module_id)
    if not mod:
        return {"ok": False, "error": f"Unknown module: {module_id}"}
    act = str(action or "").strip().lower()
    if act == "start":
        return start_module(module_id)
    if act == "stop":
        return stop_module(module_id)

    port = int(mod.get("port") or 0)
    tokens = _read_module_tokens(mod)
    primary_tok = tokens.get("default") or next(iter(tokens.values()), "")

    if act == "kill_switch":
        ok, code, data = _http_json_local(
            f"http://127.0.0.1:{port}/v3/desktop/kill_switch",
            method="POST",
            token=primary_tok,
            body={"reason": "EdgeDock console emergency stop"},
            timeout_s=3.0,
        )
        return {"ok": ok, "status_code": code, "result": data}

    if act == "resume":
        ok, code, data = _http_json_local(
            f"http://127.0.0.1:{port}/v3/desktop/resume",
            method="POST",
            token=primary_tok,
            body={},
            timeout_s=3.0,
        )
        return {"ok": ok, "status_code": code, "result": data}

    if act == "open_skill_dir":
        sdir = str(mod.get("skill_dir") or mod.get("workdir") or "").strip()
        if not sdir or not Path(sdir).is_dir():
            return {"ok": False, "error": "Skill directory not found"}
        subprocess.Popen(["explorer.exe", sdir], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"ok": True, "opened": sdir}

    if act == "reveal_key":
        key_name = str((payload or {}).get("key_name") or "default").strip()
        val = tokens.get(key_name)
        if not val:
            return {"ok": False, "error": f"Key '{key_name}' not found"}
        return {"ok": True, "key_name": key_name, "value": val}

    return {"ok": False, "error": f"Unsupported action: {action}"}


def _default_module_entry_url(mod: dict[str, Any], preferred: str = "") -> str:
    pref = str(preferred or "").strip().rstrip("/")
    if pref:
        return pref
    rcfg = _read_routes_config()
    route_prefix, mcp_path = _resolve_module_route_info(mod, rcfg)
    if rcfg:
        for et in rcfg.get("extra_tunnels") or []:
            disc = et.get("discovery") if isinstance(et, dict) else None
            if isinstance(disc, dict):
                tpath = str(disc.get("target_path") or "")
                reg_url = str(disc.get("register_url") or "")
                if reg_url and (not route_prefix or tpath.startswith(route_prefix)):
                    return reg_url[: -len("/_register")] if reg_url.endswith("/_register") else reg_url
        pub = str(rcfg.get("public_url") or "").rstrip("/")
        if pub:
            return f"{pub}{route_prefix}{mcp_path}"
    port = int(mod.get("port") or 0)
    if port > 0:
        return f"http://127.0.0.1:{port}{mcp_path}"
    listen_host = str(rcfg.get("listen_host") or "127.0.0.1")
    listen_port = int(rcfg.get("listen_port") or 18080)
    return f"http://{listen_host}:{listen_port}{route_prefix}{mcp_path}"


def sync_module_hashes_to_discovery(mod: dict[str, Any]) -> dict[str, Any]:
    """Sync SHA-256 hashes of all active module tokens into routes.json & live Cloudflare discovery Worker."""
    tokens = _read_module_tokens(mod)
    if not tokens or not ROUTES_PATH.exists():
        return {"synced": False}
    hashes = []
    for tok in tokens.values():
        h = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        if h not in hashes:
            hashes.append(h)
    route_prefix = str(mod.get("route_prefix") or "").rstrip("/")
    try:
        rcfg = json.loads(ROUTES_PATH.read_text(encoding="utf-8-sig"))
    except Exception:
        return {"synced": False}

    changed = False
    live_push_ok = False
    import gateway_daemon
    import plane_manager

    rt = plane_manager.read_tunnels_state()
    active_by_id = {
        str(et.get("id")): et
        for et in (rt.get("extra_tunnels") or [])
        if isinstance(et, dict)
    }

    for et in rcfg.get("extra_tunnels") or []:
        if not isinstance(et, dict) or not isinstance(et.get("discovery"), dict):
            continue
        disc = et["discovery"]
        tpath = str(disc.get("target_path") or "")
        if route_prefix and not tpath.startswith(route_prefix):
            continue
        disc["token_hashes"] = hashes[:16]
        changed = True
        live_et = active_by_id.get(str(et.get("id")))
        if live_et and live_et.get("registered_ok") and live_et.get("public_url"):
            ttl_s = gateway_daemon.clamp_heartbeat_ttl_s(disc.get("heartbeat_ttl_s") or gateway_daemon.DEFAULT_HEARTBEAT_TTL_S)
            et_id = str(et.get("id") or "")
            pub_u = str(live_et["public_url"]).rstrip("/")
            full_t = f"{pub_u}/{tpath.lstrip('/')}" if tpath else pub_u
            fp = gateway_daemon.discovery_payload_fingerprint(full_t, "", disc["token_hashes"], ttl_s)
            cache_map = getattr(sync_module_hashes_to_discovery, "_last_fp_by_id", None)
            if cache_map is None:
                cache_map = {}
                setattr(sync_module_hashes_to_discovery, "_last_fp_by_id", cache_map)
            if cache_map.get(et_id) == fp:
                gateway_daemon.record_discovery_telemetry(skipped_unchanged=1)
                live_push_ok = True
            else:
                ok_reg, _ = gateway_daemon.register_discovery_target(disc, pub_u, retries=1, ttl_s=ttl_s)
                if ok_reg:
                    cache_map[et_id] = fp
                live_push_ok = live_push_ok or ok_reg

    if changed:
        tmp = ROUTES_PATH.with_name(f".routes.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(rcfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, ROUTES_PATH)
    return {"synced": changed, "hashes_count": len(hashes[:16]), "live_push_ok": live_push_ok}


def create_module_agent(module_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    mod = _find_module(module_id)
    if not mod:
        return 404, {"ok": False, "error": f"Unknown module: {module_id}"}
    port = int(mod.get("port") or 0)
    tokens = _read_module_tokens(mod)
    primary_tok = tokens.get("default") or next(iter(tokens.values()), "")
    if not port or not primary_tok:
        return 400, {"ok": False, "error": "Module does not support agent management"}
    ok, code, data = _http_json_local(
        f"http://127.0.0.1:{port}/v3/agents",
        method="POST",
        token=primary_tok,
        body=body or {},
        timeout_s=4.0,
    )
    if ok and isinstance(data, dict) and data.get("ok"):
        sync_info = sync_module_hashes_to_discovery(mod)
        data["discovery_sync"] = sync_info
        data["default_entry_url"] = _default_module_entry_url(mod, str((body or {}).get("entry_url") or ""))
    return (code or 502), (data if isinstance(data, dict) else {"ok": False, "error": str(data)})


def update_module_agent(module_id: str, agent_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    mod = _find_module(module_id)
    if not mod:
        return 404, {"ok": False, "error": f"Unknown module: {module_id}"}
    port = int(mod.get("port") or 0)
    tokens = _read_module_tokens(mod)
    primary_tok = tokens.get("default") or next(iter(tokens.values()), "")
    if not port or not primary_tok:
        return 400, {"ok": False, "error": "Module does not support agent management"}
    ok, code, data = _http_json_local(
        f"http://127.0.0.1:{port}/v3/agents/{urllib.parse.quote(agent_id, safe='')}",
        method="PATCH",
        token=primary_tok,
        body=body or {},
        timeout_s=4.0,
    )
    return (code or 502), (data if isinstance(data, dict) else {"ok": False, "error": str(data)})


def delete_module_agent(module_id: str, agent_id: str) -> tuple[int, dict[str, Any]]:
    mod = _find_module(module_id)
    if not mod:
        return 404, {"ok": False, "error": f"Unknown module: {module_id}"}
    port = int(mod.get("port") or 0)
    tokens = _read_module_tokens(mod)
    primary_tok = tokens.get("default") or next(iter(tokens.values()), "")
    if not port or not primary_tok:
        return 400, {"ok": False, "error": "Module does not support agent management"}
    ok, code, data = _http_json_local(
        f"http://127.0.0.1:{port}/v3/agents/{urllib.parse.quote(agent_id, safe='')}",
        method="DELETE",
        token=primary_tok,
        timeout_s=4.0,
    )
    if ok and isinstance(data, dict) and data.get("ok"):
        data["discovery_sync"] = sync_module_hashes_to_discovery(mod)
    return (code or 502), (data if isinstance(data, dict) else {"ok": False, "error": str(data)})


def _classify_entry_tier(url: str) -> int:
    """Classify an entry URL into its degradation tier: 1=Direct/Other, 2=ngrok, 3=Cloudflare."""
    host = (urllib.parse.urlsplit(str(url or "").strip()).hostname or "").lower()
    if host.endswith((".workers.dev", ".trycloudflare.com")):
        return 3
    if host.endswith((".ngrok-free.dev", ".ngrok-free.app", ".ngrok.app", ".ngrok.io")) or ".ngrok." in host:
        return 2
    return 1


def _format_custom_entry_url(raw_url: str, route_prefix: str, mcp_path: str) -> str:
    s = str(raw_url or "").strip().rstrip("/")
    if not s or not s.startswith(("https://", "http://")):
        return ""
    parsed = urllib.parse.urlsplit(s)
    if not parsed.path or parsed.path == "/":
        return f"{s}{route_prefix}{mcp_path}"
    return s


def _collect_configured_custom_urls(rcfg: dict[str, Any] | None, route_prefix: str, mcp_path: str) -> list[str]:
    out: list[str] = []
    raw_list = (rcfg or {}).get("custom_ingress") if isinstance(rcfg, dict) else None
    if not isinstance(raw_list, list):
        return out
    for item in raw_list:
        if not isinstance(item, dict) or not item.get("enabled", True):
            continue
        u = _format_custom_entry_url(str(item.get("url") or ""), route_prefix, mcp_path)
        if u and u not in out:
            out.append(u)
    return out


def order_entry_urls_for_profile(
    urls: list[str],
    profile: str = "universal",
    preferred: str = "",
    custom_urls: list[str] | set[str] | None = None,
) -> list[str]:
    """Reorder the full 4-tier entry pool by agent profile without dropping any channel.

    - connector: Cloudflare Workers -> Tier 1 (Direct) -> Cloudflare quick -> Tier 2 (ngrok) -> Tier 4 (Custom Domain)
    - gemini:    Tier 1 (Direct) -> Tier 3 (Cloudflare) -> Tier 2 (ngrok) -> Tier 4 (Custom Domain)
    - universal: Tier 1 (Direct) -> Tier 2 (ngrok) -> Tier 3 (Cloudflare) -> Tier 4 (Custom Domain)
    If an explicit preferred URL is given, it is pinned first while remaining tiers follow profile order.
    """
    deduped: list[str] = []
    for u in urls:
        s = str(u or "").strip().rstrip("/")
        if s and s not in deduped:
            deduped.append(s)

    if custom_urls is None:
        rcfg = _read_routes_config()
        mod = _find_default_module()
        rp, mp = _resolve_module_route_info(mod, rcfg)
        custom_set = set(_collect_configured_custom_urls(rcfg, rp, mp))
        for item in (rcfg.get("custom_ingress") or []) if isinstance(rcfg, dict) else []:
            if isinstance(item, dict) and item.get("enabled", True):
                raw_u = str(item.get("url") or "").strip().rstrip("/")
                if raw_u:
                    custom_set.add(raw_u)
    else:
        custom_set = {str(u or "").strip().rstrip("/") for u in custom_urls if str(u or "").strip()}

    pref = str(preferred or "").strip().rstrip("/")
    pinned: list[str] = []
    rest: list[str] = []
    if pref:
        pinned.append(pref)
        rest = [u for u in deduped if u != pref]
    else:
        rest = deduped

    tier1 = [u for u in rest if u not in custom_set and _classify_entry_tier(u) == 1]
    tier2 = [u for u in rest if u not in custom_set and _classify_entry_tier(u) == 2]
    tier3 = [u for u in rest if u not in custom_set and _classify_entry_tier(u) == 3]
    tier4 = [u for u in rest if u in custom_set]

    prof_l = str(profile or "").strip().lower()
    if prof_l == "connector":
        # Native connector needs a single fixed permanent domain (prefer *.workers.dev over random trycloudflare)
        t3_workers = [u for u in tier3 if ".workers.dev" in (urllib.parse.urlsplit(u).hostname or "").lower()]
        t3_other = [u for u in tier3 if u not in t3_workers]
        return pinned + t3_workers + tier1 + t3_other + tier2 + tier4
    if prof_l == "gemini":
        return pinned + tier1 + tier3 + tier2 + tier4
    return pinned + tier1 + tier2 + tier3 + tier4


build_profile_ordered_entry_urls = order_entry_urls_for_profile


def _resolve_agent_profile(
    mod: dict[str, Any],
    agent_id: str,
    *,
    port: int = 0,
    primary_tok: str = "",
) -> str:
    """Resolve agent profile ('gemini' or 'universal') from live module state, local config, or agent_id prefix."""
    aid = str(agent_id or "").strip()
    if port > 0 and primary_tok:
        ok_a, code_a, a_data = _http_json_local(
            f"http://127.0.0.1:{port}/v3/agents",
            token=primary_tok,
            timeout_s=1.5,
        )
        if ok_a and code_a == 200 and isinstance(a_data, dict):
            for item in a_data.get("agents") or []:
                if isinstance(item, dict) and str(item.get("agent_id") or "").strip() == aid:
                    prof = str(item.get("profile") or "").strip().lower()
                    if prof in ("gemini", "universal", "connector"):
                        return prof

    cfg_path = str(mod.get("config_path") or "").strip()
    if cfg_path:
        p = Path(cfg_path)
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8-sig"))
                if isinstance(data, dict):
                    auth = data.get("auth") if isinstance(data.get("auth"), dict) else {}
                    for container in (
                        data.get("agent_meta"),
                        data.get("agent_profiles"),
                        auth.get("agent_meta"),
                        auth.get("agent_profiles"),
                    ):
                        if isinstance(container, dict) and aid in container:
                            entry = container[aid]
                            prof = str(entry.get("profile") if isinstance(entry, dict) else entry).strip().lower()
                            if prof in ("gemini", "universal", "connector"):
                                return prof
            except Exception:
                pass

    low_aid = aid.lower()
    if low_aid.startswith("gemini-conn"):
        return "connector"
    return "gemini" if low_aid.startswith("gemini") else "universal"


def collect_public_entry_urls(
    module_id: str | None = None,
    preferred: str = "",
    profile: str = "",
) -> list[str]:
    """Collect ordered 3-tier graceful-degradation entry pool: Tier 1 (Direct/Zero-SaaS) -> Tier 2 (ngrok) -> Tier 3 (Cloudflare)."""
    mod = _find_module(module_id) if module_id else _find_default_module()
    rcfg = _read_routes_config()
    route_prefix, mcp_path = _resolve_module_route_info(mod, rcfg)
    urls: list[str] = []

    def _add(u: str) -> None:
        s = str(u or "").strip().rstrip("/")
        if s and s.startswith(("https://", "http://")) and s not in urls:
            urls.append(s)

    if preferred:
        _add(preferred)

    # Tier 1: Zero-external-service direct ingress (custom direct URL / native global IPv6 / public UPnP IPv4)
    import direct_ingress

    direct_info = direct_ingress.probe_direct_ingress()
    if direct_info.get("online") and direct_info.get("public_url"):
        _add(f"{str(direct_info['public_url']).rstrip('/')}{route_prefix}{mcp_path}")

    # Tier 2: ngrok fixed domain
    if rcfg:
        pub = str(rcfg.get("public_url") or "").rstrip("/")
        if pub:
            _add(f"{pub}{route_prefix}{mcp_path}")

    # Tier 3: Cloudflare permanent Worker discovery + live verified tunnel target
    import plane_manager

    ts = plane_manager.read_tunnels_state()
    if rcfg:
        for et in rcfg.get("extra_tunnels") or []:
            disc = et.get("discovery") if isinstance(et, dict) else None
            if isinstance(disc, dict):
                tpath = str(disc.get("target_path") or "")
                reg_url = str(disc.get("register_url") or "")
                if reg_url and (not route_prefix or tpath.startswith(route_prefix)):
                    _add(reg_url[: -len("/_register")] if reg_url.endswith("/_register") else reg_url)
    for et in ts.get("extra_tunnels") or []:
        if isinstance(et, dict) and et.get("alive") and et.get("registered_ok") and et.get("registered_target"):
            _add(str(et["registered_target"]))

    # Tier 4: User-configured enabled custom domains (non-exclusive 4-tier degradation)
    custom_collected = _collect_configured_custom_urls(rcfg, route_prefix, mcp_path)
    for cu in custom_collected:
        _add(cu)

    if profile:
        return order_entry_urls_for_profile(urls, profile=profile, preferred=preferred, custom_urls=custom_collected)
    return urls


def export_module_agent(
    module_id: str,
    agent_id: str,
    fmt: str = "json",
    entry_url: str = "",
) -> tuple[int, str, str, bytes]:
    mod = _find_module(module_id)
    if not mod:
        return 404, "application/json", "", json.dumps({"ok": False, "error": f"Unknown module: {module_id}"}).encode("utf-8")
    port = int(mod.get("port") or 0)
    tokens = _read_module_tokens(mod)
    primary_tok = tokens.get("default") or next(iter(tokens.values()), "")
    profile = _resolve_agent_profile(mod, agent_id, port=port, primary_tok=primary_tok)
    raw_urls = collect_public_entry_urls(module_id, preferred=entry_url)
    all_urls = order_entry_urls_for_profile(raw_urls, profile=profile, preferred=entry_url)
    resolved_url = all_urls[0] if all_urls else _default_module_entry_url(mod, entry_url)
    fallbacks = [u for u in all_urls if u != resolved_url]
    params: dict[str, str] = {"format": fmt, "entry_url": resolved_url}
    if fallbacks:
        params["fallback_urls"] = ",".join(fallbacks)
    q = urllib.parse.urlencode(params)
    url = f"http://127.0.0.1:{port}/v3/agents/{urllib.parse.quote(agent_id, safe='')}/export?{q}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {primary_tok}", "User-Agent": "edgedock-local/1.0"})
    opener = _no_proxy_opener()
    try:
        with opener.open(req, timeout=10.0) as resp:
            ct = resp.headers.get("Content-Type") or "application/octet-stream"
            cd = resp.headers.get("Content-Disposition") or ""
            return resp.status, ct, cd, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, "application/json", "", exc.read()
    except Exception as exc:
        return 502, "application/json", "", json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}).encode("utf-8")


def get_autostart() -> dict[str, Any]:
    if os.name != "nt":
        return {"supported": False, "enabled": False}
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_KEY, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, AUTOSTART_VALUE_NAME)
            return {"supported": True, "enabled": bool(str(val).strip()), "command": str(val)}
    except FileNotFoundError:
        return {"supported": True, "enabled": False, "command": ""}
    except Exception as exc:
        return {"supported": True, "enabled": False, "error": str(exc)}


def set_autostart(enabled: bool) -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enabled:
                py_dir = Path(_resolve_python_exe()).parent
                pyw = py_dir / "pythonw.exe"
                launcher = str(pyw if pyw.exists() else Path(_resolve_python_exe()))
                app_py = str(BASE_DIR / "edgedock_app.py")
                cmd = f'"{launcher}" "{app_py}" --tray-only'
                winreg.SetValueEx(k, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, cmd)
                return {"ok": True, "enabled": True, "command": cmd}
            try:
                winreg.DeleteValue(k, AUTOSTART_VALUE_NAME)
            except FileNotFoundError:
                pass
            return {"ok": True, "enabled": False}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def get_ngrok_recent_requests(limit: int = 10) -> list[dict[str, Any]]:
    ok, code, data = _http_json_local(f"http://127.0.0.1:4040/api/requests/http?limit={int(limit)}", timeout_s=1.2)
    if not ok or code != 200 or not isinstance(data, dict):
        return []
    out: list[dict[str, Any]] = []
    for item in data.get("requests") or []:
        req = item.get("request") or {}
        resp = item.get("response") or {}
        ua_list = (req.get("headers") or {}).get("User-Agent") or [""]
        out.append(
            {
                "time": str(item.get("start") or ""),
                "method": str(req.get("method") or ""),
                "uri": str(req.get("uri") or ""),
                "status": resp.get("status_code"),
                "ua": str(ua_list[0])[:48] if ua_list else "",
            }
        )
    return out


def trigger_tunnel_restart(tunnel_id: str) -> dict[str, Any]:
    tid = "".join(ch for ch in str(tunnel_id or "") if ch.isalnum() or ch in ("_", "-"))
    if not tid:
        return {"ok": False, "error": "Invalid tunnel id"}
    sig = BASE_DIR / f".restart_tunnel_{tid}"
    sig.write_text("restart\n", encoding="utf-8")
    return {"ok": True, "tunnel_id": tid, "signaled": True}


def read_sanitized_overview(active_sse: int | None = None, max_sse: int | None = None) -> dict[str, Any]:
    import direct_ingress
    import plane_manager

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        f_planes = pool.submit(plane_manager.list_core_planes)
        f_mods = pool.submit(list_modules_status)
        f_traffic = pool.submit(get_ngrok_recent_requests, 8)
        f_direct = pool.submit(direct_ingress.probe_direct_ingress)
        core_planes = f_planes.result()
        modules_status = f_mods.result()
        recent_traffic = f_traffic.result()
        direct_info = f_direct.result()

    plane_map = {p["id"]: p for p in core_planes}
    gw_plane = plane_map.get("gateway") or {}
    tn_plane = plane_map.get("tunnels") or {}
    gw_health = gw_plane.get("health") if isinstance(gw_plane.get("health"), dict) else {}

    eff_active_sse = int(gw_health.get("active_sse_clients", 0)) if active_sse is None else int(active_sse)
    eff_max_sse = int(gw_health.get("max_sse_clients", 16)) if max_sse is None else int(max_sse)

    ts = plane_manager.read_tunnels_state()
    rt = {
        "status": gw_plane.get("state") or "offline",
        "gateway_online": bool(gw_plane.get("online")),
        "tunnels_online": bool(tn_plane.get("online")),
        "tunnels_state": str(tn_plane.get("state") or "offline"),
        "active_tunnels": int(tn_plane.get("active_tunnels") or 0),
        "expected_tunnels": int(tn_plane.get("expected_tunnels") or 0),
        "pid": ts.get("coordinator_pid"),
        "server_pid": gw_plane.get("pid"),
        "tunnel_pid": ts.get("tunnel_pid"),
        "listen_url": gw_plane.get("listen_url"),
        "public_url": ts.get("public_url"),
        "tunnel_provider": ts.get("tunnel_provider"),
        "extra_tunnels": ts.get("extra_tunnels") or [],
        "updated_at": ts.get("updated_at") or "",
    }

    routes_meta: list[dict[str, Any]] = []
    fixed_discovery: list[dict[str, Any]] = []
    if ROUTES_PATH.exists():
        try:
            rcfg = json.loads(ROUTES_PATH.read_text(encoding="utf-8-sig"))
            for r in rcfg.get("routes") or []:
                if isinstance(r, dict):
                    routes_meta.append(
                        {
                            "id": r.get("id"),
                            "prefix": r.get("prefix"),
                            "upstream": r.get("upstream"),
                            "strip_prefix": bool(r.get("strip_prefix")),
                        }
                    )
            for et in rcfg.get("extra_tunnels") or []:
                if isinstance(et, dict):
                    disc = et.get("discovery") or {}
                    reg_url = str(disc.get("register_url") or "")
                    fixed_url = reg_url[: -len("/_register")] if reg_url.endswith("/_register") else reg_url
                    fixed_discovery.append(
                        {
                            "id": et.get("id"),
                            "provider": et.get("provider"),
                            "protocol": et.get("protocol", ""),
                            "fixed_entry_url": fixed_url,
                            "target_path": disc.get("target_path", ""),
                        }
                    )
        except Exception:
            pass

    import ingress_setup
    import route_notifier

    return {
        "ok": True,
        "app": "EdgeDock",
        "version": "1.2.0",
        "planes": core_planes,
        "direct_ingress": direct_info,
        "custom_ingress": ingress_setup.list_custom_ingress(),
        "entry_cascade": collect_public_entry_urls(),
        "runtime": rt,
        "active_sse_clients": eff_active_sse,
        "max_sse_clients": eff_max_sse,
        "routes": routes_meta,
        "fixed_discovery": fixed_discovery,
        "autostart": get_autostart(),
        "mail": route_notifier.get_sanitized_mail_config(),
        "modules": modules_status,
        "recent_traffic": recent_traffic,
    }
