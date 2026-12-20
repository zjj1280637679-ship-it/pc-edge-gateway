"""Tier-1 Zero-External-Service Direct Public Ingress Detector (D:\\pc-edge-gateway\\direct_ingress.py).

Supports reaching the local Edge Gateway WITHOUT any third-party tunnel SaaS:
  1. User-configured direct URL / DDNS / self-hosted endpoint (routes.json -> direct.public_url)
  2. Native globally-routable IPv6 address on local interfaces (zero NAT, zero 429)
  3. Automatic router UPnP IGD port mapping (pure stdlib SSDP + SOAP, only accepted if WAN IP is truly public)

Honest granularity (PRIOR_CHECKS §2.3):
- Never fabricates "online" when behind CGNAT/VPN without public IPv6 or public UPnP WAN IP;
  returns state="unavailable" with clear reason so EdgeDock gracefully degrades to Tier 2 (ngrok) & Tier 3 (Cloudflare).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
ROUTES_PATH = BASE_DIR / "routes.json"
CREATE_NO_WINDOW = 0x08000000

_CACHE_LOCK_TS: float = 0.0
_CACHE_RESULT: dict[str, Any] | None = None
_CACHE_TTL_S: float = 20.0


def _is_truly_public_ipv4(ip_str: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(ip_str.strip())
    except Exception:
        return False
    # Exclude RFC1918, loopback, link-local, multicast, and CGNAT 100.64.0.0/10
    if not ip.is_global:
        return False
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    return ip not in cgnat


def detect_global_ipv6_addresses() -> list[str]:
    """Return globally routable IPv6 addresses currently assigned to local network interfaces."""
    out: list[str] = []
    try:
        import psutil  # type: ignore

        for _iface, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family != socket.AF_INET6:
                    continue
                raw = str(a.address or "").split("%")[0].strip()
                try:
                    ip = ipaddress.IPv6Address(raw)
                    if ip.is_global and not ip.is_private and not ip.is_link_local and not ip.is_loopback:
                        s = str(ip)
                        if s not in out:
                            out.append(s)
                except Exception:
                    continue
    except Exception:
        pass
    return out


def invalidate_cache() -> None:
    global _CACHE_LOCK_TS, _CACHE_RESULT
    _CACHE_LOCK_TS = 0.0
    _CACHE_RESULT = None


def _get_local_lan_ipv4() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))
        ip = s.getsockname()[0]
        return ip if ip and not ip.startswith("127.") else ""
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass


def _discover_upnp_igd(*, timeout_s: float = 1.2) -> tuple[str, str, str]:
    """Return (svc_type, ctrl_url, external_ip) via pure-stdlib SSDP + SOAP."""
    ssdp_req = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    ).encode("ascii")

    location = ""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(timeout_s)
        sock.sendto(ssdp_req, ("239.255.255.250", 1900))
        data, _ = sock.recvfrom(4096)
        text = data.decode("utf-8", errors="replace")
        m = re.search(r"(?im)^location:\s*(\S+)", text)
        if m:
            location = m.group(1).strip()
    except Exception:
        return "", "", ""
    finally:
        try:
            sock.close()
        except Exception:
            pass

    if not location:
        return "", "", ""

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(location, timeout=1.5) as r:
            xml = r.read().decode("utf-8", errors="replace")
    except Exception:
        return "", location, ""

    svc_match = re.search(
        r"<serviceType>\s*(urn:schemas-upnp-org:service:WAN(?:IP|PPP)Connection:\d+)\s*</serviceType>.*?<controlURL>\s*([^<]+?)\s*</controlURL>",
        xml,
        re.S | re.I,
    )
    if not svc_match:
        return "", location, ""
    svc_type = svc_match.group(1).strip()
    ctrl_rel = svc_match.group(2).strip()
    ctrl_url = urllib.parse.urljoin(location, ctrl_rel)

    soap = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:GetExternalIPAddress xmlns:u="{svc_type}"></u:GetExternalIPAddress>'
        "</s:Body></s:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(
        ctrl_url,
        data=soap,
        method="POST",
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPACTION": f'"{svc_type}#GetExternalIPAddress"',
        },
    )
    try:
        with opener.open(req, timeout=1.5) as r:
            resp_xml = r.read().decode("utf-8", errors="replace")
        ip_m = re.search(r"<NewExternalIPAddress>\s*([0-9.]+)\s*</NewExternalIPAddress>", resp_xml, re.I)
        if ip_m:
            return svc_type, ctrl_url, ip_m.group(1).strip()
    except Exception:
        pass
    return svc_type, ctrl_url, ""


def _probe_upnp_external_ip(*, timeout_s: float = 1.2) -> tuple[str, str]:
    """Pure-stdlib SSDP M-SEARCH + UPnP IGD GetExternalIPAddress probe (bounded <=1.2s)."""
    _svc, ctrl_url, ext_ip = _discover_upnp_igd(timeout_s=timeout_s)
    return ext_ip, ctrl_url


def try_upnp_add_port_mapping(listen_port: int = 18080, *, lease_duration: int = 3600) -> dict[str, Any]:
    """Attempt router UPnP TCP port mapping for listen_port; honestly reports if WAN IP is private/CGNAT or UPnP absent."""
    svc_type, ctrl_url, ext_ip = _discover_upnp_igd(timeout_s=1.5)
    if not svc_type or not ctrl_url:
        return {
            "ok": False,
            "mapped": False,
            "external_ip": "",
            "reason": "未在局域网发现支持 UPnP 的路由器（可能未开启 UPnP 或当前走了加速器/VPN 虚拟网卡）",
        }
    if not ext_ip or not _is_truly_public_ipv4(ext_ip):
        return {
            "ok": False,
            "mapped": False,
            "external_ip": ext_ip,
            "reason": f"路由器已响应 UPnP，但外网地址为私网/CGNAT（{ext_ip or '未知'}），无法直接从公网访问",
        }
    local_ip = _get_local_lan_ipv4()
    if not local_ip:
        return {
            "ok": False,
            "mapped": False,
            "external_ip": ext_ip,
            "reason": "无法获取本机局域网 IPv4 地址",
        }
    soap = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:AddPortMapping xmlns:u="{svc_type}">'
        "<NewRemoteHost></NewRemoteHost>"
        f"<NewExternalPort>{int(listen_port)}</NewExternalPort>"
        "<NewProtocol>TCP</NewProtocol>"
        f"<NewInternalPort>{int(listen_port)}</NewInternalPort>"
        f"<NewInternalClient>{local_ip}</NewInternalClient>"
        "<NewEnabled>1</NewEnabled>"
        "<NewPortMappingDescription>EdgeDock</NewPortMappingDescription>"
        f"<NewLeaseDuration>{int(lease_duration)}</NewLeaseDuration>"
        "</u:AddPortMapping>"
        "</s:Body></s:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(
        ctrl_url,
        data=soap,
        method="POST",
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPACTION": f'"{svc_type}#AddPortMapping"',
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=2.0) as r:
            code = getattr(r, "status", 200)
        if 200 <= int(code) < 300:
            invalidate_cache()
            return {
                "ok": True,
                "mapped": True,
                "external_ip": ext_ip,
                "local_ip": local_ip,
                "port": int(listen_port),
                "public_url": f"http://{ext_ip}:{int(listen_port)}",
                "reason": f"已通过 UPnP 将公网 {ext_ip}:{int(listen_port)} 映射至本机 {local_ip}:{int(listen_port)}",
            }
    except Exception as exc:
        return {
            "ok": False,
            "mapped": False,
            "external_ip": ext_ip,
            "reason": f"路由器拒绝 UPnP 映射（{exc}），可在路由器后台手动做端口转发",
        }
    return {"ok": False, "mapped": False, "external_ip": ext_ip, "reason": "UPnP 映射未返回成功"}


def probe_direct_ingress(
    routes_path: Path | None = None,
    *,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Detect Tier-1 zero-external-service public ingress (custom direct URL -> global IPv6 -> public UPnP IPv4)."""
    global _CACHE_LOCK_TS, _CACHE_RESULT
    now = time.monotonic()
    if not force_refresh and _CACHE_RESULT is not None and (now - _CACHE_LOCK_TS) < _CACHE_TTL_S:
        return dict(_CACHE_RESULT)

    rp = routes_path or ROUTES_PATH
    cfg: dict[str, Any] = {}
    if rp.exists():
        try:
            cfg = json.loads(rp.read_text(encoding="utf-8-sig"))
        except Exception:
            cfg = {}

    listen_port = int(cfg.get("listen_port") or 18080)
    direct_cfg = cfg.get("direct") if isinstance(cfg.get("direct"), dict) else {}
    enabled = bool(direct_cfg.get("enabled", True))
    custom_url = str(direct_cfg.get("public_url") or "").strip().rstrip("/")
    auto_ipv6 = bool(direct_cfg.get("auto_ipv6", True))
    auto_upnp = bool(direct_cfg.get("auto_upnp", True))
    scheme = str(direct_cfg.get("scheme") or "http").strip().lower()
    if scheme not in ("http", "https"):
        scheme = "http"

    if not enabled:
        res = {
            "id": "direct",
            "tier": 1,
            "name": "直连公网（零外部服务）",
            "mode": "disabled",
            "state": "disabled",
            "online": False,
            "public_url": "",
            "reason": "已在配置中关闭直连层，直接从第 2 层开始",
        }
        _CACHE_RESULT = res
        _CACHE_LOCK_TS = now
        return dict(res)

    # 1. Explicit custom direct / DDNS / self-hosted URL
    if custom_url:
        res = {
            "id": "direct",
            "tier": 1,
            "name": "直连公网（零外部服务）",
            "mode": "custom_direct",
            "state": "online",
            "online": True,
            "public_url": custom_url,
            "reason": "已配置自有公网/DDNS 直连入口（不依赖外部穿透服务）",
        }
        _CACHE_RESULT = res
        _CACHE_LOCK_TS = now
        return dict(res)

    # 2. Global IPv6 direct ingress (zero external SaaS!)
    if auto_ipv6:
        v6_list = detect_global_ipv6_addresses()
        if v6_list:
            v6 = v6_list[0]
            res = {
                "id": "direct",
                "tier": 1,
                "name": "直连公网（零外部服务）",
                "mode": "ipv6_direct",
                "state": "online",
                "online": True,
                "public_url": f"{scheme}://[{v6}]:{listen_port}",
                "ipv6_candidates": v6_list[:4],
                "reason": "检测到公网 IPv6 直连地址（零第三方服务、无限流）",
            }
            _CACHE_RESULT = res
            _CACHE_LOCK_TS = now
            return dict(res)

    # 3. Router UPnP IGD public IPv4 check
    upnp_note = ""
    if auto_upnp:
        ext_ip, _ctrl = _probe_upnp_external_ip(timeout_s=0.9)
        if ext_ip and _is_truly_public_ipv4(ext_ip):
            res = {
                "id": "direct",
                "tier": 1,
                "name": "直连公网（零外部服务）",
                "mode": "upnp_ipv4",
                "state": "online",
                "online": True,
                "public_url": f"{scheme}://{ext_ip}:{listen_port}",
                "external_ipv4": ext_ip,
                "reason": f"检测到公网 IPv4 ({ext_ip}) 与路由器 UPnP（零第三方服务）",
            }
            _CACHE_RESULT = res
            _CACHE_LOCK_TS = now
            return dict(res)
        if ext_ip:
            upnp_note = f"（路由器外网为私网/CGNAT {ext_ip}）"

    # Honest unavailable state -> automatic seamless degradation to Tier 2 (ngrok) & Tier 3 (Cloudflare)
    res = {
        "id": "direct",
        "tier": 1,
        "name": "直连公网（零外部服务）",
        "mode": "unavailable",
        "state": "unavailable",
        "online": False,
        "public_url": "",
        "reason": f"当前网络未检测到公网 IPv6/公网 UPnP{upnp_note}，已自动降级到第 2/3 层（点此卡片可自动探测或配置自有域名）",
    }
    _CACHE_RESULT = res
    _CACHE_LOCK_TS = now
    return dict(res)


def firewall_rule_name(listen_port: int = 18080) -> str:
    return f"EdgeDock-Gateway-{int(listen_port)}"


def firewall_admin_cmd(listen_port: int = 18080) -> str:
    port = int(listen_port)
    name = firewall_rule_name(port)
    return f'netsh advfirewall firewall add rule name="{name}" dir=in action=allow protocol=TCP localport={port}'


def check_windows_firewall_rule(listen_port: int = 18080) -> bool:
    """Read-only check whether the EdgeDock inbound TCP firewall rule exists on Windows."""
    if os.name != "nt":
        return False
    name = firewall_rule_name(listen_port)
    try:
        r = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"],
            capture_output=True,
            text=True,
            timeout=4,
            creationflags=CREATE_NO_WINDOW,
        )
        return r.returncode == 0 and name.lower() in (r.stdout or "").lower()
    except Exception:
        return False


def ensure_windows_firewall_rule(listen_port: int = 18080) -> dict[str, Any]:
    """Ensure inbound Windows Firewall TCP rule for listen_port; honestly reports needs_admin if elevation is required."""
    port = int(listen_port)
    name = firewall_rule_name(port)
    cmd_str = firewall_admin_cmd(port)
    if os.name != "nt":
        return {"ok": True, "status": "skipped", "ready": False, "detail": "非 Windows 环境，跳过 Windows 防火墙配置"}
    if check_windows_firewall_rule(port):
        return {"ok": True, "status": "ok", "ready": True, "detail": f"Windows 防火墙入站规则 {name} 已就绪"}
    try:
        r = subprocess.run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={name}",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                f"localport={port}",
            ],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=CREATE_NO_WINDOW,
        )
        if r.returncode == 0:
            return {"ok": True, "status": "ok", "ready": True, "detail": f"已自动添加 Windows 防火墙入站规则 {name} (TCP {port})"}
        msg = (r.stderr or r.stdout or "").strip().splitlines()
        hint = msg[0][:140] if msg else f"exit={r.returncode}"
        return {
            "ok": False,
            "status": "needs_admin",
            "ready": False,
            "detail": f"当前非管理员权限，无法自动写入防火墙规则（{hint}）；请以管理员身份运行下方命令",
            "admin_cmd": cmd_str,
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": "needs_admin",
            "ready": False,
            "detail": f"调用 netsh 失败（{exc}）；请以管理员身份手动放行端口 {port}",
            "admin_cmd": cmd_str,
        }


def update_ddns(
    provider: str,
    domain: str,
    token: str,
    *,
    ipv4: str = "",
    ipv6: str = "",
    timeout_s: float = 6.0,
) -> dict[str, Any]:
    """Update free DDNS (DuckDNS or Dynv6) over HTTPS; never leaks token in return values."""
    prov = str(provider or "").strip().lower()
    dom = str(domain or "").strip().lower()
    tok = str(token or "").strip()
    if prov not in ("duckdns", "dynv6"):
        return {"ok": False, "error": f"不支持的 DDNS 服务商：{prov}"}
    if not dom or not tok:
        return {"ok": False, "error": "DDNS 域名与 Token 均不能为空"}
    if not ipv4 and not ipv6:
        return {"ok": False, "error": "缺少可用的公网 IPv6 或 IPv4 地址，无法更新 DDNS"}

    if prov == "duckdns":
        sub = dom[:-len(".duckdns.org")] if dom.endswith(".duckdns.org") else dom
        sub = sub.strip(".")
        if not sub or not re.fullmatch(r"[a-z0-9-]+", sub):
            return {"ok": False, "error": "DuckDNS 子域名格式无效"}
        fqdn = f"{sub}.duckdns.org"
        params: dict[str, str] = {"domains": sub, "token": tok}
        if ipv6:
            params["ipv6"] = ipv6
        if ipv4:
            params["ip"] = ipv4
        req_url = "https://www.duckdns.org/update?" + urllib.parse.urlencode(params)
    else:
        fqdn = dom if "." in dom else f"{dom}.dynv6.net"
        if not re.fullmatch(r"[a-z0-9.-]+", fqdn):
            return {"ok": False, "error": "Dynv6 域名格式无效"}
        params = {"hostname": fqdn, "token": tok}
        if ipv6:
            params["ipv6"] = ipv6
        if ipv4:
            params["ipv4"] = ipv4
        req_url = "https://dynv6.com/api/update?" + urllib.parse.urlencode(params)

    req = urllib.request.Request(req_url, headers={"User-Agent": "EdgeDock-DDNS/1.2"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", 200))
            body = resp.read().decode("utf-8", errors="replace").strip()
        if prov == "duckdns":
            ok = status == 200 and body.upper().startswith("OK")
        else:
            ok = status == 200 and ("updated" in body.lower() or "unchanged" in body.lower() or body.upper().startswith("OK"))
        if ok:
            return {"ok": True, "provider": prov, "fqdn": fqdn, "status": status, "response": body[:80]}
        safe_body = body.replace(tok, "***")[:120]
        return {"ok": False, "provider": prov, "fqdn": fqdn, "status": status, "error": f"DDNS 返回异常 (HTTP {status}): {safe_body}"}
    except Exception as exc:
        safe_err = str(exc).replace(tok, "***")[:160]
        return {"ok": False, "provider": prov, "fqdn": fqdn, "error": f"DDNS 请求失败：{safe_err}"}
