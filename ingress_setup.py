"""Three-Tier Ingress Automation & Guided Registration Backend (D:\\pc-edge-gateway\\ingress_setup.py).

Handles automated configuration, local CLI readiness/installation, UPnP port mapping,
and guided registration links for all 3 non-exclusive degradation tiers:
  - Tier 1: Direct Public Ingress (Zero external tunnel SaaS: custom URL / DDNS -> native IPv6 -> UPnP IPv4)
  - Tier 2: ngrok (Free permanent *.ngrok-free.dev domain + authtoken automation)
  - Tier 3: Cloudflare (Permanent Worker discovery + Quick/Named cloudflared tunnel + Worker template kit)

Security discipline:
- Never returns raw ngrok authtokens or Cloudflare register_secret in GET responses.
- Never writes plaintext Bearer tokens or ngrok authtokens into routes.json.
- Atomic temp-file write + os.replace on routes.json.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import direct_ingress
import gateway_daemon
import module_manager
import plane_manager

BASE_DIR = Path(__file__).resolve().parent
ROUTES_PATH = BASE_DIR / "routes.json"
CREATE_NO_WINDOW = 0x08000000
MAX_CUSTOM_INGRESS = 12
_CUSTOM_PROBES: dict[str, dict[str, Any]] = {}

WORKER_TEMPLATE_JS = r"""// EdgeDock Permanent Discovery + Edge Relay + Native Connector OAuth Worker (Cloudflare Workers)
// 1. 在 Cloudflare Dashboard -> Workers & Pages -> 创建 Worker -> 粘贴本代码并 Deploy
// 2. 在 Worker 设置 -> Bindings 中绑定 KV 命名空间，变量名填: RELAY_KV
// 3. 在 Worker 设置 -> Variables & Secrets 中添加 Secret，名称填: REGISTER_SECRET（值填你在 EdgeDock 生成的密钥）
// 特点：
// - 老席位（脚本/CLI）：继续支持 /_resolve 发现与静态 Bearer 边缘 SHA-256 鉴权；
// - 新席位（云端原生连接器）：支持同域 OAuth 2.1 (.well-known/* + /oauth/*) 改写、动态 pcb_at_* 令牌透传、以及边缘多上游故障转移（trycloudflare -> ngrok）。

const ALLOWED_TARGET = /^https:\/\/[a-z0-9-]+\.trycloudflare\.com(\/[a-zA-Z0-9._\/-]*)?$/;
const ALLOWED_RELAY_ORIGIN = /^https:\/\/[a-z0-9-]+\.(ngrok-free\.dev|ngrok-free\.app|ngrok\.app|ngrok\.io)$/;
const SAFE_PATH = /^\/[a-zA-Z0-9._\/-]*$/;
const HEX64 = /^[0-9a-f]{64}$/;
const OAUTH_AT_RE = /^pcb_at_[A-Za-z0-9_-]{32,128}$/;
const TASK_HUB_PUBLIC_GET_RE = /^\/task-hub\/(watch\/[A-Za-z0-9_-]{24,128}(\/feed\.(json|xml)|\/tasks\/[A-Za-z0-9_-]+)?|board|bounty-skill\.md|tasks\/[A-Za-z0-9_-]+|feed\.(json|xml))$/;
const TASK_HUB_PUBLIC_POST_RE = /^\/task-hub\/tasks\/[A-Za-z0-9_-]+\/(comment|deliver)$/;
const TASK_HUB_AUTH_PATH_RE = /^\/task-hub\/(api\/v1(\/.*)?|mcp|member(\/.*)?)$/;
const FAILOVER_STATUSES = new Set([502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530]);
let cache = null;
let cacheTs = 0;

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.byteLength !== bb.byteLength) return false;
  if (typeof crypto?.subtle?.timingSafeEqual === "function") return crypto.subtle.timingSafeEqual(ab, bb);
  let diff = 0;
  for (let i = 0; i < ab.byteLength; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

function jsonResp(obj, status = 200, extraHeaders = null) {
  const headers = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
  if (extraHeaders) Object.assign(headers, extraHeaders);
  return new Response(JSON.stringify(obj), { status, headers });
}

function extractPrefix(rec) {
  const tp = String(rec?.target_path || "/pc-bridge/mcp").trim().replace(/\/+$/, "");
  if (!tp || tp === "/mcp") return "";
  return tp.endsWith("/mcp") ? tp.slice(0, -4) : tp;
}

function buildWwwAuthenticate(origin, rec, errorCode = "") {
  const prefix = extractPrefix(rec);
  const metaUrl = `${origin}${prefix}/.well-known/oauth-protected-resource/mcp`;
  let hdr = `Bearer resource_metadata="${metaUrl}", scope="mcp"`;
  if (errorCode) hdr += `, error="${errorCode}"`;
  return hdr;
}

function isWellKnownDiscovery(pathname, prefix) {
  if (!SAFE_PATH.test(pathname) || pathname.includes("..")) return false;
  if (pathname.startsWith("/.well-known/")) return true;
  if (prefix && pathname.startsWith(prefix + "/.well-known/")) return true;
  return false;
}

function isPublicOAuthEndpoint(method, pathname, prefix) {
  if (!SAFE_PATH.test(pathname) || pathname.includes("..")) return false;
  const base = prefix || "";
  if (pathname === `${base}/oauth/authorize` && (method === "GET" || method === "POST")) return true;
  if (pathname === `${base}/oauth/token` && method === "POST") return true;
  if (pathname === `${base}/oauth/register` && method === "POST") return true;
  return false;
}

function getUpstreamOrigins(rec) {
  const out = [];
  if (rec?.target) {
    try {
      const o = new URL(rec.target).origin;
      if (o && !out.includes(o)) out.push(o);
    } catch {}
  }
  if (rec?.relay_origin && !out.includes(rec.relay_origin)) {
    out.push(rec.relay_origin);
  }
  return out;
}

function rewriteOrigins(text, origins, targetOrigin) {
  let out = text;
  for (const o of origins) {
    if (o && o !== targetOrigin) out = out.split(o).join(targetOrigin);
  }
  return out;
}

function normalizeHashes(body) {
  const out = [];
  if (Array.isArray(body?.token_hashes)) {
    for (const h of body.token_hashes.slice(0, 32)) {
      const s = String(h || "").trim().toLowerCase();
      if (HEX64.test(s) && !out.includes(s)) out.push(s);
    }
  }
  return out;
}

async function loadState(env, force = false) {
  const now = Date.now();
  if (!force && cache && now - cacheTs < 4000) return cache;
  const raw = await env.RELAY_KV.get("state");
  cache = raw ? JSON.parse(raw) : null;
  cacheTs = now;
  return cache;
}

async function verifyBearer(request, rec, { allowOAuthPassthrough = false } = {}) {
  const auth = request.headers.get("authorization") || "";
  if (!auth.startsWith("Bearer ")) return { ok: false, status: 401, error: "Missing Bearer token", errorCode: "" };
  const rawTok = auth.slice(7).trim();
  if (allowOAuthPassthrough && OAUTH_AT_RE.test(rawTok)) {
    return { ok: true, oauthPassthrough: true };
  }
  const hashes = Array.isArray(rec?.token_hashes) ? rec.token_hashes : [];
  if (!hashes.length) return { ok: false, status: 503, error: "Origin offline", errorCode: "" };
  const got = await sha256Hex(rawTok);
  if (!hashes.some((h) => safeEqual(got, h))) return { ok: false, status: 401, error: "Invalid token", errorCode: "invalid_token" };
  return { ok: true };
}

function isTaskHubPublicRead(method, pathname) {
  if (method !== "GET" && method !== "HEAD") return false;
  if (!SAFE_PATH.test(pathname) || pathname.includes("..")) return false;
  return TASK_HUB_PUBLIC_GET_RE.test(pathname);
}

function isTaskHubPublicInteract(method, pathname) {
  if (method !== "POST") return false;
  if (!SAFE_PATH.test(pathname) || pathname.includes("..")) return false;
  return TASK_HUB_PUBLIC_POST_RE.test(pathname);
}

function isTaskHubAuthedPath(pathname) {
  if (!SAFE_PATH.test(pathname) || pathname.includes("..")) return false;
  if (pathname === "/task-hub/internal" || pathname.startsWith("/task-hub/internal/")) return false;
  return TASK_HUB_AUTH_PATH_RE.test(pathname);
}

function authFailureResp(url, rec, auth) {
  const extra = auth.status === 401 ? { "www-authenticate": buildWwwAuthenticate(url.origin, rec, auth.errorCode) } : null;
  return jsonResp({ ok: false, error: auth.error }, auth.status, extra);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/_register") {
      const provided = request.headers.get("x-register-token") || "";
      if (!env.REGISTER_SECRET || !safeEqual(provided, env.REGISTER_SECRET)) return jsonResp({ ok: false, error: "Forbidden" }, 403);
      if (request.method === "DELETE") {
        await env.RELAY_KV.delete("state");
        cache = null;
        return jsonResp({ ok: true });
      }
      if (request.method === "PUT" || request.method === "POST") {
        const body = await request.json().catch(() => null);
        const rawTarget = String(body?.target || "").trim().replace(/\/+$/, "");
        const rawRelay = String(body?.relay_origin || "").trim().replace(/\/+$/, "");
        const rawPath = String(body?.target_path || "/pc-bridge/mcp").trim().replace(/\/+$/, "") || "/pc-bridge/mcp";
        const hashes = normalizeHashes(body);
        if ((rawTarget && !ALLOWED_TARGET.test(rawTarget)) || (rawRelay && !ALLOWED_RELAY_ORIGIN.test(rawRelay)) || !SAFE_PATH.test(rawPath) || (!rawTarget && !rawRelay) || !hashes.length) {
          return jsonResp({ ok: false, error: "Invalid payload" }, 400);
        }
        const ttlS = Math.max(60, Math.min(3600, Math.round(Number(body?.ttl_s) || 1800)));
        const nowMs = Date.now();
        const sortedHashes = [...new Set(hashes)].sort();
        const existing = await env.RELAY_KV.get("state", "json").catch(() => null);
        if (existing && typeof existing === "object") {
          const exHashes = Array.isArray(existing.token_hashes) ? [...new Set(existing.token_hashes)].sort() : [];
          const sameHashes = exHashes.length === sortedHashes.length && exHashes.every((v, i) => v === sortedHashes[i]);
          const sameState =
            String(existing.target || "") === rawTarget &&
            String(existing.relay_origin || "") === rawRelay &&
            String(existing.target_path || "/pc-bridge/mcp") === rawPath &&
            Number(existing.ttl_s || 0) === ttlS &&
            sameHashes;
          const remainingMs = Number(existing.expires_at_ms || 0) - nowMs;
          if (sameState && remainingMs > ttlS * 1000 * 0.25) {
            cache = existing;
            cacheTs = nowMs;
            return jsonResp({ ok: true, skipped: true, target: rawTarget, relay_origin: rawRelay, ttl_s: ttlS });
          }
        }
        const rec = { target: rawTarget, relay_origin: rawRelay, target_path: rawPath, token_hashes: sortedHashes, updated_at: new Date(nowMs).toISOString(), expires_at_ms: nowMs + ttlS * 1000, ttl_s: ttlS };
        await env.RELAY_KV.put("state", JSON.stringify(rec), { expirationTtl: ttlS });
        cache = rec;
        cacheTs = nowMs;
        return jsonResp({ ok: true, target: rawTarget, relay_origin: rawRelay, ttl_s: ttlS });
      }
      return jsonResp({ ok: false, error: "Method not allowed" }, 405);
    }

    if (url.pathname === "/_resolve" && request.method === "GET") {
      const rec = await loadState(env, url.searchParams.get("fresh") === "1");
      if (!rec || (rec.expires_at_ms && Date.now() > Number(rec.expires_at_ms))) return jsonResp({ ok: false, error: "Origin offline" }, 503);
      const auth = await verifyBearer(request, rec);
      if (!auth.ok) return authFailureResp(url, rec, auth);
      if (rec.target) return jsonResp({ ok: true, target: rec.target, relay_mode: false, updated_at: rec.updated_at, ttl_s: rec.ttl_s || 180 });
      if (rec.relay_origin) return jsonResp({ ok: true, target: url.origin + (rec.target_path || "/pc-bridge/mcp"), relay_mode: true, updated_at: rec.updated_at, ttl_s: rec.ttl_s || 180 });
      return jsonResp({ ok: false, error: "Origin offline" }, 503);
    }

    const rec = await loadState(env, false);
    const upstreams = (rec && (!rec.expires_at_ms || Date.now() <= Number(rec.expires_at_ms))) ? getUpstreamOrigins(rec) : [];
    if (upstreams.length > 0) {
      const p = extractPrefix(rec);
      const isDiscovery = request.method === "GET" && isWellKnownDiscovery(url.pathname, p);
      const isOAuthFlow = isPublicOAuthEndpoint(request.method, url.pathname, p);
      const isProtected = p ? (url.pathname === p || url.pathname.startsWith(p + "/")) : false;
      const isTaskHubPublic = isTaskHubPublicRead(request.method, url.pathname) || isTaskHubPublicInteract(request.method, url.pathname);
      const isTaskHubAuthed = isTaskHubAuthedPath(url.pathname);
      if (isDiscovery || isOAuthFlow || isProtected || isTaskHubPublic || isTaskHubAuthed) {
        if (isTaskHubAuthed) {
          const authHdr = (request.headers.get("authorization") || "").trim();
          if (!authHdr) return jsonResp({ ok: false, error: "Missing Authorization header" }, 401);
        } else if (!isDiscovery && !isOAuthFlow && !isTaskHubPublic) {
          const auth = await verifyBearer(request, rec, { allowOAuthPassthrough: true });
          if (!auth.ok) return authFailureResp(url, rec, auth);
        }
        const h = new Headers();
        for (const [k, v] of request.headers.entries()) {
          const lk = k.toLowerCase();
          if (lk !== "host" && lk !== "connection" && lk !== "content-length" && !lk.startsWith("cf-") && !lk.startsWith("x-forwarded-")) h.set(k, v);
        }
        h.set("ngrok-skip-browser-warning", "1");

        let bodyBuf = undefined;
        let canReplay = request.method === "GET" || request.method === "HEAD";
        if (!canReplay) {
          const cl = Number(request.headers.get("content-length") || 0);
          if (upstreams.length > 1 && cl > 0 && cl <= 262144) {
            bodyBuf = await request.arrayBuffer();
            canReplay = true;
          } else {
            bodyBuf = request.body;
          }
        }

        let up = null;
        let usedOrigin = upstreams[0];
        for (let idx = 0; idx < upstreams.length; idx++) {
          const cand = upstreams[idx];
          usedOrigin = cand;
          try {
            const resp = await fetch(cand + url.pathname + url.search, {
              method: request.method,
              headers: h,
              body: bodyBuf,
              redirect: "manual",
            });
            up = resp;
            if (!FAILOVER_STATUSES.has(resp.status) || idx + 1 >= upstreams.length || !canReplay) {
              break;
            }
          } catch {
            if (idx + 1 >= upstreams.length || !canReplay) {
              return jsonResp({ ok: false, error: "Relay upstream unreachable" }, 502);
            }
          }
        }
        if (!up) return jsonResp({ ok: false, error: "Relay upstream unreachable" }, 502);

        const oh = new Headers(up.headers);
        oh.set("cache-control", "no-store");
        oh.set("x-edgedock-relay", "cf-worker");
        oh.set("x-edgedock-upstream", usedOrigin.includes("trycloudflare") ? "cf-tunnel" : "ngrok");
        for (const rh of ["www-authenticate", "location"]) {
          const v = oh.get(rh);
          if (v) oh.set(rh, rewriteOrigins(v, upstreams, url.origin));
        }

        const ct = (oh.get("content-type") || "").toLowerCase();
        if ((isDiscovery || isOAuthFlow) && (ct.includes("application/json") || ct.includes("text/html"))) {
          const txt = await up.text();
          oh.delete("content-length");
          return new Response(rewriteOrigins(txt, upstreams, url.origin), { status: up.status, statusText: up.statusText, headers: oh });
        }
        return new Response(up.body, { status: up.status, statusText: up.statusText, headers: oh });
      }
    }
    return jsonResp({ ok: false, error: "Use GET /_resolve with Bearer token" }, 404);
  },
};
"""


def _read_routes(routes_path: Path | None = None) -> dict[str, Any]:
    rp = routes_path or ROUTES_PATH
    if not rp.exists():
        return {}
    try:
        return json.loads(rp.read_text(encoding="utf-8-sig"))
    except Exception:
        return {}


def _write_routes_atomic(cfg: dict[str, Any], routes_path: Path | None = None) -> None:
    rp = routes_path or ROUTES_PATH
    tmp = rp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, rp)


def _find_ngrok_bin() -> str:
    try:
        p = gateway_daemon.find_ngrok()
        if p:
            return str(p)
    except Exception:
        pass
    return shutil.which("ngrok") or ""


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
    for cand in (
        BASE_DIR / "frpc.exe",
        BASE_DIR / "bin" / "frpc.exe",
        BASE_DIR / "frpc",
    ):
        if cand.is_file():
            return str(cand)
    return ""


def _check_ngrok_authtoken_configured() -> bool:
    """Read-only boolean check whether ngrok local config has a non-empty authtoken (never returns token)."""
    candidates = [
        Path.home() / "AppData" / "Local" / "ngrok" / "ngrok.yml",
        Path.home() / ".config" / "ngrok" / "ngrok.yml",
        Path.home() / ".ngrok2" / "ngrok.yml",
    ]
    for p in candidates:
        if not p.is_file():
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"(?m)^\s*authtoken\s*:\s*['\"]?([^\s'\"#]+)", txt)
            if m and len(m.group(1).strip()) >= 12:
                return True
        except Exception:
            continue
    return False


def _normalize_domain_host(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urlsplit(s)
        return (parsed.hostname or "").strip().lower()
    s = s.split("/", 1)[0].split("?", 1)[0].strip().lower()
    return s


def _normalize_worker_register_url(raw: str) -> str:
    s = str(raw or "").strip().rstrip("/")
    if not s:
        return ""
    if not s.startswith(("http://", "https://")):
        s = "https://" + s
    if not s.endswith("/_register"):
        s = s + "/_register"
    return s


def _fixed_entry_from_register(register_url: str) -> str:
    u = str(register_url or "").strip()
    if u.endswith("/_register"):
        return u[: -len("/_register")]
    return u.rstrip("/")


def _sanitize_ddns(raw: Any) -> dict[str, Any]:
    d = raw if isinstance(raw, dict) else {}
    prov = str(d.get("provider") or "none").strip().lower()
    if prov not in ("none", "duckdns", "dynv6"):
        prov = "none"
    return {
        "provider": prov,
        "domain": str(d.get("domain") or "").strip(),
        "has_token": bool(str(d.get("token") or "").strip()),
        "last_updated_at": str(d.get("last_updated_at") or ""),
        "last_error": str(d.get("last_error") or ""),
    }


VALID_CUSTOM_MODES = ("external_proxy", "cf_named", "frp")
VALID_HEADER_TYPES = ("none", "cf_access", "custom_header")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_FORBIDDEN_CUSTOM_HEADERS = frozenset(
    {
        "host",
        "authorization",
        "cookie",
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-authorization",
        "te",
        "upgrade",
    }
)
_HOST_OR_IP_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")


def _has_control_chars(val: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in val)


def _validate_host_or_ip(raw: str) -> bool:
    s = str(raw or "").strip()
    if not s or _has_control_chars(s) or not _HOST_OR_IP_RE.fullmatch(s):
        return False
    if ".." in s or s.startswith("-") or s.endswith("-"):
        return False
    return True


def _validate_custom_url(raw_url: str) -> tuple[bool, str]:
    s = str(raw_url or "").strip()
    if not s:
        return False, "自定义域名 URL 不能为空"
    if _has_control_chars(s):
        return False, "URL 包含非法控制字符或换行"
    if not s.startswith(("http://", "https://")):
        return False, "仅允许 http:// 或 https:// 地址"
    parsed = urlsplit(s)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "URL 格式无效（缺少主机名）"
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return False, "安全禁止在 URL 中内嵌 user:pass@ 凭据"
    return True, s.rstrip("/")


def _mask_tunnel_config(tcfg: Any) -> dict[str, Any]:
    tc = tcfg if isinstance(tcfg, dict) else {}
    try:
        fport = int(tc.get("frp_server_port") or 7000)
    except Exception:
        fport = 7000
    try:
        rport = int(tc.get("frp_remote_port") or 0)
    except Exception:
        rport = 0
    return {
        "frp_server_addr": str(tc.get("frp_server_addr") or "").strip(),
        "frp_server_port": fport,
        "frp_subdomain": str(tc.get("frp_subdomain") or "").strip(),
        "frp_custom_domain": str(tc.get("frp_custom_domain") or "").strip(),
        "frp_remote_port": rport,
        "has_cf_token": bool(str(tc.get("cf_tunnel_token") or "").strip()),
        "has_frp_token": bool(str(tc.get("frp_token") or "").strip()),
    }


def _mask_auth_headers(acfg: Any) -> dict[str, Any]:
    ac = acfg if isinstance(acfg, dict) else {}
    ht = str(ac.get("header_type") or "none").strip().lower()
    if ht not in VALID_HEADER_TYPES:
        ht = "none"
    return {
        "header_type": ht,
        "cf_access_client_id": str(ac.get("cf_access_client_id") or "").strip(),
        "has_cf_access_secret": bool(str(ac.get("cf_access_client_secret") or "").strip()),
        "custom_header_name": str(ac.get("custom_header_name") or "").strip(),
        "has_custom_header_value": bool(str(ac.get("custom_header_value") or "").strip()),
    }


def _read_live_custom_tunnels_map() -> dict[str, dict[str, Any]]:
    try:
        ts = plane_manager.read_tunnels_state()
        raw = ts.get("custom_tunnels") if isinstance(ts, dict) else None
        if isinstance(raw, list):
            return {str(x.get("id")): x for x in raw if isinstance(x, dict) and x.get("id")}
    except Exception:
        pass
    return {}


def _compute_managed_status(item: dict[str, Any], live_map: dict[str, dict[str, Any]]) -> dict[str, Any]:
    cid = str(item.get("id") or "").strip()
    mode = str(item.get("mode") or "external_proxy").strip().lower()
    if mode not in VALID_CUSTOM_MODES:
        mode = "external_proxy"
    if mode == "external_proxy":
        return {
            "managed": False,
            "cli_installed": True,
            "running": False,
            "pid": None,
            "state": "external",
            "last_error": "",
        }
    tcfg = item.get("tunnel_config") if isinstance(item.get("tunnel_config"), dict) else {}
    live = live_map.get(cid) or {}
    cli_installed = bool(_find_cloudflared_bin()) if mode == "cf_named" else bool(_find_frpc_bin())
    live_running = bool(live.get("running"))
    live_pid = live.get("pid") if live_running else None
    last_err = str(live.get("last_error") or "")

    if live_running and live_pid:
        state = "running"
    elif not cli_installed:
        state = "missing_cli"
    elif mode == "cf_named" and not str(tcfg.get("cf_tunnel_token") or "").strip():
        state = "missing_token"
    elif mode == "frp" and not str(tcfg.get("frp_server_addr") or "").strip():
        state = "missing_token"
    else:
        state = "stopped"

    return {
        "managed": True,
        "cli_installed": cli_installed,
        "running": live_running,
        "pid": live_pid,
        "state": state,
        "last_error": last_err,
    }


def _format_sanitized_custom_entry(item: dict[str, Any], live_map: dict[str, dict[str, Any]]) -> dict[str, Any]:
    cid = str(item.get("id") or "").strip()
    url = str(item.get("url") or "").strip().rstrip("/")
    mode = str(item.get("mode") or "external_proxy").strip().lower()
    if mode not in VALID_CUSTOM_MODES:
        mode = "external_proxy"
    return {
        "id": cid,
        "label": str(item.get("label") or "").strip() or (urlsplit(url).hostname or cid),
        "mode": mode,
        "url": url,
        "enabled": bool(item.get("enabled", True)),
        "note": str(item.get("note") or "").strip(),
        "tunnel_config_masked": _mask_tunnel_config(item.get("tunnel_config")),
        "auth_headers_masked": _mask_auth_headers(item.get("auth_headers")),
        "managed_status": _compute_managed_status(item, live_map),
        "last_probe": dict(_CUSTOM_PROBES[cid]) if cid in _CUSTOM_PROBES else None,
    }


def list_custom_ingress(routes_path: Path | None = None) -> list[dict[str, Any]]:
    rp = routes_path or ROUTES_PATH
    cfg = _read_routes(rp)
    raw_list = cfg.get("custom_ingress") if isinstance(cfg.get("custom_ingress"), list) else []
    live_map = _read_live_custom_tunnels_map()
    out: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("id") or "").strip()
        url = str(item.get("url") or "").strip().rstrip("/")
        if not cid or not url:
            continue
        out.append(_format_sanitized_custom_entry(item, live_map))
    return out


def _pick_field(payload: dict[str, Any], nested: dict[str, Any], key: str) -> tuple[bool, Any]:
    if key in payload:
        return True, payload.get(key)
    if key in nested:
        return True, nested.get(key)
    return False, None


def save_custom_ingress(payload: dict[str, Any], routes_path: Path | None = None) -> dict[str, Any]:
    rp = routes_path or ROUTES_PATH
    ok_u, res_u = _validate_custom_url(str(payload.get("url") or ""))
    if not ok_u:
        return {"ok": False, "error": res_u}
    clean_url = res_u
    label = str(payload.get("label") or "").strip()[:64] or (urlsplit(clean_url).hostname or "Custom")
    note = str(payload.get("note") or "").strip()[:200]
    enabled = bool(payload.get("enabled", True))
    req_id = str(payload.get("id") or "").strip()

    cfg = _read_routes(rp)
    raw_list = [x for x in (cfg.get("custom_ingress") or []) if isinstance(x, dict)]
    existing_ids = {str(x.get("id") or "").strip() for x in raw_list}

    idx = -1
    if req_id:
        for i, item in enumerate(raw_list):
            if str(item.get("id") or "").strip() == req_id:
                idx = i
                break

    old_item = raw_list[idx] if idx >= 0 else {}
    old_tcfg = dict(old_item.get("tunnel_config") or {}) if isinstance(old_item.get("tunnel_config"), dict) else {}
    old_acfg = dict(old_item.get("auth_headers") or {}) if isinstance(old_item.get("auth_headers"), dict) else {}

    raw_mode = str(payload.get("mode") if "mode" in payload else old_item.get("mode") or "external_proxy").strip().lower()
    if raw_mode not in VALID_CUSTOM_MODES:
        return {"ok": False, "error": f"不支持的自定义域名模式：{raw_mode}"}

    in_tcfg = payload.get("tunnel_config") if isinstance(payload.get("tunnel_config"), dict) else {}
    in_acfg = payload.get("auth_headers") if isinstance(payload.get("auth_headers"), dict) else {}

    # --- Build & validate tunnel_config ---
    tcfg = dict(old_tcfg)
    has_cf_tok, val_cf_tok = _pick_field(payload, in_tcfg, "cf_tunnel_token")
    if bool(payload.get("clear_cf_token")) or bool(in_tcfg.get("clear_cf_token")):
        tcfg["cf_tunnel_token"] = ""
    elif has_cf_tok:
        s_cf = str(val_cf_tok or "").strip()
        if s_cf:
            if _has_control_chars(s_cf):
                return {"ok": False, "error": "Cloudflare Tunnel Token 包含非法控制字符"}
            tcfg["cf_tunnel_token"] = s_cf

    has_faddr, val_faddr = _pick_field(payload, in_tcfg, "frp_server_addr")
    if has_faddr:
        s_addr = str(val_faddr or "").strip()
        if s_addr and not _validate_host_or_ip(s_addr):
            return {"ok": False, "error": "FRP 服务端地址格式无效"}
        tcfg["frp_server_addr"] = s_addr

    has_fport, val_fport = _pick_field(payload, in_tcfg, "frp_server_port")
    if has_fport or "frp_server_port" not in tcfg:
        raw_p = val_fport if has_fport and str(val_fport or "").strip() != "" else tcfg.get("frp_server_port", 7000)
        try:
            fport = int(raw_p)
        except Exception:
            return {"ok": False, "error": "FRP 服务端端口必须为 1..65535 整数"}
        if not (1 <= fport <= 65535):
            return {"ok": False, "error": "FRP 服务端端口必须为 1..65535 整数"}
        tcfg["frp_server_port"] = fport

    has_ftok, val_ftok = _pick_field(payload, in_tcfg, "frp_token")
    if bool(payload.get("clear_frp_token")) or bool(in_tcfg.get("clear_frp_token")):
        tcfg["frp_token"] = ""
    elif has_ftok:
        s_ft = str(val_ftok or "").strip()
        if s_ft:
            if _has_control_chars(s_ft):
                return {"ok": False, "error": "FRP Token 包含非法控制字符"}
            tcfg["frp_token"] = s_ft

    has_fsub, val_fsub = _pick_field(payload, in_tcfg, "frp_subdomain")
    if has_fsub:
        s_sub = str(val_fsub or "").strip()
        if s_sub and not re.fullmatch(r"[A-Za-z0-9-]{1,63}", s_sub):
            return {"ok": False, "error": "FRP 子域名格式无效"}
        tcfg["frp_subdomain"] = s_sub

    has_fdom, val_fdom = _pick_field(payload, in_tcfg, "frp_custom_domain")
    if has_fdom:
        s_dom = str(val_fdom or "").strip()
        if s_dom and not _validate_host_or_ip(s_dom):
            return {"ok": False, "error": "FRP 自定义域名格式无效"}
        tcfg["frp_custom_domain"] = s_dom

    has_frport, val_frport = _pick_field(payload, in_tcfg, "frp_remote_port")
    if has_frport:
        raw_rp = str(val_frport or "").strip()
        if raw_rp == "" or raw_rp == "0":
            tcfg["frp_remote_port"] = 0
        else:
            try:
                rport = int(raw_rp)
            except Exception:
                return {"ok": False, "error": "FRP 远程端口必须为 0 或 1..65535"}
            if not (1 <= rport <= 65535):
                return {"ok": False, "error": "FRP 远程端口必须为 0 或 1..65535"}
            tcfg["frp_remote_port"] = rport

    if raw_mode == "frp" and tcfg.get("frp_server_addr") and not _validate_host_or_ip(str(tcfg["frp_server_addr"])):
        return {"ok": False, "error": "FRP 服务端地址格式无效"}

    # --- Build & validate auth_headers ---
    acfg = dict(old_acfg)
    has_ht, val_ht = _pick_field(payload, in_acfg, "header_type")
    htype = str(val_ht if has_ht else acfg.get("header_type") or "none").strip().lower()
    if htype not in VALID_HEADER_TYPES:
        return {"ok": False, "error": f"不支持的前置鉴权头类型：{htype}"}
    acfg["header_type"] = htype

    has_cid, val_cid = _pick_field(payload, in_acfg, "cf_access_client_id")
    if has_cid:
        s_cid = str(val_cid or "").strip()
        if _has_control_chars(s_cid):
            return {"ok": False, "error": "CF-Access-Client-Id 包含非法控制字符"}
        acfg["cf_access_client_id"] = s_cid

    has_csec, val_csec = _pick_field(payload, in_acfg, "cf_access_client_secret")
    if bool(payload.get("clear_cf_access_secret")) or bool(in_acfg.get("clear_cf_access_secret")):
        acfg["cf_access_client_secret"] = ""
    elif has_csec:
        s_cs = str(val_csec or "").strip()
        if s_cs:
            if _has_control_chars(s_cs):
                return {"ok": False, "error": "CF-Access-Client-Secret 包含非法控制字符"}
            acfg["cf_access_client_secret"] = s_cs

    has_hname, val_hname = _pick_field(payload, in_acfg, "custom_header_name")
    if has_hname:
        s_hn = str(val_hname or "").strip()
        if s_hn:
            if not _HEADER_NAME_RE.fullmatch(s_hn):
                return {"ok": False, "error": "自定义 Header 名称仅允许字母、数字和连字符"}
            if s_hn.lower() in _FORBIDDEN_CUSTOM_HEADERS:
                return {"ok": False, "error": f"安全禁止覆盖保留 HTTP Header：{s_hn}"}
        acfg["custom_header_name"] = s_hn

    has_hval, val_hval = _pick_field(payload, in_acfg, "custom_header_value")
    if bool(payload.get("clear_custom_header_value")) or bool(in_acfg.get("clear_custom_header_value")):
        acfg["custom_header_value"] = ""
    elif has_hval:
        s_hv = str(val_hval or "").strip()
        if s_hv:
            if _has_control_chars(s_hv):
                return {"ok": False, "error": "自定义 Header 值禁止包含换行或控制字符"}
            acfg["custom_header_value"] = s_hv

    if htype == "custom_header":
        cur_hn = str(acfg.get("custom_header_name") or "").strip()
        if cur_hn:
            if not _HEADER_NAME_RE.fullmatch(cur_hn) or cur_hn.lower() in _FORBIDDEN_CUSTOM_HEADERS:
                return {"ok": False, "error": f"非法自定义 Header 名称：{cur_hn}"}

    if idx < 0:
        if len(raw_list) >= MAX_CUSTOM_INGRESS:
            return {"ok": False, "error": f"自定义域名最多支持 {MAX_CUSTOM_INGRESS} 条"}
        if req_id and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", req_id) and req_id not in existing_ids:
            cid = req_id
        else:
            cid = f"custom_{secrets.token_hex(4)}"
            while cid in existing_ids:
                cid = f"custom_{secrets.token_hex(4)}"
        entry = {
            "id": cid,
            "label": label,
            "mode": raw_mode,
            "url": clean_url,
            "enabled": enabled,
            "note": note,
            "tunnel_config": tcfg,
            "auth_headers": acfg,
        }
        raw_list.append(entry)
    else:
        cid = req_id
        entry = {
            "id": cid,
            "label": label,
            "mode": raw_mode,
            "url": clean_url,
            "enabled": enabled,
            "note": note,
            "tunnel_config": tcfg,
            "auth_headers": acfg,
        }
        raw_list[idx] = entry

    cfg["custom_ingress"] = raw_list
    _write_routes_atomic(cfg, rp)
    custom_list = list_custom_ingress(rp)
    enriched = next((x for x in custom_list if x["id"] == cid), _format_sanitized_custom_entry(entry, _read_live_custom_tunnels_map()))
    return {
        "ok": True,
        "entry": enriched,
        "custom": custom_list,
        "config": get_sanitized_ingress_config(rp),
    }


def delete_custom_ingress(entry_id: str, routes_path: Path | None = None) -> dict[str, Any]:
    rp = routes_path or ROUTES_PATH
    cid = str(entry_id or "").strip()
    if not cid:
        return {"ok": False, "error": "缺少自定义域名 id"}
    cfg = _read_routes(rp)
    raw_list = [x for x in (cfg.get("custom_ingress") or []) if isinstance(x, dict)]
    new_list = [x for x in raw_list if str(x.get("id") or "").strip() != cid]
    deleted = len(new_list) != len(raw_list)
    if deleted:
        cfg["custom_ingress"] = new_list
        _write_routes_atomic(cfg, rp)
        _CUSTOM_PROBES.pop(cid, None)
        # Also remove any stale generated frpc toml immediately
        safe_id = "".join(ch for ch in cid if ch.isalnum() or ch in ("_", "-"))
        if safe_id:
            try:
                (BASE_DIR / ".runtime_frp" / f"frpc_{safe_id}.toml").unlink(missing_ok=True)
            except Exception:
                pass
    return {
        "ok": True,
        "deleted": deleted,
        "custom": list_custom_ingress(rp),
        "config": get_sanitized_ingress_config(rp),
    }


def restart_custom_ingress(entry_id: str, routes_path: Path | None = None) -> dict[str, Any]:
    rp = routes_path or ROUTES_PATH
    cid = str(entry_id or "").strip()
    custom_list = list_custom_ingress(rp)
    target = next((x for x in custom_list if x["id"] == cid), None)
    if not target:
        return {"ok": False, "error": f"未找到自定义域名 id: {cid}"}
    if target.get("mode") == "external_proxy":
        return {"ok": False, "error": "外部反代模式不由 EdgeDock 托管进程，无需重启隧道"}
    safe_id = "".join(ch for ch in cid if ch.isalnum() or ch in ("_", "-"))
    if not safe_id:
        return {"ok": False, "error": "无效的自定义域名 id"}
    sig = BASE_DIR / f".restart_custom_{safe_id}"
    sig.write_text("restart\n", encoding="utf-8")
    return {
        "ok": True,
        "id": cid,
        "signaled": True,
        "managed_status": target.get("managed_status") or {},
        "custom": custom_list,
    }


def _collect_entry_secrets(raw_entry: dict[str, Any]) -> list[str]:
    out: list[str] = []
    tcfg = raw_entry.get("tunnel_config") if isinstance(raw_entry.get("tunnel_config"), dict) else {}
    acfg = raw_entry.get("auth_headers") if isinstance(raw_entry.get("auth_headers"), dict) else {}
    for s in (
        tcfg.get("cf_tunnel_token"),
        tcfg.get("frp_token"),
        acfg.get("cf_access_client_secret"),
        acfg.get("custom_header_value"),
    ):
        sv = str(s or "").strip()
        if sv and sv not in out:
            out.append(sv)
    return out


def _redact_secrets(text: str, secret_vals: list[str]) -> str:
    res = str(text or "")
    for sv in secret_vals:
        if sv:
            res = res.replace(sv, "***")
    return res


def probe_custom_ingress(
    entry_id: str,
    routes_path: Path | None = None,
    *,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    rp = routes_path or ROUTES_PATH
    cid = str(entry_id or "").strip()
    cfg = _read_routes(rp)
    raw_list = [x for x in (cfg.get("custom_ingress") or []) if isinstance(x, dict)]
    raw_target = next((x for x in raw_list if str(x.get("id") or "").strip() == cid), None)
    if not raw_target:
        return {"ok": False, "error": f"未找到自定义域名 id: {cid}"}

    base_url = str(raw_target.get("url") or "").strip().rstrip("/")
    parsed = urlsplit(base_url)
    candidates: list[str] = []
    if not parsed.path.rstrip("/").endswith("/health"):
        candidates.append(f"{base_url}/health")
    candidates.append(base_url)

    req_headers: dict[str, str] = {
        "User-Agent": "EdgeDock-Probe/1.2",
        "ngrok-skip-browser-warning": "1",
    }
    acfg = raw_target.get("auth_headers") if isinstance(raw_target.get("auth_headers"), dict) else {}
    htype = str(acfg.get("header_type") or "none").strip().lower()
    if htype == "cf_access":
        cf_id = str(acfg.get("cf_access_client_id") or "").strip()
        cf_sec = str(acfg.get("cf_access_client_secret") or "").strip()
        if cf_id:
            req_headers["CF-Access-Client-Id"] = cf_id
        if cf_sec:
            req_headers["CF-Access-Client-Secret"] = cf_sec
    elif htype == "custom_header":
        hn = str(acfg.get("custom_header_name") or "").strip()
        hv = str(acfg.get("custom_header_value") or "").strip()
        if hn and hv and _HEADER_NAME_RE.fullmatch(hn) and hn.lower() not in _FORBIDDEN_CUSTOM_HEADERS and not _has_control_chars(hv):
            req_headers[hn] = hv

    secret_vals = _collect_entry_secrets(raw_target)
    t0 = time.monotonic()
    last_status = 0
    last_error = ""
    probe_ok = False
    deadline = t0 + max(1.0, float(timeout_s))

    for idx_c, url_c in enumerate(candidates):
        rem = max(0.5, deadline - time.monotonic())
        req = urllib.request.Request(url_c, method="GET", headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=rem) as resp:
                code = int(getattr(resp, "status", 200))
                last_status = code
                if 200 <= code < 400:
                    probe_ok = True
                    last_error = ""
                    break
                last_error = f"HTTP {code}"
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            last_status = code
            if idx_c == 0 and len(candidates) > 1 and code in (404, 405):
                continue
            if url_c == base_url and code in (401, 403, 405):
                probe_ok = True
                last_error = ""
                break
            last_error = f"HTTP {code}"
            break
        except Exception as exc:
            last_error = _redact_secrets(f"{type(exc).__name__}: {exc}", secret_vals)[:160]
            if idx_c == 0 and len(candidates) > 1:
                continue
            break

    latency_ms = max(1, int((time.monotonic() - t0) * 1000))
    probe = {
        "ok": probe_ok,
        "status": last_status,
        "latency_ms": latency_ms,
        "error": last_error,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    _CUSTOM_PROBES[cid] = probe
    return {
        "ok": True,
        "id": cid,
        "probe": probe,
        "custom": list_custom_ingress(rp),
    }


def get_sanitized_ingress_config(
    routes_path: Path | None = None,
    *,
    force_direct_probe: bool = False,
) -> dict[str, Any]:
    """Return full sanitized config, CLI readiness, and guided registration links for all 4 tiers."""
    rp = routes_path or ROUTES_PATH
    cfg = _read_routes(rp)
    listen_host = str(cfg.get("listen_host") or "127.0.0.1")
    listen_port = int(cfg.get("listen_port") or 18080)

    # Tier 1: Direct
    direct_cfg = cfg.get("direct") if isinstance(cfg.get("direct"), dict) else {}
    direct_probe = direct_ingress.probe_direct_ingress(routes_path=rp, force_refresh=force_direct_probe)
    fw_ready = direct_ingress.check_windows_firewall_rule(listen_port)

    # Tier 2: ngrok
    tunnel_cfg = cfg.get("tunnel") if isinstance(cfg.get("tunnel"), dict) else {}
    ngrok_bin = _find_ngrok_bin()
    ngrok_domain = str(tunnel_cfg.get("ngrok_domain") or "").strip()
    if not ngrok_domain:
        pub = str(cfg.get("public_url") or "").strip()
        if "ngrok" in pub.lower():
            ngrok_domain = _normalize_domain_host(pub)

    # Tier 3: Cloudflare
    cf_bin = _find_cloudflared_bin()
    extra_list = cfg.get("extra_tunnels") if isinstance(cfg.get("extra_tunnels"), list) else []
    cf_entry: dict[str, Any] = {}
    for et in extra_list:
        if isinstance(et, dict) and (str(et.get("provider") or "").lower() == "cloudflared" or str(et.get("id") or "") == "cf_quick"):
            cf_entry = et
            break
    disc = cf_entry.get("discovery") if isinstance(cf_entry.get("discovery"), dict) else {}
    reg_url = str(disc.get("register_url") or "").strip()
    reg_secret = str(disc.get("register_secret") or "").strip()
    secret_ok = bool(reg_secret) and not reg_secret.startswith("REPLACE_WITH")

    return {
        "ok": True,
        "gateway_dir": str(BASE_DIR),
        "console_url": f"http://{str(cfg.get('console_host') or '127.0.0.1')}:{int(cfg.get('console_port') or 18081)}",
        "listen_port": listen_port,
        "winget_available": bool(shutil.which("winget")),
        "direct": {
            "enabled": bool(direct_cfg.get("enabled", True)),
            "public_url": str(direct_cfg.get("public_url") or "").strip(),
            "auto_ipv6": bool(direct_cfg.get("auto_ipv6", True)),
            "auto_upnp": bool(direct_cfg.get("auto_upnp", True)),
            "scheme": str(direct_cfg.get("scheme") or "http").strip().lower(),
            "listen_host": listen_host,
            "firewall_ready": fw_ready,
            "ddns": _sanitize_ddns(direct_cfg.get("ddns")),
            "probe": direct_probe,
            "guides": [
                {"label": "免费 IPv6 动态域名（Dynv6）", "url": "https://dynv6.com/"},
                {"label": "免费动态域名（DuckDNS）", "url": "https://www.duckdns.org/"},
            ],
        },
        "ngrok": {
            "cli_installed": bool(ngrok_bin),
            "cli_path": ngrok_bin,
            "authtoken_configured": _check_ngrok_authtoken_configured(),
            "domain": ngrok_domain,
            "public_url": str(cfg.get("public_url") or "").strip(),
            "guides": [
                {"label": "① 注册 / 登录 ngrok 账号", "url": "https://dashboard.ngrok.com/signup"},
                {"label": "② 复制 Authtoken", "url": "https://dashboard.ngrok.com/get-started/your-authtoken"},
                {"label": "③ 领取 1 个永久免费域名", "url": "https://dashboard.ngrok.com/domains"},
            ],
        },
        "cloudflare": {
            "cli_installed": bool(cf_bin),
            "cli_path": cf_bin,
            "enabled": bool(cf_entry.get("enabled", False)) if cf_entry else False,
            "id": str(cf_entry.get("id") or "cf_quick"),
            "protocol": str(cf_entry.get("protocol") or "http2"),
            "rate_limit_cooldown_s": int(cf_entry.get("rate_limit_cooldown_s") or 600),
            "worker_url": _fixed_entry_from_register(reg_url),
            "register_url": reg_url,
            "register_secret_configured": secret_ok,
            "target_path": str(disc.get("target_path") or "/pc-bridge/mcp"),
            "heartbeat_ttl_s": int(disc.get("heartbeat_ttl_s") or 1800),
            "token_hashes_count": len(disc.get("token_hashes") or []),
            "guides": [
                {"label": "① 注册 / 登录 Cloudflare", "url": "https://dash.cloudflare.com/sign-up"},
                {"label": "② 创建免费 Workers 永久入口", "url": "https://dash.cloudflare.com/?to=/:account/workers-and-pages"},
                {"label": "③ Zero Trust 控制台（进阶）", "url": "https://one.dash.cloudflare.com/"},
            ],
        },
        "custom": list_custom_ingress(rp),
    }


def save_direct_config(payload: dict[str, Any], routes_path: Path | None = None) -> dict[str, Any]:
    rp = routes_path or ROUTES_PATH
    cfg = _read_routes(rp)
    direct_cfg = dict(cfg.get("direct") or {}) if isinstance(cfg.get("direct"), dict) else {}

    if "enabled" in payload:
        direct_cfg["enabled"] = bool(payload["enabled"])
    if "auto_ipv6" in payload:
        direct_cfg["auto_ipv6"] = bool(payload["auto_ipv6"])
    if "auto_upnp" in payload:
        direct_cfg["auto_upnp"] = bool(payload["auto_upnp"])
    if "scheme" in payload:
        sc = str(payload.get("scheme") or "http").strip().lower()
        direct_cfg["scheme"] = sc if sc in ("http", "https") else "http"
    if "public_url" in payload:
        pu = str(payload.get("public_url") or "").strip().rstrip("/")
        if pu and not pu.startswith(("http://", "https://")):
            pu = f"{direct_cfg.get('scheme', 'https')}://{pu}"
        direct_cfg["public_url"] = pu
    if "listen_host" in payload:
        lh = str(payload.get("listen_host") or "").strip()
        if lh in ("0.0.0.0", "127.0.0.1"):
            cfg["listen_host"] = lh
    if "ddns" in payload and isinstance(payload["ddns"], dict):
        old_ddns = dict(direct_cfg.get("ddns") or {}) if isinstance(direct_cfg.get("ddns"), dict) else {}
        in_ddns = payload["ddns"]
        prov = str(in_ddns.get("provider") or old_ddns.get("provider") or "none").strip().lower()
        if prov not in ("none", "duckdns", "dynv6"):
            prov = "none"
        new_ddns = dict(old_ddns)
        new_ddns["provider"] = prov
        if "domain" in in_ddns:
            new_ddns["domain"] = str(in_ddns.get("domain") or "").strip()
        tok = str(in_ddns.get("token") or "").strip()
        if tok:
            new_ddns["token"] = tok
        direct_cfg["ddns"] = new_ddns

    cfg["direct"] = direct_cfg
    _write_routes_atomic(cfg, rp)
    direct_ingress.invalidate_cache()
    probe = direct_ingress.probe_direct_ingress(routes_path=rp, force_refresh=True)
    safe_direct = dict(direct_cfg)
    if "ddns" in safe_direct:
        safe_direct["ddns"] = _sanitize_ddns(safe_direct.get("ddns"))
    return {"ok": True, "direct": safe_direct, "probe": probe}


def oneclick_setup_direct(payload: dict[str, Any], routes_path: Path | None = None) -> dict[str, Any]:
    """Step-by-step honest one-click setup for free local public penetration (Tier 1 + free fallback)."""
    rp = routes_path or ROUTES_PATH
    cfg = _read_routes(rp)
    listen_port = int(cfg.get("listen_port") or 18080)
    direct_cfg = dict(cfg.get("direct") or {}) if isinstance(cfg.get("direct"), dict) else {}
    direct_cfg.setdefault("enabled", True)
    direct_cfg.setdefault("auto_ipv6", True)
    direct_cfg.setdefault("auto_upnp", True)
    scheme = str(direct_cfg.get("scheme") or "http").strip().lower()
    if scheme not in ("http", "https"):
        scheme = "http"

    bind_all = bool(payload.get("bind_all", True))
    enable_firewall = bool(payload.get("enable_firewall", True))
    fallback_free_tunnel = bool(payload.get("fallback_free_tunnel", True))

    steps: list[dict[str, Any]] = []
    cfg_dirty = False

    # Step 1: listen_bind (console_server.py :18081 ALWAYS stays bound to 127.0.0.1!)
    cur_host = str(cfg.get("listen_host") or "127.0.0.1")
    if bind_all:
        if cur_host != "0.0.0.0":
            cfg["listen_host"] = "0.0.0.0"
            cfg_dirty = True
            steps.append(
                {
                    "id": "listen_bind",
                    "title": "开放本机全网卡监听 (0.0.0.0)",
                    "status": "ok",
                    "detail": f"已将网关数据面 listen_host 更新为 0.0.0.0:{listen_port}（控制台 :18081 仍严格锁定 127.0.0.1）；重启本地转发服务后生效",
                }
            )
        else:
            steps.append(
                {
                    "id": "listen_bind",
                    "title": "开放本机全网卡监听 (0.0.0.0)",
                    "status": "ok",
                    "detail": f"网关数据面已配置为 0.0.0.0:{listen_port}（控制台 :18081 严格锁定 127.0.0.1）",
                }
            )
    else:
        steps.append(
            {
                "id": "listen_bind",
                "title": "开放本机全网卡监听 (0.0.0.0)",
                "status": "skipped",
                "detail": f"未勾选全网卡监听，保持当前 listen_host={cur_host}",
            }
        )

    # Step 2: Windows Firewall
    if enable_firewall:
        fw_res = direct_ingress.ensure_windows_firewall_rule(listen_port)
        fw_step: dict[str, Any] = {
            "id": "firewall",
            "title": f"放行 Windows 防火墙端口 ({listen_port})",
            "status": str(fw_res.get("status") or "error"),
            "detail": str(fw_res.get("detail") or ""),
        }
        if fw_res.get("admin_cmd"):
            fw_step["admin_cmd"] = str(fw_res["admin_cmd"])
        steps.append(fw_step)
    else:
        fw_ok = direct_ingress.check_windows_firewall_rule(listen_port)
        steps.append(
            {
                "id": "firewall",
                "title": f"检查 Windows 防火墙端口 ({listen_port})",
                "status": "ok" if fw_ok else "skipped",
                "detail": "防火墙放行规则已存在" if fw_ok else "已跳过自动放行防火墙",
            }
        )

    if cfg_dirty:
        cfg["direct"] = direct_cfg
        _write_routes_atomic(cfg, rp)
        cfg_dirty = False

    # Step 3: IPv6 + UPnP IGD probe
    v6_list = direct_ingress.detect_global_ipv6_addresses()
    upnp_res = direct_ingress.try_upnp_add_port_mapping(listen_port=listen_port)
    direct_ingress.invalidate_cache()
    probe = direct_ingress.probe_direct_ingress(routes_path=rp, force_refresh=True)

    pub_v6 = v6_list[0] if v6_list else ""
    pub_v4 = str(upnp_res.get("external_ip") or "") if upnp_res.get("mapped") else str(probe.get("external_ipv4") or "")
    has_direct_net = bool(pub_v6 or pub_v4)
    cgnat_detected = not has_direct_net

    final_public_url = str(probe.get("public_url") or "")
    if has_direct_net:
        parts: list[str] = []
        if pub_v6:
            parts.append(f"公网 IPv6: {pub_v6}")
        if pub_v4:
            parts.append(f"UPnP 公网 IPv4: {pub_v4}")
        steps.append(
            {
                "id": "ipv6_upnp",
                "title": "探测公网 IPv6 与路由器 UPnP",
                "status": "ok",
                "detail": "；".join(parts),
            }
        )
    else:
        steps.append(
            {
                "id": "ipv6_upnp",
                "title": "探测公网 IPv6 与路由器 UPnP",
                "status": "warn",
                "detail": f"未检测到公网 IPv6 且 {upnp_res.get('reason') or 'UPnP 不可用'}（疑似 CGNAT / 私网环境，无法纯直连）",
            }
        )

    # Step 4: DDNS (DuckDNS / Dynv6)
    old_ddns = dict(direct_cfg.get("ddns") or {}) if isinstance(direct_cfg.get("ddns"), dict) else {}
    in_prov = str(payload.get("ddns_provider") or "").strip().lower()
    ddns_provider = in_prov if in_prov in ("none", "duckdns", "dynv6") else str(old_ddns.get("provider") or "none").strip().lower()
    if ddns_provider not in ("none", "duckdns", "dynv6"):
        ddns_provider = "none"

    if ddns_provider in ("duckdns", "dynv6"):
        ddns_domain = str(payload.get("ddns_domain") if "ddns_domain" in payload else old_ddns.get("domain") or "").strip()
        ddns_token = str(payload.get("ddns_token") or "").strip() or str(old_ddns.get("token") or "").strip()
        new_ddns = dict(old_ddns)
        new_ddns["provider"] = ddns_provider
        new_ddns["domain"] = ddns_domain
        if ddns_token:
            new_ddns["token"] = ddns_token

        if not ddns_domain or not ddns_token:
            new_ddns["last_error"] = "请填写完整 DDNS 域名与 Token"
            direct_cfg["ddns"] = new_ddns
            cfg_dirty = True
            steps.append(
                {
                    "id": "ddns",
                    "title": f"绑定免费 DDNS ({ddns_provider})",
                    "status": "warn",
                    "detail": "已保存服务商设置，但缺少域名或 Token，暂未执行更新",
                }
            )
        elif cgnat_detected:
            new_ddns["last_error"] = "当前网络为 CGNAT/无公网 IP，跳过 DDNS 更新"
            direct_cfg["ddns"] = new_ddns
            cfg_dirty = True
            steps.append(
                {
                    "id": "ddns",
                    "title": f"绑定免费 DDNS ({ddns_provider})",
                    "status": "warn",
                    "detail": "已保存 DDNS 配置，但因当前无公网 IPv6/IPv4（CGNAT），暂无法更新解析记录",
                }
            )
        else:
            ddns_res = direct_ingress.update_ddns(ddns_provider, ddns_domain, ddns_token, ipv4=pub_v4, ipv6=pub_v6)
            if ddns_res.get("ok"):
                fqdn = str(ddns_res.get("fqdn") or ddns_domain)
                ddns_url = f"{scheme}://{fqdn}:{listen_port}"
                direct_cfg["public_url"] = ddns_url
                new_ddns["last_updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                new_ddns["last_error"] = ""
                direct_cfg["ddns"] = new_ddns
                cfg_dirty = True
                final_public_url = ddns_url
                steps.append(
                    {
                        "id": "ddns",
                        "title": f"绑定免费 DDNS ({ddns_provider})",
                        "status": "ok",
                        "detail": f"DDNS 更新成功，已将直连入口设为 {ddns_url}",
                    }
                )
            else:
                err_msg = str(ddns_res.get("error") or "DDNS 更新失败")
                new_ddns["last_error"] = err_msg
                direct_cfg["ddns"] = new_ddns
                cfg_dirty = True
                steps.append(
                    {
                        "id": "ddns",
                        "title": f"绑定免费 DDNS ({ddns_provider})",
                        "status": "error",
                        "detail": err_msg,
                    }
                )
    else:
        if in_prov == "none" and old_ddns.get("provider") not in (None, "", "none"):
            old_ddns["provider"] = "none"
            direct_cfg["ddns"] = old_ddns
            cfg_dirty = True
        steps.append(
            {
                "id": "ddns",
                "title": "免费 DDNS 绑定",
                "status": "skipped",
                "detail": "未启用 DDNS（可随时选用 DuckDNS 或 Dynv6）",
            }
        )

    # Step 5: Free zero-account Cloudflare Quick Tunnel fallback when CGNAT detected
    if cgnat_detected and fallback_free_tunnel:
        cf_bin = _find_cloudflared_bin()
        extra_list = list(cfg.get("extra_tunnels") or []) if isinstance(cfg.get("extra_tunnels"), list) else []
        cf_idx = -1
        for i, et in enumerate(extra_list):
            if isinstance(et, dict) and (str(et.get("id") or "") == "cf_quick" or str(et.get("provider") or "").lower() == "cloudflared"):
                cf_idx = i
                break
        if cf_idx >= 0:
            if not extra_list[cf_idx].get("enabled", False):
                extra_list[cf_idx] = {**extra_list[cf_idx], "enabled": True}
                cfg["extra_tunnels"] = extra_list
                cfg_dirty = True
        else:
            extra_list.append(
                {
                    "id": "cf_quick",
                    "enabled": True,
                    "provider": "cloudflared",
                    "cloudflared_mode": "quick",
                    "protocol": "http2",
                    "rate_limit_cooldown_s": 600,
                    "discovery": {},
                }
            )
            cfg["extra_tunnels"] = extra_list
            cfg_dirty = True

        if cf_bin:
            steps.append(
                {
                    "id": "free_fallback",
                    "title": "CGNAT 免费兜底隧道 (Cloudflare Quick)",
                    "status": "ok",
                    "detail": f"已自动启用零账号免费 cf_quick 隧道（检测到 cloudflared：{cf_bin}）",
                }
            )
        else:
            steps.append(
                {
                    "id": "free_fallback",
                    "title": "CGNAT 免费兜底隧道 (Cloudflare Quick)",
                    "status": "warn",
                    "detail": "已在配置中启用零账号 cf_quick 隧道，但本机尚未安装 cloudflared（可在第 3 层点击一键安装）",
                }
            )
    else:
        steps.append(
            {
                "id": "free_fallback",
                "title": "CGNAT 免费兜底隧道",
                "status": "skipped",
                "detail": "当前已具备直连条件，无需切换兜底隧道" if not cgnat_detected else "未勾选 CGNAT 自动兜底",
            }
        )

    if cfg_dirty:
        cfg["direct"] = direct_cfg
        _write_routes_atomic(cfg, rp)
        direct_ingress.invalidate_cache()

    return {
        "ok": True,
        "steps": steps,
        "public_url": final_public_url,
        "cgnat_detected": cgnat_detected,
        "config": get_sanitized_ingress_config(rp, force_direct_probe=True),
    }


def auto_probe_direct(routes_path: Path | None = None) -> dict[str, Any]:
    """One-click diagnostic + UPnP automatic port mapping attempt for Tier 1."""
    rp = routes_path or ROUTES_PATH
    cfg = _read_routes(rp)
    listen_port = int(cfg.get("listen_port") or 18080)
    steps: list[dict[str, Any]] = []

    v6_list = direct_ingress.detect_global_ipv6_addresses()
    if v6_list:
        steps.append({"step": "公网 IPv6 探测", "ok": True, "detail": f"发现公网 IPv6：{v6_list[0]}"})
    else:
        steps.append({"step": "公网 IPv6 探测", "ok": False, "detail": "当前网卡未分配全局公网 IPv6（或正在使用仅 IPv4 的加速器/路由）"})

    upnp_res = direct_ingress.try_upnp_add_port_mapping(listen_port=listen_port)
    steps.append({"step": "路由器 UPnP 自动映射", "ok": bool(upnp_res.get("mapped")), "detail": str(upnp_res.get("reason") or "")})

    direct_ingress.invalidate_cache()
    probe = direct_ingress.probe_direct_ingress(routes_path=rp, force_refresh=True)
    return {
        "ok": True,
        "ready": bool(probe.get("online")),
        "steps": steps,
        "probe": probe,
    }


def install_tunnel_cli(provider: str) -> dict[str, Any]:
    """Check or automatically install ngrok / cloudflared via Windows winget."""
    prov = str(provider or "").strip().lower()
    if prov == "ngrok":
        existing = _find_ngrok_bin()
        if existing:
            return {"ok": True, "already_installed": True, "path": existing, "message": f"已检测到 ngrok：{existing}"}
        pkg_id = "Ngrok.Ngrok"
    elif prov in ("cloudflare", "cloudflared"):
        existing = _find_cloudflared_bin()
        if existing:
            return {"ok": True, "already_installed": True, "path": existing, "message": f"已检测到 cloudflared：{existing}"}
        pkg_id = "Cloudflare.cloudflared"
    elif prov in ("frp", "frpc"):
        existing = _find_frpc_bin()
        if existing:
            return {"ok": True, "already_installed": True, "path": existing, "message": f"已检测到 frpc：{existing}"}
        return {
            "ok": False,
            "error": "未检测到 frpc，请从官方 Releases 下载 frpc.exe 放入 PATH 或 EdgeDock 目录后再刷新",
            "download_url": "https://github.com/fatedier/frp/releases",
        }
    else:
        return {"ok": False, "error": f"不支持的组件：{prov}"}

    winget = shutil.which("winget")
    if not winget:
        return {
            "ok": False,
            "error": "未检测到 Windows winget，请手动从官网下载安装后再刷新",
            "download_url": "https://ngrok.com/download" if prov == "ngrok" else "https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/",
        }

    try:
        r = subprocess.run(
            [winget, "install", "--id", pkg_id, "-e", "--accept-source-agreements", "--accept-package-agreements", "--silent"],
            capture_output=True,
            text=True,
            timeout=150,
            creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"自动安装 {pkg_id} 超时，请稍后重试或手动下载安装"}
    except Exception as exc:
        return {"ok": False, "error": f"调用 winget 安装失败：{exc}"}

    after = _find_ngrok_bin() if prov == "ngrok" else _find_cloudflared_bin()
    if after or r.returncode == 0:
        return {"ok": True, "already_installed": False, "path": after, "message": f"已自动安装 {pkg_id}"}
    err_tail = (r.stderr or r.stdout or "").strip().splitlines()[-1:] or ["未知错误"]
    return {"ok": False, "error": f"自动安装失败：{err_tail[0][:200]}"}


def save_ngrok_config(payload: dict[str, Any], routes_path: Path | None = None) -> dict[str, Any]:
    """Configure ngrok authtoken (optional) + fixed domain in routes.json, and optionally restart tunnel plane."""
    rp = routes_path or ROUTES_PATH
    authtoken = str(payload.get("authtoken") or "").strip()
    domain_raw = str(payload.get("domain") or "").strip()
    apply_now = bool(payload.get("apply_now", True))

    token_saved = False
    if authtoken:
        ngrok_bin = _find_ngrok_bin()
        if not ngrok_bin:
            return {"ok": False, "error": "本机尚未安装 ngrok，请先点「一键自动安装 ngrok」"}
        try:
            r = subprocess.run(
                [ngrok_bin, "config", "add-authtoken", authtoken],
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            if r.returncode != 0:
                msg = (r.stderr or r.stdout or "").strip()[:180]
                return {"ok": False, "error": f"写入 ngrok Authtoken 失败：{msg or '命令返回非零'}"}
            token_saved = True
        except Exception as exc:
            return {"ok": False, "error": f"执行 ngrok config 失败：{exc}"}

    cfg = _read_routes(rp)
    tunnel_cfg = dict(cfg.get("tunnel") or {}) if isinstance(cfg.get("tunnel"), dict) else {}
    domain = _normalize_domain_host(domain_raw)
    if domain:
        tunnel_cfg["provider"] = "ngrok"
        tunnel_cfg["ngrok_domain"] = domain
        cfg["public_url"] = f"https://{domain}"
        cfg["tunnel"] = tunnel_cfg
        _write_routes_atomic(cfg, rp)

    restarted = False
    if apply_now and rp == ROUTES_PATH and (token_saved or domain):
        try:
            plane_manager.run_plane_action("tunnels", "restart")
            restarted = True
        except Exception:
            restarted = False

    return {
        "ok": True,
        "token_saved": token_saved,
        "domain": domain or str(tunnel_cfg.get("ngrok_domain") or ""),
        "authtoken_configured": _check_ngrok_authtoken_configured(),
        "restarted": restarted,
    }


def generate_cloudflare_worker_kit(routes_path: Path | None = None) -> dict[str, Any]:
    """Generate/prepare a ready-to-paste Cloudflare Worker script and a fresh random REGISTER_SECRET."""
    suggested_secret = "edk_" + secrets.token_urlsafe(24)
    return {
        "ok": True,
        "suggested_secret": suggested_secret,
        "worker_code": WORKER_TEMPLATE_JS,
        "kv_binding": "RELAY_KV",
        "secret_name": "REGISTER_SECRET",
    }


def save_cloudflare_config(payload: dict[str, Any], routes_path: Path | None = None) -> dict[str, Any]:
    """Save Tier-3 Cloudflare Worker + cloudflared settings cleanly into routes.json."""
    rp = routes_path or ROUTES_PATH
    cfg = _read_routes(rp)
    extra_list = list(cfg.get("extra_tunnels") or []) if isinstance(cfg.get("extra_tunnels"), list) else []

    idx = -1
    for i, et in enumerate(extra_list):
        if isinstance(et, dict) and (str(et.get("provider") or "").lower() == "cloudflared" or str(et.get("id") or "") == "cf_quick"):
            idx = i
            break

    if idx >= 0:
        entry = dict(extra_list[idx])
    else:
        entry = {
            "id": "cf_quick",
            "enabled": True,
            "provider": "cloudflared",
            "cloudflared_mode": "quick",
            "protocol": "http2",
            "rate_limit_cooldown_s": 600,
            "discovery": {},
        }

    if "enabled" in payload:
        entry["enabled"] = bool(payload["enabled"])
    if "protocol" in payload:
        proto = str(payload.get("protocol") or "http2").strip().lower()
        entry["protocol"] = proto if proto in ("http2", "quic") else "http2"
    if "rate_limit_cooldown_s" in payload:
        try:
            entry["rate_limit_cooldown_s"] = max(60, min(3600, int(payload["rate_limit_cooldown_s"])))
        except Exception:
            pass

    disc = dict(entry.get("discovery") or {}) if isinstance(entry.get("discovery"), dict) else {}
    if "worker_url" in payload:
        wurl = str(payload.get("worker_url") or "").strip()
        disc["register_url"] = _normalize_worker_register_url(wurl) if wurl else ""
    if "register_secret" in payload:
        rsec = str(payload.get("register_secret") or "").strip()
        if rsec:
            disc["register_secret"] = rsec
    if "target_path" in payload:
        tp = str(payload.get("target_path") or "/pc-bridge/mcp").strip()
        if tp and not tp.startswith("/"):
            tp = "/" + tp
        disc["target_path"] = tp or "/pc-bridge/mcp"
    if "heartbeat_ttl_s" in payload:
        try:
            disc["heartbeat_ttl_s"] = max(60, min(3600, int(payload["heartbeat_ttl_s"])))
        except Exception:
            pass
    if "token_hashes" not in disc:
        disc["token_hashes"] = []

    entry["discovery"] = disc
    if idx >= 0:
        extra_list[idx] = entry
    else:
        extra_list.append(entry)
    cfg["extra_tunnels"] = extra_list
    _write_routes_atomic(cfg, rp)

    # Sync active employee token hashes into discovery so the Worker immediately recognizes all agents
    if rp == ROUTES_PATH:
        try:
            for m in module_manager.load_modules_config():
                if "agents" in (m.get("capabilities") or []):
                    module_manager.sync_module_hashes_to_discovery(m)
        except Exception:
            pass

    restarted = False
    if bool(payload.get("apply_now", True)) and rp == ROUTES_PATH:
        try:
            plane_manager.run_plane_action("tunnels", "restart")
            restarted = True
        except Exception:
            restarted = False

    return {
        "ok": True,
        "enabled": bool(entry.get("enabled")),
        "worker_url": _fixed_entry_from_register(str(disc.get("register_url") or "")),
        "register_secret_configured": bool(str(disc.get("register_secret") or "").strip()),
        "restarted": restarted,
    }
