# EdgeDock (`v1.2.0`)

**English** | [简体中文](./README.zh-CN.md)

[![Version](https://img.shields.io/badge/version-1.2.0-d65a1e)](#)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4)](#)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)](./LICENSE)

**EdgeDock** is a standalone, zero-business-logic, data-driven **Windows local reverse proxy, multi-channel public tunnel coordinator, and pluggable sub-module console** with a warm stationery-style desktop client (native Win32 system tray + frameless Edge/Chrome App-Mode window).

It acts as the single edge entry point for your Windows workstation—decoupling public ingress, tunnel supervision, local management UI, and pluggable local compute services into **five fault-isolated parallel planes**.

---

## Architecture: Five-Plane Parallel Decoupling

Every plane runs in its own hidden Windows process group (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`). Crashing, upgrading, or restarting any single plane—or exiting the desktop tray—**never** triggers a parent-kill-child cascade across peer planes.

```mermaid
flowchart TB
    Internet["Internet / External Clients / MCP Clients"]

    subgraph P2["Plane 2: Tunnel & Discovery Coordinator (tunnel_coordinator.py)"]
        Ngrok["Primary Tunnel (ngrok / cloudflared)"]
        CF["Extra Tunnels (e.g. cloudflared quick + Worker KV heartbeat)"]
        Mail["Zero-Secret HMAC Mail Notifier (route_notifier.py)"]
        CF -. "verified URL change" .-> Mail
        Ngrok -. "verified URL change" .-> Mail
    end

    subgraph P1["Plane 1: Pure Data-Plane Kernel (gateway_server.py · 127.0.0.1:18080)"]
        GW["HTTP / SSE Reverse Proxy · mtime_ns Hot-Reload · deny_paths · RFC 9728/8414"]
    end

    subgraph P4["Plane 4: Pluggable Compute Modules (modules.json)"]
        M1["Compute Unit A (e.g. 127.0.0.1:9001)"]
        M2["Compute Unit B (e.g. 127.0.0.1:9002)"]
    end

    subgraph P3["Plane 3: Isolated Control & UI Plane (console_server.py · 127.0.0.1:18081)"]
        UI["Loopback-Only Stationery Console (/_console & /_api/*)"]
    end

    subgraph P5["Plane 5: Thin Desktop Shell (edgedock_app.py)"]
        Tray["Win32 Shell_NotifyIconW Tray + Edge/Chrome --app Window"]
    end

    Internet -- "HTTPS" --> Ngrok
    Internet -- "HTTPS" --> CF
    Ngrok --> GW
    CF --> GW
    GW -- "/unit-a/*" --> M1
    GW -- "/* (catch-all)" --> M2

    Tray -- "Opens loopback UI" --> UI
    UI -. "Local HTTP probes & lifecycle actions" .-> GW
    UI -. "Signal / state/tunnels.json" .-> P2
    UI -. "Local HTTP / process control" .-> P4
```

| Plane | Process / Entrypoint | Default Bind | Fault-Domain Guarantee |
| :--- | :--- | :--- | :--- |
| **1. Gateway Data Kernel** | `gateway_server.py` | `127.0.0.1:18080` | Zero UI or module imports; hot-reloads `routes.json` without dropping traffic. |
| **2. Tunnel Coordinator** | `tunnel_coordinator.py` | *(no listen port)* | Supervises primary + auxiliary tunnels & Worker KV heartbeats; never kills `:18080` or `:18081`. |
| **3. Isolated Console** | `console_server.py` | `127.0.0.1:18081` | Hard loopback-only bind (never tunneled); stays reachable even if `:18080` or tunnels fail. |
| **4. Pluggable Modules** | `modules.json` targets | Per-module ports | Strictly data-driven via `module_manager.py`; zero cross-repo imports. |
| **5. Desktop Shell** | `edgedock_app.py` | *(Win32 tray)* | Single-instance mutex + stationery icon; exiting the tray leaves all backend planes running. |

---

## Core Features

### 1. Zero-Downtime `routes.json` Hot-Reload
- `_HotConfigHolder` in `gateway_server.py` checks `routes.json` via lock-free `mtime_ns` polling (1-second cadence).
- Route additions, `deny_paths` updates, or `public_url` changes take effect automatically without restarting `:18080`.
- If `routes.json` is mid-write or temporarily malformed, the data plane silently retains the last known-good configuration.

### 2. Four-Tier Public Ingress, One-Click Free Setup & 429 Smart Cooldown
- **4-Tier Automatic Graceful Degradation**:
  - **Tier 1 · Public IP / SSH Backup Ingress Wizard**: Accepts direct inbound only when public IPv6 / router UPnP + free DDNS (**DuckDNS** & **Dynv6**) are reachable; otherwise loopback management only — true public inbound requires a public IP/VPS or an allowlisted SSH/tunnel relay. The built-in one-click setup (`POST /_api/ingress/direct/oneclick`) automates `0.0.0.0` binding, Windows Firewall inbound rule check (providing a copyable elevated `admin_cmd` if UAC is required), DDNS updates, and CGNAT detection with optional accountless Cloudflare free tunnel fallback.
  - **Tier 2 · ngrok Static Domain**: Free permanent `*.ngrok-free.dev` domain with one-click CLI install and hot tunnel restart.
  - **Tier 3 · Cloudflare Permanent Worker & Fallback Tunnel**: Supports `cloudflared` quick/named tunnels plus arbitrary `extra_tunnels` in `routes.json`. Before registering a `trycloudflare.com` quick tunnel to Worker KV (`PUT /_register`), `ExtraTunnelRunner` verifies DNS via public DoH (`dns.google`) **and** real public `GET /_gateway/health == 200` (eliminating Error 1016 zombie tunnels). Graceful shutdown sends `DELETE /_register`.
  - **Tier 4 · Custom Domain (3 Modes + Optional Pre-Auth Headers)**: Supports three distinct modes:
    1. **External Proxy (`external_proxy`)**: Register any existing Nginx / Caddy / Tailscale Funnel / VPS reverse proxy pointing to `:18080`.
    2. **Cloudflare Named Tunnel (`cf_named`)**: Managed `cloudflared` tunnel using your own domain; `TUNNEL_TOKEN` is injected strictly via child process environment variables (never exposed in CLI arguments).
    3. **FRP Client (`frp`)**: Managed `frpc` client for self-hosted VPS (`frps`), auto-generating isolated `.runtime_frp/frpc_*.toml` pointing to `127.0.0.1:18080` and cleaning up on disable/delete.
    - Supports optional **Pre-Auth Gateway Headers** (`CF-Access-Client-Id` + `CF-Access-Client-Secret`, or a custom HTTP header) automatically sent during connectivity probes (`ms`), with zero plaintext secret leakage in any GET response or log.
- **429 Smart Cooldown Window**: Detects Cloudflare quick-tunnel rate-limiting (`provisioning failed`, `status 429`, `too many requests`) and automatically backs off for `rate_limit_cooldown_s` (default `600` seconds) instead of thrashing—while allowing instant manual rotation from the tray, console, or `.restart_tunnel_<id>` signal file.
- **Hot-Read Discovery Tokens**: Re-reads `token_hashes` from `routes.json` on every registration and heartbeat (`heartbeat_ttl_s`, default `180`s) so adding or revoking downstream agents never requires restarting tunnels.

### 3. Zero-Secret HMAC-SHA256 Signed Route Change Email Beacon
- `route_notifier.py` announces verified public HTTPS URL changes via SMTP (presets: `gmail`, `qq`, `163`, `outlook`, `custom`).
- **Zero Plaintext Secrets**: Never embeds any Bearer token or secret into email headers or body (enforced by a hard `SAFETY_ABORT` check before sending).
- **Cryptographic Anti-Spoofing**: Signs the canonical message `v1|<utc_ts>|<comma_joined_urls>` using each active module key's truncated HMAC-SHA256 (16 hex chars), indexed by its 8-char key fingerprint (`sha256(key)[:8]`). Remote agents verify new URLs against their unchanged local key—defeating spoofed-email SSRF or hijacking.
- **Debounced & Fault-Bulkheaded**: Sends only after healthy URLs actually change, respects `min_interval_s` (default `60`s), and records SMTP failures cleanly without ever blocking tunnel supervision.

### 4. Four-Layer Local Console Firewall
The control plane (`127.0.0.1:18081`) enforces four independent barriers on `/_console` and `/_api/*`:
1. **Strict Pure Loopback TCP**: Rejects non-loopback clients and any request carrying reverse-proxy forwarding headers (`X-Forwarded-For`, `X-Forwarded-Host`, `Forwarded`, `CF-Connecting-IP`, `CF-Ray`, `True-Client-IP`).
2. **Loopback `Host` Header Validation**: Blocks DNS rebinding attacks by requiring `Host` to resolve to `127.0.0.1`, `localhost`, or `::1`.
3. **Browser Fetch Metadata (`Sec-Fetch-Site`)**: Denies cross-site browser requests (only `none`, `same-origin`, `same-site`, or absent header for non-browser local tools are permitted).
4. **Mutation CSRF Guard**: All state-changing `POST`/`PATCH`/`DELETE` endpoints require `X-EdgeDock-Local: 1` and verify any present `Origin` header is loopback.

Additionally, on the public data plane (`:18080`), `/_console/*` and `/_api/*` **never** fall through to a `/` catch-all upstream (always returning `404` for proxied requests; direct local `GET /_console` returns `307` to `127.0.0.1:18081/_console`).

### 5. Encoding-Resistant `deny_paths`, OAuth Discovery & SSE Hygiene
- **Anti-Bypass Path Normalization**: `gateway_server.py` applies up to two rounds of URL unquoting, backslash normalization, `posixpath.normpath`, and case-insensitive prefix boundary checks on **both** FastAPI's decoded path and ASGI `scope["raw_path"]`—blocking `%2f`, `%2F`, `%252f`, `%2e%2e`, `//`, and mixed-case traversal bypasses.
- **Anti-Spoofing Forwarded Headers**: Configured `public_url` overrides incoming `X-Forwarded-Proto` and `X-Forwarded-Host`.
- **RFC 9728 / RFC 8414 §3 / OpenID Discovery**: Automatically rewrites `/.well-known/oauth-protected-resource/<prefix><oauth_mcp_path>`, `/.well-known/oauth-authorization-server/<prefix>`, and `/.well-known/openid-configuration/<prefix>` for `strip_prefix: true` routes, injecting `X-Forwarded-Prefix`.
- **Zero-Buffer Streaming & SSE Concurrency Cap**: Enforces `max_sse_clients` (429 when full), strips buffering headers (`Cache-Control: no-cache, no-transform`, `X-Accel-Buffering: no`, `Content-Encoding: identity`), and only increments/decrements `active_sse_clients` for confirmed `200 text/event-stream` responses.
- **Zero Route Enumeration**: Public/proxied `GET /_gateway/health` returns only `{ok, status, service, version}` with zero internal route or port disclosure.

### 6. Host-App Protocol v1: Dynamic Standalone App Embedding & Parameter Reuse
- **Connected-Only Navigation**: Standalone desktop apps (such as **Edge Task Hub**) are **hidden** from the EdgeDock navigation bar until formally connected via **Host-App Protocol v1** (`+ Connect App` → `POST /_api/host/protocol/v1/connect`), keeping EdgeDock completely decoupled with zero hardcoded app tabs or cross-directory disk reads.
- **Zero-Secret Protocol Parameter Reuse**: Upon live handshake (verifying the target app is reachable and issuing a hashed `edk_*` `host_token`), connected apps can opt-in to reuse EdgeDock's live public ingress origins (`GET /_api/host/protocol/v1/context`) and relay emails through EdgeDock's SMTP (`POST /_api/host/protocol/v1/mail/send`) without ever touching SMTP passwords or PC Bridge agents.
- **Seamless Same-Origin Embed**: Connected apps appear dynamically in the top navigation bar and embed via `/_embed/task-hub/admin?embed=1` with live `postMessage` bilingual sync (`taskhub_set_lang`), dynamic auto-height (`taskhub_height`), one-click **Sync Host Context**, and two-step **Disconnect** (which immediately revokes the token and removes the app from navigation).

---

## Quick Start

### 1. Prerequisites
- **OS**: Windows 10 / 11
- **Python**: 3.10+
- **Optional Tunnel Binaries**: [`ngrok`](https://ngrok.com/) and/or [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) on `PATH` (or installed via `winget`)
- **Optional Browser**: Microsoft Edge or Google Chrome (for the frameless stationery App-Mode window; falls back to the default system browser)

### 2. Install Dependencies

```powershell
git clone <your-repo-url> C:\path\to\pc-edge-gateway
cd C:\path\to\pc-edge-gateway
pip install -r requirements.txt
```

### 3. Create Local Configuration Files

Runtime configs are ignored by `.gitignore`. Copy the sanitized templates and customize them:

```powershell
Copy-Item routes.example.json routes.json
Copy-Item modules.example.json modules.json
# Optional: enable zero-secret HMAC route change emails
Copy-Item notify_mail.example.json notify_mail.json
```

### 4. Launch EdgeDock

#### Option A: Desktop Tray + Stationery Console (Recommended)

```powershell
# Launch all missing planes in parallel, show system tray icon, and open the App-Mode console
pythonw edgedock_app.py

# Start minimized to system tray (no popup window)
pythonw edgedock_app.py --tray-only

# Open the console window for an already-running instance
python edgedock_app.py --open-only

# Regenerate multi-resolution edgedock.ico / edgedock_256.png / edgedock_64.png
python edgedock_app.py --generate-icon
```

#### Option B: PowerShell / CLI Mode

```powershell
# Local verification mode (starts gateway + console without public tunnels)
.\start_gateway.ps1 -Daemon -NoTunnel
Invoke-RestMethod http://127.0.0.1:18080/_gateway/health

# Start with managed public tunnels in background
.\start_gateway.ps1 -Daemon

# Stop gateway and tunnel planes cleanly (unregisters Worker KV target)
.\start_gateway.ps1 -Stop
```

You can also invoke the parallel plane launcher directly:

```powershell
python gateway_daemon.py                # Start gateway, console, and tunnels
python gateway_daemon.py --no-tunnel    # Start gateway and console only
python gateway_daemon.py --stop         # Stop gateway and tunnels
```

Set `EDGE_GATEWAY_PYTHON` to override the Python interpreter resolved by `start_gateway.ps1`, or `EDGE_GATEWAY_ROUTES` to point `gateway_server.py` at a custom routes file.

### 5. Run the Security & Protocol Test Suite

```powershell
python -m unittest test_gateway.py -v
```

---

## Configuration Reference

### `routes.json` (see [`routes.example.json`](./routes.example.json))

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `listen_host` / `listen_port` | `string` / `int` | `"127.0.0.1"` / `18080` | Bind address for `gateway_server.py` (Data Plane). |
| `console_host` / `console_port` | `string` / `int` | `"127.0.0.1"` / `18081` | Loopback bind address for `console_server.py` (Control Plane). |
| `public_url` | `string` | `""` | Canonical public HTTPS origin (overrides spoofed `X-Forwarded-*` headers). |
| `max_sse_clients` | `int` | `16` | Maximum concurrent `text/event-stream` connections across the data plane. |
| `tunnel` | `object` | `{}` | Primary tunnel config: `provider` (`"ngrok"`, `"cloudflared"`, `"none"`), `ngrok_domain`, `cloudflared_mode` (`"quick"` \| `"named"`), `cloudflared_named`, `protocol` (`"http2"` \| `"quic"`). |
| `extra_tunnels` | `array` | `[]` | Auxiliary tunnels with `id`, `enabled`, `provider`, `cloudflared_mode`, `protocol`, `rate_limit_cooldown_s` (default `600`), and optional `discovery` (`register_url`, `register_secret`, `target_path`, `heartbeat_ttl_s`, `token_hashes`). |
| `routes` | `array` | `[]` | Prefix routing rules sorted by prefix length descending (`/` is catch-all). Fields: `id`, `prefix`, `upstream`, `strip_prefix`, `deny_paths`, `oauth_mcp_path`, `sse_paths`. |

### `modules.json` (see [`modules.example.json`](./modules.example.json))

Each entry in `"modules"` describes a decoupled local service managed by `module_manager.py`:

- **Core fields**: `id`, `name`, `subtitle`, `category`, `enabled`, `auto_start`, `route_prefix`, `health_url`, `workdir`, `start_script`, `port`.
- **Optional `capabilities`**: `"health"`, `"keys"`, `"leases"`, `"kill_switch"`, `"skills"`, `"agents"`.
- **Optional paths**: `config_path` (for reading masked keys / local HMAC signing / discovery hash sync), `skill_dir`, `skill_zips`.

### `notify_mail.json` (see [`notify_mail.example.json`](./notify_mail.example.json))

Configures the zero-secret HMAC-SHA256 route change email notifier (`enabled`, `preset`, `smtp_host`, `smtp_port`, `security` (`"ssl"` \| `"starttls"`), `username`, `password`, `from_addr`, `recipients`, `subject_prefix`, `min_interval_s`). Can also be edited safely via the local console (`/_api/mail/config` never returns the plaintext SMTP password).

---

## HTTP Endpoints Summary

### Data Plane (`127.0.0.1:18080`)
- `GET /_gateway/health` — Public-safe liveness probe (`?shallow=1` for fast loopback health without probing upstreams).
- `GET /_console` — Direct loopback-only `307` redirect to `http://127.0.0.1:18081/_console` (`404` for any proxied request).
- `/{full_path:path}` — Reverse proxy engine matching `routes.json`.

### Isolated Control & UI Plane (`127.0.0.1:18081`, Loopback-Only)
- `GET /`, `GET /_console` — Stationery-style web console UI (`console_ui.html`).
- `GET /_console/health` — Control plane health check.
- `GET /_api/overview` — Sanitized real-time status of all planes, tunnels, routes, `custom_ingress`, modules, mail config, and recent ngrok traffic.
- `GET /_api/ingress/config` — Sanitized 4-tier ingress configuration (`direct` with `listen_host`/`firewall_ready`/`ddns`, `ngrok`, `cloudflare`, and `custom`).
- `POST /_api/ingress/direct/oneclick` — One-click free public ingress wizard (0.0.0.0 bind, Windows Firewall, DuckDNS/Dynv6 DDNS, CGNAT fallback).
- `POST /_api/ingress/custom/save`, `POST /_api/ingress/custom/delete`, `POST /_api/ingress/custom/probe`, `POST /_api/ingress/custom/restart` — Manage Tier 4 custom domains (`external_proxy` / `cf_named` / `frp`), pre-auth headers, managed tunnel restarts, and latency probing.
- `POST /_api/planes/{plane_id}/action` — Start / stop / restart `gateway`, `tunnels`, or `console` independently.
- `POST /_api/tunnels/{tunnel_id}/restart` — Trigger immediate tunnel rotation (bypasses 429 cooldown).
- `POST /_api/modules/{module_id}/action` — Run module actions (`start`, `stop`, `kill_switch`, `resume`, `open_skill_dir`, `reveal_key`).
- `POST /_api/modules/{module_id}/agents`, `PATCH`/`DELETE /_api/modules/{module_id}/agents/{agent_id}`, `GET /_api/modules/{module_id}/agents/{agent_id}/export` — Downstream agent management & discovery hash sync.
- `POST /_api/autostart` — Toggle Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` tray autostart.
- `GET` / `POST /_api/mail/config`, `POST /_api/mail/test` — Configure and test zero-secret HMAC route emails.
- `GET /_api/host/protocol/v1/apps`, `POST /_api/host/protocol/v1/connect`, `POST /_api/host/protocol/v1/apps/{app_id}/sync`, `DELETE /_api/host/protocol/v1/apps/{app_id}` — Host-App Protocol v1 formal handshake, live context sync, and disconnection (unconnected apps stay hidden from navigation; zero cross-directory disk reads).
- `GET /_api/host/protocol/v1/context`, `POST /_api/host/protocol/v1/mail/send` — Authenticated (`X-EdgeDock-App-Token: edk_*`) protocol parameter reuse endpoints for public ingress origins and zero-password SMTP mail relay.
- `GET /_embed/task-hub/admin?embed=1` — Same-origin embed proxy for seamlessly hosting formally connected standalone apps inside EdgeDock.

---

## License

Released under the [MIT License](./LICENSE).
