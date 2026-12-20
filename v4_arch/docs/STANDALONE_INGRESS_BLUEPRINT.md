# EdgeLite v4.1 — Standalone Ingress Blueprint

> Status: Blueprint (Docs Only) · Scope: `D:\pc-edge-gateway\v4_arch\`  
> Cross-references: [FOUR_TUPLE_SPEC.md](FOUR_TUPLE_SPEC.md) · [SSH_BACKUP_CHANNEL_BLUEPRINT.md](SSH_BACKUP_CHANNEL_BLUEPRINT.md)  
> Constraint: Zero code changes, zero legacy coupling, zero cross-module blending (禁止杂糅), zero plaintext secrets.

---

## 1. Hard Decoupling Invariants (禁止耦合旧程序 vs 允许复用底层依赖)

EdgeLite v4.1 separates **legacy-program decoupling** from **reusable underlying dependencies** so the boundary is unambiguous. It must remain **100% functional if legacy EdgeDock (`D:\pc-edge-gateway\*.py`) is deleted**:

### Forbidden Legacy Coupling (禁止耦合旧程序)
- **Zero imports or calls** to `tunnel_coordinator.py`, `gateway_daemon.py`, `plane_manager.py`, `console_server.py`, `gateway_server.py`, or `direct_ingress.py`.
- **Zero dependency on legacy process liveness**, IPC, or state-file reads from legacy `state/tunnels.json`, `runtime.json`, `routes.json`, or `notify_mail.json`.
- **Zero legacy port collisions or hardcoding**: never occupy legacy `:18081` or `:4040`, and never hardcode `:18080`. EdgeLite owns its own ports (`:18090` default admin plane, ephemeral or user-configured inspection port for optional `ngrok` line, configurable `upstream_mcp_url` for backend proxying).
- **Zero shared secrets**: never read or reuse legacy `REGISTER_SECRET` or mix `data\secret.txt` with public-plane ephemeral tokens (`ssh_token`).
- **Self-owned lifecycle & telemetry**: EdgeLite owns its own process tree, `data/` state directory, and independent per-line telemetry files.

### Allowed Reusable Underlying Dependencies (允许复用底层依赖)
- **Pre-installed local binaries**: `cloudflared` (`2026.12.0`), `ngrok` (`3.39.13`), and Windows OpenSSH `ssh.exe` (`9.5p2`).
- **Existing external account / infrastructure capabilities (opt-in)**: Cloudflare account / Named Tunnel / Workers fixed-domain discovery capability, and `ngrok` account credentials (never stored in source, argv, or logs).
- **Dynamic MCP upstream target**: local or LAN MCP services configured via `upstream_mcp_url` (e.g., `gemini-web-pc-bridge`). This is a dynamic runtime upstream target, **not** code coupling.

For the full hardened four-tuple specification (`1 + 1 = 2`: Expected Effect / Conditions & Carriers / Policy / Metric), see [FOUR_TUPLE_SPEC.md](FOUR_TUPLE_SPEC.md).

---

## 2. Independent Peer Channel Lines (独立通道线 · 禁止杂糅)

Ingress carriers are **NOT** a stacked hierarchy. They are **parallel, independent lines (独立通道线)** that can be enabled, stopped, tested, or replaced independently without importing one another or sharing mutable state.

Each line implements only a thin minimal interface contract (`start()`, `stop()`, `status()`, plus optional `revoke()`), and reports its live state into `PeerChannelRegistry`:

| Line (独立通道线) | Module | Owned Scope & Telemetry | Failure & Safety Policy |
| --- | --- | --- | --- |
| **`cloudflared` 线** | `v4_arch\cloudflared_line.py` (planned) | Owns **both** free `cloudflared` Quick Tunnel (`trycloudflare.com`) **and** optional Named Tunnel, with its own binary discovery, stdout URL parser, graceful `terminate()` → `kill()`, and `state/cloudflared_telemetry.json`. | Monotonic exponential backoff with jitter; explicit **HTTP `429` / rate-limit circuit breaker** using configurable cooldown (`cooldown_s`, no hardcoded ceiling). |
| **`ngrok` 线** | `v4_arch\ngrok_line.py` (planned, optional) | Owns its own binary discovery, isolated local inspection port (`--web-addr=127.0.0.1:<free_port>` or disabled — never `:4040`), lifecycle, and `state/ngrok_telemetry.json`. | Strict opt-in; never prints authtoken in argv, logs, or telemetry. |
| **`ssh_backup` 线** | `v4_arch\ssh_backup.py` (existing) | Owns its own allowlist (`localhost.run`, `a.pinggy.io`, optional validated `custom_vps`), mandatory pinned `known_hosts`, isolated ephemeral token store, and `state/ssh_backup_telemetry.json`. | `StrictHostKeyChecking=yes`; CSPRNG ephemeral token (`900–3600s` TTL, SHA-256 hash-only, instant revoke on exit/stop). |

- **Anti-blending rule**: `cloudflared_line.py`, `ngrok_line.py`, and `ssh_backup.py` must **never** import each other. Any optional multi-line selection happens solely through `PeerChannelRegistry` using the shared status snapshot (`HealthState`, `url`, `latency_ms`, `provider`).
- **No fake green fallback**: when `0` independent lines are healthy, `_check_channels()` returns `HealthState.DEGRADED` (`reason="no_public_ingress"`). `OK` is reported only when at least one active public line passes health checks.

---

## 3. Dual-Plane Protocol & Pluggable Backend Proxy

Strict separation between local admin control and externally reachable ingress:

### Admin Plane (Loopback-Only — `check_loopback_guard()`)
- Rejects non-loopback client IPs, `X-Forwarded-*`, `CF-Connecting-IP`, `Forwarded`, and non-loopback `Host` headers.
- Routes: `/`, `/status`, `/api/intro`, `/api/skill`, `/api/skill/reset`, `/retry/*`, `/events`, `/api/ssh_backup/*`, and planned `/api/lines/*`.
- Note: also list `"/api/ssh_backup/"` and `"/api/lines/"` in `PublicRoutePolicy.ADMIN_ONLY_PREFIXES` so proxied attempts return explicit **`403`** (not `404`).

### Public Plane (Default-Deny Allowlist — `PublicRoutePolicy`)
- Explicit allowlist only:
  - `GET /health` — sanitized JSON only (`{"status": "ok", "plane": "...", "uptime_s": ...}`; zero PIDs, paths, secrets, `epoch`/`seq`).
  - `POST` / `DELETE` / `GET /mcp` — requires valid scoped ephemeral token (never `data\secret.txt`), forwarded to a **user-configurable** local upstream URL (`GatewayConfig.upstream_mcp_url`, never hardcoded to legacy `:18080` or `:18765`).
  - `GET /.well-known/oauth-protected-resource*`, `GET /.well-known/oauth-authorization-server`, `POST /oauth/*` — gated by `oauth_enabled` flag and forwarded to the configured upstream when enabled.
- Everything else is default-deny (`403` for admin prefixes, `404` otherwise), protected by `FixedWindowRateLimiter`.

### Honest Intro Letter (`build_intro_payload()`)
- Selects the healthiest active `HealthState.OK` public `https://` line URL from `PeerChannelRegistry`.
- When no active public HTTPS line exists, falls back to `http://127.0.0.1:<port>` **and explicitly sets `"loopback_only": true`** in the JSON response (plus a clear warning line in `intro`) so users and agents are never misled into treating a loopback URL as remotely reachable.

---

## 4. Hardened Lessons Baked In (Defect-Class Prevention)

1. **Bind–Connect Separation** — Use a shared `normalize_probe_url(url)` helper converting wildcard bind hosts (`0.0.0.0`, `::`, `0:0:0:0:0:0:0:0`) to `127.0.0.1` for every outbound local probe, preventing Windows `WinError 10049`. Server `bind()` hosts remain untouched.
2. **3-State Probe Attribution** — UI and API distinguish:
   - `!process_alive && !online` → `stopped` (`danger`)
   - `process_alive && !online` → `alive_probe_error` (`warn`, displaying `probe_error` tooltip)
   - `online` → healthy (`ok`)
3. **Single-Source-of-Truth Timing Constants** — Define TTL, heartbeat, renewal, backoff, and cooldown constants once per line config; forbid hidden `75s` / `90s` / `600s` clamps overriding user config.
4. **Change-Detection / Fingerprint Dedup** — Before any optional external registration write (e.g., future DNS/KV hook), compute a payload fingerprint and skip redundant writes when unchanged and remaining TTL is sufficient.
5. **Secret-Free Atomic Telemetry** — Persist per-line counters atomically (`atomic_write_text`) to `state/cloudflared_telemetry.json`, `state/ngrok_telemetry.json`, and `state/ssh_backup_telemetry.json` with zero plaintext tokens, keys, or authtokens.
6. **UI & i18n Parity** — Keep bright 3-skin CSS parity (`white` / `warm` / `glass`; **zero dark mode** rules) and exact 3-language key parity (`zh-CN` / `en` / `ja`) enforced by automated tests.

---

## 5. Sequential Block-by-Block Implementation & Test Plan

| Block | Scope & Files | Verification Criteria | Rollback |
| --- | --- | --- | --- |
| **Block 1** | Create standalone `v4_arch\cloudflared_line.py` (Quick + optional Named Tunnel, `429` breaker, jittered backoff, `state/cloudflared_telemetry.json`) + `v4_arch\test_cloudflared_line.py`, and optional standalone `v4_arch\ngrok_line.py` (isolated web port, `state/ngrok_telemetry.json`) + `v4_arch\test_ngrok_line.py`. Keep zero cross-imports between `cloudflared_line.py`, `ngrok_line.py`, and `ssh_backup.py`. | `py_compile`; mocked unit tests cover URL parsing, `429` breaker, backoff, isolated ngrok port, and zero-secret per-line telemetry (no live external calls). | Delete new files; zero impact on existing gateway. |
| **Block 2** | Tighten `v4_arch\ssh_backup.py` (`ADMIN_ONLY_PREFIXES` includes `"/api/ssh_backup/"` & `"/api/lines/"` for explicit `403`). Wire the independent lines + `normalize_probe_url()` + `upstream_mcp_url` + `loopback_only: true` in `build_intro_payload()` into `v4_arch\gateway_v4.py`. Add `/api/lines/*` loopback admin endpoints + bright 3-skin per-line UI cards (`zh-CN / en / ja`). | `py_compile`; `test_ssh_backup.py`, `test_cloudflared_line.py`, `test_ngrok_line.py`, `test_v4.py` all green; automated `zh-CN / en / ja` key parity check; zero dark-mode CSS check; grep confirms zero legacy EdgeDock imports and zero cross-imports between lines. | Restore `gateway_v4.py` / `ssh_backup.py` via `FileEdit` Rollback tx snapshot. |
| **Block 3** | Ephemeral-port end-to-end mock integration test (no `:18090`, no external calls): verify dual-plane `403`/`200`, sanitized `/health`, `/mcp` token isolation, `loopback_only: true` when `0` lines active, `https://` promotion when a mock line is healthy, and 3-state probe attribution. | All E2E assertions pass and temp instance shuts down cleanly. | Fix regressions before touching installed copy. |
| **Block 4** | Sync verified `v4_arch\` files to `%LOCALAPPDATA%\EdgeLite_v4\app\v4_arch\` (SHA-256 verified), clear stale `Cache_Data`, start EdgeLite v4.1 on `127.0.0.1:18090`, run read-only live checks (`/health`, `/status?format=json`, `/status?format=html`, proxied `/api/lines/*` → `403`, proxied `/health` → sanitized `200`). | Single healthy `run_gateway.py` PID on `:18090`; zero plaintext secrets; legacy stack PIDs untouched. | Restore previous installed files from backup and restart only `:18090`. |

---

## 6. Current Live Preconditions & 2026-12-20 Audit Status

- **2026-12-20 audit & verification ledger (Closed / Verified vs Open P2)**: see [FOUR_TUPLE_SPEC.md §3](FOUR_TUPLE_SPEC.md#3-2026-12-20-独立审计与闭环台账closed--verified-vs-open-p2) for the authoritative status — the P0 JS `SyntaxError`, P1 `run_gateway.py` extraction, single-source `VERSION` (`4.1.0`) + `dist_manifest.json` summary, `[switch]$SkipRegistry`, `PeerChannelRegistry` wiring, `_proxy_to_upstream()` hardening, `_watch_output()` exit codes + `cloudflared` crash backoff, URL/host-key/`custom_vps` validation, and dead `ngrok` `probe_local_api()` removal are all **Closed / Verified (`2026-12-20`)** alongside the baseline PASS items (`111` unique i18n keys across `zh-CN`/`en`/`ja`, `66/66` proxied admin `403`, zero legacy EdgeDock coupling, SHA-256 setup match, 4-case ablation PASS, zero dark mode). Only the 5 remaining P2 backlog items remain open in `FOUR_TUPLE_SPEC.md §3.2`.
- **Earlier baseline snapshot (superseded by 2026-12-20 audit where conflicting)**: `v4_arch\ssh_backup.py`, `v4_arch\test_ssh_backup.py` (`7/7`), `v4_arch\gateway_v4.py` (dual-plane routing + `#sshBackupCard` UI; i18n expanded from `99/99/99` to `111` unique keys), `v4_arch\test_v4.py` (`14/14`).
- **Legacy EdgeDock stack** (`:18080`, `:18081`, `:4040`, `:18765`): running independently and **must remain untouched** during EdgeLite standalone work.

---

## 7. Single-Line Ablation Acceptance Criterion (单线卸载存活验收标准)

### Qualification Bar
Each independent channel line (`cloudflared_line.py`, `ngrok_line.py`, `ssh_backup.py`) **must** pass a single-line ablation check: removing the other two line modules from disk leaves the remaining line able to:
- Boot EdgeLite v4.1 cleanly with zero `ImportError` / `ModuleNotFoundError`.
- Expose its full contract (`start()`, `stop()`, `status()`, plus optional `revoke()`).
- Render its UI card and controls without broken imports, dead buttons, or missing i18n keys.
- Write its own secret-free telemetry file (`state/<line>_telemetry.json`) independently.

### Mechanical Enforcement
- **AST / Import-graph guard**: automated unit tests parse every line module's AST and fail if any line imports another line module (or any legacy EdgeDock module).
- **Dynamic optional discovery**: `gateway_v4.py` loads line modules via optional import / registry lookup — absent lines simply do not load (or show cleanly as not installed) without crashing startup.
- **Strict ownership**: each line owns its own config slice, telemetry file, and lifecycle state; zero shared mutable globals across lines.

### Zero-Line Floor
Removing **all three** line modules (`cloudflared_line.py`, `ngrok_line.py`, `ssh_backup.py`) must still allow EdgeLite v4.1's loopback admin plane (`/health`, `/status`, `/api/intro`, `/api/skill`) to boot cleanly, render the status UI with zero broken cards, and honestly report `HealthState.DEGRADED` (`reason="no_public_ingress"`).

### Block 4 — 4-Case Ablation Matrix

| Case | Present Line Modules | Expected Boot | Expected `/status` Channel State | Telemetry / UI Expectation |
| --- | --- | --- | --- | --- |
| **1. `cloudflared` only** | `cloudflared_line.py` | Clean boot | `DEGRADED` when stopped; `OK` when active | Only `cloudflared` card & `state/cloudflared_telemetry.json`; zero dead `ngrok`/`ssh_backup` controls. |
| **2. `ngrok` only** | `ngrok_line.py` | Clean boot | `DEGRADED` when stopped; `OK` when active | Only `ngrok` card & `state/ngrok_telemetry.json`; zero dead `cloudflared`/`ssh_backup` controls. |
| **3. `ssh_backup` only** | `ssh_backup.py` | Clean boot | `DEGRADED` when stopped; `OK` when active | Only `ssh_backup` card & `state/ssh_backup_telemetry.json`; zero dead `cloudflared`/`ngrok` controls. |
| **4. Zero lines** | None | Clean boot | `DEGRADED` (`no_public_ingress`) | Loopback admin plane (`/health`, `/status`, `/api/intro`, `/api/skill`) healthy; `loopback_only: true` in `/api/intro`; zero broken cards. |
