# EdgeLite v4.1 — Windows OpenSSH Reverse-Tunnel Backup Channel Blueprint

> Status: Blueprint (Block 0) · Scope: `D:\pc-edge-gateway\v4_arch\`  
> Cross-references: [FOUR_TUPLE_SPEC.md](FOUR_TUPLE_SPEC.md) · [STANDALONE_INGRESS_BLUEPRINT.md](STANDALONE_INGRESS_BLUEPRINT.md)  
> Non-goals: Does **not** modify `D:\gemini-web-pc-bridge`, legacy `D:\pc-edge-gateway\gateway_daemon.py`, or any live running processes (`AppData\Local\EdgeLite_v4`).  
> Dependency boundary: Reuses the pre-installed Windows OpenSSH `ssh.exe` (`9.5p2`) binary and routes only to configured `upstream_mcp_url` — zero imports/calls to legacy EdgeDock programs (`tunnel_coordinator.py`, `gateway_daemon.py`, `plane_manager.py`, `console_server.py`) and zero reuse of `data\secret.txt`.

## 1. Replacing the Misleading `local_only` / `本机直连` Slot

Previously, `_check_channels()` returned `HealthState.OK` with reason `local_only` ("未注册外部通道，仅本机运行") and the UI labeled loopback mode `本机直连` (`ch_signal_direct`). That created a **false-green** signal: the panel looked healthy even though `active_channels == 0` and zero external clients could reach the gateway.

This architecture replaces that claim with two honest, distinct concepts:

| Plane | Binding | Meaning | Health when 0 external channels |
| --- | --- | --- | --- |
| **Loopback Admin Plane** | `127.0.0.1:<port>` | Local management only (`/api/intro`, `/api/skill`, `/api/skill/reset`, `/status`, `/retry/*`, `/events`, `/`). Protected by strict `check_loopback_guard()`. | Always local-only (`loopback_only_admin`). |
| **External Ingress Plane (`ssh_backup`)** | Allowlisted reverse SSH tunnel | Opt-in backup ingress forwarding ONLY explicit public routes to a dedicated handler/policy. | `HealthState.DEGRADED` (`reason="no_public_ingress"`). |

## 2. Strict Node Allowlist & Host-Key Pinning

`ALLOWED_SSH_PROVIDERS` enforces a hard allowlist in priority order:

1. **Priority 0 (optional)** — User-configured private VPS (`custom_vps`), accepted only when explicitly validated (`host` non-empty, no whitespace/shell metacharacters, no loopback/link-local targets unless explicitly allowed in tests, pinned host key required).
2. **Priority 1** — `localhost.run` (public URL pattern `https://[a-z0-9-]+\.lhr\.life`).
3. **Priority 2** — `a.pinggy.io` (public URL pattern `https://[a-z0-9-]+\.(?:a\.free\.)?pinggy\.link`).

Any unlisted host is **rejected** before spawning `ssh.exe`.

### Host-Key Verification Contract
- **Never** pass `StrictHostKeyChecking=no` blindly.
- `build_ssh_command(...)` requires a `UserKnownHostsFile` path that exists and contains a pinned entry for the target host (or matching `[host]:port`), and enforces `-o StrictHostKeyChecking=yes`.
- Mandatory hardening flags:
  - `-o ExitOnForwardFailure=yes`
  - `-o ServerAliveInterval=30`
  - `-o ServerAliveCountMax=3`
  - `-o BatchMode=yes`
  - `-o StrictHostKeyChecking=yes`
  - `-o UserKnownHostsFile=<pinned_known_hosts>`
  - `-N` (no remote shell execution)

## 3. Independent Ephemeral Scoped Token Store (`ssh_token`)

The backup SSH plane is strictly credential-isolated from `data\secret.txt` and `REGISTER_SECRET`:

- `EphemeralTokenManager` issues CSPRNG tokens (`secrets.token_urlsafe(32)`).
- Default TTL: **900 s – 3600 s** (15–60 min; default `1800 s`, configurable within bounds).
- In-memory storage keeps **only** `sha256(token)`, `expires_at`, `issued_at`, `scope`, and `token_id` — never plaintext tokens.
- Verification uses `hmac.compare_digest` against the stored SHA-256 hex digest.
- **Zero reuse**: `data\secret.txt` (main gateway secret) is explicitly rejected on the public SSH backup plane even if passed as `Authorization: Bearer <secret>`.
- **Immediate revocation**: calling `revoke()` (or stopping/exiting the SSH tunnel process) clears the active hash immediately so any subsequent request returns `401 Unauthorized`.

## 4. Dual-Plane Route Isolation

Admin and public traffic are separated by policy, never sharing auth or proxy-header tolerance:

### Admin Plane (Loopback-Only — `check_loopback_guard()`)
- Rejects non-loopback client IPs, forbidden forwarding headers (`X-Forwarded-*`, `CF-Connecting-IP`, `Forwarded`), and non-loopback `Host` headers.
- Routes locked to admin plane: `/`, `/status`, `/api/intro`, `/api/skill`, `/api/skill/reset`, `/retry/*`, `/events`, `/favicon.svg`, `/icon.png`, `/manifest.json`, `/assets/*`.

### Public SSH Backup Plane (`PublicRoutePolicy`)
- Tolerates reverse-proxy headers (`X-Forwarded-*`, `CF-Connecting-IP`, `Forwarded`) **only** on this plane.
- Strict allowlist (default-deny `403` / `404` for everything else):
  - `GET /health` — **sanitized** response only (`{"status": "ok", "plane": "ssh_backup", "uptime_s": ...}`). Zero PIDs, file paths, secrets, channel internals, or cursor state.
  - `POST /mcp`, `DELETE /mcp`, `GET /mcp` — requires valid active `ssh_token` (`Authorization: Bearer <ssh_token>`). Forwards to registered `mcp` upstream handler when present, otherwise returns `503 Service Unavailable` (`{"error": "mcp_upstream_not_registered"}`).
  - `GET /.well-known/oauth-protected-resource`
  - `GET /.well-known/oauth-authorization-server`
  - `POST /oauth/token` — gated by `oauth_enabled` flag (returns `404` when disabled).

## 5. Rate Limiting & Secret-Free Telemetry

- `FixedWindowRateLimiter` protects the public plane against abusive bursts (default `60` requests / `60 s` window per client key, returning `429 Too Many Requests` when exceeded).
- Secret-free counters persisted atomically to `<state_dir>/state/ssh_backup_telemetry.json`:
  - `starts`, `stops`, `exits`, `allowlist_rejections`, `host_key_rejections`
  - `tokens_issued`, `tokens_revoked`, `auth_ok`, `auth_denied`
  - `route_allowed`, `route_denied`, `rate_limited`
  - `last_provider`, `last_public_url`, `last_error_code`, `updated_at`
- Zero plaintext tokens, passwords, or private keys are ever written to telemetry or logs.

## 6. Security Caveat & 2026-12-20 Audit Alignment

- **Free SSH node TLS termination**: providers such as `localhost.run` and `a.pinggy.io` terminate TLS at the tunnel node, so plaintext HTTP traffic is visible on those nodes. Keep the public route allowlist narrow, isolate `ssh_token`, and never send admin credentials over this channel.
- **Open audit items (2026-12-20)**: `pin_host_keys()` / `custom_vps` validation and pre-validation mutation (P2), plus proxy SSE/body-cap/`ssh_token` forwarding and spoofable rate-limit headers (P1), remain open. Note that `custom_vps` `identity_file` is intentionally **not** locked to a single hardcoded directory. Full hardened four-tuple spec and audit status: [FOUR_TUPLE_SPEC.md](FOUR_TUPLE_SPEC.md).
