# Cloudflare Workers KV Quota & Hidden-Defect Fix Plan (`D:\pc-edge-gateway`)

**Date:** 2026-12-19  
**Scope:** `D:\pc-edge-gateway` only (`gateway_daemon.py`, `module_manager.py`, `ingress_setup.py`, `routes.json`).  
**Out of scope / untouched:** `D:\pc-edge-gateway\v4_arch`, `D:\gemini-web-pc-bridge`, and all running live processes (no restarts during implementation).

## 1. Root Cause & Generalized Defect Classes

1. **盲目心跳写债 (Unconditional Periodic External Writes / Quota-Blind Heartbeats)**
   - `gateway_daemon.py` `ExtraTunnelRunner._heartbeat_loop()` unconditionally sent `PUT /_register` every `60.0 s` (`1,440 PUT/day`, 44% over Cloudflare Workers KV free-tier 1,000 writes/day) even when `target`, `relay_origin`, `token_hashes`, and `ttl_s` had not changed.
   - `gateway_daemon.py` `ExtraTunnelRunner.ensure_relay_heartbeat()` repeated the same pattern during `cf_quick` disconnects / 429 cooldowns (`60.0 s` → `1,440 PUT/day`).
   - Generated Worker JS `/_register` in `ingress_setup.py` unconditionally called `env.RELAY_KV.put("state", ...)` on every write without checking existing state or remaining TTL.
   - `module_manager.py` pushed `PUT /_register` on route/agent sync without checking whether the payload fingerprint changed.

2. **隐性常数封顶债 (Hardcoded Clamp Ceilings Swallowing Config)**
   - `gateway_daemon.py`: `_heartbeat_loop()` clamped interval via `min(90.0, float(ttl_s) / 3.0)` (flooring daily writes at `960/day` even at `ttl_s=3600`).
   - `gateway_daemon.py`: `ensure_relay_heartbeat()` clamped interval via `min(75.0, float(ttl_s) / 3.0)` (flooring daily writes at `1,152/day` even at `ttl_s=3600`).
   - `ingress_setup.py` Worker JS: clamped `expirationTtl` via `Math.min(600, ...)` despite API/UI accepting `60..3600 s`.

3. **重试风暴与 429 联动盲区 (429 / Quota-Blind Retry Amplification)**
   - `register_discovery_target()` broke on HTTP `4xx` inside a single call but did not parse `Retry-After`, had no jitter on backoff sleep, and exposed no circuit breaker (`circuit_open_until`) to callers, so the next periodic tick fired immediately.
   - Periodic heartbeats passed `retries=2` (doubling `5xx` traffic instead of deferring to the scheduled backoff).
   - `cloudflared` 429 cooldown only throttled tunnel restarts and left `ensure_relay_heartbeat()` writing to KV every `60 s`.

4. **契约脱节与可观测性盲区 (Config-vs-Code Default Drift & Missing Telemetry)**
   - Four conflicting TTL contracts: `routes.json` omitted `heartbeat_ttl_s` (implicit `180 s`), API/UI validated `60..3600 s`, Worker JS capped at `600 s`, and Python daemon capped heartbeat intervals at `75 s` / `90 s`.
   - Zero persistent counter/log for `_register` attempts, `2xx`, skipped writes, `429` responses, or circuit-breaker state (`state/tunnels.json` stored only a boolean `registered_ok`).

## 2. Unified Single-Source-of-Truth Contract

- `MIN_HEARTBEAT_TTL_S = 60`
- `MAX_HEARTBEAT_TTL_S = 3600`
- `DEFAULT_HEARTBEAT_TTL_S = 1800` (30 min)
- **Renewal interval:** `compute_heartbeat_interval_s(ttl_s) = max(60.0, min(1800.0, float(clamped_ttl) * 0.5))`
  - `ttl_s = 60` → `60.0 s`
  - `ttl_s = 180` → `90.0 s`
  - `ttl_s = 1800` → `900.0 s` (15 min) → **96 writes/day** baseline (90.4% headroom under 1,000/day KV free tier)
  - `ttl_s = 3600` → `1800.0 s` (30 min) → **48 writes/day** baseline
- **Change-detection fingerprint:** SHA-256 over canonical `{target, relay_origin, sorted(token_hashes), ttl_s}`. State changes write immediately; unchanged state renews only when the interval elapses.
- **Worker JS idempotency:** On `PUT`/`POST /_register`, read existing `"state"` via `env.RELAY_KV.get("state", "json")`; if `target`, `relay_origin`, `token_hashes`, and `ttl_s` match AND `> 25%` of `ttl_s` remains before `expires_at_ms`, return `200 { ok: true, skipped: true }` without calling `env.RELAY_KV.put`.
- **429 Circuit Breaker & Telemetry:** Parse `Retry-After` (seconds or HTTP date) on `429`; open a shared circuit breaker (`circuit_open_until`, default fallback `300 s`, capped conservatively at `3600 s`). Persist non-secret counters atomically to `state/discovery_telemetry.json`.

## 3. Block-by-Block Execution & Verification

- **Block 0:** Write this plan document.
- **Block 1:** `gateway_daemon.py` — constants, `compute_heartbeat_interval_s`, `discovery_payload_fingerprint`, `Retry-After` parser, jittered backoff, 429 circuit breaker, atomic `state/discovery_telemetry.json`. Verify via `py_compile` + isolated unit test.
- **Block 2:** `gateway_daemon.py` + `module_manager.py` — update `_heartbeat_loop()`, `ensure_relay_heartbeat()`, and `module_manager.py` sync path to use `compute_heartbeat_interval_s`, `retries=1` (or `0` on periodic heartbeats), circuit breaker check, and fingerprint-based redundant-write suppression. Verify via `py_compile` + isolated unit test.
- **Block 3:** `ingress_setup.py` + `routes.json` — align API/UI default & bounds (`60..3600`, default `1800`), align Worker JS `ttl_s` ceiling (`60..3600`, default `1800`) + idempotent `RELAY_KV.get` skip logic, set `cf_quick.discovery.heartbeat_ttl_s = 1800` in `routes.json`. Verify via `py_compile`, JSON check, and JS syntax/logic test.

## 4. Rollback Notes

- Every file modified via `FileEdit`/`FileWrite` retains a pre-write snapshot for rollback.
- To revert `routes.json`, remove `"heartbeat_ttl_s": 1800` from `extra_tunnels[0].discovery`.
- Deleting `state/discovery_telemetry.json` safely resets telemetry counters with no impact on routing.

## 5. Manual Follow-Up Required After Implementation

1. **Restart `tunnel_coordinator.py` (PID `25916`)** (or restart EdgeDock gateway) so the running coordinator loads the updated `gateway_daemon.py`, `module_manager.py`, and `routes.json`.
2. **Redeploy the updated Cloudflare Worker JS** (regenerated by `ingress_setup.py`) to `<your-worker>.<your-subdomain>.workers.dev` so the edge enforces the `60..3600` TTL ceiling and `skipped: true` KV write suppression.
