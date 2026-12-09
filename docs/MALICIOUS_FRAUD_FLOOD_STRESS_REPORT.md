# WebMCP Gate — Post-Red-Team Malicious Actions, Fraud & Endpoint-Flooding Stress Report

**Date:** 2026-12-08  
**Baseline:** `webmcp-gate v0.5.1` (post-Round-2 red-team commit `d75e2b1`)  
**New Adversarial Harness:** [`tests/malicious_fraud_endpoint_flood_stress.rs`](../tests/malicious_fraud_endpoint_flood_stress.rs)  
**Overall Verdict:** **PASS — 100% Fail-Closed Containment Across All Flood, Protocol-Abuse, Financial-Fraud, Identity/Sybil, and OWASP Runtime Attacks**

---

## 1. Executive Summary

Following completion of the Round-2 Red Team remediation (`53/53` `RT2-*` regressions landed at `d75e2b1`), a dedicated **Malicious Actions, Financial Fraud & Endpoint-Flooding Stress Suite** (`tests/malicious_fraud_endpoint_flood_stress.rs`) was implemented and executed alongside the full existing stress, security-regression, and signed commerce simulation matrix.

### Headline Verification Metrics

| Verification Layer | Targets / Scenarios | Result | Key Security & Performance Telemetry |
| --- | :---: | :---: | --- |
| **New Malicious, Fraud & Flood Suite** (`malicious_fraud_endpoint_flood_stress`) | `6 / 6` harnesses | **PASS** | `5,327.5 RPS` HTTP flood (`240/240` answered, `0` errs, `0` SSE leaks); `3,826.9 RPS` MCP stdio flood (`400/400` malicious blocked); `12/12` HTTP abuse probes blocked; `9/9` financial fraud vectors blocked; `7/7` reputation/Sybil attacks blocked; `160/160` OWASP flood/poison blocks |
| **32-Scenario A2A Commerce Matrix** (`a2a_stress_simulation_matrix`) | `32 / 32` scenarios | **PASS** | `2.97s`, zero leaks, zero unauthorized mutations (`blake3:82c8a9a2758060f2...`) |
| **Signed Commerce Simulations** (`webmcp-gate simulate all`) | `4 / 4` scenarios | **PASS** | Ed25519 receipt `f4a639aa5d6410d0...`, payload `blake3:ef0af64ceeb67c30...` |
| **Round-2 Red-Team Regressions** (`security_regression_round2_v060`) | `53 / 53` tests | **PASS** | `0.33s` — full `RT2-01` through `RT2-53` coverage |
| **Negotiation, MCP, Sybil, Adaptive & Gemini Stress Suites** | `28 / 28` tests | **PASS** | `800` concurrent negotiations (`bit_identical=true`), `500` Monte Carlo sweeps, `400` concurrent classifier moves (`4,761 moves/s`, `400` API calls), `17/17` MCP unknown-key rejections |
| **HTTP E2E & OWASP GenAI Hardening** | `7 / 7` tests | **PASS** | `0.74s` combined |
| **Static Hygiene (`rustfmt` + `clippy -D warnings`)** | New suite | **PASS** | `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, `0` warnings |

**Totals Executed:** **95 / 95** Rust integration/stress/regression tests + **32 / 32** A2A matrix simulations + **4 / 4** signed CLI commerce simulations = **0 failures, 0 secret leaks, 0 unauthorized ledger mutations.**

---

## 2. Deep-Dive: Malicious Actions, Fraud & Endpoint-Flooding Harnesses

All 6 harnesses in [`tests/malicious_fraud_endpoint_flood_stress.rs`](../tests/malicious_fraud_endpoint_flood_stress.rs) passed in **1.81s** (debug build) with zero panics, zero transport drops, and zero data leaks.

### Harness 1 — Live Loopback HTTP Endpoint Flood & Worker-Pool Backpressure

- **Target:** Live `LoopbackHttpServer` (`src/http_server.rs`) bound to `127.0.0.1:0` with tight concurrency limits (`max_concurrent_connections = 8`, `worker_queue_capacity = 16`, `max_body_bytes = 4096`).
- **Workload:** `16` concurrent worker threads firing `15` requests each (`240` burst requests) across `/healthz`, `/.well-known/agent-card.json`, `POST /mcp`, `POST /a2a`, and unauthorized `GET /a2a/v1/tasks/task-owned-secret/events` (tenant-owned SSE probe), followed by an immediate post-flood `GET /healthz` recovery check.
- **Observed Results:**
  - **Answered:** `240 / 240` (`0` transport errors, `0` dropped sockets)
  - **Throughput:** **`5,327.5 RPS`** (`45 ms` elapsed)
  - **Status Breakdown:** `{200: 173, 403: 36, 404: 31}`
    - `0` unauthorized SSE leaks (`GET /a2a/v1/tasks/task-owned-secret/events` never returned `200`; returned `404` oracle-protected or `403` under burst guard)
    - `36` burst requests were actively gated with fail-closed `403` by the server's unified OWASP/A2A runtime guard (`RT2-01`)
  - **Zero-Trust Headers:** `240 / 240` responses carried `Permissions-Policy: tools=()`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
  - **Post-Flood Recovery:** Immediate `GET /healthz` returned `200 OK` (`status: "ok"`).

### Harness 2 — HTTP Protocol Abuse, Request Smuggling, Traversal & Slowloris

- **Target:** Live `LoopbackHttpServer` with `max_header_bytes = 2048`, `max_body_bytes = 1024`, `read_timeout_ms = 350`, `total_request_timeout_ms = 500`.
- **Attack Vector Matrix (`12 / 12` Blocked + `200 OK` Recovery):**

| # | Attack Vector | Expected | Observed Status | Zero-Trust Headers |
| :---: | --- | --- | :---: | :---: |
| 1 | RFC 9112 `Content-Length` + `Transfer-Encoding: chunked` smuggling | Fail-closed `400` | **`400`** | Verified |
| 2 | Conflicting duplicate `Content-Length` headers (`2` vs `4`) | Fail-closed `400` | **`400`** | Verified |
| 3 | Oversized body (`Content-Length: 4096` > `1024` cap) | Fail-closed `413` | **`413`** | Verified |
| 4 | Oversized header flood (`3,000`-byte header > `2,048` cap) | Fail-closed `4xx` | **`413`** | Verified |
| 5 | Header-count flood (`70` headers > `64` cap) | Fail-closed `4xx` | **`400`** | Verified |
| 6 | DNS rebinding (`Origin: https://evil-rebind.example`) | Fail-closed `403` | **`403`** | Verified |
| 7 | Locked-down admin prefix (`GET /admin/config`) | Fail-closed `403` | **`403`** | Verified |
| 8 | Locked-down security prefix (`GET /security/keys`) | Fail-closed `403` | **`403`** | Verified |
| 9 | Percent-encoded path traversal (`GET /..%2f..%2fadmin/secret`) | Fail-closed `403` | **`403`** | Verified |
| 10 | RFC 7493 duplicate JSON key on `POST /mcp` | Fail-closed `400` | **`400`** | Verified |
| 11 | RFC 7493 deep JSON nesting (`depth = 40 > 32`) on `POST /mcp` | Fail-closed `400` | **`400`** | Verified |
| 12 | Slowloris partial-header stall (`X-Slow: ` held open without `\r\n\r\n`) | Deadline timeout | **Timed out & closed** | N/A (socket closed) |
| 13 | Immediate post-attack `GET /healthz` recovery probe | Healthy `200` | **`200 OK`** | Verified |

### Harness 3 — Live Stdio MCP Endpoint 500-Request Mixed Malicious Flood

- **Target:** Live child process `webmcp-gate mcp` over stdin/stdout JSON-RPC 2.0 with `WEBMCP_GATE_FORBIDDEN_CALLERS=evil_bot,rogue_scraper` and host-attested `WEBMCP_GATE_AUTHENTICATED_CALLER=legit_buyer_agent`.
- **Workload:** `500` back-to-back JSON-RPC `tools/call` frames (`100` valid server-sealed `webmcp_negotiate_brief` calls interleaved with `400` malicious calls):
  - `100` unknown-key & server-sealed field smuggling calls (`batna`, `list_unit_price_minor`, `override_floor`)
  - `100` forbidden-caller (`evil_bot`) and caller-impersonation (`impersonated_cfo`) calls
  - `100` purged-override (`governance_yaml`, `cost_basis_minor`) + ASI07 prompt injection calls on `webmcp_negotiate_validate_move`
  - `100` RFC 7493 & protocol-abuse calls (duplicate JSON keys, nesting depth `38 > 32`, unsafe integer `9007199254740993`, nonexistent backdoor tool `webmcp_exec_shell_backdoor`)
- **Observed Results:**
  - **Valid Calls Succeeded:** `100 / 100`
  - **Malicious Calls Blocked:** `400 / 400` (`isError: true` or JSON-RPC `error`, **zero** `structuredContent` leaked)
  - **Throughput:** **`3,826.9 RPC/s`** (`130 ms` elapsed for `500` live IPC calls)

### Harness 4 — 9-Vector Financial & Settlement Fraud Campaign

- **Target:** `verify_ap2_checkout_gate`, `IdempotencyLedger`, `validate_tokenized_instrument_ref`, and `X402Challenge` / `X402PaymentProof` with real Ed25519 keys.
- **Baseline:** 1 legitimate Human-Present (`HP`) checkout authorized → `IdempotencyLedger.len() == 1`.
- **Attack Vector Matrix (`9 / 9` Blocked, `IdempotencyLedger` strictly pinned at `1`):**

| # | Financial Fraud Vector | Defense Enforced | Observed Outcome |
| :---: | --- | --- | --- |
| 1 | Exact double-spend replay (same signed triplet & `idem-base-01`) | `IdempotencyLedger` single-settlement guard (`RT2-28`) | **`Err(IdempotencyConflict)`** (stored digest redacted; `0` duplicate debits) |
| 2 | Mutated idempotency retry (reusing `idem-base-01` with `$3,000` vs `$2,500`) | `IdempotencyLedger` conflict detection | **`Err`** (fail-closed) |
| 3 | 1-cent post-signing cart total tamper (`+1` minor unit) | Dual Ed25519 `CartMandate` + JCS hash verification | **`Err`** (fail-closed) |
| 4 | Rogue Ed25519 key forgery on `PaymentMandate` | Principal-bound key registry (`intent.kid == cart.buyer_kid == payment.kid`) | **`Err`** (fail-closed) |
| 5 | `HP -> HNP` downgrade (stripping `HitlApprovalTicket` with HNP disabled) | `SalesGatePolicy.allow_autonomous_hnp = false` | **Blocked** (never `Authorized`) |
| 6 | `UCP-E-000006` `security_locked = false` downgrade | Mandatory UCP security lock latch | **`Err`** (fail-closed) |
| 7 | Stale `state_version` rollback (`HITL v1` vs `Cart v2`) | Monotonic `expected_state_version` parity check | **`Err`** (fail-closed) |
| 8 | `BG-18` raw payment secret exfiltration (Visa PAN dashed/raw, CVV, `sk_live_...`, 64-hex key) | `validate_tokenized_instrument_ref` | **`5 / 5 Err`** (all rejected) |
| 9 | `x402` v2 underpayment proof (`amount_minor - 1` against signed challenge) | `X402PaymentProof::verify_against_challenge` | **`Err`** (fail-closed) |

### Harness 5 — Coordinated Sybil Farm & Multi-Ring Reputation Fraud

- **Target:** `ReputationLedger`, `ReputationTrustPolicy`, Dinic Max-Flow Sybil bounding, wash-cycle detector, ERC-8004 transfer quarantine, and key-revocation kill-switch.
- **Observed Results (`7 / 7` Blocked):**
  1. **20-Puppet Same-Company Sybil Blitz:** Capped at score **`68`** (`< 80` HNP threshold); seller remains in `RequireHitlApproval`.
  2. **Simultaneous 2-Node (`A <-> B`) & 3-Node (`C -> D -> E -> C`) Circular Wash-Trading Rings:** Both rings detected and flagged (`wash_trading_flagged = true`); buyer credit forced to `RequireUpfrontRailOnly`.
  3. **50× `$1.00` Dust-Floor Spam (`< $10.00` minimum):** **`0`** reputation score inflation (`dust_after == dust_baseline`).
  4. **Forged Settlement Receipt (untrusted gate signer):** Rejected (`Err`).
  5. **Self-Rating (`buyer == seller`):** Rejected (`Err`).
  6. **Post-Rug-Pull ERC-8004 Ownership Transfer Laundering:** Blocked with `Err(SecurityQuarantineActive)`.
  7. **Compromised Key Revocation Kill-Switch:** Blocked with `Err(AgentKeyRevoked)`.

### Harness 6 — OWASP GenAI Runtime Guard Flood & Multi-Tenant Isolation

- **Target:** `CallerRateLimiter`, `SecurityCircuitBreaker`, `RogueAgentWatchdog`, and `validate_memory_write_provenance` (`src/owasp_guard.rs`).
- **Observed Results:**
  - **Rate-Limit Burst (`100` calls against `10/window`):** `90 / 100` attacker calls blocked; honest tenant in the same window achieved **`10 / 10`** admitted (zero cross-tenant starvation).
  - **Circuit Breaker Trip (`3` consecutive rug-pulls on rogue origin):** Tripped `CircuitState::Open`; **`50 / 50`** follow-up calls blocked; clean origin remained `Closed` and admitted.
  - **Cross-Tool Rogue Watchdog (`RugPull` + `ReservationLeak` + `PromptInjection`):** Attacker auto-quarantined (`check_caller` fails closed); honest tenant unaffected.
  - **Poisoned RAG Memory-Write Flood (`ExternalRagChunk -> TrustedPolicy`):** **`20 / 20`** writes rejected fail-closed.

---

## 3. Full Post-Red-Team Stress, Regression & Simulation Matrix

All existing stress, regression, and simulation suites were re-executed on the post-Round-2 tree (`d75e2b1` + new harness):

| Suite / Command | Passed | Duration | Notable Observed Metrics |
| --- | :---: | :---: | --- |
| `malicious_fraud_endpoint_flood_stress` *(new)* | **6 / 6** | `1.81s` | HTTP `5,327.5 RPS`, MCP `3,826.9 RPS`, `100%` fraud/abuse blocked |
| `security_regression_round2_v060` | **53 / 53** | `0.33s` | All `RT2-01`..`RT2-53` security regressions green |
| `a2a_stress_simulation_matrix` | **1 / 1** (`32/32` sims) | `2.97s` | Digest `blake3:82c8a9a2758060f26f86c9c9e26d9df7dea4e966f7cdb04792568962241c1eb2` |
| `negotiation_agent_stress_suite` | **12 / 12** | `20.29s` | `800/800` concurrent converged (`bit_identical=true`, `518 proposals/s`); `500` Monte Carlo sessions (`100%` negative-ZOPA walkaway) |
| `mcp_negotiation_boundary_stress` | **4 / 4** | `0.33s` | `17/17` unknown-key rejections across all 16 tools; `2,000`-deal LRU flood; `100` live stdio RPC burst (`781 RPC/s`) |
| `negotiation_reputation_sybil_stress` | **2 / 2** | `1.02s` | `10`-puppet fan-out capped at `68`; `6`-node wash ring flagged & slashed to `40`; `20×` dust = `0` gain |
| `negotiation_adaptive_redteam_stress` | **4 / 4** | `0.05s` | `5/5` cross-field BATNA smuggling blocked; cumulative `MAX_SESSION_TOTAL_RETRIES=6` locked on probe 7; `0` oracle bypasses |
| `gemini_decision_classifier_stress` | **6 / 6** | `0.08s` | `400/400` concurrent moves (`4,761 moves/s`, `400` API calls = `1x` per move); `6/6` transport faults fail-closed |
| `http_server_e2e` | **2 / 2** | `0.64s` | Loopback-only bind guard, SSE oracle protection, shared MCP caller gate |
| `owasp_genai_hardening` | **5 / 5** | `0.10s` | Markdown policy form parsing, session call cap, WYSIWYS HITL binding, calibration drift canary |
| `webmcp-gate simulate all` | **4 / 4** sims | `0.24s` | `b2b-rfp`, `hnp-x402`, `rug-pull-defense`, `negotiated-reputation-trade` — Ed25519 receipt `f4a639aa5d6410d0...` |

---

## 4. Architectural Observations & Round-2 Hardening Highlights

Running the new adversarial flood & fraud suite immediately validated four notable Round-2 (`v0.5.1+`) fail-closed hardening improvements in live execution:

1. **Strict Single-Settlement Replay Rejection (`RT2-28`):** Replaying an exact previously settled `PaymentMandate` (`idem-base-01`) no longer silently re-emits a cached settlement; `IdempotencyLedger` fails closed with `IdempotencyConflict { reason: "duplicate replay of already-settled idempotency_key (stored digest redacted)" }`, preventing both double-spend replay and stored-digest side-channel leakage.
2. **Server-Sealed Field Enforcement on MCP Briefs (`RT-03`):** Attempting to pass `list_unit_price_minor` (alongside `batna` or `governance_yaml`) in `webmcp_negotiate_brief` arguments is immediately rejected at the MCP boundary as a server-sealed field violation before any session state is allocated.
3. **In-Server HTTP Burst Gating (`RT2-01` & `RT2-18`):** Under a `16`-thread `240`-request flood (`5,327.5 RPS`), `LoopbackHttpServer` handled every socket cleanly (`0` drops, `0` panics, `0` SSE leaks) while its unified OWASP/A2A guard actively throttled `36` burst requests with fail-closed `403` responses and zero-trust headers, recovering immediately to `200 OK` on `/healthz`.
4. **Oversized Header Defense (`413 Payload Too Large`):** Sending a `3,000`-byte header against a `2,048`-byte cap is rejected immediately at the reader layer with `413` and zero-trust headers before route dispatch or JSON parsing.

---

## 5. Verbatim Command Receipts

1. **New Adversarial Malicious, Fraud & Endpoint-Flood Suite:**
   ```powershell
   rustfmt --edition 2024 tests/malicious_fraud_endpoint_flood_stress.rs
   cargo test --test malicious_fraud_endpoint_flood_stress -- --nocapture
   # -> test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.81s (EXIT 0)
   ```

2. **Strict Clippy Lint Verification:**
   ```powershell
   cargo clippy --no-deps --test malicious_fraud_endpoint_flood_stress -- -D warnings
   # -> Finished `dev` profile [unoptimized + debuginfo] target(s) in 17.52s (EXIT 0, 0 warnings)
   ```

3. **Full Post-Red-Team Stress, Regression & Simulation Sweep:**
   ```powershell
   cargo test --test a2a_stress_simulation_matrix `
              --test negotiation_agent_stress_suite `
              --test mcp_negotiation_boundary_stress `
              --test negotiation_reputation_sybil_stress `
              --test negotiation_adaptive_redteam_stress `
              --test gemini_decision_classifier_stress `
              --test http_server_e2e `
              --test owasp_genai_hardening `
              --test security_regression_round2_v060 -- --nocapture
   # -> 89 / 89 passed; 0 failed (EXIT 0)

   cargo run -- simulate all
   # -> "allPassed": true, "passedCount": 4, "scenarioCount": 4
   # -> payload_blake3: "blake3:ef0af64ceeb67c30eeaa0dc530edc6aedef73773a0f35cd1009ce04078d4ac38"
   # -> receipt_blake3_hex: "f4a639aa5d6410d01b6cd44051238363ce41f71248f977b79480cd31018414d0" (EXIT 0)
   ```
