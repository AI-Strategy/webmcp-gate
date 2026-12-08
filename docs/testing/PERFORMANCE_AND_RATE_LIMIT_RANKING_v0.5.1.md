# Performance & AI/API Rate-Limit Ranking Report (`webmcp-gate v0.5.1`)

- **Version:** `v0.5.1` (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)
- **Scope:** End-to-end performance ranking across cryptographic hotpaths, multi-threaded negotiation throughput, MCP stdio & HTTP transport, **AI token/RPM/TPM efficiency**, and **internal API rate-limiting, quota, and circuit-breaker controls**.
- **Evidence Sources:**
  - Live release microbenchmarks: [`benches/hotpath_microbench.rs`](../../benches/hotpath_microbench.rs) (`cargo bench -p webmcp-gate --bench hotpath_microbench`, `warmup=500`, `iters=10,000`)
  - Multi-threaded negotiation stress suite: [`NEGOTIATION_AGENT_STRESS_REPORT.md`](./NEGOTIATION_AGENT_STRESS_REPORT.md) & [`NEGOTIATION_ADVANCED_STRESS_REPORT.md`](./NEGOTIATION_ADVANCED_STRESS_REPORT.md)
  - `gemini-decision-1` classifier stress suite: [`GEMINI_DECISION_STRESS_REPORT.md`](./GEMINI_DECISION_STRESS_REPORT.md)
  - OWASP GenAI rate-limit & quota implementation: [`src/owasp_guard.rs`](../../src/owasp_guard.rs), [`src/http_server.rs`](../../src/http_server.rs), [`src/gemini_decision.rs`](../../src/gemini_decision.rs), and [`docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`](../forms/OWASP_SECURITY_SETTINGS_FORM.md)

---

## 1. Executive Scorecard & Tier Ranking

`webmcp-gate` is **never the latency or throughput bottleneck** in an AI agent stack. Its pure-Rust cryptographic and sanitization hotpaths run in **2.8–76.5 µs**—roughly **1,000× to 10,000× faster** than any upstream LLM completion, `gemini-decision-1` HTTPS round-trip, or live browser CDP call. Where rate limits and scaling trade-offs actually matter is at the **AI API quota boundary** and the **loopback HTTP transport layer**.

| Rank / Tier | Subsystem / Dimension | Measured / Configured Performance | AI & API Rate-Limit Impact | Verdict |
| :---: | :--- | :--- | :--- | :--- |
| **Tier S** (`9.8 / 10`) | **Local Security & Crypto Hotpaths** (`jcs`, `unicode_guard`, `sanitizer`, Ed25519) | **`2.77 µs`** JCS · **`6.94–11.04 µs`** UTS #39 · **`76.47 µs`** full AST sanitizer (**`13.1k ops/s`**) · **`3,225 signed proposals/s`** (8 threads) | Zero external API calls; deterministic local CPU cost is `<0.01%` of an LLM turn. | **Best-in-Class** |
| **Tier S** (`9.6 / 10`) | **AI Token-Rate-Limit (TPM) & RPM Amplification** (`SEP-2640` + `gemini-decision-1` batching) | Up to **98.7% upfront context token reduction** (`150k -> 2k` tokens); **`18× -> 1×`** remote classifier call batching (`400` calls for `400` moves); **`0` output tokens** on `v1beta/decisions` | Directly multiplies effective upstream LLM TPM & RPM headroom while eliminating generative output-token burn on safety checks. | **Best-in-Class** |
| **Tier A** (`8.8 / 10`) | **Internal AI/API Rate Limits & Abuse Controls** (`OWASP-01`–`03`, Behavioral-DP) | **`60 calls / 60s`** per `(caller, origin)` (`2,048` bucket cap) · **`100 calls / session`** lock-free `DecisionCallBudget` · **`3`-strike** circuit breaker · **`5`-pt / `300s`** sliding rogue watchdog · **`3`/round & `6`/session** oracle lockout | Strong fail-closed protection against runaway agent loops, bill-shock (`LLM06`), and BATNA probing. Minor trade-off: fixed-window limiter allows up to `2×` boundary bursts and state is in-process. | **Production-Ready (Single-Node)** |
| **Tier A-** (`8.4 / 10`) | **Stdio MCP Protocol Boundary** (`webmcp-gate` MCP server) | **`1,388–2,173 RPCs/sec`** sustained sequential stdio JSON-RPC burst (`0.46–0.72 ms/RPC`) with strict RFC 7493 & `additionalProperties: false` checks | Far exceeds human/agent MCP tool-call rates (`<5 RPCs/sec` per agent). | **Fast & Hardened** |
| **Tier B** (`7.2 / 10`) | **Loopback HTTP/A2A Server** (`webmcp-gate serve`) | Synchronous `std::net::TcpListener` (`127.0.0.1:9440`), `Connection: close`, `16 KiB` headers, `4 MiB` body, `5s` R/W + `10s` Slowloris deadline | Ideal for zero-dependency local IDE/agent sidecar use; **not** designed as a high-concurrency multi-tenant internet gateway without an async reverse proxy / `webmcp-gate-middleware` in front. | **Purpose-Built Local Sidecar** |
| **Tier C** (External) | **External AI & Browser Bottlenecks** (Upstream LLMs, `gemini-decision-1` HTTPS, Chrome CDP) | LLM turns: `500 ms–15 s` + provider RPM/TPM caps · `gemini-decision-1`: `500 ms` fail-closed timeout · Chrome CDP: `20–500 ms` per isolated-world eval | **Primary system bottleneck (~99.9% of wall-clock latency and 100% of external rate-limit errors).** | **External Constraint** |

---

## 2. Measured Local Compute & Throughput Benchmarks (`Tier S`)

### 2.1 Release Hotpath Microbenchmarks (`benches/hotpath_microbench.rs`)

Measured on `webmcp-gate v0.5.1` (`cargo bench -p webmcp-gate --bench hotpath_microbench`, `--release`, `warmup = 500`, `iters = 10,000`):

| Operation | Payload Profile | Latency (`ns/op`) | Latency (`µs/op`) | Throughput (`ops/sec`) | Share of a `500 ms` AI Call |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `jcs::canonicalize_jcs_value` | 20-key BMP JSON object (RFC 8785) | `2,765.9 ns` | **`2.77 µs`** | **`361,548.6 /s`** | `0.0006%` |
| `unicode_guard::canonicalize_for_security_scan` | Clean ASCII input | `6,944.8 ns` | **`6.94 µs`** | **`143,991.8 /s`** | `0.0014%` |
| `unicode_guard::canonicalize_for_security_scan` | Adversarial Cyrillic homoglyphs + HTML comments + ZWSP | `11,043.4 ns` | **`11.04 µs`** | **`90,552.1 /s`** | `0.0022%` |
| `sanitizer::sanitize_and_scrub_tool_output_with_nonce` | Realistic 4-invoice JSON tool response (full AST + secret scrub + UTS #39 + EchoLeak + 128-bit CSPRNG nonce) | `76,465.6 ns` | **`76.47 µs`** | **`13,077.8 /s`** | `0.0153%` |

### 2.2 End-to-End Multi-Threaded & Protocol Throughput

Measured across the release stress suites ([`NEGOTIATION_AGENT_STRESS_REPORT.md`](./NEGOTIATION_AGENT_STRESS_REPORT.md), [`NEGOTIATION_ADVANCED_STRESS_REPORT.md`](./NEGOTIATION_ADVANCED_STRESS_REPORT.md), [`GEMINI_DECISION_STRESS_REPORT.md`](./GEMINI_DECISION_STRESS_REPORT.md)):

| Workload | Concurrency | Measured Elapsed | Sustained Throughput | Notes |
| :--- | :---: | :---: | :---: | :--- |
| Composite Classifier + DLP + Ed25519 Moves (`400` moves, in-process transport) | `8` OS threads | `24 ms` | **`16,666 moves/sec`** | Lock-free `Arc<CompositeSemanticRiskClassifier>` |
| Full Negotiation Sessions (`800` sessions × `2` signed+verified proposals, two-pass UTS #39 DLP + Lean-backed kernel) | `8` OS threads | `427–496 ms` | **`1,612 sessions/sec`** / **`3,225 proposals/sec`** | 100% bit-identical hashes across runs |
| Live Stdio MCP JSON-RPC Burst (`100` sequential `brief` + `validate_move` RPCs) | `1` process | `46–72 ms` (peak) | **`1,388–2,173 RPCs/sec`** | Includes full JSON-RPC framing + RFC 7493 `StrictIJsonVisitor` |
| Single-Threaded Monte Carlo Negotiation Sweep (`500` sessions, `2,370` proposals) | `1` OS thread | `4,406 ms` | **`538 proposals/sec`** | Full utility, DoA, margin & signature loop |
| `proptest` Kernel Differential Fuzz (`2,816` randomized vectors) | Default runner | `230 ms` | **`12,243 cases/sec`** | `0` divergences vs. `verified_kernel` |
| Extreme Arithmetic Bound (`concession_cap_for_round(10_000, 1, u32::MAX)`) | `1` OS thread | `0.035 ms` | **`28,571 ops/sec`** | Zero overflow, `u128` checked math |

---

## 3. AI & API Rate-Limit Deep Dive

This is the most critical dimension for production AI agents, where upstream providers enforce strict **RPM (Requests Per Minute)**, **TPM (Tokens Per Minute)**, **RPD (Requests Per Day)**, and **concurrent-connection** quotas.

### 3.1 How `webmcp-gate` Multiplies Upstream AI Rate-Limit Headroom (`Tier S`)

1. **Up to 98.7% Token-Rate-Limit (TPM) Savings via `SEP-2640` Progressive Disclosure:**
   - Standard MCP tool dumps inject dozens or hundreds of verbose JSON schemas into every LLM prompt (`~150,000` tokens on large catalogs), rapidly exhausting provider TPM ceilings and triggering HTTP `429` throttling.
   - `webmcp-gate` pins tools inside `PinnedToolRegistry` (`64` tools/origin, `256`/session) and exposes progressive discovery (`names_only` → `summary` → `full`) plus out-of-context `CatalogFilterSpec` filtering, shrinking upfront context to `~2,000` tokens (**~75× more turns per TPM bucket**).
2. **18× Reduction in Outbound Classifier RPM (`src/negotiation/arbiter.rs`, `src/negotiation/privacy_dlp.rs`):**
   - Early stress profiling revealed `18` remote `gemini-decision-1` calls per advisor move (`7,200` calls for `400` moves).
   - Post-optimization, Pass-2 deduplication + deterministic-only leetspeak folding + single-call 5-field batching (`rationale`, `sku`, `item_name`, `category`, `negotiation_id`) reduced remote egress to **`1` API call per move** (`assert_eq!(total_calls, 400)` in `tests/gemini_decision_classifier_stress.rs`) — an **18× RPM and API-cost reduction**.
3. **Zero Output-Token Consumption on Safety Classification (`src/gemini_decision.rs`):**
   - `gemini-decision-1` (`POST /v1beta/decisions`) returns calibrated log-probabilities (`noul`, `choice`, `score`) in a single forward pass with **zero generated output tokens** and parallel multi-question batching—avoiding the most expensive and heavily rate-limited quota tier (output TPM) of generative chat models.
4. **Hard Egress Size & Timeout Caps (`src/gemini_decision.rs`):**
   - `DEFAULT_DECISION_TIMEOUT_MS = 500 ms` (prevents hung sockets from piling up concurrent requests), `MAX_DECISION_INPUT_BYTES = 64 KiB`, `MAX_DECISION_RESPONSE_BYTES = 256 KiB`.

### 3.2 Complete Matrix of Internal Rate Limits, Quotas & Circuit Breakers (`Tier A`)

All internal AI/API guardrails are deterministic, fail-closed, and tunable via [`docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`](../forms/OWASP_SECURITY_SETTINGS_FORM.md) (`WEBMCP_GATE_OWASP_SETTINGS_MD`, max `64 KiB`).

| Control | Source Symbol | Default Limit | Algorithm / Scope | Memory DoS Bound | Failure Mode |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **MCP / API Caller Rate Limit** | `CallerRateLimiter` (`src/owasp_guard.rs`) | **`60 calls / 60s`** (`1 req/s` avg, `60` burst) | Fixed window per `(canonical_caller_id, canonical_origin)` | `MAX_RATE_LIMIT_BUCKETS = 2,048` (evicts expired first, then fails closed) | `RateLimitExceeded` (HTTP `429` / MCP error) |
| **AI Decision API Session Budget** | `DecisionCallBudget` (`src/owasp_guard.rs`) | **`100 calls / session`** | Lock-free `AtomicU32` CAS counter (`BudgetedGeminiDecisionTransport`) | `O(1)` (`4` bytes/session) | `DecisionCallBudgetExhausted` (blocks further remote API egress) |
| **Security Circuit Breaker** | `SecurityCircuitBreaker` (`src/owasp_guard.rs`) | **`3` consecutive failures** | Per `(origin / session)` strike counter + global operator `trigger_emergency_halt` | `MAX_CIRCUIT_KEYS = 1,024` | `CircuitOpen` (immediate short-circuit before any API/tool call) |
| **Cross-Tool Rogue Watchdog** | `RogueAgentWatchdog` (`src/owasp_guard.rs`) | **`>= 5` score / `300s`** | Sliding window per `caller_id` (rug-pull/DPoP=`3`, DLP/poison=`2`, rate/origin=`1`) | `1,024` callers × `256` events/caller | `CallerAutoQuarantined` (blocks caller across **all** tools) |
| **Behavioral-DP Oracle Lockout** | `NegotiationArbiter` (`src/negotiation/`) | **`3` probes/round**, **`6` rejected/session** | Counts both `Ok` & `Err` same-round probes; cross-round cumulative cap | Per-session state | Permanent `WalkedAway` lockout (`Lean 4` Theorem `8a–8d`) |
| **HTTP Ingress & Slowloris Caps** | `HttpServerConfig` (`src/http_server.rs`) | **`16 KiB`** headers (`64` max), **`4 MiB`** body, **`5s`** R/W, **`10s`** total | Per-connection `TcpStream` timeouts + `Connection: close` | Bounded per request | HTTP `413` / `431` / `408` / socket drop |
| **Pinned Tool & Ledger Caps** | `PinnedToolRegistry`, `SpentDealLedger` | **`64`** tools/origin, **`256`** tools/session, bounded ledger | Canonical origin registry + idempotency ledger | Hard static ceilings | `CapacityExceeded` / `IdempotencyConflict` |

---

## 4. Honest Bottlenecks & Trade-Offs (Where `webmcp-gate` Ranks Lower)

To make this ranking actionable for production operators, here are the exact architectural ceilings and rate-limit edge cases in `v0.5.1`:

1. **Fixed-Window Boundary Burst (`CallerRateLimiter` — `Tier A`, not `Tier S`):**
   - `CallerRateLimiter` uses a deterministic fixed window (`now_unix - window_start_unix >= window_secs`). If an agent sends `60` calls at `t = 59s` and `60` calls at `t = 60s`, it can achieve a **`2×` short burst (`120` calls in `2s`)**.
   - *Mitigation:* Because `RogueAgentWatchdog` uses a **sliding `300s` window** and counts `RateLimitExceeded` violations (`+1` each), repeated limit-hammering auto-quarantines the caller after `5` limit hits. For strict smooth pacing against tight upstream AI RPM limits, pair with a token-bucket limiter at your API gateway.
2. **In-Process Rate-Limit State (Single-Node Scope):**
   - `CallerRateLimiter`, `DecisionCallBudget`, `SecurityCircuitBreaker`, and `RogueAgentWatchdog` live in local process memory. Running `N` horizontally scaled replicas without a shared edge store multiplies effective per-caller limits by `N`.
   - *Mitigation:* Keep `webmcp-gate` as a 1:1 local agent sidecar, or front multi-replica deployments with Redis/Envoy rate limiting + `crates/webmcp-gate-middleware` (`tower`/`axum`).
3. **Synchronous `TcpListener` + `Connection: close` on `webmcp-gate serve` (`Tier B`):**
   - `src/http_server.rs` deliberately uses pure `std::net::TcpListener` (zero Tokio/Hyper bloat in the core CLI binary) with a synchronous accept loop and `Connection: close`.
   - A slow client or a `500 ms` `gemini-decision-1` call on a request holds the accept loop until that request completes (capped at `10s` by `total_request_timeout_ms`).
   - *Throughput ceiling:* Fast local endpoints handle hundreds of req/s, but concurrent external-API-backed HTTP requests serialize to **`~2 req/s` per `500 ms` remote call**.
   - *Mitigation:* Use `crates/webmcp-gate-middleware` inside an async `axum`/`tokio` server for high-concurrency multi-tenant HTTP workloads.
4. **No Built-In Upstream HTTP `429` `Retry-After` / Exponential Backoff in `gemini-decision-1` Client (`src/gemini_decision.rs`):**
   - By design, `gemini-decision-1` fails closed within **`500 ms`** (`Active` mode → `10,000 bps` block; `Shadow` mode → non-blocking telemetry) rather than retrying with exponential backoff, so a security check never stalls an agent for 30+ seconds.
   - *Trade-off:* If your Google AI Studio / Vertex AI project hits upstream `429 RESOURCE_EXHAUSTED`, `Active` mode will immediately fail closed and block moves rather than queuing/retrying. Operators running high-volume fleets should provision dedicated Tier 2+ / Provisioned Throughput quotas or use `Shadow` mode during ramp-up.

---

## 5. Recommended Rate-Limit Profiles by Deployment Tier

Edit [`docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`](../forms/OWASP_SECURITY_SETTINGS_FORM.md) and load via `WEBMCP_GATE_OWASP_SETTINGS_MD`:

| Deployment Profile | `rate_limit_max_calls_per_window` | `rate_limit_window_secs` | `gemini_decision_max_calls_per_session` | `circuit_breaker_consecutive_failures` | Recommended Transport |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Strict Interactive IDE / Single Agent** (Default) | `60` | `60` | `100` | `3` | Stdio MCP (`webmcp-gate`) or `127.0.0.1` sidecar |
| **Free / Tier-1 LLM API Key** (Tight RPM/TPM) | `15` | `60` | `30` | `2` | Stdio MCP + `names_only` progressive disclosure |
| **High-Volume Autonomous Commerce Fleet** | `300` | `60` | `500` | `3` | Async `axum` + `webmcp-gate-middleware` + shared edge Redis limiter |
| **Adversarial Red-Team / Untrusted Counterparty** | `20` | `60` | `50` | `2` | Stdio MCP + `Active` `gemini-decision-1` + `require_wysiwys_hitl_binding: true` |

---

## 6. Verification Receipts

- **Live Hotpath Microbenchmark Run (`v0.5.1`):**
  ```text
  cargo bench -p webmcp-gate --bench hotpath_microbench
  jcs::canonicalize_jcs_value (20-key BMP object)            |   2765.9 ns/op |   361548.6 ops/s
  unicode_guard::canonicalize_for_security_scan (ASCII)      |   6944.8 ns/op |   143991.8 ops/s
  unicode_guard::canonicalize_for_security_scan (homoglyph)  |  11043.4 ns/op |    90552.1 ops/s
  sanitizer::sanitize_and_scrub_tool_output_with_nonce       |  76465.6 ns/op |    13077.8 ops/s
  EXIT 0
  ```
- **Companion Stress Suites:** `negotiation_agent_stress_suite` (`12/12 PASS`), `mcp_negotiation_boundary_stress` (`4/4 PASS`), `negotiation_kernel_proptest_fuzz` (`6/6 PASS`, `2,816` cases), `gemini_decision_classifier_stress` (`6/6 PASS`).
