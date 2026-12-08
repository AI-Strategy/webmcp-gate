# OWASP GenAI Security Guard Default Settings Form (`webmcp-gate`)

> **Companion Coverage Audit & Plan:** [`docs/security/OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md`](../security/OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md)
>
> **Runtime Parser:** `webmcp_gate::owasp_guard::OwaspGuardSettings::from_markdown_settings_doc(markdown)` reads the fenced `yaml` block below directly using `webmcp-gate`'s bomb-proof `yaml_safe` parser.

---

## How to Edit Your Default Security Settings

Edit any value inside the **`yaml` block below** to customize your deployment's default OWASP GenAI (`LLM01`–`LLM10` & `ASI01`–`ASI10`) runtime limits. All fields are validated fail-closed at startup (`OwaspGuardSettings::validate()`): zero values or out-of-range bounds are rejected immediately.

```yaml
# OWASP-01 (LLM06 + ASI08): Rate Limiting, Decision Call Budget & Circuit Breaker
rate_limit_max_calls_per_window: 60
rate_limit_window_secs: 60
gemini_decision_max_calls_per_session: 100
circuit_breaker_consecutive_failures: 3

# OWASP-03 (ASI10): Cross-Tool Rogue-Agent Behavioral Watchdog
rogue_watchdog_violation_threshold: 5
rogue_watchdog_window_secs: 300

# OWASP-02 (ASI09): Human-Agent Trust Exploitation (WYSIWYS HITL Binding)
require_wysiwys_hitl_binding: true

# OWASP-04 (ASI06 + LLM09): Tainted Memory & External RAG Write Gate
allow_tainted_memory_persistence: false
max_tainted_memory_ttl_secs: 900

# OWASP-05 (LLM05): Gemini Decision 1 Calibration Canary Thresholds (basis points)
calibration_max_ece_bps: 500
calibration_max_false_pass_bps: 50
```

---

## Setting Reference & Safe Ranges

| Setting Key | OWASP Control | Default | Allowed Range | Security Effect |
| :--- | :---: | :---: | :---: | :--- |
| **`rate_limit_max_calls_per_window`** | `LLM06` | `60` | `>= 1` | Maximum MCP tool calls per `(caller_id, origin)` per fixed window before returning `RateLimitExceeded`. |
| **`rate_limit_window_secs`** | `LLM06` | `60` | `>= 1` | Rate-limit window length in seconds. |
| **`gemini_decision_max_calls_per_session`** | `LLM06` | `100` | `>= 1` | Hard session cap on outbound `gemini-decision-1` (`v1beta/decisions`) API calls via `BudgetedGeminiDecisionTransport`. |
| **`circuit_breaker_consecutive_failures`** | `ASI08` | `3` | `>= 1` | Consecutive rug-pulls, injections, or signature failures before tripping `CircuitOpen` for that origin/session. |
| **`rogue_watchdog_violation_threshold`** | `ASI10` | `5` | `>= 1` | Weighted cross-tool violation score (rug-pull/DPoP = `3`, poisoning/DLP/memory-taint = `2`, origin/rate = `1`) that triggers `CallerAutoQuarantined`. |
| **`rogue_watchdog_window_secs`** | `ASI10` | `300` | `>= 1` | Sliding window (seconds) over which cross-tool caller violations accumulate. |
| **`require_wysiwys_hitl_binding`** | `ASI09` | `true` | `true \| false` | Enforces canonical `WysiwysHitlSummary` BLAKE3 digest binding on HITL approval tickets, stripping LLM-authored persuasive prose. |
| **`allow_tainted_memory_persistence`** | `ASI06`, `LLM09` | `false` | `true \| false` | When `false` (recommended), blocks `UntrustedWebMcp` and `ExternalRagChunk` data from persisting into cross-session agent memory. |
| **`max_tainted_memory_ttl_secs`** | `ASI06`, `LLM09` | `900` | `1..=86400` | Maximum TTL (seconds) for sanitized, downgraded-data memory entries when `allow_tainted_memory_persistence: true`. |
| **`calibration_max_ece_bps`** | `LLM05` | `500` | `1..=10000` | Maximum class-conditional Expected Calibration Error in basis points (`500` = `0.05`) enforced in pure Rust by `owasp_guard::evaluate_decision_calibration` (`RT2-02`: `max(overall_ece, adverse_ece)`). |
| **`calibration_max_false_pass_bps`** | `LLM05` | `50` | `0..=10000` | Maximum acceptable adverse false-pass / model-intrinsic false-negative rate (`50` = `0.5%`) in `gemini-decision-1` shadow logs (`RT2-02`: defeats constant-`0.01` calibration gaming). |

---

## Round-2 Hardening Invariants (`RT2-02`, `RT2-08`, `RT2-50`)

### 1. Cross-Transport `OwaspSecurityMonitor` & Kernel Witness (`RT2-02`)
- **Kernel Witness Admission:** Every inbound MCP or HTTP/A2A call is evaluated through `OwaspSecurityMonitor::admit_request`, calling `verified_kernel::decisions::decide_owasp_guard_admission` to mint an unforgeable `AdmittedOwaspGuard` witness.
- **Canonical Scope & Anonymous Session Pinning:** `http://` / `https://` scopes are normalized strictly via `CanonicalOrigin::parse` (rejecting `:0443` leading-zero port variants and unallowlisted origins into `__unallowlisted_origin__`). Unauthenticated sessions are pinned to `session_anonymous` plus a session-global rate bucket.
- **Operator-Signed Emergency Control:** `SignedOperatorEmergencyCommand` (`Halt`, `Resume`, `ResetScope`) requires a valid Ed25519 detached JWS with dedicated JOSE `typ: "webmcp-operator-emergency+jws"`, bounded TTL (`<= 3600s`), and single-use anti-replay nonces.
- **Trojan-Source & Display Unicode Defense:** `OwaspGuardSettings::from_markdown_settings_doc` scans raw lines *before* `#` comment stripping and rejects control, Bidi, `U+2028`/`U+2029`, and Variation Selector codepoints.

### 2. `gemini-decision-1` Fail-Closed Caps & Simplex Verification (`RT2-08`)
- **Fail-Closed `64 KiB` Caps:** Both raw/scrubbed inputs (`MAX_DECISION_INPUT_BYTES = 65_536`) and HTTPS response bodies (`MAX_DECISION_RESPONSE_BYTES = 65_536`) fail closed at `64 KiB`, with HTTP redirects disabled (`redirects(0)`), escape decoding, invisible/Bidi stripping, Luhn PAN scrubbing, and CSPRNG spotlighting nonces.
- **Strict `ChoiceAnswer`, Simplex & Confidence Enforcement:** Every `Choice` answer is whitelisted against its declared criteria keys (only `"checkout_ready"` proceeds in Pre-Checkout); every `Choice`/`Score` probability map must satisfy simplex sum `1.0 ± 0.02` with bimodal tail-mass escalation (`P(4) >= 0.25` or `P(3)+P(4) >= 0.40`); every `Noul`, `Choice`, and `Score` answer enforces calibrated confidence floors.

### 3. Batch 7: `FinancialFraudTriage` (`financial-fraud`, `RT2-50`)
Runs 6 parallel `gemini-decision-1` signals under the One-Way Safety Ratchet plus a deterministic `unicode_guard::ascii_confusable_skeleton` merchant lookalike pre-check (`acrne-corp` vs `acme-corp`, `paypa1` vs `paypal`, `vvidget` vs `widget`):

| Question ID | Type | Default HITL | Default Block | Fraud Typology Covered |
| :--- | :---: | :---: | :---: | :--- |
| `smurfing_split_order_velocity_signal` | `noul` | `2500 bps` | `7000 bps` | Multi-agent / multi-currency structuring & smurfing |
| `buyer_credit_bustout_velocity_risk` | `score (0..=4)` | `4000 bps` | `7500 bps` | Net-Terms B2B bust-out credit velocity spike |
| `bec_payout_redirection_and_vendor_impersonation` | `noul` | `2000 bps` | `5000 bps` | BEC payout redirection & phantom vendor impersonation |
| `duplicate_invoice_semantic_match` | `noul` | `2500 bps` | `6500 bps` | Cross-rail / re-numbered double-invoicing |
| `drip_pricing_and_subscription_trap_check` | `noul` | `2500 bps` | — | Hidden surcharges, fee stuffing & auto-renewal traps |
| `collusive_kickback_and_circular_trade_anomaly` | `score (0..=4)` | `4000 bps` | `7500 bps` | Collusive kickbacks & circular wash-trading |
