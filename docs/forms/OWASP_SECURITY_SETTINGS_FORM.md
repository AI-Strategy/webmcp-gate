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
| **`calibration_max_ece_bps`** | `LLM05` | `500` | `1..=10000` | Maximum Expected Calibration Error in basis points (`500` = `0.05`) enforced in pure Rust by `owasp_guard::evaluate_decision_calibration`. |
| **`calibration_max_false_pass_bps`** | `LLM05` | `50` | `0..=10000` | Maximum acceptable false-pass rate on adverse/escalate cases (`50` = `0.5%`) in `gemini-decision-1` shadow logs. |
