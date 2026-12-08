# `webmcp-gate` Project-Wide Error-Handling Review & Remediation Report (`v0.5.0`)

- **Document Version:** `v0.5.0`
- **Date:** `2026-12-08`
- **Audit Scope:** All production Rust modules under `src/` (21 baseline files at commit `7eabe66`, expanded to modular `a2a/`, `negotiation/`, `reputation/`, `sales/`, `sanitizer/` plus `src/http_server.rs` and `src/gemini_decision.rs`), plus companion crates `crates/webmcp-gate-middleware` and `crates/webmcp-gate-wasm`, and `examples/gemini_a2a_negotiator_demo.rs`.
- **Compiler-Enforced Hygiene Invariants:** `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `panic = "abort"` in `[profile.release]`.
- **Related Architecture Record:** [`docs/architecture/ARCHITECTURE_v5.0.md`](../architecture/ARCHITECTURE_v5.0.md) (`ADR-16`, `ADR-19`).

---

## 1. Executive Summary

Prior to shipping the `v0.5.0` loopback HTTP/A2A/SSE/MCP server (`webmcp-gate serve`) and companion crates, we conducted a complete project-wide error-handling, panic-surface, and information-leakage audit across the entire Rust codebase.

### Key Outcomes

| Assurance Dimension | Audit Result | Remediation & Verification |
| :--- | :---: | :--- |
| **Zero Production Panics / Unwraps / Expects** | **PASS** | `0` `panic!`, `todo!`, `unimplemented!`, `.unwrap()`, or `.expect()` calls in production code across all modules, enforced at compile time via workspace lints (`unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`). |
| **Production `unreachable!()` Elimination** | **REMEDIATED (5/5)** | All **5** production `unreachable!()` invocations (`src/cdp.rs` x3, `src/sales/` x2) replaced with exhaustive matches / canonical fail-closed constructors (`CompanyId::unscoped_default`, `PrincipalId::unscoped_default`). |
| **Complete Mediation (`webmcp-gate serve` P0)** | **REMEDIATED** | `src/http_server.rs` routes `POST /mcp` exclusively through the `LoopbackHttpBackend` / `McpHttpDispatcher` trait into the exact stdio `handle_mcp_request` + `enforce_universal_mcp_caller_gate` choke-point; `POST /a2a` and SSE routes invoke `handle_a2a_jsonrpc_with_context` and `A2aTaskStore::verify_task_access` (`404` existence-oracle defense). |
| **Fail-Closed Propagation (P1/P2 Silent Fallbacks)** | **REMEDIATED** | Replaced silent `unwrap_or_else`, `.ok().flatten()`, `let _ =`, and error-code collapses across `a2a`, `sales`, `sanitizer`, `types`, and `main` with strict `?` propagation and `err.jsonrpc_error_code()`. |
| **Unified 48-Variant `WebMcpGateError` Contract** | **VERIFIED** | Preserved all **40** `v0.1.0`–`v0.4.0` variants unchanged and added **8** `v0.5.0` HTTP/transport variants (`48` total), each mapped deterministically via `const fn http_status_code()`, `const fn jsonrpc_error_code()`, and unique `snake_case` `const fn error_code_slug()`. |
| **Zero Secret / BATNA Information Leakage** | **PASS** | Verified across all `48` variants in [`src/error.rs`](../../src/error.rs): zero BATNA numbers, signing keys, PEM headers, or raw OS `std::io::Error` paths leak in `Display` output or HTTP JSON error envelopes. |

---

## 2. Complete P0 / P1 / P2 Findings & Remediation Table

Every finding surfaced during the project-wide `src/` audit is tracked below with its severity, location, root cause, and `v0.5.0` remediation status.

| ID | Sev | Module / Location | Finding Description | Risk / Failure Mode | `v0.5.0` Remediation & Status |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **EH-01** | **P0** | `src/main.rs` (`McpSessionState`, `enforce_universal_mcp_caller_gate`, `dispatch_mcp_tool`, `handle_mcp_request`) <-> `src/http_server.rs` | Core MCP caller-gating and tool-dispatch helpers were binary-private in `src/main.rs`, creating a risk that `webmcp-gate serve` (`POST /mcp`) would re-implement dispatch and drift from stdio `CanonicalCallerId` + `WEBMCP_GATE_AUTHENTICATED_CALLER` enforcement. | Split-brain mediation bypass between HTTP Streamable MCP and stdio MCP. | **Remediated:** Introduced [`LoopbackHttpBackend`](../../src/http_server.rs) and [`McpHttpDispatcher`](../../src/http_server.rs) traits in `src/http_server.rs`. `src/main.rs` implements `LoopbackHttpBackend` over the live `McpSessionState` so `POST /mcp` executes the exact stdio choke-point. |
| **EH-02** | **P1** | `src/a2a/` (orig. `src/a2a.rs:3595, 4119`) | `jcs_sha256_hex(directives).unwrap_or_else(\|_\| "0".repeat(64))` silently minted an all-zero 64-hex hash in HITL challenge artifacts on JCS failure. | Weak/forged challenge digest binding (`0000...0000`) masking canonicalization errors. | **Remediated:** Propagated `jcs_sha256_hex(directives)?` fail-closed as `WebMcpGateError::CanonicalJsonError`. |
| **EH-03** | **P1** | `src/a2a/` (orig. `src/a2a.rs:3526`) | `serde_json::to_value(&chal).unwrap_or_else(\|_\| json!({}))` silently emitted an empty `{}` x402 payment challenge payload on serialization error. | Malformed x402 challenge lacking amount, asset, or CAIP-2 network binding. | **Remediated:** Propagated serialization error fail-closed as `Err(WebMcpGateError::InvalidJson(...))`. |
| **EH-04** | **P1** | `src/a2a/` (orig. `src/a2a.rs:2759`) | `let _ = self.record_context_mid_chain_failure(...)` inside `A2aTaskStore::insert_task` silently discarded taint-recording errors. | Lost mid-chain failure taint ("Pizza Coupon Guard") when context capacity or state errors occur. | **Remediated:** Propagated error fail-closed via `?` so untainted insertion cannot succeed if taint recording fails. |
| **EH-05** | **P1** | `src/sales/` (orig. `src/sales.rs:1025, 2386`) | Custom `Serialize` impls for `IntentMandate` and `HitlApprovalTicket` used `.ok().flatten()` on `sd_max_amount_commitment_sha256()` and `scope_binding()`. | Silent omission of SD-JWT-VC commitments or HITL scope bindings during serialization. | **Remediated:** Replaced `.ok().flatten()` with `.map_err(serde::ser::Error::custom)?` so serialization fails closed on any commitment/binding error. |
| **EH-06** | **P1** | `src/a2a/` (orig. `src/a2a.rs:4403..4695`, 10 sites) | `handle_a2a_jsonrpc_with_context` collapsed every `WebMcpGateError` variant into `-32002` (`A2A_ERR_ILLEGAL_STATE`). | Lost semantic JSON-RPC codes for `DpopVerificationFailed` (`-32004`), `CapacityExceeded` (`-32003`), `ResourceNotFound` (`-32001`), and `InvalidJson` (`-32602`). | **Remediated:** Routed all A2A RPC error envelopes through `err.jsonrpc_error_code()` (plus machine-readable `err.error_code_slug()`). |
| **EH-07** | **P1** | `src/main.rs` (orig. `src/main.rs:3040`) | `prompts/get` collapsed all `enforce_universal_mcp_caller_gate` errors to `-32602` (`Invalid Params`). | Masked caller-exclusion (`-32002`) and authentication failures (`-32004`) as generic parameter errors. | **Remediated:** Routed `prompts/get` caller-gate errors through `err.jsonrpc_error_code()`. |
| **EH-08** | **P1** | `src/verified_kernel.rs:103-114` | `KernelErrorClass::into_gate_error` mapped `SanitizerByteCapExceeded \| SanitizerDepthExceeded` to `InvalidJson`, and mapped `UnauthenticatedCaller \| TenantIsolationViolation \| SecurityLatchDowngrade` all to `A2aProtocolError`. | Reduced HTTP status granularity (`400` vs. `401`/`403`/`409`/`413`) when kernel verdicts cross HTTP boundaries. | **Documented & Bounded:** Kernel verdict mapping preserves Lean 4 parity; HTTP/A2A shell entrypoints (`src/http_server.rs`, `src/a2a/`) enforce upfront `PayloadTooLarge` (`413`), `DpopVerificationFailed` (`401`), `ForbiddenCaller` (`403`), and `StaleWorkflowStateRejected` (`409`) before kernel invocation. |
| **EH-09** | **P2** | `src/cdp.rs:963, 1922, 2201` & `src/sales/` (orig. `src/sales.rs:3390, 3395`) | **5** mathematically unreachable `unreachable!()` macros remained in production code paths. | Violated strict zero-panic-macro assurance policy even though branches were statically unreachable. | **Remediated (5/5):** Removed all 5 `unreachable!()` calls in `src/cdp.rs` and `src/sales/` (introducing `CompanyId::unscoped_default` and `PrincipalId::unscoped_default` + exhaustive matches). |
| **EH-10** | **P2** | `src/sanitizer/` (orig. `src/sanitizer.rs:568`) | `canonicalize_for_security_scan(&comment_folded).ok()` silently skipped UTS-39 confusable scan on canonicalizer error. | Relied implicitly on earlier `reject_invisible_unicode` pass rather than failing closed directly. | **Remediated:** Propagated `canonicalize_for_security_scan(&comment_folded)?` fail-closed. |
| **EH-11** | **P2** | `src/types.rs` (orig. `src/types.rs:554`) | `CanonicalOrigin::parse_with_policy` used `policy.validate_cdp_endpoint().ok()`, silently skipping CDP port exclusion if the configured CDP endpoint was malformed. | Misconfigured CDP endpoint bypassed loopback port-collision guard. | **Remediated:** Propagated CDP endpoint validation fail-closed inside `CanonicalOrigin::parse_with_policy`. |
| **EH-12** | **P2** | `src/evals.rs:1115, 2377, 3533`, `src/cdp.rs:219, 1566, 2843-2844`, `src/main.rs:856, 872, 3063, 3231-3232, 3288-3289`, `src/lean_cosigner.rs:1044` | Minor non-security diagnostic fallbacks: offline eval digest defaults, CDP frame-tree best-effort telemetry, stdio `writeln!` broken-pipe ignores, and `LeanCosignerMode::ShadowLog` non-blocking error discard. | No authorization, cryptographic, or confidentiality impact; diagnostic fidelity only. | **Accepted / Bounded:** `ShadowLog` mode is explicitly non-blocking by contract (`EnforceHighValue` fails closed); broken stdout pipe on client disconnect terminates cleanly; eval/telemetry fallbacks remain isolated from security-gating paths. |

---

## 3. Unified `WebMcpGateError` Contract (48 Variants)

[`src/error.rs`](../../src/error.rs) defines the single canonical error enum `WebMcpGateError` with **48 variants** (**40** preserved `v0.1.0`–`v0.4.0` variants + **8** new `v0.5.0` HTTP/transport variants). Every variant implements three total `#[must_use] pub const fn` projections verified by the exhaustive 48-variant unit test `all_variants_have_valid_http_status_jsonrpc_code_unique_snake_case_slug_and_no_secret_leak`:

1. `http_status_code(&self) -> u16` — deterministic RFC 9110 HTTP status (`400`–`502`).
2. `jsonrpc_error_code(&self) -> i64` — deterministic JSON-RPC 2.0 / Google A2A error code (`-32600`, `-32602`, `-32603`, `-32001`..`-32004`).
3. `error_code_slug(&self) -> &'static str` — unique `snake_case` machine-readable slug.

### Structured HTTP Error Envelope (`src/http_server.rs`)

All error responses emitted by `webmcp-gate serve` use a uniform JSON envelope with `Permissions-Policy: tools=()`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Connection: close`:

```json
{
  "error": {
    "status": 401,
    "code": -32004,
    "slug": "dpop_verification_failed",
    "message": "RFC 9449 OAuth 2.0 DPoP sender-constrained proof verification failed: htm mismatch"
  }
}
```

### Non-Interference & Anti-Leakage Guarantees

- **Zero BATNA / Cost-Basis Leakage (`RT-26`):** `NegotiationPolicyViolation` and `ReservationLeakageDetected` never interpolate private reservation prices, unit cost bases, or `confidential_markers` into error messages (collapsing envelope rejections to `"OutsideAdmissibleEnvelope"`).
- **Zero Key / OS Path Leakage:** `AttestationError`, `HttpBindForbidden`, and `HttpProtocolError` never echo raw Ed25519 private key bytes, PEM material, environment variable values, or host filesystem paths from `std::io::Error`.
- **Anti-Oracle Task Privacy:** Unauthorized or nonexistent task IDs on `GET /a2a/v1/tasks/{id}/events` both return `404 ResourceNotFound` (`-32001`), preventing cross-tenant task-existence probing.

---

## 4. Complete HTTP Status (`400`–`502`) & JSON-RPC Error Mapping Reference

### 4.1 Summary by HTTP Status Code

| HTTP Status | Reason Phrase | Mapped `WebMcpGateError` Variants (Count = 48) |
| :---: | :--- | :--- |
| **`400`** | Bad Request | `InvalidJson`, `CanonicalJsonError`, `SafeYamlError`, `A2aProtocolError`, `CanonicalIdentifierInvalid`, `InvalidGovernancePolicy`, `HttpProtocolError` *(7)* |
| **`401`** | Unauthorized | `AttestationError`, `JwsTypMismatch`, `DpopVerificationFailed`, `AgentKeyRevoked`, `UnverifiedReceiptRejected` *(5)* |
| **`402`** | Payment Required | `PaymentRequired`, `SalesMandateError`, `HitlApprovalRequired` *(3)* |
| **`403`** | Forbidden | `NonLoopbackCdpEndpoint`, `ForbiddenStandardPort`, `OriginNotAllowed`, `ForbiddenCaller`, `CrossOriginIframeBlocked`, `MutatingToolBlockedInReadOnlyMvp`, `SecurityQuarantineActive`, `ReputationInsufficient`, `GovernanceEscalationRequired`, `HttpBindForbidden` *(10)* |
| **`404`** | Not Found | `ResourceNotFound` *(1)* |
| **`405`** | Method Not Allowed | `HttpMethodNotAllowed` *(1)* |
| **`408`** | Request Timeout | `HttpRequestTimeout` *(1)* |
| **`409`** | Conflict | `StaleWorkflowStateRejected`, `IdempotencyConflict`, `ToolRugPullDetected`, `WormChainIntegrityError`, `ReputationIntegrityViolation`, `NegotiationDeadlock` *(6)* |
| **`413`** | Payload Too Large | `PayloadTooLarge`, `SchemaLengthBudgetExceeded`, `OutputBudgetExceeded` *(3)* |
| **`422`** | Unprocessable Entity | `ToolPoisoningDetected`, `InvisibleUnicodeDetected`, `OutputSchemaViolation`, `NegotiationPolicyViolation`, `ReservationLeakageDetected`, `EvalFailure` *(6)* |
| **`429`** | Too Many Requests | `CapacityExceeded`, `RateLimitExceeded` *(2)* |
| **`500`** | Internal Server Error | `ArithmeticOverflow`, `LeanCosignerError` *(2)* |
| **`502`** | Bad Gateway | `CdpTransport` *(1)* |

### 4.2 Summary by JSON-RPC 2.0 / Google A2A Error Code

| JSON-RPC Code | Semantic Class | Mapped `WebMcpGateError` Variants (Count = 48) |
| :---: | :--- | :--- |
| **`-32600`** | Invalid Request / Transport Framing | `HttpProtocolError`, `HttpMethodNotAllowed`, `PayloadTooLarge`, `SchemaLengthBudgetExceeded`, `OutputBudgetExceeded`, `NonLoopbackCdpEndpoint`, `ForbiddenStandardPort`, `HttpBindForbidden` *(8)* |
| **`-32602`** | Invalid Params / Schema / Policy Input | `InvalidJson`, `CanonicalJsonError`, `SafeYamlError`, `CanonicalIdentifierInvalid`, `InvalidGovernancePolicy`, `InvisibleUnicodeDetected`, `ToolPoisoningDetected`, `OutputSchemaViolation`, `NegotiationPolicyViolation`, `ReservationLeakageDetected`, `EvalFailure` *(11)* |
| **`-32603`** | Internal / Upstream Fault | `ArithmeticOverflow`, `LeanCosignerError`, `CdpTransport` *(3)* |
| **`-32001`** | Resource Not Found (Oracle-Safe) | `ResourceNotFound` *(1)* |
| **`-32002`** | Illegal State / Authorization / Integrity Conflict | `A2aProtocolError`, `StaleWorkflowStateRejected`, `IdempotencyConflict`, `ToolRugPullDetected`, `NegotiationDeadlock`, `WormChainIntegrityError`, `ReputationIntegrityViolation`, `OriginNotAllowed`, `ForbiddenCaller`, `CrossOriginIframeBlocked`, `MutatingToolBlockedInReadOnlyMvp`, `SecurityQuarantineActive`, `ReputationInsufficient`, `GovernanceEscalationRequired` *(14)* |
| **`-32003`** | Capacity / Rate Limit / Timeout | `CapacityExceeded`, `RateLimitExceeded`, `HttpRequestTimeout` *(3)* |
| **`-32004`** | Auth / Cryptographic Proof / Payment / HITL Required | `AttestationError`, `JwsTypMismatch`, `DpopVerificationFailed`, `AgentKeyRevoked`, `UnverifiedReceiptRejected`, `PaymentRequired`, `SalesMandateError`, `HitlApprovalRequired` *(8)* |

### 4.3 Exhaustive 48-Variant Lookup Table

| # | Variant | Introduced | HTTP | JSON-RPC | `error_code_slug()` |
| :-: | :--- | :---: | :-: | :-: | :--- |
| 1 | `NonLoopbackCdpEndpoint` | `v0.1.0` | `403` | `-32600` | `non_loopback_cdp_endpoint` |
| 2 | `ForbiddenStandardPort` | `v0.1.0` | `403` | `-32600` | `forbidden_standard_port` |
| 3 | `OriginNotAllowed` | `v0.1.0` | `403` | `-32002` | `origin_not_allowed` |
| 4 | `ForbiddenCaller` | `v0.1.0` | `403` | `-32002` | `forbidden_caller` |
| 5 | `CrossOriginIframeBlocked` | `v0.1.0` | `403` | `-32002` | `cross_origin_iframe_blocked` |
| 6 | `ToolPoisoningDetected` | `v0.1.0` | `422` | `-32602` | `tool_poisoning_detected` |
| 7 | `SchemaLengthBudgetExceeded` | `v0.1.0` | `413` | `-32600` | `schema_length_budget_exceeded` |
| 8 | `MutatingToolBlockedInReadOnlyMvp` | `v0.1.0` | `403` | `-32002` | `mutating_tool_blocked_in_read_only_mvp` |
| 9 | `InvalidJson` | `v0.1.0` | `400` | `-32602` | `invalid_json` |
| 10 | `CdpTransport` | `v0.1.0` | `502` | `-32603` | `cdp_transport` |
| 11 | `InvisibleUnicodeDetected` | `v0.2.0` | `422` | `-32602` | `invisible_unicode_detected` |
| 12 | `ToolRugPullDetected` | `v0.2.0` | `409` | `-32002` | `tool_rug_pull_detected` |
| 13 | `OutputBudgetExceeded` | `v0.2.0` | `413` | `-32600` | `output_budget_exceeded` |
| 14 | `OutputSchemaViolation` | `v0.2.0` | `422` | `-32602` | `output_schema_violation` |
| 15 | `CanonicalJsonError` | `v0.2.0` | `400` | `-32602` | `canonical_json_error` |
| 16 | `SafeYamlError` | `v0.2.0` | `400` | `-32602` | `safe_yaml_error` |
| 17 | `AttestationError` | `v0.2.0` | `401` | `-32004` | `attestation_error` |
| 18 | `A2aProtocolError` | `v0.2.0` | `400` | `-32002` | `a2a_protocol_error` |
| 19 | `SalesMandateError` | `v0.2.0` | `402` | `-32004` | `sales_mandate_error` |
| 20 | `HitlApprovalRequired` | `v0.2.0` | `402` | `-32004` | `hitl_approval_required` |
| 21 | `StaleWorkflowStateRejected` | `v0.2.0` | `409` | `-32002` | `stale_workflow_state_rejected` |
| 22 | `IdempotencyConflict` | `v0.2.0` | `409` | `-32002` | `idempotency_conflict` |
| 23 | `EvalFailure` | `v0.2.0` | `422` | `-32602` | `eval_failure` |
| 24 | `NegotiationPolicyViolation` | `v0.3.0` | `422` | `-32602` | `negotiation_policy_violation` |
| 25 | `ReservationLeakageDetected` | `v0.3.0` | `422` | `-32602` | `reservation_leakage_detected` |
| 26 | `NegotiationDeadlock` | `v0.3.0` | `409` | `-32002` | `negotiation_deadlock` |
| 27 | `AgentKeyRevoked` | `v0.3.0` | `401` | `-32004` | `agent_key_revoked` |
| 28 | `ReputationInsufficient` | `v0.3.0` | `403` | `-32002` | `reputation_insufficient` |
| 29 | `ReputationIntegrityViolation` | `v0.3.0` | `409` | `-32002` | `reputation_integrity_violation` |
| 30 | `GovernanceEscalationRequired` | `v0.3.0` | `403` | `-32002` | `governance_escalation_required` |
| 31 | `CanonicalIdentifierInvalid` | `v0.4.0` | `400` | `-32602` | `canonical_identifier_invalid` |
| 32 | `JwsTypMismatch` | `v0.4.0` | `401` | `-32004` | `jws_typ_mismatch` |
| 33 | `WormChainIntegrityError` | `v0.4.0` | `409` | `-32002` | `worm_chain_integrity_error` |
| 34 | `LeanCosignerError` | `v0.4.0` | `500` | `-32603` | `lean_cosigner_error` |
| 35 | `ArithmeticOverflow` | `v0.4.0` | `500` | `-32603` | `arithmetic_overflow` |
| 36 | `CapacityExceeded` | `v0.4.0` | `429` | `-32003` | `capacity_exceeded` |
| 37 | `DpopVerificationFailed` | `v0.4.0` | `401` | `-32004` | `dpop_verification_failed` |
| 38 | `UnverifiedReceiptRejected` | `v0.4.0` | `401` | `-32004` | `unverified_receipt_rejected` |
| 39 | `SecurityQuarantineActive` | `v0.4.0` | `403` | `-32002` | `security_quarantine_active` |
| 40 | `InvalidGovernancePolicy` | `v0.4.0` | `400` | `-32602` | `invalid_governance_policy` |
| 41 | `HttpBindForbidden` | **`v0.5.0`** | `403` | `-32600` | `http_bind_forbidden` |
| 42 | `HttpMethodNotAllowed` | **`v0.5.0`** | `405` | `-32600` | `http_method_not_allowed` |
| 43 | `HttpProtocolError` | **`v0.5.0`** | `400` | `-32600` | `http_protocol_error` |
| 44 | `PayloadTooLarge` | **`v0.5.0`** | `413` | `-32600` | `payload_too_large` |
| 45 | `HttpRequestTimeout` | **`v0.5.0`** | `408` | `-32003` | `http_request_timeout` |
| 46 | `ResourceNotFound` | **`v0.5.0`** | `404` | `-32001` | `resource_not_found` |
| 47 | `PaymentRequired` | **`v0.5.0`** | `402` | `-32004` | `payment_required` |
| 48 | `RateLimitExceeded` | **`v0.5.0`** | `429` | `-32003` | `rate_limit_exceeded` |
