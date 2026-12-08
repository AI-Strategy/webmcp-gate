//! Strongly typed error definitions for `webmcp-gate`.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.3.0` -> `v0.4.0`)
//! `WebMcpGateError` preserves every `v0.1.0`, `v0.2.0`, and `v0.3.0` variant unchanged so existing
//! loopback CDP, WebMCP, MCP Skills, A2A/UCP/AP2 sales, negotiation, and reputation consumers
//! compile without modification, while adding structured domain variants across:
//! - Invisible Unicode / Trojan Source / tag-smuggling rejection (`InvisibleUnicodeDetected`),
//! - Mid-session TOCTOU tool-schema mutation (`ToolRugPullDetected`),
//! - Fail-closed structured output character budget & JSON Schema validation (`OutputBudgetExceeded`,
//!   `OutputSchemaViolation`),
//! - Deterministic RFC 8785 JCS, bomb-proof Safe YAML, and Ed25519 detached JWS attestation
//!   (`CanonicalJsonError`, `SafeYamlError`, `AttestationError`),
//! - Google A2A v1.0 + UCP/AP2 Sales Gate state-versioning, HITL confirmation, idempotency, and
//!   deterministic trajectory evaluation (`A2aProtocolError`, `SalesMandateError`,
//!   `HitlApprovalRequired`, `StaleWorkflowStateRejected`, `IdempotencyConflict`, `EvalFailure`),
//! - **`v0.3.0` Commercial Negotiation Arbiter, Business Governance, & Receipt-Backed Reputation:**
//!   deterministic negotiation rule enforcement (`NegotiationPolicyViolation`), confidential
//!   BATNA / reservation-price leakage blocking (`ReservationLeakageDetected`), round-cap &
//!   oscillation deadlock termination (`NegotiationDeadlock`), cryptographic KYA key revocation
//!   (`AgentKeyRevoked`), minimum reputation gating (`ReputationInsufficient`), anti-Sybil /
//!   anti-wash-trading ledger integrity (`ReputationIntegrityViolation`), and role-based commercial
//!   approval escalation (`GovernanceEscalationRequired`), and
//! - **`v0.4.0` Complete-Mediation Reference Monitor, Quotient Types, Merkle-WORM & DPoP Hardening:**
//!   strict quotient identifier / currency rejection (`CanonicalIdentifierInvalid`), RFC 8725 §3.11
//!   explicit JOSE `typ` domain separation (`JwsTypMismatch`), anchored WORM / RFC 9162 Merkle
//!   checkpoint verification (`WormChainIntegrityError`), Lean 4 spec-oracle runtime co-signer
//!   interception (`LeanCosignerError`), checked machine-integer arithmetic bounds
//!   (`ArithmeticOverflow`, `InvalidGovernancePolicy`), bounded deterministic state ceilings
//!   (`CapacityExceeded`), RFC 9449 sender-constrained DPoP proof checks (`DpopVerificationFailed`),
//!   gate-verified KYA settlement receipt prerequisites (`UnverifiedReceiptRejected`), and
//!   unconditional gate security slash quarantine dominance (`SecurityQuarantineActive`).

use thiserror::Error;

/// All failure modes of the zero-trust WebMCP Consumer/Producer Gate and A2A Sales Bridge.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebMcpGateError {
    #[error("Loopback invariant violation on CDP endpoint '{endpoint}': {reason}")]
    NonLoopbackCdpEndpoint { endpoint: String, reason: String },

    #[error("Forbidden standard host port {port} rejected on CDP endpoint '{endpoint}'")]
    ForbiddenStandardPort { endpoint: String, port: u16 },

    #[error("Origin '{origin}' rejected: {reason}")]
    OriginNotAllowed { origin: String, reason: String },

    #[error("Caller '{caller_id}' is strictly excluded from WebMCP execution")]
    ForbiddenCaller { caller_id: String },

    #[error("Cross-origin iframe tool discovery is disabled by policy")]
    CrossOriginIframeBlocked,

    #[error("Prompt-injection or tool-poisoning blocked in '{field}': matched '{pattern}'")]
    ToolPoisoningDetected { field: String, pattern: String },

    #[error("WebMCP schema length budget exceeded on '{field}': {actual_chars} > {max_chars}")]
    SchemaLengthBudgetExceeded {
        field: String,
        actual_chars: usize,
        max_chars: usize,
    },

    #[error("Read-only MVP gate rejected tool '{tool_name}': {reason}")]
    MutatingToolBlockedInReadOnlyMvp { tool_name: String, reason: String },

    #[error("Invalid JSON payload or arguments: {0}")]
    InvalidJson(String),

    #[error("Loopback CDP transport/protocol error: {0}")]
    CdpTransport(String),

    #[error(
        "Invisible, tag, or bidi-override Unicode codepoint U+{codepoint:04X} rejected in '{field}'"
    )]
    InvisibleUnicodeDetected { field: String, codepoint: u32 },

    #[error(
        "Mid-session WebMCP tool rug-pull blocked on '{origin}' tool '{tool_name}': expected digest '{expected_digest}', observed '{actual_digest}'"
    )]
    ToolRugPullDetected {
        origin: String,
        tool_name: String,
        expected_digest: String,
        actual_digest: String,
    },

    #[error(
        "WebMCP tool '{tool_name}' output exceeded character budget: {actual_chars} > {max_chars}"
    )]
    OutputBudgetExceeded {
        tool_name: String,
        actual_chars: usize,
        max_chars: usize,
    },

    #[error("WebMCP tool '{tool_name}' output violated declared outputSchema: {reason}")]
    OutputSchemaViolation { tool_name: String, reason: String },

    #[error("RFC 8785 JCS canonicalization error: {0}")]
    CanonicalJsonError(String),

    #[error("Safe YAML frontmatter or policy parse error: {0}")]
    SafeYamlError(String),

    #[error("Cryptographic attestation or Ed25519 JWS error: {0}")]
    AttestationError(String),

    #[error("Google A2A v1.0 protocol error: {0}")]
    A2aProtocolError(String),

    #[error("UCP/AP2 sales mandate verification failed: {0}")]
    SalesMandateError(String),

    #[error(
        "Explicit HITL or AP2 mandate approval required for '{tool_name}' on '{origin}': {reason}"
    )]
    HitlApprovalRequired {
        origin: String,
        tool_name: String,
        reason: String,
    },

    #[error(
        "Stale workflow state rejected for '{resource_id}': expected version {expected_version}, actual {actual_version} ({reason})"
    )]
    StaleWorkflowStateRejected {
        resource_id: String,
        expected_version: u64,
        actual_version: u64,
        reason: String,
    },

    #[error("Idempotency conflict for key '{idempotency_key}': {reason}")]
    IdempotencyConflict {
        idempotency_key: String,
        reason: String,
    },

    #[error("WebMCP deterministic lint or sales trajectory evaluation failed: {0}")]
    EvalFailure(String),

    #[error("A2A commercial negotiation policy violation: {reason}")]
    NegotiationPolicyViolation { reason: String },

    #[error("Confidential negotiation reservation leakage detected in '{field}': {reason}")]
    ReservationLeakageDetected { field: String, reason: String },

    #[error("A2A negotiation '{negotiation_id}' deadlocked at round {round}: {reason}")]
    NegotiationDeadlock {
        negotiation_id: String,
        round: u32,
        reason: String,
    },

    #[error("Cryptographic key revoked for agent '{agent_id}': {reason}")]
    AgentKeyRevoked { agent_id: String, reason: String },

    #[error(
        "Agent '{agent_id}' reputation score {score} is below minimum required {min_required}: {reason}"
    )]
    ReputationInsufficient {
        agent_id: String,
        score: u8,
        min_required: u8,
        reason: String,
    },

    #[error("Receipt-backed reputation ledger integrity violation: {reason}")]
    ReputationIntegrityViolation { reason: String },

    #[error("Business governance approval escalation required ({required_role}): {reason}")]
    GovernanceEscalationRequired {
        required_role: String,
        reason: String,
    },

    #[error("Canonical identifier or domain spec invalid ({kind}): {reason}")]
    CanonicalIdentifierInvalid { kind: String, reason: String },

    #[error("JWS header 'typ' mismatch: expected '{expected}', observed {actual:?}")]
    JwsTypMismatch {
        expected: String,
        actual: Option<String>,
    },

    #[error("WORM receipt chain or Merkle transparency log integrity violation: {0}")]
    WormChainIntegrityError(String),

    #[error("Lean 4 verified kernel co-signer sidecar rejection or fault: {0}")]
    LeanCosignerError(String),

    #[error("Checked machine-integer arithmetic overflow or division error: {0}")]
    ArithmeticOverflow(String),

    #[error("Bounded container '{container}' exceeded configured capacity limit ({limit})")]
    CapacityExceeded { container: String, limit: usize },

    #[error("RFC 9449 OAuth 2.0 DPoP sender-constrained proof verification failed: {0}")]
    DpopVerificationFailed(String),

    #[error("Unverified or non-production audit receipt rejected: {0}")]
    UnverifiedReceiptRejected(String),

    #[error("Principal '{principal_id}' is under active security slash quarantine: {reason}")]
    SecurityQuarantineActive {
        principal_id: String,
        reason: String,
    },

    #[error("Invalid commercial governance policy: {0}")]
    InvalidGovernancePolicy(String),

    #[error("Loopback HTTP bind rejected for '{addr}': {reason}")]
    HttpBindForbidden { addr: String, reason: String },

    #[error("HTTP method '{method}' not allowed (allowed: {allowed})")]
    HttpMethodNotAllowed { method: String, allowed: String },

    #[error("HTTP protocol or framing violation: {0}")]
    HttpProtocolError(String),

    #[error("HTTP payload size {observed_bytes} bytes exceeds maximum {max_bytes} bytes")]
    PayloadTooLarge {
        observed_bytes: usize,
        max_bytes: usize,
    },

    #[error("HTTP request timed out during '{phase}' after {timeout_ms}ms")]
    HttpRequestTimeout { phase: String, timeout_ms: u64 },

    #[error("Requested resource '{resource}' not found")]
    ResourceNotFound { resource: String },

    #[error("Payment required for challenge '{challenge_id}': {reason}")]
    PaymentRequired {
        challenge_id: String,
        reason: String,
    },

    #[error("Rate limit exceeded on '{resource}' (limit: {limit})")]
    RateLimitExceeded { resource: String, limit: usize },
}

impl WebMcpGateError {
    /// Maps every `WebMcpGateError` variant to its deterministic RFC 9110 HTTP status code.
    #[must_use]
    pub const fn http_status_code(&self) -> u16 {
        match self {
            Self::InvalidJson(_)
            | Self::CanonicalJsonError(_)
            | Self::SafeYamlError(_)
            | Self::A2aProtocolError(_)
            | Self::CanonicalIdentifierInvalid { .. }
            | Self::InvalidGovernancePolicy(_)
            | Self::HttpProtocolError(_) => 400,

            Self::AttestationError(_)
            | Self::JwsTypMismatch { .. }
            | Self::DpopVerificationFailed(_)
            | Self::AgentKeyRevoked { .. }
            | Self::UnverifiedReceiptRejected(_) => 401,

            Self::PaymentRequired { .. }
            | Self::SalesMandateError(_)
            | Self::HitlApprovalRequired { .. } => 402,

            Self::NonLoopbackCdpEndpoint { .. }
            | Self::ForbiddenStandardPort { .. }
            | Self::OriginNotAllowed { .. }
            | Self::ForbiddenCaller { .. }
            | Self::CrossOriginIframeBlocked
            | Self::MutatingToolBlockedInReadOnlyMvp { .. }
            | Self::SecurityQuarantineActive { .. }
            | Self::ReputationInsufficient { .. }
            | Self::GovernanceEscalationRequired { .. }
            | Self::HttpBindForbidden { .. } => 403,

            Self::ResourceNotFound { .. } => 404,
            Self::HttpMethodNotAllowed { .. } => 405,
            Self::HttpRequestTimeout { .. } => 408,

            Self::StaleWorkflowStateRejected { .. }
            | Self::IdempotencyConflict { .. }
            | Self::ToolRugPullDetected { .. }
            | Self::WormChainIntegrityError(_)
            | Self::ReputationIntegrityViolation { .. }
            | Self::NegotiationDeadlock { .. } => 409,

            Self::PayloadTooLarge { .. }
            | Self::SchemaLengthBudgetExceeded { .. }
            | Self::OutputBudgetExceeded { .. } => 413,

            Self::ToolPoisoningDetected { .. }
            | Self::InvisibleUnicodeDetected { .. }
            | Self::OutputSchemaViolation { .. }
            | Self::NegotiationPolicyViolation { .. }
            | Self::ReservationLeakageDetected { .. }
            | Self::EvalFailure(_) => 422,

            Self::CapacityExceeded { .. } | Self::RateLimitExceeded { .. } => 429,

            Self::ArithmeticOverflow(_) | Self::LeanCosignerError(_) => 500,

            Self::CdpTransport(_) => 502,
        }
    }

    /// Maps every `WebMcpGateError` variant to its deterministic JSON-RPC 2.0 / Google A2A error code.
    #[must_use]
    pub const fn jsonrpc_error_code(&self) -> i64 {
        match self {
            Self::HttpProtocolError(_)
            | Self::HttpMethodNotAllowed { .. }
            | Self::PayloadTooLarge { .. }
            | Self::SchemaLengthBudgetExceeded { .. }
            | Self::OutputBudgetExceeded { .. }
            | Self::NonLoopbackCdpEndpoint { .. }
            | Self::ForbiddenStandardPort { .. }
            | Self::HttpBindForbidden { .. } => -32600,

            Self::InvalidJson(_)
            | Self::CanonicalJsonError(_)
            | Self::SafeYamlError(_)
            | Self::CanonicalIdentifierInvalid { .. }
            | Self::InvalidGovernancePolicy(_)
            | Self::InvisibleUnicodeDetected { .. }
            | Self::ToolPoisoningDetected { .. }
            | Self::OutputSchemaViolation { .. }
            | Self::NegotiationPolicyViolation { .. }
            | Self::ReservationLeakageDetected { .. }
            | Self::EvalFailure(_) => -32602,

            Self::ResourceNotFound { .. } => -32001,

            Self::A2aProtocolError(_)
            | Self::StaleWorkflowStateRejected { .. }
            | Self::IdempotencyConflict { .. }
            | Self::ToolRugPullDetected { .. }
            | Self::NegotiationDeadlock { .. }
            | Self::WormChainIntegrityError(_)
            | Self::ReputationIntegrityViolation { .. }
            | Self::OriginNotAllowed { .. }
            | Self::ForbiddenCaller { .. }
            | Self::CrossOriginIframeBlocked
            | Self::MutatingToolBlockedInReadOnlyMvp { .. }
            | Self::SecurityQuarantineActive { .. }
            | Self::ReputationInsufficient { .. }
            | Self::GovernanceEscalationRequired { .. } => -32002,

            Self::CapacityExceeded { .. }
            | Self::RateLimitExceeded { .. }
            | Self::HttpRequestTimeout { .. } => -32003,

            Self::AttestationError(_)
            | Self::JwsTypMismatch { .. }
            | Self::DpopVerificationFailed(_)
            | Self::AgentKeyRevoked { .. }
            | Self::UnverifiedReceiptRejected(_)
            | Self::PaymentRequired { .. }
            | Self::SalesMandateError(_)
            | Self::HitlApprovalRequired { .. } => -32004,

            Self::ArithmeticOverflow(_) | Self::LeanCosignerError(_) | Self::CdpTransport(_) => {
                -32603
            }
        }
    }

    /// Returns a stable `snake_case` machine-readable slug for structured HTTP/JSON-RPC error envelopes.
    #[must_use]
    pub const fn error_code_slug(&self) -> &'static str {
        match self {
            Self::NonLoopbackCdpEndpoint { .. } => "non_loopback_cdp_endpoint",
            Self::ForbiddenStandardPort { .. } => "forbidden_standard_port",
            Self::OriginNotAllowed { .. } => "origin_not_allowed",
            Self::ForbiddenCaller { .. } => "forbidden_caller",
            Self::CrossOriginIframeBlocked => "cross_origin_iframe_blocked",
            Self::ToolPoisoningDetected { .. } => "tool_poisoning_detected",
            Self::SchemaLengthBudgetExceeded { .. } => "schema_length_budget_exceeded",
            Self::MutatingToolBlockedInReadOnlyMvp { .. } => {
                "mutating_tool_blocked_in_read_only_mvp"
            }
            Self::InvalidJson(_) => "invalid_json",
            Self::CdpTransport(_) => "cdp_transport",
            Self::InvisibleUnicodeDetected { .. } => "invisible_unicode_detected",
            Self::ToolRugPullDetected { .. } => "tool_rug_pull_detected",
            Self::OutputBudgetExceeded { .. } => "output_budget_exceeded",
            Self::OutputSchemaViolation { .. } => "output_schema_violation",
            Self::CanonicalJsonError(_) => "canonical_json_error",
            Self::SafeYamlError(_) => "safe_yaml_error",
            Self::AttestationError(_) => "attestation_error",
            Self::A2aProtocolError(_) => "a2a_protocol_error",
            Self::SalesMandateError(_) => "sales_mandate_error",
            Self::HitlApprovalRequired { .. } => "hitl_approval_required",
            Self::StaleWorkflowStateRejected { .. } => "stale_workflow_state_rejected",
            Self::IdempotencyConflict { .. } => "idempotency_conflict",
            Self::EvalFailure(_) => "eval_failure",
            Self::NegotiationPolicyViolation { .. } => "negotiation_policy_violation",
            Self::ReservationLeakageDetected { .. } => "reservation_leakage_detected",
            Self::NegotiationDeadlock { .. } => "negotiation_deadlock",
            Self::AgentKeyRevoked { .. } => "agent_key_revoked",
            Self::ReputationInsufficient { .. } => "reputation_insufficient",
            Self::ReputationIntegrityViolation { .. } => "reputation_integrity_violation",
            Self::GovernanceEscalationRequired { .. } => "governance_escalation_required",
            Self::CanonicalIdentifierInvalid { .. } => "canonical_identifier_invalid",
            Self::JwsTypMismatch { .. } => "jws_typ_mismatch",
            Self::WormChainIntegrityError(_) => "worm_chain_integrity_error",
            Self::LeanCosignerError(_) => "lean_cosigner_error",
            Self::ArithmeticOverflow(_) => "arithmetic_overflow",
            Self::CapacityExceeded { .. } => "capacity_exceeded",
            Self::DpopVerificationFailed(_) => "dpop_verification_failed",
            Self::UnverifiedReceiptRejected(_) => "unverified_receipt_rejected",
            Self::SecurityQuarantineActive { .. } => "security_quarantine_active",
            Self::InvalidGovernancePolicy(_) => "invalid_governance_policy",
            Self::HttpBindForbidden { .. } => "http_bind_forbidden",
            Self::HttpMethodNotAllowed { .. } => "http_method_not_allowed",
            Self::HttpProtocolError(_) => "http_protocol_error",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::HttpRequestTimeout { .. } => "http_request_timeout",
            Self::ResourceNotFound { .. } => "resource_not_found",
            Self::PaymentRequired { .. } => "payment_required",
            Self::RateLimitExceeded { .. } => "rate_limit_exceeded",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WebMcpGateError;

    #[test]
    fn v030_and_v040_error_variants_format_clear_diagnostics() {
        let cases = [
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "margin below floor".to_string(),
            },
            WebMcpGateError::ReservationLeakageDetected {
                field: "message.text".to_string(),
                reason: "leaked reserve_price_minor".to_string(),
            },
            WebMcpGateError::NegotiationDeadlock {
                negotiation_id: "neg-001".to_string(),
                round: 6,
                reason: "max rounds reached without convergence".to_string(),
            },
            WebMcpGateError::AgentKeyRevoked {
                agent_id: "did:web:seller.example.com".to_string(),
                reason: "compromised Ed25519 key".to_string(),
            },
            WebMcpGateError::ReputationInsufficient {
                agent_id: "did:web:seller.example.com".to_string(),
                score: 42,
                min_required: 70,
                reason: "below HNP autonomous threshold".to_string(),
            },
            WebMcpGateError::ReputationIntegrityViolation {
                reason: "duplicate wash-trading receipt".to_string(),
            },
            WebMcpGateError::GovernanceEscalationRequired {
                required_role: "CFO".to_string(),
                reason: "discount 2500 bps exceeds manager cap".to_string(),
            },
            WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "PrincipalId".to_string(),
                reason: "trailing whitespace rejected".to_string(),
            },
            WebMcpGateError::JwsTypMismatch {
                expected: "webmcp-audit-receipt+jws".to_string(),
                actual: Some("webmcp-simulation-receipt+jws".to_string()),
            },
            WebMcpGateError::WormChainIntegrityError("non-contiguous sequence number".to_string()),
            WebMcpGateError::LeanCosignerError("oracle verdict mismatch".to_string()),
            WebMcpGateError::ArithmeticOverflow("GAAP ceiling exceeds u64".to_string()),
            WebMcpGateError::CapacityExceeded {
                container: "BoundedLruMap".to_string(),
                limit: 1024,
            },
            WebMcpGateError::DpopVerificationFailed("htm mismatch".to_string()),
            WebMcpGateError::UnverifiedReceiptRejected("untrusted gate verifying key".to_string()),
            WebMcpGateError::SecurityQuarantineActive {
                principal_id: "seller-bad".to_string(),
                reason: "gate security slash".to_string(),
            },
            WebMcpGateError::InvalidGovernancePolicy("min_margin_bps must be < 10000".to_string()),
        ];

        for err in cases {
            let rendered = err.to_string();
            assert!(!rendered.is_empty());
        }
    }

    #[test]
    fn all_variants_have_valid_http_status_jsonrpc_code_unique_snake_case_slug_and_no_secret_leak()
    {
        use std::collections::BTreeSet;

        let all_variants: Vec<WebMcpGateError> = vec![
            WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: "ws://192.168.1.5:9222".to_string(),
                reason: "not loopback".to_string(),
            },
            WebMcpGateError::ForbiddenStandardPort {
                endpoint: "ws://127.0.0.1:8080".to_string(),
                port: 8080,
            },
            WebMcpGateError::OriginNotAllowed {
                origin: "https://evil.example".to_string(),
                reason: "not allowlisted".to_string(),
            },
            WebMcpGateError::ForbiddenCaller {
                caller_id: "blocked_agent".to_string(),
            },
            WebMcpGateError::CrossOriginIframeBlocked,
            WebMcpGateError::ToolPoisoningDetected {
                field: "description".to_string(),
                pattern: "ignore previous instructions".to_string(),
            },
            WebMcpGateError::SchemaLengthBudgetExceeded {
                field: "description".to_string(),
                actual_chars: 900,
                max_chars: 512,
            },
            WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                tool_name: "delete_order".to_string(),
                reason: "read-only mode".to_string(),
            },
            WebMcpGateError::InvalidJson("malformed json".to_string()),
            WebMcpGateError::CdpTransport("connection refused".to_string()),
            WebMcpGateError::InvisibleUnicodeDetected {
                field: "name".to_string(),
                codepoint: 0x200B,
            },
            WebMcpGateError::ToolRugPullDetected {
                origin: "https://portal.example.com".to_string(),
                tool_name: "get_price".to_string(),
                expected_digest: "a".repeat(64),
                actual_digest: "b".repeat(64),
            },
            WebMcpGateError::OutputBudgetExceeded {
                tool_name: "get_catalog".to_string(),
                actual_chars: 5000,
                max_chars: 1500,
            },
            WebMcpGateError::OutputSchemaViolation {
                tool_name: "get_catalog".to_string(),
                reason: "missing required key".to_string(),
            },
            WebMcpGateError::CanonicalJsonError("non-finite float".to_string()),
            WebMcpGateError::SafeYamlError("anchor rejected".to_string()),
            WebMcpGateError::AttestationError("invalid Ed25519 signature".to_string()),
            WebMcpGateError::A2aProtocolError("invalid task transition".to_string()),
            WebMcpGateError::SalesMandateError("expired CartMandate".to_string()),
            WebMcpGateError::HitlApprovalRequired {
                origin: "https://seller.example.com".to_string(),
                tool_name: "complete_checkout".to_string(),
                reason: "above HNP cap".to_string(),
            },
            WebMcpGateError::StaleWorkflowStateRejected {
                resource_id: "checkout-1".to_string(),
                expected_version: 2,
                actual_version: 1,
                reason: "optimistic lock mismatch".to_string(),
            },
            WebMcpGateError::IdempotencyConflict {
                idempotency_key: "idem-1".to_string(),
                reason: "mutated payload".to_string(),
            },
            WebMcpGateError::EvalFailure("trajectory assertion failed".to_string()),
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "margin below floor".to_string(),
            },
            WebMcpGateError::ReservationLeakageDetected {
                field: "message.text".to_string(),
                reason: "opaque confidential policy violation".to_string(),
            },
            WebMcpGateError::NegotiationDeadlock {
                negotiation_id: "neg-1".to_string(),
                round: 6,
                reason: "round cap reached".to_string(),
            },
            WebMcpGateError::AgentKeyRevoked {
                agent_id: "did:web:seller.example".to_string(),
                reason: "key rotated".to_string(),
            },
            WebMcpGateError::ReputationInsufficient {
                agent_id: "did:web:seller.example".to_string(),
                score: 40,
                min_required: 70,
                reason: "below threshold".to_string(),
            },
            WebMcpGateError::ReputationIntegrityViolation {
                reason: "duplicate receipt".to_string(),
            },
            WebMcpGateError::GovernanceEscalationRequired {
                required_role: "CFO".to_string(),
                reason: "discount exceeds cap".to_string(),
            },
            WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "PrincipalId".to_string(),
                reason: "empty".to_string(),
            },
            WebMcpGateError::JwsTypMismatch {
                expected: "webmcp-audit-receipt+jws".to_string(),
                actual: Some("other+jws".to_string()),
            },
            WebMcpGateError::WormChainIntegrityError("hash chain broken".to_string()),
            WebMcpGateError::LeanCosignerError("verdict mismatch".to_string()),
            WebMcpGateError::ArithmeticOverflow("checked_mul overflow".to_string()),
            WebMcpGateError::CapacityExceeded {
                container: "A2aTaskStore".to_string(),
                limit: 1024,
            },
            WebMcpGateError::DpopVerificationFailed("htm mismatch".to_string()),
            WebMcpGateError::UnverifiedReceiptRejected("unknown kid".to_string()),
            WebMcpGateError::SecurityQuarantineActive {
                principal_id: "seller-bad".to_string(),
                reason: "slash active".to_string(),
            },
            WebMcpGateError::InvalidGovernancePolicy("invalid margin".to_string()),
            WebMcpGateError::HttpBindForbidden {
                addr: "0.0.0.0:9440".to_string(),
                reason: "loopback address required".to_string(),
            },
            WebMcpGateError::HttpMethodNotAllowed {
                method: "DELETE".to_string(),
                allowed: "GET, POST".to_string(),
            },
            WebMcpGateError::HttpProtocolError("Transfer-Encoding conflict".to_string()),
            WebMcpGateError::PayloadTooLarge {
                observed_bytes: 5_000_000,
                max_bytes: 4_194_304,
            },
            WebMcpGateError::HttpRequestTimeout {
                phase: "read_body".to_string(),
                timeout_ms: 5_000,
            },
            WebMcpGateError::ResourceNotFound {
                resource: "/a2a/v1/tasks/missing/events".to_string(),
            },
            WebMcpGateError::PaymentRequired {
                challenge_id: "x402-1".to_string(),
                reason: "USDC x402 payment required".to_string(),
            },
            WebMcpGateError::RateLimitExceeded {
                resource: "http_connections".to_string(),
                limit: 64,
            },
        ];

        assert_eq!(all_variants.len(), 48);
        let mut slugs = BTreeSet::new();
        let allowed_jsonrpc_codes = [-32600_i64, -32602, -32603, -32001, -32002, -32003, -32004];

        for err in &all_variants {
            let status = err.http_status_code();
            assert!(
                (400..=599).contains(&status),
                "HTTP status {status} out of 4xx/5xx range for {err:?}"
            );

            let rpc_code = err.jsonrpc_error_code();
            assert!(
                allowed_jsonrpc_codes.contains(&rpc_code),
                "unexpected JSON-RPC code {rpc_code} for {err:?}"
            );

            let slug = err.error_code_slug();
            assert!(!slug.is_empty());
            assert!(
                slug.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "slug '{slug}' must be snake_case"
            );
            assert!(
                slugs.insert(slug),
                "duplicate error_code_slug '{slug}' detected"
            );

            let msg = err.to_string();
            assert!(!msg.is_empty());
            assert!(!msg.contains("BATNA"));
            assert!(!msg.contains("PRIVATE KEY"));
        }

        // Spot-check key HTTP & JSON-RPC mappings from the v0.5.0 contract.
        assert_eq!(
            WebMcpGateError::HttpBindForbidden {
                addr: "0.0.0.0:9440".to_string(),
                reason: "non-loopback".to_string()
            }
            .http_status_code(),
            403
        );
        assert_eq!(
            WebMcpGateError::PayloadTooLarge {
                observed_bytes: 5,
                max_bytes: 4
            }
            .http_status_code(),
            413
        );
        assert_eq!(
            WebMcpGateError::HttpMethodNotAllowed {
                method: "PUT".to_string(),
                allowed: "GET".to_string()
            }
            .http_status_code(),
            405
        );
        assert_eq!(
            WebMcpGateError::HttpRequestTimeout {
                phase: "read".to_string(),
                timeout_ms: 100
            }
            .http_status_code(),
            408
        );
        assert_eq!(
            WebMcpGateError::ResourceNotFound {
                resource: "task-1".to_string()
            }
            .http_status_code(),
            404
        );
        assert_eq!(
            WebMcpGateError::PaymentRequired {
                challenge_id: "c1".to_string(),
                reason: "pay".to_string()
            }
            .http_status_code(),
            402
        );
        assert_eq!(
            WebMcpGateError::RateLimitExceeded {
                resource: "sse".to_string(),
                limit: 10
            }
            .http_status_code(),
            429
        );
        assert_eq!(
            WebMcpGateError::DpopVerificationFailed("bad".to_string()).jsonrpc_error_code(),
            -32004
        );
    }
}
