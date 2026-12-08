//! Strongly typed error definitions for `webmcp-gate`.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.3.0`)
//! `WebMcpGateError` preserves every `v0.1.0` and `v0.2.0` variant unchanged so existing read-only
//! loopback CDP, WebMCP, MCP Skills, and A2A/UCP/AP2 sales consumers compile without modification,
//! while adding structured domain variants for:
//! - Invisible Unicode / Trojan Source / tag-smuggling rejection (`InvisibleUnicodeDetected`),
//! - Mid-session TOCTOU tool-schema mutation (`ToolRugPullDetected`),
//! - Fail-closed structured output character budget & JSON Schema validation (`OutputBudgetExceeded`,
//!   `OutputSchemaViolation`),
//! - Deterministic RFC 8785 JCS, bomb-proof Safe YAML, and Ed25519 detached JWS attestation
//!   (`CanonicalJsonError`, `SafeYamlError`, `AttestationError`),
//! - Google A2A v1.0 + UCP/AP2 Sales Gate state-versioning, HITL confirmation, idempotency, and
//!   deterministic trajectory evaluation (`A2aProtocolError`, `SalesMandateError`,
//!   `HitlApprovalRequired`, `StaleWorkflowStateRejected`, `IdempotencyConflict`, `EvalFailure`), and
//! - **`v0.3.0` Commercial Negotiation Arbiter, Business Governance, & Receipt-Backed Reputation:**
//!   deterministic negotiation rule enforcement (`NegotiationPolicyViolation`), confidential
//!   BATNA / reservation-price leakage blocking (`ReservationLeakageDetected`), round-cap &
//!   oscillation deadlock termination (`NegotiationDeadlock`), cryptographic KYA key revocation
//!   (`AgentKeyRevoked`), minimum reputation gating (`ReputationInsufficient`), anti-Sybil /
//!   anti-wash-trading ledger integrity (`ReputationIntegrityViolation`), and role-based commercial
//!   approval escalation (`GovernanceEscalationRequired`).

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
}

#[cfg(test)]
mod tests {
    use super::WebMcpGateError;

    #[test]
    fn v030_error_variants_format_clear_diagnostics() {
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
        ];

        for err in cases {
            let rendered = err.to_string();
            assert!(!rendered.is_empty());
        }
    }
}
