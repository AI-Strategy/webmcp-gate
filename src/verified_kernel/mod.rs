//! Stage 2 Pure Functional Verified Security Kernel (`SOTA-01`, `RT-13`, `RT-23`, `RT-28`,
//! `RT-29`, `RT-41`, `RT-48`).
//!
//! # Architectural Rationale & Decision Record (`v0.4.0`)
//! - **seL4 / Cedar Complete-Mediation Reference Monitor (`SOTA-01`):** Every side-effecting
//!   transition in `webmcp-gate` (browser CDP invocation, output spotlighting, A2A task completion,
//!   AP2 checkout settlement, stateful negotiation move admission, split-key bilateral deal
//!   compilation, and KYA reputation ledger mutation) requires an unforgeable compile-time witness
//!   from [`capabilities`] carrying a private `_seal: ()` field constructible solely inside this
//!   module.
//! - **Strict Purity & Charon/Aeneas Extractability:** This module performs **zero I/O**, **zero
//!   floating-point arithmetic**, **zero `HashMap` operations**, **zero `dyn Trait` dynamic
//!   dispatch**, **zero interior mutability**, and **zero `unsafe`**, ensuring clean MIR-to-LLBC
//!   lowering via Charon/Aeneas and 1-to-1 executable parity with `proofs/WebMcpKernel/*.lean`.
//! - **15 Bit-Precise Kani CBMC Harnesses (`RT-48`, `RT2-51`):** Commits 15 SAT/SMT bit-vector
//!   proof harnesses under `#[cfg(kani)]` verifying absence of integer overflow, GAAP ceiling
//!   exactness, 4-tier gross-value DoA monotonicity, 1-indexed concession decay, cart conservation,
//!   HNP 3-tier anti-smurfing, Net-Terms credit exposure conservation, irreversible 8-state A2A/UCP
//!   security latches, strict bilateral deal & x402 expiry, OWASP guard monotonicity, RFC 3986
//!   unreserved percent-decoding, and reputation anti-armor / slash dominance.

mod arithmetic_and_tiers;
pub mod capabilities;
mod decisions;
#[cfg(test)]
mod tests;

pub use self::arithmetic_and_tiers::*;
pub use self::decisions::*;


use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::policy::{CONSEQUENTIAL_COMMIT_VERBS, MUTATING_TOOL_VERBS};
use crate::types::{CanonicalCallerId, CanonicalOrigin, CompanyId, PrincipalId};
use crate::unicode_guard::has_invisible_bidi_or_control;

/// Basis-point denominator (`10,000 bps == 100.00%`).
pub const BPS_DENOMINATOR: u16 = 10_000;

/// Uniform deterministic failure taxonomy shared 1-to-1 between `src/verified_kernel.rs`,
/// `src/lean_cosigner.rs`, and `proofs/WebMcpKernel/Types.lean`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelErrorClass {
    ArithmeticOverflow,
    InvalidPolicy,
    CanonicalIdInvalid,
    OriginInvalid,
    CallerForbidden,
    RugPullDetected,
    SafetyTierBlocked,
    CdpEndpointInvalid,
    SanitizerByteCapExceeded,
    SanitizerDepthExceeded,
    InvalidJson,
    SecretOrInjectionBlocked,
    UnauthenticatedCaller,
    TenantIsolationViolation,
    SecurityLatchDowngrade,
    InvalidSignatureOrTyp,
    HitlRequiredOrInvalid,
    HnpBudgetExceeded,
    InvalidPaymentInstrument,
    IdempotencyOrReplayConflict,
    WormChainInvalid,
    OutsideAdmissibleEnvelope,
    InvalidTurnOrAccept,
    UnverifiedReceipt,
    QuarantinedPrincipal,
    WashTradingDetected,
    ReputationInsufficient,
    CurrencyMismatch,
}

impl KernelErrorClass {
    /// Maps a pure kernel rejection class into a structured [`WebMcpGateError`].
    #[must_use]
    pub fn into_gate_error(self, context: &str) -> WebMcpGateError {
        match self {
            Self::ArithmeticOverflow => WebMcpGateError::ArithmeticOverflow(context.to_string()),
            Self::InvalidPolicy => WebMcpGateError::InvalidGovernancePolicy(context.to_string()),
            Self::CanonicalIdInvalid => WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "KernelIdentifier".to_string(),
                reason: context.to_string(),
            },
            Self::CurrencyMismatch => WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CurrencySpec".to_string(),
                reason: context.to_string(),
            },
            Self::OriginInvalid => WebMcpGateError::OriginNotAllowed {
                origin: context.to_string(),
                reason: "rejected by verified kernel origin policy".to_string(),
            },
            Self::CallerForbidden => WebMcpGateError::ForbiddenCaller {
                caller_id: context.to_string(),
            },
            Self::RugPullDetected => WebMcpGateError::ToolRugPullDetected {
                origin: context.to_string(),
                tool_name: "<kernel>".to_string(),
                expected_digest: "<pinned>".to_string(),
                actual_digest: "<live_mismatch>".to_string(),
            },
            Self::SafetyTierBlocked => WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                tool_name: context.to_string(),
                reason: "blocked by verified kernel safety-tier lattice".to_string(),
            },
            Self::CdpEndpointInvalid => WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: context.to_string(),
                reason: "rejected by verified kernel CDP endpoint grammar".to_string(),
            },
            Self::SanitizerByteCapExceeded | Self::SanitizerDepthExceeded | Self::InvalidJson => {
                WebMcpGateError::InvalidJson(context.to_string())
            }
            Self::SecretOrInjectionBlocked => WebMcpGateError::ToolPoisoningDetected {
                field: context.to_string(),
                pattern: "kernel_security_filter".to_string(),
            },
            Self::UnauthenticatedCaller
            | Self::TenantIsolationViolation
            | Self::SecurityLatchDowngrade => {
                WebMcpGateError::A2aProtocolError(context.to_string())
            }
            Self::InvalidSignatureOrTyp | Self::InvalidPaymentInstrument => {
                WebMcpGateError::SalesMandateError(context.to_string())
            }
            Self::HitlRequiredOrInvalid => WebMcpGateError::HitlApprovalRequired {
                origin: "<kernel>".to_string(),
                tool_name: context.to_string(),
                reason: "verified kernel requires signed HITL ticket".to_string(),
            },
            Self::HnpBudgetExceeded => WebMcpGateError::SalesMandateError(context.to_string()),
            Self::WormChainInvalid => WebMcpGateError::WormChainIntegrityError(context.to_string()),
            Self::OutsideAdmissibleEnvelope | Self::InvalidTurnOrAccept => {
                WebMcpGateError::NegotiationPolicyViolation {
                    reason: "outside admissible governance envelope".to_string(),
                }
            }
            Self::IdempotencyOrReplayConflict => WebMcpGateError::IdempotencyConflict {
                idempotency_key: context.to_string(),
                reason: "idempotency or single-spend replay conflict".to_string(),
            },
            Self::UnverifiedReceipt => {
                WebMcpGateError::UnverifiedReceiptRejected(context.to_string())
            }
            Self::QuarantinedPrincipal => WebMcpGateError::SecurityQuarantineActive {
                principal_id: context.to_string(),
                reason: "gate security slash quarantine active".to_string(),
            },
            Self::WashTradingDetected => WebMcpGateError::ReputationIntegrityViolation {
                reason: context.to_string(),
            },
            Self::ReputationInsufficient => WebMcpGateError::ReputationInsufficient {
                agent_id: context.to_string(),
                score: 0,
                min_required: 1,
                reason: "rejected by verified kernel reputation gate".to_string(),
            },
        }
    }
}

/// 3-tier WebMCP tool safety lattice (`ReadOnlyDiscovery < HumanStagedFormOrCartDraft < ConsequentialMandateGated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelSafetyTier {
    ReadOnlyDiscovery,
    HumanStagedFormOrCartDraft,
    ConsequentialMandateGated,
}

/// Kernel projection of tool registration provenance (`RT-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum KernelToolSourceKind {
    /// Imperative JS `document.modelContext.registerTool`: NEVER qualifies as a human-staged form.
    Imperative,
    /// Declarative HTML `<form toolname="...">`: qualifies as human-staged ONLY when
    /// `browser_attested && !autosubmit`.
    DeclarativeForm {
        autosubmit: bool,
        browser_attested: bool,
    },
}

/// 5-element strictly monotonic Delegation-of-Authority (DoA) lattice (`RT-28`, `RT-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelDoaTier {
    Autonomous,
    SalesManager,
    Director,
    CfoOrVpFinance,
    RejectedExceedsCap,
}

/// Gross-list Delegation-of-Authority (DoA) thresholds (`RT-28`, `RT-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelDoaPolicy {
    pub max_autonomous_discount_bps: u16,
    pub max_sales_manager_discount_bps: u16,
    pub max_director_discount_bps: u16,
    pub max_cfo_discount_bps: u16,
    pub max_autonomous_deal_minor: u64,
    pub max_sales_manager_deal_minor: u64,
    pub max_director_deal_minor: u64,
    pub max_cfo_deal_minor: u64,
}

impl KernelDoaPolicy {
    /// Validates non-decreasing tier ordering (`autonomous <= manager <= director <= cfo <= 10_000 bps`).
    pub const fn validate(&self) -> Result<(), KernelErrorClass> {
        if self.max_autonomous_discount_bps > self.max_sales_manager_discount_bps
            || self.max_sales_manager_discount_bps > self.max_director_discount_bps
            || self.max_director_discount_bps > self.max_cfo_discount_bps
            || self.max_cfo_discount_bps > BPS_DENOMINATOR
        {
            return Err(KernelErrorClass::InvalidPolicy);
        }
        if self.max_autonomous_deal_minor > self.max_sales_manager_deal_minor
            || self.max_sales_manager_deal_minor > self.max_director_deal_minor
            || self.max_director_deal_minor > self.max_cfo_deal_minor
        {
            return Err(KernelErrorClass::InvalidPolicy);
        }
        Ok(())
    }
}

/// Kernel output for bounded, anti-armor, max-flow-capped reputation scoring (`RT-29`, `SOTA-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelReputationScore {
    pub score: u8,
    pub effective_positive_gain: u8,
    pub capped_pre_penalty_score: u8,
    pub quarantined: bool,
}

/// A2A task lifecycle states modeled for absorbing-terminal & UCP-latch verification (`RT-17`, `RT2-51`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelA2aTaskLifecycle {
    Submitted,
    Working,
    InputRequired,
    AuthRequired,
    Completed,
    Failed,
    Canceled,
    Rejected,
}

impl KernelA2aTaskLifecycle {
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Canceled | Self::Rejected
        )
    }
}
