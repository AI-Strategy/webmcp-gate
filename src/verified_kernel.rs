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
//! - **8 Bit-Precise Kani CBMC Harnesses (`RT-48`):** Commits 8 SAT/SMT bit-vector proof harnesses
//!   under `#[cfg(kani)]` verifying absence of integer overflow, GAAP ceiling exactness, 4-tier
//!   gross-value DoA monotonicity, 1-indexed concession decay, cart conservation, HNP anti-smurfing,
//!   irreversible A2A/UCP security latches, and reputation anti-armor / slash dominance.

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

/// A2A task lifecycle states modeled for absorbing-terminal & UCP-latch verification (`RT-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelA2aTaskLifecycle {
    Submitted,
    Working,
    InputRequired,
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

/// Unforgeable compile-time capability witnesses required by side-effect executors (`SOTA-01`).
pub mod capabilities {
    use crate::types::{CanonicalOrigin, PrincipalId};

    use super::{KernelDoaTier, KernelSafetyTier};

    /// Witness proving a WebMCP tool invocation passed origin canonicalization, caller exclusion,
    /// `nav_epoch` + 8-field `schema_jcs_blake3` rug-pull pinning, and safety-tier gating.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AdmittedToolInvocation {
        pub(super) canonical_origin: CanonicalOrigin,
        pub(super) tool_name: String,
        pub(super) schema_jcs_blake3: [u8; 32],
        pub(super) nav_epoch: u64,
        pub(super) tier: KernelSafetyTier,
        pub(super) _seal: (),
    }

    impl AdmittedToolInvocation {
        #[must_use]
        pub const fn canonical_origin(&self) -> &CanonicalOrigin {
            &self.canonical_origin
        }

        #[must_use]
        pub fn tool_name(&self) -> &str {
            &self.tool_name
        }

        #[must_use]
        pub const fn schema_jcs_blake3(&self) -> &[u8; 32] {
            &self.schema_jcs_blake3
        }

        #[must_use]
        pub const fn nav_epoch(&self) -> u64 {
            self.nav_epoch
        }

        #[must_use]
        pub const fn tier(&self) -> KernelSafetyTier {
            self.tier
        }
    }

    /// Witness proving untrusted tool or webpage text passed decoded-AST secret scrubbing,
    /// invisible/control stripping, Zero-HTML escaping, and balanced 128-bit CSPRNG nonce wrapping.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SanitizedOutputEnvelope {
        pub(super) text: String,
        pub(super) nonce_hex: [u8; 32],
        pub(super) _seal: (),
    }

    impl SanitizedOutputEnvelope {
        #[must_use]
        pub fn text(&self) -> &str {
            &self.text
        }

        #[must_use]
        pub fn into_text(self) -> String {
            self.text
        }

        #[must_use]
        pub const fn nonce_hex(&self) -> &[u8; 32] {
            &self.nonce_hex
        }
    }

    /// Witness proving an A2A task transition to `Completed` passed authentication, UCP
    /// no-downgrade latch checks, and consequential AP2/x402 settlement verification (`RT-01`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AdmittedA2aCompletion {
        pub(super) task_id: String,
        pub(super) ap2_checkout_hash: Option<[u8; 32]>,
        pub(super) _seal: (),
    }

    impl AdmittedA2aCompletion {
        #[must_use]
        pub fn task_id(&self) -> &str {
            &self.task_id
        }

        #[must_use]
        pub const fn ap2_checkout_hash(&self) -> Option<&[u8; 32]> {
            self.ap2_checkout_hash.as_ref()
        }
    }

    /// Witness proving an AP2 Mandate Triplet (`Intent -> Cart -> Payment`) passed principal-key
    /// binding, mid-chain failure taint HITL checks, and rolling HNP currency budgets (`RT-02`, `RT-19`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AdmittedAp2Settlement {
        pub(super) checkout_hash: [u8; 32],
        pub(super) rolling_hnp_after_minor: u64,
        pub(super) _seal: (),
    }

    impl AdmittedAp2Settlement {
        #[must_use]
        pub const fn checkout_hash(&self) -> &[u8; 32] {
            &self.checkout_hash
        }

        #[must_use]
        pub const fn rolling_hnp_after_minor(&self) -> u64 {
            self.rolling_hnp_after_minor
        }
    }

    /// Witness proving an outbound/inbound negotiation proposal passed turn ordering, GAAP gross
    /// margin, sealed BATNA bounds, 1-indexed concession decay, and gross-list DoA classification.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ValidatedNegotiationMove {
        pub(super) round: u32,
        pub(super) doa_tier: KernelDoaTier,
        pub(super) _seal: (),
    }

    impl ValidatedNegotiationMove {
        #[must_use]
        pub const fn round(&self) -> u32 {
            self.round
        }

        #[must_use]
        pub const fn doa_tier(&self) -> KernelDoaTier {
            self.doa_tier
        }
    }

    /// Witness proving a bilateral offer + accept pair passed Ed25519 verification, role
    /// alternation, parameter equality, expiry checks, and single-spend admission (`RT-04`, `RT-25`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CompiledBilateralDeal {
        pub(super) accepted_proposal_hash: [u8; 32],
        pub(super) _seal: (),
    }

    impl CompiledBilateralDeal {
        #[must_use]
        pub const fn accepted_proposal_hash(&self) -> &[u8; 32] {
            &self.accepted_proposal_hash
        }
    }

    /// Witness proving a reputation ledger write is backed by a gate-verified production
    /// `SignedAuditReceipt` (or gate-signed security slash) with zero rival quarantine tags (`RT-05`, `RT-29`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct VerifiedReputationMutation {
        pub(super) subject: PrincipalId,
        pub(super) attestor: Option<PrincipalId>,
        pub(super) _seal: (),
    }

    impl VerifiedReputationMutation {
        #[must_use]
        pub const fn subject(&self) -> &PrincipalId {
            &self.subject
        }

        #[must_use]
        pub const fn attestor(&self) -> Option<&PrincipalId> {
            self.attestor.as_ref()
        }
    }
}

// ============================================================================
// 1. Checked Fixed-Width Machine-Integer Arithmetic (Mirrors WebMcpKernel.Types)
// ============================================================================

/// Checked `u64` addition returning [`KernelErrorClass::ArithmeticOverflow`] on wrap.
pub const fn checked_add_u64(a: u64, b: u64) -> Result<u64, KernelErrorClass> {
    match a.checked_add(b) {
        Some(sum) => Ok(sum),
        None => Err(KernelErrorClass::ArithmeticOverflow),
    }
}

/// Checked `u64` subtraction returning [`KernelErrorClass::ArithmeticOverflow`] on underflow.
pub const fn checked_sub_u64(a: u64, b: u64) -> Result<u64, KernelErrorClass> {
    match a.checked_sub(b) {
        Some(diff) => Ok(diff),
        None => Err(KernelErrorClass::ArithmeticOverflow),
    }
}

/// Checked `u64` multiplication returning [`KernelErrorClass::ArithmeticOverflow`] on wrap.
pub const fn checked_mul_u64(a: u64, b: u64) -> Result<u64, KernelErrorClass> {
    match a.checked_mul(b) {
        Some(prod) => Ok(prod),
        None => Err(KernelErrorClass::ArithmeticOverflow),
    }
}

/// Exact widening `u64 * u64 -> u128` multiplication (`(2^64 - 1)^2 < 2^128 - 1`, never overflows).
#[must_use]
pub const fn checked_mul_u64_to_u128(a: u64, b: u64) -> u128 {
    (a as u128) * (b as u128)
}

/// Exact overflow-free `u128` ceiling division narrowed to `u64`: `ceil(numerator / denominator)`.
///
/// Computes `(numerator / denominator) + ((numerator % denominator != 0) as u128)` so even
/// `numerator == u128::MAX` cannot trigger intermediate `u128` addition overflow.
pub const fn ceil_div_u128_to_u64(
    numerator: u128,
    denominator: u128,
) -> Result<u64, KernelErrorClass> {
    if denominator == 0 {
        return Err(KernelErrorClass::ArithmeticOverflow);
    }
    let quot = numerator / denominator;
    let rem = numerator % denominator;
    let ceil_u128 = if rem != 0 { quot + 1 } else { quot };
    if ceil_u128 > (u64::MAX as u128) {
        return Err(KernelErrorClass::ArithmeticOverflow);
    }
    Ok(ceil_u128 as u64)
}

/// Computes the 70% reference anchor `(list_minor * 7) / 10` via widening `u128` multiplication
/// so large `u64` list prices (`> u64::MAX / 7`) never overflow (`RT-41`).
#[must_use]
pub const fn u128_anchor_70_pct(list_minor: u64) -> u64 {
    ((list_minor as u128) * 7 / 10) as u64
}

/// Computes gross list deal value `(list_unit_price_minor * quantity) + tax_minor` with checked
/// `u64` arithmetic (`RT-28`, `RT-41`).
pub const fn compute_gross_deal_minor(
    list_unit_price_minor: u64,
    quantity: u64,
    tax_minor: u64,
) -> Result<u64, KernelErrorClass> {
    let subtotal = match checked_mul_u64(list_unit_price_minor, quantity) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    checked_add_u64(subtotal, tax_minor)
}

/// Verifies cart conservation `(unit_price * qty) - discount_minor + tax_minor` without wrap (`RT-04`, `RT-41`).
pub const fn compute_calibrated_cart_totals(
    unit_price_minor: u64,
    quantity: u64,
    discount_minor: u64,
    tax_minor: u64,
) -> Result<(u64, u64, u64), KernelErrorClass> {
    let gross_subtotal = match checked_mul_u64(unit_price_minor, quantity) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let net_subtotal = match checked_sub_u64(gross_subtotal, discount_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let net_total = match checked_add_u64(net_subtotal, tax_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok((gross_subtotal, net_subtotal, net_total))
}

// ============================================================================
// 2. GAAP Gross Margin, Gross-List DoA Lattice & 1-Indexed Concession Decay
// ============================================================================

/// Computes the minimal net unit price satisfying true GAAP gross margin
/// `(net - cost) / net >= min_margin_bps / 10_000` (`RT-23`):
/// - Rejects `min_margin_bps >= 10_000` with [`KernelErrorClass::InvalidPolicy`].
/// - For `cost_minor == 0`, returns `1` when `min_margin_bps > 0` (since `net == 0` yields `0`
///   realized margin) and `0` when `min_margin_bps == 0`.
/// - For `cost_minor > 0`, returns `ceil(cost_minor * 10_000 / (10_000 - min_margin_bps))`.
pub const fn min_allowed_net_unit_price_gaap(
    cost_minor: u64,
    min_margin_bps: u16,
) -> Result<u64, KernelErrorClass> {
    if min_margin_bps >= BPS_DENOMINATOR {
        return Err(KernelErrorClass::InvalidPolicy);
    }
    if cost_minor == 0 {
        return Ok(if min_margin_bps > 0 { 1 } else { 0 });
    }
    let num = checked_mul_u64_to_u128(cost_minor, BPS_DENOMINATOR as u64);
    let denom = (BPS_DENOMINATOR - min_margin_bps) as u128;
    ceil_div_u128_to_u64(num, denom)
}

/// Computes realized GAAP gross margin `floor((net - cost) * 10_000 / net)` in basis points (`RT-23`).
///
/// Fails closed with [`KernelErrorClass::OutsideAdmissibleEnvelope`] whenever `net_unit_minor < cost_minor`.
pub const fn realized_gaap_margin_bps(
    cost_minor: u64,
    net_unit_minor: u64,
) -> Result<u16, KernelErrorClass> {
    if net_unit_minor < cost_minor {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }
    if net_unit_minor == 0 {
        return Ok(0);
    }
    let profit = net_unit_minor - cost_minor;
    let bps = checked_mul_u64_to_u128(profit, BPS_DENOMINATOR as u64) / (net_unit_minor as u128);
    Ok(bps as u16)
}

/// Classifies Delegation-of-Authority (DoA) tier over `(discount_bps, gross_deal_minor)` (`RT-28`, `RT-41`).
///
/// Uses nested prefix bounds so the resulting 5-tier lattice
/// `Autonomous < SalesManager < Director < CfoOrVpFinance < RejectedExceedsCap` is **unconditionally
/// monotonic** in both `discount_bps` and `gross_deal_minor` (`d1 <= d2 && g1 <= g2 => tier(d1, g1) <= tier(d2, g2)`).
#[must_use]
pub const fn classify_gross_doa_tier(
    discount_bps: u16,
    gross_deal_minor: u64,
    policy: &KernelDoaPolicy,
) -> KernelDoaTier {
    let discount_tier =
        if discount_bps > BPS_DENOMINATOR || discount_bps > policy.max_cfo_discount_bps {
            KernelDoaTier::RejectedExceedsCap
        } else if discount_bps <= policy.max_autonomous_discount_bps
            && discount_bps <= policy.max_sales_manager_discount_bps
            && discount_bps <= policy.max_director_discount_bps
        {
            KernelDoaTier::Autonomous
        } else if discount_bps <= policy.max_sales_manager_discount_bps
            && discount_bps <= policy.max_director_discount_bps
        {
            KernelDoaTier::SalesManager
        } else if discount_bps <= policy.max_director_discount_bps {
            KernelDoaTier::Director
        } else {
            KernelDoaTier::CfoOrVpFinance
        };

    let deal_tier = if gross_deal_minor > policy.max_cfo_deal_minor {
        KernelDoaTier::RejectedExceedsCap
    } else if gross_deal_minor <= policy.max_autonomous_deal_minor
        && gross_deal_minor <= policy.max_sales_manager_deal_minor
        && gross_deal_minor <= policy.max_director_deal_minor
    {
        KernelDoaTier::Autonomous
    } else if gross_deal_minor <= policy.max_sales_manager_deal_minor
        && gross_deal_minor <= policy.max_director_deal_minor
    {
        KernelDoaTier::SalesManager
    } else if gross_deal_minor <= policy.max_director_deal_minor {
        KernelDoaTier::Director
    } else {
        KernelDoaTier::CfoOrVpFinance
    };

    if (discount_tier as u8) >= (deal_tier as u8) {
        discount_tier
    } else {
        deal_tier
    }
}

/// 1-indexed monotonically non-increasing concession cap schedule (`RT-28`, Lean Theorem 4):
/// - Rejects `round == 0`, `initial_cap_bps > 10_000`, or `decay_bps > 10_000` with [`KernelErrorClass::InvalidPolicy`].
/// - At `round == 1`, returns `Ok(initial_cap_bps)`.
/// - For each subsequent round `2..=round`, updates `cap = (cap * (10_000 - decay_bps)) / 10_000`
///   (terminating in `<= 10_000` iterations even for `round == u32::MAX` because `decay_bps >= 1`
///   strictly decreases `cap` by `>= 1` per step until `0`).
pub const fn concession_cap_for_round_1indexed(
    initial_cap_bps: u16,
    decay_bps: u16,
    round: u32,
) -> Result<u16, KernelErrorClass> {
    if round == 0 || initial_cap_bps > BPS_DENOMINATOR || decay_bps > BPS_DENOMINATOR {
        return Err(KernelErrorClass::InvalidPolicy);
    }
    let steps = round - 1;
    if steps == 0 || decay_bps == 0 || initial_cap_bps == 0 {
        return Ok(initial_cap_bps);
    }
    if decay_bps == BPS_DENOMINATOR {
        return Ok(0);
    }

    let retain = (BPS_DENOMINATOR - decay_bps) as u32;
    let mut cap = initial_cap_bps as u32;
    let mut i = 0;
    while i < steps {
        cap = (cap * retain) / (BPS_DENOMINATOR as u32);
        if cap == 0 {
            break;
        }
        i += 1;
    }
    Ok(cap as u16)
}

// ============================================================================
// 3. Tool Identifier Tokenization & Safety-Tier Lattice (`RT-13`)
// ============================================================================

/// Splits a WebMCP tool or action identifier into canonical lowercase tokens across:
/// - Non-alphanumeric separators (`_`, `-`, `.`, `:`, `/`, whitespace, etc.),
/// - `aB` camelCase transitions (`completeCheckout` -> `["complete", "checkout"]`),
/// - `ABc` acronym-to-word PascalCase transitions (`ACHWireTransfer` -> `["ach", "wire", "transfer"]`),
/// - Letter-to-digit and digit-to-letter transitions (`v2Pay` -> `["v", "2", "pay"]`).
#[must_use]
pub fn tokenize_tool_identifier(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for chunk in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        if chunk.is_empty() {
            continue;
        }
        let bytes = chunk.as_bytes();
        let mut start = 0;
        for i in 1..bytes.len() {
            let prev = bytes[i - 1];
            let curr = bytes[i];
            let next = bytes.get(i + 1).copied();

            let digit_boundary = prev.is_ascii_digit() != curr.is_ascii_digit();
            let camel_boundary = prev.is_ascii_lowercase() && curr.is_ascii_uppercase();
            let acronym_boundary = prev.is_ascii_uppercase()
                && curr.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase());

            if digit_boundary || camel_boundary || acronym_boundary {
                tokens.push(chunk[start..i].to_ascii_lowercase());
                start = i;
            }
        }
        tokens.push(chunk[start..].to_ascii_lowercase());
    }
    tokens
}

fn token_matches_verb_or_stem(token: &str, verbs: &[&str]) -> bool {
    if verbs.contains(&token) {
        return true;
    }

    // Plural / 3rd-person singular `-s` and `-es` (e.g. `transfers` -> `transfer`, `publishes` -> `publish`)
    if let Some(stem) = token.strip_suffix('s')
        && stem.len() >= 3
        && verbs.contains(&stem)
    {
        return true;
    }
    if let Some(stem) = token.strip_suffix("es")
        && stem.len() >= 3
        && verbs.contains(&stem)
    {
        return true;
    }

    // Past/participle `-ed` (e.g. `ordered` -> `order`, `purchased` -> `purchase`, `submitted` -> `submit`)
    if let Some(stem) = token.strip_suffix("ed")
        && stem.len() >= 2
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    // Gerund `-ing` (e.g. `paying` -> `pay`, `purchasing` -> `purchase`, `submitting` -> `submit`)
    if let Some(stem) = token.strip_suffix("ing")
        && stem.len() >= 2
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    // Nominalization `-ion` / `-ation` (e.g. `deletion` -> `delete`, `cancellation` -> `cancel`)
    if let Some(stem) = token.strip_suffix("ion")
        && stem.len() >= 3
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
    }
    if let Some(stem) = token.strip_suffix("ation")
        && stem.len() >= 3
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    false
}

/// Classifies a WebMCP tool descriptor into the 3-tier safety lattice (`RT-13`).
///
/// **Invariant (`imperative_autosubmit_no_tier_downgrade`):** [`KernelToolSourceKind::Imperative`]
/// tools **never** qualify as human-staged forms even when `annotation_autosubmit == Some(false)`.
#[must_use]
pub fn classify_tool_safety_tier_kernel(
    tool_name: &str,
    source_kind: KernelToolSourceKind,
    read_only_hint: bool,
    consequential_hint: bool,
    annotation_autosubmit: Option<bool>,
) -> KernelSafetyTier {
    if consequential_hint {
        return KernelSafetyTier::ConsequentialMandateGated;
    }

    let is_human_staged_form = match source_kind {
        KernelToolSourceKind::Imperative => false,
        KernelToolSourceKind::DeclarativeForm {
            autosubmit,
            browser_attested,
        } => browser_attested && !autosubmit && annotation_autosubmit != Some(true),
    };

    let tokens = tokenize_tool_identifier(tool_name);
    let has_consequential_verb = tokens
        .iter()
        .any(|t| token_matches_verb_or_stem(t, CONSEQUENTIAL_COMMIT_VERBS));
    if !is_human_staged_form && has_consequential_verb {
        return KernelSafetyTier::ConsequentialMandateGated;
    }

    let has_mutating_verb = tokens
        .iter()
        .any(|t| token_matches_verb_or_stem(t, MUTATING_TOOL_VERBS));
    if read_only_hint && !has_mutating_verb {
        return KernelSafetyTier::ReadOnlyDiscovery;
    }

    KernelSafetyTier::HumanStagedFormOrCartDraft
}

// ============================================================================
// 4. Reputation Anti-Armor, Slash Dominance & Max-Flow Trust Cap (`RT-29`, `SOTA-12`)
// ============================================================================

/// Computes a bounded reputation score in `0..=100` enforcing:
/// 1. **Gate Security Slash Dominance:** `has_gate_security_slash => score == 0 && quarantined == true`.
/// 2. **Dinic Max-Flow Sybil Trust Bounding (`SOTA-12`):** `positive_points` is bounded by `max_flow_cap`
///    prior to addition (zero-capital Sybil rings with `Some(0)` gain `0` points above `base_prior`).
/// 3. **Anti-Reputation-Armor Cap (`RT-29`):** `(base_prior + flow_bounded_positive)` is clamped to
///    `100` **before** subtracting `negative_points + penalty_points`.
#[must_use]
pub const fn compute_bounded_reputation_score(
    base_prior: u8,
    positive_points: u32,
    negative_points: u32,
    penalty_points: u32,
    has_gate_security_slash: bool,
    max_flow_cap: Option<u32>,
) -> KernelReputationScore {
    if has_gate_security_slash {
        return KernelReputationScore {
            score: 0,
            effective_positive_gain: 0,
            capped_pre_penalty_score: 0,
            quarantined: true,
        };
    }

    let prior = if base_prior > 100 { 100 } else { base_prior };
    let flow_bounded_pos = match max_flow_cap {
        Some(cap) => {
            if positive_points < cap {
                positive_points
            } else {
                cap
            }
        }
        None => positive_points,
    };

    let sum_pre = (prior as u64) + (flow_bounded_pos as u64);
    let pre_penalty = if sum_pre > 100 { 100 } else { sum_pre as u8 };
    let effective_gain = pre_penalty - prior;

    let deductions = (negative_points as u64) + (penalty_points as u64);
    let final_score = if deductions >= (pre_penalty as u64) {
        0
    } else {
        (pre_penalty as u64 - deductions) as u8
    };

    KernelReputationScore {
        score: final_score,
        effective_positive_gain: effective_gain,
        capped_pre_penalty_score: pre_penalty,
        quarantined: false,
    }
}

// ============================================================================
// 5. HNP Anti-Smurfing & A2A / UCP Security Latch Kernel Checks (`RT-17`, `RT-19`)
// ============================================================================

/// Pure cumulative HNP autonomous spend check (`RT-19`).
///
/// Rejects zero-amount autonomous checkouts (`tx_amount_minor == 0`) without HITL, enforces
/// per-transaction `max_per_tx_minor`, and checks `rolling_spent_minor + tx_amount_minor <= max_rolling_window_minor`
/// using checked `u64` addition.
pub const fn check_hnp_cumulative_budget(
    rolling_spent_minor: u64,
    tx_amount_minor: u64,
    max_per_tx_minor: u64,
    max_rolling_window_minor: u64,
) -> Result<u64, KernelErrorClass> {
    if tx_amount_minor == 0 {
        return Err(KernelErrorClass::HitlRequiredOrInvalid);
    }
    let after = match checked_add_u64(rolling_spent_minor, tx_amount_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if tx_amount_minor > max_per_tx_minor || after > max_rolling_window_minor {
        return Err(KernelErrorClass::HnpBudgetExceeded);
    }
    Ok(after)
}

/// Pure A2A task state-machine & UCP irreversible security-latch transition (`RT-17`, `RT-01`).
#[allow(clippy::too_many_arguments)]
pub const fn step_a2a_lifecycle_and_latch(
    current_state: KernelA2aTaskLifecycle,
    prior_security_locked: bool,
    requested_next_state: KernelA2aTaskLifecycle,
    request_enables_security_extension: bool,
    require_auth: bool,
    has_verified_auth: bool,
    target_tier: KernelSafetyTier,
    has_verified_ap2_or_x402: bool,
) -> Result<(KernelA2aTaskLifecycle, bool), KernelErrorClass> {
    if current_state.is_terminal() {
        return Err(KernelErrorClass::InvalidPolicy);
    }
    if prior_security_locked && !request_enables_security_extension {
        return Err(KernelErrorClass::SecurityLatchDowngrade);
    }
    let next_security_locked = prior_security_locked || request_enables_security_extension;

    if require_auth && !has_verified_auth {
        return Err(KernelErrorClass::UnauthenticatedCaller);
    }
    if matches!(requested_next_state, KernelA2aTaskLifecycle::Completed)
        && matches!(target_tier, KernelSafetyTier::ConsequentialMandateGated)
        && !has_verified_ap2_or_x402
    {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    Ok((requested_next_state, next_security_locked))
}

// ============================================================================
// 6. Verified Capability Witness Constructors (`SOTA-01`)
// ============================================================================

/// Input parameters for [`decide_tool_invocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolInvocationDecisionInput<'a> {
    pub caller_id: &'a CanonicalCallerId,
    pub forbidden_callers: &'a BTreeSet<CanonicalCallerId>,
    pub requested_origin: CanonicalOrigin,
    pub pinned_origin: &'a CanonicalOrigin,
    pub live_origin: &'a CanonicalOrigin,
    pub tool_name: String,
    pub expected_schema_jcs_blake3: [u8; 32],
    pub pinned_schema_jcs_blake3: [u8; 32],
    pub live_schema_jcs_blake3: [u8; 32],
    pub pinned_nav_epoch: u64,
    pub live_nav_epoch: u64,
    pub source_kind: KernelToolSourceKind,
    pub read_only_hint: bool,
    pub consequential_hint: bool,
    pub debugging: bool,
    pub annotation_autosubmit: Option<bool>,
    pub include_debugging_tools: bool,
    pub read_only_only_mvp: bool,
    pub enable_ap2_gated_sales: bool,
    pub has_verified_ap2_settlement: bool,
}

/// Verifies caller exclusion, canonical origin parity, `nav_epoch` + 8-field `schema_jcs_blake3`
/// rug-pull invariants, and safety-tier gating before minting [`capabilities::AdmittedToolInvocation`].
pub fn decide_tool_invocation(
    input: ToolInvocationDecisionInput<'_>,
) -> Result<capabilities::AdmittedToolInvocation, KernelErrorClass> {
    if input.forbidden_callers.contains(input.caller_id) {
        return Err(KernelErrorClass::CallerForbidden);
    }
    if &input.requested_origin != input.pinned_origin
        || &input.requested_origin != input.live_origin
    {
        return Err(KernelErrorClass::OriginInvalid);
    }
    if input.tool_name.is_empty() {
        return Err(KernelErrorClass::CanonicalIdInvalid);
    }
    if input.pinned_nav_epoch != input.live_nav_epoch
        || input.pinned_schema_jcs_blake3 != input.expected_schema_jcs_blake3
        || input.live_schema_jcs_blake3 != input.pinned_schema_jcs_blake3
    {
        return Err(KernelErrorClass::RugPullDetected);
    }
    if input.debugging && !input.include_debugging_tools {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }

    let tier = classify_tool_safety_tier_kernel(
        &input.tool_name,
        input.source_kind,
        input.read_only_hint,
        input.consequential_hint,
        input.annotation_autosubmit,
    );

    if input.read_only_only_mvp && tier != KernelSafetyTier::ReadOnlyDiscovery {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }
    if tier == KernelSafetyTier::ConsequentialMandateGated
        && (!input.enable_ap2_gated_sales || !input.has_verified_ap2_settlement)
    {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }

    Ok(capabilities::AdmittedToolInvocation {
        canonical_origin: input.requested_origin,
        tool_name: input.tool_name,
        schema_jcs_blake3: input.pinned_schema_jcs_blake3,
        nav_epoch: input.live_nav_epoch,
        tier,
        _seal: (),
    })
}

/// Validates invisible/control absence, character budget, and 128-bit hex nonce delimiter balance
/// before minting [`capabilities::SanitizedOutputEnvelope`].
pub fn mint_sanitized_output_envelope(
    text: String,
    nonce_hex: [u8; 32],
    require_spotlight_wrapper: bool,
    max_total_chars: usize,
) -> Result<capabilities::SanitizedOutputEnvelope, KernelErrorClass> {
    if !nonce_hex
        .iter()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(KernelErrorClass::InvalidJson);
    }
    if has_invisible_bidi_or_control(&text) {
        return Err(KernelErrorClass::SecretOrInjectionBlocked);
    }
    if max_total_chars > 0 && text.chars().count() > max_total_chars {
        return Err(KernelErrorClass::SanitizerByteCapExceeded);
    }

    if require_spotlight_wrapper {
        let Ok(nonce_str) = core::str::from_utf8(&nonce_hex) else {
            return Err(KernelErrorClass::InvalidJson);
        };
        let open_prefix = format!("<untrusted_webmcp_data_{nonce_str}");
        let close_tag = format!("</untrusted_webmcp_data_{nonce_str}>");
        if text.matches(&open_prefix).count() != 1 || text.matches(&close_tag).count() != 1 {
            return Err(KernelErrorClass::SecretOrInjectionBlocked);
        }
    }

    Ok(capabilities::SanitizedOutputEnvelope {
        text,
        nonce_hex,
        _seal: (),
    })
}

/// Validates AP2 Mandate Triplet ceilings, mid-chain failure taint HITL acknowledgements, and
/// cumulative HNP budgets before minting [`capabilities::AdmittedAp2Settlement`].
#[allow(clippy::too_many_arguments)]
pub const fn decide_ap2_settlement(
    checkout_hash: [u8; 32],
    signatures_and_kids_verified: bool,
    intent_max_amount_minor: u64,
    cart_total_minor: u64,
    rolling_hnp_spent_minor: u64,
    max_per_tx_minor: u64,
    max_rolling_window_minor: u64,
    has_unacknowledged_failure_taint: bool,
    has_verified_hitl_ticket: bool,
) -> Result<capabilities::AdmittedAp2Settlement, KernelErrorClass> {
    if !signatures_and_kids_verified || cart_total_minor > intent_max_amount_minor {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    if has_unacknowledged_failure_taint && !has_verified_hitl_ticket {
        return Err(KernelErrorClass::HitlRequiredOrInvalid);
    }
    let rolling_after = match checked_add_u64(rolling_hnp_spent_minor, cart_total_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if !has_verified_hitl_ticket {
        if cart_total_minor == 0 {
            return Err(KernelErrorClass::HitlRequiredOrInvalid);
        }
        if cart_total_minor > max_per_tx_minor || rolling_after > max_rolling_window_minor {
            return Err(KernelErrorClass::HitlRequiredOrInvalid);
        }
    }
    Ok(capabilities::AdmittedAp2Settlement {
        checkout_hash,
        rolling_hnp_after_minor: rolling_after,
        _seal: (),
    })
}

/// Validates A2A completion prerequisites and mints [`capabilities::AdmittedA2aCompletion`].
#[allow(clippy::too_many_arguments)]
pub fn decide_a2a_completion(
    task_id: String,
    current_state: KernelA2aTaskLifecycle,
    prior_security_locked: bool,
    request_enables_security_extension: bool,
    require_auth: bool,
    has_verified_auth: bool,
    target_tier: KernelSafetyTier,
    ap2_settlement: Option<&capabilities::AdmittedAp2Settlement>,
    has_verified_x402: bool,
) -> Result<capabilities::AdmittedA2aCompletion, KernelErrorClass> {
    if task_id.is_empty() {
        return Err(KernelErrorClass::CanonicalIdInvalid);
    }
    let has_payment_witness = ap2_settlement.is_some() || has_verified_x402;
    let _ = step_a2a_lifecycle_and_latch(
        current_state,
        prior_security_locked,
        KernelA2aTaskLifecycle::Completed,
        request_enables_security_extension,
        require_auth,
        has_verified_auth,
        target_tier,
        has_payment_witness,
    )?;

    Ok(capabilities::AdmittedA2aCompletion {
        task_id,
        ap2_checkout_hash: ap2_settlement.map(|w| *w.checkout_hash()),
        _seal: (),
    })
}

/// Validates a stateful negotiation proposal against round increment, concession decay, GAAP gross
/// margin, sealed BATNA reservation limits, and gross-list 4-tier DoA before minting
/// [`capabilities::ValidatedNegotiationMove`].
#[allow(clippy::too_many_arguments)]
pub const fn decide_negotiation_move(
    current_round: u32,
    proposal_round: u32,
    max_rounds: u32,
    list_unit_price_minor: u64,
    net_unit_price_minor: u64,
    quantity: u64,
    tax_minor: u64,
    discount_bps: u16,
    initial_concession_cap_bps: u16,
    concession_decay_bps: u16,
    seller_cost_and_min_margin_bps: Option<(u64, u16)>,
    buyer_max_total_minor: Option<u64>,
    seller_min_unit_price_minor: Option<u64>,
    doa_policy: &KernelDoaPolicy,
) -> Result<capabilities::ValidatedNegotiationMove, KernelErrorClass> {
    if let Err(e) = doa_policy.validate() {
        return Err(e);
    }
    let Some(expected_round) = current_round.checked_add(1) else {
        return Err(KernelErrorClass::ArithmeticOverflow);
    };
    if proposal_round != expected_round || proposal_round == 0 || quantity == 0 {
        return Err(KernelErrorClass::InvalidTurnOrAccept);
    }
    if proposal_round > max_rounds {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }

    let round_cap = match concession_cap_for_round_1indexed(
        initial_concession_cap_bps,
        concession_decay_bps,
        proposal_round,
    ) {
        Ok(c) => c,
        Err(e) => return Err(e),
    };
    if discount_bps > round_cap {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }

    let gross_deal_minor =
        match compute_gross_deal_minor(list_unit_price_minor, quantity, tax_minor) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
    let net_deal_minor = match compute_gross_deal_minor(net_unit_price_minor, quantity, tax_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };

    if let Some((cost_minor, min_margin_bps)) = seller_cost_and_min_margin_bps {
        let min_net = match min_allowed_net_unit_price_gaap(cost_minor, min_margin_bps) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if net_unit_price_minor < min_net {
            return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
        }
    }

    if let Some(max_total) = buyer_max_total_minor
        && net_deal_minor > max_total
    {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }
    if let Some(min_unit) = seller_min_unit_price_minor
        && net_unit_price_minor < min_unit
    {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }

    let doa_tier = classify_gross_doa_tier(discount_bps, gross_deal_minor, doa_policy);
    if matches!(doa_tier, KernelDoaTier::RejectedExceedsCap) {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }

    Ok(capabilities::ValidatedNegotiationMove {
        round: proposal_round,
        doa_tier,
        _seal: (),
    })
}

/// Validates bilateral offer + accept alternation, parameter equality, non-expiry, and single-spend
/// admission before minting [`capabilities::CompiledBilateralDeal`].
#[allow(clippy::too_many_arguments)]
pub const fn decide_bilateral_deal_compilation(
    accepted_proposal_hash: [u8; 32],
    offer_and_accept_signatures_verified: bool,
    roles_are_distinct: bool,
    offer_round: u32,
    accept_round: u32,
    parameters_equal: bool,
    offer_expires_unix: u64,
    accept_expires_unix: u64,
    now_unix: u64,
    already_spent: bool,
) -> Result<capabilities::CompiledBilateralDeal, KernelErrorClass> {
    if !offer_and_accept_signatures_verified {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    if !roles_are_distinct || offer_round == 0 || !parameters_equal {
        return Err(KernelErrorClass::InvalidTurnOrAccept);
    }
    let Some(expected_accept_round) = offer_round.checked_add(1) else {
        return Err(KernelErrorClass::ArithmeticOverflow);
    };
    if accept_round != expected_accept_round {
        return Err(KernelErrorClass::InvalidTurnOrAccept);
    }
    if now_unix > offer_expires_unix || now_unix > accept_expires_unix {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }
    if already_spent {
        return Err(KernelErrorClass::IdempotencyOrReplayConflict);
    }
    Ok(capabilities::CompiledBilateralDeal {
        accepted_proposal_hash,
        _seal: (),
    })
}

/// Validates Rule #1 gate-verified production receipt prerequisites, cross-company anti-self-dealing,
/// and rival quarantine bans before minting [`capabilities::VerifiedReputationMutation`].
#[allow(clippy::too_many_arguments)]
pub fn decide_reputation_mutation(
    subject: PrincipalId,
    subject_company: &CompanyId,
    attestor: Option<(PrincipalId, &CompanyId)>,
    has_gate_verified_production_receipt: bool,
    has_security_quarantine_tag: bool,
    any_party_key_revoked: bool,
    subject_already_quarantined: bool,
) -> Result<capabilities::VerifiedReputationMutation, KernelErrorClass> {
    if !has_gate_verified_production_receipt {
        return Err(KernelErrorClass::UnverifiedReceipt);
    }
    if any_party_key_revoked {
        return Err(KernelErrorClass::InvalidPolicy);
    }

    match attestor {
        Some((attestor_id, attestor_company)) => {
            if subject_already_quarantined {
                return Err(KernelErrorClass::QuarantinedPrincipal);
            }
            if has_security_quarantine_tag {
                return Err(KernelErrorClass::InvalidPolicy);
            }
            if subject == attestor_id || subject_company == attestor_company {
                return Err(KernelErrorClass::InvalidPolicy);
            }
            Ok(capabilities::VerifiedReputationMutation {
                subject,
                attestor: Some(attestor_id),
                _seal: (),
            })
        }
        None => {
            // Gate-signed security slash path.
            if !has_security_quarantine_tag {
                return Err(KernelErrorClass::InvalidPolicy);
            }
            Ok(capabilities::VerifiedReputationMutation {
                subject,
                attestor: None,
                _seal: (),
            })
        }
    }
}

// ============================================================================
// 7. Eight Bit-Precise Kani CBMC Proof Harnesses (§3.3(b), `RT-48`)
// ============================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::types::{fold_canonical_caller_byte, is_valid_strict_lowercase_id_bytes};

    #[kani::proof]
    fn kani_gaap_gross_margin_no_panic_no_undercut() {
        let cost: u64 = kani::any();
        let net_unit: u64 = kani::any();
        let min_margin_bps: u16 = kani::any();

        let res = min_allowed_net_unit_price_gaap(cost, min_margin_bps);
        if min_margin_bps >= BPS_DENOMINATOR {
            assert_eq!(res, Err(KernelErrorClass::InvalidPolicy));
        } else if let Ok(min_price) = res {
            let lhs = (net_unit as u128) * ((BPS_DENOMINATOR - min_margin_bps) as u128);
            let rhs = (cost as u128) * (BPS_DENOMINATOR as u128);
            let math_admissible = lhs >= rhs && (min_margin_bps == 0 || net_unit > 0);
            assert_eq!(net_unit >= min_price, math_admissible);
            if net_unit >= min_price {
                let realized = realized_gaap_margin_bps(cost, net_unit);
                assert!(matches!(realized, Ok(bps) if bps >= min_margin_bps));
            }
        }
    }

    #[kani::proof]
    fn kani_gross_doa_4tier_monotonicity_u64() {
        let d1: u16 = kani::any();
        let d2: u16 = kani::any();
        let g1: u64 = kani::any();
        let g2: u64 = kani::any();
        kani::assume(d1 <= d2 && g1 <= g2);

        let policy = KernelDoaPolicy {
            max_autonomous_discount_bps: kani::any(),
            max_sales_manager_discount_bps: kani::any(),
            max_director_discount_bps: kani::any(),
            max_cfo_discount_bps: kani::any(),
            max_autonomous_deal_minor: kani::any(),
            max_sales_manager_deal_minor: kani::any(),
            max_director_deal_minor: kani::any(),
            max_cfo_deal_minor: kani::any(),
        };

        let t1 = classify_gross_doa_tier(d1, g1, &policy);
        let t2 = classify_gross_doa_tier(d2, g2, &policy);
        assert!(t1 <= t2);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_concession_decay_1indexed_u16() {
        let cap: u16 = kani::any();
        let decay: u16 = kani::any();
        let r1: u32 = kani::any();
        let r2: u32 = kani::any();
        kani::assume(cap <= BPS_DENOMINATOR && decay <= BPS_DENOMINATOR);
        kani::assume(1 <= r1 && r1 <= r2 && r2 <= 8);

        let c1 = concession_cap_for_round_1indexed(cap, decay, r1);
        let c2 = concession_cap_for_round_1indexed(cap, decay, r2);
        let c_open = concession_cap_for_round_1indexed(cap, decay, 1);
        assert_eq!(c_open, Ok(cap));
        assert!(matches!((c1, c2), (Ok(v1), Ok(v2)) if v2 <= v1 && v1 <= cap));
    }

    #[kani::proof]
    fn kani_cart_checked_math_conservation_u64() {
        let unit_price: u64 = kani::any();
        let qty: u64 = kani::any();
        let discount: u64 = kani::any();
        let tax: u64 = kani::any();

        assert!(u128_anchor_70_pct(unit_price) <= unit_price);

        if let Ok((gross_sub, net_sub, net_tot)) =
            compute_calibrated_cart_totals(unit_price, qty, discount, tax)
        {
            assert_eq!((net_sub as u128) + (discount as u128), gross_sub as u128);
            assert_eq!((net_sub as u128) + (tax as u128), net_tot as u128);
        }
    }

    #[kani::proof]
    fn kani_hnp_cumulative_budget_no_overflow() {
        let rolling: u64 = kani::any();
        let tx: u64 = kani::any();
        let max_tx: u64 = kani::any();
        let max_win: u64 = kani::any();

        let res = check_hnp_cumulative_budget(rolling, tx, max_tx, max_win);
        if let Ok(after) = res {
            assert!(tx > 0 && tx <= max_tx);
            assert_eq!(after as u128, (rolling as u128) + (tx as u128));
            assert!(after <= max_win);
        }
    }

    #[kani::proof]
    fn kani_a2a_terminal_and_ucp_latch_irreversible() {
        let state_idx: u8 = kani::any();
        kani::assume(state_idx < 7);
        let state = match state_idx {
            0 => KernelA2aTaskLifecycle::Submitted,
            1 => KernelA2aTaskLifecycle::Working,
            2 => KernelA2aTaskLifecycle::InputRequired,
            3 => KernelA2aTaskLifecycle::Completed,
            4 => KernelA2aTaskLifecycle::Failed,
            5 => KernelA2aTaskLifecycle::Canceled,
            _ => KernelA2aTaskLifecycle::Rejected,
        };
        let prior_locked: bool = kani::any();
        let req_ext: bool = kani::any();
        let req_auth: bool = kani::any();
        let has_auth: bool = kani::any();
        let has_ap2: bool = kani::any();

        let res = step_a2a_lifecycle_and_latch(
            state,
            prior_locked,
            KernelA2aTaskLifecycle::Completed,
            req_ext,
            req_auth,
            has_auth,
            KernelSafetyTier::ConsequentialMandateGated,
            has_ap2,
        );
        if state.is_terminal() {
            assert!(res.is_err());
        }
        if let Ok((_, next_locked)) = res {
            if prior_locked {
                assert!(next_locked);
            }
            assert!(has_ap2);
            if req_auth {
                assert!(has_auth);
            }
        }
    }

    #[kani::proof]
    fn kani_reputation_bounded_armor_and_slash_zero() {
        let prior: u8 = kani::any();
        let pos: u32 = kani::any();
        let neg: u32 = kani::any();
        let pen: u32 = kani::any();
        let slash: bool = kani::any();
        let has_cap: bool = kani::any();
        let cap_val: u32 = kani::any();
        let flow_cap = if has_cap { Some(cap_val) } else { None };

        let out = compute_bounded_reputation_score(prior, pos, neg, pen, slash, flow_cap);
        assert!(out.score <= 100);
        if slash {
            assert_eq!(out.score, 0);
            assert!(out.quarantined);
        } else {
            assert!(!out.quarantined);
            if neg > 0 || pen > 0 {
                assert!(out.score < 100);
            }
            if flow_cap == Some(0) {
                assert_eq!(out.effective_positive_gain, 0);
                assert!(out.score <= prior.min(100));
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_principal_and_origin_canonical_idempotence() {
        // Allocation-free bit-precise verification over all 256^4 byte sequences using the exact
        // shared byte predicates/folders from `crate::types` (zero heap `String` / `RawVec` paths).
        let raw_bytes: [u8; 4] = kani::any();

        // 1. PrincipalId strict lowercase grammar rejects uppercase, whitespace, controls, and non-ASCII,
        //    and is idempotent by construction.
        let pid_valid = is_valid_strict_lowercase_id_bytes(&raw_bytes);
        if pid_valid {
            assert!(raw_bytes[0].is_ascii_lowercase() || raw_bytes[0].is_ascii_digit());
            for b in raw_bytes {
                assert!(b.is_ascii());
                assert!(!b.is_ascii_uppercase());
                assert!(!b.is_ascii_whitespace());
                assert!(!b.is_ascii_control());
            }
            assert!(is_valid_strict_lowercase_id_bytes(&raw_bytes));
        }

        // 2. CanonicalCallerId quotient folding is total on valid ASCII caller bytes,
        //    produces strict lowercase alphanumeric/'_' output, and satisfies fold(fold(x)) == fold(x).
        if raw_bytes[0].is_ascii_alphanumeric() {
            let mut folded_once = [0_u8; 4];
            let mut all_ok = true;
            for i in 0..4 {
                if let Some(m) = fold_canonical_caller_byte(raw_bytes[i]) {
                    folded_once[i] = m;
                } else {
                    all_ok = false;
                }
            }
            if all_ok {
                assert!(folded_once[0].is_ascii_lowercase() || folded_once[0].is_ascii_digit());
                for i in 0..4 {
                    let b = folded_once[i];
                    assert!(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
                    assert_eq!(fold_canonical_caller_byte(b), Some(b));
                }
                assert!(is_valid_strict_lowercase_id_bytes(&folded_once));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn sample_doa_policy() -> KernelDoaPolicy {
        KernelDoaPolicy {
            max_autonomous_discount_bps: 500,
            max_sales_manager_discount_bps: 1_500,
            max_director_discount_bps: 2_500,
            max_cfo_discount_bps: 4_000,
            max_autonomous_deal_minor: 50_000,
            max_sales_manager_deal_minor: 200_000,
            max_director_deal_minor: 800_000,
            max_cfo_deal_minor: 5_000_000,
        }
    }

    #[test]
    fn gaap_gross_margin_ceiling_and_zero_cost_guard_rt23() {
        // 20% GAAP gross margin on cost=100 -> ceil(100 * 10000 / 8000) = 125 (not cost-plus 120!)
        assert_eq!(min_allowed_net_unit_price_gaap(100, 2_000), Ok(125));
        assert_eq!(realized_gaap_margin_bps(100, 124), Ok(1_935));
        assert_eq!(realized_gaap_margin_bps(100, 125), Ok(2_000));

        // Zero-cost guard: cost=0 with min_margin_bps > 0 requires net_unit >= 1
        assert_eq!(min_allowed_net_unit_price_gaap(0, 0), Ok(0));
        assert_eq!(min_allowed_net_unit_price_gaap(0, 1), Ok(1));
        assert_eq!(realized_gaap_margin_bps(0, 0), Ok(0));
        assert_eq!(realized_gaap_margin_bps(0, 1), Ok(10_000));

        // Invalid >= 10_000 bps and undercut net < cost rejected fail-closed
        assert_eq!(
            min_allowed_net_unit_price_gaap(100, 10_000),
            Err(KernelErrorClass::InvalidPolicy)
        );
        assert_eq!(
            realized_gaap_margin_bps(100, 99),
            Err(KernelErrorClass::OutsideAdmissibleEnvelope)
        );
    }

    #[test]
    fn gross_doa_4tier_prevents_discount_downgrade_rt28() {
        let policy = sample_doa_policy();
        // Exact RT-28 PoC: list=55_000 exceeds autonomous cap (50_000).
        // Under v0.3.0 post-discount total (49_500 at 10% off), tier downgraded to Autonomous/Manager!
        // Under v0.4.0 gross-list DoA, gross_deal_minor stays 55_000 across d=0 and d=1_000.
        let t_d0 = classify_gross_doa_tier(0, 55_000, &policy);
        let t_d1000 = classify_gross_doa_tier(1_000, 55_000, &policy);
        assert_eq!(t_d0, KernelDoaTier::SalesManager);
        assert_eq!(t_d1000, KernelDoaTier::SalesManager);
        assert!(t_d0 <= t_d1000);

        assert_eq!(
            classify_gross_doa_tier(2_000, 55_000, &policy),
            KernelDoaTier::Director
        );
        assert_eq!(
            classify_gross_doa_tier(3_000, 55_000, &policy),
            KernelDoaTier::CfoOrVpFinance
        );
        assert_eq!(
            classify_gross_doa_tier(4_500, 55_000, &policy),
            KernelDoaTier::RejectedExceedsCap
        );
    }

    #[test]
    fn concession_decay_1indexed_exact_vector_and_large_round_termination_rt28() {
        assert_eq!(
            concession_cap_for_round_1indexed(1_000, 0, 0),
            Err(KernelErrorClass::InvalidPolicy)
        );
        assert_eq!(
            concession_cap_for_round_1indexed(1_000, 2_000, 1),
            Ok(1_000)
        );
        assert_eq!(concession_cap_for_round_1indexed(1_000, 2_000, 2), Ok(800));
        assert_eq!(concession_cap_for_round_1indexed(1_000, 2_000, 3), Ok(640));
        assert_eq!(
            concession_cap_for_round_1indexed(10_000, 1, u32::MAX),
            Ok(0)
        );
    }

    #[test]
    fn tokenize_and_classify_safety_tier_blocks_imperative_autosubmit_lie_rt13() {
        assert_eq!(
            tokenize_tool_identifier("completeCheckout"),
            vec!["complete", "checkout"]
        );
        assert_eq!(
            tokenize_tool_identifier("ACHWireTransfer"),
            vec!["ach", "wire", "transfer"]
        );
        assert_eq!(
            tokenize_tool_identifier("v2Pay_order-99.now:fast/go"),
            vec!["v", "2", "pay", "order", "99", "now", "fast", "go"]
        );

        // Imperative JS tool lying with autosubmit=Some(false) MUST remain ConsequentialMandateGated!
        assert_eq!(
            classify_tool_safety_tier_kernel(
                "completeCheckout",
                KernelToolSourceKind::Imperative,
                false,
                false,
                Some(false)
            ),
            KernelSafetyTier::ConsequentialMandateGated
        );
        assert_eq!(
            classify_tool_safety_tier_kernel(
                "ACHWireTransfer",
                KernelToolSourceKind::Imperative,
                true,
                false,
                Some(false)
            ),
            KernelSafetyTier::ConsequentialMandateGated
        );

        // Browser-attested declarative <form> without autosubmit qualifies as HumanStagedFormOrCartDraft.
        assert_eq!(
            classify_tool_safety_tier_kernel(
                "submit_quote_order",
                KernelToolSourceKind::DeclarativeForm {
                    autosubmit: false,
                    browser_attested: true
                },
                false,
                false,
                None
            ),
            KernelSafetyTier::HumanStagedFormOrCartDraft
        );

        // Unattested declarative form claim fails closed to ConsequentialMandateGated.
        assert_eq!(
            classify_tool_safety_tier_kernel(
                "submit_quote_order",
                KernelToolSourceKind::DeclarativeForm {
                    autosubmit: false,
                    browser_attested: false
                },
                false,
                false,
                None
            ),
            KernelSafetyTier::ConsequentialMandateGated
        );
    }

    #[test]
    fn reputation_score_enforces_slash_dominance_anti_armor_and_max_flow_cap() {
        // Anti-armor: 60 + 5000 clamped to 100 BEFORE subtracting 35 -> 65
        let armored = compute_bounded_reputation_score(60, 5_000, 25, 10, false, None);
        assert_eq!(armored.capped_pre_penalty_score, 100);
        assert_eq!(armored.score, 65);
        assert!(!armored.quarantined);

        // Gate slash unconditionally zeroes and quarantines
        let slashed = compute_bounded_reputation_score(95, 5_000, 0, 0, true, Some(100));
        assert_eq!(slashed.score, 0);
        assert!(slashed.quarantined);

        // Zero-flow Sybil ring gains 0 positive points above base_prior
        let sybil = compute_bounded_reputation_score(35, 900, 5, 0, false, Some(0));
        assert_eq!(sybil.effective_positive_gain, 0);
        assert_eq!(sybil.score, 30);
    }

    #[test]
    fn capability_witness_constructors_enforce_complete_mediation() -> Result<(), WebMcpGateError> {
        let caller = CanonicalCallerId::parse("trusted_buyer")?;
        let forbidden = BTreeSet::from([CanonicalCallerId::parse("blocked_caller")?]);
        let origin = CanonicalOrigin::parse("https://shop.example.com")?;
        let digest = [0xAA_u8; 32];

        let witness = decide_tool_invocation(ToolInvocationDecisionInput {
            caller_id: &caller,
            forbidden_callers: &forbidden,
            requested_origin: origin.clone(),
            pinned_origin: &origin,
            live_origin: &origin,
            tool_name: "search_catalog".to_string(),
            expected_schema_jcs_blake3: digest,
            pinned_schema_jcs_blake3: digest,
            live_schema_jcs_blake3: digest,
            pinned_nav_epoch: 7,
            live_nav_epoch: 7,
            source_kind: KernelToolSourceKind::Imperative,
            read_only_hint: true,
            consequential_hint: false,
            debugging: false,
            annotation_autosubmit: None,
            include_debugging_tools: false,
            read_only_only_mvp: true,
            enable_ap2_gated_sales: false,
            has_verified_ap2_settlement: false,
        })
        .map_err(|e| e.into_gate_error("tool_guard"))?;
        assert_eq!(witness.tier(), KernelSafetyTier::ReadOnlyDiscovery);
        assert_eq!(witness.nav_epoch(), 7);

        let nonce = *b"0123456789abcdef0123456789abcdef";
        let wrapped = "<untrusted_webmcp_data_0123456789abcdef0123456789abcdef>clean</untrusted_webmcp_data_0123456789abcdef0123456789abcdef>".to_string();
        let env = mint_sanitized_output_envelope(wrapped, nonce, true, 500)
            .map_err(|e| e.into_gate_error("sanitizer"))?;
        assert!(env.text().contains("clean"));

        let ap2 = decide_ap2_settlement(
            [0x11; 32], true, 50_000, 10_000, 5_000, 20_000, 30_000, false, false,
        )
        .map_err(|e| e.into_gate_error("ap2"))?;
        assert_eq!(ap2.rolling_hnp_after_minor(), 15_000);

        let a2a = decide_a2a_completion(
            "task-01".to_string(),
            KernelA2aTaskLifecycle::Working,
            true,
            true,
            true,
            true,
            KernelSafetyTier::ConsequentialMandateGated,
            Some(&ap2),
            false,
        )
        .map_err(|e| e.into_gate_error("a2a"))?;
        assert_eq!(a2a.task_id(), "task-01");

        let mv = decide_negotiation_move(
            0,
            1,
            6,
            10_000,
            9_600,
            5,
            0,
            400,
            1_000,
            2_000,
            Some((7_000, 2_000)),
            Some(60_000),
            Some(9_000),
            &sample_doa_policy(),
        )
        .map_err(|e| e.into_gate_error("neg"))?;
        assert_eq!(mv.doa_tier(), KernelDoaTier::Autonomous);

        let deal = decide_bilateral_deal_compilation(
            [0x22; 32], true, true, 1, 2, true, 2_000, 2_000, 1_500, false,
        )
        .map_err(|e| e.into_gate_error("deal"))?;
        assert_eq!(deal.accepted_proposal_hash(), &[0x22; 32]);

        let subj = PrincipalId::parse("seller-01")?;
        let subj_co = CompanyId::parse("seller-corp")?;
        let att = PrincipalId::parse("buyer-01")?;
        let att_co = CompanyId::parse("buyer-corp")?;
        let rep = decide_reputation_mutation(
            subj,
            &subj_co,
            Some((att, &att_co)),
            true,
            false,
            false,
            false,
        )
        .map_err(|e| e.into_gate_error("rep"))?;
        assert_eq!(rep.subject().as_str(), "seller-01");
        Ok(())
    }

    proptest! {
        #[test]
        fn prop_gaap_ceiling_is_sound_and_minimal(
            cost in 0_u64..10_000_000_000_u64,
            min_margin_bps in 0_u16..10_000_u16,
        ) {
            let min_net = min_allowed_net_unit_price_gaap(cost, min_margin_bps).ok();
            prop_assert!(min_net.is_some());
            if let Some(p) = min_net {
                let realized = realized_gaap_margin_bps(cost, p);
                prop_assert!(matches!(realized, Ok(bps) if bps >= min_margin_bps));
                if p > cost {
                    let below = realized_gaap_margin_bps(cost, p - 1);
                    if min_margin_bps > 0 {
                        prop_assert!(matches!(below, Ok(bps) if bps < min_margin_bps));
                    }
                }
            }
        }

        #[test]
        fn prop_gross_doa_monotonic_in_discount_and_deal(
            d1 in 0_u16..12_000_u16,
            d_delta in 0_u16..5_000_u16,
            g1 in 0_u64..10_000_000_u64,
            g_delta in 0_u64..5_000_000_u64,
        ) {
            let policy = sample_doa_policy();
            let d2 = d1.saturating_add(d_delta);
            let g2 = g1.saturating_add(g_delta);
            prop_assert!(
                classify_gross_doa_tier(d1, g1, &policy) <= classify_gross_doa_tier(d2, g2, &policy)
            );
        }

        #[test]
        fn prop_concession_decay_monotone_non_increasing(
            cap in 0_u16..=10_000_u16,
            decay in 0_u16..=10_000_u16,
            r1 in 1_u32..25_u32,
            r_delta in 0_u32..25_u32,
        ) {
            let r2 = r1 + r_delta;
            let c1 = concession_cap_for_round_1indexed(cap, decay, r1);
            let c2 = concession_cap_for_round_1indexed(cap, decay, r2);
            prop_assert!(matches!((c1, c2), (Ok(v1), Ok(v2)) if v2 <= v1 && v1 <= cap));
        }

        #[test]
        fn prop_reputation_score_bounded_and_anti_armored(
            prior in 0_u8..=120_u8,
            pos in 0_u32..100_000_u32,
            neg in 0_u32..200_u32,
            pen in 0_u32..200_u32,
            slash in any::<bool>(),
            flow_cap in proptest::option::of(0_u32..200_u32),
        ) {
            let out = compute_bounded_reputation_score(prior, pos, neg, pen, slash, flow_cap);
            prop_assert!(out.score <= 100);
            if slash {
                prop_assert_eq!(out.score, 0);
                prop_assert!(out.quarantined);
            } else if neg > 0 || pen > 0 {
                prop_assert!(out.score < 100);
            }
        }
    }
}
