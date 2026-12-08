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
