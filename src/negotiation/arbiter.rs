use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::a2a::{A2aArtifact, A2aPart, EXT_AP2_A2A_V1, EXT_UCP_AP2_MANDATE, TaskState};
use crate::attestation::{Ed25519Identity, JwsArtifactTyp, verify_detached_jws_with_typ_and_kid};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::sales::{CartMandate, NegotiatedCommercialTerms, SalesLineItem, VCT_CART_MANDATE_V1};
use crate::types::{BoundedLruMap, CanonicalHex64, CanonicalOrigin, CurrencySpec, PrincipalId};
use crate::unicode_guard::{is_disallowed_control_char, is_invisible_or_bidi_char};
use crate::verified_kernel::capabilities::{CompiledBilateralDeal, ValidatedNegotiationMove};
use crate::verified_kernel::{
    KernelDoaTier, compute_calibrated_cart_totals, decide_bilateral_deal_compilation,
    decide_negotiation_move,
};

use super::*;

// ============================================================================
// 3. Hash-Chained Ed25519 NegotiationProposal, Arbiter & Atomic CartMandate Compiler
// ============================================================================

/// Negotiation state-transition action carried by a [`NegotiationProposal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegotiationAction {
    Offer,
    CounterOffer,
    Accept,
    RejectWalkaway,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedNegotiationProposalClaims<'a> {
    negotiation_id: &'a str,
    proposal_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_proposal_hash: Option<&'a str>,
    round: u32,
    proposer_agent_id: &'a str,
    proposer_role: NegotiationRole,
    action: NegotiationAction,
    parameters: &'a NegotiationParameterVector,
    sanitized_rationale: &'a str,
    expires_at_unix: u64,
    governance_policy_hash: &'a str,
    signer_kid: &'a str,
}

/// Cryptographically hash-chained, Ed25519 detached-JWS attested commercial negotiation proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NegotiationProposal {
    #[serde(alias = "negotiation_id")]
    pub negotiation_id: String,
    #[serde(alias = "proposal_id")]
    pub proposal_id: String,
    #[serde(
        default,
        alias = "parent_proposal_hash",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_proposal_hash: Option<String>,
    pub round: u32,
    #[serde(alias = "proposer_agent_id")]
    pub proposer_agent_id: String,
    #[serde(alias = "proposer_role")]
    pub proposer_role: NegotiationRole,
    pub action: NegotiationAction,
    pub parameters: NegotiationParameterVector,
    #[serde(alias = "sanitized_rationale")]
    pub sanitized_rationale: String,
    #[serde(alias = "expires_at_unix")]
    pub expires_at_unix: u64,
    #[serde(alias = "governance_policy_hash")]
    pub governance_policy_hash: String,
    #[serde(default, alias = "signer_kid")]
    pub signer_kid: String,
    #[serde(default, alias = "detached_jws")]
    pub detached_jws: String,
}

impl NegotiationProposal {
    pub(super) fn unsigned_claims(&self) -> UnsignedNegotiationProposalClaims<'_> {
        UnsignedNegotiationProposalClaims {
            negotiation_id: &self.negotiation_id,
            proposal_id: &self.proposal_id,
            parent_proposal_hash: self.parent_proposal_hash.as_deref(),
            round: self.round,
            proposer_agent_id: &self.proposer_agent_id,
            proposer_role: self.proposer_role,
            action: self.action,
            parameters: &self.parameters,
            sanitized_rationale: &self.sanitized_rationale,
            expires_at_unix: self.expires_at_unix,
            governance_policy_hash: &self.governance_policy_hash,
            signer_kid: &self.signer_kid,
        }
    }

    fn validate_envelope_identifiers(&self) -> Result<(), WebMcpGateError> {
        validate_negotiation_field_hygiene_bounded(
            "proposal.negotiation_id",
            &self.negotiation_id,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        validate_negotiation_field_hygiene_bounded(
            "proposal.proposal_id",
            &self.proposal_id,
            MAX_NEGOTIATION_PROPOSAL_ID_BYTES,
        )?;
        let _ = validate_negotiation_principal_id(
            "proposal.proposer_agent_id",
            &self.proposer_agent_id,
        )?;
        for ch in self.sanitized_rationale.chars() {
            if is_disallowed_control_char(ch) || is_invisible_or_bidi_char(ch) {
                return Err(WebMcpGateError::InvisibleUnicodeDetected {
                    field: "proposal.sanitized_rationale".to_string(),
                    codepoint: ch as u32,
                });
            }
        }
        if contains_html_comment_delimiter(&self.sanitized_rationale) {
            return Err(WebMcpGateError::ToolPoisoningDetected {
                field: "proposal.sanitized_rationale".to_string(),
                pattern: "html_comment_delimiter".to_string(),
            });
        }
        if self.sanitized_rationale.len() > MAX_NEGOTIATION_RATIONALE_BYTES
            || self.sanitized_rationale.chars().count() > MAX_NEGOTIATION_RATIONALE_CHARS
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "proposal.sanitized_rationale exceeds maximum rationale budget ({MAX_NEGOTIATION_RATIONALE_CHARS})"
                ),
            });
        }
        Ok(())
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over RFC 8785 JCS unsigned claims.
    pub fn compute_proposal_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Verifies identifier hygiene, checked arithmetic, binds `signer_kid`, signs detached Ed25519
    /// JWS with explicit [`JwsArtifactTyp::A2aNegotiationProposal`] over JCS claims, and returns
    /// `proposal_hash_sha256`.
    pub fn sign_with(&mut self, signer: &Ed25519Identity) -> Result<String, WebMcpGateError> {
        self.validate_envelope_identifiers()?;
        self.parameters.verify_checked_math()?;
        self.signer_kid = signer.kid().to_string();
        let (jws, hash) = signer.sign_detached_jws_typed_and_hash(
            &self.unsigned_claims(),
            JwsArtifactTyp::A2aNegotiationProposal,
        )?;
        self.detached_jws = jws;
        Ok(hash)
    }

    /// Verifies required identifiers, control-char/HTML-comment absence, checked integer math,
    /// Ed25519 detached JWS with [`JwsArtifactTyp::A2aNegotiationProposal`] against `expected_vk`,
    /// and `kid` equality, returning `proposal_hash_sha256`.
    pub fn verify_signature(&self, expected_vk: &[u8; 32]) -> Result<String, WebMcpGateError> {
        if self.negotiation_id.trim().is_empty()
            || self.proposal_id.trim().is_empty()
            || self.proposer_agent_id.trim().is_empty()
            || self.governance_policy_hash.len() != 64
            || self.signer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::AttestationError(
                "NegotiationProposal missing required identifiers, 64-hex governance_policy_hash, or signer_kid"
                    .to_string(),
            ));
        }
        self.validate_envelope_identifiers().map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "NegotiationProposal identifier hygiene violation: {e}"
            ))
        })?;
        let _ = CanonicalHex64::parse(&self.governance_policy_hash)?;
        self.parameters.verify_checked_math()?;
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_vk,
            JwsArtifactTyp::A2aNegotiationProposal,
            &self.signer_kid,
        )?;
        self.compute_proposal_hash_sha256()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedDoaHitlApprovalTicketClaims<'a> {
    ticket_id: &'a str,
    negotiation_id: &'a str,
    round: u32,
    proposal_hash_sha256: &'a str,
    governance_policy_hash: &'a str,
    approved_doa_tier: DoaApprovalTier,
    issued_at_unix: u64,
    expires_at_unix: u64,
    approver_kid: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EscalatedNegotiationMoveHashPayload<'a> {
    negotiation_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_proposal_hash: Option<&'a str>,
    round: u32,
    proposer_agent_id: &'a str,
    proposer_role: NegotiationRole,
    action: NegotiationAction,
    parameters: &'a NegotiationParameterVector,
    governance_policy_hash: &'a str,
}

/// Cryptographically signed Human-In-The-Loop Delegation of Authority (DoA) approval ticket
/// ([`JwsArtifactTyp::A2aDoaHitlTicket`], JOSE `typ = "a2a-doa-hitl-ticket+jws"`) binding a
/// specific escalated negotiation move (`negotiation_id`, `round`, `proposal_hash_sha256`,
/// `governance_policy_hash`, `approved_doa_tier`, `approver_kid`, `expires_at_unix`) so an
/// advisor cannot bypass [`NegotiationDecision::EscalateToHitl`] without human signing or replay
/// an approval across altered parameters or sessions (`RT-41`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoaHitlApprovalTicket {
    #[serde(alias = "ticket_id")]
    pub ticket_id: String,
    #[serde(alias = "negotiation_id")]
    pub negotiation_id: String,
    pub round: u32,
    #[serde(alias = "proposal_hash_sha256")]
    pub proposal_hash_sha256: String,
    #[serde(alias = "governance_policy_hash")]
    pub governance_policy_hash: String,
    #[serde(alias = "approved_doa_tier")]
    pub approved_doa_tier: DoaApprovalTier,
    #[serde(alias = "issued_at_unix")]
    pub issued_at_unix: u64,
    #[serde(alias = "expires_at_unix")]
    pub expires_at_unix: u64,
    #[serde(default, alias = "approver_kid")]
    pub approver_kid: String,
    #[serde(default, alias = "detached_jws")]
    pub detached_jws: String,
}

impl DoaHitlApprovalTicket {
    pub(super) fn unsigned_claims(&self) -> UnsignedDoaHitlApprovalTicketClaims<'_> {
        UnsignedDoaHitlApprovalTicketClaims {
            ticket_id: &self.ticket_id,
            negotiation_id: &self.negotiation_id,
            round: self.round,
            proposal_hash_sha256: &self.proposal_hash_sha256,
            governance_policy_hash: &self.governance_policy_hash,
            approved_doa_tier: self.approved_doa_tier,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            approver_kid: &self.approver_kid,
        }
    }

    fn validate_envelope_fields(&self) -> Result<(), WebMcpGateError> {
        validate_negotiation_field_hygiene_bounded(
            "doa_ticket.ticket_id",
            &self.ticket_id,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        validate_negotiation_field_hygiene_bounded(
            "doa_ticket.negotiation_id",
            &self.negotiation_id,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        if self.round == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "DoaHitlApprovalTicket round must be >= 1".to_string(),
            });
        }
        if !self.approved_doa_tier.requires_hitl() {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason:
                    "DoaHitlApprovalTicket approved_doa_tier must be an elevated HITL tier (SalesManager, Director, or CfoOrVpFinance)"
                        .to_string(),
            });
        }
        let _ = CanonicalHex64::parse(&self.proposal_hash_sha256)?;
        let _ = CanonicalHex64::parse(&self.governance_policy_hash)?;
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "DoaHitlApprovalTicket expires_at_unix must exceed issued_at_unix"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Binds `approver.kid()` and signs detached Ed25519 JWS with [`JwsArtifactTyp::A2aDoaHitlTicket`].
    pub fn sign_with(&mut self, approver: &Ed25519Identity) -> Result<(), WebMcpGateError> {
        self.validate_envelope_fields()?;
        validate_negotiation_field_hygiene_bounded(
            "doa_ticket.approver_kid",
            approver.kid(),
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        self.approver_kid = approver.kid().to_string();
        self.detached_jws = approver
            .sign_detached_jws_typed(&self.unsigned_claims(), JwsArtifactTyp::A2aDoaHitlTicket)?;
        Ok(())
    }

    /// Constructs and cryptographically seals a [`DoaHitlApprovalTicket`] with `approver` (`RT-41`).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_and_sign(
        ticket_id: impl Into<String>,
        negotiation_id: impl Into<String>,
        round: u32,
        proposal_hash_sha256: impl Into<String>,
        governance_policy_hash: impl Into<String>,
        approved_doa_tier: DoaApprovalTier,
        issued_at_unix: u64,
        expires_at_unix: u64,
        approver: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let mut ticket = Self {
            ticket_id: ticket_id.into(),
            negotiation_id: negotiation_id.into(),
            round,
            proposal_hash_sha256: proposal_hash_sha256.into(),
            governance_policy_hash: governance_policy_hash.into(),
            approved_doa_tier,
            issued_at_unix,
            expires_at_unix,
            approver_kid: String::new(),
            detached_jws: String::new(),
        };
        ticket.sign_with(approver)?;
        Ok(ticket)
    }

    /// Verifies ticket field hygiene, non-expiration against `now_unix`, detached Ed25519 JWS
    /// signature with explicit [`JwsArtifactTyp::A2aDoaHitlTicket`], and JOSE `kid` binding (`RT-41`).
    pub fn verify_signature(
        &self,
        expected_approver_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.validate_envelope_fields()?;
        validate_negotiation_field_hygiene_bounded(
            "doa_ticket.approver_kid",
            &self.approver_kid,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        if now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::AttestationError(
                "DoaHitlApprovalTicket is expired".to_string(),
            ));
        }
        if self.issued_at_unix > now_unix.saturating_add(60) {
            return Err(WebMcpGateError::AttestationError(
                "DoaHitlApprovalTicket issued_at_unix lies in the future".to_string(),
            ));
        }
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_approver_vk,
            JwsArtifactTyp::A2aDoaHitlTicket,
            &self.approver_kid,
        )?;
        Ok(())
    }
}

/// Absorbing session lifecycle automaton preventing post-`Accepted` or post-`WalkedAway` state
/// mutations (`RT-25`, `RT-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycle {
    #[default]
    Active,
    Accepted,
    WalkedAway,
}

impl SessionLifecycle {
    /// Returns `true` iff this session has reached an absorbing terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Active)
    }
}

/// Deterministic session cursor tracking absorbing [`SessionLifecycle`], round count, strict
/// `Buyer <-> Seller` turn alternation, per-round System-1 retry lockout counter, pinned
/// SKU/currency contract, hash-chain head, and prior offers (`RT-03`, `RT-07`, `RT-25`, `RT-26`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NegotiationSession {
    #[serde(alias = "negotiation_id")]
    pub negotiation_id: String,
    #[serde(alias = "agent_id")]
    pub agent_id: String,
    #[serde(alias = "current_round")]
    pub current_round: u32,
    #[serde(default)]
    pub lifecycle: SessionLifecycle,
    #[serde(
        default,
        alias = "last_turn_role",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_turn_role: Option<NegotiationRole>,
    #[serde(default, alias = "round_retry_count")]
    pub round_retry_count: u8,
    #[serde(default, alias = "total_rejected_retries")]
    pub total_rejected_retries: u8,
    #[serde(default, alias = "pinned_sku", skip_serializing_if = "Option::is_none")]
    pub pinned_sku: Option<String>,
    #[serde(
        default,
        alias = "pinned_currency",
        skip_serializing_if = "Option::is_none"
    )]
    pub pinned_currency: Option<CurrencySpec>,
    #[serde(
        default,
        alias = "last_proposal_hash",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_proposal_hash: Option<String>,
    #[serde(
        default,
        alias = "last_self_parameters",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_self_parameters: Option<NegotiationParameterVector>,
    #[serde(
        default,
        alias = "last_counterparty_proposal",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_counterparty_proposal: Option<NegotiationProposal>,
    #[serde(
        default,
        alias = "seen_self_param_hashes",
        skip_serializing_if = "BTreeSet::is_empty"
    )]
    pub seen_self_param_hashes: BTreeSet<String>,
    #[serde(
        default,
        alias = "seen_counterparty_param_hashes",
        skip_serializing_if = "BTreeSet::is_empty"
    )]
    pub seen_counterparty_param_hashes: BTreeSet<String>,
    #[serde(
        default,
        alias = "spent_doa_ticket_ids",
        skip_serializing_if = "BTreeSet::is_empty"
    )]
    pub spent_doa_ticket_ids: BTreeSet<String>,
    #[serde(alias = "proposal_ttl_secs")]
    pub proposal_ttl_secs: u64,
}

impl NegotiationSession {
    /// Creates a fresh [`SessionLifecycle::Active`] negotiation session at round `0`.
    #[must_use]
    pub fn new(
        negotiation_id: impl Into<String>,
        agent_id: impl Into<String>,
        proposal_ttl_secs: u64,
    ) -> Self {
        Self {
            negotiation_id: negotiation_id.into(),
            agent_id: agent_id.into(),
            current_round: 0,
            lifecycle: SessionLifecycle::Active,
            last_turn_role: None,
            round_retry_count: 0,
            total_rejected_retries: 0,
            pinned_sku: None,
            pinned_currency: None,
            last_proposal_hash: None,
            last_self_parameters: None,
            last_counterparty_proposal: None,
            seen_self_param_hashes: BTreeSet::new(),
            seen_counterparty_param_hashes: BTreeSet::new(),
            spent_doa_ticket_ids: BTreeSet::new(),
            proposal_ttl_secs,
        }
    }

    /// Pins this session irreversibly to `sku` and `currency_spec` (`RT-07`).
    #[must_use]
    pub fn with_pinned_contract(
        mut self,
        sku: impl Into<String>,
        currency_spec: CurrencySpec,
    ) -> Self {
        self.pinned_sku = Some(sku.into());
        self.pinned_currency = Some(currency_spec);
        self
    }

    /// Checks whether an inbound counterparty `Offer` / `CounterOffer` repeats or oscillates back
    /// to a previously submitted parameter vector in `seen_counterparty_param_hashes`, emitting
    /// [`WebMcpGateError::NegotiationDeadlock`] (`RT-41`).
    pub fn check_counterparty_deadlock(
        &self,
        proposal: &NegotiationProposal,
    ) -> Result<(), WebMcpGateError> {
        if !matches!(
            proposal.action,
            NegotiationAction::Offer | NegotiationAction::CounterOffer
        ) {
            return Ok(());
        }
        let param_hash = jcs_sha256_hex(&proposal.parameters)?;
        if self.seen_counterparty_param_hashes.contains(&param_hash) {
            return Err(WebMcpGateError::NegotiationDeadlock {
                negotiation_id: self.negotiation_id.clone(),
                round: proposal.round,
                reason: "counterparty repeated or oscillated a previously submitted commercial parameter vector (RT-41)"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Appends a verified proposal onto the session hash chain, enforcing:
    /// - [`SessionLifecycle::Active`] (no mutations after `Accepted` or `WalkedAway`, `RT-25`),
    /// - Identifier control-char & HTML-comment hygiene (`RT-22`, `RT-35`),
    /// - Exact `proposal.round == self.current_round.checked_add(1)` progression (blocking replays
    ///   and round-jump DoS, `RT-25`),
    /// - Strict `Buyer <-> Seller` role alternation and non-unilateral `Accept` (`RT-25`),
    /// - `parent_proposal_hash` continuity and pinned SKU + `CurrencySpec` parity (`RT-07`).
    pub fn record_proposal(
        &mut self,
        proposal: &NegotiationProposal,
        is_self: bool,
    ) -> Result<String, WebMcpGateError> {
        if self.lifecycle.is_terminal() {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason:
                    "session is in terminal lifecycle state and rejects further mutations (RT-25)"
                        .to_string(),
            });
        }
        validate_negotiation_field_hygiene_bounded(
            "session.negotiation_id",
            &self.negotiation_id,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        let _ = validate_negotiation_principal_id("session.agent_id", &self.agent_id)?;
        proposal.validate_envelope_identifiers()?;
        proposal.parameters.verify_checked_math()?;

        if proposal.negotiation_id != self.negotiation_id {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "proposal negotiation_id mismatch against session".to_string(),
            });
        }
        if proposal.parent_proposal_hash != self.last_proposal_hash {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "proposal parent_proposal_hash does not match session chain head"
                    .to_string(),
            });
        }

        let expected_round = self.current_round.checked_add(1).ok_or_else(|| {
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "negotiation round counter overflow".to_string(),
            }
        })?;
        if proposal.round != expected_round {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "invalid negotiation round sequence: expected current_round + 1 (RT-25)"
                    .to_string(),
            });
        }

        if let Some(prev_role) = self.last_turn_role
            && prev_role == proposal.proposer_role
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "strict Buyer/Seller turn alternation violated (RT-25)".to_string(),
            });
        }

        if proposal.action == NegotiationAction::Accept {
            if self.current_round == 0 || self.last_proposal_hash.is_none() {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "unilateral round-1 Accept without parent offer rejected (RT-25)"
                        .to_string(),
                });
            }
            if is_self {
                let Some(ref cp) = self.last_counterparty_proposal else {
                    return Err(WebMcpGateError::NegotiationPolicyViolation {
                        reason: "Accept requires prior counterparty proposal in session (RT-25)"
                            .to_string(),
                    });
                };
                if !matches!(
                    cp.action,
                    NegotiationAction::Offer | NegotiationAction::CounterOffer
                ) || cp.parameters != proposal.parameters
                {
                    return Err(WebMcpGateError::NegotiationPolicyViolation {
                        reason: "Accept must match latest counterparty Offer/CounterOffer parameters (RT-25)"
                            .to_string(),
                    });
                }
            }
        }

        let prop_currency = validate_currency_code(&proposal.parameters.currency)?;
        match self.pinned_currency {
            Some(expected_curr) if expected_curr != prop_currency => {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "session currency arbitrage blocked (RT-07)".to_string(),
                });
            }
            None => {
                self.pinned_currency = Some(prop_currency);
            }
            Some(_) => {}
        }

        match self.pinned_sku.as_deref() {
            Some(expected_sku) if expected_sku != proposal.parameters.sku => {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "session SKU swap blocked (RT-07)".to_string(),
                });
            }
            None => {
                self.pinned_sku = Some(proposal.parameters.sku.clone());
            }
            Some(_) => {}
        }

        let hash = proposal.compute_proposal_hash_sha256()?;
        let param_hash = jcs_sha256_hex(&proposal.parameters)?;
        if matches!(
            proposal.action,
            NegotiationAction::Offer | NegotiationAction::CounterOffer
        ) {
            if is_self {
                if !self.seen_self_param_hashes.contains(&param_hash)
                    && self.seen_self_param_hashes.len() >= MAX_SESSION_SEEN_PARAM_HASHES
                {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: "NegotiationSession::seen_self_param_hashes".to_string(),
                        limit: MAX_SESSION_SEEN_PARAM_HASHES,
                    });
                }
                self.seen_self_param_hashes.insert(param_hash);
            } else {
                if !self.seen_counterparty_param_hashes.contains(&param_hash)
                    && self.seen_counterparty_param_hashes.len() >= MAX_SESSION_SEEN_PARAM_HASHES
                {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: "NegotiationSession::seen_counterparty_param_hashes".to_string(),
                        limit: MAX_SESSION_SEEN_PARAM_HASHES,
                    });
                }
                self.seen_counterparty_param_hashes.insert(param_hash);
            }
        }
        self.current_round = expected_round;
        self.last_turn_role = Some(proposal.proposer_role);
        self.round_retry_count = 0;
        self.last_proposal_hash = Some(hash.clone());
        if is_self {
            self.last_self_parameters = Some(proposal.parameters.clone());
        } else {
            self.last_counterparty_proposal = Some(proposal.clone());
        }
        match proposal.action {
            NegotiationAction::Accept => {
                self.lifecycle = SessionLifecycle::Accepted;
            }
            NegotiationAction::RejectWalkaway => {
                self.lifecycle = SessionLifecycle::WalkedAway;
            }
            NegotiationAction::Offer | NegotiationAction::CounterOffer => {}
        }
        Ok(hash)
    }
}

/// Output decision emitted by [`NegotiationArbiter::validate_and_sign_advisor_move`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)]
pub enum NegotiationDecision {
    /// Advisor move satisfied all BATNA, concession-decay, DLP, and autonomous governance rules
    /// and has been hash-chained and Ed25519 signed.
    SignedProposal(NegotiationProposal),
    /// Move satisfied hard margin/Give-Get rules but requires human DoA approval
    /// (`TaskState::InputRequired`) before signing and sending on the wire.
    EscalateToHitl {
        task_state: TaskState,
        required_role: DoaApprovalTier,
        reason: String,
        challenge_artifact: A2aArtifact,
    },
    /// Negotiation cleanly terminated at BATNA boundary, retry lockout, or round cap (`max_rounds`).
    WalkawayBatna {
        negotiation_id: String,
        round: u32,
        reason: String,
    },
}

fn derive_default_concession_jitter_key(
    policy_id: &str,
    role: NegotiationRole,
    confidential_markers: &[String],
) -> [u8; 32] {
    // Intentionally excludes `buyer_max_total_minor`, `seller_min_unit_price_minor`, and
    // `unit_cost_basis_minor` so step jitter is 100% statistically independent (0 bits mutual
    // information) of private reservation thresholds while remaining unpredictable to external
    // counterparties (`SOTA-08`).
    let mut hasher = blake3::Hasher::new_derive_key("webmcp-gate.sota08.concession-jitter-key.v1");
    hasher.update(policy_id.as_bytes());
    hasher.update(&[match role {
        NegotiationRole::Buyer => 0x01,
        NegotiationRole::Seller => 0x02,
    }]);
    for marker in confidential_markers {
        hasher.update(&(marker.len() as u64).to_le_bytes());
        hasher.update(marker.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn quantize_seller_discount_in_bounds(target: u16, min_allowed: u16, max_allowed: u16) -> u16 {
    let clamped = target.clamp(min_allowed, max_allowed);
    if min_allowed == max_allowed {
        return min_allowed;
    }
    let tick = CONCESSION_TICK_QUANTIZATION_BPS;
    let q_down = (clamped / tick) * tick;
    let q_up = clamped.div_ceil(tick).saturating_mul(tick);
    if q_down > min_allowed && q_down <= max_allowed {
        q_down
    } else if q_up >= min_allowed && q_up <= max_allowed {
        q_up
    } else if q_down >= min_allowed && q_down <= max_allowed {
        q_down
    } else {
        clamped
    }
}

fn quantize_buyer_discount_in_bounds(target: u16, min_allowed: u16, max_allowed: u16) -> u16 {
    let clamped = target.clamp(min_allowed, max_allowed);
    if min_allowed == max_allowed {
        return min_allowed;
    }
    let tick = CONCESSION_TICK_QUANTIZATION_BPS;
    let q_down = (clamped / tick) * tick;
    let q_up = clamped.div_ceil(tick).saturating_mul(tick);
    if q_down >= min_allowed && q_down < max_allowed {
        q_down
    } else if q_up >= min_allowed && q_up <= max_allowed {
        q_up
    } else if q_down >= min_allowed && q_down <= max_allowed {
        q_down
    } else {
        clamped
    }
}

/// Deterministic System-2 Rust Negotiation Arbiter enforcing zero-knowledge BATNA boundaries,
/// true GAAP gross-margin floors, gross-list DoA monotonicity, conjunctive Give-Get reciprocity,
/// concession decay, `SOTA-08` quantized keyed-BLAKE3 step jitter, outbound DLP, mandatory
/// fallible inbound OWASP ASI07 classification, and hash-chained Ed25519 signing.
#[derive(Clone)]
pub struct NegotiationArbiter {
    batna: BatnaEnvelope,
    governance_policy: SalesGovernancePolicy,
    utility_model: MultiAttributeUtilityModel,
    anchor_low_minor: u64,
    anchor_high_minor: u64,
    classifier: Arc<dyn SemanticRiskClassifier>,
    policy_give_get_rules: Vec<GiveGetPolicyRule>,
    max_seller_warranty_months: Option<u16>,
    jitter_key: [u8; 32],
}

impl PartialEq for NegotiationArbiter {
    fn eq(&self, other: &Self) -> bool {
        self.batna == other.batna
            && self.governance_policy == other.governance_policy
            && self.utility_model == other.utility_model
            && self.anchor_low_minor == other.anchor_low_minor
            && self.anchor_high_minor == other.anchor_high_minor
            && self.policy_give_get_rules == other.policy_give_get_rules
            && self.max_seller_warranty_months == other.max_seller_warranty_months
            && self.jitter_key == other.jitter_key
    }
}

impl Eq for NegotiationArbiter {}

impl fmt::Debug for NegotiationArbiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NegotiationArbiter")
            .field("batna", &self.batna)
            .field("governance_policy_id", &self.governance_policy.policy_id)
            .field("utility_model", &self.utility_model)
            .field("anchor_low_minor", &self.anchor_low_minor)
            .field("anchor_high_minor", &self.anchor_high_minor)
            .field("jitter_key", &"[REDACTED]")
            .finish()
    }
}

impl NegotiationArbiter {
    /// Constructs a validated [`NegotiationArbiter`] from a private [`BatnaEnvelope`],
    /// [`SalesGovernancePolicy`], [`MultiAttributeUtilityModel`], and unit-price utility anchors.
    pub fn new(
        batna: BatnaEnvelope,
        governance_policy: SalesGovernancePolicy,
        utility_model: MultiAttributeUtilityModel,
        anchor_low_minor: u64,
        anchor_high_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        batna.validate()?;
        governance_policy.validate()?;
        utility_model.validate()?;
        if batna.currency_spec != governance_policy.currency_spec {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "BatnaEnvelope currency_spec '{}' ({} decimals) != SalesGovernancePolicy currency_spec '{}' ({} decimals)",
                    batna.currency_spec.code,
                    batna.currency_spec.minor_decimals,
                    governance_policy.currency_spec.code,
                    governance_policy.currency_spec.minor_decimals
                ),
            });
        }
        if let Some(ref sku) = batna.pinned_sku
            && !governance_policy.allowed_skus.is_empty()
            && !governance_policy.allowed_skus.contains_key(sku)
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "BatnaEnvelope pinned_sku '{sku}' is not present in SalesGovernancePolicy allowed_skus"
                ),
            });
        }
        if anchor_low_minor > anchor_high_minor {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "anchor_low_minor cannot exceed anchor_high_minor".to_string(),
            });
        }
        let jitter_key = derive_default_concession_jitter_key(
            &governance_policy.policy_id,
            batna.role,
            &batna.confidential_markers,
        );
        Ok(Self {
            batna,
            governance_policy,
            utility_model,
            anchor_low_minor,
            anchor_high_minor,
            classifier: Arc::new(DeterministicHeuristicClassifier),
            policy_give_get_rules: Vec::new(),
            max_seller_warranty_months: None,
            jitter_key,
        })
    }

    /// Attaches a mandatory custom fallible [`SemanticRiskClassifier`] used across both inbound
    /// OWASP ASI07 filtering and outbound reservation-price DLP (`RT-27`).
    #[must_use]
    pub fn with_semantic_classifier(mut self, classifier: Arc<dyn SemanticRiskClassifier>) -> Self {
        self.classifier = classifier;
        self
    }

    /// Attaches extended [`GiveGetPolicyRule`]s (`AllOf` / `AnyOf` combinators + Seller-favorable
    /// `required_max_warranty_months`, `RT-24`, `RT-35`).
    pub fn with_give_get_policy_rules(
        mut self,
        rules: Vec<GiveGetPolicyRule>,
    ) -> Result<Self, WebMcpGateError> {
        if rules.len() > MAX_GIVE_GET_RULES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "NegotiationArbiter::policy_give_get_rules".to_string(),
                limit: MAX_GIVE_GET_RULES,
            });
        }
        for rule in &rules {
            rule.validate()?;
        }
        self.policy_give_get_rules = rules;
        Ok(self)
    }

    /// Enforces a hard Seller-favorable maximum warranty exposure (`params.warranty_months <= max_months`, `RT-24`).
    #[must_use]
    pub const fn with_max_warranty_months(mut self, max_months: u16) -> Self {
        self.max_seller_warranty_months = Some(max_months);
        self
    }

    /// Overrides the 32-byte keyed-BLAKE3 PRF secret used for `SOTA-08` `0..=75 bps` concession
    /// step jitter.
    #[must_use]
    pub const fn with_concession_jitter_key(mut self, jitter_key: [u8; 32]) -> Self {
        self.jitter_key = jitter_key;
        self
    }

    /// Evaluates a counterparty principal against the live [`crate::reputation::ReputationLedger`]
    /// and [`crate::reputation::ReputationTrustPolicy`], rejecting revoked (`AgentKeyRevoked`),
    /// quarantined (`SecurityQuarantineActive`), wash-flagged, or below-minimum principals fail-closed
    /// (`RT-29`, `RT-40`, `SOTA-12`).
    pub fn verify_counterparty_reputation(
        &self,
        counterparty_id: &str,
        min_required_score: u8,
        ledger: &crate::reputation::ReputationLedger,
        policy: &crate::reputation::ReputationTrustPolicy,
    ) -> Result<crate::reputation::ReputationScoreBreakdown, WebMcpGateError> {
        let pid = PrincipalId::parse(counterparty_id)?;
        ledger.ensure_not_revoked(pid.as_str())?;
        if ledger.is_principal_quarantined(&pid) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: pid.into_inner(),
                reason: "counterparty principal is quarantined in ReputationLedger".to_string(),
            });
        }
        policy.require_minimum_reputation(pid.as_str(), min_required_score, ledger)
    }

    fn evaluate_arbiter_governance(
        &self,
        params: &NegotiationParameterVector,
    ) -> Result<GovernanceEvaluation, WebMcpGateError> {
        self.governance_policy
            .evaluate_proposal_governance_with_policy_rules(
                params,
                &self.policy_give_get_rules,
                self.max_seller_warranty_months,
            )
    }

    fn compute_concession_jitter_bps(
        &self,
        session: &NegotiationSession,
        next_round: u32,
    ) -> (u16, bool) {
        let mut payload =
            Vec::with_capacity(session.negotiation_id.len() + session.agent_id.len() + 16);
        payload.extend_from_slice(&(session.negotiation_id.len() as u32).to_le_bytes());
        payload.extend_from_slice(session.negotiation_id.as_bytes());
        payload.extend_from_slice(&(session.agent_id.len() as u32).to_le_bytes());
        payload.extend_from_slice(session.agent_id.as_bytes());
        payload.extend_from_slice(&next_round.to_le_bytes());
        let prf = blake3::keyed_hash(&self.jitter_key, &payload);
        let bytes = prf.as_bytes();
        let ticks = u16::from(bytes[0] % 4); // 0, 1, 2, or 3 ticks of 25 bps -> 0..=75 bps
        let jitter_bps =
            (ticks * CONCESSION_TICK_QUANTIZATION_BPS).min(MAX_CONCESSION_STEP_JITTER_BPS);
        let positive_dir = (bytes[1] & 1) == 0;
        (jitter_bps, positive_dir)
    }

    /// Returns this arbiter's role (`Buyer` or `Seller`).
    #[must_use]
    pub const fn role(&self) -> NegotiationRole {
        self.batna.role
    }

    /// Returns the effective round cap (`min(batna.max_rounds, governance_policy.max_negotiation_rounds)`).
    #[must_use]
    pub fn effective_max_rounds(&self) -> u32 {
        self.batna
            .max_rounds
            .min(self.governance_policy.max_negotiation_rounds)
    }

    /// Returns a reference to the active [`SalesGovernancePolicy`].
    #[must_use]
    pub const fn governance_policy(&self) -> &SalesGovernancePolicy {
        &self.governance_policy
    }

    /// Returns a reference to the active [`MultiAttributeUtilityModel`].
    #[must_use]
    pub const fn utility_model(&self) -> &MultiAttributeUtilityModel {
        &self.utility_model
    }

    /// Builds a zero-knowledge [`RedactedNegotiationView`] for an LLM advisor, scanning all
    /// inbound counterparty fields (`negotiation_id`, `proposal_id`, `proposer_agent_id`, `sku`,
    /// `item_name`, `category`, and `sanitized_rationale`) via the two-pass NFKC + UTS #39 OWASP
    /// ASI07 firewall + fallible [`SemanticRiskClassifier`], spotlighting surviving rationale in
    /// `<untrusted_counterparty_rationale>`, and computing a qualitative [`GuidanceBand`] (`RT-22`, `RT-27`).
    pub fn build_redacted_advisor_view(
        &self,
        session: &NegotiationSession,
        latest_counterparty: Option<&NegotiationProposal>,
        now_unix: u64,
    ) -> Result<RedactedNegotiationView, WebMcpGateError> {
        validate_negotiation_identifier_hygiene("session.negotiation_id", &session.negotiation_id)?;
        let _ = sanitize_negotiation_text_with_classifier(
            "session.negotiation_id",
            &session.negotiation_id,
            self.classifier.as_ref(),
        )?;

        let max_rounds = self.effective_max_rounds();
        let max_rounds_remaining = max_rounds.saturating_sub(session.current_round);

        let (latest_offer, sanitized_rationale, guidance_band) =
            if let Some(cp) = latest_counterparty {
                if now_unix >= cp.expires_at_unix {
                    return Err(WebMcpGateError::NegotiationPolicyViolation {
                        reason: "counterparty proposal is expired".to_string(),
                    });
                }
                cp.validate_envelope_identifiers()?;
                let _ = sanitize_negotiation_text_with_classifier(
                    "counterparty.negotiation_id",
                    &cp.negotiation_id,
                    self.classifier.as_ref(),
                )?;
                let _ = sanitize_negotiation_text_with_classifier(
                    "counterparty.proposal_id",
                    &cp.proposal_id,
                    self.classifier.as_ref(),
                )?;
                let _ = sanitize_negotiation_text_with_classifier(
                    "counterparty.proposer_agent_id",
                    &cp.proposer_agent_id,
                    self.classifier.as_ref(),
                )?;
                cp.parameters.verify_checked_math()?;
                self.governance_policy
                    .validate_tax_corridor(&cp.parameters)?;
                let cp_currency = validate_currency_code(&cp.parameters.currency)?;
                if cp_currency != self.governance_policy.currency_spec {
                    return Err(WebMcpGateError::NegotiationPolicyViolation {
                        reason: "inbound currency arbitrage blocked (RT-07)".to_string(),
                    });
                }
                if let Some(ref pinned_sku) = self.batna.pinned_sku
                    && &cp.parameters.sku != pinned_sku
                {
                    return Err(WebMcpGateError::NegotiationPolicyViolation {
                        reason: "inbound SKU substitution blocked (RT-07)".to_string(),
                    });
                }
                if let Some(ref sess_sku) = session.pinned_sku
                    && &cp.parameters.sku != sess_sku
                {
                    return Err(WebMcpGateError::NegotiationPolicyViolation {
                        reason: "inbound session SKU substitution blocked (RT-07)".to_string(),
                    });
                }
                if !self.governance_policy.allowed_skus.is_empty()
                    && !self
                        .governance_policy
                        .allowed_skus
                        .contains_key(&cp.parameters.sku)
                {
                    return Err(WebMcpGateError::NegotiationPolicyViolation {
                        reason: "inbound SKU is not in SalesGovernancePolicy allowed_skus (RT-07)"
                            .to_string(),
                    });
                }
                let clean_sku = sanitize_negotiation_text_with_classifier(
                    "counterparty.sku",
                    &cp.parameters.sku,
                    self.classifier.as_ref(),
                )?;
                let clean_item_name = sanitize_negotiation_text_with_classifier(
                    "counterparty.item_name",
                    &cp.parameters.item_name,
                    self.classifier.as_ref(),
                )?;
                let clean_category = sanitize_negotiation_text_with_classifier(
                    "counterparty.category",
                    &cp.parameters.category,
                    self.classifier.as_ref(),
                )?;
                let clean_rationale = sanitize_inbound_counterparty_rationale_with_classifier(
                    "counterparty.rationale",
                    &cp.sanitized_rationale,
                    self.classifier.as_ref(),
                )?;
                let mut clean_params = cp.parameters.clone();
                clean_params.sku = clean_sku;
                clean_params.item_name = clean_item_name;
                clean_params.category = clean_category;

                let band = if max_rounds_remaining == 0 || session.lifecycle.is_terminal() {
                    GuidanceBand::WalkawayBatna
                } else {
                    let batna_ok = self.batna.check_proposal_bounds(&cp.parameters).is_ok();
                    let u = self.utility_model.score_utility_bps(
                        self.batna.role,
                        &cp.parameters,
                        self.anchor_low_minor,
                        self.anchor_high_minor,
                    );
                    if batna_ok && u >= self.batna.min_utility_bps {
                        GuidanceBand::HoldFirm
                    } else if max_rounds_remaining == 1 {
                        if u.saturating_add(2_000) < self.batna.min_utility_bps {
                            GuidanceBand::WalkawayBatna
                        } else {
                            GuidanceBand::FinalConcession
                        }
                    } else if u >= self.batna.min_utility_bps.saturating_sub(1_500) {
                        GuidanceBand::SeekMultiIssueTradeoff
                    } else {
                        GuidanceBand::AimAggressive
                    }
                };

                (Some(clean_params), Some(clean_rationale), band)
            } else {
                let band = if max_rounds_remaining == 0 || session.lifecycle.is_terminal() {
                    GuidanceBand::WalkawayBatna
                } else {
                    GuidanceBand::AimAggressive
                };
                (None, None, band)
            };

        Ok(RedactedNegotiationView {
            negotiation_id: session.negotiation_id.clone(),
            round: session.current_round,
            max_rounds_remaining,
            guidance_band,
            latest_counterparty_offer: latest_offer,
            sanitized_counterparty_rationale: sanitized_rationale,
            allowed_tradeoff_levers: vec![
                "quantity".to_string(),
                "payment_net_days".to_string(),
                "delivery_sla_days".to_string(),
                "warranty_months".to_string(),
            ],
        })
    }

    /// Stateful System-2 validation & signing entrypoint enforcing [`MAX_ADVISOR_RETRIES_PER_ROUND`]
    /// (`3`) intra-round retry lockout on `session` (`RT-26`, `SOTA-08`):
    /// - Rejects any call once `session.lifecycle` is terminal (`Accepted` or `WalkedAway`).
    /// - Increments `session.round_retry_count` on every rejected advisor attempt; exceeding
    ///   `MAX_ADVISOR_RETRIES_PER_ROUND` (`> 3` rejected attempts in one round) irreversibly locks
    ///   `session.lifecycle = SessionLifecycle::WalkedAway` and returns [`NegotiationDecision::WalkawayBatna`]
    ///   so a compromised System-1 advisor can never binary-search BATNA thresholds.
    pub fn validate_and_sign_advisor_move_stateful(
        &self,
        session: &mut NegotiationSession,
        advisor_move: &GeminiAdvisorMove,
        signer: &Ed25519Identity,
        now_unix: u64,
        classifier: Option<&dyn SemanticRiskClassifier>,
    ) -> Result<NegotiationDecision, WebMcpGateError> {
        if session.lifecycle.is_terminal() {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "session is in terminal lifecycle state and rejects further advisor moves (RT-25)"
                    .to_string(),
            });
        }
        match self.validate_and_sign_advisor_move(
            session,
            advisor_move,
            signer,
            now_unix,
            classifier,
        ) {
            Ok(decision) => {
                // Count EVERY same-round probe (both `Ok` and `Err`) against
                // `MAX_ADVISOR_RETRIES_PER_ROUND` until `record_proposal` commits the round and
                // resets `round_retry_count = 0`. Otherwise an adaptive compromised advisor can
                // binary-search from below using unlimited `Ok` probes on the same round!
                if matches!(decision, NegotiationDecision::WalkawayBatna { .. }) {
                    session.lifecycle = SessionLifecycle::WalkedAway;
                    return Ok(decision);
                }
                session.round_retry_count = session.round_retry_count.saturating_add(1);
                if session.round_retry_count > MAX_ADVISOR_RETRIES_PER_ROUND {
                    session.lifecycle = SessionLifecycle::WalkedAway;
                    return Ok(NegotiationDecision::WalkawayBatna {
                        negotiation_id: session.negotiation_id.clone(),
                        round: session.current_round.saturating_add(1),
                        reason: PolicyViolationCode::SessionLockedMaxRetries
                            .as_str()
                            .to_string(),
                    });
                }
                Ok(decision)
            }
            Err(err) => {
                session.round_retry_count = session.round_retry_count.saturating_add(1);
                session.total_rejected_retries = session.total_rejected_retries.saturating_add(1);
                if session.round_retry_count > MAX_ADVISOR_RETRIES_PER_ROUND
                    || session.total_rejected_retries > MAX_SESSION_TOTAL_RETRIES
                {
                    session.lifecycle = SessionLifecycle::WalkedAway;
                    return Ok(NegotiationDecision::WalkawayBatna {
                        negotiation_id: session.negotiation_id.clone(),
                        round: session.current_round.saturating_add(1),
                        reason: PolicyViolationCode::SessionLockedMaxRetries
                            .as_str()
                            .to_string(),
                    });
                }
                Err(err)
            }
        }
    }

    /// Computes the canonical 64-char lowercase hex SHA-256 digest over an escalated advisor move
    /// (`negotiation_id`, `parent_proposal_hash`, `round`, `proposer_agent_id`, `proposer_role`,
    /// `action`, `parameters`, and recomputed `governance_policy_hash`) bound into
    /// [`DoaHitlApprovalTicket::proposal_hash_sha256`] (`RT-41`).
    pub fn compute_escalated_move_hash_sha256(
        &self,
        session: &NegotiationSession,
        advisor_move: &GeminiAdvisorMove,
    ) -> Result<String, WebMcpGateError> {
        validate_negotiation_field_hygiene_bounded(
            "session.negotiation_id",
            &session.negotiation_id,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        let _ = validate_negotiation_principal_id("session.agent_id", &session.agent_id)?;
        let next_round = session.current_round.checked_add(1).ok_or_else(|| {
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "negotiation round counter overflow".to_string(),
            }
        })?;
        let policy_hash = self.governance_policy.compute_policy_jcs_blake3()?;
        let payload = EscalatedNegotiationMoveHashPayload {
            negotiation_id: &session.negotiation_id,
            parent_proposal_hash: session.last_proposal_hash.as_deref(),
            round: next_round,
            proposer_agent_id: &session.agent_id,
            proposer_role: self.batna.role,
            action: advisor_move.action,
            parameters: &advisor_move.proposed_parameters,
            governance_policy_hash: &policy_hash,
        };
        jcs_sha256_hex(&payload)
    }

    fn enforce_concession_progress_and_deadlock(
        &self,
        session: &NegotiationSession,
        curr: &NegotiationParameterVector,
        next_round: u32,
    ) -> Result<(), WebMcpGateError> {
        let Some(prev) = &session.last_self_parameters else {
            return Ok(());
        };
        let round_cap_bps = self.batna.max_concession_for_round_bps(next_round)?;
        let (concession_bps, price_retracted, net_days_conc, sla_conc, warranty_conc, qty_conc) =
            match self.batna.role {
                NegotiationRole::Seller => (
                    curr.discount_bps.saturating_sub(prev.discount_bps),
                    curr.discount_bps < prev.discount_bps,
                    curr.payment_net_days.saturating_sub(prev.payment_net_days),
                    prev.delivery_sla_days
                        .saturating_sub(curr.delivery_sla_days),
                    curr.warranty_months.saturating_sub(prev.warranty_months),
                    false,
                ),
                NegotiationRole::Buyer => (
                    prev.discount_bps.saturating_sub(curr.discount_bps),
                    curr.discount_bps > prev.discount_bps,
                    prev.payment_net_days.saturating_sub(curr.payment_net_days),
                    curr.delivery_sla_days
                        .saturating_sub(prev.delivery_sla_days),
                    prev.warranty_months.saturating_sub(curr.warranty_months),
                    curr.quantity > prev.quantity,
                ),
            };

        if concession_bps > round_cap_bps
            || net_days_conc > MAX_SINGLE_ROUND_NET_DAYS_CONCESSION
            || sla_conc > MAX_SINGLE_ROUND_DELIVERY_SLA_CONCESSION
            || warranty_conc > MAX_SINGLE_ROUND_WARRANTY_MONTHS_CONCESSION
        {
            return Err(opaque_envelope_violation());
        }

        let curr_param_hash = jcs_sha256_hex(curr)?;
        if session.seen_self_param_hashes.contains(&curr_param_hash)
            && (curr != prev || round_cap_bps > 0)
        {
            return Err(WebMcpGateError::NegotiationDeadlock {
                negotiation_id: session.negotiation_id.clone(),
                round: next_round,
                reason:
                    "advisor proposed repeated or oscillating commercial parameter vector without progress (RT-41)"
                        .to_string(),
            });
        }

        let has_non_price_concession =
            net_days_conc > 0 || sla_conc > 0 || warranty_conc > 0 || qty_conc;
        if price_retracted && !has_non_price_concession {
            return Err(WebMcpGateError::NegotiationDeadlock {
                negotiation_id: session.negotiation_id.clone(),
                round: next_round,
                reason:
                    "unilateral price retraction without compensating multi-issue concession (RT-41)"
                        .to_string(),
            });
        }

        let headroom_bps = match self.batna.role {
            NegotiationRole::Seller => {
                let margin_min = self
                    .governance_policy
                    .gross_margin_floor
                    .min_allowed_net_unit_price_minor()?;
                let seller_min = match self.batna.verified_reservation_limit()? {
                    ReservationLimit::SellerMinUnitPriceMinor(v) => v.get().max(margin_min),
                    ReservationLimit::BuyerMaxTotalMinor(_) => margin_min,
                };
                let floor_cap =
                    max_discount_bps_preserving_min_unit(curr.list_unit_price_minor, seller_min);
                let tier_cap = self
                    .governance_policy
                    .volume_tiers
                    .iter()
                    .filter(|t| t.matches_quantity(curr.quantity))
                    .map(|t| t.max_discount_bps)
                    .min()
                    .unwrap_or(BPS_DENOMINATOR);
                let auto_cap = self
                    .governance_policy
                    .max_autonomous_discount_bps
                    .min(floor_cap)
                    .min(tier_cap);
                let cp_target = session
                    .last_counterparty_proposal
                    .as_ref()
                    .map_or(auto_cap, |cp| cp.parameters.discount_bps.min(auto_cap));
                cp_target.saturating_sub(prev.discount_bps)
            }
            NegotiationRole::Buyer => {
                let buyer_max = match self.batna.verified_reservation_limit()? {
                    ReservationLimit::BuyerMaxTotalMinor(v) => v.get(),
                    ReservationLimit::SellerMinUnitPriceMinor(_) => 0,
                };
                let max_net_unit = buyer_max.saturating_sub(curr.tax_minor) / curr.quantity.max(1);
                let min_disc =
                    min_discount_bps_meeting_max_unit(curr.list_unit_price_minor, max_net_unit);
                let cp_target = session
                    .last_counterparty_proposal
                    .as_ref()
                    .map_or(min_disc, |cp| cp.parameters.discount_bps.max(min_disc));
                prev.discount_bps.saturating_sub(cp_target)
            }
        };
        let required_step_bps = self
            .batna
            .min_concession_step_bps
            .min(round_cap_bps)
            .min(headroom_bps);
        if !has_non_price_concession && required_step_bps > 0 && concession_bps < required_step_bps
        {
            return Err(WebMcpGateError::NegotiationDeadlock {
                negotiation_id: session.negotiation_id.clone(),
                round: next_round,
                reason:
                    "concession step below required min_concession_step_bps without non-price tradeoff progress (RT-41)"
                        .to_string(),
            });
        }
        Ok(())
    }

    /// Deterministically validates an advisor's proposed move against [`SessionLifecycle::Active`],
    /// strict `Buyer <-> Seller` turn alternation, bounded-round termination, two-pass NFKC +
    /// UTS #39 outbound DLP (+ fallible [`SemanticRiskClassifier`]), checked integer arithmetic,
    /// mandatory non-zero BATNA bounds, non-unilateral/non-expired/latest-hash `Accept`, 1-indexed
    /// concession-decay caps, 4-attribute progress & oscillation deadlock checks, tax corridor, and
    /// gross-list DoA [`SalesGovernancePolicy`] (`RT-22`–`RT-28`, `RT-35`, `RT-41`, `RT-42`).
    pub fn validate_and_sign_advisor_move(
        &self,
        session: &NegotiationSession,
        advisor_move: &GeminiAdvisorMove,
        signer: &Ed25519Identity,
        now_unix: u64,
        classifier: Option<&dyn SemanticRiskClassifier>,
    ) -> Result<NegotiationDecision, WebMcpGateError> {
        if session.lifecycle.is_terminal() {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "session is in terminal lifecycle state and rejects further advisor moves (RT-25)"
                    .to_string(),
            });
        }
        if session.round_retry_count > MAX_ADVISOR_RETRIES_PER_ROUND
            || session.total_rejected_retries > MAX_SESSION_TOTAL_RETRIES
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: PolicyViolationCode::SessionLockedMaxRetries
                    .as_str()
                    .to_string(),
            });
        }
        validate_negotiation_field_hygiene_bounded(
            "session.negotiation_id",
            &session.negotiation_id,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        let _ = validate_negotiation_principal_id("session.agent_id", &session.agent_id)?;

        let max_rounds = self.effective_max_rounds();
        let next_round = session.current_round.checked_add(1).ok_or_else(|| {
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "negotiation round counter overflow".to_string(),
            }
        })?;

        // 1. Bounded-round deadlock walkaway (Lean 4 Theorem 4).
        if session.current_round >= max_rounds {
            return Ok(NegotiationDecision::WalkawayBatna {
                negotiation_id: session.negotiation_id.clone(),
                round: session.current_round,
                reason: "negotiation reached maximum allowed rounds without convergence"
                    .to_string(),
            });
        }

        // Enforce strict role alternation before signing consecutive self-role moves (`RT-25`).
        if session.last_turn_role == Some(self.batna.role)
            && advisor_move.action != NegotiationAction::RejectWalkaway
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "strict Buyer/Seller turn alternation violated (RT-25)".to_string(),
            });
        }

        // 2. Outbound Reservation-Price, Cost & Margin Leakage DLP + OWASP ASI07 hygiene across
        //    `rationale`, `sku`, `item_name`, `category`, and `negotiation_id` (`RT-22`, `RT-27`).
        //    Run per-field deterministic DLP & hygiene first (zero remote HTTP calls), then invoke
        //    the pluggable `SemanticRiskClassifier` ONCE over the batched move payload (eliminating
        //    18x remote API call amplification while preserving full 5-field leak + injection gating).
        let active_clf: &dyn SemanticRiskClassifier =
            classifier.unwrap_or_else(|| self.classifier.as_ref());
        let qty_tax_ctx = Some((
            advisor_move.proposed_parameters.quantity,
            advisor_move.proposed_parameters.tax_minor,
        ));
        for (field, val) in [
            ("advisor_move.rationale", advisor_move.rationale.as_str()),
            (
                "advisor_move.proposed_parameters.sku",
                advisor_move.proposed_parameters.sku.as_str(),
            ),
            (
                "advisor_move.proposed_parameters.item_name",
                advisor_move.proposed_parameters.item_name.as_str(),
            ),
            (
                "advisor_move.proposed_parameters.category",
                advisor_move.proposed_parameters.category.as_str(),
            ),
            ("session.negotiation_id", session.negotiation_id.as_str()),
        ] {
            scan_outbound_for_reservation_leakage_with_governance(
                field,
                val,
                &self.batna,
                Some(&self.governance_policy),
                qty_tax_ctx,
                Some(&DeterministicHeuristicClassifier),
            )?;
        }
        let clean_rationale = sanitize_negotiation_text_with_classifier(
            "advisor_move.rationale",
            &advisor_move.rationale,
            &DeterministicHeuristicClassifier,
        )?;
        let clean_sku = sanitize_negotiation_text_with_classifier(
            "advisor_move.proposed_parameters.sku",
            &advisor_move.proposed_parameters.sku,
            &DeterministicHeuristicClassifier,
        )?;
        let clean_item_name = sanitize_negotiation_text_with_classifier(
            "advisor_move.proposed_parameters.item_name",
            &advisor_move.proposed_parameters.item_name,
            &DeterministicHeuristicClassifier,
        )?;
        let clean_category = sanitize_negotiation_text_with_classifier(
            "advisor_move.proposed_parameters.category",
            &advisor_move.proposed_parameters.category,
            &DeterministicHeuristicClassifier,
        )?;

        let batched_semantic_input = format!(
            "rationale: {clean_rationale}\nsku: {clean_sku}\nitem_name: {clean_item_name}\ncategory: {clean_category}\nnegotiation_id: {}",
            session.negotiation_id
        );
        let semantic_assessment = active_clf
            .try_assess_text(&batched_semantic_input)
            .map_err(|_| WebMcpGateError::ReservationLeakageDetected {
                field: "advisor_move".to_string(),
                reason: "semantic risk classifier failed closed during outbound DLP check"
                    .to_string(),
            })?;
        if semantic_assessment.reservation_leak_prob_bps >= DEFAULT_RESERVATION_LEAK_BLOCK_BPS {
            return Err(WebMcpGateError::ReservationLeakageDetected {
                field: "advisor_move.rationale".to_string(),
                reason: format!(
                    "semantic risk classifier blocked reservation leakage (prob={} bps >= {DEFAULT_RESERVATION_LEAK_BLOCK_BPS})",
                    semantic_assessment.reservation_leak_prob_bps
                ),
            });
        }
        if semantic_assessment.injection_risk_prob_bps >= INBOUND_INJECTION_RISK_BLOCK_BPS {
            return Err(WebMcpGateError::ToolPoisoningDetected {
                field: "advisor_move.rationale".to_string(),
                pattern: "semantic_injection_risk".to_string(),
            });
        }

        if advisor_move.action == NegotiationAction::RejectWalkaway {
            return Ok(NegotiationDecision::WalkawayBatna {
                negotiation_id: session.negotiation_id.clone(),
                round: next_round,
                reason: clean_rationale,
            });
        }

        // 3. Checked integer arithmetic, pinned session/policy currency & SKU parity, and
        //    fail-closed BATNA reservation bounds (`RT-07`, `RT-25`, `RT-26`).
        advisor_move.proposed_parameters.verify_checked_math()?;
        if let Some(expected_curr) = session.pinned_currency {
            let prop_curr = validate_currency_code(&advisor_move.proposed_parameters.currency)?;
            if prop_curr != expected_curr {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "advisor move currency mismatch against pinned session (RT-07)"
                        .to_string(),
                });
            }
        }
        if let Some(ref expected_sku) = session.pinned_sku
            && &advisor_move.proposed_parameters.sku != expected_sku
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "advisor move SKU mismatch against pinned session (RT-07)".to_string(),
            });
        }
        self.batna
            .check_proposal_bounds(&advisor_move.proposed_parameters)?;

        if advisor_move.action == NegotiationAction::Accept {
            let Some(cp) = &session.last_counterparty_proposal else {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason:
                        "unilateral Accept without prior counterparty proposal rejected (RT-25)"
                            .to_string(),
                });
            };
            if cp.proposer_role == self.batna.role {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "cannot Accept a proposal emitted by the same role (RT-25)".to_string(),
                });
            }
            if !matches!(
                cp.action,
                NegotiationAction::Offer | NegotiationAction::CounterOffer
            ) {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "Accept requires counterparty Offer or CounterOffer (RT-25)"
                        .to_string(),
                });
            }
            let cp_hash = cp.compute_proposal_hash_sha256()?;
            if session.last_proposal_hash.as_deref() != Some(cp_hash.as_str()) {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "cannot Accept a superseded counterparty proposal (RT-25)".to_string(),
                });
            }
            if now_unix >= cp.expires_at_unix {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "cannot Accept an expired counterparty proposal (RT-25)".to_string(),
                });
            }
            if cp.parameters != advisor_move.proposed_parameters {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason:
                        "Accept action parameters must match latest counterparty proposal verbatim"
                            .to_string(),
                });
            }
            let realized_utility = self.utility_model.score_utility_bps(
                self.batna.role,
                &advisor_move.proposed_parameters,
                self.anchor_low_minor,
                self.anchor_high_minor,
            );
            if realized_utility < self.batna.min_utility_bps {
                return Err(opaque_envelope_violation());
            }
        }

        // 4. Concession-decay cap, 4-attribute progress, and oscillation deadlock checks (`RT-26`, `RT-41`).
        if advisor_move.action != NegotiationAction::Accept {
            self.enforce_concession_progress_and_deadlock(
                session,
                &advisor_move.proposed_parameters,
                next_round,
            )?;
        }

        // 5. Business governance & sales procedures evaluation (recomputed digest, tax corridor,
        //    GAAP margin floor, volume tier, conjunctive Give-Get, Seller warranty cap, and
        //    gross-list DoA, `RT-23`, `RT-24`, `RT-28`, `RT-41`, `RT-42`), paired with the
        //    unforgeable `verified_kernel::decide_negotiation_move` witness (`SOTA-01`).
        let gov = self.evaluate_arbiter_governance(&advisor_move.proposed_parameters)?;
        let move_witness =
            self.mint_negotiation_move_witness(session, advisor_move, next_round, max_rounds)?;

        let expected_kernel_doa = match gov.required_tier {
            DoaApprovalTier::Autonomous => KernelDoaTier::Autonomous,
            DoaApprovalTier::SalesManager => KernelDoaTier::SalesManager,
            DoaApprovalTier::Director => KernelDoaTier::Director,
            DoaApprovalTier::CfoOrVpFinance => KernelDoaTier::CfoOrVpFinance,
        };
        if move_witness.doa_tier() != expected_kernel_doa || move_witness.round() != next_round {
            return Err(opaque_envelope_violation());
        }

        if gov.required_tier.requires_hitl() {
            let params_hash = jcs_sha256_hex(&advisor_move.proposed_parameters)?;
            let proposal_hash_sha256 =
                self.compute_escalated_move_hash_sha256(session, advisor_move)?;
            let role_label = gov.required_tier.as_role_str();
            let reason = format!(
                "Delegation of Authority requires '{role_label}' approval for negotiation '{}'",
                session.negotiation_id
            );
            let challenge_artifact = A2aArtifact {
                artifact_id: format!("doa-hitl-{}-r{next_round}", session.negotiation_id),
                name: Some("a2a.governance_hitl_challenge".to_string()),
                description: Some(reason.clone()),
                parts: vec![A2aPart::Data {
                    data: json!({
                        "challengeType": "a2a.governance_doa_escalation",
                        "negotiationId": session.negotiation_id,
                        "round": next_round,
                        "requiredRole": role_label,
                        "action": advisor_move.action,
                        "discountBps": advisor_move.proposed_parameters.discount_bps,
                        "totalMinor": advisor_move.proposed_parameters.total_minor,
                        "currency": advisor_move.proposed_parameters.currency,
                        "parametersHashSha256": params_hash,
                        "proposalHashSha256": proposal_hash_sha256,
                        "governancePolicyHash": gov.policy_jcs_blake3,
                        "reason": reason,
                    }),
                    mime_type: Some("application/json".to_string()),
                }],
                metadata: Some(json!({
                    "requiredRole": role_label,
                    "proposalHashSha256": proposal_hash_sha256,
                    "governancePolicyHash": gov.policy_jcs_blake3,
                })),
                extensions: vec![EXT_UCP_AP2_MANDATE.to_string(), EXT_AP2_A2A_V1.to_string()],
            };
            return Ok(NegotiationDecision::EscalateToHitl {
                task_state: TaskState::InputRequired,
                required_role: gov.required_tier,
                reason,
                challenge_artifact,
            });
        }

        // 6. Hash-chained Ed25519 detached JWS signing gated on `ValidatedNegotiationMove` (`SOTA-01`).
        let proposal = self.sign_validated_move_proposal(
            session,
            advisor_move,
            move_witness,
            clean_rationale,
            gov.policy_jcs_blake3,
            signer,
            now_unix,
        )?;

        Ok(NegotiationDecision::SignedProposal(proposal))
    }

    fn mint_negotiation_move_witness(
        &self,
        session: &NegotiationSession,
        advisor_move: &GeminiAdvisorMove,
        next_round: u32,
        max_rounds: u32,
    ) -> Result<ValidatedNegotiationMove, WebMcpGateError> {
        let (buyer_max_total_minor, seller_min_unit_price_minor) =
            match self.batna.verified_reservation_limit()? {
                ReservationLimit::BuyerMaxTotalMinor(v) => (Some(v.get()), None),
                ReservationLimit::SellerMinUnitPriceMinor(v) => (None, Some(v.get())),
            };
        let kernel_doa_policy = self.governance_policy.kernel_doa_policy();
        decide_negotiation_move(
            session.current_round,
            next_round,
            max_rounds,
            advisor_move.proposed_parameters.list_unit_price_minor,
            advisor_move.proposed_parameters.net_unit_price_minor,
            advisor_move.proposed_parameters.quantity,
            advisor_move.proposed_parameters.tax_minor,
            advisor_move.proposed_parameters.discount_bps,
            self.governance_policy.cfo_approval_discount_bps,
            0,
            Some((
                self.governance_policy
                    .gross_margin_floor
                    .unit_cost_basis_minor,
                self.governance_policy.gross_margin_floor.min_margin_bps,
            )),
            buyer_max_total_minor,
            seller_min_unit_price_minor,
            &kernel_doa_policy,
        )
        .map_err(|_| opaque_envelope_violation())
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_validated_move_proposal(
        &self,
        session: &NegotiationSession,
        advisor_move: &GeminiAdvisorMove,
        move_witness: ValidatedNegotiationMove,
        clean_rationale: String,
        governance_policy_hash: String,
        signer: &Ed25519Identity,
        now_unix: u64,
    ) -> Result<NegotiationProposal, WebMcpGateError> {
        let next_round = move_witness.round();
        if session.proposal_ttl_secs == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "NegotiationSession proposal_ttl_secs must be >= 1".to_string(),
            });
        }
        let expires_at_unix = now_unix
            .checked_add(session.proposal_ttl_secs)
            .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
                reason: "proposal expires_at_unix timestamp overflow".to_string(),
            })?;

        let proposal_id = format!("{}-r{next_round}", session.negotiation_id);
        validate_negotiation_field_hygiene_bounded(
            "proposal.proposal_id",
            &proposal_id,
            MAX_NEGOTIATION_PROPOSAL_ID_BYTES,
        )?;

        let mut proposal = NegotiationProposal {
            negotiation_id: session.negotiation_id.clone(),
            proposal_id,
            parent_proposal_hash: session.last_proposal_hash.clone(),
            round: next_round,
            proposer_agent_id: session.agent_id.clone(),
            proposer_role: self.batna.role,
            action: advisor_move.action,
            parameters: advisor_move.proposed_parameters.clone(),
            sanitized_rationale: clean_rationale,
            expires_at_unix,
            governance_policy_hash,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let _ = proposal.sign_with(signer)?;
        Ok(proposal)
    }

    /// Resumes and signs a DoA-escalated negotiation move (`SalesManager`, `Director`, or
    /// `CfoOrVpFinance`) using a cryptographically verified [`DoaHitlApprovalTicket`]
    /// ([`JwsArtifactTyp::A2aDoaHitlTicket`]), emitting
    /// [`WebMcpGateError::GovernanceEscalationRequired`] fail-closed whenever an advisor attempts
    /// to force an unapproved, untrusted, expired, replayed, lower-tier, or parameter-tampered
    /// `EscalateToHitl` move (`RT-41`).
    #[allow(clippy::too_many_arguments)]
    pub fn resume_hitl_escalated_move(
        &self,
        session: &mut NegotiationSession,
        advisor_move: &GeminiAdvisorMove,
        doa_ticket: Option<&DoaHitlApprovalTicket>,
        trusted_doa_approvers: &BTreeMap<String, (DoaApprovalTier, [u8; 32])>,
        agent_signer: &Ed25519Identity,
        now_unix: u64,
        classifier: Option<&dyn SemanticRiskClassifier>,
    ) -> Result<NegotiationProposal, WebMcpGateError> {
        if advisor_move.action == NegotiationAction::RejectWalkaway {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "RejectWalkaway move cannot be resumed as a signed HITL proposal"
                    .to_string(),
            });
        }
        let decision = self.validate_and_sign_advisor_move(
            session,
            advisor_move,
            agent_signer,
            now_unix,
            classifier,
        )?;
        let required_role = match decision {
            NegotiationDecision::SignedProposal(proposal) => return Ok(proposal),
            NegotiationDecision::WalkawayBatna { reason, .. } => {
                return Err(WebMcpGateError::NegotiationPolicyViolation { reason });
            }
            NegotiationDecision::EscalateToHitl { required_role, .. } => required_role,
        };

        let required_role_str = required_role.as_role_str().to_string();
        let Some(ticket) = doa_ticket else {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: required_role_str.clone(),
                reason: format!(
                    "unapproved EscalateToHitl move for negotiation '{}' requires signed DoaHitlApprovalTicket for tier '{required_role_str}'",
                    session.negotiation_id
                ),
            });
        };

        if session.spent_doa_ticket_ids.contains(&ticket.ticket_id) {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: required_role_str,
                reason: format!(
                    "DoaHitlApprovalTicket '{}' has already been consumed in session '{}'",
                    ticket.ticket_id, session.negotiation_id
                ),
            });
        }
        if session.spent_doa_ticket_ids.len() >= MAX_SESSION_SPENT_DOA_TICKETS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "NegotiationSession::spent_doa_ticket_ids".to_string(),
                limit: MAX_SESSION_SPENT_DOA_TICKETS,
            });
        }

        let Some(&(approver_max_tier, approver_vk)) =
            trusted_doa_approvers.get(&ticket.approver_kid)
        else {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: required_role_str,
                reason: format!(
                    "untrusted DoaHitlApprovalTicket approver_kid '{}' for negotiation '{}'",
                    ticket.approver_kid, session.negotiation_id
                ),
            });
        };

        ticket
            .verify_signature(&approver_vk, now_unix)
            .map_err(|e| WebMcpGateError::GovernanceEscalationRequired {
                required_role: required_role_str.clone(),
                reason: format!("invalid or expired DoaHitlApprovalTicket signature: {e}"),
            })?;

        if approver_max_tier < ticket.approved_doa_tier || ticket.approved_doa_tier < required_role
        {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: required_role_str.clone(),
                reason: format!(
                    "DoaHitlApprovalTicket tier '{}' (approver ceiling '{}') is insufficient for required tier '{required_role_str}'",
                    ticket.approved_doa_tier.as_role_str(),
                    approver_max_tier.as_role_str()
                ),
            });
        }

        let next_round = session.current_round.checked_add(1).ok_or_else(|| {
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "negotiation round counter overflow".to_string(),
            }
        })?;
        let gov = self.evaluate_arbiter_governance(&advisor_move.proposed_parameters)?;
        let expected_move_hash = self.compute_escalated_move_hash_sha256(session, advisor_move)?;
        if ticket.negotiation_id != session.negotiation_id
            || ticket.round != next_round
            || ticket.governance_policy_hash != gov.policy_jcs_blake3
            || ticket.proposal_hash_sha256 != expected_move_hash
        {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: required_role_str,
                reason:
                    "DoaHitlApprovalTicket claim mismatch against negotiation_id, round, governance_policy_hash, or proposal_hash_sha256"
                        .to_string(),
            });
        }

        let active_clf: &dyn SemanticRiskClassifier =
            classifier.unwrap_or_else(|| self.classifier.as_ref());
        let clean_rationale = sanitize_negotiation_text_with_classifier(
            "advisor_move.rationale",
            &advisor_move.rationale,
            active_clf,
        )?;
        let move_witness = self.mint_negotiation_move_witness(
            session,
            advisor_move,
            next_round,
            self.effective_max_rounds(),
        )?;
        let proposal = self.sign_validated_move_proposal(
            session,
            advisor_move,
            move_witness,
            clean_rationale,
            gov.policy_jcs_blake3,
            agent_signer,
            now_unix,
        )?;
        session
            .spent_doa_ticket_ids
            .insert(ticket.ticket_id.clone());
        Ok(proposal)
    }

    /// Zero-LLM deterministic tit-for-tat + time-decay multi-attribute Pareto bargaining advisor
    /// hardened with `SOTA-08` `25 bps` tick quantization, deterministic `0..=75 bps` keyed-BLAKE3
    /// safety-clamped step jitter, non-leaking Buyer round-1 public anchoring, and uniform opaque
    /// walkaway rationales (`RT-26`, `SOTA-08`).
    pub fn propose_deterministic_counter(
        &self,
        session: &NegotiationSession,
        latest_counterparty: Option<&NegotiationProposal>,
        sku_base_params: &NegotiationParameterVector,
    ) -> Result<GeminiAdvisorMove, WebMcpGateError> {
        const UNIFORM_WALKAWAY_RATIONALE: &str = "Unable to reach mutually admissible commercial terms within active governance envelope.";

        sku_base_params.verify_checked_math()?;
        let base_currency = validate_currency_code(&sku_base_params.currency)?;
        if base_currency != self.governance_policy.currency_spec {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "sku_base_params currency mismatch against pinned policy (RT-07)"
                    .to_string(),
            });
        }
        if let Some(ref pinned_sku) = self.batna.pinned_sku
            && &sku_base_params.sku != pinned_sku
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "sku_base_params SKU mismatch against BatnaEnvelope pinned_sku (RT-07)"
                    .to_string(),
            });
        }
        if let Some(ref sess_sku) = session.pinned_sku
            && &sku_base_params.sku != sess_sku
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "sku_base_params SKU mismatch against session pinned_sku (RT-07)"
                    .to_string(),
            });
        }

        let max_rounds = self.effective_max_rounds();
        let next_round = session.current_round.saturating_add(1);

        if session.lifecycle.is_terminal() || session.current_round >= max_rounds {
            return Ok(GeminiAdvisorMove {
                action: NegotiationAction::RejectWalkaway,
                proposed_parameters: sku_base_params.clone(),
                rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
            });
        }

        // Enforce strict currency/decimal + SKU parity on inbound counterparty offers BEFORE
        // considering acceptance or counter-offering (`RT-07`, `RT-25`).
        if let Some(cp) = latest_counterparty {
            cp.parameters.verify_checked_math()?;
            self.governance_policy
                .validate_tax_corridor(&cp.parameters)?;
            let cp_currency = validate_currency_code(&cp.parameters.currency)?;
            if cp_currency != self.governance_policy.currency_spec {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "counterparty currency arbitrage blocked (RT-07)".to_string(),
                });
            }
            if cp.parameters.sku != sku_base_params.sku {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "counterparty SKU swap blocked (RT-07)".to_string(),
                });
            }
            let cp_is_accept_eligible = cp.proposer_role != self.batna.role
                && matches!(
                    cp.action,
                    NegotiationAction::Offer | NegotiationAction::CounterOffer
                )
                && (session.last_proposal_hash.is_none()
                    || cp.compute_proposal_hash_sha256().ok().as_deref()
                        == session.last_proposal_hash.as_deref());
            let batna_ok = self.batna.check_proposal_bounds(&cp.parameters).is_ok();
            let gov_ok = self.evaluate_arbiter_governance(&cp.parameters).is_ok();
            let utility = self.utility_model.score_utility_bps(
                self.batna.role,
                &cp.parameters,
                self.anchor_low_minor,
                self.anchor_high_minor,
            );
            if cp_is_accept_eligible && batna_ok && gov_ok && utility >= self.batna.min_utility_bps
            {
                return Ok(GeminiAdvisorMove {
                    action: NegotiationAction::Accept,
                    proposed_parameters: cp.parameters.clone(),
                    rationale: format!(
                        "Accepting round {} commercial terms across price, payment schedule, SLA, and warranty.",
                        cp.round
                    ),
                });
            }
        }

        let round_cap_bps = self.batna.max_concession_for_round_bps(next_round)?;
        let base_step_bps = self
            .batna
            .min_concession_step_bps
            .max(round_cap_bps / 2)
            .min(round_cap_bps);
        let (jitter_bps, jitter_positive) = self.compute_concession_jitter_bps(session, next_round);
        let min_step = self.batna.min_concession_step_bps.min(round_cap_bps);
        let step_bps = if jitter_positive {
            base_step_bps.saturating_add(jitter_bps).min(round_cap_bps)
        } else {
            base_step_bps.saturating_sub(jitter_bps).max(min_step)
        };

        let action = if latest_counterparty.is_none() && session.last_self_parameters.is_none() {
            NegotiationAction::Offer
        } else {
            NegotiationAction::CounterOffer
        };

        let base = latest_counterparty.map_or(sku_base_params, |cp| &cp.parameters);
        let mut quantity = base.quantity;
        let mut payment_net_days = base.payment_net_days;
        let mut delivery_sla_days = base.delivery_sla_days;
        let mut warranty_months = base.warranty_months;
        let list_price = self.governance_policy.list_unit_price_minor;

        let target_discount_bps = match self.batna.role {
            NegotiationRole::Seller => {
                let margin_min = self
                    .governance_policy
                    .gross_margin_floor
                    .min_allowed_net_unit_price_minor()?;
                let ReservationLimit::SellerMinUnitPriceMinor(seller_limit) =
                    self.batna.verified_reservation_limit()?
                else {
                    return Err(opaque_envelope_violation());
                };
                let seller_min = seller_limit.get().max(margin_min);
                if seller_min > list_price {
                    return Ok(GeminiAdvisorMove {
                        action: NegotiationAction::RejectWalkaway,
                        proposed_parameters: sku_base_params.clone(),
                        rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                    });
                }

                let max_discount_for_floor =
                    max_discount_bps_preserving_min_unit(list_price, seller_min);
                let policy_discount_cap = self
                    .governance_policy
                    .max_autonomous_discount_bps
                    .min(max_discount_for_floor);
                let tier_cap = self
                    .governance_policy
                    .volume_tiers
                    .iter()
                    .filter(|t| t.matches_quantity(quantity))
                    .map(|t| t.max_discount_bps)
                    .min()
                    .unwrap_or(BPS_DENOMINATOR);
                let effective_cap = policy_discount_cap.min(tier_cap);

                let candidate = if let Some(prev) = &session.last_self_parameters {
                    let ceil_this_round = prev
                        .discount_bps
                        .saturating_add(round_cap_bps)
                        .min(effective_cap);
                    let cp_ceil = latest_counterparty.map_or(ceil_this_round, |cp| {
                        cp.parameters.discount_bps.min(ceil_this_round)
                    });
                    let min_allowed = prev
                        .discount_bps
                        .saturating_add(min_step)
                        .min(ceil_this_round)
                        .min(cp_ceil);
                    let stepped = prev.discount_bps.saturating_add(step_bps);
                    let bounded_by_cp = latest_counterparty
                        .map_or(stepped, |cp| stepped.min(cp.parameters.discount_bps));
                    quantize_seller_discount_in_bounds(
                        bounded_by_cp.min(ceil_this_round),
                        min_allowed,
                        ceil_this_round,
                    )
                } else {
                    let open_target = sku_base_params.discount_bps.min(effective_cap);
                    quantize_seller_discount_in_bounds(open_target, 0, effective_cap)
                };

                // Pareto multi-issue adjustment: trade faster payment / slightly wider SLA for discount.
                if payment_net_days > 15 {
                    payment_net_days = payment_net_days.saturating_sub(5).max(15);
                }
                if delivery_sla_days < 14 {
                    delivery_sla_days = delivery_sla_days.saturating_add(2).min(14);
                }
                // Satisfy all configured conditions of any triggered conjunctive Give-Get rule (`RT-24`).
                for rule in &self.governance_policy.give_get_rules {
                    if rule.is_triggered(candidate) {
                        if let Some(max_d) = rule.required_max_net_days {
                            payment_net_days = payment_net_days.min(max_d);
                        }
                        if let Some(min_q) = rule.required_min_qty {
                            quantity = quantity.max(min_q);
                        }
                        if let Some(max_w) = rule.required_min_warranty_months {
                            warranty_months = warranty_months.min(max_w);
                        }
                    }
                }
                for rule in &self.policy_give_get_rules {
                    if rule.is_triggered(candidate) {
                        if let Some(max_d) = rule.required_max_net_days {
                            payment_net_days = payment_net_days.min(max_d);
                        }
                        if let Some(min_q) = rule.required_min_qty {
                            quantity = quantity.max(min_q);
                        }
                        if let Some(max_w) = rule.required_max_warranty_months {
                            warranty_months = warranty_months.min(max_w);
                        }
                    }
                }
                if let Some(max_w) = self.max_seller_warranty_months {
                    warranty_months = warranty_months.min(max_w);
                }
                candidate
            }
            NegotiationRole::Buyer => {
                let ReservationLimit::BuyerMaxTotalMinor(buyer_limit) =
                    self.batna.verified_reservation_limit()?
                else {
                    return Err(opaque_envelope_violation());
                };
                let buyer_max_total = buyer_limit.get();
                if buyer_max_total < sku_base_params.tax_minor {
                    return Ok(GeminiAdvisorMove {
                        action: NegotiationAction::RejectWalkaway,
                        proposed_parameters: sku_base_params.clone(),
                        rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                    });
                }
                let max_subtotal = buyer_max_total - sku_base_params.tax_minor;
                let max_net_unit = max_subtotal / quantity.max(1);
                let min_discount_for_batna =
                    min_discount_bps_meeting_max_unit(list_price, max_net_unit);

                let tier_cap = self
                    .governance_policy
                    .volume_tiers
                    .iter()
                    .filter(|t| t.matches_quantity(quantity))
                    .map(|t| t.max_discount_bps)
                    .min()
                    .unwrap_or(BPS_DENOMINATOR);
                let upper_cap = self
                    .governance_policy
                    .max_autonomous_discount_bps
                    .min(tier_cap);

                if min_discount_for_batna > upper_cap {
                    return Ok(GeminiAdvisorMove {
                        action: NegotiationAction::RejectWalkaway,
                        proposed_parameters: sku_base_params.clone(),
                        rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                    });
                }

                let candidate = if let Some(prev) = &session.last_self_parameters {
                    let floor_this_round = prev
                        .discount_bps
                        .saturating_sub(round_cap_bps)
                        .max(min_discount_for_batna);
                    let cp_floor = latest_counterparty.map_or(floor_this_round, |cp| {
                        cp.parameters
                            .discount_bps
                            .clamp(floor_this_round, upper_cap)
                    });
                    let max_allowed = prev
                        .discount_bps
                        .saturating_sub(min_step)
                        .min(upper_cap)
                        .max(floor_this_round)
                        .max(cp_floor);
                    let stepped = prev.discount_bps.saturating_sub(step_bps);
                    let bounded_by_cp = latest_counterparty
                        .map_or(stepped, |cp| stepped.max(cp.parameters.discount_bps));
                    quantize_buyer_discount_in_bounds(
                        bounded_by_cp.clamp(floor_this_round, max_allowed),
                        floor_this_round,
                        max_allowed,
                    )
                } else {
                    // `RT-26` & `SOTA-08`: NEVER clamp Buyer round-1 opening offer directly to
                    // `min_discount_for_batna` (which leaked exact `buyer_max_total_minor` on
                    // round 1 when `sku_base_params.discount_bps < min_discount_for_batna`).
                    // Anchor instead from the public target (`sku_base_params.discount_bps` when
                    // already admissible, or the public autonomous/anchor target `upper_cap`
                    // minus deterministic keyed-BLAKE3 jitter)!
                    let public_anchor_disc =
                        min_discount_bps_meeting_max_unit(list_price, self.anchor_low_minor)
                            .min(upper_cap);
                    let public_open_target = if sku_base_params.discount_bps > 0
                        && sku_base_params.discount_bps >= min_discount_for_batna
                    {
                        sku_base_params.discount_bps.min(upper_cap)
                    } else {
                        public_anchor_disc
                            .max(upper_cap)
                            .saturating_sub(jitter_bps)
                            .max(min_discount_for_batna)
                    };
                    quantize_buyer_discount_in_bounds(
                        public_open_target,
                        min_discount_for_batna,
                        upper_cap,
                    )
                };

                // Buyer multi-issue Pareto concession: shorten Net terms toward Seller preference
                // and concede non-quantity Give-Get payment/warranty terms when seeking high-discount tiers (`RT-24`).
                if session.last_self_parameters.is_some() && payment_net_days > 15 {
                    payment_net_days = payment_net_days.saturating_sub(5).max(15);
                }
                for rule in &self.governance_policy.give_get_rules {
                    if rule.is_triggered(candidate) {
                        if let Some(max_d) = rule.required_max_net_days {
                            payment_net_days = payment_net_days.min(max_d);
                        }
                        if let Some(max_w) = rule.required_min_warranty_months {
                            warranty_months = warranty_months.min(max_w);
                        }
                    }
                }
                for rule in &self.policy_give_get_rules {
                    if rule.is_triggered(candidate) {
                        if let Some(max_d) = rule.required_max_net_days {
                            payment_net_days = payment_net_days.min(max_d);
                        }
                        if let Some(max_w) = rule.required_max_warranty_months {
                            warranty_months = warranty_months.min(max_w);
                        }
                    }
                }
                if let Some(max_w) = self.max_seller_warranty_months {
                    warranty_months = warranty_months.min(max_w);
                }
                let warranty_capped_below_12 =
                    self.max_seller_warranty_months.is_some_and(|w| w < 12)
                        || self.governance_policy.give_get_rules.iter().any(|r| {
                            r.is_triggered(candidate)
                                && r.required_min_warranty_months.is_some_and(|w| w < 12)
                        })
                        || self.policy_give_get_rules.iter().any(|r| {
                            r.is_triggered(candidate)
                                && r.required_max_warranty_months.is_some_and(|w| w < 12)
                        });
                if warranty_months < 12 && !warranty_capped_below_12 {
                    warranty_months = 12;
                }
                candidate
            }
        };

        // Source `sku`, `item_name`, `category`, `currency`, and `tax_minor` STRICTLY from
        // pinned `sku_base_params` (or `allowed_skus`), NEVER from untrusted `latest_counterparty` (`RT-07`, `RT-22`).
        let (pinned_item_name, pinned_category) = self
            .governance_policy
            .allowed_skus
            .get(&sku_base_params.sku)
            .map_or(
                (
                    sku_base_params.item_name.as_str(),
                    sku_base_params.category.as_str(),
                ),
                |entry| (entry.item_name.as_str(), entry.category.as_str()),
            );

        let proposed = NegotiationParameterVector::compute_checked(
            &sku_base_params.sku,
            pinned_item_name,
            pinned_category,
            quantity,
            list_price,
            target_discount_bps,
            payment_net_days,
            delivery_sla_days,
            warranty_months,
            self.governance_policy.currency_spec.code.as_str(),
            sku_base_params.tax_minor,
        )?;

        let proposed_hash = jcs_sha256_hex(&proposed)?;
        if self.batna.check_proposal_bounds(&proposed).is_err()
            || self.evaluate_arbiter_governance(&proposed).is_err()
            || session.seen_self_param_hashes.contains(&proposed_hash)
        {
            return Ok(GeminiAdvisorMove {
                action: NegotiationAction::RejectWalkaway,
                proposed_parameters: sku_base_params.clone(),
                rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
            });
        }

        let rationale = format!(
            "Round {next_round} commercial proposal balancing volume ({quantity} units), Net-{payment_net_days} payment terms, {delivery_sla_days}-day SLA, and {warranty_months}-month warranty."
        );

        Ok(GeminiAdvisorMove {
            action,
            proposed_parameters: proposed,
            rationale,
        })
    }

    /// Associated-function alias for [`compile_accepted_proposal_to_cart_mandate`].
    #[allow(clippy::too_many_arguments)]
    pub fn compile_accepted_proposal_to_cart_mandate(
        parent_offer: &NegotiationProposal,
        accepted_proposal: &NegotiationProposal,
        expected_policy_hash: &str,
        intent_hash_sha256: &str,
        cart_id: &str,
        quote_id: &str,
        merchant_id: &str,
        merchant_origin: &str,
        state_version: u64,
        now_unix: u64,
        expires_at_unix: u64,
        merchant_identity: &Ed25519Identity,
        buyer_identity: &Ed25519Identity,
        spent_deals: &mut SpentDealLedger,
    ) -> Result<CartMandate, WebMcpGateError> {
        compile_accepted_proposal_to_cart_mandate(
            parent_offer,
            accepted_proposal,
            expected_policy_hash,
            intent_hash_sha256,
            cart_id,
            quote_id,
            merchant_id,
            merchant_origin,
            state_version,
            now_unix,
            expires_at_unix,
            merchant_identity,
            buyer_identity,
            spent_deals,
        )
    }
}

pub(super) fn max_discount_bps_preserving_min_unit(list_unit: u64, min_unit: u64) -> u16 {
    if list_unit == 0 || min_unit >= list_unit {
        return 0;
    }
    let max_reduction = list_unit - min_unit;
    // Exact largest d in 0..=10_000 such that (list_unit * d) / 10_000 <= max_reduction:
    // list_unit * d <= max_reduction * 10_000 + 9_999.
    let rhs = u128::from(max_reduction) * u128::from(BPS_DENOMINATOR) + 9_999_u128;
    let d = (rhs / u128::from(list_unit)).min(u128::from(BPS_DENOMINATOR));
    u16::try_from(d).unwrap_or(0)
}

pub(super) fn min_discount_bps_meeting_max_unit(list_unit: u64, max_unit: u64) -> u16 {
    if list_unit == 0 || max_unit >= list_unit {
        return 0;
    }
    let min_reduction = list_unit - max_unit;
    // Smallest d in 0..=10_000 such that (list_unit * d) / 10_000 >= min_reduction:
    // list_unit * d >= min_reduction * 10_000 => d = ceil(min_reduction * 10_000 / list_unit).
    let lhs = u128::from(min_reduction) * u128::from(BPS_DENOMINATOR);
    let denom = u128::from(list_unit);
    let d = lhs.div_ceil(denom);
    u16::try_from(d.min(u128::from(BPS_DENOMINATOR))).unwrap_or(BPS_DENOMINATOR)
}

const MAX_SPENT_DEAL_ENTRIES: usize = 16_384;
const SPENT_DEAL_TTL_SECS: u64 = 7 * 86_400;

/// Single-spend replay ledger preventing any accepted bilateral negotiation deal from being
/// compiled into multiple `CartMandate`s (`RT-04`).
#[derive(Debug, Clone)]
pub struct SpentDealLedger {
    by_accept_hash: BoundedLruMap<String, String>,
    by_negotiation_id: BoundedLruMap<String, String>,
}

impl Default for SpentDealLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SpentDealLedger {
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_accept_hash: BoundedLruMap::new(MAX_SPENT_DEAL_ENTRIES, SPENT_DEAL_TTL_SECS),
            by_negotiation_id: BoundedLruMap::new(MAX_SPENT_DEAL_ENTRIES, SPENT_DEAL_TTL_SECS),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_accept_hash.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_accept_hash.is_empty()
    }

    /// Returns `true` if `accept_proposal_hash_sha256` has already been compiled into a cart draft.
    #[must_use]
    pub fn is_spent(&self, accept_proposal_hash_sha256: &str) -> bool {
        self.is_spent_at(accept_proposal_hash_sha256, 0)
    }

    /// Returns `true` if `accept_proposal_hash_sha256` is spent and unexpired at `now_unix`.
    #[must_use]
    pub fn is_spent_at(&self, accept_proposal_hash_sha256: &str, now_unix: u64) -> bool {
        let key = accept_proposal_hash_sha256.to_string();
        self.by_accept_hash.contains_key_at(&key, now_unix)
    }

    /// Returns `true` if `negotiation_id` has already produced a compiled cart draft.
    #[must_use]
    pub fn is_negotiation_spent(&self, negotiation_id: &str) -> bool {
        self.is_negotiation_spent_at(negotiation_id, 0)
    }

    /// Returns `true` if `negotiation_id` is spent and unexpired at `now_unix`.
    #[must_use]
    pub fn is_negotiation_spent_at(&self, negotiation_id: &str, now_unix: u64) -> bool {
        let key = negotiation_id.to_string();
        self.by_negotiation_id.contains_key_at(&key, now_unix)
    }

    /// Atomically marks `(negotiation_id, accept_proposal_hash_sha256)` as spent (`RT-04`).
    pub fn record_spent(
        &mut self,
        negotiation_id: &str,
        accept_proposal_hash_sha256: &str,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let _ = CanonicalHex64::parse(accept_proposal_hash_sha256)?;
        if negotiation_id.trim().is_empty() {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "SpentDealLedger negotiation_id must not be empty".to_string(),
            });
        }
        let hash_key = accept_proposal_hash_sha256.to_string();
        let neg_key = negotiation_id.to_string();
        if self.by_accept_hash.contains_key_at(&hash_key, now_unix)
            || self.by_negotiation_id.contains_key_at(&neg_key, now_unix)
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: hash_key,
                reason:
                    "accepted negotiation deal has already been compiled into a CartMandate (RT-04)"
                        .to_string(),
            });
        }
        self.by_accept_hash
            .insert(hash_key.clone(), neg_key.clone(), now_unix);
        self.by_negotiation_id.insert(neg_key, hash_key, now_unix);
        Ok(())
    }
}

/// Cryptographically verified bilateral negotiation agreement pairing a signed parent
/// `Offer`/`CounterOffer` from one role with a hash-chained signed `Accept` from the opposite role,
/// backed by a [`CompiledBilateralDeal`] verified-kernel witness (`RT-04`, `LEAN-05`).
#[derive(Debug, Clone)]
pub struct VerifiedBilateralDeal {
    parent_offer: NegotiationProposal,
    accept_proposal: NegotiationProposal,
    parent_proposal_hash_sha256: String,
    accepted_proposal_hash_sha256: String,
    witness: CompiledBilateralDeal,
}

impl VerifiedBilateralDeal {
    /// Verifies both party signatures (`JwsArtifactTyp::A2aNegotiationProposal`), opposite
    /// `Buyer`/`Seller` roles, distinct verifying keys & `signer_kid`s, `parent_proposal_hash`
    /// linkage, exact parameter equality, `governance_policy_hash` parity, live timestamps, and
    /// unspent status before minting [`CompiledBilateralDeal`] (`RT-04`).
    pub fn verify(
        parent_offer: &NegotiationProposal,
        accept_proposal: &NegotiationProposal,
        parent_vk: &[u8; 32],
        accept_vk: &[u8; 32],
        expected_policy_hash: &str,
        now_unix: u64,
        spent_deals: &SpentDealLedger,
    ) -> Result<Self, WebMcpGateError> {
        let _ = CanonicalHex64::parse(expected_policy_hash)?;
        if parent_vk == accept_vk
            || parent_offer.signer_kid == accept_proposal.signer_kid
            || parent_offer.proposer_agent_id == accept_proposal.proposer_agent_id
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "bilateral deal compilation requires distinct Buyer and Seller keys and principals (RT-04)".to_string(),
            });
        }
        if !matches!(
            parent_offer.action,
            NegotiationAction::Offer | NegotiationAction::CounterOffer
        ) {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "parent_offer must be Offer or CounterOffer, got {:?}",
                    parent_offer.action
                ),
            });
        }
        if accept_proposal.action != NegotiationAction::Accept {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "accept_proposal must be NegotiationAction::Accept, got {:?}",
                    accept_proposal.action
                ),
            });
        }
        if parent_offer.proposer_role == accept_proposal.proposer_role {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason:
                    "parent_offer and accept_proposal must have opposite Buyer/Seller roles (RT-04)"
                        .to_string(),
            });
        }
        if parent_offer.negotiation_id != accept_proposal.negotiation_id {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "parent_offer and accept_proposal negotiation_id mismatch".to_string(),
            });
        }
        if parent_offer.governance_policy_hash != expected_policy_hash
            || accept_proposal.governance_policy_hash != expected_policy_hash
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason:
                    "bilateral deal proposals do not match expected governance_policy_hash (RT-04)"
                        .to_string(),
            });
        }

        let parent_hash = parent_offer.verify_signature(parent_vk)?;
        let accept_hash = accept_proposal.verify_signature(accept_vk)?;

        if accept_proposal.parent_proposal_hash.as_deref() != Some(parent_hash.as_str()) {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "accept_proposal.parent_proposal_hash does not match verified parent_offer SHA-256 (RT-04)".to_string(),
            });
        }
        if accept_proposal.parameters != parent_offer.parameters {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason:
                    "accept_proposal.parameters must equal parent_offer.parameters verbatim (RT-04)"
                        .to_string(),
            });
        }
        let _ = validate_currency_code(&accept_proposal.parameters.currency)?;

        if now_unix >= parent_offer.expires_at_unix || now_unix >= accept_proposal.expires_at_unix {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "cannot compile expired parent_offer or accept_proposal (RT-04)"
                    .to_string(),
            });
        }

        let already_spent = spent_deals.is_spent_at(&accept_hash, now_unix)
            || spent_deals.is_negotiation_spent_at(&accept_proposal.negotiation_id, now_unix);
        if already_spent {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: accept_hash,
                reason: "accepted negotiation deal has already been spent (RT-04)".to_string(),
            });
        }

        let accept_digest = CanonicalHex64::parse(&accept_hash)?;
        let witness = decide_bilateral_deal_compilation(
            accept_digest.to_bytes(),
            true,
            parent_offer.proposer_role != accept_proposal.proposer_role,
            parent_offer.round,
            accept_proposal.round,
            accept_proposal.parameters == parent_offer.parameters,
            parent_offer.expires_at_unix,
            accept_proposal.expires_at_unix,
            now_unix,
            already_spent,
        )
        .map_err(|e| e.into_gate_error(&accept_hash))?;

        Ok(Self {
            parent_offer: parent_offer.clone(),
            accept_proposal: accept_proposal.clone(),
            parent_proposal_hash_sha256: parent_hash,
            accepted_proposal_hash_sha256: accept_hash,
            witness,
        })
    }

    #[must_use]
    pub const fn parent_offer(&self) -> &NegotiationProposal {
        &self.parent_offer
    }

    #[must_use]
    pub const fn accept_proposal(&self) -> &NegotiationProposal {
        &self.accept_proposal
    }

    #[must_use]
    pub fn parent_proposal_hash_sha256(&self) -> &str {
        &self.parent_proposal_hash_sha256
    }

    #[must_use]
    pub fn accepted_proposal_hash_sha256(&self) -> &str {
        &self.accepted_proposal_hash_sha256
    }

    #[must_use]
    pub const fn witness(&self) -> &CompiledBilateralDeal {
        &self.witness
    }

    #[must_use]
    pub const fn buyer_proposal(&self) -> &NegotiationProposal {
        match self.parent_offer.proposer_role {
            NegotiationRole::Buyer => &self.parent_offer,
            NegotiationRole::Seller => &self.accept_proposal,
        }
    }

    #[must_use]
    pub const fn seller_proposal(&self) -> &NegotiationProposal {
        match self.parent_offer.proposer_role {
            NegotiationRole::Seller => &self.parent_offer,
            NegotiationRole::Buyer => &self.accept_proposal,
        }
    }
}

/// Intermediate split-key [`CartMandate`] draft signed exclusively by the Merchant
/// (`JwsArtifactTyp::Ap2CartMerchantAuth`), awaiting Buyer countersignature (`RT-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerchantSignedCartDraft {
    pub cart: CartMandate,
    pub checkout_hash_sha256: String,
}

/// Step 1 of Split-Key Bilateral Deal Compilation (`RT-04`):
/// Takes **only** `merchant_signer`, caps `cart.expires_at_unix <= min(parent.exp, accept.exp)`,
/// embeds [`NegotiatedCommercialTerms`] + `accepted_proposal_hash_sha256` inside unsigned cart
/// claims, records the deal as single-spend in `spent_deals`, and produces a Merchant-signed
/// [`MerchantSignedCartDraft`].
#[allow(clippy::too_many_arguments)]
pub fn compile_merchant_cart_draft(
    deal: &VerifiedBilateralDeal,
    intent_hash_sha256: &CanonicalHex64,
    merchant_id: &PrincipalId,
    merchant_origin: &CanonicalOrigin,
    buyer_kid: &str,
    cart_expires_at_unix: u64,
    merchant_signer: &Ed25519Identity,
    spent_deals: &mut SpentDealLedger,
) -> Result<MerchantSignedCartDraft, WebMcpGateError> {
    let default_cart_id = format!("cart-{}", deal.accept_proposal.proposal_id);
    let default_quote_id = format!("quote-{}", deal.accept_proposal.proposal_id);
    let state_version = u64::from(deal.accept_proposal.round).max(1);
    compile_merchant_cart_draft_with_ids(
        deal,
        intent_hash_sha256,
        &default_cart_id,
        &default_quote_id,
        merchant_id,
        merchant_origin,
        buyer_kid,
        state_version,
        0,
        cart_expires_at_unix,
        merchant_signer,
        spent_deals,
    )
}

/// Extended variant of [`compile_merchant_cart_draft`] accepting explicit `cart_id`, `quote_id`,
/// `state_version`, and `now_unix` (`RT-04`).
#[allow(clippy::too_many_arguments)]
pub fn compile_merchant_cart_draft_with_ids(
    deal: &VerifiedBilateralDeal,
    intent_hash_sha256: &CanonicalHex64,
    cart_id: &str,
    quote_id: &str,
    merchant_id: &PrincipalId,
    merchant_origin: &CanonicalOrigin,
    buyer_kid: &str,
    state_version: u64,
    now_unix: u64,
    cart_expires_at_unix: u64,
    merchant_signer: &Ed25519Identity,
    spent_deals: &mut SpentDealLedger,
) -> Result<MerchantSignedCartDraft, WebMcpGateError> {
    if cart_id.trim().is_empty() || quote_id.trim().is_empty() || buyer_kid.trim().is_empty() {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "cart_id, quote_id, and buyer_kid must not be empty".to_string(),
        });
    }
    if state_version == 0 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CartMandate state_version must be >= 1".to_string(),
        });
    }
    if cart_expires_at_unix == 0 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CartMandate expires_at_unix must be > 0".to_string(),
        });
    }
    if merchant_signer.kid() == buyer_kid {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "split-key compilation requires distinct merchant_kid and buyer_kid (RT-04)"
                .to_string(),
        });
    }
    if deal.seller_proposal().signer_kid != merchant_signer.kid() {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "merchant_signer kid '{}' does not match Seller negotiation proposal signer_kid '{}'",
                merchant_signer.kid(),
                deal.seller_proposal().signer_kid
            ),
        });
    }
    if deal.buyer_proposal().signer_kid != buyer_kid {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "buyer_kid '{buyer_kid}' does not match Buyer negotiation proposal signer_kid '{}'",
                deal.buyer_proposal().signer_kid
            ),
        });
    }

    let max_deal_expiry = deal
        .parent_offer
        .expires_at_unix
        .min(deal.accept_proposal.expires_at_unix);
    let capped_expires_at = cart_expires_at_unix.min(max_deal_expiry);
    if capped_expires_at == 0 || now_unix >= capped_expires_at {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "capped CartMandate expires_at_unix is already expired (RT-04)".to_string(),
        });
    }

    let params = &deal.accept_proposal.parameters;
    params.verify_checked_math()?;
    let list_subtotal = params
        .quantity
        .checked_mul(params.list_unit_price_minor)
        .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
            reason: "CartMandate list subtotal multiplication overflow".to_string(),
        })?;
    let discount_minor = list_subtotal
        .checked_sub(params.subtotal_minor)
        .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
            reason: "CartMandate discount_minor subtraction underflow".to_string(),
        })?;
    let (k_gross, k_net_sub, k_total) = compute_calibrated_cart_totals(
        params.list_unit_price_minor,
        params.quantity,
        discount_minor,
        params.tax_minor,
    )
    .map_err(|e| e.into_gate_error("compile_merchant_cart_draft"))?;
    if k_gross != list_subtotal
        || k_net_sub != params.subtotal_minor
        || k_total != params.total_minor
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "verified kernel cart conservation mismatch during compilation".to_string(),
        });
    }

    let mut cart = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: cart_id.to_string(),
        quote_id: quote_id.to_string(),
        intent_hash_sha256: intent_hash_sha256.as_str().to_string(),
        merchant_id: merchant_id.as_str().to_string(),
        merchant_origin: merchant_origin.as_str().to_string(),
        state_version,
        line_items: vec![SalesLineItem {
            sku: params.sku.clone(),
            name: params.item_name.clone(),
            category: params.category.clone(),
            quantity: params.quantity,
            unit_price_minor: params.list_unit_price_minor,
            subtotal_minor: list_subtotal,
        }],
        discount_minor,
        tax_minor: params.tax_minor,
        total_amount_minor: params.total_minor,
        currency: params.currency.clone(),
        expires_at_unix: capped_expires_at,
        accepted_proposal_hash_sha256: Some(deal.accepted_proposal_hash_sha256.clone()),
        negotiated_terms: Some(NegotiatedCommercialTerms {
            negotiation_id: Some(deal.accept_proposal.negotiation_id.clone()),
            governance_policy_hash: Some(deal.accept_proposal.governance_policy_hash.clone()),
            payment_net_days: params.payment_net_days,
            delivery_sla_days: params.delivery_sla_days,
            warranty_months: params.warranty_months,
        }),
        merchant_kid: merchant_signer.kid().to_string(),
        merchant_authorization_jws: String::new(),
        buyer_kid: buyer_kid.to_string(),
        buyer_confirmation_jws: String::new(),
    };

    let checkout_hash_sha256 = cart.sign_merchant(merchant_signer)?;

    // Mark spent ONLY after signing succeeds so failed drafts never brick the deal (`RT-37` / `RT-04`).
    spent_deals.record_spent(
        &deal.accept_proposal.negotiation_id,
        &deal.accepted_proposal_hash_sha256,
        now_unix,
    )?;

    Ok(MerchantSignedCartDraft {
        cart,
        checkout_hash_sha256,
    })
}

/// Step 2 of Split-Key Bilateral Deal Compilation (`RT-04`):
/// Takes **only** `buyer_signer`, verifies the Merchant's `Ap2CartMerchantAuth` JWS signature and
/// exact commercial-term fidelity against `deal`, and attaches the Buyer's `Ap2CartBuyerConfirm`
/// countersignature without ever holding the Merchant's private key.
pub fn buyer_countersign_cart_draft(
    mut draft: MerchantSignedCartDraft,
    deal: &VerifiedBilateralDeal,
    merchant_vk: &[u8; 32],
    buyer_signer: &Ed25519Identity,
    now_unix: u64,
) -> Result<CartMandate, WebMcpGateError> {
    if now_unix >= deal.parent_offer.expires_at_unix
        || now_unix >= deal.accept_proposal.expires_at_unix
        || now_unix >= draft.cart.expires_at_unix
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "cannot countersign expired deal or MerchantSignedCartDraft (RT-04)"
                .to_string(),
        });
    }
    if draft.cart.expires_at_unix
        > deal
            .parent_offer
            .expires_at_unix
            .min(deal.accept_proposal.expires_at_unix)
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "MerchantSignedCartDraft expires_at_unix exceeds bilateral proposal expiry cap (RT-04)".to_string(),
        });
    }
    if draft.cart.buyer_kid != buyer_signer.kid()
        || deal.buyer_proposal().signer_kid != buyer_signer.kid()
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "buyer_signer kid does not match draft.cart.buyer_kid or Buyer negotiation proposal (RT-04)".to_string(),
        });
    }
    if draft.cart.merchant_kid != deal.seller_proposal().signer_kid {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "draft.cart.merchant_kid does not match Seller negotiation proposal (RT-04)"
                .to_string(),
        });
    }
    if draft.cart.accepted_proposal_hash_sha256.as_deref()
        != Some(deal.accepted_proposal_hash_sha256())
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "draft.cart.accepted_proposal_hash_sha256 mismatch against VerifiedBilateralDeal (RT-04)".to_string(),
        });
    }

    let params = &deal.accept_proposal.parameters;
    let expected_terms = NegotiatedCommercialTerms {
        negotiation_id: Some(deal.accept_proposal.negotiation_id.clone()),
        governance_policy_hash: Some(deal.accept_proposal.governance_policy_hash.clone()),
        payment_net_days: params.payment_net_days,
        delivery_sla_days: params.delivery_sla_days,
        warranty_months: params.warranty_months,
    };
    if draft.cart.negotiated_terms.as_ref() != Some(&expected_terms) {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason:
                "draft.cart.negotiated_terms tampered relative to VerifiedBilateralDeal (RT-24)"
                    .to_string(),
        });
    }
    if draft.cart.line_items.len() != 1
        || draft.cart.line_items[0].sku != params.sku
        || draft.cart.line_items[0].name != params.item_name
        || draft.cart.line_items[0].category != params.category
        || draft.cart.line_items[0].quantity != params.quantity
        || draft.cart.line_items[0].unit_price_minor != params.list_unit_price_minor
        || draft.cart.tax_minor != params.tax_minor
        || draft.cart.total_amount_minor != params.total_minor
        || draft.cart.currency != params.currency
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "MerchantSignedCartDraft line item or total tampered relative to VerifiedBilateralDeal (RT-04)".to_string(),
        });
    }

    let verified_hash = draft
        .cart
        .verify_merchant_draft_signature(merchant_vk, now_unix)?;
    if verified_hash != draft.checkout_hash_sha256 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "MerchantSignedCartDraft checkout_hash_sha256 mismatch".to_string(),
        });
    }

    draft.cart.sign_buyer(buyer_signer)?;
    Ok(draft.cart)
}

/// System-1 fast triage decision enforced as a strictly one-way tightening safety ratchet (`RT-49`).
///
/// Even when [`System1TriageDecision::PassToDeterministicGate`] is returned, the downstream
/// deterministic System-2 Rust gate (`verify_ap2_checkout_gate` / `NegotiationArbiter`) still
/// enforces every cryptographic mandate, HNP ceiling, and governance rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum System1TriageDecision {
    PassToDeterministicGate,
    ForceHitlEscalation,
    HaltAndRequote,
}

/// Evaluates the System-1 pre-checkout triage signals as a strictly tightening-only safety ratchet:
/// timeouts, redlines, low legal confidence (`< 9_500` bps), elevated manipulation (`> 2_500` bps),
/// or elevated anomaly (`> 2_000` bps / `>= 7_000` bps) can only escalate or halt — never relax
/// deterministic System-2 gates.
#[must_use]
pub const fn evaluate_system1_one_way_ratchet(
    anomaly_risk_bps: u16,
    has_legal_redline: bool,
    legal_confidence_bps: u16,
    manipulation_risk_bps: u16,
    timed_out: bool,
) -> System1TriageDecision {
    if timed_out {
        return System1TriageDecision::ForceHitlEscalation;
    }
    if anomaly_risk_bps >= 7_000 {
        return System1TriageDecision::HaltAndRequote;
    }
    if has_legal_redline || legal_confidence_bps < 9_500 {
        return System1TriageDecision::ForceHitlEscalation;
    }
    if anomaly_risk_bps > 2_000 || manipulation_risk_bps > 2_500 {
        return System1TriageDecision::ForceHitlEscalation;
    }
    System1TriageDecision::PassToDeterministicGate
}

/// Hardened bilateral convenience wrapper delegating strictly through [`VerifiedBilateralDeal::verify`],
/// [`compile_merchant_cart_draft_with_ids`], and [`buyer_countersign_cart_draft`] (`RT-04`).
///
/// Rejects unsigned, unilateral, expired, role-colliding, policy-mismatched, or replayed proposals
/// fail-closed. For zero-shared-custody production deployments, invoke [`compile_merchant_cart_draft`]
/// on the Merchant host and [`buyer_countersign_cart_draft`] on the Buyer host separately.
#[allow(clippy::too_many_arguments)]
pub fn compile_accepted_proposal_to_cart_mandate(
    parent_offer: &NegotiationProposal,
    accepted_proposal: &NegotiationProposal,
    expected_policy_hash: &str,
    intent_hash_sha256: &str,
    cart_id: &str,
    quote_id: &str,
    merchant_id: &str,
    merchant_origin: &str,
    state_version: u64,
    now_unix: u64,
    expires_at_unix: u64,
    merchant_identity: &Ed25519Identity,
    buyer_identity: &Ed25519Identity,
    spent_deals: &mut SpentDealLedger,
) -> Result<CartMandate, WebMcpGateError> {
    let (parent_vk, accept_vk) = match parent_offer.proposer_role {
        NegotiationRole::Buyer => (
            buyer_identity.verifying_key_bytes(),
            merchant_identity.verifying_key_bytes(),
        ),
        NegotiationRole::Seller => (
            merchant_identity.verifying_key_bytes(),
            buyer_identity.verifying_key_bytes(),
        ),
    };
    let deal = VerifiedBilateralDeal::verify(
        parent_offer,
        accepted_proposal,
        &parent_vk,
        &accept_vk,
        expected_policy_hash,
        now_unix,
        spent_deals,
    )?;
    let intent_hex = CanonicalHex64::parse(intent_hash_sha256).map_err(|_| {
        WebMcpGateError::NegotiationPolicyViolation {
            reason: "intent_hash_sha256 must be a 64-character lowercase hex SHA-256 digest"
                .to_string(),
        }
    })?;
    let merchant_pid = PrincipalId::parse(merchant_id).map_err(|e| {
        WebMcpGateError::NegotiationPolicyViolation {
            reason: format!("invalid merchant_id: {e}"),
        }
    })?;
    let origin = CanonicalOrigin::parse(merchant_origin).map_err(|e| {
        WebMcpGateError::NegotiationPolicyViolation {
            reason: format!("invalid merchant_origin: {e}"),
        }
    })?;

    let draft = compile_merchant_cart_draft_with_ids(
        &deal,
        &intent_hex,
        cart_id,
        quote_id,
        &merchant_pid,
        &origin,
        buyer_identity.kid(),
        state_version,
        now_unix,
        expires_at_unix,
        merchant_identity,
        spent_deals,
    )?;
    buyer_countersign_cart_draft(
        draft,
        &deal,
        &merchant_identity.verifying_key_bytes(),
        buyer_identity,
        now_unix,
    )
}
