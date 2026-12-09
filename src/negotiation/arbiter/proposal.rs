use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::a2a::{A2aArtifact, TaskState};
use crate::attestation::{Ed25519Identity, JwsArtifactTyp, verify_detached_jws_with_typ_and_kid};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::sales::CartMandate;
use crate::types::{BoundedLruMap, CanonicalHex64, CanonicalOrigin, CompanyId, PrincipalId};
use crate::unicode_guard::{is_disallowed_control_char, is_invisible_or_bidi_char};

use crate::negotiation::*;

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
pub(in crate::negotiation) struct UnsignedNegotiationProposalClaims<'a> {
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
    pub(in crate::negotiation) fn unsigned_claims(&self) -> UnsignedNegotiationProposalClaims<'_> {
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

    pub(super) fn validate_envelope_identifiers(&self) -> Result<(), WebMcpGateError> {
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

    /// Verifies signature, identifier hygiene, checked math, AND strict non-expiry against
    /// mandatory non-zero `now_unix` (`now_unix > 0 && now_unix < self.expires_at_unix`, `RT2-03`).
    pub fn verify_signature_at(
        &self,
        expected_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::AttestationError(
                "NegotiationProposal verification requires non-zero now_unix (RT2-03)".to_string(),
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::AttestationError(
                "NegotiationProposal is expired (RT2-03)".to_string(),
            ));
        }
        self.verify_signature(expected_vk)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::negotiation) struct UnsignedDoaHitlApprovalTicketClaims<'a> {
    ticket_id: &'a str,
    negotiation_id: &'a str,
    round: u32,
    proposal_hash_sha256: &'a str,
    governance_policy_hash: &'a str,
    approved_doa_tier: DoaApprovalTier,
    issued_at_unix: u64,
    expires_at_unix: u64,
    approver_kid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    counterparty_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_approved_discount_bps: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_approved_total_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rationale_digest_blake3: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EscalatedNegotiationMoveHashPayload<'a> {
    pub(super) negotiation_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) parent_proposal_hash: Option<&'a str>,
    pub(super) round: u32,
    pub(super) proposer_agent_id: &'a str,
    pub(super) proposer_role: NegotiationRole,
    pub(super) action: NegotiationAction,
    pub(super) parameters: &'a NegotiationParameterVector,
    pub(super) sanitized_rationale_digest_blake3: &'a str,
    pub(super) governance_policy_hash: &'a str,
}

/// Scoped DoA approver key record binding an approver's Ed25519 verifying key to a specific
/// tenant [`CompanyId`], optional allowed `policy_id` set, and maximum approval tier (`RT2-27`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoaApproverKeyRecord {
    #[serde(alias = "approver_kid")]
    pub approver_kid: String,
    #[serde(alias = "company_id")]
    pub company_id: CompanyId,
    #[serde(default, alias = "allowed_policy_ids")]
    pub allowed_policy_ids: BTreeSet<String>,
    #[serde(alias = "max_tier")]
    pub max_tier: DoaApprovalTier,
    #[serde(alias = "verifying_key")]
    pub verifying_key: [u8; 32],
}

const MAX_SPENT_DOA_TICKETS_PER_TENANT: usize = 4_096;
const SPENT_DOA_TICKET_MIN_TTL_SECS: u64 = 7 * 86_400;
const SPENT_DOA_TICKET_CLOCK_SKEW_SECS: u64 = 60;

/// Non-evicting per-tenant ledger tracking consumed [`DoaHitlApprovalTicket`] IDs across session
/// eviction boundaries (`RT2-27`).
#[derive(Debug, Clone, Default)]
pub struct SpentDoaTicketLedger {
    by_company: BTreeMap<CompanyId, BoundedLruMap<String, u64>>,
}

impl SpentDoaTicketLedger {
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_company: BTreeMap::new(),
        }
    }

    /// Returns `true` if `ticket_id` is currently recorded as spent for `company_id` at `now_unix`.
    #[must_use]
    pub fn is_spent(&self, company_id: &CompanyId, ticket_id: &str, now_unix: u64) -> bool {
        let Some(map) = self.by_company.get(company_id) else {
            return false;
        };
        let key = ticket_id.to_string();
        if let Some(&retain_until) = map.get_at(&key, now_unix) {
            now_unix == 0 || now_unix < retain_until
        } else {
            false
        }
    }

    /// Atomically marks `ticket_id` as spent for `company_id` using fail-closed
    /// `try_insert_no_live_eviction`, retaining the marker until
    /// `max(now_unix + 7d, ticket_expires_at_unix + 60s)` (`RT2-27`).
    pub fn record_spent(
        &mut self,
        company_id: &CompanyId,
        ticket_id: &str,
        now_unix: u64,
        ticket_expires_at_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "SpentDoaTicketLedger requires non-zero now_unix (RT2-27)".to_string(),
            });
        }
        validate_negotiation_field_hygiene_bounded(
            "doa_ticket.ticket_id",
            ticket_id,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        let map = self
            .by_company
            .entry(company_id.clone())
            .or_insert_with(|| {
                BoundedLruMap::new(
                    MAX_SPENT_DOA_TICKETS_PER_TENANT,
                    SPENT_DOA_TICKET_MIN_TTL_SECS,
                )
            });
        let key = ticket_id.to_string();
        if let Some(&retain_until) = map.get_at(&key, now_unix)
            && now_unix < retain_until
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: key,
                reason: "DoaHitlApprovalTicket has already been spent in tenant ledger (RT2-27)"
                    .to_string(),
            });
        }
        let retain_until = now_unix
            .saturating_add(SPENT_DOA_TICKET_MIN_TTL_SECS)
            .max(ticket_expires_at_unix.saturating_add(SPENT_DOA_TICKET_CLOCK_SKEW_SECS));
        let _ = map.try_insert_no_live_eviction(
            key,
            retain_until,
            now_unix,
            "SpentDoaTicketLedger::by_company",
        )?;
        Ok(())
    }
}

/// Cryptographically signed Human-In-The-Loop Delegation of Authority (DoA) approval ticket
/// ([`JwsArtifactTyp::A2aDoaHitlTicket`], JOSE `typ = "a2a-doa-hitl-ticket+jws"`) binding a
/// specific escalated negotiation move (`negotiation_id`, `round`, `proposal_hash_sha256`,
/// `governance_policy_hash`, `approved_doa_tier`, `approver_kid`, `expires_at_unix`, plus optional
/// `counterparty_id`, `max_approved_discount_bps`, `max_approved_total_minor`, and
/// `rationale_digest_blake3`) so an advisor cannot bypass [`NegotiationDecision::EscalateToHitl`]
/// without human signing, substitute rationale post-approval, or replay an approval across altered
/// parameters, counterparties, or sessions (`RT-41`, `RT2-09`, `RT2-27`).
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
    #[serde(
        default,
        alias = "counterparty_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub counterparty_id: Option<String>,
    #[serde(
        default,
        alias = "max_approved_discount_bps",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_approved_discount_bps: Option<u16>,
    #[serde(
        default,
        alias = "max_approved_total_minor",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_approved_total_minor: Option<u64>,
    #[serde(
        default,
        alias = "rationale_digest_blake3",
        skip_serializing_if = "Option::is_none"
    )]
    pub rationale_digest_blake3: Option<String>,
    #[serde(default, alias = "detached_jws")]
    pub detached_jws: String,
}

impl DoaHitlApprovalTicket {
    pub(in crate::negotiation) fn unsigned_claims(
        &self,
    ) -> UnsignedDoaHitlApprovalTicketClaims<'_> {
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
            counterparty_id: self.counterparty_id.as_deref(),
            max_approved_discount_bps: self.max_approved_discount_bps,
            max_approved_total_minor: self.max_approved_total_minor,
            rationale_digest_blake3: self.rationale_digest_blake3.as_deref(),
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
        if let Some(ref cp) = self.counterparty_id {
            let _ = validate_negotiation_principal_id("doa_ticket.counterparty_id", cp)?;
        }
        if let Some(max_disc) = self.max_approved_discount_bps
            && max_disc > BPS_DENOMINATOR
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "DoaHitlApprovalTicket max_approved_discount_bps exceeds 10000".to_string(),
            });
        }
        if let Some(ref digest) = self.rationale_digest_blake3 {
            let _ = CanonicalHex64::parse(digest)?;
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
            counterparty_id: None,
            max_approved_discount_bps: None,
            max_approved_total_minor: None,
            rationale_digest_blake3: None,
            detached_jws: String::new(),
        };
        ticket.sign_with(approver)?;
        Ok(ticket)
    }

    /// Constructs and cryptographically seals a fully scoped [`DoaHitlApprovalTicket`] binding
    /// `counterparty_id`, `max_approved_discount_bps`, `max_approved_total_minor`, and
    /// `rationale_digest_blake3` in addition to session/round/policy/proposal hashes (`RT2-27`).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_and_sign_scoped(
        ticket_id: impl Into<String>,
        negotiation_id: impl Into<String>,
        round: u32,
        proposal_hash_sha256: impl Into<String>,
        governance_policy_hash: impl Into<String>,
        approved_doa_tier: DoaApprovalTier,
        counterparty_id: &PrincipalId,
        max_approved_discount_bps: u16,
        max_approved_total_minor: u64,
        rationale_digest_blake3: &CanonicalHex64,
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
            counterparty_id: Some(counterparty_id.as_str().to_string()),
            max_approved_discount_bps: Some(max_approved_discount_bps),
            max_approved_total_minor: Some(max_approved_total_minor),
            rationale_digest_blake3: Some(rationale_digest_blake3.as_str().to_string()),
            detached_jws: String::new(),
        };
        ticket.sign_with(approver)?;
        Ok(ticket)
    }

    /// Verifies ticket field hygiene, non-expiration against mandatory non-zero `now_unix`,
    /// detached Ed25519 JWS signature with explicit [`JwsArtifactTyp::A2aDoaHitlTicket`], and JOSE
    /// `kid` binding (`RT-41`, `RT2-09`, `RT2-27`).
    pub fn verify_signature(
        &self,
        expected_approver_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::AttestationError(
                "DoaHitlApprovalTicket verification requires non-zero now_unix (RT2-09)"
                    .to_string(),
            ));
        }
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
