use std::fmt;
use std::sync::Arc;

use serde_json::json;

use crate::a2a::{A2aArtifact, A2aPart, EXT_AP2_A2A_V1, EXT_UCP_AP2_MANDATE, TaskState};
use crate::attestation::Ed25519Identity;
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::types::{CanonicalHex64, PrincipalId};
use crate::verified_kernel::KernelDoaTier;

use super::counter_and_hitl::{
    max_discount_bps_preserving_min_unit, min_discount_bps_meeting_max_unit,
};
use super::proposal::EscalatedNegotiationMoveHashPayload;
use crate::negotiation::*;

/// Quantization grid (`250 bps == 2.5%`) for [`GuidanceBand`] threshold transitions (`RT2-47`).
const GUIDANCE_BAND_QUANTIZATION_BPS: u16 = 250;

pub(super) fn generate_csprng_concession_jitter_key() -> Result<[u8; 32], WebMcpGateError> {
    // Seeded from OS CSPRNG (`getrandom`) so Behavioral-DP concession jitter and GuidanceBand
    // threshold jitter are 100% unpredictable and statistically independent of private reservation
    // bounds (`RT2-26`, `SOTA-08`).
    let mut key = [0_u8; 32];
    getrandom::getrandom(&mut key).map_err(|e| WebMcpGateError::NegotiationPolicyViolation {
        reason: format!("CSPRNG failed while generating concession jitter key (RT2-26): {e}"),
    })?;
    if key == [0_u8; 32] {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CSPRNG returned all-zero concession jitter key (RT2-26)".to_string(),
        });
    }
    Ok(key)
}

/// Strictly quantizes a Seller discount onto the `25 bps` Behavioral-DP grid within
/// `[min_allowed, max_allowed]`, returning `None` (clean walk-away) whenever no grid multiple
/// exists inside the admissible interval so off-grid 1-bps reservation floors never leak (`RT2-26`).
pub(super) fn quantize_seller_discount_on_grid(
    target: u16,
    min_allowed: u16,
    max_allowed: u16,
) -> Option<u16> {
    let tick = CONCESSION_TICK_QUANTIZATION_BPS;
    let min_q = min_allowed.div_ceil(tick).saturating_mul(tick);
    let max_q = (max_allowed / tick) * tick;
    if min_q > max_q {
        return None;
    }
    let clamped = target.clamp(min_q, max_q);
    let q_down = (clamped / tick) * tick;
    if q_down >= min_q && q_down <= max_q {
        Some(q_down)
    } else {
        Some(min_q)
    }
}

/// Strictly quantizes a Buyer discount onto the `25 bps` Behavioral-DP grid within
/// `[min_allowed, max_allowed]`, returning `None` (clean walk-away) whenever no grid multiple
/// exists inside the admissible interval so off-grid 1-bps BATNA ceilings never leak (`RT2-26`).
pub(super) fn quantize_buyer_discount_on_grid(
    target: u16,
    min_allowed: u16,
    max_allowed: u16,
) -> Option<u16> {
    let tick = CONCESSION_TICK_QUANTIZATION_BPS;
    let min_q = min_allowed.div_ceil(tick).saturating_mul(tick);
    let max_q = (max_allowed / tick) * tick;
    if min_q > max_q {
        return None;
    }
    let clamped = target.clamp(min_q, max_q);
    let q_down = (clamped / tick) * tick;
    let q_up = clamped.div_ceil(tick).saturating_mul(tick);
    if q_down >= min_q && q_down <= max_q {
        Some(q_down)
    } else if q_up >= min_q && q_up <= max_q {
        Some(q_up)
    } else {
        Some(min_q)
    }
}

/// Deterministic System-2 Rust Negotiation Arbiter enforcing zero-knowledge BATNA boundaries,
/// true GAAP gross-margin floors, gross-list DoA monotonicity, conjunctive Give-Get reciprocity,
/// concession decay, `SOTA-08` quantized keyed-BLAKE3 step jitter, outbound DLP, mandatory
/// fallible inbound OWASP ASI07 classification, and hash-chained Ed25519 signing.
#[derive(Clone)]
pub struct NegotiationArbiter {
    pub(super) batna: BatnaEnvelope,
    pub(super) governance_policy: SalesGovernancePolicy,
    pub(super) utility_model: MultiAttributeUtilityModel,
    pub(super) anchor_low_minor: u64,
    pub(super) anchor_high_minor: u64,
    pub(super) classifier: Arc<dyn SemanticRiskClassifier>,
    pub(super) policy_give_get_rules: Vec<GiveGetPolicyRule>,
    pub(super) max_seller_warranty_months: Option<u16>,
    pub(super) jitter_key: [u8; 32],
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
        let jitter_key = generate_csprng_concession_jitter_key()?;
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

    pub(super) fn evaluate_arbiter_governance(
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

    pub(super) fn compute_concession_jitter_bps(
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
                    // Quantize and jitter `GuidanceBand` flip thresholds to `250 bps` steps so
                    // exact 1-bps `min_utility_bps` boundaries are not exposed (`RT2-47`).
                    let q_step = GUIDANCE_BAND_QUANTIZATION_BPS;
                    let mut band_payload = Vec::with_capacity(session.negotiation_id.len() + 20);
                    band_payload.extend_from_slice(b"guidance-band:");
                    band_payload.extend_from_slice(session.negotiation_id.as_bytes());
                    band_payload.extend_from_slice(&session.current_round.to_le_bytes());
                    let band_prf = blake3::keyed_hash(&self.jitter_key, &band_payload);
                    let band_jitter = if (band_prf.as_bytes()[0] & 1) == 0 {
                        0_u16
                    } else {
                        q_step
                    };
                    let min_u_q = self
                        .batna
                        .min_utility_bps
                        .div_ceil(q_step)
                        .saturating_mul(q_step)
                        .saturating_add(band_jitter)
                        .min(BPS_DENOMINATOR);
                    let u_q = (u / q_step) * q_step;
                    if batna_ok && u_q >= min_u_q {
                        GuidanceBand::HoldFirm
                    } else if max_rounds_remaining == 1 {
                        if u_q.saturating_add(2_000) < min_u_q {
                            GuidanceBand::WalkawayBatna
                        } else {
                            GuidanceBand::FinalConcession
                        }
                    } else if u_q >= min_u_q.saturating_sub(1_500) {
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

    /// Computes the canonical 64-char lowercase hex BLAKE3 digest over the sanitized advisor
    /// rationale bound into [`DoaHitlApprovalTicket::rationale_digest_blake3`] and
    /// [`EscalatedNegotiationMoveHashPayload`] (`RT2-27`).
    pub fn compute_escalated_rationale_digest_blake3(
        rationale: &str,
    ) -> Result<CanonicalHex64, WebMcpGateError> {
        let clean_rationale = sanitize_negotiation_text_with_classifier(
            "advisor_move.rationale",
            rationale,
            &DeterministicHeuristicClassifier,
        )?;
        let digest = blake3::hash(clean_rationale.as_bytes())
            .to_hex()
            .to_string();
        CanonicalHex64::parse(&digest)
    }

    /// Computes the canonical 64-char lowercase hex SHA-256 digest over an escalated advisor move
    /// (`negotiation_id`, `parent_proposal_hash`, `round`, `proposer_agent_id`, `proposer_role`,
    /// `action`, `parameters`, `sanitized_rationale_digest_blake3`, and recomputed
    /// `governance_policy_hash`) bound into [`DoaHitlApprovalTicket::proposal_hash_sha256`]
    /// (`RT-41`, `RT2-27`).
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
        let rationale_digest =
            Self::compute_escalated_rationale_digest_blake3(&advisor_move.rationale)?;
        let payload = EscalatedNegotiationMoveHashPayload {
            negotiation_id: &session.negotiation_id,
            parent_proposal_hash: session.last_proposal_hash.as_deref(),
            round: next_round,
            proposer_agent_id: &session.agent_id,
            proposer_role: self.batna.role,
            action: advisor_move.action,
            parameters: &advisor_move.proposed_parameters,
            sanitized_rationale_digest_blake3: rationale_digest.as_str(),
            governance_policy_hash: &policy_hash,
        };
        jcs_sha256_hex(&payload)
    }

    pub(super) fn enforce_concession_progress_and_deadlock(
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
            let rationale_digest =
                Self::compute_escalated_rationale_digest_blake3(&advisor_move.rationale)?;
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
                        "sanitizedRationale": clean_rationale,
                        "rationaleDigestBlake3": rationale_digest.as_str(),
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
                    "rationaleDigestBlake3": rationale_digest.as_str(),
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
}
