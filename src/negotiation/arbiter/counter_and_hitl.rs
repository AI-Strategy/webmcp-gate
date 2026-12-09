use std::collections::BTreeMap;

use crate::attestation::Ed25519Identity;
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::sales::CartMandate;
use crate::types::{CompanyId, PrincipalId};
use crate::verified_kernel::capabilities::ValidatedNegotiationMove;
use crate::verified_kernel::{concession_cap_for_round_1indexed, decide_negotiation_move};

use super::engine::{quantize_buyer_discount_on_grid, quantize_seller_discount_on_grid};
use crate::negotiation::*;

impl NegotiationArbiter {
    pub(in crate::negotiation) fn mint_negotiation_move_witness(
        &self,
        session: &NegotiationSession,
        advisor_move: &GeminiAdvisorMove,
        next_round: u32,
        max_rounds: u32,
    ) -> Result<ValidatedNegotiationMove, WebMcpGateError> {
        // Enforce proved 1-indexed concession decay from `verified_kernel` whenever a prior self
        // offer exists (`RT2-34`).
        let round_decay_cap = concession_cap_for_round_1indexed(
            self.batna.max_concession_per_round_bps,
            self.batna.concession_decay_bps,
            next_round,
        )
        .map_err(|_| opaque_envelope_violation())?;
        if advisor_move.action != NegotiationAction::Accept
            && let Some(prev) = &session.last_self_parameters
        {
            let concession_bps = match self.batna.role {
                NegotiationRole::Seller => advisor_move
                    .proposed_parameters
                    .discount_bps
                    .saturating_sub(prev.discount_bps),
                NegotiationRole::Buyer => prev
                    .discount_bps
                    .saturating_sub(advisor_move.proposed_parameters.discount_bps),
            };
            if concession_bps > round_decay_cap {
                return Err(opaque_envelope_violation());
            }
        }

        let (buyer_max_total_minor, seller_min_unit_price_minor) =
            match self.batna.verified_reservation_limit()? {
                ReservationLimit::BuyerMaxTotalMinor(v) => (Some(v.get()), None),
                ReservationLimit::SellerMinUnitPriceMinor(v) => (None, Some(v.get())),
            };
        // Only apply Seller GAAP cost/margin floor when this arbiter's role is `Seller` (`RT2-34`).
        let seller_cost_and_min_margin_bps = match self.batna.role {
            NegotiationRole::Seller => Some((
                self.governance_policy
                    .gross_margin_floor
                    .unit_cost_basis_minor,
                self.governance_policy.gross_margin_floor.min_margin_bps,
            )),
            NegotiationRole::Buyer => None,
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
            seller_cost_and_min_margin_bps,
            buyer_max_total_minor,
            seller_min_unit_price_minor,
            &kernel_doa_policy,
        )
        .map_err(|_| opaque_envelope_violation())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sign_validated_move_proposal(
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
    /// `CfoOrVpFinance`) using a cryptographically pre-verified [`DoaHitlApprovalTicket`]
    /// ([`JwsArtifactTyp::A2aDoaHitlTicket`]), verifying ticket authenticity, non-replay, key
    /// separation (`approver_vk != agent_vk`), and move/rationale binding **before** evaluating
    /// private BATNA or GAAP margin bounds, and routing all bound checks through stateful retry
    /// lockout (`RT-41`, `RT2-09`, `RT2-27`).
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
        if now_unix == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "resume_hitl_escalated_move requires non-zero now_unix (RT2-09)"
                    .to_string(),
            });
        }
        if session.lifecycle.is_terminal() {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "session is in terminal lifecycle state and rejects HITL resume (RT2-09)"
                    .to_string(),
            });
        }
        if advisor_move.action == NegotiationAction::RejectWalkaway {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "RejectWalkaway move cannot be resumed as a signed HITL proposal"
                    .to_string(),
            });
        }

        // `RT2-09`: Verify `doa_ticket` cryptographically BEFORE evaluating private BATNA or GAAP
        // margin bounds so unauthenticated probes cannot extract 1-bit BATNA/margin oracle answers!
        let Some(ticket) = doa_ticket else {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: "doa_hitl_approver".to_string(),
                reason: format!(
                    "unapproved EscalateToHitl move for negotiation '{}' requires signed DoaHitlApprovalTicket (RT2-09)",
                    session.negotiation_id
                ),
            });
        };

        if session.spent_doa_ticket_ids.contains(&ticket.ticket_id) {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: ticket.approved_doa_tier.as_role_str().to_string(),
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
                required_role: ticket.approved_doa_tier.as_role_str().to_string(),
                reason: format!(
                    "untrusted DoaHitlApprovalTicket approver_kid '{}' for negotiation '{}'",
                    ticket.approver_kid, session.negotiation_id
                ),
            });
        };
        if approver_vk == agent_signer.verifying_key_bytes() {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: ticket.approved_doa_tier.as_role_str().to_string(),
                reason:
                    "DoA approver verifying key must be distinct from agent_signer key (RT2-27)"
                        .to_string(),
            });
        }

        ticket
            .verify_signature(&approver_vk, now_unix)
            .map_err(|e| WebMcpGateError::GovernanceEscalationRequired {
                required_role: ticket.approved_doa_tier.as_role_str().to_string(),
                reason: format!("invalid or expired DoaHitlApprovalTicket signature: {e}"),
            })?;

        let next_round = session.current_round.checked_add(1).ok_or_else(|| {
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "negotiation round counter overflow".to_string(),
            }
        })?;
        let policy_hash = self.governance_policy.compute_policy_jcs_blake3()?;
        let expected_move_hash = self.compute_escalated_move_hash_sha256(session, advisor_move)?;
        if ticket.negotiation_id != session.negotiation_id
            || ticket.round != next_round
            || ticket.governance_policy_hash != policy_hash
            || ticket.proposal_hash_sha256 != expected_move_hash
        {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: ticket.approved_doa_tier.as_role_str().to_string(),
                reason:
                    "DoaHitlApprovalTicket claim mismatch against negotiation_id, round, governance_policy_hash, or proposal_hash_sha256"
                        .to_string(),
            });
        }

        // Verify optional scoped ticket ceilings and rationale digest if present (`RT2-27`).
        if let Some(max_disc) = ticket.max_approved_discount_bps
            && advisor_move.proposed_parameters.discount_bps > max_disc
        {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: ticket.approved_doa_tier.as_role_str().to_string(),
                reason: "advisor move discount_bps exceeds DoaHitlApprovalTicket max_approved_discount_bps (RT2-27)"
                    .to_string(),
            });
        }
        if let Some(max_total) = ticket.max_approved_total_minor
            && advisor_move.proposed_parameters.total_minor > max_total
        {
            return Err(WebMcpGateError::GovernanceEscalationRequired {
                required_role: ticket.approved_doa_tier.as_role_str().to_string(),
                reason: "advisor move total_minor exceeds DoaHitlApprovalTicket max_approved_total_minor (RT2-27)"
                    .to_string(),
            });
        }
        if let Some(ref expected_rat_digest) = ticket.rationale_digest_blake3 {
            let actual_rat_digest =
                Self::compute_escalated_rationale_digest_blake3(&advisor_move.rationale)?;
            if actual_rat_digest.as_str() != expected_rat_digest {
                return Err(WebMcpGateError::GovernanceEscalationRequired {
                    required_role: ticket.approved_doa_tier.as_role_str().to_string(),
                    reason:
                        "advisor move rationale digest mismatch against DoaHitlApprovalTicket (RT2-27)"
                            .to_string(),
                });
            }
        }

        // Route all private BATNA, GAAP margin, and governance bound checks through the stateful
        // retry-lockout path (`RT2-09`).
        let decision = self.validate_and_sign_advisor_move_stateful(
            session,
            advisor_move,
            agent_signer,
            now_unix,
            classifier,
        )?;
        let required_role = match decision {
            NegotiationDecision::SignedProposal(_) => {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "Autonomous-tier moves cannot be resumed via resume_hitl_escalated_move (RT2-09)"
                        .to_string(),
                });
            }
            NegotiationDecision::WalkawayBatna { reason, .. } => {
                return Err(WebMcpGateError::NegotiationPolicyViolation { reason });
            }
            NegotiationDecision::EscalateToHitl { required_role, .. } => required_role,
        };

        let required_role_str = required_role.as_role_str().to_string();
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
            policy_hash,
            agent_signer,
            now_unix,
        )?;
        session
            .spent_doa_ticket_ids
            .insert(ticket.ticket_id.clone());
        Ok(proposal)
    }

    /// Strictly hardened HITL resume entrypoint requiring a mandatory non-optional
    /// `&DoaHitlApprovalTicket`, tenant- and policy-scoped [`DoaApproverKeyRecord`]s with key
    /// separation (`approver_vk != agent_vk`), non-evicting [`SpentDoaTicketLedger`], full
    /// counterparty/discount/total/rationale binding, and stateful retry lockout on all failed
    /// attempts (`RT2-09`, `RT2-27`).
    #[allow(clippy::too_many_arguments)]
    pub fn resume_hitl_escalated_move_verified(
        &self,
        session: &mut NegotiationSession,
        advisor_move: &GeminiAdvisorMove,
        doa_ticket: &DoaHitlApprovalTicket,
        company_id: &CompanyId,
        expected_counterparty: Option<&PrincipalId>,
        trusted_doa_approvers: &BTreeMap<String, DoaApproverKeyRecord>,
        spent_tickets: &mut SpentDoaTicketLedger,
        agent_signer: &Ed25519Identity,
        now_unix: u64,
        classifier: Option<&dyn SemanticRiskClassifier>,
    ) -> Result<NegotiationProposal, WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "resume_hitl_escalated_move_verified requires non-zero now_unix (RT2-09)"
                    .to_string(),
            });
        }
        if session.lifecycle.is_terminal() {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "session is in terminal lifecycle state and rejects HITL resume (RT2-09)"
                    .to_string(),
            });
        }
        if session.round_retry_count > MAX_ADVISOR_RETRIES_PER_ROUND
            || session.total_rejected_retries > MAX_SESSION_TOTAL_RETRIES
        {
            session.lifecycle = SessionLifecycle::WalkedAway;
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: PolicyViolationCode::SessionLockedMaxRetries
                    .as_str()
                    .to_string(),
            });
        }
        if advisor_move.action == NegotiationAction::RejectWalkaway {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "RejectWalkaway move cannot be resumed as a signed HITL proposal"
                    .to_string(),
            });
        }

        let record_failure_and_check_lockout =
            |sess: &mut NegotiationSession, err: WebMcpGateError| {
                sess.round_retry_count = sess.round_retry_count.saturating_add(1);
                sess.total_rejected_retries = sess.total_rejected_retries.saturating_add(1);
                if sess.round_retry_count > MAX_ADVISOR_RETRIES_PER_ROUND
                    || sess.total_rejected_retries > MAX_SESSION_TOTAL_RETRIES
                {
                    sess.lifecycle = SessionLifecycle::WalkedAway;
                    return WebMcpGateError::NegotiationPolicyViolation {
                        reason: PolicyViolationCode::SessionLockedMaxRetries
                            .as_str()
                            .to_string(),
                    };
                }
                err
            };

        if spent_tickets.is_spent(company_id, &doa_ticket.ticket_id, now_unix)
            || session.spent_doa_ticket_ids.contains(&doa_ticket.ticket_id)
        {
            return Err(record_failure_and_check_lockout(
                session,
                WebMcpGateError::GovernanceEscalationRequired {
                    required_role: doa_ticket.approved_doa_tier.as_role_str().to_string(),
                    reason: format!(
                        "DoaHitlApprovalTicket '{}' has already been consumed (RT2-27)",
                        doa_ticket.ticket_id
                    ),
                },
            ));
        }

        let Some(approver_rec) = trusted_doa_approvers.get(&doa_ticket.approver_kid) else {
            return Err(record_failure_and_check_lockout(
                session,
                WebMcpGateError::GovernanceEscalationRequired {
                    required_role: doa_ticket.approved_doa_tier.as_role_str().to_string(),
                    reason: format!(
                        "untrusted DoaHitlApprovalTicket approver_kid '{}' (RT2-27)",
                        doa_ticket.approver_kid
                    ),
                },
            ));
        };
        if approver_rec.company_id != *company_id
            || approver_rec.approver_kid != doa_ticket.approver_kid
            || approver_rec.verifying_key == agent_signer.verifying_key_bytes()
            || (!approver_rec.allowed_policy_ids.is_empty()
                && !approver_rec
                    .allowed_policy_ids
                    .contains(&self.governance_policy.policy_id))
        {
            return Err(record_failure_and_check_lockout(
                session,
                WebMcpGateError::GovernanceEscalationRequired {
                    required_role: doa_ticket.approved_doa_tier.as_role_str().to_string(),
                    reason:
                        "DoaApproverKeyRecord company, policy scope, or key separation check failed (RT2-27)"
                            .to_string(),
                },
            ));
        }

        if let Err(e) = doa_ticket.verify_signature(&approver_rec.verifying_key, now_unix) {
            return Err(record_failure_and_check_lockout(
                session,
                WebMcpGateError::GovernanceEscalationRequired {
                    required_role: doa_ticket.approved_doa_tier.as_role_str().to_string(),
                    reason: format!("invalid or expired DoaHitlApprovalTicket signature: {e}"),
                },
            ));
        }

        let next_round = session.current_round.checked_add(1).ok_or_else(|| {
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "negotiation round counter overflow".to_string(),
            }
        })?;
        let policy_hash = self.governance_policy.compute_policy_jcs_blake3()?;
        let expected_move_hash = self.compute_escalated_move_hash_sha256(session, advisor_move)?;
        let actual_rat_digest =
            Self::compute_escalated_rationale_digest_blake3(&advisor_move.rationale)?;

        // Enforce mandatory scoped bindings (`RT2-27`).
        let counterparty_ok = match (expected_counterparty, doa_ticket.counterparty_id.as_deref()) {
            (Some(exp), Some(actual)) => exp.as_str() == actual,
            (Some(_), None) => false,
            (None, _) => true,
        };
        let discount_ok = doa_ticket
            .max_approved_discount_bps
            .is_none_or(|max_d| advisor_move.proposed_parameters.discount_bps <= max_d);
        let total_ok = doa_ticket
            .max_approved_total_minor
            .is_none_or(|max_t| advisor_move.proposed_parameters.total_minor <= max_t);
        let rationale_ok = doa_ticket
            .rationale_digest_blake3
            .as_deref()
            .is_none_or(|exp| exp == actual_rat_digest.as_str());

        if doa_ticket.negotiation_id != session.negotiation_id
            || doa_ticket.round != next_round
            || doa_ticket.governance_policy_hash != policy_hash
            || doa_ticket.proposal_hash_sha256 != expected_move_hash
            || !counterparty_ok
            || !discount_ok
            || !total_ok
            || !rationale_ok
        {
            return Err(record_failure_and_check_lockout(
                session,
                WebMcpGateError::GovernanceEscalationRequired {
                    required_role: doa_ticket.approved_doa_tier.as_role_str().to_string(),
                    reason:
                        "DoaHitlApprovalTicket scoped claim mismatch (session, counterparty, discount/total ceiling, or rationale digest) (RT2-27)"
                            .to_string(),
                },
            ));
        }

        let decision = self.validate_and_sign_advisor_move_stateful(
            session,
            advisor_move,
            agent_signer,
            now_unix,
            classifier,
        )?;
        let required_role = match decision {
            NegotiationDecision::SignedProposal(_) => {
                return Err(record_failure_and_check_lockout(
                    session,
                    WebMcpGateError::NegotiationPolicyViolation {
                        reason:
                            "Autonomous-tier moves cannot be resumed via resume_hitl_escalated_move_verified (RT2-09)"
                                .to_string(),
                    },
                ));
            }
            NegotiationDecision::WalkawayBatna { reason, .. } => {
                return Err(WebMcpGateError::NegotiationPolicyViolation { reason });
            }
            NegotiationDecision::EscalateToHitl { required_role, .. } => required_role,
        };

        let required_role_str = required_role.as_role_str().to_string();
        if approver_rec.max_tier < doa_ticket.approved_doa_tier
            || doa_ticket.approved_doa_tier < required_role
        {
            return Err(record_failure_and_check_lockout(
                session,
                WebMcpGateError::GovernanceEscalationRequired {
                    required_role: required_role_str.clone(),
                    reason: format!(
                        "DoaHitlApprovalTicket tier '{}' (approver ceiling '{}') is insufficient for required tier '{required_role_str}'",
                        doa_ticket.approved_doa_tier.as_role_str(),
                        approver_rec.max_tier.as_role_str()
                    ),
                },
            ));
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
            policy_hash,
            agent_signer,
            now_unix,
        )?;
        spent_tickets.record_spent(
            company_id,
            &doa_ticket.ticket_id,
            now_unix,
            doa_ticket.expires_at_unix,
        )?;
        if session.spent_doa_ticket_ids.len() < MAX_SESSION_SPENT_DOA_TICKETS {
            session
                .spent_doa_ticket_ids
                .insert(doa_ticket.ticket_id.clone());
        }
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
                // `RT2-26`: Pre-quantize Seller effective cap DOWN onto the `25 bps` grid so
                // terminal concessions never snap to an off-grid 1-bps reservation/margin floor.
                let effective_cap_q = (effective_cap / CONCESSION_TICK_QUANTIZATION_BPS)
                    * CONCESSION_TICK_QUANTIZATION_BPS;

                let candidate = if let Some(prev) = &session.last_self_parameters {
                    if prev.discount_bps >= effective_cap_q {
                        return Ok(GeminiAdvisorMove {
                            action: NegotiationAction::RejectWalkaway,
                            proposed_parameters: sku_base_params.clone(),
                            rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                        });
                    }
                    let ceil_this_round = prev
                        .discount_bps
                        .saturating_add(round_cap_bps)
                        .min(effective_cap_q);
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
                    let Some(q) = quantize_seller_discount_on_grid(
                        bounded_by_cp.min(ceil_this_round),
                        min_allowed,
                        ceil_this_round,
                    ) else {
                        return Ok(GeminiAdvisorMove {
                            action: NegotiationAction::RejectWalkaway,
                            proposed_parameters: sku_base_params.clone(),
                            rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                        });
                    };
                    q
                } else {
                    let open_target = sku_base_params.discount_bps.min(effective_cap_q);
                    let Some(q) = quantize_seller_discount_on_grid(open_target, 0, effective_cap_q)
                    else {
                        return Ok(GeminiAdvisorMove {
                            action: NegotiationAction::RejectWalkaway,
                            proposed_parameters: sku_base_params.clone(),
                            rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                        });
                    };
                    q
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

                // `RT2-26`: Pre-quantize Buyer BATNA minimum discount UP and upper cap DOWN onto
                // the `25 bps` grid so off-grid 1-bps BATNA ceilings never leak on the wire.
                let min_discount_q = min_discount_for_batna
                    .div_ceil(CONCESSION_TICK_QUANTIZATION_BPS)
                    .saturating_mul(CONCESSION_TICK_QUANTIZATION_BPS);
                let upper_cap_q = (upper_cap / CONCESSION_TICK_QUANTIZATION_BPS)
                    * CONCESSION_TICK_QUANTIZATION_BPS;

                if min_discount_q > upper_cap_q {
                    return Ok(GeminiAdvisorMove {
                        action: NegotiationAction::RejectWalkaway,
                        proposed_parameters: sku_base_params.clone(),
                        rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                    });
                }

                let candidate = if let Some(prev) = &session.last_self_parameters {
                    if prev.discount_bps <= min_discount_q {
                        return Ok(GeminiAdvisorMove {
                            action: NegotiationAction::RejectWalkaway,
                            proposed_parameters: sku_base_params.clone(),
                            rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                        });
                    }
                    let floor_this_round = prev
                        .discount_bps
                        .saturating_sub(round_cap_bps)
                        .max(min_discount_q);
                    let cp_floor = latest_counterparty.map_or(floor_this_round, |cp| {
                        cp.parameters
                            .discount_bps
                            .clamp(floor_this_round, upper_cap_q)
                    });
                    let max_allowed = prev
                        .discount_bps
                        .saturating_sub(min_step)
                        .min(upper_cap_q)
                        .max(floor_this_round)
                        .max(cp_floor);
                    let stepped = prev.discount_bps.saturating_sub(step_bps);
                    let bounded_by_cp = latest_counterparty
                        .map_or(stepped, |cp| stepped.max(cp.parameters.discount_bps));
                    let Some(q) = quantize_buyer_discount_on_grid(
                        bounded_by_cp.clamp(floor_this_round, max_allowed),
                        floor_this_round,
                        max_allowed,
                    ) else {
                        return Ok(GeminiAdvisorMove {
                            action: NegotiationAction::RejectWalkaway,
                            proposed_parameters: sku_base_params.clone(),
                            rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                        });
                    };
                    q
                } else {
                    // `RT-26`, `SOTA-08`, `RT2-26`: NEVER clamp Buyer round-1 opening offer to
                    // unquantized `min_discount_for_batna`, and fix `.min(upper_cap_q)` so public
                    // anchoring does not collapse unconditionally to `upper_cap`!
                    let public_anchor_disc =
                        min_discount_bps_meeting_max_unit(list_price, self.anchor_low_minor)
                            .min(upper_cap_q);
                    let public_open_target = if sku_base_params.discount_bps > 0
                        && sku_base_params.discount_bps >= min_discount_q
                    {
                        sku_base_params.discount_bps.min(upper_cap_q)
                    } else {
                        let base_anchor = if public_anchor_disc >= min_discount_q {
                            public_anchor_disc
                        } else {
                            upper_cap_q
                        };
                        base_anchor
                            .min(upper_cap_q)
                            .saturating_sub(jitter_bps)
                            .max(min_discount_q)
                    };
                    let Some(q) = quantize_buyer_discount_on_grid(
                        public_open_target,
                        min_discount_q,
                        upper_cap_q,
                    ) else {
                        return Ok(GeminiAdvisorMove {
                            action: NegotiationAction::RejectWalkaway,
                            proposed_parameters: sku_base_params.clone(),
                            rationale: UNIFORM_WALKAWAY_RATIONALE.to_string(),
                        });
                    };
                    q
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

pub(in crate::negotiation) fn max_discount_bps_preserving_min_unit(
    list_unit: u64,
    min_unit: u64,
) -> u16 {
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

pub(in crate::negotiation) fn min_discount_bps_meeting_max_unit(
    list_unit: u64,
    max_unit: u64,
) -> u16 {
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
