use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::types::CurrencySpec;

use crate::negotiation::*;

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
