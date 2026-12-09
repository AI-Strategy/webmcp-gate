use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::sales::SalesPaymentRail;
use crate::types::PrincipalId;
use crate::yaml_safe::GovernanceYamlRules;

use super::*;

// ============================================================================
// 4. Dynamic Commerce Policy Gates (`ReputationTrustPolicy`)
// ============================================================================

const fn default_min_buyer_score_for_allowed() -> u8 {
    30
}

const fn default_max_open_credit_micro_usd() -> u128 {
    100_000_000_000 // $100,000.00 default policy ceiling (`RT2-14`)
}

const fn default_credit_multiplier_bps() -> u64 {
    15_000 // 1.5x trailing 90-day paid upfront volume (`RT2-14`)
}

/// Dynamic commerce policy mapping verified buyer and seller [`ReputationScoreBreakdown`] metrics
/// to autonomous HNP authorization, HITL escalation, hard blocks, and `InvoiceNetTerms` credit
/// (`RT-29`, `RT-40`, `RT2-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReputationTrustPolicy {
    #[serde(alias = "min_seller_score_for_hnp")]
    pub min_seller_score_for_hnp: u8,
    #[serde(alias = "min_seller_unique_buyers_for_hnp")]
    pub min_seller_unique_buyers_for_hnp: u64,
    #[serde(alias = "min_seller_score_for_hitl_allowed")]
    pub min_seller_score_for_hitl_allowed: u8,
    #[serde(
        default = "default_min_buyer_score_for_allowed",
        alias = "min_buyer_score_for_allowed"
    )]
    pub min_buyer_score_for_allowed: u8,
    #[serde(alias = "min_buyer_score_for_net_terms")]
    pub min_buyer_score_for_net_terms: u8,
    #[serde(alias = "min_buyer_unique_sellers_for_net_terms")]
    pub min_buyer_unique_sellers_for_net_terms: u64,
    #[serde(alias = "max_autonomous_discount_for_unverified_buyer_bps")]
    pub max_autonomous_discount_for_unverified_buyer_bps: u16,
    #[serde(
        default = "default_max_open_credit_micro_usd",
        alias = "max_open_credit_micro_usd"
    )]
    pub max_open_credit_micro_usd: u128,
    #[serde(
        default = "default_credit_multiplier_bps",
        alias = "credit_multiplier_bps"
    )]
    pub credit_multiplier_bps: u64,
}

impl Default for ReputationTrustPolicy {
    fn default() -> Self {
        Self {
            min_seller_score_for_hnp: 80,
            min_seller_unique_buyers_for_hnp: 3,
            min_seller_score_for_hitl_allowed: 30,
            min_buyer_score_for_allowed: default_min_buyer_score_for_allowed(),
            min_buyer_score_for_net_terms: 80,
            min_buyer_unique_sellers_for_net_terms: 2,
            max_autonomous_discount_for_unverified_buyer_bps: 300,
            max_open_credit_micro_usd: default_max_open_credit_micro_usd(),
            credit_multiplier_bps: default_credit_multiplier_bps(),
        }
    }
}

/// Policy decision returned when evaluating a Seller agent for a Buyer's checkout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum SellerTrustDecision {
    /// Seller meets score, counterparty diversity, and integrity gates for autonomous HNP.
    AllowAutonomousHnp {
        score: u8,
        ceiling_multiplier_bps: u16,
    },
    /// Seller is not blocked, but explicit Human-In-The-Loop approval is required.
    RequireHitlApproval { score: u8, reason: String },
    /// Seller is quarantined (`score == 0`) or below minimum trust threshold and MUST be blocked.
    BlockSeller { score: u8, reason: String },
}

/// Policy decision returned when evaluating a Buyer agent's payment rail & credit eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum BuyerCreditDecision {
    /// Buyer has sufficient verified settlement history and diversity to unlock `InvoiceNetTerms`
    /// and standard negotiated discount bands.
    UnlockNetTermsAndDiscounts { score: u8, max_net_days: u16 },
    /// Buyer is permitted to transact only via upfront rails (Card / ACH / USDC x402) and cannot
    /// receive net-terms credit.
    RequireUpfrontRailOnly { score: u8, reason: String },
    /// Buyer is quarantined (`score == 0`) or below minimum trust threshold and MUST be blocked.
    BlockBuyer { score: u8, reason: String },
}

/// Unified role-dispatched trust-gate verdict exposing unconditional `HardBlocked` dominance on
/// gate security quarantine slashes (`RT-06`, `RT-29`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "camelCase")]
pub enum TrustGateDecision {
    /// Principal is authorized for autonomous HNP (Seller) or Net-Terms credit (Buyer).
    Admitted {
        role: ReputationRole,
        score: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        seller_decision: Option<SellerTrustDecision>,
        #[serde(skip_serializing_if = "Option::is_none")]
        buyer_decision: Option<BuyerCreditDecision>,
    },
    /// Principal requires HITL confirmation (Seller) or upfront payment rail only (Buyer).
    StepUpRequired {
        role: ReputationRole,
        score: u8,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        seller_decision: Option<SellerTrustDecision>,
        #[serde(skip_serializing_if = "Option::is_none")]
        buyer_decision: Option<BuyerCreditDecision>,
    },
    /// Principal is unconditionally blocked due to security quarantine (`score == 0`) or floor breach.
    HardBlocked {
        role: ReputationRole,
        score: u8,
        quarantined: bool,
        reason: String,
    },
}

impl ReputationTrustPolicy {
    /// Derives a [`ReputationTrustPolicy`] synchronized with [`GovernanceYamlRules`] thresholds.
    #[must_use]
    pub fn from_governance_yaml(rules: &GovernanceYamlRules) -> Self {
        let defaults = Self::default();
        Self {
            min_seller_score_for_hnp: rules.min_seller_reputation_for_hnp,
            min_seller_unique_buyers_for_hnp: defaults.min_seller_unique_buyers_for_hnp,
            min_seller_score_for_hitl_allowed: defaults.min_seller_score_for_hitl_allowed,
            min_buyer_score_for_allowed: defaults.min_buyer_score_for_allowed,
            min_buyer_score_for_net_terms: rules.min_buyer_reputation_for_net_terms,
            min_buyer_unique_sellers_for_net_terms: defaults.min_buyer_unique_sellers_for_net_terms,
            max_autonomous_discount_for_unverified_buyer_bps: rules
                .max_autonomous_discount_bps
                .min(defaults.max_autonomous_discount_for_unverified_buyer_bps),
            max_open_credit_micro_usd: defaults.max_open_credit_micro_usd,
            credit_multiplier_bps: defaults.credit_multiplier_bps,
        }
    }

    /// Evaluates whether a Buyer may transact with canonical `seller_id` (`PrincipalId::parse`)
    /// autonomously (`proposed_hnp = true`), must pause for HITL approval, or must block the
    /// Seller altogether (`RT-06`, `RT-29`).
    ///
    /// Fails closed with [`WebMcpGateError::CanonicalIdentifierInvalid`] on non-canonical
    /// `seller_id` and [`WebMcpGateError::AgentKeyRevoked`] if the Seller's KYA key is revoked.
    pub fn evaluate_seller_for_buyer(
        &self,
        seller_id: &str,
        proposed_hnp: bool,
        ledger: &ReputationLedger,
    ) -> Result<SellerTrustDecision, WebMcpGateError> {
        let seller_pid = PrincipalId::parse(seller_id)?;
        ledger.ensure_principal_not_revoked(&seller_pid)?;

        let breakdown = ledger.compute_principal_score_breakdown(&seller_pid);
        if breakdown.quarantined {
            return Ok(SellerTrustDecision::BlockSeller {
                score: 0,
                reason: format!(
                    "seller '{}' is quarantined due to {} security violation incident(s)",
                    seller_pid, breakdown.security_incidents
                ),
            });
        }
        if breakdown.score < self.min_seller_score_for_hitl_allowed {
            return Ok(SellerTrustDecision::BlockSeller {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' score {} is below minimum HITL-allowed floor {}",
                    seller_pid, breakdown.score, self.min_seller_score_for_hitl_allowed
                ),
            });
        }
        if breakdown.wash_trading_flagged {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' flagged for circular wash-trading ({} cycle(s)); autonomous HNP blocked",
                    seller_pid,
                    breakdown.wash_trading_cycles.len()
                ),
            });
        }

        if !proposed_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: "human-present checkout requested; HITL confirmation required".to_string(),
            });
        }

        if breakdown.score < self.min_seller_score_for_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' score {} is below autonomous HNP threshold {}",
                    seller_pid, breakdown.score, self.min_seller_score_for_hnp
                ),
            });
        }
        if breakdown.unique_counterparties < self.min_seller_unique_buyers_for_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' unique verified buyers ({}) is below minimum {} required for autonomous HNP",
                    seller_pid,
                    breakdown.unique_counterparties,
                    self.min_seller_unique_buyers_for_hnp
                ),
            });
        }

        let ceiling_multiplier_bps = if breakdown.score >= 95
            && breakdown.kya_tier >= KyaVerificationTier::VerifiedEnterpriseKyb
        {
            15_000
        } else if breakdown.score >= 90 {
            12_500
        } else {
            10_000
        };

        Ok(SellerTrustDecision::AllowAutonomousHnp {
            score: breakdown.score,
            ceiling_multiplier_bps,
        })
    }

    /// Evaluates whether a Seller may extend `InvoiceNetTerms` / full negotiated discounts to
    /// canonical `buyer_id` (`PrincipalId::parse`), must require an upfront payment rail only, or
    /// must block the Buyer altogether (`RT-06`, `RT-29`).
    ///
    /// Fails closed with [`WebMcpGateError::CanonicalIdentifierInvalid`] on non-canonical
    /// `buyer_id` and [`WebMcpGateError::AgentKeyRevoked`] if the Buyer's KYA key is revoked.
    pub fn evaluate_buyer_for_seller(
        &self,
        buyer_id: &str,
        requested_rail: SalesPaymentRail,
        ledger: &ReputationLedger,
    ) -> Result<BuyerCreditDecision, WebMcpGateError> {
        let buyer_pid = PrincipalId::parse(buyer_id)?;
        ledger.ensure_principal_not_revoked(&buyer_pid)?;

        let breakdown = ledger.compute_principal_score_breakdown(&buyer_pid);
        if breakdown.quarantined {
            return Ok(BuyerCreditDecision::BlockBuyer {
                score: 0,
                reason: format!(
                    "buyer '{}' is quarantined due to {} security violation incident(s)",
                    buyer_pid, breakdown.security_incidents
                ),
            });
        }
        if breakdown.score < self.min_buyer_score_for_allowed {
            return Ok(BuyerCreditDecision::BlockBuyer {
                score: breakdown.score,
                reason: format!(
                    "buyer '{}' score {} is below minimum allowed buyer trust floor {}",
                    buyer_pid, breakdown.score, self.min_buyer_score_for_allowed
                ),
            });
        }
        if breakdown.wash_trading_flagged {
            return Ok(BuyerCreditDecision::RequireUpfrontRailOnly {
                score: breakdown.score,
                reason: format!(
                    "buyer '{}' flagged for circular wash-trading ({} cycle(s)); net-terms credit denied",
                    buyer_pid,
                    breakdown.wash_trading_cycles.len()
                ),
            });
        }

        let qualifies_for_net_terms = breakdown.score >= self.min_buyer_score_for_net_terms
            && breakdown.unique_counterparties >= self.min_buyer_unique_sellers_for_net_terms;

        if qualifies_for_net_terms {
            let max_net_days = if breakdown.score >= 90
                && breakdown.kya_tier >= KyaVerificationTier::VerifiedEnterpriseKyb
            {
                60
            } else {
                30
            };
            return Ok(BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                score: breakdown.score,
                max_net_days,
            });
        }

        let reason = if breakdown.score < self.min_buyer_score_for_net_terms {
            format!(
                "buyer '{}' score {} is below net-terms threshold {} (requested rail: {:?}); upfront rail required",
                buyer_pid, breakdown.score, self.min_buyer_score_for_net_terms, requested_rail
            )
        } else {
            format!(
                "buyer '{}' unique verified sellers ({}) is below minimum {} for net-terms credit (requested rail: {:?}); upfront rail required",
                buyer_pid,
                breakdown.unique_counterparties,
                self.min_buyer_unique_sellers_for_net_terms,
                requested_rail
            )
        };

        Ok(BuyerCreditDecision::RequireUpfrontRailOnly {
            score: breakdown.score,
            reason,
        })
    }

    /// Unified trust-gate evaluation validating `agent_id` via [`PrincipalId::parse`] fail-closed
    /// and returning [`TrustGateDecision::HardBlocked`] (`score = 0, quarantined = true`) whenever
    /// a gate security slash is active (`RT-06`, `RT-29`).
    pub fn evaluate_trust_gate(
        &self,
        agent_id: &str,
        role: ReputationRole,
        proposed_hnp: bool,
        requested_rail: SalesPaymentRail,
        ledger: &ReputationLedger,
    ) -> Result<TrustGateDecision, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        let breakdown = ledger.compute_principal_score_breakdown(&pid);
        match role {
            ReputationRole::Seller => {
                let decision =
                    self.evaluate_seller_for_buyer(pid.as_str(), proposed_hnp, ledger)?;
                Ok(match decision {
                    SellerTrustDecision::AllowAutonomousHnp { score, .. } => {
                        TrustGateDecision::Admitted {
                            role,
                            score,
                            seller_decision: Some(decision),
                            buyer_decision: None,
                        }
                    }
                    SellerTrustDecision::RequireHitlApproval { score, ref reason } => {
                        let reason_str = reason.clone();
                        TrustGateDecision::StepUpRequired {
                            role,
                            score,
                            reason: reason_str,
                            seller_decision: Some(decision),
                            buyer_decision: None,
                        }
                    }
                    SellerTrustDecision::BlockSeller { score, reason } => {
                        TrustGateDecision::HardBlocked {
                            role,
                            score,
                            quarantined: breakdown.quarantined,
                            reason,
                        }
                    }
                })
            }
            ReputationRole::Buyer => {
                let decision =
                    self.evaluate_buyer_for_seller(pid.as_str(), requested_rail, ledger)?;
                Ok(match decision {
                    BuyerCreditDecision::UnlockNetTermsAndDiscounts { score, .. } => {
                        TrustGateDecision::Admitted {
                            role,
                            score,
                            seller_decision: None,
                            buyer_decision: Some(decision),
                        }
                    }
                    BuyerCreditDecision::RequireUpfrontRailOnly { score, ref reason } => {
                        let reason_str = reason.clone();
                        TrustGateDecision::StepUpRequired {
                            role,
                            score,
                            reason: reason_str,
                            seller_decision: None,
                            buyer_decision: Some(decision),
                        }
                    }
                    BuyerCreditDecision::BlockBuyer { score, reason } => {
                        TrustGateDecision::HardBlocked {
                            role,
                            score,
                            quarantined: breakdown.quarantined,
                            reason,
                        }
                    }
                })
            }
        }
    }

    /// Fallible variant of [`Self::effective_max_autonomous_discount_bps`] returning
    /// [`WebMcpGateError::CanonicalIdentifierInvalid`] on non-canonical `buyer_id` and `Ok(0)`
    /// whenever the agent is revoked, quarantined, wash-flagged, or [`TrustGateDecision::HardBlocked`]
    /// (`RT-06`, `RT-29`, `RT-40`).
    pub fn try_effective_max_autonomous_discount_bps(
        &self,
        buyer_id: &str,
        default_max_discount_bps: u16,
        ledger: &ReputationLedger,
    ) -> Result<u16, WebMcpGateError> {
        let buyer_pid = PrincipalId::parse(buyer_id)?;
        let breakdown = ledger.compute_principal_score_breakdown(&buyer_pid);
        if breakdown.revoked || breakdown.quarantined || breakdown.wash_trading_flagged {
            return Ok(0);
        }
        let hard_blocked = matches!(
            self.evaluate_trust_gate(
                buyer_pid.as_str(),
                ReputationRole::Buyer,
                false,
                SalesPaymentRail::CardNetworkAp2,
                ledger,
            ),
            Err(_) | Ok(TrustGateDecision::HardBlocked { .. })
        );
        if hard_blocked || breakdown.score < self.min_buyer_score_for_allowed {
            return Ok(0);
        }
        if !breakdown.kya_tier.is_verified() {
            return Ok(
                default_max_discount_bps.min(self.max_autonomous_discount_for_unverified_buyer_bps)
            );
        }
        Ok(default_max_discount_bps)
    }

    /// Computes the effective autonomous discount ceiling (in bps) for `buyer_id`, returning `0`
    /// fail-closed on non-canonical IDs, revoked/quarantined/wash-flagged principals, or scores
    /// below the allowed trust floor, and clamping `Unverified` buyers to
    /// `max_autonomous_discount_for_unverified_buyer_bps`.
    #[must_use]
    pub fn effective_max_autonomous_discount_bps(
        &self,
        buyer_id: &str,
        default_max_discount_bps: u16,
        ledger: &ReputationLedger,
    ) -> u16 {
        self.try_effective_max_autonomous_discount_bps(buyer_id, default_max_discount_bps, ledger)
            .unwrap_or(0)
    }

    /// Fail-closed helper validating `agent_id` via [`PrincipalId::parse`] and asserting that
    /// `agent_id` is not revoked, quarantined, or wash-trading flagged and meets `min_required`,
    /// returning [`WebMcpGateError::ReputationInsufficient`] otherwise (`RT-06`, `RT-29`).
    pub fn require_minimum_reputation(
        &self,
        agent_id: &str,
        min_required: u8,
        ledger: &ReputationLedger,
    ) -> Result<ReputationScoreBreakdown, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        ledger.ensure_principal_not_revoked(&pid)?;
        let breakdown = ledger.compute_principal_score_breakdown(&pid);
        if breakdown.quarantined {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: pid.into_inner(),
                score: 0,
                min_required,
                reason: format!(
                    "agent is quarantined after {} security violation incident(s)",
                    breakdown.security_incidents
                ),
            });
        }
        if breakdown.wash_trading_flagged {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: pid.into_inner(),
                score: breakdown.score,
                min_required,
                reason: format!(
                    "agent is flagged for circular wash-trading ({} cycle(s))",
                    breakdown.wash_trading_cycles.len()
                ),
            });
        }
        if breakdown.score < min_required {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: pid.into_inner(),
                score: breakdown.score,
                min_required,
                reason: format!(
                    "computed score {} < required minimum {}",
                    breakdown.score, min_required
                ),
            });
        }
        Ok(breakdown)
    }

    /// Computes the deterministic maximum open `InvoiceNetTerms` credit exposure (in micro-USD)
    /// authorized for `buyer_id` as of `now_unix` (`RT2-14`):
    /// `min(self.max_open_credit_micro_usd, (credit_multiplier_bps * trailing_90d_paid_micro_usd) / 10_000)`.
    ///
    /// Returns `Ok(0)` fail-closed whenever the buyer is quarantined, wash-flagged, or does not
    /// qualify for `InvoiceNetTerms`, preventing low-cost KYB bust-out credit fraud (`~$30` ->
    /// unlimited Net-60 orders).
    pub fn compute_buyer_credit_limit_micro_usd(
        &self,
        buyer_id: &str,
        now_unix: u64,
        ledger: &ReputationLedger,
    ) -> Result<u128, WebMcpGateError> {
        let buyer_pid = PrincipalId::parse(buyer_id)?;
        let decision = self.evaluate_buyer_for_seller(
            buyer_pid.as_str(),
            SalesPaymentRail::InvoiceNetTerms,
            ledger,
        )?;
        if !matches!(
            decision,
            BuyerCreditDecision::UnlockNetTermsAndDiscounts { .. }
        ) {
            return Ok(0);
        }
        let trailing_90d =
            ledger.trailing_paid_upfront_micro_usd(&buyer_pid, now_unix, WASH_MACRO_WINDOW_SECS);
        let volume_bounded =
            trailing_90d.saturating_mul(u128::from(self.credit_multiplier_bps)) / DINIC_BPS_DENOM;
        Ok(self.max_open_credit_micro_usd.min(volume_bounded))
    }

    /// Returns `Ok(true)` when a proposed `InvoiceNetTerms` order of `order_micro_usd` exceeds
    /// `2x` the buyer's trailing 90-day average settled order volume (or when trailing average is
    /// `0`), requiring CFO / Deal-Desk WebAuthn `UV=1` HITL step-up (`RT2-14`).
    pub fn requires_credit_velocity_hitl(
        &self,
        buyer_id: &str,
        order_micro_usd: u128,
        now_unix: u64,
        ledger: &ReputationLedger,
    ) -> Result<bool, WebMcpGateError> {
        let buyer_pid = PrincipalId::parse(buyer_id)?;
        ledger.ensure_principal_not_revoked(&buyer_pid)?;
        let avg =
            ledger.trailing_average_order_micro_usd(&buyer_pid, now_unix, WASH_MACRO_WINDOW_SECS);
        if avg == 0 {
            return Ok(true);
        }
        Ok(order_micro_usd > avg.saturating_mul(2))
    }
}
