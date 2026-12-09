//! Reusable, deterministic A2A Commerce Simulations for `webmcp-gate` `v0.4.0`.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.4.0`)
//! - **End-to-End Cross-Module Verification Without Live External Dependencies:** Each simulation
//!   orchestrates real cryptographic primitives across `producer`, `a2a`, `policy`, `sanitizer`,
//!   `sales`, `evals`, `negotiation`, `reputation`, `yaml_safe`, and `attestation` (`Ed25519`
//!   detached JWS with RFC 8725 explicit `typ`, principal-bound key records, split-key bilateral
//!   cart compilation, RFC 8785 JCS SHA-256 hash chains, `blake3` schema digests, `x402` v2 CAIP-2
//!   headers, WORM receipt chaining) with deterministic derived keys and timestamps so CI, CLI
//!   (`webmcp-gate simulate`), and MCP (`webmcp_run_commerce_simulation`) produce reproducible,
//!   auditable receipts.
//! - **Domain-Separated Simulation Seals (`RT-45`):** Every [`SimulationReport`] and
//!   [`AllSimulationsReport`] seals its structured transcript into a dual-hashed (`sha256:` +
//!   `blake3:`) Ed25519 [`SignedAuditReceipt`] typed strictly as
//!   [`JwsArtifactTyp::WebMcpSimulationReceipt`] so sandbox simulation transcripts can never be
//!   replayed into production `ReputationLedger` or AP2 settlement verifiers.

mod adversarial;
mod b2b_rfp;
mod hnp_restock;
mod negotiated_trade;
#[cfg(test)]
mod tests;

use self::adversarial::run_adversarial_defense_simulation;
use self::b2b_rfp::run_b2b_rfp_simulation;
use self::hnp_restock::run_hnp_restock_x402_simulation;
use self::negotiated_trade::run_negotiated_reputation_trade_simulation;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::a2a::{
    A2aExecutionContext, A2aTaskStore, AuthenticatedCaller, EXT_AP2_A2A_V1, EXT_UCP_AP2_MANDATE,
    EXT_UCP_REFERENCE_2026, EXT_X402_V2, TaskState, VerifiedA2aAuthProof,
    build_seller_sales_agent_card, handle_a2a_jsonrpc_with_context, negotiate_a2a_extensions,
};
use crate::attestation::{
    CheckpointedMerkleWormLog, Ed25519Identity, JwsArtifactTyp, SignedAuditReceipt,
    verify_worm_receipt_chain,
};
use crate::error::WebMcpGateError;
use crate::evals::{
    ToolAttemptOutcome, canonical_a2a_seller_tool_surface, classify_tool_attempt_outcome,
    run_builtin_a2a_sales_eval_suite,
};
use crate::jcs::{jcs_blake3_hex, jcs_sha256_hex};
use crate::negotiation::{
    BatnaEnvelope, DeterministicHeuristicClassifier, GeminiAdvisorMove, GiveGetRule,
    MultiAttributeUtilityModel, NegotiationAction, NegotiationArbiter, NegotiationDecision,
    NegotiationParameterVector, NegotiationRole, NegotiationSession, PinnedSkuCatalogEntry,
    SalesGovernancePolicy, SpentDealLedger, VerifiedBilateralDeal, buyer_countersign_cart_draft,
    compile_merchant_cart_draft_with_ids,
};
use crate::policy::{PinnedToolRegistry, ToolSearchDetailLevel, WebMcpGatePolicy};
use crate::producer::{
    OriginTrialDeliveryMode, SellerDeclarativeFormSpec, SellerFieldInputKind, SellerFormFieldSpec,
    WEBMCP_CHROME_ORIGIN_TRIAL_ID, build_seller_webmcp_http_headers,
    render_seller_declarative_sales_form_html,
};
use crate::reputation::{
    AgentPrincipalBinding, BuyerCreditDecision, KyaVerificationTier, OwnerEpochTransferProof,
    ReputationAttestation, ReputationLedger, ReputationRole, ReputationTag, ReputationTrustPolicy,
    SellerTrustDecision,
};
use crate::sales::{
    Ap2CheckoutGateInput, CartMandate, HitlApprovalTicket, IdempotencyLedger, IntentMandate,
    PaymentMandate, SalesGateOutcome, SalesGatePolicy, SalesLineItem, SalesPaymentRail,
    SalesSettlementReceipt, VCT_CART_MANDATE_V1, VCT_INTENT_MANDATE_V1, VCT_PAYMENT_MANDATE_V1,
    X402Challenge, X402PaymentProof, X402ProtocolVersion, X402ReplayLedger, X402SettlementReceipt,
    verify_ap2_checkout_gate,
};
use crate::sanitizer::{
    CatalogFilterSpec, SpotlightingMode, filter_sales_catalog_value,
    sanitize_and_scrub_tool_output_with_policy,
};
use crate::types::{
    CanonicalHex64, CanonicalOrigin, CompanyId, CurrencyCode, CurrencySpec, PrincipalId,
};
use crate::yaml_safe::parse_governance_yaml_rules;

pub(super) const SIM_NOW_UNIX: u64 = 1_790_000_000;
pub(super) const SIM_MASTER_SEED: &[u8] =
    b"webmcp-gate-v0.2.0-deterministic-commerce-simulation-seed";

/// Built-in reusable A2A Commerce simulation scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimulationScenarioKind {
    /// B2B Multi-Vendor RFP Quote-to-Close with Chrome WebMCP Producer + A2A v1.0 HITL Pause.
    #[serde(alias = "b2b-rfp", alias = "b2b_rfp", alias = "B2bRfpQuoteToClose")]
    B2bRfpQuoteToClose,
    /// Delegated Autonomous HNP Restock with `x402` v2 Micro-Settlement & Ceiling Escalation.
    #[serde(
        alias = "hnp-restock",
        alias = "hnp_restock",
        alias = "HnpAutonomousRestockX402"
    )]
    HnpAutonomousRestockX402,
    /// 5-Attack Zero-Trust Commerce Defense Replay (coupon halt, stale state, rug pull, sanitizer, spoofing).
    #[serde(
        alias = "adversarial-defense",
        alias = "adversarial_defense",
        alias = "AdversarialCommerceDefense"
    )]
    AdversarialCommerceDefense,
    /// Zero-Knowledge Multi-Round B2B Negotiation, Atomic AP2 Settlement & Receipt-Backed Reputation Defense.
    #[serde(
        alias = "negotiated-reputation-trade",
        alias = "negotiated_reputation_trade",
        alias = "negotiation-trade",
        alias = "NegotiatedReputationTrade"
    )]
    NegotiatedReputationTrade,
}

impl SimulationScenarioKind {
    /// Canonical short CLI/MCP slug for this scenario.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::B2bRfpQuoteToClose => "b2b-rfp",
            Self::HnpAutonomousRestockX402 => "hnp-restock",
            Self::AdversarialCommerceDefense => "adversarial-defense",
            Self::NegotiatedReputationTrade => "negotiated-reputation-trade",
        }
    }

    /// Human-readable title for this simulation scenario.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::B2bRfpQuoteToClose => "B2B Multi-Vendor RFP Quote-to-Close with HITL Pause",
            Self::HnpAutonomousRestockX402 => {
                "Delegated Autonomous HNP Restock + x402 v2 Micro-Settlement & Ceiling Escalation"
            }
            Self::AdversarialCommerceDefense => "5-Attack Zero-Trust Commerce Defense Replay",
            Self::NegotiatedReputationTrade => {
                "Zero-Knowledge Multi-Round Negotiation, Receipt-Backed Reputation & Adversarial Defense"
            }
        }
    }

    /// Parses a CLI or MCP scenario selector string (`b2b-rfp`, `hnp-restock`,
    /// `adversarial-defense`, `negotiated-reputation-trade`).
    pub fn parse_slug(raw: &str) -> Result<Self, WebMcpGateError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "b2b-rfp" | "b2b_rfp" | "b2b-rfp-quote-to-close" => Ok(Self::B2bRfpQuoteToClose),
            "hnp-restock" | "hnp_restock" | "hnp-autonomous-restock-x402" => {
                Ok(Self::HnpAutonomousRestockX402)
            }
            "adversarial-defense" | "adversarial_defense" | "adversarial-commerce-defense" => {
                Ok(Self::AdversarialCommerceDefense)
            }
            "negotiated-reputation-trade"
            | "negotiated_reputation_trade"
            | "negotiation-trade"
            | "negotiated-trade" => Ok(Self::NegotiatedReputationTrade),
            other => Err(WebMcpGateError::InvalidJson(format!(
                "unknown simulation scenario '{other}' (expected 'b2b-rfp', 'hnp-restock', 'adversarial-defense', 'negotiated-reputation-trade', or 'all')"
            ))),
        }
    }
}

/// Single deterministic execution step inside a [`SimulationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationStep {
    pub step_number: usize,
    pub actor: String,
    pub action: String,
    pub passed: bool,
    pub detail: String,
    pub evidence: Value,
}

/// Sealed structured report produced by [`run_simulation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationReport {
    pub scenario: SimulationScenarioKind,
    pub scenario_slug: String,
    pub title: String,
    pub passed: bool,
    pub step_count: usize,
    pub passed_steps: usize,
    pub steps: Vec<SimulationStep>,
    pub worm_receipt_hashes: Vec<String>,
    pub summary_blake3_hex: String,
    pub audit_receipt: SignedAuditReceipt,
}

/// Sealed aggregate report produced by [`run_all_simulations`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllSimulationsReport {
    pub all_passed: bool,
    pub scenario_count: usize,
    pub passed_count: usize,
    pub scenarios: Vec<SimulationReport>,
    pub summary_blake3_hex: String,
    pub audit_receipt: SignedAuditReceipt,
}

pub(super) struct SimIdentities {
    pub(super) buyer: Ed25519Identity,
    pub(super) merchant: Ed25519Identity,
    pub(super) hitl_surface: Ed25519Identity,
    pub(super) gate_signer: Ed25519Identity,
}

pub(super) fn derive_sim_identities(domain: &str) -> SimIdentities {
    SimIdentities {
        buyer: Ed25519Identity::derive_scoped(domain, "buyer-procurement-agent", SIM_MASTER_SEED)
            .with_kid("buyer-key-v1"),
        merchant: Ed25519Identity::derive_scoped(domain, "seller-erp-agent", SIM_MASTER_SEED)
            .with_kid("merchant-key-v1"),
        hitl_surface: Ed25519Identity::derive_scoped(
            domain,
            "hitl-trusted-surface",
            SIM_MASTER_SEED,
        )
        .with_kid("hitl-surface-v1"),
        gate_signer: Ed25519Identity::derive_scoped(domain, "webmcp-gate-signer", SIM_MASTER_SEED)
            .with_kid("gate-signer-v1"),
    }
}

pub(super) fn build_sim_webmcp_policy(seller_domain: &str) -> WebMcpGatePolicy {
    WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/sim".to_string(),
        allowed_https_domains: BTreeSet::from([seller_domain.to_string()]),
        forbidden_callers: BTreeSet::from(["restricted_caller".to_string()]),
        enable_ap2_gated_sales: true,
        read_only_only_mvp: false,
        ..WebMcpGatePolicy::default()
    }
}

pub(super) fn build_sim_sales_policy(
    ids: &SimIdentities,
    merchant_id: &str,
    seller_origin: &str,
    allow_autonomous_hnp: bool,
    hnp_spend_ceiling_minor: u64,
) -> Result<SalesGatePolicy, WebMcpGateError> {
    let mut policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        require_security_locked_ucp: true,
        allow_autonomous_hnp,
        hnp_spend_ceiling_minor,
        ..SalesGatePolicy::default()
    };
    policy.bind_buyer_identity(
        &ids.buyer,
        CompanyId::parse("acme-corp")?,
        BTreeSet::from([PrincipalId::parse("buyer-procurement-agent")?]),
    );
    policy.bind_merchant_identity(
        &ids.merchant,
        PrincipalId::parse(merchant_id)?,
        BTreeSet::from([CanonicalOrigin::parse(seller_origin)?]),
    );
    policy.bind_hitl_surface_identity(
        &ids.hitl_surface,
        BTreeSet::from([CompanyId::parse("acme-corp")?]),
    );
    Ok(policy)
}

pub(super) fn seal_simulation_report(
    scenario: SimulationScenarioKind,
    origin: &str,
    steps: Vec<SimulationStep>,
    worm_receipt_hashes: Vec<String>,
    gate_signer: &Ed25519Identity,
) -> Result<SimulationReport, WebMcpGateError> {
    let step_count = steps.len();
    let passed_steps = steps.iter().filter(|s| s.passed).count();
    let passed = step_count > 0 && passed_steps == step_count;

    let summary_payload = json!({
        "scenario": scenario.slug(),
        "passed": passed,
        "stepCount": step_count,
        "passedSteps": passed_steps,
        "steps": steps,
        "wormReceiptHashes": worm_receipt_hashes,
    });
    let summary_blake3_hex = jcs_blake3_hex(&summary_payload)?;
    let audit_receipt = SignedAuditReceipt::seal_json_and_sign_typed(
        0,
        SIM_NOW_UNIX,
        "commerce_simulation",
        "webmcp-gate-simulator",
        origin,
        Some(scenario.slug()),
        false,
        passed,
        &summary_payload,
        worm_receipt_hashes.last().cloned(),
        JwsArtifactTyp::WebMcpSimulationReceipt,
        gate_signer,
    )?;

    Ok(SimulationReport {
        scenario,
        scenario_slug: scenario.slug().to_string(),
        title: scenario.title().to_string(),
        passed,
        step_count,
        passed_steps,
        steps,
        worm_receipt_hashes,
        summary_blake3_hex,
        audit_receipt,
    })
}

/// Executes a single reusable A2A Commerce simulation scenario and seals the report.
pub fn run_simulation(kind: SimulationScenarioKind) -> Result<SimulationReport, WebMcpGateError> {
    match kind {
        SimulationScenarioKind::B2bRfpQuoteToClose => run_b2b_rfp_simulation(),
        SimulationScenarioKind::HnpAutonomousRestockX402 => run_hnp_restock_x402_simulation(),
        SimulationScenarioKind::AdversarialCommerceDefense => run_adversarial_defense_simulation(),
        SimulationScenarioKind::NegotiatedReputationTrade => {
            run_negotiated_reputation_trade_simulation()
        }
    }
}

/// Executes all 4 reusable A2A Commerce simulations and seals an aggregate report.
pub fn run_all_simulations() -> Result<AllSimulationsReport, WebMcpGateError> {
    let scenarios = vec![
        run_simulation(SimulationScenarioKind::B2bRfpQuoteToClose)?,
        run_simulation(SimulationScenarioKind::HnpAutonomousRestockX402)?,
        run_simulation(SimulationScenarioKind::AdversarialCommerceDefense)?,
        run_simulation(SimulationScenarioKind::NegotiatedReputationTrade)?,
    ];
    let scenario_count = scenarios.len();
    let passed_count = scenarios.iter().filter(|r| r.passed).count();
    let all_passed = passed_count == scenario_count;

    let summary_payload = json!({
        "allPassed": all_passed,
        "scenarioCount": scenario_count,
        "passedCount": passed_count,
        "scenarioDigests": scenarios.iter().map(|s| json!({
            "slug": s.scenario_slug,
            "passed": s.passed,
            "summaryBlake3Hex": s.summary_blake3_hex,
        })).collect::<Vec<_>>(),
    });
    let summary_blake3_hex = jcs_blake3_hex(&summary_payload)?;
    let ids = derive_sim_identities("webmcp-gate.sim.all");
    let audit_receipt = SignedAuditReceipt::seal_json_and_sign_typed(
        0,
        SIM_NOW_UNIX,
        "commerce_simulation_suite",
        "webmcp-gate-simulator",
        "https://sim.webmcp-gate.example",
        Some("all"),
        false,
        all_passed,
        &summary_payload,
        None,
        JwsArtifactTyp::WebMcpSimulationReceipt,
        &ids.gate_signer,
    )?;

    Ok(AllSimulationsReport {
        all_passed,
        scenario_count,
        passed_count,
        scenarios,
        summary_blake3_hex,
        audit_receipt,
    })
}
