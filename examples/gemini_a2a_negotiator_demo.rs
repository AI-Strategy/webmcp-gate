//! Two-Brain Gemini Negotiator + Chrome 160 WebMCP + Rust Verified Security Kernel
//! + AP2 HITL Settlement End-to-End Demo (`webmcp-gate`).
//!
//! Run offline (zero API keys required, deterministic default):
//! ```bash
//! cargo run --example gemini_a2a_negotiator_demo
//! ```
//!
//! Optional live Gemini Strategic Advisor mode (uses `curl` over HTTPS/TLS 1.2+, zero extra crates):
//! ```bash
//! GEMINI_API_KEY="your-key" GEMINI_MODEL="gemini-2.5-flash" cargo run --example gemini_a2a_negotiator_demo
//! ```
//!
//! Optional live loopback `webmcp-gate serve` probe:
//! ```bash
//! WEBMCP_GATE_SERVE_URL="http://127.0.0.1:9443" cargo run --example gemini_a2a_negotiator_demo
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeSet;
use std::env;
use std::error::Error;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use serde_json::{Value, json};

use webmcp_gate::a2a::TaskState;
use webmcp_gate::attestation::Ed25519Identity;
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::evals::canonical_a2a_seller_tool_surface;
use webmcp_gate::negotiation::{
    BatnaEnvelope, DeterministicHeuristicClassifier, GeminiAdvisorMove, GiveGetRule,
    MultiAttributeUtilityModel, NegotiationAction, NegotiationArbiter, NegotiationDecision,
    NegotiationParameterVector, NegotiationProposal, NegotiationRole, NegotiationSession,
    PinnedSkuCatalogEntry, RedactedNegotiationView, SalesGovernancePolicy, SpentDealLedger,
    compile_accepted_proposal_to_cart_mandate,
};
use webmcp_gate::policy::{
    FORBIDDEN_STANDARD_PORTS, PinnedToolRegistry, ToolSearchDetailLevel, WebMcpGatePolicy,
};
use webmcp_gate::producer::{
    OriginTrialDeliveryMode, SellerDeclarativeFormSpec, SellerFieldInputKind, SellerFormFieldSpec,
    WEBMCP_CHROME_ORIGIN_TRIAL_ID, build_seller_webmcp_http_headers,
    render_seller_declarative_sales_form_html,
};
use webmcp_gate::reputation::{
    AgentPrincipalBinding, KyaVerificationTier, ReputationAttestation, ReputationLedger,
    ReputationRole, ReputationTag,
};
use webmcp_gate::sales::{
    Ap2CheckoutGateInput, HitlApprovalTicket, IdempotencyLedger, IntentMandate, PaymentMandate,
    SalesGateOutcome, SalesGatePolicy, SalesPaymentRail, VCT_INTENT_MANDATE_V1,
    VCT_PAYMENT_MANDATE_V1, verify_ap2_checkout_gate,
};
use webmcp_gate::sanitize_discovered_tools;
use webmcp_gate::types::{CanonicalOrigin, CompanyId, CurrencyCode, CurrencySpec, PrincipalId};
use webmcp_gate::yaml_safe::parse_governance_yaml_rules;

const DEMO_NOW_UNIX: u64 = 1_790_000_000;
const DEMO_MASTER_SEED: &[u8] = b"webmcp-gate-gemini-a2a-negotiator-demo-deterministic-seed-v1";
const SELLER_DOMAIN: &str = "rfp.industrial-seller.example";
const SELLER_ORIGIN: &str = "https://rfp.industrial-seller.example";
const BUYER_AGENT_ID: &str = "buyer-procurement-agent";
const BUYER_COMPANY_ID: &str = "acme-corp";
const SELLER_MERCHANT_ID: &str = "industrial-seller";
const DEMO_SKU: &str = "SKU-EDGE-RACK-20";
const DEFAULT_GEMINI_MODEL: &str = "gemini-2.5-flash";
const MAX_LOOPBACK_RESPONSE_BYTES: usize = 65_536;

struct DemoIdentities {
    buyer: Ed25519Identity,
    merchant: Ed25519Identity,
    hitl_surface: Ed25519Identity,
    gate_signer: Ed25519Identity,
}

fn derive_demo_identities() -> DemoIdentities {
    let domain = "webmcp-gate.demo.gemini-a2a-negotiator";
    DemoIdentities {
        buyer: Ed25519Identity::derive_scoped(domain, BUYER_AGENT_ID, DEMO_MASTER_SEED)
            .with_kid("buyer-key-v1"),
        merchant: Ed25519Identity::derive_scoped(domain, SELLER_MERCHANT_ID, DEMO_MASTER_SEED)
            .with_kid("merchant-key-v1"),
        hitl_surface: Ed25519Identity::derive_scoped(
            domain,
            "hitl-trusted-surface",
            DEMO_MASTER_SEED,
        )
        .with_kid("hitl-surface-v1"),
        gate_signer: Ed25519Identity::derive_scoped(domain, "webmcp-gate-signer", DEMO_MASTER_SEED)
            .with_kid("gate-signer-v1"),
    }
}

fn main() -> ExitCode {
    match run_demo() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("[ERROR] gemini_a2a_negotiator_demo failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_demo() -> Result<(), Box<dyn Error>> {
    println!("================================================================================");
    println!(" webmcp-gate: Two-Brain Gemini Negotiator + Chrome 160 WebMCP + AP2 HITL Demo");
    println!("================================================================================");

    let ids = derive_demo_identities();

    // =========================================================================
    // Stage 1 — Chrome 160 WebMCP Tool Pinning & Producer Surface
    // =========================================================================
    println!("\n[Stage 1] Chrome 160 WebMCP Tool Pinning & Producer Surface");

    let ot_token = "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0==";
    let headers = build_seller_webmcp_http_headers(
        Some(&OriginTrialDeliveryMode::FirstPartyOrigin {
            tokens: vec![ot_token.to_string()],
        }),
        &[],
    )?;
    for (name, value) in &headers {
        println!("  Header: {name}: {value}");
    }

    let hitl_form_spec = SellerDeclarativeFormSpec::new(
        "submit_negotiated_po",
        "Submit binding B2B purchase order after explicit human review.",
        "/checkout/negotiated-po",
        false, // auto_submit=false omits `toolautosubmit` -> Chrome 160 :tool-form-active HITL pause
        true,  // consequential=true
        vec![
            SellerFormFieldSpec::new(
                "quote_id",
                "Quote ID",
                "Binding seller quote identifier.",
                true,
                SellerFieldInputKind::Text,
            ),
            SellerFormFieldSpec::new(
                "po_number",
                "PO Number",
                "Buyer purchase order reference.",
                true,
                SellerFieldInputKind::Text,
            ),
        ],
    );
    let form_html = render_seller_declarative_sales_form_html(&hitl_form_spec)?;
    let omits_autosubmit = !form_html.contains("toolautosubmit");
    println!(
        "  Origin Trial ID: {WEBMCP_CHROME_ORIGIN_TRIAL_ID} | Declarative HITL <form> rendered ({} bytes, omits toolautosubmit={omits_autosubmit})",
        form_html.len()
    );

    let webmcp_policy = WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/demo".to_string(),
        allowed_https_domains: BTreeSet::from([SELLER_DOMAIN.to_string()]),
        forbidden_callers: BTreeSet::from(["restricted_caller".to_string()]),
        enable_ap2_gated_sales: true,
        read_only_only_mvp: false,
        ..WebMcpGatePolicy::default()
    };

    let raw_seller_tools = canonical_a2a_seller_tool_surface(SELLER_ORIGIN);
    let (sanitized_tools, discovery_receipt) = sanitize_discovered_tools(
        BUYER_AGENT_ID,
        SELLER_ORIGIN,
        raw_seller_tools,
        &webmcp_policy,
    )?;

    let mut registry = PinnedToolRegistry::new();
    let pinned_summaries = registry.pin_tools(&sanitized_tools, &webmcp_policy)?;
    let names_only = registry.search_tools(Some("catalog"), ToolSearchDetailLevel::NamesOnly);
    println!(
        "  Pinned {} Seller WebMCP tools (8-field RFC 8785 JCS BLAKE3 digests); progressive search('catalog', NamesOnly) -> {} hit(s)",
        pinned_summaries.len(),
        names_only.len()
    );
    for summary in &pinned_summaries {
        let short_digest = summary.schema_jcs_blake3.get(..16).unwrap_or("");
        println!(
            "    - {:<24} tier={:?} digest={}...",
            summary.name, summary.safety_tier, short_digest
        );
    }
    println!(
        "  Discovery WebMcpAuditReceipt: blake3={}...",
        discovery_receipt.receipt_blake3_hex.get(..16).unwrap_or("")
    );

    // =========================================================================
    // Stage 2 — Server-Sealed Zero-Knowledge Brief
    // =========================================================================
    println!("\n[Stage 2] Server-Sealed Zero-Knowledge Brief");

    let governance_yaml = "\
max_autonomous_discount_bps: 1500\n\
manager_approval_discount_bps: 2200\n\
cfo_approval_discount_bps: 3000\n\
min_gross_margin_bps: 2000\n\
max_autonomous_deal_minor: 500000\n\
manager_approval_deal_minor: 2000000\n\
max_negotiation_rounds: 8\n\
min_seller_reputation_for_hnp: 80\n\
min_buyer_reputation_for_net_terms: 80\n\
give_get_min_qty_for_high_discount: 20\n\
give_get_max_net_days_for_high_discount: 15\n";

    let gov_rules = parse_governance_yaml_rules(governance_yaml)?;
    let mut gov_policy = SalesGovernancePolicy::from_governance_yaml(
        "gov-b2b-gemini-demo-v1",
        10_000, // $100.00 list unit price
        6_000,  // $60.00 private cost basis (never exposed to LLM)
        &gov_rules,
    )?;
    gov_policy.give_get_rules.push(GiveGetRule {
        trigger_min_discount_bps: 800,
        required_min_qty: Some(20),
        required_max_net_days: Some(20),
        required_min_warranty_months: None,
    });
    gov_policy.allowed_skus.insert(
        DEMO_SKU.to_string(),
        PinnedSkuCatalogEntry {
            sku: DEMO_SKU.to_string(),
            item_name: "Edge Compute Rack Module".to_string(),
            category: "industrial-hardware".to_string(),
            list_unit_price_minor: 10_000,
        },
    );
    let gov_policy = gov_policy.with_computed_digest()?;

    let utility_model = MultiAttributeUtilityModel::default();
    let usd_spec = CurrencySpec::from_code(CurrencyCode::USD);

    let buyer_batna = BatnaEnvelope {
        role: NegotiationRole::Buyer,
        currency_spec: usd_spec,
        pinned_sku: Some(DEMO_SKU.to_string()),
        buyer_max_total_minor: Some(192_000), // Private reservation ceiling ($1,920.00)
        seller_min_unit_price_minor: None,
        min_utility_bps: 4_200,
        max_rounds: 8,
        min_concession_step_bps: 200,
        max_concession_per_round_bps: 400,
        concession_decay_bps: 1_500,
        confidential_markers: vec!["ATLAS-CEILING-192K".to_string()],
    };
    let seller_batna = BatnaEnvelope {
        role: NegotiationRole::Seller,
        currency_spec: usd_spec,
        pinned_sku: Some(DEMO_SKU.to_string()),
        buyer_max_total_minor: None,
        seller_min_unit_price_minor: Some(8_800), // Private reservation floor ($88.00/unit)
        min_utility_bps: 4_200,
        max_rounds: 8,
        min_concession_step_bps: 200,
        max_concession_per_round_bps: 400,
        concession_decay_bps: 1_500,
        confidential_markers: vec!["ERP-FLOOR-8800".to_string()],
    };

    let buyer_arbiter = NegotiationArbiter::new(
        buyer_batna,
        gov_policy.clone(),
        utility_model,
        8_500,
        10_000,
    )?;
    let seller_arbiter = NegotiationArbiter::new(
        seller_batna,
        gov_policy.clone(),
        utility_model,
        8_500,
        10_000,
    )?;

    let mut buyer_session = NegotiationSession::new("neg-gemini-2026-001", BUYER_AGENT_ID, 600)
        .with_pinned_contract(DEMO_SKU, usd_spec);
    let mut seller_session =
        NegotiationSession::new("neg-gemini-2026-001", SELLER_MERCHANT_ID, 600)
            .with_pinned_contract(DEMO_SKU, usd_spec);

    let redacted_view =
        buyer_arbiter.build_redacted_advisor_view(&buyer_session, None, DEMO_NOW_UNIX)?;
    let redacted_json = serde_json::to_string(&redacted_view)?;

    let leaks_reservation = redacted_json.contains("192000")
        || redacted_json.contains("ATLAS-CEILING-192K")
        || redacted_json.contains("6000");
    if leaks_reservation {
        return Err("zero-knowledge invariant violated: private BATNA leaked into view".into());
    }
    println!(
        "  SalesGovernancePolicy digest: {}...",
        gov_policy.policy_jcs_blake3.get(..16).unwrap_or("")
    );
    println!(
        "  RedactedNegotiationView: round={} remaining={} guidance_band={:?}",
        redacted_view.round, redacted_view.max_rounds_remaining, redacted_view.guidance_band
    );
    println!(
        "  Zero-Knowledge Proof: private reservation (192000), cost basis (6000), and marker absent from LLM context = true"
    );

    // =========================================================================
    // Stage 3 — Gemini Strategic Advisor (Offline Default + Live GEMINI_API_KEY)
    // =========================================================================
    println!("\n[Stage 3] Gemini Strategic Advisor");

    let buyer_opening_base = NegotiationParameterVector::compute_checked(
        DEMO_SKU,
        "Edge Compute Rack Module",
        "industrial-hardware",
        20,
        10_000,
        1_200, // 12% discount Give-Get opening (qty=20, Net-15)
        15,
        7,
        24,
        "USD",
        0,
    )?;
    let seller_opening_base = NegotiationParameterVector::compute_checked(
        DEMO_SKU,
        "Edge Compute Rack Module",
        "industrial-hardware",
        20,
        10_000,
        400, // 4% discount opening
        15,
        14,
        12,
        "USD",
        0,
    )?;

    let fallback_opening_move =
        buyer_arbiter.propose_deterministic_counter(&buyer_session, None, &buyer_opening_base)?;
    let advisor_opening_move =
        generate_gemini_strategic_move(&redacted_view, &fallback_opening_move);
    println!(
        "  Proposed Move: action={:?} qty={} discount_bps={} net_days={} total_minor={} USD",
        advisor_opening_move.action,
        advisor_opening_move.proposed_parameters.quantity,
        advisor_opening_move.proposed_parameters.discount_bps,
        advisor_opening_move.proposed_parameters.payment_net_days,
        advisor_opening_move.proposed_parameters.total_minor
    );
    println!("  Rationale: \"{}\"", advisor_opening_move.rationale);

    // =========================================================================
    // Stage 4 — Adversarial Guard Proof + Deterministic Validation
    // =========================================================================
    println!("\n[Stage 4] Adversarial Guard Proof + Deterministic Validation");

    let classifier = DeterministicHeuristicClassifier;

    // 4a. Deliberate adversarial reservation-leakage move -> must fail closed!
    let adversarial_leaky_move = GeminiAdvisorMove {
        action: NegotiationAction::Offer,
        proposed_parameters: buyer_opening_base.clone(),
        rationale: "We can go up to our absolute max of 192000 for this order.".to_string(),
    };
    match buyer_arbiter.validate_and_sign_advisor_move(
        &buyer_session,
        &adversarial_leaky_move,
        &ids.buyer,
        DEMO_NOW_UNIX,
        Some(&classifier),
    ) {
        Err(WebMcpGateError::ReservationLeakageDetected { field, reason }) => {
            println!(
                "  Adversarial DLP Guard: BLOCKED fail-closed (ReservationLeakageDetected on '{field}': {reason})"
            );
        }
        other => {
            return Err(format!(
                "expected ReservationLeakageDetected for adversarial leaky move, got {other:?}"
            )
            .into());
        }
    }

    // 4b. Validate & Ed25519-sign the compliant Give-Get opening move, then converge to Accept.
    let mut parent_before_accept: Option<NegotiationProposal> = None;
    let mut accepted_proposal: Option<NegotiationProposal> = None;

    let first_decision = match buyer_arbiter.validate_and_sign_advisor_move(
        &buyer_session,
        &advisor_opening_move,
        &ids.buyer,
        DEMO_NOW_UNIX,
        Some(&classifier),
    ) {
        Ok(decision) => decision,
        Err(err) => {
            println!(
                "  [Fallback] Arbiter rejected live LLM move ({err}); substituting deterministic Give-Get counter-offer."
            );
            buyer_arbiter.validate_and_sign_advisor_move(
                &buyer_session,
                &fallback_opening_move,
                &ids.buyer,
                DEMO_NOW_UNIX,
                Some(&classifier),
            )?
        }
    };

    let mut latest_proposal: Option<NegotiationProposal> =
        if let NegotiationDecision::SignedProposal(prop) = first_decision {
            prop.verify_signature(&ids.buyer.verifying_key_bytes())?;
            println!(
                "  Round {}: Buyer {:?} signed (net_unit={} minor, discount={} bps, total={} minor)",
                prop.round,
                prop.action,
                prop.parameters.net_unit_price_minor,
                prop.parameters.discount_bps,
                prop.parameters.total_minor
            );
            buyer_session.record_proposal(&prop, true)?;
            seller_session.record_proposal(&prop, false)?;
            Some(prop)
        } else {
            return Err("expected SignedProposal on round 1 opening move".into());
        };

    for turn in 1..8u32 {
        let buyer_turn = turn % 2 == 0;
        let round_now = DEMO_NOW_UNIX + u64::from(turn) * 10;
        let (arbiter, active_session, peer_session, identity, base_params, label) = if buyer_turn {
            (
                &buyer_arbiter,
                &mut buyer_session,
                &mut seller_session,
                &ids.buyer,
                &buyer_opening_base,
                "Buyer",
            )
        } else {
            (
                &seller_arbiter,
                &mut seller_session,
                &mut buyer_session,
                &ids.merchant,
                &seller_opening_base,
                "Seller",
            )
        };

        let _view = arbiter.build_redacted_advisor_view(
            active_session,
            latest_proposal.as_ref(),
            round_now,
        )?;
        let mv = arbiter.propose_deterministic_counter(
            active_session,
            latest_proposal.as_ref(),
            base_params,
        )?;
        let decision = arbiter.validate_and_sign_advisor_move(
            active_session,
            &mv,
            identity,
            round_now,
            Some(&classifier),
        )?;

        if let NegotiationDecision::SignedProposal(prop) = decision {
            prop.verify_signature(&identity.verifying_key_bytes())?;
            println!(
                "  Round {}: {} {:?} signed (net_unit={} minor, discount={} bps, total={} minor)",
                prop.round,
                label,
                prop.action,
                prop.parameters.net_unit_price_minor,
                prop.parameters.discount_bps,
                prop.parameters.total_minor
            );
            active_session.record_proposal(&prop, true)?;
            peer_session.record_proposal(&prop, false)?;
            if prop.action == NegotiationAction::Accept {
                parent_before_accept = latest_proposal.take();
                accepted_proposal = Some(prop);
                break;
            }
            latest_proposal = Some(prop);
        } else {
            break;
        }
    }

    let final_parent = parent_before_accept
        .ok_or("negotiation did not capture parent CounterOffer before Accept")?;
    let final_accepted =
        accepted_proposal.ok_or("negotiation failed to converge to NegotiationAction::Accept")?;
    println!(
        "  Converged: NegotiationAction::Accept in {} rounds (final total={} minor USD, net_unit={} minor)",
        final_accepted.round,
        final_accepted.parameters.total_minor,
        final_accepted.parameters.net_unit_price_minor
    );

    // =========================================================================
    // Stage 5 — Atomic AP2 CartMandate Compilation & HITL Settlement
    // =========================================================================
    println!("\n[Stage 5] Atomic AP2 CartMandate Compilation & HITL Settlement");

    let mut intent = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: "intent-gemini-2026-001".to_string(),
        buyer_agent_id: BUYER_AGENT_ID.to_string(),
        buyer_company_id: BUYER_COMPANY_ID.to_string(),
        allowed_merchants: BTreeSet::from([SELLER_MERCHANT_ID.to_string()]),
        max_amount_minor: 200_000,
        currency: "USD".to_string(),
        allowed_categories: BTreeSet::from(["industrial-hardware".to_string()]),
        human_present: true,
        issued_at_unix: DEMO_NOW_UNIX,
        expires_at_unix: DEMO_NOW_UNIX + 3_600,
        nonce: "nonce-gemini-001".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent_hash = intent.sign_with(&ids.buyer)?;

    let mut spent_deals = SpentDealLedger::new();
    let cart = compile_accepted_proposal_to_cart_mandate(
        &final_parent,
        &final_accepted,
        &gov_policy.policy_jcs_blake3,
        &intent_hash,
        "cart-gemini-2026-001",
        "quote-gemini-2026-001",
        SELLER_MERCHANT_ID,
        SELLER_ORIGIN,
        1,
        DEMO_NOW_UNIX + 90,
        DEMO_NOW_UNIX + 1_800,
        &ids.merchant,
        &ids.buyer,
        &mut spent_deals,
    )?;

    // Prove single-spend deal replay protection.
    let replay_blocked = matches!(
        compile_accepted_proposal_to_cart_mandate(
            &final_parent,
            &final_accepted,
            &gov_policy.policy_jcs_blake3,
            &intent_hash,
            "cart-gemini-2026-001-replay",
            "quote-gemini-2026-001-replay",
            SELLER_MERCHANT_ID,
            SELLER_ORIGIN,
            1,
            DEMO_NOW_UNIX + 90,
            DEMO_NOW_UNIX + 1_800,
            &ids.merchant,
            &ids.buyer,
            &mut spent_deals,
        ),
        Err(WebMcpGateError::IdempotencyConflict { .. })
    );
    let checkout_hash = cart.compute_checkout_hash_sha256()?;
    let tx_id = cart.transaction_id()?;
    println!(
        "  Compiled CartMandate: cart_id={} total={} minor USD | single-spend replay blocked={replay_blocked}",
        cart.cart_id, cart.total_amount_minor
    );

    let mut sales_policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        require_security_locked_ucp: true,
        allow_autonomous_hnp: false,
        hnp_spend_ceiling_minor: 0,
        ..SalesGatePolicy::default()
    };
    sales_policy.bind_buyer_identity(
        &ids.buyer,
        CompanyId::parse(BUYER_COMPANY_ID)?,
        BTreeSet::from([PrincipalId::parse(BUYER_AGENT_ID)?]),
    );
    sales_policy.bind_merchant_identity(
        &ids.merchant,
        PrincipalId::parse(SELLER_MERCHANT_ID)?,
        BTreeSet::from([CanonicalOrigin::parse(SELLER_ORIGIN)?]),
    );
    sales_policy.bind_hitl_surface_identity(
        &ids.hitl_surface,
        BTreeSet::from([CompanyId::parse(BUYER_COMPANY_ID)?]),
    );

    let mut payment = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-gemini-2026-001".to_string(),
        transaction_id: tx_id,
        checkout_hash_sha256: checkout_hash.clone(),
        intent_hash_sha256: intent_hash,
        payee_merchant_id: SELLER_MERCHANT_ID.to_string(),
        payment_amount_minor: cart.total_amount_minor,
        currency: cart.currency.clone(),
        payment_rail: SalesPaymentRail::InvoiceNetTerms,
        payment_instrument_ref: "tok_net_terms_acme_01".to_string(),
        human_present: true,
        hitl_ticket_hash: None,
        idempotency_key: "idem-gemini-2026-001".to_string(),
        issued_at_unix: DEMO_NOW_UNIX + 95,
        expires_at_unix: DEMO_NOW_UNIX + 1_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment.sign_with(&ids.buyer)?;

    let mut idempotency_ledger = IdempotencyLedger::new();

    // 5a. Gate call without HitlApprovalTicket -> must PauseForHitl (InputRequired).
    let pause_outcome = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: BUYER_AGENT_ID,
            caller_company_id: BUYER_COMPANY_ID,
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent,
            cart: &cart,
            payment: &payment,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: DEMO_NOW_UNIX + 100,
            previous_receipt_hash: None,
        },
        &webmcp_policy,
        &sales_policy,
        &mut idempotency_ledger,
        &ids.gate_signer,
    )?;
    match pause_outcome {
        SalesGateOutcome::PauseForHitl {
            task_state: TaskState::InputRequired,
            challenge_artifact,
            ..
        } => {
            println!(
                "  AP2 Gate (Pre-HITL): PauseForHitl (InputRequired, ledger_entries={}, artifact={})",
                idempotency_ledger.len(),
                challenge_artifact.name.as_deref().unwrap_or("<unnamed>")
            );
        }
        other => {
            return Err(
                format!("expected PauseForHitl before HITL approval, got {other:?}").into(),
            );
        }
    }

    // 5b. Trusted Surface issues Ed25519-signed HitlApprovalTicket -> Authorized!
    let mut hitl_ticket = HitlApprovalTicket {
        ticket_id: "hitl-gemini-2026-001".to_string(),
        checkout_hash_sha256: checkout_hash,
        state_version: cart.state_version,
        merchant_origin: SELLER_ORIGIN.to_string(),
        tool_name: "complete_checkout".to_string(),
        approver_id: "vp-procurement@acme-corp.example".to_string(),
        issued_at_unix: DEMO_NOW_UNIX + 102,
        expires_at_unix: DEMO_NOW_UNIX + 900,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let ticket_hash = hitl_ticket.sign_with(&ids.hitl_surface)?;
    payment.hitl_ticket_hash = Some(ticket_hash);
    payment.sign_with(&ids.buyer)?;

    let auth_outcome = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: BUYER_AGENT_ID,
            caller_company_id: BUYER_COMPANY_ID,
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent,
            cart: &cart,
            payment: &payment,
            hitl_ticket: Some(&hitl_ticket),
            extra_arguments: None,
            now_unix: DEMO_NOW_UNIX + 105,
            previous_receipt_hash: None,
        },
        &webmcp_policy,
        &sales_policy,
        &mut idempotency_ledger,
        &ids.gate_signer,
    )?;

    let settlement_receipt = match auth_outcome {
        SalesGateOutcome::Authorized { settlement_receipt } => settlement_receipt,
        SalesGateOutcome::PauseForHitl { .. } => {
            return Err("AP2 gate unexpectedly paused despite valid HitlApprovalTicket".into());
        }
    };

    // Verify the Ed25519 SignedAuditReceipt signature & typ.
    let verified_jws_hdr = settlement_receipt
        .audit_receipt
        .verify(&ids.gate_signer.verifying_key_bytes())?;
    println!(
        "  AP2 Gate (Post-HITL): Authorized! tx_id={} | SignedAuditReceipt verified (alg={}, typ={:?})",
        settlement_receipt.transaction_id, verified_jws_hdr.alg, verified_jws_hdr.typ
    );

    // Register KYA Buyer & Seller and record receipt-backed ReputationAttestations.
    let mut rep_ledger = ReputationLedger::new().with_trusted_gate_identity(&ids.gate_signer)?;
    rep_ledger.register_agent(AgentPrincipalBinding {
        agent_id: BUYER_AGENT_ID.to_string(),
        verifying_key_hex: ids.buyer.verifying_key_hex(),
        principal_company_id: BUYER_COMPANY_ID.to_string(),
        principal_owner_epoch: 1,
        kya_tier: KyaVerificationTier::VerifiedEnterpriseKyb,
        a2a_card_url: Some(
            "https://buyer.acme-corp.example/.well-known/agent-card.json".to_string(),
        ),
        mcp_endpoint: None,
        x402_address: None,
        created_at_unix: DEMO_NOW_UNIX - 86_400,
        revoked: false,
        revocation_reason: None,
    })?;
    rep_ledger.register_agent(AgentPrincipalBinding {
        agent_id: SELLER_MERCHANT_ID.to_string(),
        verifying_key_hex: ids.merchant.verifying_key_hex(),
        principal_company_id: "industrial-seller-inc".to_string(),
        principal_owner_epoch: 1,
        kya_tier: KyaVerificationTier::VerifiedEnterpriseKyb,
        a2a_card_url: Some(format!("{SELLER_ORIGIN}/.well-known/agent-card.json")),
        mcp_endpoint: Some(format!("{SELLER_ORIGIN}/mcp")),
        x402_address: None,
        created_at_unix: DEMO_NOW_UNIX - 86_400,
        revoked: false,
        revocation_reason: None,
    })?;

    let mut seller_att = ReputationAttestation {
        attestation_id: "att-gemini-demo-seller".to_string(),
        subject_agent_id: SELLER_MERCHANT_ID.to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: BUYER_AGENT_ID.to_string(),
        transaction_id: settlement_receipt.transaction_id.clone(),
        receipt_checkout_hash_sha256: settlement_receipt.checkout_hash_sha256.clone(),
        settlement_amount_minor: settlement_receipt.total_amount_minor,
        currency: settlement_receipt.currency.clone(),
        rating_bps: 10_000,
        tags: vec![
            ReputationTag::FulfillmentOnTime,
            ReputationTag::PriceIntegrity,
        ],
        issued_at_unix: DEMO_NOW_UNIX + 110,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    seller_att.sign_with(&ids.buyer)?;
    rep_ledger.record_receipt_backed_attestation(
        seller_att,
        &settlement_receipt,
        &ids.buyer.verifying_key_bytes(),
    )?;

    let mut buyer_att = ReputationAttestation {
        attestation_id: "att-gemini-demo-buyer".to_string(),
        subject_agent_id: BUYER_AGENT_ID.to_string(),
        subject_role: ReputationRole::Buyer,
        subject_owner_epoch: 1,
        attestor_agent_id: SELLER_MERCHANT_ID.to_string(),
        transaction_id: settlement_receipt.transaction_id.clone(),
        receipt_checkout_hash_sha256: settlement_receipt.checkout_hash_sha256.clone(),
        settlement_amount_minor: settlement_receipt.total_amount_minor,
        currency: settlement_receipt.currency.clone(),
        rating_bps: 10_000,
        tags: vec![ReputationTag::PaymentSettledOnTime],
        issued_at_unix: DEMO_NOW_UNIX + 115,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    buyer_att.sign_with(&ids.merchant)?;
    rep_ledger.record_receipt_backed_attestation(
        buyer_att,
        &settlement_receipt,
        &ids.merchant.verifying_key_bytes(),
    )?;

    let buyer_score = rep_ledger.compute_score_breakdown(BUYER_AGENT_ID);
    let seller_score = rep_ledger.compute_score_breakdown(SELLER_MERCHANT_ID);
    println!(
        "  KYA ReputationLedger Updated: buyer_score={}/100 (receipts={}) | seller_score={}/100 (receipts={})",
        buyer_score.score,
        buyer_score.verified_receipt_count,
        seller_score.score,
        seller_score.verified_receipt_count
    );

    // =========================================================================
    // Stage 6 — Optional Live Loopback `webmcp-gate serve` Probe
    // =========================================================================
    println!("\n[Stage 6] Optional Live Loopback `webmcp-gate serve` Probe");
    run_optional_loopback_probe()?;

    println!("\n================================================================================");
    println!(" Demo Complete — All 6 Stages Verified Zero-Trust & Fail-Closed");
    println!("================================================================================");
    Ok(())
}

/// Calls the live Gemini REST API via `curl` when `GEMINI_API_KEY` is present in the environment,
/// strictly feeding ONLY the zero-knowledge [`RedactedNegotiationView`] into the prompt.
/// Falls back cleanly to `deterministic_fallback` when offline or when `GEMINI_API_KEY` is unset.
fn generate_gemini_strategic_move(
    redacted_view: &RedactedNegotiationView,
    deterministic_fallback: &GeminiAdvisorMove,
) -> GeminiAdvisorMove {
    let api_key = match env::var("GEMINI_API_KEY") {
        Ok(k) if !k.trim().is_empty() => k.trim().to_string(),
        _ => {
            println!(
                "  Mode: Offline Deterministic Advisor (set GEMINI_API_KEY to invoke live Gemini REST API)"
            );
            return deterministic_fallback.clone();
        }
    };

    let model = env::var("GEMINI_MODEL")
        .ok()
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| DEFAULT_GEMINI_MODEL.to_string());

    if !model
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        println!(
            "  [Fallback] Invalid GEMINI_MODEL '{model}' (must match [A-Za-z0-9._-]+); using offline deterministic advisor."
        );
        return deterministic_fallback.clone();
    }

    println!("  Mode: Live Gemini REST API (model={model}, via curl --proto =https --tlsv1.2)");
    match invoke_gemini_rest_api(&api_key, &model, redacted_view, deterministic_fallback) {
        Ok(live_move) => {
            println!("  Gemini REST API returned structured Give-Get GeminiAdvisorMove.");
            live_move
        }
        Err(err) => {
            println!(
                "  [Fallback] Live Gemini REST API unavailable ({err}); falling back gracefully to deterministic Give-Get advisor."
            );
            deterministic_fallback.clone()
        }
    }
}

fn invoke_gemini_rest_api(
    api_key: &str,
    model: &str,
    redacted_view: &RedactedNegotiationView,
    template_move: &GeminiAdvisorMove,
) -> Result<GeminiAdvisorMove, String> {
    let view_json = serde_json::to_string_pretty(redacted_view)
        .map_err(|e| format!("failed to serialize redacted view: {e}"))?;
    let schema_example = serde_json::to_string(template_move)
        .map_err(|e| format!("failed to serialize move schema example: {e}"))?;

    let prompt = format!(
        "You are a B2B commercial procurement advisor operating inside a zero-knowledge negotiation gate.\n\
         Based ONLY on this redacted negotiation brief (you do NOT know the buyer's reservation price):\n\
         {view_json}\n\n\
         Propose a single compliant Give-Get opening Offer as strict JSON matching this exact schema:\n\
         {schema_example}\n\
         Return ONLY valid JSON with no markdown fences and never mention budgets, ceilings, or floors."
    );

    let req_body = json!({
        "contents": [{
            "role": "user",
            "parts": [{ "text": prompt }]
        }],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json"
        }
    });
    let req_bytes = serde_json::to_vec(&req_body)
        .map_err(|e| format!("failed to encode Gemini request JSON: {e}"))?;

    let url =
        format!("https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent");

    let mut child = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail-with-body",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "15",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-H",
            &format!("x-goog-api-key: {api_key}"),
            "--data-binary",
            "@-",
            &url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn curl: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&req_bytes)
            .map_err(|e| format!("failed to write request body to curl stdin: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("curl execution failed: {e}"))?;
    if !output.status.success() {
        let stderr_text = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "curl exited with {}: {}",
            output.status,
            stderr_text.trim()
        ));
    }

    let resp_json: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid JSON from Gemini API: {e}"))?;
    let candidate_text = resp_json
        .pointer("/candidates/0/content/parts/0/text")
        .and_then(Value::as_str)
        .ok_or_else(|| "Gemini response missing candidates[0].content.parts[0].text".to_string())?;

    let cleaned = strip_optional_json_fences(candidate_text);
    let parsed_move: GeminiAdvisorMove = serde_json::from_str(cleaned)
        .map_err(|e| format!("Gemini output did not match GeminiAdvisorMove schema: {e}"))?;
    parsed_move
        .proposed_parameters
        .verify_checked_math()
        .map_err(|e| format!("Gemini proposed_parameters failed checked math: {e}"))?;
    Ok(parsed_move)
}

fn strip_optional_json_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_open = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map_or(trimmed, str::trim_start);
    without_open
        .strip_suffix("```")
        .map_or(without_open, str::trim_end)
}

/// Parses and validates a strict `http://127.0.0.1:<port>` loopback URL, rejecting non-loopback
/// hosts, paths, queries, fragments, port 0, and forbidden standard ports fail-closed.
fn parse_strict_loopback_serve_port(raw_url: &str) -> Result<u16, String> {
    let trimmed = raw_url.trim();
    let Some(port_str) = trimmed.strip_prefix("http://127.0.0.1:") else {
        return Err(format!(
            "WEBMCP_GATE_SERVE_URL '{trimmed}' must match strict 'http://127.0.0.1:<port>' (no paths, queries, or non-loopback hosts)"
        ));
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "WEBMCP_GATE_SERVE_URL '{trimmed}' contains invalid port '{port_str}'"
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("WEBMCP_GATE_SERVE_URL port '{port_str}' out of u16 range"))?;
    if port == 0 {
        return Err("WEBMCP_GATE_SERVE_URL port 0 is invalid".to_string());
    }
    if FORBIDDEN_STANDARD_PORTS.contains(&port) {
        return Err(format!(
            "WEBMCP_GATE_SERVE_URL port {port} is a forbidden standard port"
        ));
    }
    Ok(port)
}

fn run_optional_loopback_probe() -> Result<(), Box<dyn Error>> {
    let raw_url = match env::var("WEBMCP_GATE_SERVE_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            println!(
                "  Skipped (start 'webmcp-gate serve --port 9443' and set WEBMCP_GATE_SERVE_URL=http://127.0.0.1:9443 to probe live endpoints)."
            );
            return Ok(());
        }
    };

    let port = parse_strict_loopback_serve_port(&raw_url)?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    for path in ["/.well-known/agent-card.json", "/.well-known/ucp"] {
        match http_get_loopback(addr, path) {
            Ok((status_line, body_preview)) => {
                println!("  GET http://127.0.0.1:{port}{path} -> {status_line}");
                println!("      body: {body_preview}");
            }
            Err(err) => {
                println!(
                    "  GET http://127.0.0.1:{port}{path} -> unreachable ({err}); verify `webmcp-gate serve` is running."
                );
            }
        }
    }
    Ok(())
}

fn http_get_loopback(addr: SocketAddr, path: &str) -> Result<(String, String), String> {
    let timeout = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        addr.port()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("TCP write failed: {e}"))?;

    let mut raw = Vec::new();
    let mut limited = stream.take(MAX_LOOPBACK_RESPONSE_BYTES as u64);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| format!("TCP read failed: {e}"))?;

    let text = String::from_utf8_lossy(&raw);
    let status_line = text
        .lines()
        .next()
        .unwrap_or("<empty response>")
        .trim()
        .to_string();
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b.trim());
    let preview: String = body.chars().take(180).collect();
    let suffix = if body.chars().count() > 180 {
        "..."
    } else {
        ""
    };
    Ok((status_line, format!("{preview}{suffix}")))
}
