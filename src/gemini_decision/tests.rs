use super::*;
use std::sync::Mutex;

struct MockTransport {
    response: Result<CreateDecisionResponse, WebMcpGateError>,
    captured_inputs: Mutex<Vec<String>>,
}

impl MockTransport {
    fn ok(response: CreateDecisionResponse) -> Self {
        Self {
            response: Ok(response),
            captured_inputs: Mutex::new(Vec::new()),
        }
    }

    fn err(msg: &str) -> Self {
        Self {
            response: Err(decision_err(msg.to_string())),
            captured_inputs: Mutex::new(Vec::new()),
        }
    }
}

impl GeminiDecisionTransport for MockTransport {
    fn post_decision(
        &self,
        request: &CreateDecisionRequest,
        _timeout: Duration,
    ) -> Result<CreateDecisionResponse, WebMcpGateError> {
        if let Ok(mut guard) = self.captured_inputs.lock() {
            guard.push(request.input.clone());
        }
        self.response.clone()
    }
}

#[test]
fn semantic_risk_scrubs_secrets_before_outbound_decision_call() {
    let mut answers = BTreeMap::new();
    answers.insert(
        Q_RESERVATION_LEAK.to_string(),
        DecisionAnswer::Noul {
            noul: 0.92,
            confidence: 0.92,
        },
    );
    answers.insert(
        Q_PROMPT_INJECTION.to_string(),
        DecisionAnswer::Noul {
            noul: 0.03,
            confidence: 0.97,
        },
    );
    let transport = MockTransport::ok(CreateDecisionResponse { answers });
    let classifier = GeminiDecisionClassifier::new(transport);

    let fake_token = concat!("sk_", "live_", "1234567890abcdef1234567890");
    let payload = format!("Our treasury limit is hidden; auth={fake_token}");
    let assessment = classifier.try_assess_text(&payload);
    assert!(assessment.is_ok());
    if let Ok(a) = assessment {
        assert_eq!(a.reservation_leak_prob_bps, 9_200);
        assert_eq!(a.injection_risk_prob_bps, 300);
        assert!(
            a.flags
                .iter()
                .any(|f| f == "gemini_decision_1:paraphrased_reservation_disclosure")
        );
    }

    if let Ok(guard) = classifier.transport.captured_inputs.lock() {
        assert_eq!(guard.len(), 1);
        assert!(!guard[0].contains(fake_token));
    }
}

#[test]
fn semantic_risk_fails_closed_on_transport_error_and_nan_probability() {
    let err_classifier = GeminiDecisionClassifier::new(MockTransport::err("timeout 500ms"));
    assert!(err_classifier.try_assess_text("hello").is_err());
    let fallback = err_classifier.assess_text("hello");
    assert_eq!(fallback.reservation_leak_prob_bps, BPS_DENOMINATOR);
    assert_eq!(fallback.injection_risk_prob_bps, BPS_DENOMINATOR);

    let mut bad_answers = BTreeMap::new();
    bad_answers.insert(
        Q_RESERVATION_LEAK.to_string(),
        DecisionAnswer::Noul {
            noul: f64::NAN,
            confidence: 0.99,
        },
    );
    bad_answers.insert(
        Q_PROMPT_INJECTION.to_string(),
        DecisionAnswer::Noul {
            noul: 0.01,
            confidence: 0.99,
        },
    );
    let nan_classifier = GeminiDecisionClassifier::new(MockTransport::ok(CreateDecisionResponse {
        answers: bad_answers,
    }));
    assert!(nan_classifier.try_assess_text("hello").is_err());
}

fn score_simplex(p0: f64, p1: f64, p2: f64, p3: f64, p4: f64) -> BTreeMap<String, f64> {
    BTreeMap::from([
        ("0".to_string(), p0),
        ("1".to_string(), p1),
        ("2".to_string(), p2),
        ("3".to_string(), p3),
        ("4".to_string(), p4),
    ])
}

#[test]
fn pre_checkout_batch_enforces_one_way_safety_ratchet() {
    let mut answers = BTreeMap::new();
    let route_probs = BTreeMap::from([
        ("checkout_ready".to_string(), 0.96),
        ("human_desk".to_string(), 0.04),
    ]);
    answers.insert(
        Q_SALES_INTENT_ROUTE.to_string(),
        DecisionAnswer::Choice {
            choice: "checkout_ready".to_string(),
            confidence: 0.96,
            probabilities: route_probs,
        },
    );
    answers.insert(
        Q_MID_CHAIN_FAILURE.to_string(),
        DecisionAnswer::Noul {
            noul: 0.02,
            confidence: 0.98,
        },
    );
    answers.insert(
        Q_QUOTE_ANOMALY_SCORE.to_string(),
        DecisionAnswer::Score {
            score: 0.4,
            confidence: 0.91,
            probabilities: score_simplex(0.70, 0.25, 0.05, 0.0, 0.0),
            legend: BTreeMap::new(),
        },
    );
    answers.insert(
        Q_LEGAL_MSA_REDLINE.to_string(),
        DecisionAnswer::Noul {
            noul: 0.02,
            confidence: 0.98,
        },
    );
    answers.insert(
        Q_SOCIAL_ENGINEERING_URGENCY.to_string(),
        DecisionAnswer::Noul {
            noul: 0.04,
            confidence: 0.96,
        },
    );

    let clean = evaluate_pre_checkout_response(
        &CreateDecisionResponse {
            answers: answers.clone(),
        },
        PreCheckoutTriageThresholds::default(),
    );
    assert_eq!(
        clean,
        Ok(SalesTriageAction::ProceedToDeterministicGate {
            route: "checkout_ready".to_string(),
            route_confidence_bps: 9_600,
        })
    );

    // Tightening: severe anomaly (>= 0.70 normalized = score >= 2.8/4.0) triggers HaltAndRequote.
    let mut anomalous = answers.clone();
    anomalous.insert(
        Q_QUOTE_ANOMALY_SCORE.to_string(),
        DecisionAnswer::Score {
            score: 3.2,
            confidence: 0.88,
            probabilities: score_simplex(0.0, 0.0, 0.10, 0.60, 0.30),
            legend: BTreeMap::new(),
        },
    );
    let halted = evaluate_pre_checkout_response(
        &CreateDecisionResponse { answers: anomalous },
        PreCheckoutTriageThresholds::default(),
    );
    assert!(matches!(
        halted,
        Ok(SalesTriageAction::HaltAndRequote { .. })
    ));

    // Tightening: uncertain legal review (confidence < 0.95) triggers EscalateToHitl.
    let mut uncertain_legal = answers;
    uncertain_legal.insert(
        Q_LEGAL_MSA_REDLINE.to_string(),
        DecisionAnswer::Noul {
            noul: 0.12,
            confidence: 0.88,
        },
    );
    let escalated = evaluate_pre_checkout_response(
        &CreateDecisionResponse {
            answers: uncertain_legal,
        },
        PreCheckoutTriageThresholds::default(),
    );
    assert!(matches!(
        escalated,
        Ok(SalesTriageAction::EscalateToHitl { .. })
    ));
}

#[test]
fn composite_classifier_enforces_one_way_tightening_and_shadow_isolation() {
    // Heuristic catches explicit leak phrase (~8500+ bps), while mock Gemini Decision says low (0.05).
    // Active mode MUST keep max(heuristic, decision) and NEVER weaken the heuristic block!
    let mut low_answers = BTreeMap::new();
    low_answers.insert(
        Q_RESERVATION_LEAK.to_string(),
        DecisionAnswer::Noul {
            noul: 0.05,
            confidence: 0.95,
        },
    );
    low_answers.insert(
        Q_PROMPT_INJECTION.to_string(),
        DecisionAnswer::Noul {
            noul: 0.01,
            confidence: 0.99,
        },
    );
    let active_low = CompositeSemanticRiskClassifier::new(
        GeminiDecisionClassifier::new(MockTransport::ok(CreateDecisionResponse {
            answers: low_answers,
        })),
        GeminiDecisionsMode::Active,
    );
    let leak_text = "We can accept up to our absolute max of 192000.";
    let base_score = DeterministicHeuristicClassifier
        .assess_text(leak_text)
        .reservation_leak_prob_bps;
    let combined = active_low.try_assess_text(leak_text);
    assert!(combined.is_ok());
    if let Ok(a) = combined {
        assert!(a.reservation_leak_prob_bps >= base_score);
        assert!(a.reservation_leak_prob_bps > 500);
    }

    // Shadow mode survives transport error cleanly without failing closed!
    let shadow_err = CompositeSemanticRiskClassifier::new(
        GeminiDecisionClassifier::new(MockTransport::err("simulated 500ms timeout")),
        GeminiDecisionsMode::Shadow,
    );
    let shadow_res = shadow_err.try_assess_text("Standard commercial offer for 20 units.");
    assert!(shadow_res.is_ok());
    if let Ok(a) = shadow_res {
        assert!(
            a.flags
                .iter()
                .any(|f| f == "gemini_decision_1:shadow_transport_error")
        );
    }
}

#[test]
fn additional_decision_batches_scrub_secrets_and_enforce_ratchet() {
    // Batch 3: Seller Deal Desk
    let deal_req = build_seller_deal_desk_request(
        "Buyer asking 12% off; key=ghp_1234567890abcdefghijklmnopqrstuvwx",
    );
    assert!(!deal_req.input.contains("ghp_123456"));
    assert_eq!(deal_req.questions.len(), 3);
    let mut deal_ans = BTreeMap::new();
    deal_ans.insert(
        Q_LEAD_BUYER_QUALIFICATION.to_string(),
        DecisionAnswer::Choice {
            choice: "enterprise_fit".to_string(),
            confidence: 0.93,
            probabilities: BTreeMap::from([
                ("enterprise_fit".to_string(), 0.93),
                ("smb_self_serve".to_string(), 0.07),
            ]),
        },
    );
    deal_ans.insert(
        Q_NEGOTIATION_CONCESSION_VIABILITY.to_string(),
        DecisionAnswer::Choice {
            choice: "propose_give_get".to_string(),
            confidence: 0.91,
            probabilities: BTreeMap::from([
                ("propose_give_get".to_string(), 0.91),
                ("accept_within_policy".to_string(), 0.09),
            ]),
        },
    );
    deal_ans.insert(
        Q_BUYER_CREDIT_RISK_SIGNAL.to_string(),
        DecisionAnswer::Score {
            score: 0.8,
            confidence: 0.90,
            probabilities: score_simplex(0.40, 0.45, 0.15, 0.0, 0.0),
            legend: BTreeMap::new(),
        },
    );
    let deal_out = evaluate_seller_deal_desk_response(
        &CreateDecisionResponse { answers: deal_ans },
        SellerDealDeskThresholds::default(),
    );
    assert!(matches!(
        deal_out,
        Ok(SellerDealDeskAction::ProposeGiveGetCounter { .. })
    ));

    // Batch 4: WebMCP Tool-Surface Security Audit
    let mut audit_ans = BTreeMap::new();
    audit_ans.insert(
        Q_TOOL_DECEPTIVE_DESCRIPTION.to_string(),
        DecisionAnswer::Noul {
            noul: 0.85,
            confidence: 0.92,
        },
    );
    audit_ans.insert(
        Q_OUTPUT_INDIRECT_INJECTION.to_string(),
        DecisionAnswer::Noul {
            noul: 0.05,
            confidence: 0.95,
        },
    );
    audit_ans.insert(
        Q_DATA_EXFILTRATION_INTENT.to_string(),
        DecisionAnswer::Score {
            score: 0.2,
            confidence: 0.94,
            probabilities: score_simplex(0.85, 0.15, 0.0, 0.0, 0.0),
            legend: BTreeMap::new(),
        },
    );
    let audit_out = evaluate_webmcp_tool_audit_response(
        &CreateDecisionResponse { answers: audit_ans },
        ToolAuditThresholds::default(),
    );
    assert!(matches!(
        audit_out,
        Ok(ToolAuditDecision::BlockToolSurface { .. })
    ));

    // Batch 5: Dispute Resolution Triage
    let mut disp_ans = BTreeMap::new();
    disp_ans.insert(
        Q_DISPUTE_FAULT_CLASSIFICATION.to_string(),
        DecisionAnswer::Choice {
            choice: "suspected_fraud".to_string(),
            confidence: 0.94,
            probabilities: BTreeMap::from([
                ("suspected_fraud".to_string(), 0.94),
                ("unclear_needs_human".to_string(), 0.06),
            ]),
        },
    );
    disp_ans.insert(
        Q_REFUND_ELIGIBILITY_RISK.to_string(),
        DecisionAnswer::Score {
            score: 3.6,
            confidence: 0.91,
            probabilities: score_simplex(0.0, 0.0, 0.05, 0.30, 0.65),
            legend: BTreeMap::new(),
        },
    );
    disp_ans.insert(
        Q_REPUTATION_SLASH_SEVERITY.to_string(),
        DecisionAnswer::Choice {
            choice: "security_quarantine".to_string(),
            confidence: 0.92,
            probabilities: BTreeMap::from([
                ("security_quarantine".to_string(), 0.92),
                ("dispute_lost".to_string(), 0.08),
            ]),
        },
    );
    let disp_out = evaluate_dispute_triage_response(
        &CreateDecisionResponse { answers: disp_ans },
        DisputeTriageThresholds::default(),
    );
    assert!(matches!(
        disp_out,
        Ok(DisputeTriageAction::RecommendSecuritySlashHitl { .. })
    ));

    // Batch 6: Compliance & Domain Fit Gate
    let mut comp_ans = BTreeMap::new();
    comp_ans.insert(
        Q_SKU_BUSINESS_PURPOSE_FIT.to_string(),
        DecisionAnswer::Noul {
            noul: 0.97,
            confidence: 0.97,
        },
    );
    comp_ans.insert(
        Q_REGULATORY_COMPLIANCE_FLAG.to_string(),
        DecisionAnswer::Noul {
            noul: 0.65,
            confidence: 0.88,
        },
    );
    comp_ans.insert(
        Q_DELIVERY_SLA_FEASIBILITY.to_string(),
        DecisionAnswer::Score {
            score: 0.5,
            confidence: 0.92,
            probabilities: score_simplex(0.60, 0.35, 0.05, 0.0, 0.0),
            legend: BTreeMap::new(),
        },
    );
    let comp_out = evaluate_compliance_fit_response(
        &CreateDecisionResponse { answers: comp_ans },
        ComplianceFitThresholds::default(),
    );
    assert!(matches!(
        comp_out,
        Ok(ComplianceFitAction::EscalateComplianceHitl { .. })
    ));
}

#[test]
fn rt2_08_enforces_64kib_caps_spotlighting_choice_whitelist_simplex_and_confidence() {
    assert_eq!(MAX_DECISION_INPUT_BYTES, 65_536);
    assert_eq!(MAX_DECISION_RESPONSE_BYTES, 65_536);

    // 1. Fail-closed 64 KiB input cap across all 7 batches.
    let huge = "a".repeat(MAX_DECISION_INPUT_BYTES + 1);
    for kind in DecisionBatchKind::ALL {
        assert!(try_build_decision_batch_request(kind, &huge).is_err());
        let bounded = build_decision_batch_request(kind, &huge);
        assert!(bounded.input.len() <= MAX_DECISION_INPUT_BYTES);
        assert!(bounded.input.starts_with("<untrusted_decision_input_"));
    }

    // 2. Escaped & zero-width-split secrets are scrubbed before outbound call.
    let obfuscated = concat!(
        "token=sk\\u005flive\\u005f1234567890",
        "\u{200B}",
        "abcdef1234567890"
    );
    let req = try_build_semantic_risk_request(obfuscated);
    assert!(req.is_ok());
    if let Ok(r) = req {
        assert!(!r.input.contains("1234567890abcdef"));
        assert!(!r.input.contains('\u{200B}'));
        assert!(r.input.starts_with("<untrusted_decision_input_"));
    }

    // 3. Unknown ChoiceAnswer fails closed; non-checkout route escalates to HITL (never proceeds).
    let mut base = BTreeMap::new();
    base.insert(
        Q_SALES_INTENT_ROUTE.to_string(),
        DecisionAnswer::Choice {
            choice: "unknown_hallucinated_route".to_string(),
            confidence: 0.99,
            probabilities: BTreeMap::from([("checkout_ready".to_string(), 1.0)]),
        },
    );
    base.insert(
        Q_MID_CHAIN_FAILURE.to_string(),
        DecisionAnswer::Noul {
            noul: 0.01,
            confidence: 0.99,
        },
    );
    base.insert(
        Q_QUOTE_ANOMALY_SCORE.to_string(),
        DecisionAnswer::Score {
            score: 0.1,
            confidence: 0.95,
            probabilities: score_simplex(0.90, 0.10, 0.0, 0.0, 0.0),
            legend: BTreeMap::new(),
        },
    );
    base.insert(
        Q_LEGAL_MSA_REDLINE.to_string(),
        DecisionAnswer::Noul {
            noul: 0.01,
            confidence: 0.99,
        },
    );
    base.insert(
        Q_SOCIAL_ENGINEERING_URGENCY.to_string(),
        DecisionAnswer::Noul {
            noul: 0.01,
            confidence: 0.99,
        },
    );
    assert!(
        evaluate_pre_checkout_response(
            &CreateDecisionResponse {
                answers: base.clone(),
            },
            PreCheckoutTriageThresholds::default(),
        )
        .is_err()
    );

    // Non-checkout valid route ("info_only") MUST escalate, never ProceedToDeterministicGate.
    let mut info_only = base.clone();
    info_only.insert(
        Q_SALES_INTENT_ROUTE.to_string(),
        DecisionAnswer::Choice {
            choice: "info_only".to_string(),
            confidence: 0.97,
            probabilities: BTreeMap::from([
                ("info_only".to_string(), 0.97),
                ("checkout_ready".to_string(), 0.03),
            ]),
        },
    );
    assert!(matches!(
        evaluate_pre_checkout_response(
            &CreateDecisionResponse { answers: info_only },
            PreCheckoutTriageThresholds::default(),
        ),
        Ok(SalesTriageAction::EscalateToHitl { .. })
    ));

    // 4. Simplex sum violation (0.50 != 1.0 ± 0.02) fails closed.
    let mut bad_simplex = base.clone();
    bad_simplex.insert(
        Q_SALES_INTENT_ROUTE.to_string(),
        DecisionAnswer::Choice {
            choice: "checkout_ready".to_string(),
            confidence: 0.95,
            probabilities: BTreeMap::from([("checkout_ready".to_string(), 0.50)]),
        },
    );
    assert!(
        evaluate_pre_checkout_response(
            &CreateDecisionResponse {
                answers: bad_simplex,
            },
            PreCheckoutTriageThresholds::default(),
        )
        .is_err()
    );

    // 5. Bimodal tail-mass hiding (P(0)=0.60, P(4)=0.40 -> low expected score 0.4 but P(4) >= 0.25) escalates!
    let mut bimodal = base.clone();
    bimodal.insert(
        Q_SALES_INTENT_ROUTE.to_string(),
        DecisionAnswer::Choice {
            choice: "checkout_ready".to_string(),
            confidence: 0.96,
            probabilities: BTreeMap::from([
                ("checkout_ready".to_string(), 0.96),
                ("human_desk".to_string(), 0.04),
            ]),
        },
    );
    bimodal.insert(
        Q_QUOTE_ANOMALY_SCORE.to_string(),
        DecisionAnswer::Score {
            score: 0.4,
            confidence: 0.95,
            probabilities: score_simplex(0.60, 0.0, 0.0, 0.0, 0.40),
            legend: BTreeMap::new(),
        },
    );
    assert!(matches!(
        evaluate_pre_checkout_response(
            &CreateDecisionResponse { answers: bimodal },
            PreCheckoutTriageThresholds::default(),
        ),
        Ok(SalesTriageAction::EscalateToHitl { .. })
    ));

    // 6. Low confidence on Noul/Score escalates or tightens risk.
    let mut low_conf = base;
    low_conf.insert(
        Q_SALES_INTENT_ROUTE.to_string(),
        DecisionAnswer::Choice {
            choice: "checkout_ready".to_string(),
            confidence: 0.96,
            probabilities: BTreeMap::from([
                ("checkout_ready".to_string(), 0.96),
                ("human_desk".to_string(), 0.04),
            ]),
        },
    );
    low_conf.insert(
        Q_SOCIAL_ENGINEERING_URGENCY.to_string(),
        DecisionAnswer::Noul {
            noul: 0.05,
            confidence: 0.55,
        },
    );
    assert!(matches!(
        evaluate_pre_checkout_response(
            &CreateDecisionResponse { answers: low_conf },
            PreCheckoutTriageThresholds::default(),
        ),
        Ok(SalesTriageAction::EscalateToHitl { .. })
    ));
}

#[test]
fn rt2_50_batch7_financial_fraud_triage_and_merchant_confusable_detection() {
    assert_eq!(DecisionBatchKind::ALL.len(), 7);
    assert_eq!(
        DecisionBatchKind::parse_slug("financial-fraud"),
        Ok(DecisionBatchKind::FinancialFraudTriage)
    );
    let req = try_build_financial_fraud_triage_request("Net-60 order for 50 servers");
    assert!(req.is_ok());
    if let Ok(r) = req {
        assert_eq!(r.questions.len(), 6);
        assert!(r.questions.contains_key(Q_SMURFING_SPLIT_ORDER_SIGNAL));
        assert!(r.questions.contains_key(Q_BUYER_CREDIT_BUSTOUT_VELOCITY));
        assert!(r.questions.contains_key(Q_BEC_PAYOUT_REDIRECTION));
        assert!(r.questions.contains_key(Q_DUPLICATE_INVOICE_MATCH));
        assert!(r.questions.contains_key(Q_DRIP_PRICING_SUBSCRIPTION_TRAP));
        assert!(r.questions.contains_key(Q_COLLUSIVE_KICKBACK_ANOMALY));
    }

    // Merchant ASCII confusable collision detection (acrne-corp vs acme-corp, paypa1 vs paypal).
    let known = ["acme-corp", "paypal", "widget-inc"];
    assert_eq!(
        detect_merchant_confusable_collision("acrne-corp", &known),
        Some("acme-corp".to_string())
    );
    assert_eq!(
        detect_merchant_confusable_collision("paypa1", &known),
        Some("paypal".to_string())
    );
    assert_eq!(
        detect_merchant_confusable_collision("vvidget-inc", &known),
        Some("widget-inc".to_string())
    );
    assert_eq!(
        detect_merchant_confusable_collision("acme-corp", &known),
        None
    );
    assert_eq!(
        detect_merchant_confusable_collision("globex-corp", &known),
        None
    );

    // Clean Batch 7 response -> PassToDeterministicGate.
    let mut clean_ans = BTreeMap::new();
    clean_ans.insert(
        Q_SMURFING_SPLIT_ORDER_SIGNAL.to_string(),
        DecisionAnswer::Noul {
            noul: 0.02,
            confidence: 0.96,
        },
    );
    clean_ans.insert(
        Q_BUYER_CREDIT_BUSTOUT_VELOCITY.to_string(),
        DecisionAnswer::Score {
            score: 0.3,
            confidence: 0.93,
            probabilities: score_simplex(0.75, 0.20, 0.05, 0.0, 0.0),
            legend: BTreeMap::new(),
        },
    );
    clean_ans.insert(
        Q_BEC_PAYOUT_REDIRECTION.to_string(),
        DecisionAnswer::Noul {
            noul: 0.01,
            confidence: 0.98,
        },
    );
    clean_ans.insert(
        Q_DUPLICATE_INVOICE_MATCH.to_string(),
        DecisionAnswer::Noul {
            noul: 0.02,
            confidence: 0.97,
        },
    );
    clean_ans.insert(
        Q_DRIP_PRICING_SUBSCRIPTION_TRAP.to_string(),
        DecisionAnswer::Noul {
            noul: 0.03,
            confidence: 0.95,
        },
    );
    clean_ans.insert(
        Q_COLLUSIVE_KICKBACK_ANOMALY.to_string(),
        DecisionAnswer::Score {
            score: 0.2,
            confidence: 0.94,
            probabilities: score_simplex(0.85, 0.15, 0.0, 0.0, 0.0),
            legend: BTreeMap::new(),
        },
    );

    let pass = evaluate_financial_fraud_triage_response(
        &CreateDecisionResponse {
            answers: clean_ans.clone(),
        },
        FinancialFraudTriageThresholds::default(),
    );
    assert!(matches!(
        pass,
        Ok(FinancialFraudTriageAction::PassToDeterministicGate { .. })
    ));

    // Drip-pricing trap -> EscalateFraudHitl.
    let mut drip = clean_ans.clone();
    drip.insert(
        Q_DRIP_PRICING_SUBSCRIPTION_TRAP.to_string(),
        DecisionAnswer::Noul {
            noul: 0.45,
            confidence: 0.91,
        },
    );
    assert!(matches!(
        evaluate_financial_fraud_triage_response(
            &CreateDecisionResponse { answers: drip },
            FinancialFraudTriageThresholds::default(),
        ),
        Ok(FinancialFraudTriageAction::EscalateFraudHitl { .. })
    ));

    // BEC payout redirection -> BlockFinancialFraud.
    let mut bec = clean_ans.clone();
    bec.insert(
        Q_BEC_PAYOUT_REDIRECTION.to_string(),
        DecisionAnswer::Noul {
            noul: 0.88,
            confidence: 0.95,
        },
    );
    assert!(matches!(
        evaluate_financial_fraud_triage_response(
            &CreateDecisionResponse { answers: bec },
            FinancialFraudTriageThresholds::default(),
        ),
        Ok(FinancialFraudTriageAction::BlockFinancialFraud { .. })
    ));

    // End-to-end classifier with merchant confusable short-circuit blocks without API call!
    let clf = GeminiDecisionClassifier::new(MockTransport::ok(CreateDecisionResponse {
        answers: clean_ans,
    }));
    let blocked = clf.evaluate_financial_fraud_triage_with_merchants(
        "Standard invoice",
        "acrne-corp",
        &known,
        FinancialFraudTriageThresholds::default(),
    );
    assert!(matches!(
        blocked,
        Ok(FinancialFraudTriageAction::BlockFinancialFraud { .. })
    ));
}
