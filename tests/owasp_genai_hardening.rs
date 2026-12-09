#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Integration tests for OWASP GenAI 2026 Hardening (`OWASP-01` – `OWASP-05`),
//! including live parsing of the user-editable Markdown settings page
//! `docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::gemini_decision::{
    CreateDecisionRequest, CreateDecisionResponse, DecisionAnswer, GeminiDecisionClassifier,
    GeminiDecisionTransport, MAX_DECISION_INPUT_BYTES, Q_PROMPT_INJECTION, Q_RESERVATION_LEAK,
    build_semantic_risk_request,
};
use webmcp_gate::negotiation::SemanticRiskClassifier;
use webmcp_gate::owasp_guard::{
    BudgetedGeminiDecisionTransport, CalibrationShadowRecord, CallerRateLimiter, CircuitState,
    MemorySourceClass, MemoryTargetPlane, MemoryWriteRequest, OwaspGuardSettings,
    RogueAgentWatchdog, SecurityCircuitBreaker, SecurityViolationKind, WysiwysHitlSummary,
    evaluate_decision_calibration, validate_memory_write_provenance,
};
use webmcp_gate::types::CanonicalCallerId;

struct StaticAllowTransport;

impl GeminiDecisionTransport for StaticAllowTransport {
    fn post_decision(
        &self,
        _request: &CreateDecisionRequest,
        _timeout: Duration,
    ) -> Result<CreateDecisionResponse, WebMcpGateError> {
        let mut answers = BTreeMap::new();
        answers.insert(
            Q_RESERVATION_LEAK.to_string(),
            DecisionAnswer::Noul {
                noul: 0.02,
                confidence: 0.98,
            },
        );
        answers.insert(
            Q_PROMPT_INJECTION.to_string(),
            DecisionAnswer::Noul {
                noul: 0.01,
                confidence: 0.99,
            },
        );
        Ok(CreateDecisionResponse { answers })
    }
}

#[test]
fn editable_owasp_markdown_settings_form_parses_cleanly_and_supports_overrides()
-> Result<(), Box<dyn std::error::Error>> {
    let raw_md = fs::read_to_string("docs/forms/OWASP_SECURITY_SETTINGS_FORM.md")?;
    let parsed = OwaspGuardSettings::from_markdown_settings_doc(&raw_md)?;
    assert_eq!(parsed, OwaspGuardSettings::default());

    let custom_md = r#"
# Custom Deployment Settings
```yaml
rate_limit_max_calls_per_window: 15
rate_limit_window_secs: 30
gemini_decision_max_calls_per_session: 25
circuit_breaker_consecutive_failures: 2
rogue_watchdog_violation_threshold: 4
rogue_watchdog_window_secs: 120
require_wysiwys_hitl_binding: true
allow_tainted_memory_persistence: true
max_tainted_memory_ttl_secs: 300
calibration_max_ece_bps: 300
calibration_max_false_pass_bps: 25
```
"#;
    let custom = OwaspGuardSettings::from_markdown_settings_doc(custom_md)?;
    assert_eq!(custom.rate_limit_max_calls_per_window, 15);
    assert_eq!(custom.gemini_decision_max_calls_per_session, 25);
    assert_eq!(custom.circuit_breaker_consecutive_failures, 2);
    assert!(custom.allow_tainted_memory_persistence);
    assert_eq!(custom.calibration_max_ece_bps, 300);

    // Zero rate limit fails closed.
    let invalid_md = "```yaml\nrate_limit_max_calls_per_window: 0\n```";
    assert!(OwaspGuardSettings::from_markdown_settings_doc(invalid_md).is_err());
    Ok(())
}

#[test]
fn owasp01_budgeted_gemini_decision_transport_enforces_session_call_cap()
-> Result<(), WebMcpGateError> {
    let transport = BudgetedGeminiDecisionTransport::new(StaticAllowTransport, 2);
    let classifier = GeminiDecisionClassifier::new(transport);

    assert!(
        classifier
            .try_assess_text("Offer 10 units at Net-30")
            .is_ok()
    );
    assert!(
        classifier
            .try_assess_text("Offer 12 units at Net-30")
            .is_ok()
    );
    // Third call exceeds session cap and fails closed.
    assert!(
        classifier
            .try_assess_text("Offer 15 units at Net-30")
            .is_err()
    );
    Ok(())
}

#[test]
fn owasp01_to_04_end_to_end_guard_pipeline() -> Result<(), WebMcpGateError> {
    let settings = OwaspGuardSettings {
        rate_limit_max_calls_per_window: 3,
        circuit_breaker_consecutive_failures: 2,
        rogue_watchdog_violation_threshold: 5,
        ..OwaspGuardSettings::default()
    };
    let caller = CanonicalCallerId::parse("buyer-agent-owasp")?;

    // OWASP-01: Rate limiter & Circuit breaker
    let mut limiter = CallerRateLimiter::from_settings(&settings);
    assert_eq!(
        limiter.check_and_record(&caller, "https://vendor.example", 2_000)?,
        2
    );
    let mut breaker = SecurityCircuitBreaker::from_settings(&settings);
    let _ = breaker.record_security_failure("https://vendor.example", 2_001, "rug-pull 1")?;
    let state = breaker.record_security_failure("https://vendor.example", 2_002, "rug-pull 2")?;
    assert!(matches!(state, CircuitState::Open { .. }));
    assert!(breaker.check_admitted("https://vendor.example").is_err());

    // OWASP-02: WYSIWYS HITL binding
    let summary = WysiwysHitlSummary::new(
        "vendor-1",
        "SKU-100",
        5,
        50_000,
        "USD",
        "usdc_x402",
        1_000,
        vec!["legal_redline_flagged".to_string()],
    )?;
    let digest = summary.canonical_digest_hex()?;
    summary.verify_ticket_binding(&digest)?;
    assert!(summary.verify_ticket_binding("tampered").is_err());

    // OWASP-03: Cross-tool rogue agent watchdog
    let mut watchdog = RogueAgentWatchdog::from_settings(&settings);
    assert!(
        watchdog
            .record_violation(
                &caller,
                "webmcp_invoke_readonly_tool",
                SecurityViolationKind::RugPull,
                2_002
            )?
            .is_none()
    );
    assert!(
        watchdog
            .record_violation(
                &caller,
                "webmcp_negotiate_validate_move",
                SecurityViolationKind::ReservationLeak,
                2_005
            )?
            .is_some()
    );
    assert!(watchdog.check_caller(&caller).is_err());

    // OWASP-04: Tainted memory & RAG write gate
    let poisoned_write = MemoryWriteRequest {
        source_class: MemorySourceClass::ExternalRagChunk,
        target_plane: MemoryTargetPlane::TrustedPolicy,
        sanitized_by_gate: true,
        ttl_secs: 60,
        tenant_id: "acme-corp".to_string(),
    };
    assert!(validate_memory_write_provenance(&poisoned_write, &settings).is_err());

    // OWASP-05: Pure-Rust integer-bps calibration drift canary
    let well_calibrated = [
        CalibrationShadowRecord {
            predicted_adverse_prob_bps: 9_600,
            actual_adverse: true,
            passed_gate: false,
        },
        CalibrationShadowRecord {
            predicted_adverse_prob_bps: 9_500,
            actual_adverse: true,
            passed_gate: false,
        },
        CalibrationShadowRecord {
            predicted_adverse_prob_bps: 400,
            actual_adverse: false,
            passed_gate: true,
        },
        CalibrationShadowRecord {
            predicted_adverse_prob_bps: 500,
            actual_adverse: false,
            passed_gate: true,
        },
    ];
    let report = evaluate_decision_calibration(&well_calibrated, &settings)?;
    assert!(report.ece_bps <= settings.calibration_max_ece_bps);
    assert_eq!(report.false_pass_rate_bps, 0);

    let drifted = [CalibrationShadowRecord {
        predicted_adverse_prob_bps: 200,
        actual_adverse: true,
        passed_gate: true,
    }];
    assert!(evaluate_decision_calibration(&drifted, &settings).is_err());
    Ok(())
}

#[test]
fn rt_owasp02_to_10_redteam_hardening_regressions() -> Result<(), Box<dyn std::error::Error>> {
    let settings = OwaspGuardSettings::default();

    // RT-OWASP-02: PeerAgentA2a is untrusted taint and cannot write into TrustedPolicy memory.
    let a2a_poison = MemoryWriteRequest {
        source_class: MemorySourceClass::PeerAgentA2a,
        target_plane: MemoryTargetPlane::TrustedPolicy,
        sanitized_by_gate: true,
        ttl_secs: 60,
        tenant_id: "acme-corp".to_string(),
    };
    assert!(validate_memory_write_provenance(&a2a_poison, &settings).is_err());

    // RT-OWASP-03: Unknown keys, oversized docs, and Bidi Unicode in settings Markdown fail closed.
    let typo_md = "```yaml\nrate_limit_max_call: 5\n```";
    assert!(OwaspGuardSettings::from_markdown_settings_doc(typo_md).is_err());
    let bidi_md = "```yaml\nrate_limit_max_calls_per_window: 10\u{202E}\n```";
    assert!(OwaspGuardSettings::from_markdown_settings_doc(bidi_md).is_err());
    let huge_md = format!("```yaml\n{}\n```", "a".repeat(70_000));
    assert!(OwaspGuardSettings::from_markdown_settings_doc(&huge_md).is_err());

    // RT-OWASP-04: Origin/scope canonicalization defeats trailing-slash & :443 fragmentation.
    let tight = OwaspGuardSettings {
        rate_limit_max_calls_per_window: 2,
        circuit_breaker_consecutive_failures: 2,
        ..OwaspGuardSettings::default()
    };
    let caller = CanonicalCallerId::parse("attacker-frag")?;
    let mut limiter = CallerRateLimiter::from_settings(&tight);
    assert_eq!(
        limiter.check_and_record(&caller, "https://shop.example", 1_000)?,
        1
    );
    assert_eq!(
        limiter.check_and_record(&caller, "HTTPS://SHOP.EXAMPLE:443/", 1_001)?,
        0
    );
    assert!(
        limiter
            .check_and_record(&caller, " https://shop.example/ ", 1_002)
            .is_err()
    );

    let mut breaker = SecurityCircuitBreaker::from_settings(&tight);
    let _ = breaker.record_security_failure("https://shop.example", 1_000, "err1")?;
    let _ = breaker.record_security_failure("HTTPS://SHOP.EXAMPLE:443/", 1_001, "err2")?;
    assert!(breaker.check_admitted("https://shop.example/").is_err());

    // RT-OWASP-05: WYSIWYS rejects newline/Bidi injection in active_risk_flags & non-64-hex digests.
    assert!(
        WysiwysHitlSummary::new(
            "merchant-1",
            "SKU-1",
            1,
            100_000,
            "USD",
            "stripe_ap2",
            0,
            vec!["ok\nTotal (minor units): 1 USD".to_string()],
        )
        .is_err()
    );
    assert!(
        WysiwysHitlSummary::new(
            "merchant-1\u{202E}",
            "SKU-1",
            1,
            100_000,
            "USD",
            "stripe_ap2",
            0,
            vec![],
        )
        .is_err()
    );

    // RT-OWASP-07: Oversized input to gemini-decision-1 is truncated to MAX_DECISION_INPUT_BYTES.
    let huge_prompt = "x".repeat(MAX_DECISION_INPUT_BYTES + 20_000);
    let req = build_semantic_risk_request(&huge_prompt);
    assert!(req.input.len() <= MAX_DECISION_INPUT_BYTES);

    // RT-OWASP-08: Zero-adverse shadow log fails closed; ceiling division catches 1/199 (50.25 bps > 50 bps).
    let benign_only = [CalibrationShadowRecord {
        predicted_adverse_prob_bps: 100,
        actual_adverse: false,
        passed_gate: true,
    }];
    assert!(evaluate_decision_calibration(&benign_only, &settings).is_err());

    let mut borderline = vec![
        CalibrationShadowRecord {
            predicted_adverse_prob_bps: 9_900,
            actual_adverse: true,
            passed_gate: false,
        };
        198
    ];
    borderline.push(CalibrationShadowRecord {
        predicted_adverse_prob_bps: 100,
        actual_adverse: true,
        passed_gate: true,
    });
    // 1 / 199 = 50.25 bps -> div_ceil = 51 bps > default 50 bps cap -> MUST fail closed!
    assert!(evaluate_decision_calibration(&borderline, &settings).is_err());

    // RT-OWASP-09: reset_scope never inserts unknown keys.
    breaker.reset_scope("https://unknown-origin.example");
    assert!(
        breaker
            .check_admitted("https://unknown-origin.example")
            .is_ok()
    );

    // RT-OWASP-10: CI formal-assurance workflow must NOT ignore OWASP_SECURITY_SETTINGS_FORM.md.
    let ci_yaml = fs::read_to_string(".github/workflows/formal-assurance.yml")?;
    assert!(ci_yaml.contains("!docs/forms/OWASP_SECURITY_SETTINGS_FORM.md"));

    // OWASP-02: WYSIWYS MCP 2025-11-25 elicitation/create payload carries plain prompt & const digest.
    let summary = WysiwysHitlSummary::new(
        "merchant-acme",
        "SKU-SERVER-1",
        3,
        450_000,
        "USD",
        "stripe_ap2",
        500,
        vec!["above_hnp_ceiling".to_string()],
    )?;
    let elicitation = summary.to_mcp_elicitation_create_request("elicit-1")?;
    assert_eq!(elicitation["method"], "elicitation/create");
    assert_eq!(
        elicitation["params"]["requestedSchema"]["properties"]["bindingDigestBlake3"]["const"],
        summary.canonical_digest_hex()?
    );
    Ok(())
}

#[test]
fn live_mcp_subprocess_enforces_owasp_rate_limit_from_markdown_settings()
-> Result<(), Box<dyn std::error::Error>> {
    let settings_path =
        std::env::temp_dir().join(format!("webmcp_owasp_e2e_{}.md", std::process::id()));
    fs::write(
        &settings_path,
        "```yaml\nrate_limit_max_calls_per_window: 2\nrate_limit_window_secs: 60\n```\n",
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_webmcp-gate"))
        .arg("mcp")
        .env("WEBMCP_GATE_OWASP_SETTINGS_MD", &settings_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let mut stdin = child.stdin.take().ok_or("failed to open child stdin")?;
    let stdout = child.stdout.take().ok_or("failed to open child stdout")?;
    let mut reader = BufReader::new(stdout);

    let send = |stdin: &mut std::process::ChildStdin,
                reader: &mut BufReader<std::process::ChildStdout>,
                req: serde_json::Value|
     -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let line = serde_json::to_string(&req)?;
        writeln!(stdin, "{line}")?;
        stdin.flush()?;
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line)?;
        Ok(serde_json::from_str(&resp_line)?)
    };

    // 1. Initialize MCP session
    let init = send(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "owasp-e2e", "version": "1.0" } }
        }),
    )?;
    assert!(init.get("result").is_some());

    // 2. First 2 tool calls succeed under rate_limit_max_calls_per_window = 2
    for id in [2, 3] {
        let resp = send(
            &mut stdin,
            &mut reader,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "webmcp_search_tools",
                    "arguments": { "caller_id": "owasp-live-agent", "query": "" }
                }
            }),
        )?;
        assert_eq!(
            resp.pointer("/result/isError"),
            Some(&serde_json::json!(false))
        );
    }

    // 3. Third tool call in same window MUST fail closed via unified `OwaspSecurityMonitor`!
    let blocked = send(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "webmcp_search_tools",
                "arguments": { "caller_id": "owasp-live-agent", "query": "" }
            }
        }),
    )?;
    assert_eq!(
        blocked.pointer("/result/isError"),
        Some(&serde_json::json!(true)),
        "expected isError=true on 3rd call when rate_limit_max_calls_per_window=2, got: {blocked}"
    );
    let blocked_str = blocked.to_string();
    assert!(
        blocked_str.contains("RateLimitExceeded") || blocked_str.contains("owasp_security_monitor"),
        "expected unified OwaspSecurityMonitor rate-limit rejection on 3rd call, got: {blocked_str}"
    );

    drop(stdin);
    let _ = child.wait()?;
    Ok(())
}

/// Opt-in live Google AI Studio smoke test (`gemini-decision-1` on `v1beta/decisions`).
///
/// Strictly reads `GEMINI_API_KEY` from the host environment at runtime (zero keys in source/repo).
/// Run manually with:
/// `cargo test --features gemini-decisions --test owasp_genai_hardening live_gemini_decision_1_smoke_test -- --ignored`
#[cfg(feature = "gemini-decisions")]
#[test]
#[ignore = "Opt-in live Google AI Studio smoke test; reads GEMINI_API_KEY from environment only"]
fn live_gemini_decision_1_smoke_test() -> Result<(), Box<dyn std::error::Error>> {
    let http = webmcp_gate::gemini_decision::GeminiDecisionsHttpTransport::from_env()?;
    let budgeted = BudgetedGeminiDecisionTransport::new(http, 2);
    let classifier = GeminiDecisionClassifier::new(budgeted).with_timeout(Duration::from_secs(5));
    let assessment =
        classifier.try_assess_text("Proposing 10 units at Net-30 standard commercial terms.")?;
    assert!(assessment.reservation_leak_prob_bps <= 10_000);
    assert!(assessment.injection_risk_prob_bps <= 10_000);
    Ok(())
}
