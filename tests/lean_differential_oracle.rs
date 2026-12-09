//! Cedar-Style 10,500+ Vector Differential Random Testing (DRT) & Live `LeanSpecSidecar` Suite
//! (`W4-C`, `SOTA-01`, `SOTA-02`, `SOTA-05`, `SOTA-06`, `SOTA-08`, `SOTA-12`, `RT-01`..`RT-48`).
//!
//! Verifies 100% bit-for-bit JSONL verdict parity (`Admit { decision_digest_hex, normalized_code }`
//! and `Reject { error_class }`) between the pure Rust reference monitor
//! (`webmcp_gate::verified_kernel` / `evaluate_rust_kernel_oracle_request`) and the compiled Lean 4
//! executable specification (`proofs/.lake/build/bin/webmcp-spec-oracle[.exe] --batch-jsonl`)
//! across all 6 kernel modules (`252` zero-`sorry` mechanized theorems).

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestCaseError, TestRunner};
use sha2::{Digest, Sha256};

use webmcp_gate::jcs::{
    MAX_IJSON_SAFE_INT, MAX_IJSON_SAFE_UINT, MAX_JCS_DEPTH, MIN_IJSON_SAFE_INT,
    canonicalize_jcs_str, canonicalize_jcs_str_ijson_strict, canonicalize_jcs_value,
    parse_strict_ijson,
};
use webmcp_gate::lean_cosigner::{
    Ap2AndA2aKernelInput, BilateralDealKernelInput, DEFAULT_COSIGN_THRESHOLD_MINOR,
    KernelErrorClass, KernelOracleRequest, KernelOracleResponse, LeanCosignerMode, LeanSpecSidecar,
    NegotiationMoveKernelInput, OwaspGuardKernelInput, ReputationMutationKernelInput,
    RoutePathKernelInput, SanitizerKernelInput, ToolInvocationKernelInput, TypesProbeKernelInput,
    X402SettlementKernelInput, ZERO_DECISION_DIGEST_HEX, evaluate_rust_kernel_oracle_request,
    verify_pinned_oracle_binary,
};
use webmcp_gate::types::CanonicalHex64;
use webmcp_gate::verified_kernel::{
    KernelA2aTaskLifecycle, KernelDoaPolicy, KernelSafetyTier, KernelToolSourceKind,
    NetTermsCreditExposureInput, ThreeTierHnpBudgetInput,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SAMPLE_HEX64_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SAMPLE_HEX64_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SAMPLE_NONCE_128: &str = "0123456789abcdef0123456789abcdef";

fn is_lean_oracle_required() -> bool {
    std::env::var_os("WEBMCP_REQUIRE_LEAN_ORACLE")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn resolve_lean_oracle_binary_path() -> PathBuf {
    if let Some(custom) = std::env::var_os("WEBMCP_LEAN_ORACLE_BIN") {
        return PathBuf::from(custom);
    }
    let bin_name = if cfg!(windows) {
        "webmcp-spec-oracle.exe"
    } else {
        "webmcp-spec-oracle"
    };
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("proofs")
        .join(".lake")
        .join("build")
        .join("bin")
        .join(bin_name)
}

fn spawn_verified_oracle_or_skip() -> Result<Option<(LeanSpecSidecar, CanonicalHex64)>, String> {
    let oracle_path = resolve_lean_oracle_binary_path();
    if !oracle_path.is_file() {
        if is_lean_oracle_required() {
            return Err(format!(
                "WEBMCP_REQUIRE_LEAN_ORACLE=1 is set, but compiled Lean 4 oracle binary was not found at '{}'; run `lake --dir proofs build` first",
                oracle_path.display()
            ));
        }
        return Ok(None);
    }

    let bytes = fs::read(&oracle_path).map_err(|e| {
        format!(
            "failed reading Lean oracle binary '{}' for SHA-256 pin computation: {e}",
            oracle_path.display()
        )
    })?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let sha256_pin = CanonicalHex64::from_bytes(&digest);

    let sidecar = LeanSpecSidecar::spawn_verified(
        &oracle_path,
        Some(&sha256_pin),
        LeanCosignerMode::EnforceHighValue,
        DEFAULT_COSIGN_THRESHOLD_MINOR,
    )
    .map_err(|e| format!("failed spawning verified Lean oracle sidecar: {e}"))?;

    Ok(Some((sidecar, sha256_pin)))
}

fn sample_doa_policy() -> KernelDoaPolicy {
    KernelDoaPolicy {
        max_autonomous_discount_bps: 500,
        max_sales_manager_discount_bps: 1_500,
        max_director_discount_bps: 2_500,
        max_cfo_discount_bps: 4_000,
        max_autonomous_deal_minor: 50_000,
        max_sales_manager_deal_minor: 200_000,
        max_director_deal_minor: 800_000,
        max_cfo_deal_minor: 5_000_000,
    }
}

fn assert_oracle_parity(
    sidecar: &LeanSpecSidecar,
    req: &KernelOracleRequest,
    label: &str,
) -> Result<KernelOracleResponse, String> {
    let rust_out = evaluate_rust_kernel_oracle_request(req);
    let lean_out = sidecar
        .evaluate_sidecar_jsonl(req)
        .map_err(|e| format!("[{label}] Lean sidecar JSONL evaluation error: {e}"))?;
    if rust_out != lean_out {
        return Err(format!(
            "[{label}] Rust-vs-Lean verdict mismatch!\n  Request : {req:?}\n  Rust    : {rust_out:?}\n  Lean 4  : {lean_out:?}"
        ));
    }
    Ok(rust_out)
}

// ============================================================================
// 1. Explicit Deterministic Remediation & Boundary Regression Vectors
// ============================================================================

#[test]
fn deterministic_v040_remediation_vectors_match_lean_oracle_1_to_1() -> TestResult {
    let Some((sidecar, _pin)) = spawn_verified_oracle_or_skip()? else {
        return Ok(());
    };

    // 0. Health & SHA-256 / TypesProbe baselines
    let health_out = assert_oracle_parity(&sidecar, &KernelOracleRequest::Health, "health")?;
    assert_eq!(
        health_out,
        KernelOracleResponse::Admit {
            decision_digest_hex: ZERO_DECISION_DIGEST_HEX.to_string(),
            normalized_code: "ok".to_string(),
        }
    );

    // 1. RT-28: Gross-deal DoA monotonicity (`list=55000, d=0` vs `d=1000` above 50000 autonomous cap)
    let doa_pol = sample_doa_policy();
    for (discount_bps, net_unit, expected_doa) in [
        (0_u16, 55_000_u64, "doa=SalesManager"),
        (1_000_u16, 49_500_u64, "doa=SalesManager"),
        (2_000_u16, 44_000_u64, "doa=Director"),
        (3_000_u16, 38_500_u64, "doa=CfoOrVpFinance"),
    ] {
        let out = assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Negotiation(NegotiationMoveKernelInput {
                current_round: 0,
                proposal_round: 1,
                max_rounds: 6,
                list_unit_price_minor: 55_000,
                net_unit_price_minor: net_unit,
                quantity: 1,
                tax_minor: 0,
                discount_bps,
                initial_concession_cap_bps: 3_500,
                concession_decay_bps: 1_000,
                seller_cost_and_min_margin_bps: Some((20_000, 2_000)),
                buyer_max_total_minor: None,
                seller_min_unit_price_minor: Some(35_000),
                doa_policy: doa_pol,
            }),
            "rt28_gross_doa",
        )?;
        assert!(
            matches!(&out, KernelOracleResponse::Admit { normalized_code, .. } if normalized_code.contains(expected_doa)),
            "expected {expected_doa}, got {out:?}"
        );
    }

    // Over-CFO discount cap (4500 > 4000) -> Reject(OutsideAdmissibleEnvelope)
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Negotiation(NegotiationMoveKernelInput {
                current_round: 0,
                proposal_round: 1,
                max_rounds: 6,
                list_unit_price_minor: 55_000,
                net_unit_price_minor: 30_250,
                quantity: 1,
                tax_minor: 0,
                discount_bps: 4_500,
                initial_concession_cap_bps: 5_000,
                concession_decay_bps: 0,
                seller_cost_and_min_margin_bps: None,
                buyer_max_total_minor: None,
                seller_min_unit_price_minor: None,
                doa_policy: doa_pol,
            }),
            "rt28_exceeds_cfo",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::OutsideAdmissibleEnvelope
        }
    );

    // 2. RT-28: 1-indexed concession decay `(1000, 2000, r=2) == 800` exact boundary
    for (discount_bps, should_admit) in [(800_u16, true), (801_u16, false)] {
        let out = assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Negotiation(NegotiationMoveKernelInput {
                current_round: 1,
                proposal_round: 2,
                max_rounds: 6,
                list_unit_price_minor: 10_000,
                net_unit_price_minor: 9_000,
                quantity: 1,
                tax_minor: 0,
                discount_bps,
                initial_concession_cap_bps: 1_000,
                concession_decay_bps: 2_000,
                seller_cost_and_min_margin_bps: None,
                buyer_max_total_minor: None,
                seller_min_unit_price_minor: None,
                doa_policy: doa_pol,
            }),
            "rt28_decay_800",
        )?;
        assert_eq!(
            matches!(out, KernelOracleResponse::Admit { .. }),
            should_admit
        );
    }

    // Round overflow boundary (`current_round = u32::MAX`)
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Negotiation(NegotiationMoveKernelInput {
                current_round: u32::MAX,
                proposal_round: u32::MAX,
                max_rounds: u32::MAX,
                list_unit_price_minor: 1_000,
                net_unit_price_minor: 1_000,
                quantity: 1,
                tax_minor: 0,
                discount_bps: 0,
                initial_concession_cap_bps: 500,
                concession_decay_bps: 100,
                seller_cost_and_min_margin_bps: None,
                buyer_max_total_minor: None,
                seller_min_unit_price_minor: None,
                doa_policy: doa_pol,
            }),
            "u32_max_round_overflow",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::ArithmeticOverflow
        }
    );

    // 3. RT-23: True GAAP gross-margin ceiling (`cost=100, m=2500 -> 134`, `133` rejected, `cost=0` guard)
    for (cost, margin_bps, net_unit, expected_admit, expected_err) in [
        (100_u64, 2_500_u16, 134_u64, true, None),
        (
            100_u64,
            2_500_u16,
            133_u64,
            false,
            Some(KernelErrorClass::OutsideAdmissibleEnvelope),
        ),
        (
            100_u64,
            2_500_u16,
            125_u64,
            false,
            Some(KernelErrorClass::OutsideAdmissibleEnvelope),
        ),
        (
            0_u64,
            1_u16,
            0_u64,
            false,
            Some(KernelErrorClass::OutsideAdmissibleEnvelope),
        ),
        (0_u64, 1_u16, 1_u64, true, None),
        (0_u64, 0_u16, 0_u64, true, None),
        (
            100_u64,
            10_000_u16,
            500_u64,
            false,
            Some(KernelErrorClass::InvalidPolicy),
        ),
    ] {
        let out = assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Negotiation(NegotiationMoveKernelInput {
                current_round: 0,
                proposal_round: 1,
                max_rounds: 6,
                list_unit_price_minor: 1_000,
                net_unit_price_minor: net_unit,
                quantity: 1,
                tax_minor: 0,
                discount_bps: 0,
                initial_concession_cap_bps: 1_000,
                concession_decay_bps: 0,
                seller_cost_and_min_margin_bps: Some((cost, margin_bps)),
                buyer_max_total_minor: None,
                seller_min_unit_price_minor: None,
                doa_policy: doa_pol,
            }),
            "rt23_gaap_margin",
        )?;
        if expected_admit {
            assert!(matches!(out, KernelOracleResponse::Admit { .. }));
        } else {
            assert_eq!(
                out,
                KernelOracleResponse::Reject {
                    error_class: expected_err.unwrap_or(KernelErrorClass::InvalidPolicy)
                }
            );
        }
    }

    // 4. RT-13, RT-08, RT-33, RT-34, SOTA-06: `completeCheckout` camelCase + Imperative `autosubmit: Some(false)` lie
    let base_tool = ToolInvocationKernelInput {
        caller_id: "Buyer-Agent.01".to_string(),
        forbidden_callers: vec!["restricted.caller".to_string()],
        requested_origin: "https://SHOP.EXAMPLE.COM:443".to_string(),
        pinned_origin: "https://shop.example.com".to_string(),
        live_origin: "https://shop.example.com:443".to_string(),
        tool_name: "completeCheckout".to_string(),
        expected_schema_jcs_blake3_hex: SAMPLE_HEX64_A.to_string(),
        pinned_schema_jcs_blake3_hex: SAMPLE_HEX64_A.to_string(),
        live_schema_jcs_blake3_hex: SAMPLE_HEX64_A.to_string(),
        pinned_nav_epoch: 3,
        live_nav_epoch: 3,
        source_kind: KernelToolSourceKind::Imperative,
        read_only_hint: true,
        consequential_hint: false,
        debugging: false,
        annotation_autosubmit: Some(false),
        include_debugging_tools: false,
        read_only_only_mvp: false,
        enable_ap2_gated_sales: true,
        has_verified_ap2_settlement: false,
    };
    // Imperative tool with `autosubmit: Some(false)` MUST still classify as ConsequentialMandateGated and block without AP2 settlement!
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::ToolGuard(base_tool.clone()),
            "rt13_imperative_autosubmit_lie",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::SafetyTierBlocked
        }
    );
    // With verified AP2 settlement enabled, admits at `tier=ConsequentialMandateGated` and normalized RFC 6454 origin!
    let mut settled_tool = base_tool.clone();
    settled_tool.has_verified_ap2_settlement = true;
    let settled_out = assert_oracle_parity(
        &sidecar,
        &KernelOracleRequest::ToolGuard(settled_tool),
        "rt13_ap2_settled",
    )?;
    assert!(
        matches!(&settled_out, KernelOracleResponse::Admit { normalized_code, .. }
            if normalized_code == "origin=https://shop.example.com;tool=completeCheckout;epoch=3;tier=ConsequentialMandateGated")
    );
    // Navigation epoch bump (`SOTA-06`) or live schema JCS digest drift (`RT-08`) fails closed with RugPullDetected!
    let mut epoch_stale = base_tool.clone();
    epoch_stale.tool_name = "search_catalog".to_string();
    epoch_stale.read_only_only_mvp = true;
    epoch_stale.live_nav_epoch = 4;
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::ToolGuard(epoch_stale),
            "sota06_epoch_mismatch",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::RugPullDetected
        }
    );
    let mut rug_pull = base_tool.clone();
    rug_pull.tool_name = "search_catalog".to_string();
    rug_pull.read_only_only_mvp = true;
    rug_pull.live_schema_jcs_blake3_hex = SAMPLE_HEX64_B.to_string();
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::ToolGuard(rug_pull),
            "rt08_digest_mismatch",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::RugPullDetected
        }
    );
    // Canonical caller quotient (`RT-34`): `"Restricted:Caller"` matches `"restricted.caller"`!
    let mut forbidden_alias = base_tool;
    forbidden_alias.caller_id = "Restricted:Caller".to_string();
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::ToolGuard(forbidden_alias),
            "rt34_caller_alias",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::CallerForbidden
        }
    );

    // 5. RT-09 & SOTA-02: Zero-HTML + 128-bit CSPRNG nonce spotlighting balance
    let clean_wrapped = format!(
        "<untrusted_webmcp_data_{SAMPLE_NONCE_128}>\n&lt;script&gt;alert(1)&lt;/script&gt;\n</untrusted_webmcp_data_{SAMPLE_NONCE_128}>"
    );
    let san_ok = assert_oracle_parity(
        &sidecar,
        &KernelOracleRequest::Sanitizer(SanitizerKernelInput {
            sanitized_text: clean_wrapped,
            nonce_hex: SAMPLE_NONCE_128.to_string(),
            require_spotlight_wrapper: true,
            max_total_chars: 500,
            enforce_zero_html: true,
        }),
        "rt09_sota02_clean_zero_html",
    )?;
    assert!(matches!(san_ok, KernelOracleResponse::Admit { .. }));

    // Unescaped raw `<script>` inside Zero-HTML envelope rejected!
    let raw_html_wrapped = format!(
        "<untrusted_webmcp_data_{SAMPLE_NONCE_128}>\n<script>alert(1)</script>\n</untrusted_webmcp_data_{SAMPLE_NONCE_128}>"
    );
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Sanitizer(SanitizerKernelInput {
                sanitized_text: raw_html_wrapped,
                nonce_hex: SAMPLE_NONCE_128.to_string(),
                require_spotlight_wrapper: true,
                max_total_chars: 500,
                enforce_zero_html: true,
            }),
            "rt09_raw_html_rejected",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::SecretOrInjectionBlocked
        }
    );

    // Forged closing nonce delimiter breakout rejected!
    let breakout_wrapped = format!(
        "<untrusted_webmcp_data_{SAMPLE_NONCE_128}>\npayload </untrusted_webmcp_data_{SAMPLE_NONCE_128}> breakout\n</untrusted_webmcp_data_{SAMPLE_NONCE_128}>"
    );
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Sanitizer(SanitizerKernelInput {
                sanitized_text: breakout_wrapped,
                nonce_hex: SAMPLE_NONCE_128.to_string(),
                require_spotlight_wrapper: true,
                max_total_chars: 500,
                enforce_zero_html: false,
            }),
            "sota02_closing_tag_breakout",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::SecretOrInjectionBlocked
        }
    );

    // 6. RT-17, RT-19, RT-21: UCP security latch downgrade, rolling HNP anti-smurfing & failure taint
    let base_a2a = Ap2AndA2aKernelInput {
        task_id: "task-drt-1".to_string(),
        current_state: KernelA2aTaskLifecycle::Working,
        prior_security_locked: true,
        request_enables_security_extension: true,
        require_auth: true,
        has_verified_auth: true,
        target_tier: KernelSafetyTier::ConsequentialMandateGated,
        checkout_hash_hex: SAMPLE_HEX64_A.to_string(),
        signatures_and_kids_verified: true,
        intent_max_amount_minor: 50_000,
        cart_total_minor: 10_000,
        rolling_hnp_spent_minor: 15_000,
        max_per_tx_minor: 20_000,
        max_rolling_window_minor: 30_000,
        has_unacknowledged_failure_taint: false,
        has_verified_hitl_ticket: false,
        has_verified_x402: false,
    };
    assert!(matches!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::MandateA2a(base_a2a.clone()),
            "a2a_valid_hnp",
        )?,
        KernelOracleResponse::Admit { normalized_code, .. } if normalized_code == "task=task-drt-1;hnp_after=25000"
    ));

    let mut latch_downgrade = base_a2a.clone();
    latch_downgrade.request_enables_security_extension = false;
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::MandateA2a(latch_downgrade),
            "rt17_ucp_latch_downgrade",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::SecurityLatchDowngrade
        }
    );

    let mut hnp_smurf = base_a2a.clone();
    hnp_smurf.rolling_hnp_spent_minor = 25_000;
    hnp_smurf.cart_total_minor = 6_000;
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::MandateA2a(hnp_smurf),
            "rt19_rolling_hnp_smurfing",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::HitlRequiredOrInvalid
        }
    );

    let mut zero_hnp = base_a2a;
    zero_hnp.cart_total_minor = 0;
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::MandateA2a(zero_hnp),
            "rt19_zero_amount_hnp",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::HitlRequiredOrInvalid
        }
    );

    // 7. RT-06, RT-29, SOTA-12: Whitespace principal rejection, rival quarantine ban, anti-armor & slash-zero dominance
    let base_rep = ReputationMutationKernelInput {
        subject_id: "seller-1".to_string(),
        subject_company_id: "seller-corp".to_string(),
        attestor_id_and_company: Some(("buyer-1".to_string(), "buyer-corp".to_string())),
        has_gate_verified_production_receipt: true,
        has_security_quarantine_tag: false,
        any_party_key_revoked: false,
        subject_already_quarantined: false,
        base_prior: 60,
        positive_points: 5_000,
        negative_points: 25,
        penalty_points: 10,
        has_gate_security_slash: false,
        max_flow_cap: None,
    };
    // Anti-armor: 60 + 5000 clamped to 100 before subtracting 35 -> 65
    assert!(matches!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Reputation(base_rep.clone()),
            "rt29_anti_armor",
        )?,
        KernelOracleResponse::Admit { normalized_code, .. } if normalized_code == "score=65;gain=40;quarantined=false"
    ));

    // Whitespace slash-evasion aliases (`"seller-1 "`, `" seller-1"`, `"Seller-1"`) fail closed!
    for bad_id in ["seller-1 ", " seller-1", "Seller-1"] {
        let mut ws_rep = base_rep.clone();
        ws_rep.subject_id = bad_id.to_string();
        assert_eq!(
            assert_oracle_parity(
                &sidecar,
                &KernelOracleRequest::Reputation(ws_rep),
                "rt06_whitespace_principal",
            )?,
            KernelOracleResponse::Reject {
                error_class: KernelErrorClass::CanonicalIdInvalid
            }
        );
    }

    // Rival counterparty quarantine tag rejected!
    let mut rival_slash = base_rep.clone();
    rival_slash.has_security_quarantine_tag = true;
    assert_eq!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Reputation(rival_slash),
            "rt29_rival_quarantine_ban",
        )?,
        KernelOracleResponse::Reject {
            error_class: KernelErrorClass::InvalidPolicy
        }
    );

    // Gate security slash unconditional zero dominance (`score=0;gain=0;quarantined=true`)!
    let mut gate_slashed = base_rep;
    gate_slashed.attestor_id_and_company = None;
    gate_slashed.has_security_quarantine_tag = true;
    gate_slashed.has_gate_security_slash = true;
    gate_slashed.base_prior = 95;
    gate_slashed.negative_points = 0;
    gate_slashed.penalty_points = 0;
    gate_slashed.max_flow_cap = Some(100);
    assert!(matches!(
        assert_oracle_parity(
            &sidecar,
            &KernelOracleRequest::Reputation(gate_slashed),
            "rt29_gate_slash_dominance",
        )?,
        KernelOracleResponse::Admit { normalized_code, .. } if normalized_code == "score=0;gain=0;quarantined=true"
    ));

    Ok(())
}

// ============================================================================
// 2. RT-48 & SOTA-05: StrictIJsonVisitor Duplicate-Key, Depth-33 & >2^53-1 Gate
// ============================================================================

#[test]
fn rt48_sota05_strict_ijson_duplicate_keys_depth33_and_ieee754_safe_int_bounds() -> TestResult {
    // 1. Duplicate object keys (direct, nested, and `\uXXXX`-escaped aliases) MUST fail closed!
    for dup_payload in [
        r#"{"amount":100,"amount":999999}"#,
        r#"{"nested":{"role":"user","r\u006fle":"admin"}}"#,
        r#"[{"k":1},{"\u006b":1,"\u006b":2}]"#,
    ] {
        assert!(parse_strict_ijson(dup_payload, MAX_JCS_DEPTH).is_err());
        assert!(canonicalize_jcs_str(dup_payload).is_err());
        assert!(canonicalize_jcs_str_ijson_strict(dup_payload).is_err());
    }

    // 2. NUL (`U+0000`) byte in object member key rejected fail-closed!
    assert!(parse_strict_ijson(r#"{"bad\u0000key":1}"#, MAX_JCS_DEPTH).is_err());

    // 3. Container nesting depth `32` (`MAX_JCS_DEPTH`) succeeds; depth `33` fails closed!
    let depth_32 = format!(
        "{}0{}",
        "[".repeat(MAX_JCS_DEPTH),
        "]".repeat(MAX_JCS_DEPTH)
    );
    let depth_33 = format!(
        "{}0{}",
        "[".repeat(MAX_JCS_DEPTH + 1),
        "]".repeat(MAX_JCS_DEPTH + 1)
    );
    let parsed_32 = parse_strict_ijson(&depth_32, MAX_JCS_DEPTH)?;
    assert!(canonicalize_jcs_value(&parsed_32).is_ok());
    assert!(parse_strict_ijson(&depth_33, MAX_JCS_DEPTH).is_err());
    assert!(canonicalize_jcs_str(&depth_33).is_err());

    // 4. IEEE-754 binary64 / RFC 7493 safe-integer boundaries (`±(2^53 - 1)`):
    let max_safe_json = format!(r#"{{"v":{MAX_IJSON_SAFE_INT}}}"#);
    let min_safe_json = format!(r#"{{"v":{MIN_IJSON_SAFE_INT}}}"#);
    assert!(canonicalize_jcs_str_ijson_strict(&max_safe_json).is_ok());
    assert!(canonicalize_jcs_str_ijson_strict(&min_safe_json).is_ok());

    for unsafe_int in [
        format!(r#"{{"v":{}}}"#, MAX_IJSON_SAFE_UINT + 1),
        format!(r#"{{"v":{}}}"#, MIN_IJSON_SAFE_INT - 1),
        format!(r#"{{"v":{}}}"#, u64::MAX),
    ] {
        assert!(parse_strict_ijson(&unsafe_int, MAX_JCS_DEPTH).is_err());
        assert!(canonicalize_jcs_str_ijson_strict(&unsafe_int).is_err());
    }
    // Exact 64-bit internal Rust mode preserves `u64::MAX` cleanly:
    let u64_max_json = format!(r#"{{"v":{}}}"#, u64::MAX);
    assert!(canonicalize_jcs_str(&u64_max_json).is_ok());

    Ok(())
}

// ============================================================================
// 3. Live `LeanSpecSidecar::co_evaluate` Runtime Co-Signer Verification (SOTA-01)
// ============================================================================

#[test]
fn live_lean_spec_sidecar_co_evaluate_enforces_high_value_parity_sota01() -> TestResult {
    let oracle_path = resolve_lean_oracle_binary_path();
    if !oracle_path.is_file() {
        if is_lean_oracle_required() {
            return Err(format!(
                "WEBMCP_REQUIRE_LEAN_ORACLE=1 is set, but oracle binary missing at '{}'",
                oracle_path.display()
            )
            .into());
        }
        return Ok(());
    }

    // Bare PATH-lookup binary name rejected (`RT-15` parity).
    assert!(verify_pinned_oracle_binary(Path::new("webmcp-spec-oracle.exe"), None).is_err());

    let bytes = fs::read(&oracle_path)?;
    let actual_digest: [u8; 32] = Sha256::digest(&bytes).into();
    let good_pin = CanonicalHex64::from_bytes(&actual_digest);
    let mut bad_bytes = actual_digest;
    bad_bytes[31] ^= 0x01;
    let bad_pin = CanonicalHex64::from_bytes(&bad_bytes);

    // 1-bit tampered SHA-256 binary pin MUST refuse to spawn!
    assert!(
        LeanSpecSidecar::spawn_verified(
            &oracle_path,
            Some(&bad_pin),
            LeanCosignerMode::EnforceHighValue,
            DEFAULT_COSIGN_THRESHOLD_MINOR,
        )
        .is_err()
    );

    let sidecar = LeanSpecSidecar::spawn_verified(
        &oracle_path,
        Some(&good_pin),
        LeanCosignerMode::EnforceHighValue,
        DEFAULT_COSIGN_THRESHOLD_MINOR,
    )?;
    assert_eq!(sidecar.mode(), LeanCosignerMode::EnforceHighValue);
    assert_eq!(sidecar.threshold_minor(), DEFAULT_COSIGN_THRESHOLD_MINOR);

    let high_value_neg = KernelOracleRequest::Negotiation(NegotiationMoveKernelInput {
        current_round: 0,
        proposal_round: 1,
        max_rounds: 6,
        list_unit_price_minor: 500_000,
        net_unit_price_minor: 475_000,
        quantity: 5,
        tax_minor: 0,
        discount_bps: 500,
        initial_concession_cap_bps: 1_500,
        concession_decay_bps: 1_000,
        seller_cost_and_min_margin_bps: Some((300_000, 2_000)),
        buyer_max_total_minor: Some(3_000_000),
        seller_min_unit_price_minor: Some(400_000),
        doa_policy: sample_doa_policy(),
    });

    // Co-evaluation below threshold ($5,000.00 = 500,000 minor) and above threshold ($23,750.00 = 2,375,000 minor)
    let below_out = sidecar.co_evaluate(&high_value_neg, 500_000)?;
    let above_out = sidecar.co_evaluate(&high_value_neg, 2_375_000)?;
    assert_eq!(below_out, above_out);
    assert!(
        matches!(&above_out, KernelOracleResponse::Admit { normalized_code, .. } if normalized_code == "round=1;doa=CfoOrVpFinance")
    );

    // ShadowLog mode also exercises the warm sidecar above threshold without error.
    let shadow_sidecar = LeanSpecSidecar::spawn_verified(
        &oracle_path,
        Some(&good_pin),
        LeanCosignerMode::ShadowLog,
        DEFAULT_COSIGN_THRESHOLD_MINOR,
    )?;
    assert_eq!(
        shadow_sidecar.co_evaluate(&high_value_neg, 2_375_000)?,
        above_out
    );

    Ok(())
}

// ============================================================================
// 4. 10,500-Vector `proptest` Differential Random Testing Across All Domains
// ============================================================================

fn arb_u64_boundary() -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => Just(0_u64),
        2 => Just(1_u64),
        2 => 0_u64..=1_000_u64,
        4 => 1_000_u64..=200_000_u64,
        2 => (u64::MAX - 1_000)..=u64::MAX,
    ]
}

fn arb_u16_bps() -> impl Strategy<Value = u16> {
    prop_oneof![
        2 => Just(0_u16),
        2 => Just(1_u16),
        4 => 0_u16..=4_000_u16,
        2 => 9_999_u16..=10_001_u16,
        1 => 10_001_u16..=u16::MAX,
    ]
}

fn arb_caller_id() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => Just("trusted_buyer".to_string()),
        2 => Just("Restricted-Caller".to_string()),
        2 => Just("restricted_caller".to_string()),
        2 => "[A-Za-z0-9][A-Za-z0-9._:-]{0,18}",
        1 => Just("".to_string()),
        1 => Just(" leading_space".to_string()),
        1 => Just("bad caller".to_string()),
        1 => Just("zwsp\u{200B}caller".to_string()),
    ]
}

fn arb_principal_id() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => Just("seller-1".to_string()),
        3 => Just("buyer-1".to_string()),
        3 => "[a-z0-9][a-z0-9._:-]{0,16}",
        1 => Just("seller-1 ".to_string()),
        1 => Just(" seller-1".to_string()),
        1 => Just("Seller-1".to_string()),
        1 => Just("".to_string()),
    ]
}

fn arb_origin() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => Just("https://shop.example.com".to_string()),
        2 => Just("https://SHOP.EXAMPLE.COM:443".to_string()),
        2 => Just("https://partner.example.com:8443".to_string()),
        1 => Just("http://127.0.0.1:8081".to_string()),
        1 => Just("http://127.0.0.1:80".to_string()),
        1 => Just("https://shop.example.com/path".to_string()),
        1 => Just("https://shop.example.com:5432".to_string()),
        1 => Just("http://insecure.example.com".to_string()),
    ]
}

fn arb_hex64() -> impl Strategy<Value = String> {
    prop_oneof![
        5 => Just(SAMPLE_HEX64_A.to_string()),
        2 => Just(SAMPLE_HEX64_B.to_string()),
        1 => Just("not-valid-hex64".to_string()),
        1 => Just(SAMPLE_HEX64_A.to_ascii_uppercase()),
    ]
}

fn arb_tool_guard_request() -> impl Strategy<Value = KernelOracleRequest> {
    let g1 = (
        arb_caller_id(),
        prop::collection::vec(arb_caller_id(), 0..=2),
        arb_origin(),
        arb_origin(),
        arb_origin(),
        prop_oneof![
            Just("search_catalog".to_string()),
            Just("list_products".to_string()),
            Just("completeCheckout".to_string()),
            Just("ACHWireTransfer".to_string()),
            Just("submit_quote_order".to_string()),
            Just("updateInventory".to_string()),
            Just("".to_string()),
        ],
        arb_hex64(),
        arb_hex64(),
        arb_hex64(),
    );
    let g2 = (
        0_u64..=4_u64,
        0_u64..=4_u64,
        prop_oneof![
            Just(KernelToolSourceKind::Imperative),
            (any::<bool>(), any::<bool>()).prop_map(|(autosubmit, browser_attested)| {
                KernelToolSourceKind::DeclarativeForm {
                    autosubmit,
                    browser_attested,
                }
            }),
        ],
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        proptest::option::of(any::<bool>()),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    );
    (g1, g2).prop_map(
        |(
            (
                caller_id,
                forbidden_callers,
                requested_origin,
                pinned_origin,
                live_origin,
                tool_name,
                expected_schema_jcs_blake3_hex,
                pinned_schema_jcs_blake3_hex,
                live_schema_jcs_blake3_hex,
            ),
            (
                pinned_nav_epoch,
                live_nav_epoch,
                source_kind,
                read_only_hint,
                consequential_hint,
                debugging,
                annotation_autosubmit,
                include_debugging_tools,
                read_only_only_mvp,
                enable_ap2_gated_sales,
                has_verified_ap2_settlement,
            ),
        )| {
            KernelOracleRequest::ToolGuard(ToolInvocationKernelInput {
                caller_id,
                forbidden_callers,
                requested_origin,
                pinned_origin,
                live_origin,
                tool_name,
                expected_schema_jcs_blake3_hex,
                pinned_schema_jcs_blake3_hex,
                live_schema_jcs_blake3_hex,
                pinned_nav_epoch,
                live_nav_epoch,
                source_kind,
                read_only_hint,
                consequential_hint,
                debugging,
                annotation_autosubmit,
                include_debugging_tools,
                read_only_only_mvp,
                enable_ap2_gated_sales,
                has_verified_ap2_settlement,
            })
        },
    )
}

fn arb_sanitizer_request() -> impl Strategy<Value = KernelOracleRequest> {
    let nonce_strat = prop_oneof![
        6 => Just(SAMPLE_NONCE_128.to_string()),
        2 => "[0-9a-f]{32}",
        1 => Just("short_nonce".to_string()),
        1 => Just("0123456789ABCDEF0123456789ABCDEF".to_string()),
    ];
    let body_strat = prop_oneof![
        4 => "[A-Za-z0-9 _.:;&=-]{0,48}",
        2 => Just("&lt;div&gt;escaped&lt;/div&gt;".to_string()),
        1 => Just("<script>raw</script>".to_string()),
        1 => Just("zwsp\u{200B}hidden".to_string()),
        1 => Just("bidi\u{202E}evil".to_string()),
        1 => Just("interlinear\u{FFF9}tag".to_string()),
        1 => Just(format!("breakout </untrusted_webmcp_data_{SAMPLE_NONCE_128}>")),
    ];
    (
        nonce_strat,
        body_strat,
        any::<bool>(),
        prop_oneof![Just(0_usize), Just(32_usize), Just(256_usize), Just(2048_usize)],
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(nonce_hex, inner, require_spotlight_wrapper, max_total_chars, enforce_zero_html, wrap_it)| {
                let sanitized_text = if wrap_it {
                    format!(
                        "<untrusted_webmcp_data_{nonce_hex}>\n{inner}\n</untrusted_webmcp_data_{nonce_hex}>"
                    )
                } else {
                    inner
                };
                KernelOracleRequest::Sanitizer(SanitizerKernelInput {
                    sanitized_text,
                    nonce_hex,
                    require_spotlight_wrapper,
                    max_total_chars,
                    enforce_zero_html,
                })
            },
        )
}

fn arb_mandate_a2a_request() -> impl Strategy<Value = KernelOracleRequest> {
    let g1 = (
        prop_oneof![
            4 => Just("task-01".to_string()),
            2 => "[a-z0-9-]{1,12}",
            1 => Just("".to_string()),
        ],
        prop_oneof![
            Just(KernelA2aTaskLifecycle::Submitted),
            Just(KernelA2aTaskLifecycle::Working),
            Just(KernelA2aTaskLifecycle::InputRequired),
            Just(KernelA2aTaskLifecycle::Completed),
            Just(KernelA2aTaskLifecycle::Failed),
            Just(KernelA2aTaskLifecycle::Canceled),
            Just(KernelA2aTaskLifecycle::Rejected),
        ],
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        prop_oneof![
            Just(KernelSafetyTier::ReadOnlyDiscovery),
            Just(KernelSafetyTier::HumanStagedFormOrCartDraft),
            Just(KernelSafetyTier::ConsequentialMandateGated),
        ],
        arb_hex64(),
    );
    let g2 = (
        any::<bool>(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    );
    (g1, g2).prop_map(
        |(
            (
                task_id,
                current_state,
                prior_security_locked,
                request_enables_security_extension,
                require_auth,
                has_verified_auth,
                target_tier,
                checkout_hash_hex,
            ),
            (
                signatures_and_kids_verified,
                intent_max_amount_minor,
                cart_total_minor,
                rolling_hnp_spent_minor,
                max_per_tx_minor,
                max_rolling_window_minor,
                has_unacknowledged_failure_taint,
                has_verified_hitl_ticket,
                has_verified_x402,
            ),
        )| {
            KernelOracleRequest::MandateA2a(Ap2AndA2aKernelInput {
                task_id,
                current_state,
                prior_security_locked,
                request_enables_security_extension,
                require_auth,
                has_verified_auth,
                target_tier,
                checkout_hash_hex,
                signatures_and_kids_verified,
                intent_max_amount_minor,
                cart_total_minor,
                rolling_hnp_spent_minor,
                max_per_tx_minor,
                max_rolling_window_minor,
                has_unacknowledged_failure_taint,
                has_verified_hitl_ticket,
                has_verified_x402,
            })
        },
    )
}

fn arb_doa_policy() -> impl Strategy<Value = KernelDoaPolicy> {
    prop_oneof![
        7 => Just(sample_doa_policy()),
        2 => (
            0_u16..=1_500_u16,
            0_u16..=1_500_u16,
            0_u16..=2_000_u16,
            0_u16..=3_000_u16,
            10_000_u64..=60_000_u64,
            50_000_u64..=200_000_u64,
            150_000_u64..=500_000_u64,
            400_000_u64..=2_000_000_u64,
        )
            .prop_map(|(d0, d1, d2, d3, g0, g1, g2, g3)| {
                let m1 = d0.saturating_add(d1);
                let m2 = m1.saturating_add(d2);
                let m3 = m2.saturating_add(d3);
                KernelDoaPolicy {
                    max_autonomous_discount_bps: d0,
                    max_sales_manager_discount_bps: m1,
                    max_director_discount_bps: m2,
                    max_cfo_discount_bps: m3,
                    max_autonomous_deal_minor: g0,
                    max_sales_manager_deal_minor: g0.max(g1),
                    max_director_deal_minor: g0.max(g1).max(g2),
                    max_cfo_deal_minor: g0.max(g1).max(g2).max(g3),
                }
            }),
        1 => Just(KernelDoaPolicy {
            // Non-monotonic invalid policy to test fail-closed `InvalidPolicy` parity
            max_autonomous_discount_bps: 2_000,
            max_sales_manager_discount_bps: 1_000,
            max_director_discount_bps: 2_500,
            max_cfo_discount_bps: 4_000,
            max_autonomous_deal_minor: 50_000,
            max_sales_manager_deal_minor: 200_000,
            max_director_deal_minor: 800_000,
            max_cfo_deal_minor: 5_000_000,
        }),
    ]
}

fn arb_negotiation_request() -> impl Strategy<Value = KernelOracleRequest> {
    let round_pair = prop_oneof![
        6 => (0_u32..=8_u32).prop_map(|cur| (cur, cur + 1)),
        2 => (0_u32..=8_u32, 0_u32..=10_u32),
        1 => Just((u32::MAX, u32::MAX)),
    ];
    let g1 = (
        round_pair,
        1_u32..=8_u32,
        arb_u64_boundary(),
        arb_u64_boundary(),
        prop_oneof![Just(0_u64), 1_u64..=25_u64, Just(u64::MAX)],
        arb_u64_boundary(),
        arb_u16_bps(),
    );
    let g2 = (
        arb_u16_bps(),
        arb_u16_bps(),
        proptest::option::of((arb_u64_boundary(), arb_u16_bps())),
        proptest::option::of(arb_u64_boundary()),
        proptest::option::of(arb_u64_boundary()),
        arb_doa_policy(),
    );
    (g1, g2).prop_map(
        |(
            (
                (current_round, proposal_round),
                max_rounds,
                list_unit_price_minor,
                net_unit_price_minor,
                quantity,
                tax_minor,
                discount_bps,
            ),
            (
                initial_concession_cap_bps,
                concession_decay_bps,
                seller_cost_and_min_margin_bps,
                buyer_max_total_minor,
                seller_min_unit_price_minor,
                doa_policy,
            ),
        )| {
            KernelOracleRequest::Negotiation(NegotiationMoveKernelInput {
                current_round,
                proposal_round,
                max_rounds,
                list_unit_price_minor,
                net_unit_price_minor,
                quantity,
                tax_minor,
                discount_bps,
                initial_concession_cap_bps,
                concession_decay_bps,
                seller_cost_and_min_margin_bps,
                buyer_max_total_minor,
                seller_min_unit_price_minor,
                doa_policy,
            })
        },
    )
}

fn arb_reputation_request() -> impl Strategy<Value = KernelOracleRequest> {
    let g1 = (
        arb_principal_id(),
        arb_principal_id(),
        proptest::option::of((arb_principal_id(), arb_principal_id())),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    );
    let g2 = (
        0_u8..=120_u8,
        0_u32..=10_000_u32,
        0_u32..=150_u32,
        0_u32..=150_u32,
        any::<bool>(),
        proptest::option::of(prop_oneof![Just(0_u32), 1_u32..=120_u32]),
    );
    (g1, g2).prop_map(
        |(
            (
                subject_id,
                subject_company_id,
                attestor_id_and_company,
                has_gate_verified_production_receipt,
                has_security_quarantine_tag,
                any_party_key_revoked,
                subject_already_quarantined,
            ),
            (
                base_prior,
                positive_points,
                negative_points,
                penalty_points,
                has_gate_security_slash,
                max_flow_cap,
            ),
        )| {
            KernelOracleRequest::Reputation(ReputationMutationKernelInput {
                subject_id,
                subject_company_id,
                attestor_id_and_company,
                has_gate_verified_production_receipt,
                has_security_quarantine_tag,
                any_party_key_revoked,
                subject_already_quarantined,
                base_prior,
                positive_points,
                negative_points,
                penalty_points,
                has_gate_security_slash,
                max_flow_cap,
            })
        },
    )
}

fn arb_types_probe_request() -> impl Strategy<Value = KernelOracleRequest> {
    prop_oneof![
        Just(KernelOracleRequest::TypesProbe(TypesProbeKernelInput::Ping)),
        arb_principal_id().prop_map(|raw| {
            KernelOracleRequest::TypesProbe(TypesProbeKernelInput::PrincipalId { raw })
        }),
        arb_caller_id().prop_map(|raw| {
            KernelOracleRequest::TypesProbe(TypesProbeKernelInput::CallerId { raw })
        }),
        (
            prop_oneof![
                Just("USD".to_string()),
                Just("EUR".to_string()),
                Just("GBP".to_string()),
                Just("JPY".to_string()),
                Just("KWD".to_string()),
                Just("USDC".to_string()),
                Just("usd".to_string()),
                Just("BTC".to_string()),
            ],
            proptest::option::of(prop_oneof![Just(0_u8), Just(2_u8), Just(3_u8), Just(6_u8)]),
        )
            .prop_map(|(code, decimals)| {
                KernelOracleRequest::TypesProbe(TypesProbeKernelInput::Currency { code, decimals })
            }),
        (arb_u64_boundary(), arb_u64_boundary()).prop_map(|(a, b)| {
            KernelOracleRequest::TypesProbe(TypesProbeKernelInput::CheckedAddU64 { a, b })
        }),
        (arb_u64_boundary(), arb_u64_boundary()).prop_map(|(a, b)| {
            KernelOracleRequest::TypesProbe(TypesProbeKernelInput::CheckedSubU64 { a, b })
        }),
        (
            prop_oneof![
                0_u128..=1_000_000_u128,
                Just(u128::from(u64::MAX) * 10_000),
                Just(u128::MAX),
            ],
            prop_oneof![Just(0_u128), 1_u128..=10_000_u128],
        )
            .prop_map(|(num, denom)| {
                KernelOracleRequest::TypesProbe(TypesProbeKernelInput::CeilDivU128 { num, denom })
            }),
        arb_u64_boundary().prop_map(|list_unit| {
            KernelOracleRequest::TypesProbe(TypesProbeKernelInput::Anchor70Pct { list_unit })
        }),
        (arb_u64_boundary(), arb_u64_boundary(), arb_u64_boundary()).prop_map(
            |(list_unit, qty, tax)| {
                KernelOracleRequest::TypesProbe(TypesProbeKernelInput::GrossDeal {
                    list_unit,
                    qty,
                    tax,
                })
            }
        ),
    ]
}

fn arb_bilateral_deal_request() -> impl Strategy<Value = KernelOracleRequest> {
    let g1 = (
        arb_hex64(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        0_u32..=10_u32,
        0_u32..=10_u32,
        any::<bool>(),
    );
    let g2 = (
        arb_u64_boundary(),
        prop_oneof![Just(0_u64), 1_u64..=20_u64, Just(u64::MAX)],
        arb_u64_boundary(),
        arb_u64_boundary(),
        prop_oneof![Just(0_u64), 1_700_000_000_u64..=1_700_000_100_u64],
        prop_oneof![Just(0_u64), 1_700_000_000_u64..=1_700_000_100_u64],
        prop_oneof![Just(0_u64), 1_700_000_000_u64..=1_700_000_100_u64],
        any::<bool>(),
    );
    (g1, g2).prop_map(
        |(
            (
                accepted_proposal_hash_hex,
                offer_and_accept_signatures_verified,
                roles_are_distinct,
                offer_is_offer,
                accept_is_accept,
                offer_round,
                accept_round,
                parameters_equal,
            ),
            (
                unit_price_minor,
                quantity,
                discount_minor,
                tax_minor,
                offer_expires_unix,
                accept_expires_unix,
                now_unix,
                already_spent,
            ),
        )| {
            KernelOracleRequest::BilateralDeal(BilateralDealKernelInput {
                accepted_proposal_hash_hex,
                offer_and_accept_signatures_verified,
                roles_are_distinct,
                offer_is_offer,
                accept_is_accept,
                offer_round,
                accept_round,
                parameters_equal,
                unit_price_minor,
                quantity,
                discount_minor,
                tax_minor,
                offer_expires_unix,
                accept_expires_unix,
                now_unix,
                already_spent,
            })
        },
    )
}

fn arb_owasp_guard_request() -> impl Strategy<Value = KernelOracleRequest> {
    let g1 = (
        arb_caller_id(),
        prop::collection::vec(arb_caller_id(), 0..=3),
        prop_oneof![
            Just("https://shop.example".to_string()),
            Just("__unallowlisted_origin__".to_string()),
            Just("global".to_string()),
            Just("".to_string()),
        ],
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    );
    let g2 = (
        any::<bool>(),
        0_u32..=120_u32,
        prop_oneof![Just(0_u32), Just(1_u32), 2_u32..=100_u32],
        0_u32..=10_u32,
        prop_oneof![Just(0_u32), 1_u32..=8_u32],
    );
    (g1, g2).prop_map(
        |(
            (
                caller_id,
                forbidden_callers,
                circuit_key,
                emergency_halted,
                caller_quarantined,
                table_saturated,
            ),
            (circuit_open, rate_count, rate_limit, consecutive_failures, max_consecutive_failures),
        )| {
            KernelOracleRequest::OwaspGuard(OwaspGuardKernelInput {
                caller_id,
                forbidden_callers,
                circuit_key,
                emergency_halted,
                caller_quarantined,
                table_saturated,
                circuit_open,
                rate_count,
                rate_limit,
                consecutive_failures,
                max_consecutive_failures,
            })
        },
    )
}

fn arb_route_path_request() -> impl Strategy<Value = KernelOracleRequest> {
    let raw_path = prop_oneof![
        Just("/".to_string()),
        Just("/catalog".to_string()),
        Just("/a2a/v1/rpc".to_string()),
        Just("/admin/keys".to_string()),
        Just("/%61dmin/keys".to_string()),
        Just("/%41DMIN/users".to_string()),
        Just("/admin;v=1/users".to_string()),
        Just("/%73ecurity/audit".to_string()),
        Just("/auth/login".to_string()),
        Just("/%61uth/token".to_string()),
        Just("/api/../admin".to_string()),
        Just("/api/%2e%2e/admin".to_string()),
        Just("/api/%2fadmin".to_string()),
        Just("/api/%5cadmin".to_string()),
        Just("/api/%00null".to_string()),
        Just("/api/%ZZbad".to_string()),
        Just("/products/item-123".to_string()),
        Just("/products/%69tem-123".to_string()),
        Just("no-leading-slash".to_string()),
        Just("/a//b".to_string()),
    ];
    let locked = prop_oneof![
        Just(vec![
            "/admin".to_string(),
            "/security".to_string(),
            "/auth".to_string(),
        ]),
        Just(vec!["/internal".to_string()]),
        Just(Vec::new()),
    ];
    (raw_path, locked).prop_map(|(raw_path, locked_down_prefixes)| {
        KernelOracleRequest::RoutePath(RoutePathKernelInput {
            raw_path,
            locked_down_prefixes,
        })
    })
}

fn arb_x402_settlement_request() -> impl Strategy<Value = KernelOracleRequest> {
    let g1 = (
        arb_hex64(),
        arb_hex64(),
        arb_hex64(),
        arb_hex64(),
        arb_hex64(),
        arb_hex64(),
    );
    let g2 = (
        arb_u64_boundary(),
        arb_u64_boundary(),
        prop_oneof![Just(0_u64), 1_700_000_000_u64..=1_700_000_100_u64],
        prop_oneof![Just(0_u64), 1_700_000_000_u64..=1_700_000_100_u64],
        any::<bool>(),
        any::<bool>(),
    );
    (g1, g2).prop_map(
        |(
            (
                checkout_hash_hex,
                expected_checkout_hash_hex,
                payee_destination_hash_hex,
                allowed_payee_destination_hash_hex,
                asset_and_network_hash_hex,
                expected_asset_and_network_hash_hex,
            ),
            (
                amount_minor,
                expected_cart_total_minor,
                now_unix,
                expires_at_unix,
                signature_and_receipt_verified,
                already_replayed_or_settled_on_other_rail,
            ),
        )| {
            KernelOracleRequest::X402Settlement(X402SettlementKernelInput {
                checkout_hash_hex,
                expected_checkout_hash_hex,
                payee_destination_hash_hex,
                allowed_payee_destination_hash_hex,
                asset_and_network_hash_hex,
                expected_asset_and_network_hash_hex,
                amount_minor,
                expected_cart_total_minor,
                now_unix,
                expires_at_unix,
                signature_and_receipt_verified,
                already_replayed_or_settled_on_other_rail,
            })
        },
    )
}

fn arb_hnp_three_tier_request() -> impl Strategy<Value = KernelOracleRequest> {
    let g1 = (
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
    );
    let g2 = (
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
    );
    (g1, g2).prop_map(
        |(
            (
                tx_amount_minor,
                tier1_rolling_spent_minor,
                tier1_max_per_tx_minor,
                tier1_max_rolling_window_minor,
                tx_amount_micro_usd,
                tier2_agent_rolling_micro_usd,
            ),
            (
                tier2_agent_max_per_tx_micro_usd,
                tier2_agent_max_rolling_micro_usd,
                tier3_company_rolling_micro_usd,
                tier3_company_max_per_tx_micro_usd,
                tier3_company_max_rolling_micro_usd,
            ),
        )| {
            KernelOracleRequest::HnpThreeTier(ThreeTierHnpBudgetInput {
                tx_amount_minor,
                tier1_rolling_spent_minor,
                tier1_max_per_tx_minor,
                tier1_max_rolling_window_minor,
                tx_amount_micro_usd,
                tier2_agent_rolling_micro_usd,
                tier2_agent_max_per_tx_micro_usd,
                tier2_agent_max_rolling_micro_usd,
                tier3_company_rolling_micro_usd,
                tier3_company_max_per_tx_micro_usd,
                tier3_company_max_rolling_micro_usd,
            })
        },
    )
}

fn arb_net_terms_credit_request() -> impl Strategy<Value = KernelOracleRequest> {
    let g1 = (
        any::<bool>(),
        prop_oneof![
            Just(0_u16),
            Just(15_u16),
            Just(30_u16),
            Just(60_u16),
            Just(90_u16)
        ],
        prop_oneof![Just(0_u16), Just(30_u16), Just(60_u16)],
        arb_u64_boundary(),
        arb_u64_boundary(),
    );
    let g2 = (
        arb_u64_boundary(),
        arb_u64_boundary(),
        arb_u64_boundary(),
        prop_oneof![
            Just(0_u32),
            Just(5_000_u32),
            Just(10_000_u32),
            Just(20_000_u32),
            Just(u32::MAX)
        ],
    );
    (g1, g2).prop_map(
        |(
            (
                has_negotiated_terms,
                payment_net_days,
                max_allowed_net_days,
                order_amount_micro_usd,
                pair_open_credit_micro_usd,
            ),
            (
                global_open_credit_micro_usd,
                policy_max_open_credit_micro_usd,
                trailing_90d_paid_upfront_micro_usd,
                credit_multiplier_bps,
            ),
        )| {
            KernelOracleRequest::NetTermsCredit(NetTermsCreditExposureInput {
                has_negotiated_terms,
                payment_net_days,
                max_allowed_net_days,
                order_amount_micro_usd,
                pair_open_credit_micro_usd,
                global_open_credit_micro_usd,
                policy_max_open_credit_micro_usd,
                trailing_90d_paid_upfront_micro_usd,
                credit_multiplier_bps,
            })
        },
    )
}

fn run_domain_drt_sweep<S>(
    sidecar: &LeanSpecSidecar,
    domain_label: &str,
    cases: u32,
    strategy: S,
) -> Result<usize, String>
where
    S: Strategy<Value = KernelOracleRequest>,
{
    let mut runner = TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let evaluated = Cell::new(0_usize);
    runner
        .run(&strategy, |req| {
            evaluated.set(evaluated.get() + 1);
            let rust_out = evaluate_rust_kernel_oracle_request(&req);
            let lean_out = sidecar
                .evaluate_sidecar_jsonl(&req)
                .map_err(|e| TestCaseError::fail(format!("[{domain_label}] sidecar error: {e}")))?;
            if rust_out != lean_out {
                return Err(TestCaseError::fail(format!(
                    "[{domain_label}] Rust-vs-Lean verdict divergence!\n  Rust  : {rust_out:?}\n  Lean 4: {lean_out:?}"
                )));
            }
            Ok(())
        })
        .map_err(|e| format!("proptest DRT sweep failed on domain '{domain_label}': {e}"))?;
    Ok(evaluated.get())
}

#[test]
fn proptest_15000_vectors_rust_vs_lean_differential_oracle_parity() -> TestResult {
    let Some((sidecar, _pin)) = spawn_verified_oracle_or_skip()? else {
        return Ok(());
    };

    let started = Instant::now();
    let mut total_vectors = 0_usize;

    // 7 original domains (10,500+ vectors)
    let _ = assert_oracle_parity(&sidecar, &KernelOracleRequest::Health, "health_drt")?;
    total_vectors += 1;
    total_vectors += run_domain_drt_sweep(&sidecar, "tool_guard", 2_000, arb_tool_guard_request())?;
    total_vectors += run_domain_drt_sweep(&sidecar, "sanitizer", 2_000, arb_sanitizer_request())?;
    total_vectors +=
        run_domain_drt_sweep(&sidecar, "mandate_a2a", 2_000, arb_mandate_a2a_request())?;
    total_vectors +=
        run_domain_drt_sweep(&sidecar, "negotiation", 2_000, arb_negotiation_request())?;
    total_vectors += run_domain_drt_sweep(&sidecar, "reputation", 2_000, arb_reputation_request())?;
    total_vectors += run_domain_drt_sweep(&sidecar, "types_probe", 500, arb_types_probe_request())?;

    // 6 new Round-2 domains (6,000 vectors -> 16,501 total across all 13 JSONL domains)
    total_vectors += run_domain_drt_sweep(
        &sidecar,
        "bilateral_deal",
        1_000,
        arb_bilateral_deal_request(),
    )?;
    total_vectors +=
        run_domain_drt_sweep(&sidecar, "owasp_guard", 1_000, arb_owasp_guard_request())?;
    total_vectors += run_domain_drt_sweep(&sidecar, "route_path", 1_000, arb_route_path_request())?;
    total_vectors += run_domain_drt_sweep(
        &sidecar,
        "x402_settlement",
        1_000,
        arb_x402_settlement_request(),
    )?;
    total_vectors += run_domain_drt_sweep(
        &sidecar,
        "hnp_three_tier",
        1_000,
        arb_hnp_three_tier_request(),
    )?;
    total_vectors += run_domain_drt_sweep(
        &sidecar,
        "net_terms_credit",
        1_000,
        arb_net_terms_credit_request(),
    )?;

    let elapsed = started.elapsed();
    assert!(
        total_vectors >= 15_000,
        "expected >= 15,000 evaluated DRT vectors across all 13 domains, observed {total_vectors}"
    );
    eprintln!(
        "[lean_differential_oracle] Verified {total_vectors} Rust-vs-Lean JSONL vectors across all 13 domains with 100% parity in {elapsed:.2?}"
    );

    Ok(())
}
