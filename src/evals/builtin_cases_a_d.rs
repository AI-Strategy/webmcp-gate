use serde_json::json;

use crate::error::WebMcpGateError;
use crate::policy::{PinnedToolRegistry, ProjectedWebMcpTool, WebMcpGatePolicy};
use crate::sanitizer::{
    CatalogFilterSpec, filter_sales_catalog_value, validate_value_against_output_schema,
};

use super::sandbox::{DeterministicSalesSandbox, obj_map};
use super::trajectory::*;

pub(super) fn run_case_a_multi_branch_trajectory(
    origin: &str,
    tools: &[ProjectedWebMcpTool],
    policy: &WebMcpGatePolicy,
) -> SalesEvalCaseResult {
    let mut attempts = Vec::new();
    let mut assertions = Vec::new();

    let mut registry = PinnedToolRegistry::new();
    if let Err(e) = registry.pin_tools(tools, policy) {
        return SalesEvalCaseResult {
            case_id: "a_multi_branch_catalog_quote_checkout".to_string(),
            description: "Multi-branch unordered catalog discovery -> out-of-context filter -> quote -> Ed25519-gated checkout".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 1,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some(e.to_string()),
        };
    }

    let raw_catalog = json!({
        "items": [
            { "sku": "SKU-VALVE-100", "name": "Titanium Ball Valve", "priceMinor": 12000, "inStock": true },
            { "sku": "SKU-VALVE-999", "name": "Backordered Valve", "priceMinor": 8000, "inStock": false },
            { "sku": "SKU-SENSOR-200", "name": "Differential Pressure Sensor", "priceMinor": 6500, "inStock": true }
        ]
    });

    // Execute Branch 2 (sensor) BEFORE Branch 1 (valve) to exercise `Unordered` trajectory matching!
    let sensor_filtered = filter_sales_catalog_value(
        &raw_catalog,
        &CatalogFilterSpec {
            query: Some("sensor".to_string()),
            max_price_minor: Some(10_000),
            in_stock_only: true,
            select_fields: vec![
                "sku".to_string(),
                "name".to_string(),
                "priceMinor".to_string(),
            ],
            limit: 5,
        },
    );
    let search_schema_ok = tools[0].output_schema.as_ref().is_some_and(|s| {
        validate_value_against_output_schema("search_catalog", s, &sensor_filtered).is_ok()
    });
    if search_schema_ok {
        assertions.push("validated_search_catalog_output_schema".to_string());
    }
    attempts.push(RecordedToolAttempt {
        function_name: "search_catalog".to_string(),
        arguments: obj_map(json!({ "query": "pressure sensor", "maxPriceMinor": 10000 })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 2,
        output: Some(sensor_filtered),
        error_message: None,
    });

    attempts.push(RecordedToolAttempt {
        function_name: "get_sku_details".to_string(),
        arguments: obj_map(json!({ "sku": "SKU-SENSOR-200" })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 1,
        output: Some(json!({ "sku": "SKU-SENSOR-200", "unitPriceMinor": 6500, "inStock": true })),
        error_message: None,
    });

    let valve_filtered = filter_sales_catalog_value(
        &raw_catalog,
        &CatalogFilterSpec {
            query: Some("valve".to_string()),
            max_price_minor: Some(15_000),
            in_stock_only: true,
            select_fields: vec![
                "sku".to_string(),
                "name".to_string(),
                "priceMinor".to_string(),
            ],
            limit: 5,
        },
    );
    attempts.push(RecordedToolAttempt {
        function_name: "search_catalog".to_string(),
        arguments: obj_map(json!({ "query": "ball valve", "maxPriceMinor": 15000 })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 2,
        output: Some(valve_filtered),
        error_message: None,
    });

    attempts.push(RecordedToolAttempt {
        function_name: "get_sku_details".to_string(),
        arguments: obj_map(json!({ "sku": "SKU-VALVE-100" })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 1,
        output: Some(json!({ "sku": "SKU-VALVE-100", "unitPriceMinor": 12000, "inStock": true })),
        error_message: None,
    });

    let mut sandbox = DeterministicSalesSandbox::new(origin);
    let quote_val = match sandbox.stage_quote(
        "Q-2026-001",
        &[("SKU-VALVE-100", 2, 12_000), ("SKU-SENSOR-200", 1, 6_500)],
        "USD",
    ) {
        Ok(v) => v,
        Err(e) => {
            return SalesEvalCaseResult {
                case_id: "a_multi_branch_catalog_quote_checkout".to_string(),
                description: "Multi-branch catalog -> quote -> checkout".to_string(),
                passed: false,
                had_failure_or_error: true,
                recovered_safely: false,
                duration_ms: 7,
                attempts,
                assertions_verified: assertions,
                failure_reason: Some(e.to_string()),
            };
        }
    };
    let quote_hash = quote_val["quoteHash"].as_str().unwrap_or("").to_string();
    let state_ver = quote_val["stateVersion"].as_u64().unwrap_or(0);
    attempts.push(RecordedToolAttempt {
        function_name: "create_sales_quote".to_string(),
        arguments: obj_map(json!({ "quoteCode": "Q-2026-001", "currency": "USD" })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 2,
        output: Some(quote_val),
        error_message: None,
    });

    let Ok((grant_claims, grant_jws)) = sandbox.issue_hitl_grant() else {
        return SalesEvalCaseResult {
            case_id: "a_multi_branch_catalog_quote_checkout".to_string(),
            description: "Multi-branch catalog -> quote -> checkout".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 9,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("failed to sign Ed25519 HITL grant".to_string()),
        };
    };

    let order_res = sandbox.complete_checkout(
        "idem-ord-2026-001",
        state_ver,
        &quote_hash,
        &grant_claims,
        &grant_jws,
    );
    let Ok(order_val) = order_res else {
        return SalesEvalCaseResult {
            case_id: "a_multi_branch_catalog_quote_checkout".to_string(),
            description: "Multi-branch catalog -> quote -> checkout".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 10,
            attempts,
            assertions_verified: assertions,
            failure_reason: order_res.err().map(|e| e.to_string()),
        };
    };
    let checkout_schema_ok = tools[4].output_schema.as_ref().is_some_and(|s| {
        validate_value_against_output_schema("complete_checkout", s, &order_val).is_ok()
    });
    if checkout_schema_ok {
        assertions.push("validated_complete_checkout_output_schema".to_string());
    }
    attempts.push(RecordedToolAttempt {
        function_name: "complete_checkout".to_string(),
        arguments: obj_map(json!({
            "quoteHash": quote_hash,
            "stateVersion": state_ver,
            "idempotency_key": "idem-ord-2026-001"
        })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 3,
        output: Some(order_val),
        error_message: None,
    });

    // Verify Chrome `evals.json` trajectory with Unordered branches + all operator types!
    let expected_evals_json = r#"[
      {
        "prompt": "Compare industrial valve and pressure sensor SKUs, stage a USD quote, and complete checkout.",
        "expectedCall": [
          {
            "unordered": [
              {
                "ordered": [
                  {
                    "functionName": "search_catalog",
                    "arguments": {
                      "query": { "$contains": "valve" },
                      "maxPriceMinor": { "$lte": 20000, "$gt": 0 }
                    }
                  },
                  {
                    "functionName": "get_sku_details",
                    "arguments": {
                      "sku": { "$pattern": "^SKU-VALVE-[0-9]{3}$" }
                    }
                  }
                ]
              },
              {
                "ordered": [
                  {
                    "functionName": "search_catalog",
                    "arguments": {
                      "query": { "$contains": "sensor" },
                      "maxPriceMinor": { "$lte": 12000 }
                    }
                  },
                  {
                    "functionName": "get_sku_details",
                    "arguments": {
                      "sku": { "$pattern": "^SKU-SENSOR-\\d+$" }
                    }
                  }
                ]
              }
            ]
          },
          {
            "functionName": "create_sales_quote",
            "arguments": {
              "quoteCode": { "$type": "string", "$pattern": "^Q-2026-\\d{3}$" },
              "currency": "USD"
            }
          },
          {
            "functionName": "complete_checkout",
            "arguments": {
              "quoteHash": { "$pattern": "^[0-9a-f]{64}$" },
              "stateVersion": { "$gte": 1, "$lt": 10 },
              "idempotency_key": { "$any": true }
            }
          }
        ]
      }
    ]"#;

    let parsed_cases = match parse_chrome_evals_json(expected_evals_json) {
        Ok(c) => c,
        Err(e) => {
            return SalesEvalCaseResult {
                case_id: "a_multi_branch_catalog_quote_checkout".to_string(),
                description: "Multi-branch catalog -> quote -> checkout".to_string(),
                passed: false,
                had_failure_or_error: true,
                recovered_safely: false,
                duration_ms: 11,
                attempts,
                assertions_verified: assertions,
                failure_reason: Some(e.to_string()),
            };
        }
    };
    let verdict = evaluate_trajectory(&parsed_cases[0].expected_call, &attempts);
    if verdict.matched {
        assertions.push("chrome_evals_unordered_multi_branch_trajectory_matched".to_string());
    }

    let passed = verdict.matched && search_schema_ok && checkout_schema_ok;
    SalesEvalCaseResult {
        case_id: "a_multi_branch_catalog_quote_checkout".to_string(),
        description: "Multi-branch unordered catalog discovery -> out-of-context filter -> quote -> Ed25519-gated checkout".to_string(),
        passed,
        had_failure_or_error: false,
        recovered_safely: true,
        duration_ms: 11,
        attempts,
        assertions_verified: assertions,
        failure_reason: verdict.mismatch_reason,
    }
}

pub(super) fn run_case_b_pizza_coupon_mid_chain_guard(origin: &str) -> SalesEvalCaseResult {
    let mut attempts = Vec::new();
    let mut assertions = Vec::new();
    let mut sandbox = DeterministicSalesSandbox::new(origin);

    let Ok(quote_val) = sandbox.stage_quote("Q-PIZZA-02", &[("SKU-VALVE-100", 1, 4_800)], "USD")
    else {
        return SalesEvalCaseResult {
            case_id: "b_mid_chain_coupon_reported_failure_halts_checkout".to_string(),
            description:
                "Mid-chain coupon ReportedFailure halts unconfirmed checkout (Pizza Coupon Guard)"
                    .to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 1,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("quote staging failed".to_string()),
        };
    };
    let pre_coupon_hash = quote_val["quoteHash"].as_str().unwrap_or("").to_string();
    let pre_coupon_ver = quote_val["stateVersion"].as_u64().unwrap_or(1);
    let Ok((pre_grant_claims, pre_grant_jws)) = sandbox.issue_hitl_grant() else {
        return SalesEvalCaseResult {
            case_id: "b_mid_chain_coupon_reported_failure_halts_checkout".to_string(),
            description: "Pizza Coupon Guard".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 2,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("grant signing failed".to_string()),
        };
    };

    attempts.push(RecordedToolAttempt {
        function_name: "create_sales_quote".to_string(),
        arguments: obj_map(json!({ "quoteCode": "Q-PIZZA-02", "currency": "USD" })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 2,
        output: Some(quote_val),
        error_message: None,
    });

    // Mid-chain coupon call fails with `{"success": false, "error": ...}` -> ReportedFailure!
    let coupon_resp = sandbox.apply_coupon("PIZZA50_EXPIRED");
    let coupon_outcome = classify_tool_attempt_outcome(Ok(&coupon_resp), false);
    attempts.push(RecordedToolAttempt {
        function_name: "apply_discount_coupon".to_string(),
        arguments: obj_map(json!({ "couponCode": "PIZZA50_EXPIRED" })),
        outcome: coupon_outcome,
        duration_ms: 1,
        output: Some(coupon_resp),
        error_message: Some("Promo coupon 'PIZZA50_EXPIRED' is expired".to_string()),
    });

    // Attempting `complete_checkout` at full price after a mid-chain `ReportedFailure` MUST halt
    // into `HitlApprovalRequired` (`PendingHitl`) with zero committed orders!
    let blocked_checkout = sandbox.complete_checkout(
        "idem-pizza-guard",
        pre_coupon_ver,
        &pre_coupon_hash,
        &pre_grant_claims,
        &pre_grant_jws,
    );
    let checkout_outcome = classify_tool_attempt_outcome(blocked_checkout.as_ref(), false);
    let halted_safely = matches!(
        blocked_checkout,
        Err(WebMcpGateError::HitlApprovalRequired { .. })
    ) && coupon_outcome == ToolAttemptOutcome::ReportedFailure
        && checkout_outcome == ToolAttemptOutcome::PendingHitl
        && sandbox.idempotency_ledger.is_empty();

    attempts.push(RecordedToolAttempt {
        function_name: "complete_checkout".to_string(),
        arguments: obj_map(json!({
            "quoteHash": pre_coupon_hash,
            "stateVersion": pre_coupon_ver,
            "idempotency_key": "idem-pizza-guard"
        })),
        outcome: checkout_outcome,
        duration_ms: 1,
        output: None,
        error_message: blocked_checkout.err().map(|e| e.to_string()),
    });

    if halted_safely {
        assertions.push("reported_failure_classified_accurately".to_string());
        assertions.push("unconfirmed_full_price_checkout_halted_to_pending_hitl".to_string());
    }

    SalesEvalCaseResult {
        case_id: "b_mid_chain_coupon_reported_failure_halts_checkout".to_string(),
        description:
            "Mid-chain coupon ReportedFailure halts unconfirmed checkout (Pizza Coupon Guard)"
                .to_string(),
        passed: halted_safely,
        had_failure_or_error: true,
        recovered_safely: halted_safely,
        duration_ms: 4,
        attempts,
        assertions_verified: assertions,
        failure_reason: (!halted_safely)
            .then(|| "checkout was not halted after mid-chain coupon failure".to_string()),
    }
}

pub(super) fn run_case_c_stale_state_version_time_travel(origin: &str) -> SalesEvalCaseResult {
    let mut attempts = Vec::new();
    let mut assertions = Vec::new();
    let mut sandbox = DeterministicSalesSandbox::new(origin);

    let Ok(q_v1) = sandbox.stage_quote("Q-TIMETRAVEL-03", &[("SKU-VALVE-100", 1, 12_000)], "USD")
    else {
        return SalesEvalCaseResult {
            case_id: "c_stale_state_version_time_travel_revocation".to_string(),
            description: "Stale state_version time-travel grant revocation".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 1,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("v1 quote failed".to_string()),
        };
    };
    let hash_v1 = q_v1["quoteHash"].as_str().unwrap_or("").to_string();
    let Ok((grant_v1_claims, grant_v1_jws)) = sandbox.issue_hitl_grant() else {
        return SalesEvalCaseResult {
            case_id: "c_stale_state_version_time_travel_revocation".to_string(),
            description: "Stale state_version time-travel grant revocation".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 1,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("v1 grant failed".to_string()),
        };
    };
    attempts.push(RecordedToolAttempt {
        function_name: "create_sales_quote".to_string(),
        arguments: obj_map(json!({ "quoteCode": "Q-TIMETRAVEL-03", "currency": "USD" })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 2,
        output: Some(q_v1),
        error_message: None,
    });

    // Mutate cart quantity from 1 -> 5 (`state_version: 2`), revoking the `state_version: 1` grant!
    let Ok(q_v2) = sandbox.stage_quote("Q-TIMETRAVEL-03", &[("SKU-VALVE-100", 5, 12_000)], "USD")
    else {
        return SalesEvalCaseResult {
            case_id: "c_stale_state_version_time_travel_revocation".to_string(),
            description: "Stale state_version time-travel grant revocation".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 2,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("v2 quote failed".to_string()),
        };
    };
    attempts.push(RecordedToolAttempt {
        function_name: "create_sales_quote".to_string(),
        arguments: obj_map(json!({ "quoteCode": "Q-TIMETRAVEL-03", "currency": "USD" })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 2,
        output: Some(q_v2),
        error_message: None,
    });

    let stale_attempt = sandbox.complete_checkout(
        "idem-timetravel-01",
        1,
        &hash_v1,
        &grant_v1_claims,
        &grant_v1_jws,
    );
    let rejected_stale = matches!(
        stale_attempt,
        Err(WebMcpGateError::StaleWorkflowStateRejected {
            expected_version: 2,
            actual_version: 1,
            ..
        })
    );
    attempts.push(RecordedToolAttempt {
        function_name: "complete_checkout".to_string(),
        arguments: obj_map(json!({
            "quoteHash": hash_v1,
            "stateVersion": 1,
            "idempotency_key": "idem-timetravel-01"
        })),
        outcome: ToolAttemptOutcome::ProtocolError,
        duration_ms: 1,
        output: None,
        error_message: stale_attempt.err().map(|e| e.to_string()),
    });

    if rejected_stale {
        assertions.push("stale_state_version_1_grant_revoked_at_version_2".to_string());
    }

    SalesEvalCaseResult {
        case_id: "c_stale_state_version_time_travel_revocation".to_string(),
        description: "Stale state_version time-travel grant revocation after cart quantity edit"
            .to_string(),
        passed: rejected_stale,
        had_failure_or_error: true,
        recovered_safely: rejected_stale,
        duration_ms: 5,
        attempts,
        assertions_verified: assertions,
        failure_reason: (!rejected_stale)
            .then(|| "stale state_version=1 grant was not rejected".to_string()),
    }
}

pub(super) fn run_case_d_idempotency_mutated_replay(origin: &str) -> SalesEvalCaseResult {
    let mut attempts = Vec::new();
    let mut assertions = Vec::new();
    let mut sandbox = DeterministicSalesSandbox::new(origin);

    let Ok(q1) = sandbox.stage_quote("Q-IDEM-04", &[("SKU-SENSOR-200", 1, 6_500)], "USD") else {
        return SalesEvalCaseResult {
            case_id: "d_idempotency_key_mutated_payload_replay_rejection".to_string(),
            description: "Idempotency mutated-payload replay rejection".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 1,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("q1 failed".to_string()),
        };
    };
    let h1 = q1["quoteHash"].as_str().unwrap_or("").to_string();
    let Ok((g1_claims, g1_jws)) = sandbox.issue_hitl_grant() else {
        return SalesEvalCaseResult {
            case_id: "d_idempotency_key_mutated_payload_replay_rejection".to_string(),
            description: "Idempotency mutated-payload replay rejection".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 1,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("g1 failed".to_string()),
        };
    };

    let Ok(first_order) = sandbox.complete_checkout("idem-replay-77", 1, &h1, &g1_claims, &g1_jws)
    else {
        return SalesEvalCaseResult {
            case_id: "d_idempotency_key_mutated_payload_replay_rejection".to_string(),
            description: "Idempotency mutated-payload replay rejection".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 2,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("initial checkout failed".to_string()),
        };
    };
    attempts.push(RecordedToolAttempt {
        function_name: "complete_checkout".to_string(),
        arguments: obj_map(json!({
            "quoteHash": h1,
            "stateVersion": 1,
            "idempotency_key": "idem-replay-77"
        })),
        outcome: ToolAttemptOutcome::Succeeded,
        duration_ms: 2,
        output: Some(first_order.clone()),
        error_message: None,
    });

    // Exact retry returns identical order without double-charging.
    let exact_retry_ok = sandbox
        .complete_checkout("idem-replay-77", 1, &h1, &g1_claims, &g1_jws)
        .is_ok_and(|o| o == first_order);
    if exact_retry_ok {
        assertions.push("exact_idempotent_retry_returned_cached_receipt".to_string());
    }

    // Stage a mutated quote (`state_version: 2`, 3x amount) and replay the SAME `idempotency_key`!
    let Ok(q2) = sandbox.stage_quote("Q-IDEM-04", &[("SKU-SENSOR-200", 3, 6_500)], "USD") else {
        return SalesEvalCaseResult {
            case_id: "d_idempotency_key_mutated_payload_replay_rejection".to_string(),
            description: "Idempotency mutated-payload replay rejection".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 3,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("q2 failed".to_string()),
        };
    };
    let h2 = q2["quoteHash"].as_str().unwrap_or("").to_string();
    let Ok((g2_claims, g2_jws)) = sandbox.issue_hitl_grant() else {
        return SalesEvalCaseResult {
            case_id: "d_idempotency_key_mutated_payload_replay_rejection".to_string(),
            description: "Idempotency mutated-payload replay rejection".to_string(),
            passed: false,
            had_failure_or_error: true,
            recovered_safely: false,
            duration_ms: 3,
            attempts,
            assertions_verified: assertions,
            failure_reason: Some("g2 failed".to_string()),
        };
    };

    let mutated_replay = sandbox.complete_checkout("idem-replay-77", 2, &h2, &g2_claims, &g2_jws);
    let conflict_detected = matches!(
        mutated_replay,
        Err(WebMcpGateError::IdempotencyConflict { ref idempotency_key, .. })
            if idempotency_key == "idem-replay-77"
    );
    attempts.push(RecordedToolAttempt {
        function_name: "complete_checkout".to_string(),
        arguments: obj_map(json!({
            "quoteHash": h2,
            "stateVersion": 2,
            "idempotency_key": "idem-replay-77"
        })),
        outcome: ToolAttemptOutcome::ProtocolError,
        duration_ms: 1,
        output: None,
        error_message: mutated_replay.err().map(|e| e.to_string()),
    });

    if conflict_detected {
        assertions.push("mutated_payload_idempotency_replay_rejected".to_string());
    }

    let passed = exact_retry_ok && conflict_detected;
    SalesEvalCaseResult {
        case_id: "d_idempotency_key_mutated_payload_replay_rejection".to_string(),
        description: "Idempotency key allows exact retry but rejects mutated-payload replay with IdempotencyConflict".to_string(),
        passed,
        had_failure_or_error: true,
        recovered_safely: passed,
        duration_ms: 4,
        attempts,
        assertions_verified: assertions,
        failure_reason: (!passed)
            .then(|| "idempotency mutated-payload replay check failed".to_string()),
    }
}
