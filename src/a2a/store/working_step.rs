use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::policy::SalesToolSafetyTier;
use crate::sales::{
    Ap2CheckoutGateInput, Ap2CheckoutSecurityContext, CartMandate, HitlApprovalTicket,
    IntentMandate, PaymentMandate, SalesGateOutcome, SdJwtDisclosure,
    verify_ap2_checkout_gate_extended,
};
use crate::types::{CompanyId, PrincipalId, ProvenanceRecord};
use crate::verified_kernel::{KernelSafetyTier, decide_a2a_completion_with_witnesses};

use super::directives::*;
use crate::a2a::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_working_step_with_context(
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    negotiated: &NegotiatedExtensions,
    task: &mut A2aTask,
    separated: &SeparatedMessagePayload,
    was_resuming_input_required: bool,
    was_resuming_auth_required: bool,
    pre_verified_dpop: Option<Result<Option<AuthenticatedCaller>, WebMcpGateError>>,
) -> Result<(), WebMcpGateError> {
    if separated.control_override_conflict {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some(
                "rejected conflicting control-plane metadata vs A2aPart::Data directive (RT-01)"
                    .to_string(),
            ),
        );
    }

    let directives = &separated.effective;
    let ctrl_val = Value::Object(separated.control_meta.clone());

    // 1. Explicit policy rejection / failure signals
    if bool_field(directives, &["reject", "rejectTask", "reject_task"]) == Some(true)
        || str_field(directives, &["decision"]) == Some("reject")
    {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some("request rejected by policy or HITL reviewer".to_string()),
        );
    }
    if bool_field(directives, &["fail", "failTask", "fail_task"]) == Some(true) {
        return task.transition_to(
            TaskState::Failed,
            None,
            Some("task execution failed".to_string()),
        );
    }

    // Reject self-asserted boolean approval shortcuts immediately (`RT-01`).
    if has_any_present_key(
        directives,
        &[
            "hitlApproved",
            "hitl_approved",
            "hitlVerified",
            "authVerified",
        ],
    ) {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some(
                "self-asserted hitlApproved/authVerified boolean flags are forbidden (RT-01)"
                    .to_string(),
            ),
        );
    }

    let action_name = str_field(&ctrl_val, &["toolName", "tool_name", "action", "skillId"])
        .or_else(|| str_field(directives, &["toolName", "tool_name", "action", "skillId"]))
        .unwrap_or("sales.checkout.complete");
    let tier = classify_a2a_action_safety_tier(action_name, Some(ctx.projected_tools));

    let explicit_hitl_req = bool_field(
        directives,
        &[
            "requireHitl",
            "require_hitl",
            "consequential",
            "humanPresent",
            "human_present",
        ],
    ) == Some(true);
    let consequential = was_resuming_input_required
        || explicit_hitl_req
        || tier == SalesToolSafetyTier::ConsequentialMandateGated;

    // 2. Cryptographic Auth / x402 challenge gate (`RT-01`)
    let needs_x402 =
        bool_field(directives, &["requireX402", "require_x402", "x402Required"]) == Some(true);
    let needs_auth = store.require_bearer_or_x402_auth
        || needs_x402
        || was_resuming_auth_required
        || bool_field(directives, &["requireAuth", "require_auth", "authRequired"]) == Some(true);

    let (verified_caller, x402_witness) = match verify_inline_or_context_caller_auth(
        store,
        ctx,
        task,
        directives,
        needs_x402,
        pre_verified_dpop,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some(format!("authentication proof verification failed: {err}")),
            );
        }
    };

    if let Some(ref c) = verified_caller {
        if let Err(owner_err) = task.bind_owner(c.company_id.clone(), c.caller_id.clone()) {
            return task.transition_to(TaskState::Rejected, None, Some(owner_err.to_string()));
        }
        store
            .task_owners
            .insert(task.id.clone(), (c.company_id.clone(), c.caller_id.clone()));
        store.unowned_auth_resume_tokens.remove(&task.id);
    }

    let task_scope = A2aContextScope::for_task(task);

    if let Err(taint_err) =
        ingest_directive_mid_chain_failures(store, task, directives, ctx.now_unix)
    {
        return task.transition_to(TaskState::Rejected, None, Some(taint_err.to_string()));
    }

    if needs_auth && verified_caller.is_none() {
        if was_resuming_auth_required {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("resumed auth-required task without verified cryptographic proof".to_string()),
            );
        }
        if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        let endpoint_url = ctx
            .agent_card
            .effective_interfaces()
            .first()
            .map(|i| i.url.clone())
            .unwrap_or_else(|| "https://seller.example.com/a2a/v1/rpc".to_string());
        let (scheme, mut challenge_payload) = if needs_x402 {
            let chal = issue_and_store_x402_challenge(
                store,
                task,
                directives,
                &endpoint_url,
                ctx.now_unix,
            )?;
            let serialized_chal = serde_json::to_value(&chal)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            ("x402", serialized_chal)
        } else {
            (
                "dpop",
                json!({
                    "header": "DPoP",
                    "typ": "dpop+jwt",
                    "alg": "EdDSA",
                    "htu": endpoint_url,
                    "htm": "POST",
                }),
            )
        };
        if task.owner_company_id.is_none() {
            let resume_token = store.mint_unowned_auth_resume_token(&task.id, ctx.now_unix)?;
            if let Some(obj) = challenge_payload.as_object_mut() {
                obj.insert("resumeToken".to_string(), Value::String(resume_token));
            }
        }
        let art_id = format!("{}-auth-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_auth_challenge_artifact(
            &art_id,
            scheme,
            challenge_payload,
            "Verified cryptographic DPoP or x402 payment signature required before proceeding",
        );
        task.push_artifact(challenge_art)?;
        return task.transition_to(
            TaskState::AuthRequired,
            None,
            Some(format!("paused awaiting verified '{scheme}' proof")),
        );
    }

    // 3. Consequential AP2 Mandate + HITL Approval Gate (`RT-01`, `RT-02`, `RT-17`, `RT2-29`)
    let prior_locked = store.is_security_locked_for_caller(
        &task.context_id,
        Some(&task.id),
        verified_caller
            .as_ref()
            .map(|c| (&c.company_id, &c.caller_id)),
        ctx.now_unix,
    ) || task.security_locked
        || task.ap2_mandate_active;
    let effective_security_locked = prior_locked || negotiated.security_locked;
    if effective_security_locked {
        task.latch_security_lock(negotiated.ap2_mandate_active || task.ap2_mandate_active);
        store.latch_security_lock_for_scope(task_scope.clone(), &task.id, ctx.now_unix)?;
    }

    if consequential {
        let raw_intent = directives
            .get("intentMandate")
            .or_else(|| directives.get("intent_mandate"));
        let raw_cart = directives
            .get("cartMandate")
            .or_else(|| directives.get("cart_mandate"));
        let raw_payment = directives
            .get("paymentMandate")
            .or_else(|| directives.get("payment_mandate"));
        let raw_ticket = directives
            .get("hitlApprovalTicket")
            .or_else(|| directives.get("hitl_approval_ticket"))
            .filter(|v| !v.is_null());

        if raw_intent.is_none() && raw_cart.is_none() && raw_payment.is_none() {
            if raw_ticket.is_some() || was_resuming_input_required {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some("consequential A2A resume requires signed IntentMandate, CartMandate, and PaymentMandate (RT-01)".to_string()),
                );
            }
            let state_version = directives
                .get("stateVersion")
                .or_else(|| directives.get("state_version"))
                .and_then(Value::as_u64)
                .unwrap_or(1);
            let merchant_origin = str_field(directives, &["merchantOrigin", "merchant_origin"])
                .unwrap_or("https://seller.example.com");
            let computed_hash = jcs_sha256_hex(directives)?;
            let checkout_hash =
                str_field(directives, &["checkoutHashSha256", "checkout_hash_sha256"])
                    .unwrap_or(&computed_hash);
            let art_id = format!("{}-hitl-{}", task.id, task.artifacts.len() + 1);
            let challenge_art = build_hitl_challenge_artifact(
                &art_id,
                checkout_hash,
                state_version,
                merchant_origin,
                action_name,
                "Signed AP2 Intent/Cart/Payment mandates and Trusted-Surface HitlApprovalTicket required",
            );
            if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "A2aTask.pause_cycles".to_string(),
                    limit: MAX_A2A_PAUSE_CYCLES,
                });
            }
            task.latch_security_lock(true);
            store.latch_security_lock_for_scope(task_scope.clone(), &task.id, ctx.now_unix)?;
            task.push_artifact(challenge_art)?;
            return task.transition_to(
                TaskState::InputRequired,
                None,
                Some("paused awaiting signed AP2 mandates and HITL approval ticket".to_string()),
            );
        }

        let (Some(i_val), Some(c_val), Some(p_val)) = (raw_intent, raw_cart, raw_payment) else {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("incomplete AP2 mandate triplet: IntentMandate, CartMandate, and PaymentMandate are all required".to_string()),
            );
        };

        let intent: IntentMandate = match serde_json::from_value(i_val.clone()) {
            Ok(v) => v,
            Err(e) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("invalid IntentMandate: {e}")),
                );
            }
        };
        let cart: CartMandate = match serde_json::from_value(c_val.clone()) {
            Ok(v) => v,
            Err(e) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("invalid CartMandate: {e}")),
                );
            }
        };
        let payment: PaymentMandate = match serde_json::from_value(p_val.clone()) {
            Ok(v) => v,
            Err(e) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("invalid PaymentMandate: {e}")),
                );
            }
        };
        let parsed_ticket: Option<HitlApprovalTicket> = match raw_ticket {
            Some(t_val) => match serde_json::from_value(t_val.clone()) {
                Ok(t) => Some(t),
                Err(e) => {
                    return task.transition_to(
                        TaskState::Rejected,
                        None,
                        Some(format!("invalid HitlApprovalTicket: {e}")),
                    );
                }
            },
            None => None,
        };

        let Some(ref caller) = verified_caller else {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some(
                    "consequential AP2 checkout completion requires an AuthenticatedCaller (RT-01)"
                        .to_string(),
                ),
            );
        };

        let expected_state_version = directives
            .get("expectedStateVersion")
            .or_else(|| directives.get("expected_state_version"))
            .or_else(|| directives.get("stateVersion"))
            .or_else(|| directives.get("state_version"))
            .and_then(Value::as_u64)
            .unwrap_or(cart.state_version);
        let extra_args = directives
            .get("extraArguments")
            .or_else(|| directives.get("extra_arguments"));
        let prev_worm = ctx.worm_log.head_worm_chain_hash();

        let required_quote_provenance: Option<ProvenanceRecord> = match directives
            .get("requiredQuoteProvenance")
            .or_else(|| directives.get("required_quote_provenance"))
            .or_else(|| directives.get("provenanceQuote"))
            .or_else(|| directives.get("provenance_quote"))
            .filter(|v| !v.is_null())
        {
            Some(pv) => match serde_json::from_value(pv.clone()) {
                Ok(p) => Some(p),
                Err(e) => {
                    return task.transition_to(
                        TaskState::Rejected,
                        None,
                        Some(format!("invalid requiredQuoteProvenance: {e}")),
                    );
                }
            },
            None => None,
        };

        let sd_disclosures: Vec<SdJwtDisclosure> = match directives
            .get("sdDisclosures")
            .or_else(|| directives.get("sd_disclosures"))
            .filter(|v| !v.is_null())
        {
            Some(sv) => match serde_json::from_value(sv.clone()) {
                Ok(d) => d,
                Err(e) => {
                    return task.transition_to(
                        TaskState::Rejected,
                        None,
                        Some(format!("invalid sdDisclosures: {e}")),
                    );
                }
            },
            None => Vec::new(),
        };

        let mut active_failure_hashes = store.context_unacknowledged_failure_hashes_for_scope(
            &task_scope,
            Some(&task.id),
            ctx.now_unix,
        );
        for th in task.unacknowledged_failure_hashes() {
            if !active_failure_hashes.contains(&th) {
                active_failure_hashes.push(th);
            }
        }

        let sec_ctx = Ap2CheckoutSecurityContext {
            unacknowledged_failure_hashes: &active_failure_hashes,
            required_quote_provenance: required_quote_provenance.as_ref(),
            sd_disclosures: &sd_disclosures,
            reputation_ledger: Some(ctx.reputation_ledger),
            reputation_policy: Some(ctx.reputation_policy),
            prior_ucp_security_locked: Some(prior_locked),
            request_enables_security_extension: Some(negotiated.security_locked),
        };

        let gate_res = verify_ap2_checkout_gate_extended(
            &Ap2CheckoutGateInput {
                caller_id: caller.caller_id.as_str(),
                caller_company_id: caller.company_id.as_str(),
                tool_name: action_name,
                expected_state_version,
                ucp_security_locked: effective_security_locked,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: parsed_ticket.as_ref(),
                extra_arguments: extra_args,
                now_unix: ctx.now_unix,
                previous_receipt_hash: prev_worm,
            },
            &sec_ctx,
            ctx.webmcp_policy,
            ctx.sales_policy,
            ctx.idempotency_ledger,
            Some(ctx.worm_log),
            ctx.gate_signer,
        );

        match gate_res {
            Ok((
                SalesGateOutcome::PauseForHitl {
                    challenge_artifact, ..
                },
                _,
            )) => {
                if was_resuming_input_required {
                    return task.transition_to(
                        TaskState::Rejected,
                        None,
                        Some(
                            "resumed input-required task still missing valid HitlApprovalTicket"
                                .to_string(),
                        ),
                    );
                }
                if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: "A2aTask.pause_cycles".to_string(),
                        limit: MAX_A2A_PAUSE_CYCLES,
                    });
                }
                task.latch_security_lock(true);
                store.latch_security_lock_for_scope(task_scope.clone(), &task.id, ctx.now_unix)?;
                task.push_artifact(challenge_artifact)?;
                return task.transition_to(
                    TaskState::InputRequired,
                    None,
                    Some("paused awaiting Trusted-Surface HitlApprovalTicket".to_string()),
                );
            }
            Ok((SalesGateOutcome::Authorized { settlement_receipt }, Some(ap2_witness))) => {
                let completion_witness = match decide_a2a_completion_with_witnesses(
                    task.id.clone(),
                    to_kernel_lifecycle(task.status.state),
                    prior_locked,
                    negotiated.security_locked,
                    needs_auth,
                    true,
                    KernelSafetyTier::ConsequentialMandateGated,
                    Some(&ap2_witness),
                    x402_witness.as_ref(),
                ) {
                    Ok(w) => w,
                    Err(kerr) => {
                        return task.transition_to(
                            TaskState::Rejected,
                            None,
                            Some(format!("verified kernel rejected A2A completion: {kerr:?}")),
                        );
                    }
                };

                if !active_failure_hashes.is_empty() {
                    store.clear_acknowledged_context_failures_for_scope(
                        &task_scope,
                        &active_failure_hashes,
                        ctx.now_unix,
                    );
                    let ack_set: BTreeSet<&str> =
                        active_failure_hashes.iter().map(String::as_str).collect();
                    task.mid_chain_failure_taints
                        .retain(|t| !ack_set.contains(t.failure_hash_sha256.as_str()));
                }
                task.latch_security_lock(true);
                store.latch_security_lock_for_scope(task_scope, &task.id, ctx.now_unix)?;

                let art_id = format!("{}-result-{}", task.id, task.artifacts.len() + 1);
                let hitl_verified = settlement_receipt.hitl_ticket_hash_sha256.is_some();
                task.push_artifact(A2aArtifact {
                    artifact_id: art_id,
                    name: Some("a2a.task_result".to_string()),
                    description: Some(
                        "Completed cryptographically verified AP2/A2A sales task".to_string(),
                    ),
                    parts: vec![A2aPart::Data {
                        data: json!({
                            "status": "completed",
                            "action": action_name,
                            "hitlVerified": hitl_verified,
                            "authVerified": true,
                            "ap2Verified": true,
                            "x402Verified": x402_witness.is_some(),
                            "verifiedTaskId": completion_witness.task_id(),
                            "settlementReceipt": settlement_receipt,
                        }),
                        mime_type: Some("application/json".to_string()),
                    }],
                    metadata: None,
                    extensions: negotiated.active_extensions.clone(),
                })?;
                return task.complete(
                    completion_witness,
                    None,
                    Some("AP2 mandates verified and settlement receipt sealed".to_string()),
                );
            }
            Ok((SalesGateOutcome::Authorized { .. }, None)) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some("missing AdmittedAp2Settlement kernel witness".to_string()),
                );
            }
            Err(gate_err) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("AP2 checkout gate rejected request: {gate_err}")),
                );
            }
        }
    }

    // 4. Non-consequential discovery / quote-draft completion verified through kernel witness
    let has_auth = verified_caller.is_some();
    let completion_witness = match decide_a2a_completion_with_witnesses(
        task.id.clone(),
        to_kernel_lifecycle(task.status.state),
        prior_locked,
        negotiated.security_locked,
        needs_auth,
        has_auth,
        to_kernel_safety_tier(tier),
        None,
        x402_witness.as_ref(),
    ) {
        Ok(w) => w,
        Err(kerr) => {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some(format!("verified kernel rejected A2A completion: {kerr:?}")),
            );
        }
    };

    let art_id = format!("{}-result-{}", task.id, task.artifacts.len() + 1);
    task.push_artifact(A2aArtifact {
        artifact_id: art_id,
        name: Some("a2a.task_result".to_string()),
        description: Some("Completed non-consequential A2A sales task execution".to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "status": "completed",
                "action": action_name,
                "hitlVerified": false,
                "authVerified": has_auth,
                "x402Verified": x402_witness.is_some(),
                "verifiedTaskId": completion_witness.task_id(),
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: negotiated.active_extensions.clone(),
    })?;
    task.complete(
        completion_witness,
        None,
        Some("non-consequential task completed cleanly".to_string()),
    )
}

/// Fail-closed evaluation step for legacy context-free [`handle_a2a_jsonrpc`] (`RT-01`, `RT2-11`, `RT2-34`):
/// - Never accepts self-asserted `hitlApproved`, unverified `hitlApprovalTicket`, or unverified
///   `authToken` strings.
/// - Never mints `x402` challenges from caller-controlled directives (`RT2-11`).
/// - Pauses initial unverified auth/consequential requests in [`TaskState::AuthRequired`] /
///   [`TaskState::InputRequired`], and transitions any unverified resume or forged approval attempt
///   strictly to [`TaskState::Rejected`].
pub(super) fn apply_working_step_without_context(
    task: &mut A2aTask,
    separated: &SeparatedMessagePayload,
    store_requires_auth: bool,
    server_x402_tariff: Option<&A2aServerX402Tariff>,
    was_resuming_input_required: bool,
    was_resuming_auth_required: bool,
) -> Result<(), WebMcpGateError> {
    if separated.control_override_conflict {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some(
                "rejected conflicting control-plane metadata vs A2aPart::Data directive (RT-01)"
                    .to_string(),
            ),
        );
    }
    let directives = &separated.effective;
    let ctrl_val = Value::Object(separated.control_meta.clone());

    if bool_field(directives, &["reject", "rejectTask", "reject_task"]) == Some(true)
        || str_field(directives, &["decision"]) == Some("reject")
    {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some("request rejected by policy or HITL reviewer".to_string()),
        );
    }

    if bool_field(directives, &["fail", "failTask", "fail_task"]) == Some(true) {
        return task.transition_to(
            TaskState::Failed,
            None,
            Some("task execution failed".to_string()),
        );
    }

    if has_any_present_key(
        directives,
        &[
            "hitlApproved",
            "hitl_approved",
            "hitlVerified",
            "authVerified",
        ],
    ) {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some(
                "self-asserted hitlApproved/authVerified flags rejected fail-closed (RT-01)"
                    .to_string(),
            ),
        );
    }

    let needs_x402 =
        bool_field(directives, &["requireX402", "require_x402", "x402Required"]) == Some(true);
    let needs_auth = store_requires_auth
        || needs_x402
        || was_resuming_auth_required
        || bool_field(directives, &["requireAuth", "require_auth", "authRequired"]) == Some(true);
    let submitted_any_auth_field = has_any_present_key(
        directives,
        &[
            "authToken",
            "auth_token",
            "bearerToken",
            "bearer_token",
            "dpopProof",
            "dpop_proof",
            "x402PaymentProof",
            "x402_payment_proof",
            "paymentSignature",
            "xPayment",
        ],
    );

    if needs_auth {
        if submitted_any_auth_field || was_resuming_auth_required {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("cryptographic A2aExecutionContext required to verify auth or x402 proof (RT-01)".to_string()),
            );
        }
        let scheme = if needs_x402 { "x402" } else { "dpop" };
        let challenge_payload = if needs_x402 {
            if has_any_present_key(directives, CALLER_FORBIDDEN_X402_MINT_KEYS) {
                return Err(WebMcpGateError::A2aProtocolError(
                    "caller directives cannot specify x402 challenge terms (payeeAddress/amountMinor/caip2Network/caip19AssetId); server-sealed A2aServerX402Tariff is mandatory (RT2-11)"
                        .to_string(),
                ));
            }
            let tariff = server_x402_tariff.ok_or_else(|| {
                WebMcpGateError::SalesMandateError(
                    "no server-sealed A2aServerX402Tariff configured on A2aTaskStore (RT2-11)"
                        .to_string(),
                )
            })?;
            tariff.validate()?;
            json!({
                "header": "PAYMENT-REQUIRED",
                "payeeAddress": tariff.payee_address,
                "caip2Network": tariff.caip2_network,
                "caip19AssetId": tariff.caip19_asset_id,
                "asset": tariff.asset_symbol,
                "amountMinor": tariff.amount_minor,
            })
        } else {
            json!({
                "header": "DPoP",
                "typ": "dpop+jwt",
                "alg": "EdDSA",
            })
        };
        if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        let art_id = format!("{}-auth-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_auth_challenge_artifact(
            &art_id,
            scheme,
            challenge_payload,
            "Authentication or x402 payment signature required before proceeding",
        );
        task.push_artifact(challenge_art)?;
        return task.transition_to(
            TaskState::AuthRequired,
            None,
            Some(format!("paused awaiting '{scheme}' authentication proof")),
        );
    }

    let action_name = str_field(&ctrl_val, &["toolName", "tool_name", "action", "skillId"])
        .or_else(|| str_field(directives, &["toolName", "tool_name", "action", "skillId"]))
        .unwrap_or("sales.checkout.complete");
    let tier = classify_a2a_action_safety_tier(action_name, None);
    let explicit_hitl_req = bool_field(
        directives,
        &[
            "requireHitl",
            "require_hitl",
            "consequential",
            "humanPresent",
            "human_present",
        ],
    ) == Some(true);
    let consequential = was_resuming_input_required
        || explicit_hitl_req
        || tier == SalesToolSafetyTier::ConsequentialMandateGated;

    let submitted_any_mandate_or_ticket = has_any_present_key(
        directives,
        &[
            "intentMandate",
            "intent_mandate",
            "cartMandate",
            "cart_mandate",
            "paymentMandate",
            "payment_mandate",
            "hitlApprovalTicket",
            "hitl_approval_ticket",
        ],
    );

    if consequential {
        if submitted_any_mandate_or_ticket || was_resuming_input_required {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("cryptographic A2aExecutionContext required to verify AP2 mandates and HITL ticket (RT-01)".to_string()),
            );
        }
        let state_version = directives
            .get("stateVersion")
            .or_else(|| directives.get("state_version"))
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let merchant_origin = str_field(directives, &["merchantOrigin", "merchant_origin"])
            .unwrap_or("https://seller.example.com");
        let computed_hash = jcs_sha256_hex(directives)?;
        let checkout_hash = str_field(directives, &["checkoutHashSha256", "checkout_hash_sha256"])
            .unwrap_or(&computed_hash);

        if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        let art_id = format!("{}-hitl-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_hitl_challenge_artifact(
            &art_id,
            checkout_hash,
            state_version,
            merchant_origin,
            action_name,
            "Explicit HITL approval ticket and AP2 PaymentMandate required for consequential sales action",
        );
        task.latch_security_lock(true);
        task.push_artifact(challenge_art)?;
        return task.transition_to(
            TaskState::InputRequired,
            None,
            Some("paused awaiting HITL approval ticket".to_string()),
        );
    }

    let completion_witness = match decide_a2a_completion_with_witnesses(
        task.id.clone(),
        to_kernel_lifecycle(task.status.state),
        task.security_locked,
        false,
        false,
        false,
        to_kernel_safety_tier(tier),
        None,
        None,
    ) {
        Ok(w) => w,
        Err(kerr) => {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some(format!("verified kernel rejected A2A completion: {kerr:?}")),
            );
        }
    };

    let art_id = format!("{}-result-{}", task.id, task.artifacts.len() + 1);
    task.push_artifact(A2aArtifact {
        artifact_id: art_id,
        name: Some("a2a.task_result".to_string()),
        description: Some("Completed non-consequential A2A discovery task".to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "status": "completed",
                "action": action_name,
                "hitlVerified": false,
                "authVerified": false,
                "verifiedTaskId": completion_witness.task_id(),
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: Vec::new(),
    })?;
    task.complete(
        completion_witness,
        None,
        Some("non-consequential task completed cleanly".to_string()),
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct A2aTaskView<'a> {
    id: &'a str,
    context_id: &'a str,
    status: &'a TaskStatus,
    #[serde(skip_serializing_if = "<[A2aArtifact]>::is_empty")]
    artifacts: &'a [A2aArtifact],
    #[serde(skip_serializing_if = "<[A2aMessage]>::is_empty")]
    history: &'a [A2aMessage],
    #[serde(skip_serializing_if = "<[TaskStateTransition]>::is_empty")]
    state_transitions: &'a [TaskStateTransition],
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: &'a Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_company_id: &'a Option<CompanyId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_caller_id: &'a Option<PrincipalId>,
    security_locked: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    ap2_mandate_active: bool,
    #[serde(skip_serializing_if = "<[MidChainFailureTaint]>::is_empty")]
    mid_chain_failure_taints: &'a [MidChainFailureTaint],
}

pub(super) fn serialize_task_view_jsonrpc(id: Value, found: &A2aTask, params: &Value) -> Value {
    let history_slice: &[A2aMessage] = if let Some(history_len_u64) = params
        .get("historyLength")
        .or_else(|| params.get("history_length"))
        .and_then(Value::as_u64)
    {
        let keep = usize::try_from(history_len_u64).unwrap_or(found.history.len());
        if keep < found.history.len() {
            &found.history[found.history.len() - keep..]
        } else {
            &found.history
        }
    } else {
        &found.history
    };
    let view = A2aTaskView {
        id: &found.id,
        context_id: &found.context_id,
        status: &found.status,
        artifacts: &found.artifacts,
        history: history_slice,
        state_transitions: &found.state_transitions,
        metadata: &found.metadata,
        owner_company_id: &found.owner_company_id,
        owner_caller_id: &found.owner_caller_id,
        security_locked: found.security_locked,
        ap2_mandate_active: found.ap2_mandate_active,
        mid_chain_failure_taints: &found.mid_chain_failure_taints,
    };
    jsonrpc_ok(id, &view)
}
