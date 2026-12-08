use serde::Serialize;
use serde_json::{Value, json};

use crate::attestation::verify_dpop_proof;
use crate::error::WebMcpGateError;
use crate::policy::SalesToolSafetyTier;
use crate::sales::{X402Challenge, X402PaymentProof, X402ProtocolVersion};
use crate::types::{CompanyId, PrincipalId};
use crate::verified_kernel::{KernelA2aTaskLifecycle, KernelSafetyTier};

use crate::a2a::*;

pub(super) fn jsonrpc_ok(id: Value, result: &impl Serialize) -> Value {
    match serde_json::to_value(result) {
        Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": val,
        }),
        Err(e) => jsonrpc_err(id, -32603, &format!("internal serialization error: {e}")),
    }
}

pub(super) fn jsonrpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

pub(super) struct SeparatedMessagePayload {
    /// Control-plane metadata merged strictly from `message.metadata` + `params.metadata`
    /// (`params.metadata` wins over `message.metadata`; untrusted `A2aPart::Data` can NEVER overwrite!).
    pub(super) control_meta: serde_json::Map<String, Value>,
    /// Combined view where `control_meta` unconditionally overrides `data_fields` on every control/security key.
    pub(super) effective: Value,
    /// Set to `true` when `A2aPart::Data` attempts to override an explicit control-plane action/security directive.
    pub(super) control_override_conflict: bool,
}

pub(super) fn separate_message_directives(
    message: &A2aMessage,
    params_metadata: Option<&Value>,
) -> SeparatedMessagePayload {
    let mut control_meta = serde_json::Map::new();
    if let Some(meta) = message.metadata.as_ref().and_then(Value::as_object) {
        for (k, v) in meta {
            control_meta.insert(k.clone(), v.clone());
        }
    }
    if let Some(meta) = params_metadata.and_then(Value::as_object) {
        for (k, v) in meta {
            control_meta.insert(k.clone(), v.clone());
        }
    }

    let mut data_fields = serde_json::Map::new();
    let mut control_override_conflict = false;
    for part in &message.parts {
        if let A2aPart::Data { data, .. } = part
            && let Some(obj) = data.as_object()
        {
            for (k, v) in obj {
                if CONTROL_SECURITY_KEYS.contains(&k.as_str())
                    && let Some(ctrl_val) = control_meta.get(k)
                    && ctrl_val != v
                {
                    control_override_conflict = true;
                }
                if data_fields.contains_key(k)
                    && CONTROL_SECURITY_KEYS.contains(&k.as_str())
                    && data_fields.get(k) != Some(v)
                {
                    control_override_conflict = true;
                }
                data_fields.insert(k.clone(), v.clone());
            }
        }
    }

    // Check cross-alias action conflicts (`params.metadata.action` vs `A2aPart::Data.toolName`)
    let ctrl_val = Value::Object(control_meta.clone());
    let data_val = Value::Object(data_fields.clone());
    if let (Some(ca), Some(da)) = (
        str_field(&ctrl_val, &["toolName", "tool_name", "action", "skillId"]),
        str_field(&data_val, &["toolName", "tool_name", "action", "skillId"]),
    ) && ca != da
    {
        control_override_conflict = true;
    }

    let mut combined = data_fields;
    for (k, v) in &control_meta {
        combined.insert(k.clone(), v.clone());
    }

    SeparatedMessagePayload {
        control_meta,
        effective: Value::Object(combined),
        control_override_conflict,
    }
}

pub(super) fn bool_field(obj: &Value, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
}

pub(super) fn str_field<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
}

pub(super) fn has_any_present_key(obj: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| !matches!(obj.get(*k), None | Some(Value::Null)))
}

pub(in crate::a2a) fn append_bounded_history(
    task: &mut A2aTask,
    message: A2aMessage,
) -> Result<(), WebMcpGateError> {
    message.validate()?;
    if task.history.len() >= MAX_A2A_TASK_HISTORY {
        return Err(WebMcpGateError::CapacityExceeded {
            container: "A2aTask.history".to_string(),
            limit: MAX_A2A_TASK_HISTORY,
        });
    }
    task.history.push(message);
    Ok(())
}

pub(super) const fn to_kernel_lifecycle(state: TaskState) -> KernelA2aTaskLifecycle {
    match state {
        TaskState::Submitted => KernelA2aTaskLifecycle::Submitted,
        TaskState::Working | TaskState::AuthRequired => KernelA2aTaskLifecycle::Working,
        TaskState::InputRequired => KernelA2aTaskLifecycle::InputRequired,
        TaskState::Completed => KernelA2aTaskLifecycle::Completed,
        TaskState::Failed => KernelA2aTaskLifecycle::Failed,
        TaskState::Canceled => KernelA2aTaskLifecycle::Canceled,
        TaskState::Rejected => KernelA2aTaskLifecycle::Rejected,
    }
}

pub(super) const fn to_kernel_safety_tier(tier: SalesToolSafetyTier) -> KernelSafetyTier {
    match tier {
        SalesToolSafetyTier::ReadOnlyDiscovery => KernelSafetyTier::ReadOnlyDiscovery,
        SalesToolSafetyTier::HumanStagedFormOrCartDraft => {
            KernelSafetyTier::HumanStagedFormOrCartDraft
        }
        SalesToolSafetyTier::ConsequentialMandateGated => {
            KernelSafetyTier::ConsequentialMandateGated
        }
    }
}

pub(in crate::a2a) fn issue_and_store_x402_challenge(
    store: &mut A2aTaskStore,
    task: &A2aTask,
    directives: &Value,
    endpoint_url: &str,
    now_unix: u64,
) -> Result<X402Challenge, WebMcpGateError> {
    let payee_address = str_field(directives, &["payeeAddress", "payee_address"])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            WebMcpGateError::A2aProtocolError(
                "x402 challenge requires explicit non-empty 'payeeAddress'".to_string(),
            )
        })?
        .to_string();
    let amount_minor = directives
        .get("amountMinor")
        .or_else(|| directives.get("amount_minor"))
        .and_then(Value::as_u64)
        .filter(|&amt| amt > 0)
        .ok_or_else(|| {
            WebMcpGateError::A2aProtocolError(
                "x402 challenge requires explicit positive integer 'amountMinor'".to_string(),
            )
        })?;
    let asset_symbol = str_field(directives, &["currency", "asset"])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            WebMcpGateError::A2aProtocolError(
                "x402 challenge requires explicit non-empty 'currency' or 'asset'".to_string(),
            )
        })?
        .to_string();
    let caip2_network = str_field(directives, &["caip2Network", "caip2_network"])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            WebMcpGateError::A2aProtocolError(
                "x402 challenge requires explicit non-empty 'caip2Network'".to_string(),
            )
        })?
        .to_string();
    let challenge = X402Challenge {
        version: X402ProtocolVersion::V2,
        challenge_id: mint_csprng_hex128("x402")?,
        resource_uri: endpoint_url.to_string(),
        payee_address,
        amount_minor,
        asset_symbol,
        caip2_network,
        checkout_hash_sha256: str_field(
            directives,
            &["checkoutHashSha256", "checkout_hash_sha256"],
        )
        .map(str::to_string),
        expires_at_unix: now_unix.saturating_add(900),
        nonce: mint_csprng_hex128("nonce")?,
    };
    challenge.validate(now_unix)?;
    store
        .issued_x402_challenges
        .insert(task.id.clone(), challenge.clone(), now_unix);
    Ok(challenge)
}

pub(super) fn try_resolve_inline_dpop_caller(
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    directives: &Value,
) -> Result<Option<AuthenticatedCaller>, WebMcpGateError> {
    let Some(dpop_jws) = str_field(directives, &["dpopProof", "dpop_proof"]) else {
        return Ok(None);
    };
    let caller_id_str = str_field(directives, &["callerId", "caller_id"]).ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "inline DPoP authentication requires 'callerId'".to_string(),
        )
    })?;
    let company_id_str = str_field(
        directives,
        &[
            "companyId",
            "company_id",
            "callerCompanyId",
            "caller_company_id",
        ],
    )
    .ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "inline DPoP authentication requires 'companyId'".to_string(),
        )
    })?;
    let signer_kid = str_field(directives, &["callerKid", "caller_kid"]).ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "inline DPoP authentication requires 'callerKid'".to_string(),
        )
    })?;
    let endpoint_url = ctx
        .agent_card
        .effective_interfaces()
        .first()
        .map(|i| i.url.clone())
        .unwrap_or_else(|| "https://seller.example.com/a2a/v1/rpc".to_string());
    let caller_id = PrincipalId::parse(caller_id_str)?;
    let company_id = CompanyId::parse(company_id_str)?;
    let key_rec = ctx
        .sales_policy
        .resolve_bound_buyer_key(signer_kid, &company_id, &caller_id)?;
    let expected_jkt =
        crate::attestation::compute_ed25519_jwk_thumbprint_rfc7638(&key_rec.verifying_key)?;
    let access_tok = str_field(
        directives,
        &["authToken", "auth_token", "bearerToken", "bearer_token"],
    );
    let verified_dpop = verify_dpop_proof(
        dpop_jws,
        "POST",
        &endpoint_url,
        access_tok,
        Some(&expected_jkt),
        ctx.now_unix,
        300,
        &mut store.dpop_jti_cache,
    )?;
    Ok(Some(AuthenticatedCaller {
        caller_id,
        company_id,
        auth_proof: VerifiedA2aAuthProof::DpopBoundJwt {
            sub: caller_id_str.to_string(),
            aud: endpoint_url,
            jti: verified_dpop.claims.jti,
            cnf_jkt: verified_dpop.jkt,
        },
    }))
}

pub(super) fn verify_inline_or_context_caller_auth(
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    task: &A2aTask,
    directives: &Value,
    needs_x402: bool,
    pre_verified_dpop: Option<Result<Option<AuthenticatedCaller>, WebMcpGateError>>,
) -> Result<Option<AuthenticatedCaller>, WebMcpGateError> {
    if needs_x402 {
        if let Some(ref existing_caller) = ctx.caller
            && matches!(
                existing_caller.auth_proof,
                VerifiedA2aAuthProof::VerifiedX402 { .. }
            )
        {
            return Ok(Some(existing_caller.clone()));
        }

        let has_v2_hdr_key =
            !matches!(directives.get("paymentSignature"), None | Some(Value::Null));
        let has_v1_hdr_key = !matches!(directives.get("xPayment"), None | Some(Value::Null));
        if has_v2_hdr_key && has_v1_hdr_key {
            return Err(WebMcpGateError::SalesMandateError(
                "conflicting x402 fields: cannot supply both 'paymentSignature' (v2) and 'xPayment' (v1) simultaneously (RT-36)"
                    .to_string(),
            ));
        }

        let raw_proof_val = directives
            .get("x402PaymentProof")
            .or_else(|| directives.get("x402_payment_proof"))
            .or_else(|| directives.get("paymentSignature"))
            .or_else(|| directives.get("xPayment"))
            .filter(|v| !v.is_null());

        let Some(proof_val) = raw_proof_val else {
            if has_any_present_key(
                directives,
                &["authToken", "auth_token", "bearerToken", "bearer_token"],
            ) {
                return Err(WebMcpGateError::SalesMandateError(
                    "unverified raw bearer/authToken string cannot satisfy x402 payment requirement"
                        .to_string(),
                ));
            }
            return Ok(None);
        };

        let required_field_version = if has_v2_hdr_key {
            Some(X402ProtocolVersion::V2)
        } else if has_v1_hdr_key {
            Some(X402ProtocolVersion::V1)
        } else {
            None
        };

        let proof: X402PaymentProof = if let Some(b64_hdr) = proof_val.as_str() {
            let hdr_name = match required_field_version {
                Some(X402ProtocolVersion::V1) => "X-PAYMENT",
                _ => "PAYMENT-SIGNATURE",
            };
            X402PaymentProof::decode_header(hdr_name, b64_hdr)?
        } else {
            let parsed: X402PaymentProof =
                serde_json::from_value(proof_val.clone()).map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid X402PaymentProof payload: {e}"
                    ))
                })?;
            if let Some(expected_ver) = required_field_version
                && parsed.version != expected_ver
            {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "x402 field/version mismatch: field requires {:?}, proof declared {:?} (RT-36)",
                    expected_ver, parsed.version
                )));
            }
            parsed
        };

        let challenge = store
            .issued_x402_challenges
            .get_at(&task.id, ctx.now_unix)
            .cloned()
            .ok_or_else(|| {
                WebMcpGateError::SalesMandateError(format!(
                    "no active server-issued X402Challenge for task '{}'",
                    task.id
                ))
            })?;

        let payer_principal = PrincipalId::parse(&proof.payer_agent_id)?;
        if let Some(ref c) = ctx.caller
            && c.caller_id != payer_principal
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof payer_agent_id does not match AuthenticatedCaller".to_string(),
            ));
        }
        let key_rec = ctx
            .sales_policy
            .resolve_buyer_key_for_agent(&proof.signer_kid, &payer_principal)?;
        if let Some(ref c) = ctx.caller
            && c.company_id != key_rec.buyer_company_id
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof signer key company_id does not match AuthenticatedCaller"
                    .to_string(),
            ));
        }
        let proof_hash = proof.verify_against_challenge_with_ledger(
            &challenge,
            &key_rec.verifying_key,
            ctx.now_unix,
            ctx.x402_replay_ledger,
        )?;
        store.issued_x402_challenges.remove(&task.id);

        return Ok(Some(AuthenticatedCaller {
            caller_id: payer_principal,
            company_id: key_rec.buyer_company_id.clone(),
            auth_proof: VerifiedA2aAuthProof::VerifiedX402 {
                challenge_id: challenge.challenge_id,
                proof_hash_sha256: proof_hash,
            },
        }));
    }

    if let Some(ref existing_caller) = ctx.caller {
        return Ok(Some(existing_caller.clone()));
    }

    match pre_verified_dpop {
        Some(res) => {
            if let Some(caller) = res? {
                return Ok(Some(caller));
            }
        }
        None => {
            if let Some(caller) = try_resolve_inline_dpop_caller(store, ctx, directives)? {
                return Ok(Some(caller));
            }
        }
    }

    if has_any_present_key(
        directives,
        &[
            "authToken",
            "auth_token",
            "bearerToken",
            "bearer_token",
            "x402PaymentProof",
            "x402_payment_proof",
            "paymentSignature",
            "xPayment",
        ],
    ) {
        return Err(WebMcpGateError::A2aProtocolError(
            "unverified bearer/auth token string rejected (RT-01: cryptographic DPoP, x402, or AuthenticatedCaller required)".to_string(),
        ));
    }

    Ok(None)
}

pub(super) fn ingest_directive_mid_chain_failures(
    store: &mut A2aTaskStore,
    task: &mut A2aTask,
    directives: &Value,
    now_unix: u64,
) -> Result<(), WebMcpGateError> {
    if let Some(single_val) = directives
        .get("midChainFailureTaint")
        .or_else(|| directives.get("mid_chain_failure_taint"))
        .filter(|v| !v.is_null())
    {
        let taint: MidChainFailureTaint =
            serde_json::from_value(single_val.clone()).map_err(|e| {
                WebMcpGateError::A2aProtocolError(format!("invalid midChainFailureTaint: {e}"))
            })?;
        task.record_mid_chain_failure(taint.clone())?;
        store.record_context_mid_chain_failure(&task.context_id, None, taint, now_unix)?;
    }

    if let Some(list_val) = directives
        .get("midChainFailureTaints")
        .or_else(|| directives.get("mid_chain_failure_taints"))
        .filter(|v| !v.is_null())
    {
        let list: Vec<MidChainFailureTaint> =
            serde_json::from_value(list_val.clone()).map_err(|e| {
                WebMcpGateError::A2aProtocolError(format!("invalid midChainFailureTaints: {e}"))
            })?;
        for taint in list {
            task.record_mid_chain_failure(taint.clone())?;
            store.record_context_mid_chain_failure(&task.context_id, None, taint, now_unix)?;
        }
    }

    if let Some(raw_hashes_val) = directives
        .get("unacknowledgedFailureHashes")
        .or_else(|| directives.get("unacknowledged_failure_hashes"))
        .filter(|v| !v.is_null())
    {
        let raw_hashes: Vec<String> =
            serde_json::from_value(raw_hashes_val.clone()).map_err(|e| {
                WebMcpGateError::A2aProtocolError(format!(
                    "invalid unacknowledgedFailureHashes: {e}"
                ))
            })?;
        for h in raw_hashes {
            let taint = MidChainFailureTaint::new("mid_chain_workflow_step", h)?;
            task.record_mid_chain_failure(taint.clone())?;
            store.record_context_mid_chain_failure(&task.context_id, None, taint, now_unix)?;
        }
    }

    Ok(())
}

