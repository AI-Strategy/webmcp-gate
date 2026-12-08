use serde_json::{Value, json};

use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::gemini_decision::{GeminiDecisionsConfig, resolve_runtime_semantic_classifier};
use webmcp_gate::negotiation::{
    GeminiAdvisorMove, NegotiationArbiter, NegotiationDecision, NegotiationProposal,
    NegotiationRole, NegotiationSession,
};
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::types::PrincipalId;

use super::PURGED_MCP_NEGOTIATION_OVERRIDE_KEYS;
use super::mcp_gates::{reject_purged_override_keys, validate_optional_mcp_caller};
use super::profiles::SealedNegotiationProfile;
use super::session::{McpSessionState, current_server_now_unix};

pub(super) fn parse_optional_negotiation_role(
    args: &Value,
) -> Result<Option<NegotiationRole>, WebMcpGateError> {
    let Some(raw) = args.get("role").and_then(Value::as_str) else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "buyer" => Ok(Some(NegotiationRole::Buyer)),
        "seller" => Ok(Some(NegotiationRole::Seller)),
        other => Err(WebMcpGateError::InvalidJson(format!(
            "invalid role '{other}' (expected 'buyer' or 'seller')"
        ))),
    }
}

pub(super) fn resolve_sealed_profile<'a>(
    args: &Value,
    session: &'a McpSessionState,
) -> Result<&'a SealedNegotiationProfile, WebMcpGateError> {
    let profile_id = args
        .get("policy_profile_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
            reason: "missing required server-sealed 'policy_profile_id' (RT-03)".to_string(),
        })?;
    let profile = session
        .negotiation_profiles
        .get(profile_id)
        .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "unknown server-sealed policy_profile_id '{profile_id}' (fail-closed, RT-03)"
            ),
        })?;
    if let Some(explicit_role) = parse_optional_negotiation_role(args)?
        && explicit_role != profile.batna.role
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "role '{explicit_role:?}' conflicts with sealed policy_profile_id '{profile_id}' role '{:?}'",
                profile.batna.role
            ),
        });
    }
    Ok(profile)
}

pub(super) fn verify_and_record_counterparty_proposal(
    cp_val: &Value,
    expected_negotiation_id: &str,
    self_role: NegotiationRole,
    now_unix: u64,
    mcp_session: &McpSessionState,
    neg_session: &mut NegotiationSession,
) -> Result<NegotiationProposal, WebMcpGateError> {
    let cp: NegotiationProposal = serde_json::from_value(cp_val.clone())
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid counterparty_proposal: {e}")))?;
    if cp.negotiation_id != expected_negotiation_id {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "counterparty_proposal negotiation_id '{}' != '{expected_negotiation_id}'",
                cp.negotiation_id
            ),
        });
    }
    if cp.proposer_role == self_role {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "counterparty_proposal proposer_role must be opposite to local role"
                .to_string(),
        });
    }
    if now_unix >= cp.expires_at_unix {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "counterparty_proposal is expired".to_string(),
        });
    }
    let cp_vk = mcp_session.resolve_counterparty_verifying_key(&cp.proposer_agent_id)?;
    let cp_hash = cp.verify_signature(&cp_vk)?;
    if neg_session.last_proposal_hash.as_deref() != Some(cp_hash.as_str()) {
        let _ = neg_session.record_proposal(&cp, false)?;
    }
    Ok(cp)
}

pub(super) fn handle_negotiate_brief(
    args: &Value,
    policy: &WebMcpGatePolicy,
    mcp_session: &mut McpSessionState,
) -> Result<Value, WebMcpGateError> {
    reject_purged_override_keys(
        args,
        PURGED_MCP_NEGOTIATION_OVERRIDE_KEYS,
        "webmcp_negotiate_brief",
    )?;
    let _ = validate_optional_mcp_caller(args, policy)?;

    let negotiation_id = args
        .get("negotiation_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            WebMcpGateError::InvalidJson("missing required 'negotiation_id'".to_string())
        })?;
    let agent_raw = args
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("negotiator-agent");
    let agent_principal = PrincipalId::parse(agent_raw)?;
    let now_unix = current_server_now_unix(mcp_session)?;

    let profile = resolve_sealed_profile(args, mcp_session)?.clone();
    let mut batna = profile.batna.clone();
    if let Some(req_sku) = args
        .get("sku")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(ref sealed_sku) = batna.pinned_sku
            && sealed_sku != req_sku
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "requested sku '{req_sku}' conflicts with profile pinned_sku '{sealed_sku}' (RT-07)"
                ),
            });
        }
        batna.pinned_sku = Some(req_sku.to_string());
    }

    let arbiter = NegotiationArbiter::new(
        batna.clone(),
        profile.governance_policy.clone(),
        profile.utility_model,
        profile.anchor_low_minor,
        profile.anchor_high_minor,
    )?;

    let sess_key = format!(
        "{}:{}:{negotiation_id}",
        profile.profile_id,
        agent_principal.as_str()
    );
    if mcp_session
        .spent_deals
        .is_negotiation_spent_at(negotiation_id, now_unix)
    {
        return Err(WebMcpGateError::IdempotencyConflict {
            idempotency_key: negotiation_id.to_string(),
            reason: "negotiation_id has already reached an accepted bilateral deal and cannot emit additional moves (RT-04)".to_string(),
        });
    }
    let mut neg_session = mcp_session
        .negotiation_sessions
        .get_at(&sess_key, now_unix)
        .cloned()
        .unwrap_or_else(|| {
            let mut s = NegotiationSession::new(
                negotiation_id,
                agent_principal.as_str(),
                profile.proposal_ttl_secs,
            );
            s.pinned_currency = Some(profile.governance_policy.currency_spec);
            s.pinned_sku.clone_from(&batna.pinned_sku);
            s
        });
    if let Some(ref req_sku) = batna.pinned_sku {
        match neg_session.pinned_sku.as_deref() {
            Some(existing) if existing != req_sku => {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: format!(
                        "session SKU swap blocked (RT-07): '{req_sku}' != '{existing}'"
                    ),
                });
            }
            None => neg_session.pinned_sku = Some(req_sku.clone()),
            Some(_) => {}
        }
    }

    let cp_proposal = if let Some(cp_val) = args.get("counterparty_proposal") {
        Some(verify_and_record_counterparty_proposal(
            cp_val,
            negotiation_id,
            batna.role,
            now_unix,
            mcp_session,
            &mut neg_session,
        )?)
    } else if let Some(raw_rationale) = args.get("counterparty_rationale").and_then(Value::as_str) {
        mcp_session.owasp_monitor.require_calibration_healthy()?;
        let decision_cfg = webmcp_gate::gemini_decision::GeminiDecisionsConfig::from_env();
        let classifier =
            webmcp_gate::gemini_decision::resolve_runtime_semantic_classifier(&decision_cfg)?;
        let _ = webmcp_gate::negotiation::sanitize_inbound_counterparty_rationale_with_classifier(
            "counterparty.rationale",
            raw_rationale,
            classifier.as_ref(),
        )?;
        neg_session.last_counterparty_proposal.clone()
    } else {
        neg_session.last_counterparty_proposal.clone()
    };

    let view = arbiter.build_redacted_advisor_view(&neg_session, cp_proposal.as_ref(), now_unix)?;
    mcp_session
        .negotiation_sessions
        .insert(sess_key, neg_session, now_unix);
    serde_json::to_value(&view).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
}

pub(super) fn handle_negotiate_validate_move(
    args: &Value,
    policy: &WebMcpGatePolicy,
    mcp_session: &mut McpSessionState,
) -> Result<Value, WebMcpGateError> {
    reject_purged_override_keys(
        args,
        PURGED_MCP_NEGOTIATION_OVERRIDE_KEYS,
        "webmcp_negotiate_validate_move",
    )?;
    let _ = validate_optional_mcp_caller(args, policy)?;

    let negotiation_id = args
        .get("negotiation_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            WebMcpGateError::InvalidJson("missing required 'negotiation_id'".to_string())
        })?;
    let agent_raw = args
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("negotiator-agent");
    let agent_principal = PrincipalId::parse(agent_raw)?;
    let now_unix = current_server_now_unix(mcp_session)?;

    let advisor_move: GeminiAdvisorMove =
        serde_json::from_value(args.get("advisor_move").cloned().ok_or_else(|| {
            WebMcpGateError::InvalidJson("missing required 'advisor_move'".to_string())
        })?)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid advisor_move: {e}")))?;

    let profile = resolve_sealed_profile(args, mcp_session)?.clone();
    let mut batna = profile.batna.clone();
    if let Some(req_sku) = args
        .get("sku")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(ref sealed_sku) = batna.pinned_sku
            && sealed_sku != req_sku
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "requested sku '{req_sku}' conflicts with profile pinned_sku '{sealed_sku}' (RT-07)"
                ),
            });
        }
        batna.pinned_sku = Some(req_sku.to_string());
    }

    let policy_digest = profile.governance_policy.compute_policy_jcs_blake3()?;
    let arbiter = NegotiationArbiter::new(
        batna.clone(),
        profile.governance_policy.clone(),
        profile.utility_model,
        profile.anchor_low_minor,
        profile.anchor_high_minor,
    )?;

    let sess_key = format!(
        "{}:{}:{negotiation_id}",
        profile.profile_id,
        agent_principal.as_str()
    );
    if mcp_session
        .spent_deals
        .is_negotiation_spent_at(negotiation_id, now_unix)
    {
        return Err(WebMcpGateError::IdempotencyConflict {
            idempotency_key: negotiation_id.to_string(),
            reason: "negotiation_id has already reached an accepted bilateral deal and cannot emit additional moves (RT-04)".to_string(),
        });
    }
    let mut neg_session = mcp_session
        .negotiation_sessions
        .get_at(&sess_key, now_unix)
        .cloned()
        .unwrap_or_else(|| {
            let mut s = NegotiationSession::new(
                negotiation_id,
                agent_principal.as_str(),
                profile.proposal_ttl_secs,
            );
            s.pinned_currency = Some(profile.governance_policy.currency_spec);
            s.pinned_sku.clone_from(&batna.pinned_sku);
            s
        });
    if let Some(ref req_sku) = batna.pinned_sku {
        match neg_session.pinned_sku.as_deref() {
            Some(existing) if existing != req_sku => {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: format!(
                        "session SKU swap blocked (RT-07): '{req_sku}' != '{existing}'"
                    ),
                });
            }
            None => neg_session.pinned_sku = Some(req_sku.clone()),
            Some(_) => {}
        }
    }

    if let Some(cp_val) = args.get("counterparty_proposal") {
        let _ = verify_and_record_counterparty_proposal(
            cp_val,
            negotiation_id,
            batna.role,
            now_unix,
            mcp_session,
            &mut neg_session,
        )?;
    }

    let signer = mcp_session
        .custody
        .derive_scoped_identity("webmcp-gate.mcp.negotiator.v0.4", &agent_principal)?;
    let decision_cfg = GeminiDecisionsConfig::from_env();
    let runtime_classifier = resolve_runtime_semantic_classifier(&decision_cfg)?;
    let decision = match arbiter.validate_and_sign_advisor_move_stateful(
        &mut neg_session,
        &advisor_move,
        &signer,
        now_unix,
        Some(runtime_classifier.as_ref()),
    ) {
        Ok(dec) => dec,
        Err(err) => {
            // RT-26 & SOTA-08: Persist incremented `round_retry_count` / `WalkedAway` lockout BEFORE propagating `Err`!
            mcp_session
                .negotiation_sessions
                .insert(sess_key, neg_session, now_unix);
            return Err(err);
        }
    };
    if let NegotiationDecision::SignedProposal(ref signed_prop) = decision {
        let prop_hash = neg_session.record_proposal(signed_prop, true)?;
        if signed_prop.action == webmcp_gate::negotiation::NegotiationAction::Accept {
            mcp_session
                .spent_deals
                .record_spent(negotiation_id, &prop_hash, now_unix)?;
        }
    }
    mcp_session
        .negotiation_sessions
        .insert(sess_key, neg_session, now_unix);

    let decision_val =
        serde_json::to_value(&decision).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

    Ok(json!({
        "decision": decision_val,
        "governancePolicyDigest": policy_digest,
    }))
}
