use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use webmcp_gate::attestation::{JwsArtifactTyp, base64url_encode};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::reputation::{ReputationAttestation, ReputationRole};
use webmcp_gate::sales::{SalesPaymentRail, SalesSettlementReceipt};
use webmcp_gate::types::{CanonicalHex64, PrincipalId};
use webmcp_gate::yaml_safe::GovernanceYamlRules;

use super::PURGED_MCP_REPUTATION_OVERRIDE_KEYS;
use super::mcp_gates::{reject_purged_override_keys, validate_optional_mcp_caller};
use super::session::McpSessionState;

pub(super) fn parse_payment_rail(raw: Option<&str>) -> Result<SalesPaymentRail, WebMcpGateError> {
    match raw
        .unwrap_or("invoice_net_terms")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "card_network_ap2" | "card_tokenized" => Ok(SalesPaymentRail::CardNetworkAp2),
        "ach_wire_b2b" => Ok(SalesPaymentRail::AchWireB2b),
        "usdc_x402" | "x402_usdc" => Ok(SalesPaymentRail::UsdcX402),
        "invoice_net_terms" => Ok(SalesPaymentRail::InvoiceNetTerms),
        other => Err(WebMcpGateError::InvalidJson(format!(
            "invalid requested_rail '{other}'"
        ))),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SubmittedVerifiedReputationBundle {
    #[serde(alias = "settlement_receipt")]
    settlement_receipt: SalesSettlementReceipt,
    attestation: ReputationAttestation,
}

pub(super) fn verify_gate_settlement_receipt_strict(
    receipt: &SalesSettlementReceipt,
    trusted_gate_vks: &BTreeMap<String, [u8; 32]>,
) -> Result<(), WebMcpGateError> {
    let gate_vk = trusted_gate_vks
        .get(&receipt.audit_receipt.signer_kid)
        .ok_or_else(|| {
            WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt audit_receipt signer_kid '{}' is not a trusted gate key (RT-03, RT-05)",
                receipt.audit_receipt.signer_kid
            ))
        })?;
    let _ = receipt
        .audit_receipt
        .verify_with_typ(gate_vk, JwsArtifactTyp::WebMcpAuditReceipt)?;
    if !receipt.audit_receipt.admitted
        || receipt.audit_receipt.operation != "invoke_gated_sales_tool"
    {
        return Err(WebMcpGateError::UnverifiedReceiptRejected(
            "SalesSettlementReceipt audit_receipt must have admitted=true and operation='invoke_gated_sales_tool'".to_string(),
        ));
    }
    let checkout_bytes = CanonicalHex64::parse(&receipt.checkout_hash_sha256)?.to_bytes();
    let expected_tx_id = base64url_encode(&checkout_bytes);
    if receipt.transaction_id != expected_tx_id {
        return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
            "SalesSettlementReceipt transaction_id '{}' != base64url(checkout_hash_sha256) '{}'",
            receipt.transaction_id, expected_tx_id
        )));
    }
    let canonical_payload = receipt.canonical_audit_payload();
    let _ = receipt
        .audit_receipt
        .verify_against_json_payload(&canonical_payload, gate_vk)?;
    Ok(())
}

pub(super) fn handle_reputation_evaluate(
    args: &Value,
    policy: &WebMcpGatePolicy,
    mcp_session: &mut McpSessionState,
) -> Result<Value, WebMcpGateError> {
    reject_purged_override_keys(
        args,
        PURGED_MCP_REPUTATION_OVERRIDE_KEYS,
        "webmcp_reputation_evaluate",
    )?;
    let _ = validate_optional_mcp_caller(args, policy)?;

    let agent_raw = args
        .get("agent_id")
        .and_then(Value::as_str)
        .ok_or_else(|| WebMcpGateError::InvalidJson("missing required 'agent_id'".to_string()))?;
    let agent_principal = PrincipalId::parse(agent_raw)?;
    let agent_id = agent_principal.as_str();

    let role_str = args
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| WebMcpGateError::InvalidJson("missing required 'role'".to_string()))?;
    let role = match role_str.trim().to_ascii_lowercase().as_str() {
        "buyer" => ReputationRole::Buyer,
        "seller" => ReputationRole::Seller,
        other => {
            return Err(WebMcpGateError::InvalidJson(format!(
                "invalid role '{other}' (expected 'buyer' or 'seller')"
            )));
        }
    };
    let proposed_hnp = args
        .get("proposed_hnp")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let requested_rail = parse_payment_rail(args.get("requested_rail").and_then(Value::as_str))?;

    if mcp_session
        .reputation_ledger
        .get_binding(agent_id)
        .is_none()
    {
        return Err(WebMcpGateError::ReputationIntegrityViolation {
            reason: format!(
                "subject agent '{agent_id}' is not registered in the server KYA ReputationLedger (RT-03)"
            ),
        });
    }

    if let Some(att_arr) = args.get("verified_attestations").and_then(Value::as_array) {
        for (idx, item) in att_arr.iter().enumerate() {
            let bundle: SubmittedVerifiedReputationBundle = serde_json::from_value(item.clone())
                .map_err(|e| {
                    WebMcpGateError::UnverifiedReceiptRejected(format!(
                        "verified_attestations[{idx}] must contain signed {{ settlement_receipt, attestation }} (never unsigned raw ratings, RT-03): {e}"
                    ))
                })?;

            verify_gate_settlement_receipt_strict(
                &bundle.settlement_receipt,
                &mcp_session.trusted_gate_verifying_keys,
            )?;

            let attestor_binding = mcp_session
                .reputation_ledger
                .get_binding(&bundle.attestation.attestor_agent_id)
                .ok_or_else(|| WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "attestor '{}' is not registered in server KYA ReputationLedger (RT-03)",
                        bundle.attestation.attestor_agent_id
                    ),
                })?;
            let attestor_vk =
                CanonicalHex64::parse(&attestor_binding.verifying_key_hex)?.to_bytes();

            mcp_session
                .reputation_ledger
                .record_receipt_backed_attestation(
                    bundle.attestation,
                    &bundle.settlement_receipt,
                    &attestor_vk,
                )?;
        }
    }

    let breakdown = mcp_session
        .reputation_ledger
        .compute_score_breakdown(agent_id);
    let policy_decision = match role {
        ReputationRole::Seller => {
            serde_json::to_value(mcp_session.reputation_policy.evaluate_seller_for_buyer(
                agent_id,
                proposed_hnp,
                &mcp_session.reputation_ledger,
            )?)
        }
        ReputationRole::Buyer => {
            serde_json::to_value(mcp_session.reputation_policy.evaluate_buyer_for_seller(
                agent_id,
                requested_rail,
                &mcp_session.reputation_ledger,
            )?)
        }
    }
    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

    let default_base_discount = GovernanceYamlRules::default().max_autonomous_discount_bps;
    let effective_max_discount_bps = mcp_session
        .reputation_policy
        .effective_max_autonomous_discount_bps(
            agent_id,
            default_base_discount,
            &mcp_session.reputation_ledger,
        );

    Ok(json!({
        "agentId": agent_id,
        "role": role,
        "breakdown": breakdown,
        "policyDecision": policy_decision,
        "effectiveMaxAutonomousDiscountBps": effective_max_discount_bps,
    }))
}
