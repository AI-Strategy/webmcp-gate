use serde_json::Value;

use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::types::CanonicalCallerId;

use super::mcp_schemas::mcp_tool_allowed_keys_registry;
use super::session::McpSessionState;
use super::{
    PURGED_MCP_NEGOTIATION_OVERRIDE_KEYS, PURGED_MCP_REPIN_OVERRIDE_KEYS,
    PURGED_MCP_REPUTATION_OVERRIDE_KEYS,
};

pub(super) fn reject_purged_override_keys(
    args: &Value,
    forbidden_keys: &[&str],
    context_label: &str,
) -> Result<(), WebMcpGateError> {
    if let Some(obj) = args.as_object() {
        for &key in forbidden_keys {
            if obj.contains_key(key) {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: format!(
                        "RT-03 violation in {context_label}: '{key}' is server-sealed and forbidden in MCP tool arguments"
                    ),
                });
            }
        }
    }
    Ok(())
}

pub(super) fn validate_optional_mcp_caller(
    args: &Value,
    policy: &WebMcpGatePolicy,
) -> Result<Option<String>, WebMcpGateError> {
    if let Some(raw_caller) = args.get("caller_id")
        && !raw_caller.is_null()
    {
        let Some(caller_str) = raw_caller.as_str() else {
            return Err(WebMcpGateError::InvalidJson(
                "'caller_id' must be a string".to_string(),
            ));
        };
        let canon = policy.validate_and_canonicalize_caller(caller_str)?;
        return Ok(Some(canon.into_inner()));
    }
    Ok(None)
}

/// Single top-level caller authorization choke-point enforced across **all 15 MCP tools** (`RT-34`, `SOTA-07`):
/// 1. Validates every entry in `policy.forbidden_callers` fail-closed via [`CanonicalCallerId::parse`].
/// 2. Validates `args["caller_id"]` (and `args["agent_id"]` when present) via [`CanonicalCallerId::parse`].
/// 3. When `session.authenticated_caller` (`WEBMCP_GATE_AUTHENTICATED_CALLER`) is active, binds the
///    session principal across all tools, rejects forbidden host principals, and rejects any
///    mismatched `caller_id` impersonation attempt fail-closed.
/// 4. When `policy.forbidden_callers` is non-empty (and no host-attested principal is bound),
///    requires an explicit valid non-forbidden `caller_id` across every tool.
pub(super) fn enforce_universal_mcp_caller_gate(
    tool_name: &str,
    args: &Value,
    policy: &WebMcpGatePolicy,
    session: &McpSessionState,
) -> Result<Option<String>, WebMcpGateError> {
    if !args.is_object() && !args.is_null() {
        return Err(WebMcpGateError::InvalidJson(
            "MCP tool 'arguments' must be a JSON object".to_string(),
        ));
    }

    let forbidden_set = policy.try_canonical_forbidden_callers()?;

    let supplied = match args.get("caller_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw_caller)) => {
            Some((raw_caller.as_str(), CanonicalCallerId::parse(raw_caller)?))
        }
        Some(_) => {
            return Err(WebMcpGateError::InvalidJson(
                "'caller_id' must be a string".to_string(),
            ));
        }
    };

    let supplied_agent = if let Some(raw_agent_val) = args.get("agent_id")
        && !raw_agent_val.is_null()
    {
        let Some(raw_agent) = raw_agent_val.as_str() else {
            return Err(WebMcpGateError::InvalidJson(
                "'agent_id' must be a string".to_string(),
            ));
        };
        let agent_canon = CanonicalCallerId::parse(raw_agent)?;
        if forbidden_set.contains(&agent_canon) {
            return Err(WebMcpGateError::ForbiddenCaller {
                caller_id: raw_agent.to_string(),
            });
        }
        Some((raw_agent, agent_canon))
    } else {
        None
    };

    if let Some(ref host_principal) = session.authenticated_caller {
        if forbidden_set.contains(&host_principal.canonical) {
            return Err(WebMcpGateError::ForbiddenCaller {
                caller_id: host_principal.raw.clone(),
            });
        }
        if let Some((raw_supplied, ref supplied_canon)) = supplied
            && supplied_canon != &host_principal.canonical
        {
            return Err(WebMcpGateError::ForbiddenCaller {
                caller_id: format!(
                    "{raw_supplied} (mismatched host-attested WEBMCP_GATE_AUTHENTICATED_CALLER '{}')",
                    host_principal.raw
                ),
            });
        }
        // On negotiation tools, `agent_id` identifies the acting negotiator (keying retry lockouts
        // and scoped Ed25519 derivation); bind it strictly to `WEBMCP_GATE_AUTHENTICATED_CALLER`
        // so an authenticated caller cannot rotate `agent_id` to evade lockouts or spoof keys.
        if matches!(
            tool_name,
            "webmcp_negotiate_brief" | "webmcp_negotiate_validate_move"
        ) && let Some((raw_agent, ref agent_canon)) = supplied_agent
            && agent_canon != &host_principal.canonical
        {
            return Err(WebMcpGateError::ForbiddenCaller {
                caller_id: format!(
                    "{raw_agent} (negotiation agent_id mismatched host-attested WEBMCP_GATE_AUTHENTICATED_CALLER '{}')",
                    host_principal.raw
                ),
            });
        }
        return Ok(Some(host_principal.raw.clone()));
    }

    if let Some((raw_supplied, supplied_canon)) = supplied {
        if forbidden_set.contains(&supplied_canon) {
            return Err(WebMcpGateError::ForbiddenCaller {
                caller_id: raw_supplied.to_string(),
            });
        }
        return Ok(Some(raw_supplied.to_string()));
    }

    if !forbidden_set.is_empty() {
        return Err(WebMcpGateError::ForbiddenCaller {
            caller_id: "<missing_caller_id>".to_string(),
        });
    }

    Ok(None)
}

pub(super) fn enforce_universal_mcp_additional_properties(
    tool_name: &str,
    args: &Value,
) -> Result<(), WebMcpGateError> {
    match tool_name {
        "webmcp_negotiate_brief" | "webmcp_negotiate_validate_move" => {
            reject_purged_override_keys(args, PURGED_MCP_NEGOTIATION_OVERRIDE_KEYS, tool_name)?;
        }
        "webmcp_reputation_evaluate" => {
            reject_purged_override_keys(args, PURGED_MCP_REPUTATION_OVERRIDE_KEYS, tool_name)?;
        }
        "webmcp_repin_origin" => {
            reject_purged_override_keys(args, PURGED_MCP_REPIN_OVERRIDE_KEYS, tool_name)?;
        }
        _ => {}
    }

    let Some(allowed_keys) = mcp_tool_allowed_keys_registry().get(tool_name) else {
        return Err(WebMcpGateError::InvalidJson(format!(
            "unknown MCP tool '{tool_name}'"
        )));
    };
    if let Some(obj) = args.as_object() {
        for key in obj.keys() {
            if !allowed_keys.contains(key) {
                return Err(WebMcpGateError::InvalidJson(format!(
                    "unknown argument key '{key}' rejected on '{tool_name}' (additionalProperties: false)"
                )));
            }
        }
    } else if !args.is_null() {
        return Err(WebMcpGateError::InvalidJson(format!(
            "arguments for '{tool_name}' must be a JSON object"
        )));
    }
    Ok(())
}
