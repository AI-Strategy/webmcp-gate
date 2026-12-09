use std::collections::BTreeSet;
use std::ffi::OsStr;

use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::types::CanonicalCallerId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HostAuthenticatedPrincipal {
    pub(super) raw: String,
    pub(super) canonical: CanonicalCallerId,
}

impl HostAuthenticatedPrincipal {
    pub(super) fn parse(raw_str: &str) -> Result<Self, WebMcpGateError> {
        let canonical = CanonicalCallerId::parse(raw_str)?;
        Ok(Self {
            raw: raw_str.to_string(),
            canonical,
        })
    }
}

pub(super) fn parse_authenticated_caller_env_os(
    os_val: &OsStr,
) -> Result<Option<HostAuthenticatedPrincipal>, WebMcpGateError> {
    let raw = os_val
        .to_str()
        .ok_or_else(|| WebMcpGateError::CanonicalIdentifierInvalid {
            kind: "WEBMCP_GATE_AUTHENTICATED_CALLER".to_string(),
            reason: "WEBMCP_GATE_AUTHENTICATED_CALLER contains non-UTF-8 bytes (SOTA-07)"
                .to_string(),
        })?;
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(HostAuthenticatedPrincipal::parse(raw)?))
}

pub(super) fn parse_forbidden_callers_env_os(
    os_val: &OsStr,
) -> Result<BTreeSet<String>, WebMcpGateError> {
    let raw = os_val
        .to_str()
        .ok_or_else(|| WebMcpGateError::CanonicalIdentifierInvalid {
            kind: "WEBMCP_GATE_FORBIDDEN_CALLERS".to_string(),
            reason: "WEBMCP_GATE_FORBIDDEN_CALLERS contains non-UTF-8 bytes (RT-34)".to_string(),
        })?;
    if raw.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut set = BTreeSet::new();
    for segment in raw.split(',') {
        let token = segment.trim();
        if token.is_empty() {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "WEBMCP_GATE_FORBIDDEN_CALLERS".to_string(),
                reason:
                    "empty or whitespace-only caller token in WEBMCP_GATE_FORBIDDEN_CALLERS (RT-34)"
                        .to_string(),
            });
        }
        let canon = CanonicalCallerId::parse(token)?;
        set.insert(canon.into_inner());
    }
    Ok(set)
}

pub(super) fn load_policy_from_env() -> Result<WebMcpGatePolicy, WebMcpGateError> {
    let mut policy = WebMcpGatePolicy::default();
    if let Ok(ep) = std::env::var("WEBMCP_GATE_CDP_URL")
        && !ep.trim().is_empty()
    {
        policy.cdp_endpoint_url = ep;
    }
    if let Ok(domains) = std::env::var("WEBMCP_GATE_ALLOWED_DOMAINS") {
        let set: BTreeSet<String> = domains
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        policy.allowed_https_domains = set;
    }
    if let Some(os_forbidden) = std::env::var_os("WEBMCP_GATE_FORBIDDEN_CALLERS") {
        policy.forbidden_callers = parse_forbidden_callers_env_os(&os_forbidden)?;
    }
    if let Ok(val) = std::env::var("WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING")
        && matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    {
        policy.allow_loopback_http_testing = true;
    }
    if let Ok(val) = std::env::var("WEBMCP_GATE_ENABLE_AP2_GATED_SALES")
        && matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    {
        policy.enable_ap2_gated_sales = true;
    }
    Ok(policy)
}
