use std::collections::BTreeMap;

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::attestation::{
    Ed25519Identity, JwsArtifactTyp, JwsHeader, split_jws_three_parts,
    verify_detached_jws_with_typ_and_kid,
};
use crate::error::WebMcpGateError;
use crate::sales::reject_confused_deputy_metadata;
use crate::types::CanonicalOrigin;
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};

use super::*;

/// Transport protocol binding advertised inside an [`AgentInterface`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolBinding {
    JsonRpc,
    HttpJson,
    Grpc,
}

impl Serialize for ProtocolBinding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Self::JsonRpc => "JSONRPC",
            Self::HttpJson => "HTTP+JSON",
            Self::Grpc => "GRPC",
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for ProtocolBinding {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        match raw.trim().to_ascii_uppercase().as_str() {
            "JSONRPC" | "JSON-RPC" | "JSON_RPC" => Ok(Self::JsonRpc),
            "HTTP+JSON" | "HTTP_JSON" | "HTTPJSON" | "REST" => Ok(Self::HttpJson),
            "GRPC" => Ok(Self::Grpc),
            other => Err(D::Error::custom(format!(
                "unsupported A2A protocolBinding '{other}' (expected JSONRPC, HTTP+JSON, or GRPC)"
            ))),
        }
    }
}

/// Organization metadata for the entity operating an A2A agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentProvider {
    pub organization: String,
    pub url: String,
}

/// Normative Google A2A v1.0 transport interface entry (`supportedInterfaces`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentInterface {
    pub url: String,
    #[serde(alias = "protocol_binding")]
    pub protocol_binding: ProtocolBinding,
    #[serde(alias = "protocol_version")]
    pub protocol_version: String,
}

/// Protocol extension declaration inside [`AgentCapabilities::extensions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentExtension {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// Capabilities and protocol extensions declared by an [`AgentCard`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentCapabilities {
    #[serde(default)]
    pub streaming: bool,
    #[serde(default, alias = "push_notifications")]
    pub push_notifications: bool,
    #[serde(default, alias = "state_transition_history")]
    pub state_transition_history: bool,
    #[serde(default, alias = "extended_agent_card")]
    pub extended_agent_card: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<AgentExtension>,
}

/// OpenAPI / Google A2A v1.0 security scheme definitions (`securitySchemes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SecurityScheme {
    ApiKey {
        #[serde(rename = "in")]
        location: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    Http {
        scheme: String,
        #[serde(
            default,
            rename = "bearerFormat",
            alias = "bearer_format",
            skip_serializing_if = "Option::is_none"
        )]
        bearer_format: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    Oauth2 {
        flows: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    OpenIdConnect {
        #[serde(rename = "openIdConnectUrl", alias = "open_id_connect_url")]
        open_id_connect_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    #[serde(rename = "mutualTLS", alias = "mutualTls", alias = "mutual_tls")]
    MutualTls {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
}

/// Discoverable skill entry inside [`AgentCard::skills`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentSkill {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
    #[serde(default, alias = "input_modes", skip_serializing_if = "Vec::is_empty")]
    pub input_modes: Vec<String>,
    #[serde(default, alias = "output_modes", skip_serializing_if = "Vec::is_empty")]
    pub output_modes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security: Vec<BTreeMap<String, Vec<String>>>,
}

/// Cryptographic Ed25519 detached-JWS signature entry attached to an [`AgentCard`] (`SOTA-09`).
///
/// Bound to `typ = "a2a-agent-card+jws"` ([`JwsArtifactTyp::A2aAgentCard`]) over the unsigned
/// RFC 8785 JCS projection of [`AgentCard`] (`signatures` omitted / empty), preventing MITM skill
/// downgrade, endpoint hijacking, or cross-protocol JWS replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentCardSignature {
    #[serde(alias = "signer_kid")]
    pub signer_kid: String,
    #[serde(alias = "detached_jws")]
    pub detached_jws: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<BTreeMap<String, Value>>,
}

/// Normative Google A2A Protocol v1.0 `AgentCard` (`/.well-known/agent-card.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentCard {
    pub name: String,
    pub description: String,
    pub version: String,
    #[serde(
        default,
        alias = "documentation_url",
        skip_serializing_if = "Option::is_none"
    )]
    pub documentation_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<AgentProvider>,
    #[serde(
        default,
        alias = "supported_interfaces",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub supported_interfaces: Vec<AgentInterface>,
    /// Optional legacy v0.3 top-level `url` fallback used only when ingesting older agent cards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub capabilities: AgentCapabilities,
    #[serde(
        default,
        alias = "security_schemes",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub security_schemes: BTreeMap<String, SecurityScheme>,
    #[serde(
        default,
        alias = "security_requirements",
        alias = "security",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub security_requirements: Vec<BTreeMap<String, Vec<String>>>,
    #[serde(default, alias = "default_input_modes")]
    pub default_input_modes: Vec<String>,
    #[serde(default, alias = "default_output_modes")]
    pub default_output_modes: Vec<String>,
    #[serde(default)]
    pub skills: Vec<AgentSkill>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<AgentCardSignature>,
}

impl AgentCard {
    /// Returns v1.0 `supported_interfaces`, falling back to synthesizing a `JSONRPC` v1.0
    /// interface from legacy v0.3 `url` when `supported_interfaces` is empty.
    #[must_use]
    pub fn effective_interfaces(&self) -> Vec<AgentInterface> {
        if !self.supported_interfaces.is_empty() {
            return self.supported_interfaces.clone();
        }
        if let Some(legacy_url) = &self.url
            && !legacy_url.is_empty()
        {
            return vec![AgentInterface {
                url: legacy_url.clone(),
                protocol_binding: ProtocolBinding::JsonRpc,
                protocol_version: A2A_PROTOCOL_VERSION_V1.to_string(),
            }];
        }
        Vec::new()
    }

    /// Validates that the card satisfies mandatory Google A2A v1.0 structural invariants
    /// and strict external HTTPS URL hygiene (`RT-38`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.name.trim().is_empty() || self.name.chars().any(is_any_control_char) {
            return Err(WebMcpGateError::A2aProtocolError(
                "AgentCard 'name' must be non-empty without control characters".to_string(),
            ));
        }
        if self.version.trim().is_empty() || self.version.chars().any(is_any_control_char) {
            return Err(WebMcpGateError::A2aProtocolError(
                "AgentCard 'version' must be non-empty without control characters".to_string(),
            ));
        }
        if let Some(legacy_url) = &self.url {
            validate_external_https_url(legacy_url)?;
        }
        let interfaces = self.effective_interfaces();
        if interfaces.is_empty() {
            return Err(WebMcpGateError::A2aProtocolError(
                "AgentCard must declare at least one supportedInterfaces entry (or legacy url)"
                    .to_string(),
            ));
        }
        for iface in &interfaces {
            if iface.url.trim().is_empty() {
                return Err(WebMcpGateError::A2aProtocolError(
                    "AgentInterface 'url' must not be empty".to_string(),
                ));
            }
            if iface.protocol_version.is_empty()
                || iface.protocol_version != iface.protocol_version.trim()
                || iface
                    .protocol_version
                    .chars()
                    .any(|c| is_any_control_char(c) || c.is_ascii_whitespace())
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "AgentInterface 'protocolVersion' must be non-empty without whitespace or control characters"
                        .to_string(),
                ));
            }
            validate_external_https_url(&iface.url)?;
        }
        if let Some(doc_url) = &self.documentation_url {
            validate_external_https_url(doc_url)?;
        }
        if let Some(provider) = &self.provider {
            if provider.organization.trim().is_empty()
                || provider.organization.chars().any(is_any_control_char)
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "AgentProvider 'organization' must be non-empty without control characters"
                        .to_string(),
                ));
            }
            validate_external_https_url(&provider.url)?;
        }
        for ext in &self.capabilities.extensions {
            if ext.uri.is_empty()
                || ext.uri != ext.uri.trim()
                || !ext.uri.is_ascii()
                || has_invisible_bidi_or_control(&ext.uri)
                || ext
                    .uri
                    .chars()
                    .any(|c| is_any_control_char(c) || c.is_ascii_whitespace())
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "AgentExtension 'uri' must be non-empty trimmed ASCII without whitespace or control characters"
                        .to_string(),
                ));
            }
            if let Some(ref params) = ext.params {
                reject_confused_deputy_metadata(params)?;
            }
        }
        for scheme in self.security_schemes.values() {
            match scheme {
                SecurityScheme::OpenIdConnect {
                    open_id_connect_url,
                    ..
                } => {
                    validate_external_https_url(open_id_connect_url)?;
                }
                SecurityScheme::Oauth2 { flows, .. } => {
                    if let Some(flows_obj) = flows.as_object() {
                        for flow_val in flows_obj.values() {
                            if let Some(flow_map) = flow_val.as_object() {
                                for url_key in [
                                    "authorizationUrl",
                                    "authorization_url",
                                    "tokenUrl",
                                    "token_url",
                                    "refreshUrl",
                                    "refresh_url",
                                ] {
                                    if let Some(u) = flow_map.get(url_key).and_then(Value::as_str) {
                                        validate_external_https_url(u)?;
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if self.default_input_modes.is_empty() || self.default_output_modes.is_empty() {
            return Err(WebMcpGateError::A2aProtocolError(
                "AgentCard must declare non-empty defaultInputModes and defaultOutputModes"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Returns a canonical unsigned copy of this [`AgentCard`] (`signatures` cleared) for
    /// RFC 8785 JCS detached-JWS signing and verification (`SOTA-09`).
    #[must_use]
    pub fn unsigned_projection(&self) -> Self {
        let mut copy = self.clone();
        copy.signatures.clear();
        copy
    }

    /// Signs this [`AgentCard`] with `signer` using domain-separated
    /// [`JwsArtifactTyp::A2aAgentCard`] (`"a2a-agent-card+jws"`) and attaches the resulting
    /// [`AgentCardSignature`] (`SOTA-09`).
    pub fn sign_with(
        &mut self,
        signer: &Ed25519Identity,
    ) -> Result<AgentCardSignature, WebMcpGateError> {
        sign_agent_card(self, signer)
    }

    /// Verifies that this [`AgentCard`] passes structural validation and carries a valid
    /// [`JwsArtifactTyp::A2aAgentCard`] detached-JWS signature by `expected_vk_bytes` (`SOTA-09`).
    pub fn verify_signature(
        &self,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<JwsHeader, WebMcpGateError> {
        verify_agent_card_signature(self, expected_vk_bytes)
    }
}

/// Signs a Google A2A v1.0 [`AgentCard`] over its RFC 8785 JCS unsigned projection using
/// [`JwsArtifactTyp::A2aAgentCard`] (`typ = "a2a-agent-card+jws"`) (`SOTA-09`).
pub fn sign_agent_card(
    card: &mut AgentCard,
    signer: &Ed25519Identity,
) -> Result<AgentCardSignature, WebMcpGateError> {
    card.validate()?;
    let unsigned = card.unsigned_projection();
    let detached_jws = signer.sign_detached_jws_typed(&unsigned, JwsArtifactTyp::A2aAgentCard)?;
    let (protected_b64, middle, sig_b64) = split_jws_three_parts(&detached_jws)
        .map_err(|e| WebMcpGateError::A2aProtocolError(e.to_string()))?;
    if !middle.is_empty() {
        return Err(WebMcpGateError::A2aProtocolError(
            "expected RFC 7515 Appendix F detached JWS ('<protected>..<signature>')".to_string(),
        ));
    }
    let entry = AgentCardSignature {
        signer_kid: signer.kid().to_string(),
        detached_jws: detached_jws.clone(),
        protected: Some(protected_b64.to_string()),
        signature: Some(sig_b64.to_string()),
        header: None,
    };
    card.signatures.retain(|s| s.signer_kid != entry.signer_kid);
    card.signatures.push(entry.clone());
    Ok(entry)
}

/// Verifies an [`AgentCard`]'s structural validity and detached-JWS [`AgentCardSignature`] against
/// `expected_vk_bytes` under strict [`JwsArtifactTyp::A2aAgentCard`] domain separation (`SOTA-09`).
pub fn verify_agent_card_signature(
    card: &AgentCard,
    expected_vk_bytes: &[u8; 32],
) -> Result<JwsHeader, WebMcpGateError> {
    card.validate()?;
    if card.signatures.is_empty() {
        return Err(WebMcpGateError::A2aProtocolError(
            "AgentCard has no attached AgentCardSignature entries (SOTA-09)".to_string(),
        ));
    }
    let unsigned = card.unsigned_projection();
    let mut last_err: Option<WebMcpGateError> = None;
    for sig_entry in &card.signatures {
        if sig_entry.signer_kid.trim().is_empty() {
            return Err(WebMcpGateError::A2aProtocolError(
                "AgentCardSignature signer_kid must not be empty".to_string(),
            ));
        }
        let candidate_jws = match (&sig_entry.protected, &sig_entry.signature) {
            (Some(p), Some(s)) => {
                let reconstructed = format!("{p}..{s}");
                if !sig_entry.detached_jws.is_empty() && sig_entry.detached_jws != reconstructed {
                    return Err(WebMcpGateError::A2aProtocolError(
                        "AgentCardSignature 'protected'/'signature' fields conflict with 'detachedJws'"
                            .to_string(),
                    ));
                }
                reconstructed
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(WebMcpGateError::A2aProtocolError(
                    "AgentCardSignature must provide both 'protected' and 'signature' when split fields are used"
                        .to_string(),
                ));
            }
            (None, None) => sig_entry.detached_jws.clone(),
        };

        match verify_detached_jws_with_typ_and_kid(
            &candidate_jws,
            &unsigned,
            expected_vk_bytes,
            JwsArtifactTyp::A2aAgentCard,
            &sig_entry.signer_kid,
        ) {
            Ok(hdr) => return Ok(hdr),
            Err(e) => {
                last_err = Some(WebMcpGateError::A2aProtocolError(format!(
                    "AgentCardSignature verification failed: {e}"
                )));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        WebMcpGateError::A2aProtocolError("AgentCardSignature verification failed".to_string())
    }))
}

/// Validates that `url` is a strict external `https://` URL free of control/backslash characters,
/// userinfo (`@`), single-label internal hostnames, integer/octal/hex IPv4 encodings, IPv6-mapped
/// IPv4 (`::ffff:...`), loopback, private, link-local/cloud-metadata, CGNAT, unspecified, and
/// multicast literals (`RT-38`).
pub fn validate_external_https_url(url: &str) -> Result<(), WebMcpGateError> {
    if url.is_empty() || url != url.trim() || !url.is_ascii() || url.len() > 2_048 {
        return Err(WebMcpGateError::A2aProtocolError(
            "A2A external URL must be 1..=2048 trimmed ASCII characters".to_string(),
        ));
    }
    if url.contains('\\')
        || has_invisible_bidi_or_control(url)
        || url
            .chars()
            .any(|c| is_any_control_char(c) || c.is_ascii_whitespace())
    {
        return Err(WebMcpGateError::A2aProtocolError(
            "A2A external URL contains whitespace, backslash, or control characters".to_string(),
        ));
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(WebMcpGateError::A2aProtocolError(format!(
            "A2A external URL '{url}' must start with 'https://'"
        )));
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(WebMcpGateError::A2aProtocolError(format!(
            "A2A external URL '{url}' must use 'https://' scheme"
        )));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(WebMcpGateError::A2aProtocolError(format!(
            "A2A external URL '{url}' contains invalid authority or userinfo"
        )));
    }
    let origin_candidate = format!("https://{authority}");
    let parsed_origin = CanonicalOrigin::parse_strict(&origin_candidate, false, None)
        .map_err(|e| WebMcpGateError::A2aProtocolError(format!("invalid A2A URL '{url}': {e}")))?;
    let host = parsed_origin.host();
    if is_disallowed_internal_or_private_host(host) {
        return Err(WebMcpGateError::A2aProtocolError(format!(
            "A2A external URL '{url}' targets disallowed loopback, private, or internal host '{host}'"
        )));
    }
    Ok(())
}

fn is_numeric_or_hex_host_label(label: &str) -> bool {
    !label.is_empty()
        && (label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .or_else(|| label.strip_prefix("0X"))
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

fn is_disallowed_internal_or_private_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".localdomain")
        || h.ends_with(".home.arpa")
    {
        return true;
    }
    if let Some(v6_inner) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if v6_inner.contains('.') || v6_inner.contains('%') {
            return true;
        }
        let Ok(ip6) = v6_inner.parse::<std::net::Ipv6Addr>() else {
            return true;
        };
        let segs = ip6.segments();
        let seg0 = segs[0];
        return ip6.is_loopback()
            || ip6.is_unspecified()
            || ip6.is_multicast()
            || (seg0 & 0xfe00) == 0xfc00
            || (seg0 & 0xffc0) == 0xfe80
            || (seg0 & 0xffc0) == 0xfec0
            || ip6.to_ipv4_mapped().is_some()
            || segs[..6] == [0, 0, 0, 0, 0, 0]
            || (seg0 == 0x0064 && segs[1] == 0xff9b);
    }
    // Reject stray IPv6 brackets and all single-label hostnames without a dot (blocks `intranet`,
    // `metadata`, pure-integer IPv4 `2130706433`, pure-hex `0x7f000001`, pure-octal `017700000001`).
    if h.contains('[') || h.contains(']') || !h.contains('.') {
        return true;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return true;
    }
    // Any host whose TLD or full label chain is numeric or `0x`-hex MUST be a canonical 4-octet
    // decimal IPv4 literal without leading-zero octal ambiguity (`0177.0.0.1`) or short-form
    // (`127.1`, `127.0.1`), and MUST resolve to a public routable unicast IPv4 address.
    if labels
        .last()
        .copied()
        .is_some_and(is_numeric_or_hex_host_label)
        || labels.iter().copied().all(is_numeric_or_hex_host_label)
    {
        if labels.len() != 4 {
            return true;
        }
        if labels
            .iter()
            .any(|l| !l.bytes().all(|b| b.is_ascii_digit()) || (l.len() > 1 && l.starts_with('0')))
        {
            return true;
        }
        let Ok(ip4) = h.parse::<std::net::Ipv4Addr>() else {
            return true;
        };
        return is_private_or_special_ipv4(ip4);
    }
    if let Ok(ip4) = h.parse::<std::net::Ipv4Addr>() {
        return is_private_or_special_ipv4(ip4);
    }
    false
}

const fn is_private_or_special_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64 <= b && b <= 127))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
}
