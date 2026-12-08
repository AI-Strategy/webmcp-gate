//! Google A2A Protocol v1.0 discovery (`/.well-known/agent-card.json`), fail-closed extension
//! negotiation (`X-A2A-Extensions` / `A2A-Extensions`), Chrome WebMCP skill projection, and
//! deterministic 8-state JSON-RPC 2.0 task lifecycle machine.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0`)
//! - **Normative v1.0 `AgentCard` + Legacy v0.3 Ingest Fallback:** Google A2A v1.0 replaces the
//!   legacy top-level `url` endpoint string with `supported_interfaces: Vec<AgentInterface>`
//!   carrying explicit `ProtocolBinding` (`"JSONRPC"`, `"HTTP+JSON"`, `"GRPC"`) and
//!   `protocol_version: "1.0"`. [`AgentCard`] serializes pure v1.0 `camelCase` ProtoJSON by
//!   default while retaining an optional `#[serde(default)]` top-level `url` fallback so external
//!   v0.3 cards can be ingested and normalized via [`AgentCard::effective_interfaces`].
//! - **Downgrade-Proof UCP/AP2 Extension Lock (`UCP-E-000006`):** Declaring an [`AgentExtension`]
//!   in an `AgentCard` only advertises capability; extensions are activated per session via
//!   `X-A2A-Extensions` / `A2A-Extensions`. [`negotiate_a2a_extensions`] rejects missing
//!   `required: true` extensions fail-closed and latches `security_locked = true` whenever an AP2
//!   Mandate extension is active, preventing silent downgrades to unsigned checkout.
//! - **Deterministic 8-State Lifecycle & Absorbing Terminal States:** [`TaskState`] enforces exact
//!   state transitions across `submitted`, `working`, `input-required` (HITL approval challenge
//!   pauses), `auth-required` (`x402` / Bearer challenges), and the four irreversible terminal
//!   states (`completed`, `failed`, `rejected`, `canceled`), serializing canonical kebab-case
//!   while accepting v1.0 ProtoJSON `TASK_STATE_*` enum names on deserialization.
//! - **Cryptographically Wired Complete Mediation (`v0.4.0` — `RT-01`, `RT-16`, `RT-17`, `RT-38`):**
//!   JSON-presence and self-asserted `"hitlApproved": true` shortcuts are eliminated. Consequential
//!   and authenticated A2A transitions require [`handle_a2a_jsonrpc_with_context`] carrying an
//!   [`A2aExecutionContext`] that verifies RFC 9449 DPoP / `x402` caller proofs, isolates control
//!   metadata from untrusted `A2aPart::Data` overrides, classifies actions fail-closed through the
//!   verified kernel safety lattice, and requires an [`AdmittedAp2Settlement`] +
//!   [`AdmittedA2aCompletion`] kernel witness before entering `TaskState::Completed`.

use std::collections::{BTreeMap, BTreeSet};

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};

use crate::attestation::{CheckpointedMerkleWormLog, Ed25519Identity, verify_dpop_proof};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::policy::{
    ProjectedWebMcpTool, SalesToolSafetyTier, WebMcpGatePolicy, WebMcpToolSourceKind,
    classify_tool_safety_tier,
};
use crate::reputation::{ReputationLedger, ReputationTrustPolicy};
use crate::sales::{
    Ap2CheckoutGateInput, CartMandate, HitlApprovalTicket, IdempotencyLedger, IntentMandate,
    PaymentMandate, SalesGateOutcome, SalesGatePolicy, X402Challenge, X402PaymentProof,
    X402ProtocolVersion, X402ReplayLedger, verify_ap2_checkout_gate_with_witness,
};
use crate::types::{BoundedLruMap, CanonicalOrigin, CompanyId, PrincipalId};
use crate::verified_kernel::{
    KernelA2aTaskLifecycle, KernelSafetyTier, KernelToolSourceKind,
    classify_tool_safety_tier_kernel, decide_a2a_completion,
};

/// Canonical Google A2A protocol version string.
pub const A2A_PROTOCOL_VERSION_V1: &str = "1.0";

/// Standard well-known HTTP discovery path for Google A2A v1.0 agent cards.
pub const WELL_KNOWN_AGENT_CARD_PATH: &str = "/.well-known/agent-card.json";

/// Canonical UCP `2026-08-25` reference specification extension URI.
pub const EXT_UCP_REFERENCE_2026: &str = "https://ucp.dev/2026-08-25/specification/reference";

/// Canonical UCP `2026-08-25` AP2 Mandates payment extension URI.
pub const EXT_UCP_AP2_MANDATE: &str =
    "https://ucp.dev/2026-08-25/specification/payment/extensions/ap2-mandates";

/// Canonical AP2-over-A2A v1 specification extension URI.
pub const EXT_AP2_A2A_V1: &str = "https://ap2-protocol.org/specs/a2a/v1";

/// Canonical UCP AP2 Mandate capability identifier (`UCP-E-000006`).
pub const UCP_CAPABILITY_AP2_MANDATE: &str = "dev.ucp.common.payment.ap2_mandate";

/// Backward-compatible UCP shopping AP2 Mandate capability alias.
pub const UCP_CAPABILITY_SHOPPING_AP2_ALIAS: &str = "dev.ucp.shopping.ap2_mandate";

/// Registered UCP extension identifier for AP2 cryptographic payment mandates.
pub const UCP_REGISTRY_ID_AP2: &str = "UCP-E-000006";

/// Canonical UCP `2026-08-25` JSON Schema URI for AP2 payment mandates.
pub const UCP_SCHEMA_AP2_MANDATE_2026: &str =
    "https://ucp.dev/2026-08-25/schemas/common/payment_ap2_mandate.json";

/// Canonical `x402` v2 A2A M2M micropayment settlement extension URI.
pub const EXT_X402_V2: &str = "https://x402.org/a2a/v2";

/// Backward-compatible `x402/v1` M2M negotiation extension identifier.
pub const EXT_X402_V1: &str = "x402/v1";

fn default_protocol_version_v1() -> String {
    A2A_PROTOCOL_VERSION_V1.to_string()
}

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
    #[serde(default = "default_protocol_version_v1", alias = "protocol_version")]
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
}

impl AgentCard {
    /// Returns v1.0 `supported_interfaces`, falling back to synthesizing a `JSONRPC` v1.0
    /// interface from legacy v0.3 `url` when `supported_interfaces` is empty.
    #[must_use]
    pub fn effective_interfaces(&self) -> Vec<AgentInterface> {
        if !self.supported_interfaces.is_empty() {
            return self.supported_interfaces.clone();
        }
        if let Some(legacy_url) = &self.url {
            let trimmed = legacy_url.trim();
            if !trimmed.is_empty() {
                return vec![AgentInterface {
                    url: trimmed.to_string(),
                    protocol_binding: ProtocolBinding::JsonRpc,
                    protocol_version: A2A_PROTOCOL_VERSION_V1.to_string(),
                }];
            }
        }
        Vec::new()
    }

    /// Validates that the card satisfies mandatory Google A2A v1.0 structural invariants
    /// and strict external HTTPS URL hygiene (`RT-38`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.name.trim().is_empty() {
            return Err(WebMcpGateError::A2aProtocolError(
                "AgentCard 'name' must not be empty".to_string(),
            ));
        }
        if self.version.trim().is_empty() {
            return Err(WebMcpGateError::A2aProtocolError(
                "AgentCard 'version' must not be empty".to_string(),
            ));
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
            if iface.protocol_version.trim().is_empty() {
                return Err(WebMcpGateError::A2aProtocolError(
                    "AgentInterface 'protocolVersion' must not be empty".to_string(),
                ));
            }
            validate_external_https_url(&iface.url)?;
        }
        if let Some(doc_url) = &self.documentation_url {
            validate_external_https_url(doc_url)?;
        }
        if let Some(provider) = &self.provider {
            if provider.organization.trim().is_empty() {
                return Err(WebMcpGateError::A2aProtocolError(
                    "AgentProvider 'organization' must not be empty".to_string(),
                ));
            }
            validate_external_https_url(&provider.url)?;
        }
        for scheme in self.security_schemes.values() {
            if let SecurityScheme::OpenIdConnect {
                open_id_connect_url,
                ..
            } = scheme
            {
                validate_external_https_url(open_id_connect_url)?;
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
}

/// Validates that `url` is a strict external `https://` URL free of control characters, userinfo,
/// loopback/private/link-local/CGNAT IP literals, and `.local` / `.internal` / `localhost` hosts (`RT-38`).
pub fn validate_external_https_url(url: &str) -> Result<(), WebMcpGateError> {
    if url.is_empty() || url != url.trim() || !url.is_ascii() {
        return Err(WebMcpGateError::A2aProtocolError(
            "A2A external URL must be non-empty trimmed ASCII".to_string(),
        ));
    }
    if url
        .chars()
        .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(WebMcpGateError::A2aProtocolError(
            "A2A external URL contains whitespace or control characters".to_string(),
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

fn is_disallowed_internal_or_private_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if let Some(v6_inner) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip6) = v6_inner.parse::<std::net::Ipv6Addr>() {
            let seg0 = ip6.segments()[0];
            if ip6.is_loopback()
                || ip6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
                || ip6.to_ipv4_mapped().is_some_and(is_private_or_special_ipv4)
            {
                return true;
            }
        } else {
            return true;
        }
    }
    if let Ok(ip4) = h.parse::<std::net::Ipv4Addr>()
        && is_private_or_special_ipv4(ip4)
    {
        return true;
    }
    // Reject octal/hex dotted IPv4 forms (e.g. `0177.0.0.1`, `0x7f.0.0.1`)
    let labels: Vec<&str> = h.split('.').collect();
    labels.len() == 4
        && labels.iter().all(|l| {
            !l.is_empty()
                && (l.bytes().all(|b| b.is_ascii_digit())
                    || l.strip_prefix("0x").is_some_and(|hex| {
                        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    }))
        })
}

const fn is_private_or_special_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64 <= b && b <= 127))
}

/// Returns `true` if `uri` identifies any canonical UCP/AP2 Mandate extension or capability.
#[must_use]
pub fn is_ap2_mandate_extension_uri(uri: &str) -> bool {
    matches!(
        uri.trim(),
        EXT_UCP_AP2_MANDATE
            | EXT_AP2_A2A_V1
            | UCP_CAPABILITY_AP2_MANDATE
            | UCP_CAPABILITY_SHOPPING_AP2_ALIAS
            | UCP_REGISTRY_ID_AP2
    )
}

/// Returns `true` if `uri` identifies an `x402` v1 or v2 payment extension.
#[must_use]
pub fn is_x402_extension_uri(uri: &str) -> bool {
    matches!(uri.trim(), EXT_X402_V2 | EXT_X402_V1)
}

/// Result of per-call or per-session `X-A2A-Extensions` / `A2A-Extensions` negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NegotiatedExtensions {
    pub requested_extensions: Vec<String>,
    pub active_extensions: Vec<String>,
    pub ap2_mandate_active: bool,
    pub x402_active: bool,
    /// Monotonic security lock (`UCP-E-000006`): when `true`, unsigned checkout downgrades are forbidden.
    pub security_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ucp_registry_id: Option<String>,
}

impl<'de> Deserialize<'de> for NegotiatedExtensions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawNegotiatedExtensions {
            requested_extensions: Vec<String>,
            active_extensions: Vec<String>,
            ap2_mandate_active: bool,
            x402_active: bool,
            security_locked: bool,
            #[serde(default)]
            ucp_registry_id: Option<String>,
        }
        let raw = RawNegotiatedExtensions::deserialize(deserializer)?;
        if raw.ap2_mandate_active && !raw.security_locked {
            return Err(D::Error::custom(
                "invalid NegotiatedExtensions snapshot: ap2MandateActive=true requires securityLocked=true (UCP-E-000006)",
            ));
        }
        Ok(Self {
            requested_extensions: raw.requested_extensions,
            active_extensions: raw.active_extensions,
            ap2_mandate_active: raw.ap2_mandate_active,
            x402_active: raw.x402_active,
            security_locked: raw.security_locked,
            ucp_registry_id: raw.ucp_registry_id,
        })
    }
}

impl NegotiatedExtensions {
    /// Formats active extension URIs for echoing in the `X-A2A-Extensions` response header.
    #[must_use]
    pub fn format_response_header(&self) -> String {
        self.active_extensions.join(", ")
    }

    /// Enforces the `UCP-E-000006` monotonic session security lock: once a session has entered
    /// `security_locked == true`, any subsequent call that drops AP2 Mandate extensions is rejected.
    pub fn verify_no_downgrade(
        &self,
        previously_security_locked: bool,
    ) -> Result<(), WebMcpGateError> {
        if previously_security_locked && !self.security_locked {
            return Err(WebMcpGateError::A2aProtocolError(
                "UCP-E-000006 downgrade rejected: session is SecurityLocked and cannot drop AP2 Mandate extension".to_string(),
            ));
        }
        Ok(())
    }
}

/// Negotiates active A2A protocol extensions from a comma-separated `X-A2A-Extensions` or
/// `A2A-Extensions` header against `card.capabilities.extensions`.
///
/// - Rejects any missing `required: true` extension fail-closed (`WebMcpGateError::A2aProtocolError`).
/// - Activates only extensions advertised by `card`.
/// - Sets `security_locked = true` whenever any AP2 Mandate extension is active.
pub fn negotiate_a2a_extensions(
    card: &AgentCard,
    header_val: Option<&str>,
) -> Result<NegotiatedExtensions, WebMcpGateError> {
    let mut requested_extensions = Vec::new();
    let mut requested_set = BTreeSet::new();

    if let Some(raw_header) = header_val {
        if raw_header.chars().any(char::is_control) {
            return Err(WebMcpGateError::A2aProtocolError(
                "X-A2A-Extensions header contains forbidden control characters".to_string(),
            ));
        }
        for raw_token in raw_header.split(',') {
            let trimmed = raw_token.trim().trim_matches('"');
            if trimmed.is_empty() {
                continue;
            }
            if requested_set.insert(trimmed.to_string()) {
                requested_extensions.push(trimmed.to_string());
            }
        }
    }

    let mut supported_uris = BTreeSet::new();
    for ext in &card.capabilities.extensions {
        let uri = ext.uri.trim();
        supported_uris.insert(uri.to_string());
        if ext.required && !requested_set.contains(uri) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "missing required A2A extension '{uri}' in X-A2A-Extensions / A2A-Extensions header"
            )));
        }
    }

    let active_extensions: Vec<String> = requested_extensions
        .iter()
        .filter(|uri| supported_uris.contains(uri.as_str()))
        .cloned()
        .collect();

    let ap2_mandate_active = active_extensions
        .iter()
        .any(|uri| is_ap2_mandate_extension_uri(uri));
    let x402_active = active_extensions
        .iter()
        .any(|uri| is_x402_extension_uri(uri));
    let security_locked = ap2_mandate_active;
    let ucp_registry_id = security_locked.then(|| UCP_REGISTRY_ID_AP2.to_string());

    Ok(NegotiatedExtensions {
        requested_extensions,
        active_extensions,
        ap2_mandate_active,
        x402_active,
        security_locked,
        ucp_registry_id,
    })
}

fn classify_projected_tool_fail_closed(tool: &ProjectedWebMcpTool) -> SalesToolSafetyTier {
    let policy_tier = classify_tool_safety_tier(tool);
    let kernel_source = match tool.source_kind {
        WebMcpToolSourceKind::Imperative => KernelToolSourceKind::Imperative,
        WebMcpToolSourceKind::DeclarativeForm {
            autosubmit,
            backend_node_id,
        } => KernelToolSourceKind::DeclarativeForm {
            autosubmit,
            browser_attested: backend_node_id.is_some(),
        },
    };
    let kernel_tier = classify_tool_safety_tier_kernel(
        &tool.name,
        kernel_source,
        tool.annotations.read_only_hint,
        tool.annotations.consequential_hint,
        tool.annotations.autosubmit,
    );
    match (policy_tier, kernel_tier) {
        (SalesToolSafetyTier::ConsequentialMandateGated, _)
        | (_, KernelSafetyTier::ConsequentialMandateGated) => {
            SalesToolSafetyTier::ConsequentialMandateGated
        }
        (SalesToolSafetyTier::HumanStagedFormOrCartDraft, _)
        | (_, KernelSafetyTier::HumanStagedFormOrCartDraft) => {
            SalesToolSafetyTier::HumanStagedFormOrCartDraft
        }
        (SalesToolSafetyTier::ReadOnlyDiscovery, KernelSafetyTier::ReadOnlyDiscovery) => {
            SalesToolSafetyTier::ReadOnlyDiscovery
        }
    }
}

/// Classifies an A2A action/skill/tool identifier fail-closed (`RT-01`, `RT-13`).
///
/// - Checks `projected_tools` first when present.
/// - Allows only canonical non-binding discovery/quote-draft A2A skill IDs (`sales.catalog.search`,
///   `sales.quote.configure`) without AP2 mandates.
/// - Routes camelCase, case-variant, consequential verbs, and all unknown/unregistered action names
///   fail-closed to [`SalesToolSafetyTier::ConsequentialMandateGated`].
#[must_use]
pub fn classify_a2a_action_safety_tier(
    action_name: &str,
    projected_tools: Option<&BTreeMap<String, ProjectedWebMcpTool>>,
) -> SalesToolSafetyTier {
    let trimmed = action_name.trim();
    if trimmed.is_empty() {
        return SalesToolSafetyTier::ConsequentialMandateGated;
    }
    if let Some(tools) = projected_tools
        && let Some(tool) = tools.get(trimmed)
    {
        return classify_projected_tool_fail_closed(tool);
    }
    if trimmed == "sales.catalog.search" {
        return SalesToolSafetyTier::ReadOnlyDiscovery;
    }
    if trimmed == "sales.quote.configure" {
        return SalesToolSafetyTier::HumanStagedFormOrCartDraft;
    }
    let kernel_tier = classify_tool_safety_tier_kernel(
        trimmed,
        KernelToolSourceKind::Imperative,
        true,
        false,
        None,
    );
    match kernel_tier {
        KernelSafetyTier::ConsequentialMandateGated => {
            SalesToolSafetyTier::ConsequentialMandateGated
        }
        // Fail closed on unknown unregistered A2A action names (`RT-01`).
        KernelSafetyTier::ReadOnlyDiscovery | KernelSafetyTier::HumanStagedFormOrCartDraft => {
            SalesToolSafetyTier::ConsequentialMandateGated
        }
    }
}

/// Projects discovered Chrome 149–162 WebMCP tools (`document.modelContext`) into Google A2A v1.0
/// [`AgentSkill`] descriptors, filtering out `annotations.debugging == true` tools and tagging
/// each skill with its skeptical 3-tier [`SalesToolSafetyTier`].
#[must_use]
pub fn project_webmcp_tools_to_agent_skills(tools: &[ProjectedWebMcpTool]) -> Vec<AgentSkill> {
    let mut skills = Vec::with_capacity(tools.len());

    for tool in tools {
        if tool.annotations.debugging {
            continue;
        }

        let tier = classify_projected_tool_fail_closed(tool);
        let tier_tag = match tier {
            SalesToolSafetyTier::ReadOnlyDiscovery => "safety:read_only_discovery",
            SalesToolSafetyTier::HumanStagedFormOrCartDraft => {
                "safety:human_staged_form_or_cart_draft"
            }
            SalesToolSafetyTier::ConsequentialMandateGated => "safety:consequential_mandate_gated",
        };

        let mut tags = vec!["webmcp".to_string(), tier_tag.to_string()];
        match tool.source_kind {
            WebMcpToolSourceKind::Imperative => tags.push("source:imperative".to_string()),
            WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
                tags.push("source:declarative-form".to_string());
                tags.push(format!("autosubmit:{autosubmit}"));
            }
        }

        let mut security = Vec::new();
        if tier == SalesToolSafetyTier::ConsequentialMandateGated {
            tags.push("ap2:mandate-required".to_string());
            tags.push(format!("ucp:{UCP_REGISTRY_ID_AP2}"));
            security.push(BTreeMap::from([(
                "bearerAuth".to_string(),
                vec!["sales:checkout".to_string()],
            )]));
        }

        let display_name = if tool.title.trim().is_empty() {
            tool.name.clone()
        } else {
            tool.title.clone()
        };

        skills.push(AgentSkill {
            id: tool.name.clone(),
            name: display_name,
            description: tool.description.clone(),
            tags,
            examples: Vec::new(),
            input_modes: vec!["application/json".to_string()],
            output_modes: vec!["application/json".to_string(), "text/plain".to_string()],
            security,
        });
    }

    skills
}

/// Builds a normative Google A2A v1.0 [`AgentCard`] for a Seller Sales Agent bridging UCP/AP2
/// mandates, optional `x402` M2M settlement, and projected Chrome WebMCP page tools.
#[must_use]
pub fn build_seller_sales_agent_card(
    seller_name: &str,
    seller_origin: &str,
    endpoint_url: &str,
    require_ap2: bool,
    enable_x402: bool,
    extra_tools: &[ProjectedWebMcpTool],
) -> AgentCard {
    let clean_origin = seller_origin.trim_end_matches('/');
    let mut extensions = vec![
        AgentExtension {
            uri: EXT_UCP_REFERENCE_2026.to_string(),
            description: Some("Universal Commerce Protocol (UCP 2026-08-25) baseline".to_string()),
            required: false,
            params: None,
        },
        AgentExtension {
            uri: EXT_UCP_AP2_MANDATE.to_string(),
            description: Some(
                "UCP AP2 Cryptographic Mandate Triplet & SecurityLock (UCP-E-000006)".to_string(),
            ),
            required: require_ap2,
            params: Some(json!({
                "capability": UCP_CAPABILITY_AP2_MANDATE,
                "alias": UCP_CAPABILITY_SHOPPING_AP2_ALIAS,
                "registryId": UCP_REGISTRY_ID_AP2,
                "schema": UCP_SCHEMA_AP2_MANDATE_2026,
            })),
        },
        AgentExtension {
            uri: EXT_AP2_A2A_V1.to_string(),
            description: Some(
                "Agent Payments Protocol (AP2) v1 A2A binding (Intent/Cart/Payment detached JWS)"
                    .to_string(),
            ),
            required: false,
            params: Some(json!({
                "mandateVcts": [
                    "mandate.intent.1",
                    "mandate.checkout.1",
                    "mandate.payment.1"
                ]
            })),
        },
    ];

    if enable_x402 {
        extensions.push(AgentExtension {
            uri: EXT_X402_V2.to_string(),
            description: Some(
                "x402 v2 M2M payment header settlement with CAIP-2 network binding".to_string(),
            ),
            required: false,
            params: Some(json!({ "legacyAlias": EXT_X402_V1 })),
        });
        extensions.push(AgentExtension {
            uri: EXT_X402_V1.to_string(),
            description: Some("x402/v1 backward-compatible M2M payment binding".to_string()),
            required: false,
            params: None,
        });
    }

    let mut security_schemes = BTreeMap::new();
    security_schemes.insert(
        "bearerAuth".to_string(),
        SecurityScheme::Http {
            scheme: "bearer".to_string(),
            bearer_format: Some("JWT".to_string()),
            description: Some("East-West A2A bearer token or scoped gateway key".to_string()),
        },
    );

    let default_modes = vec!["application/json".to_string(), "text/plain".to_string()];

    let mut skills = vec![
        AgentSkill {
            id: "sales.catalog.search".to_string(),
            name: "Catalog Search & Tier Pricing".to_string(),
            description: "Read-only product catalog search, SKU availability, and tier pricing lookup.".to_string(),
            tags: vec![
                "sales".to_string(),
                "catalog".to_string(),
                "safety:read_only_discovery".to_string(),
            ],
            examples: vec!["Search in-stock enterprise seats under $500/month".to_string()],
            input_modes: default_modes.clone(),
            output_modes: default_modes.clone(),
            security: Vec::new(),
        },
        AgentSkill {
            id: "sales.quote.configure".to_string(),
            name: "Quote Draft Configuration".to_string(),
            description: "Configures non-binding quote drafts with line items, discounts, and tax calculation.".to_string(),
            tags: vec![
                "sales".to_string(),
                "quote".to_string(),
                "safety:human_staged_form_or_cart_draft".to_string(),
            ],
            examples: Vec::new(),
            input_modes: default_modes.clone(),
            output_modes: default_modes.clone(),
            security: Vec::new(),
        },
        AgentSkill {
            id: "sales.cart.lock".to_string(),
            name: "Binding Cart Lock".to_string(),
            description: "Locks a versioned UCP/AP2 cart quote and emits dual-signed CartMandate claims.".to_string(),
            tags: vec![
                "sales".to_string(),
                "cart".to_string(),
                "safety:consequential_mandate_gated".to_string(),
                "ap2:mandate-required".to_string(),
                format!("ucp:{UCP_REGISTRY_ID_AP2}"),
            ],
            examples: Vec::new(),
            input_modes: default_modes.clone(),
            output_modes: default_modes.clone(),
            security: vec![BTreeMap::from([(
                "bearerAuth".to_string(),
                vec!["sales:cart:lock".to_string()],
            )])],
        },
        AgentSkill {
            id: "sales.checkout.complete".to_string(),
            name: "AP2 Mandate-Gated Checkout Settlement".to_string(),
            description: "Completes consequential checkout strictly after verifying Intent -> Cart -> Payment AP2 mandates and HITL approval.".to_string(),
            tags: vec![
                "sales".to_string(),
                "checkout".to_string(),
                "safety:consequential_mandate_gated".to_string(),
                "ap2:mandate-required".to_string(),
                format!("ucp:{UCP_REGISTRY_ID_AP2}"),
            ],
            examples: Vec::new(),
            input_modes: default_modes.clone(),
            output_modes: default_modes.clone(),
            security: vec![BTreeMap::from([(
                "bearerAuth".to_string(),
                vec!["sales:checkout".to_string()],
            )])],
        },
    ];

    let mut existing_ids: BTreeSet<String> = skills.iter().map(|s| s.id.clone()).collect();
    for projected in project_webmcp_tools_to_agent_skills(extra_tools) {
        if existing_ids.insert(projected.id.clone()) {
            skills.push(projected);
        }
    }

    AgentCard {
        name: seller_name.to_string(),
        description: format!(
            "Google A2A v1.0 + UCP/AP2 ({UCP_REGISTRY_ID_AP2}) Seller Sales Agent for {seller_name}"
        ),
        version: env!("CARGO_PKG_VERSION").to_string(),
        documentation_url: Some(format!("{clean_origin}/docs/a2a-sales")),
        provider: Some(AgentProvider {
            organization: seller_name.to_string(),
            url: seller_origin.to_string(),
        }),
        supported_interfaces: vec![AgentInterface {
            url: endpoint_url.to_string(),
            protocol_binding: ProtocolBinding::JsonRpc,
            protocol_version: A2A_PROTOCOL_VERSION_V1.to_string(),
        }],
        url: None,
        capabilities: AgentCapabilities {
            streaming: false,
            push_notifications: false,
            state_transition_history: true,
            extended_agent_card: false,
            extensions,
        },
        security_schemes,
        security_requirements: vec![BTreeMap::from([("bearerAuth".to_string(), Vec::new())])],
        default_input_modes: default_modes.clone(),
        default_output_modes: default_modes,
        skills,
    }
}

/// Deterministic 8-state Google A2A v1.0 task lifecycle state.
///
/// Serializes canonical kebab-case (`"input-required"`) while also accepting v1.0 ProtoJSON
/// SCREAMING_SNAKE_CASE variants (`"TASK_STATE_INPUT_REQUIRED"`) on deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Submitted,
    Working,
    InputRequired,
    AuthRequired,
    Completed,
    Failed,
    Rejected,
    Canceled,
}

impl TaskState {
    /// Canonical kebab-case wire representation.
    #[must_use]
    pub const fn as_kebab_str(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Working => "working",
            Self::InputRequired => "input-required",
            Self::AuthRequired => "auth-required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Canceled => "canceled",
        }
    }

    /// Returns `true` for strictly absorbing/irreversible terminal states
    /// (`completed`, `failed`, `rejected`, `canceled`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Rejected | Self::Canceled
        )
    }

    /// Returns `true` when execution is deterministically paused awaiting external HITL or auth input.
    #[must_use]
    pub const fn is_paused(self) -> bool {
        matches!(self, Self::InputRequired | Self::AuthRequired)
    }

    /// Returns `true` iff `self -> next` is a legal transition in the deterministic 8-state machine:
    /// - `submitted -> working`
    /// - `working -> input-required | auth-required`
    /// - `input-required | auth-required -> working`
    /// - `submitted | working | input-required | auth-required -> completed | failed | rejected | canceled`
    /// - Terminal states (`completed | failed | rejected | canceled`) never transition to any state.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        if self.is_terminal() {
            return false;
        }
        matches!(
            (self, next),
            (Self::Submitted, Self::Working)
                | (Self::Working, Self::InputRequired | Self::AuthRequired)
                | (Self::InputRequired | Self::AuthRequired, Self::Working)
                | (
                    Self::Submitted | Self::Working | Self::InputRequired | Self::AuthRequired,
                    Self::Completed | Self::Failed | Self::Rejected | Self::Canceled
                )
        )
    }
}

impl Serialize for TaskState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_kebab_str())
    }
}

impl<'de> Deserialize<'de> for TaskState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        match raw.trim() {
            "submitted" | "TASK_STATE_SUBMITTED" => Ok(Self::Submitted),
            "working" | "TASK_STATE_WORKING" => Ok(Self::Working),
            "input-required" | "input_required" | "TASK_STATE_INPUT_REQUIRED" => {
                Ok(Self::InputRequired)
            }
            "auth-required" | "auth_required" | "TASK_STATE_AUTH_REQUIRED" => {
                Ok(Self::AuthRequired)
            }
            "completed" | "TASK_STATE_COMPLETED" => Ok(Self::Completed),
            "failed" | "TASK_STATE_FAILED" => Ok(Self::Failed),
            "rejected" | "TASK_STATE_REJECTED" => Ok(Self::Rejected),
            "canceled" | "cancelled" | "TASK_STATE_CANCELED" | "TASK_STATE_CANCELLED" => {
                Ok(Self::Canceled)
            }
            other => Err(D::Error::custom(format!("unknown A2A TaskState '{other}'"))),
        }
    }
}

/// Typed content part inside an [`A2aMessage`] or [`A2aArtifact`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum A2aPart {
    Text {
        text: String,
    },
    Data {
        data: Value,
        #[serde(default, rename = "mimeType", skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
    },
    File {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, rename = "mimeType", skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
        #[serde(default, rename = "bytesB64", skip_serializing_if = "Option::is_none")]
        bytes_b64: Option<String>,
    },
}

impl<'de> Deserialize<'de> for A2aPart {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = Value::deserialize(deserializer)?;
        let Some(obj) = val.as_object() else {
            return Err(D::Error::custom("A2aPart must be a JSON object"));
        };

        let kind = obj
            .get("kind")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str);

        match kind {
            Some("text") => {
                let text = obj
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or_else(|| D::Error::custom("A2aPart(text) missing string field 'text'"))?;
                Ok(Self::Text {
                    text: text.to_string(),
                })
            }
            Some("data") => {
                let data = obj
                    .get("data")
                    .cloned()
                    .ok_or_else(|| D::Error::custom("A2aPart(data) missing field 'data'"))?;
                let mime_type = obj
                    .get("mimeType")
                    .or_else(|| obj.get("mime_type"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                Ok(Self::Data { data, mime_type })
            }
            Some("file") => {
                let source = obj.get("file").and_then(Value::as_object).unwrap_or(obj);
                let name = source
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let mime_type = source
                    .get("mimeType")
                    .or_else(|| source.get("mime_type"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let uri = source
                    .get("uri")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if let Some(ref u) = uri {
                    validate_external_https_url(u).map_err(D::Error::custom)?;
                }
                let bytes_b64 = source
                    .get("bytesB64")
                    .or_else(|| source.get("bytes_b64"))
                    .or_else(|| source.get("bytes"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                Ok(Self::File {
                    name,
                    mime_type,
                    uri,
                    bytes_b64,
                })
            }
            Some(other) => Err(D::Error::custom(format!("unknown A2aPart kind '{other}'"))),
            None => {
                // Google A2A v1.0 ProtoJSON oneof fallback (`{"text": "..."}` / `{"data": {...}}` / `{"file": {...}}`)
                if let Some(text) = obj.get("text").and_then(Value::as_str) {
                    return Ok(Self::Text {
                        text: text.to_string(),
                    });
                }
                if let Some(data) = obj.get("data") {
                    let mime_type = obj
                        .get("mimeType")
                        .or_else(|| obj.get("mime_type"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    return Ok(Self::Data {
                        data: data.clone(),
                        mime_type,
                    });
                }
                if let Some(file_obj) = obj.get("file").and_then(Value::as_object) {
                    let uri = file_obj
                        .get("uri")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(ref u) = uri {
                        validate_external_https_url(u).map_err(D::Error::custom)?;
                    }
                    return Ok(Self::File {
                        name: file_obj
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        mime_type: file_obj
                            .get("mimeType")
                            .or_else(|| file_obj.get("mime_type"))
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        uri,
                        bytes_b64: file_obj
                            .get("bytesB64")
                            .or_else(|| file_obj.get("bytes_b64"))
                            .or_else(|| file_obj.get("bytes"))
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    });
                }
                Err(D::Error::custom(
                    "A2aPart object must specify 'kind' ('text' | 'data' | 'file') or ProtoJSON oneof field",
                ))
            }
        }
    }
}

/// Conversational or structured M2M message exchanged inside an [`A2aTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct A2aMessage {
    #[serde(default, alias = "message_id")]
    pub message_id: String,
    pub role: String,
    pub parts: Vec<A2aPart>,
    #[serde(default, alias = "task_id", skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, alias = "context_id", skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Structured artifact emitted by an [`A2aTask`] (quotes, HITL challenges, auth challenges, receipts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct A2aArtifact {
    #[serde(alias = "artifact_id")]
    pub artifact_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub parts: Vec<A2aPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
}

/// Constructs a canonical `ap2.hitl_challenge` [`A2aArtifact`] pinning `checkout_hash_sha256`,
/// `state_version`, `merchant_origin`, and `tool_name` when pausing a task in [`TaskState::InputRequired`].
#[must_use]
pub fn build_hitl_challenge_artifact(
    artifact_id: &str,
    checkout_hash_sha256: &str,
    state_version: u64,
    merchant_origin: &str,
    tool_name: &str,
    reason: &str,
) -> A2aArtifact {
    A2aArtifact {
        artifact_id: artifact_id.to_string(),
        name: Some("ap2.hitl_challenge".to_string()),
        description: Some(reason.to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "challengeType": "ap2.hitl_approval_required",
                "ucpRegistryId": UCP_REGISTRY_ID_AP2,
                "checkoutHashSha256": checkout_hash_sha256,
                "stateVersion": state_version,
                "merchantOrigin": merchant_origin,
                "toolName": tool_name,
                "reason": reason,
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: Some(json!({
            "checkoutHashSha256": checkout_hash_sha256,
            "stateVersion": state_version,
        })),
        extensions: vec![EXT_UCP_AP2_MANDATE.to_string(), EXT_AP2_A2A_V1.to_string()],
    }
}

/// Constructs a canonical `a2a.auth_challenge` [`A2aArtifact`] for [`TaskState::AuthRequired`]
/// (`x402` `402 Payment Required` or Bearer JWT authentication challenge).
#[must_use]
pub fn build_auth_challenge_artifact(
    artifact_id: &str,
    scheme: &str,
    challenge_payload: Value,
    reason: &str,
) -> A2aArtifact {
    let extensions = if scheme.eq_ignore_ascii_case("x402") {
        vec![EXT_X402_V2.to_string()]
    } else {
        Vec::new()
    };
    A2aArtifact {
        artifact_id: artifact_id.to_string(),
        name: Some("a2a.auth_challenge".to_string()),
        description: Some(reason.to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "challengeType": "a2a.auth_required",
                "scheme": scheme,
                "reason": reason,
                "challenge": challenge_payload,
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions,
    }
}

/// Current lifecycle status snapshot of an [`A2aTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskStatus {
    pub state: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<A2aMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
}

/// Audit record of a validated state transition on an [`A2aTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskStateTransition {
    pub from: TaskState,
    pub to: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Google A2A v1.0 stateful task object managed by [`A2aTaskStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct A2aTask {
    pub id: String,
    #[serde(alias = "context_id")]
    pub context_id: String,
    pub status: TaskStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<A2aArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<A2aMessage>,
    #[serde(
        default,
        alias = "state_transitions",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub state_transitions: Vec<TaskStateTransition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl A2aTask {
    /// Creates a new task initialized in [`TaskState::Submitted`].
    #[must_use]
    pub fn new_submitted(id: impl Into<String>, context_id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            context_id: context_id.into(),
            status: TaskStatus {
                state: TaskState::Submitted,
                message: None,
                timestamp: None,
            },
            artifacts: Vec::new(),
            history: Vec::new(),
            state_transitions: Vec::new(),
            metadata: None,
        }
    }

    /// Transitions the task to `next_state`, rejecting illegal or post-terminal transitions
    /// fail-closed with [`WebMcpGateError::A2aProtocolError`].
    pub fn transition_to(
        &mut self,
        next_state: TaskState,
        status_message: Option<A2aMessage>,
        reason: Option<String>,
    ) -> Result<(), WebMcpGateError> {
        let current = self.status.state;
        if !current.can_transition_to(next_state) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "illegal A2A task state transition on '{}': '{}' -> '{}'",
                self.id,
                current.as_kebab_str(),
                next_state.as_kebab_str()
            )));
        }
        self.state_transitions.push(TaskStateTransition {
            from: current,
            to: next_state,
            reason,
        });
        self.status.state = next_state;
        self.status.message = status_message;
        Ok(())
    }
}

const MAX_A2A_STORE_TASKS: usize = 4_096;
const MAX_A2A_TASK_HISTORY: usize = 128;
const MAX_A2A_CONTEXT_LOCKS: usize = 4_096;
const MAX_A2A_X402_CHALLENGES: usize = 4_096;
const MAX_A2A_DPOP_JTIS: usize = 8_192;
const A2A_STATE_TTL_SECS: u64 = 86_400;

/// Cryptographically verified caller authentication witness for Google A2A v1.0 execution (`RT-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum VerifiedA2aAuthProof {
    /// Verified RFC 9449 Ed25519 DPoP proof (`typ = "dpop+jwt"`) bound to `(htm, htu, jti)`.
    DpopBoundJwt {
        sub: String,
        aud: String,
        jti: String,
        cnf_jkt: String,
    },
    /// Verified `x402` v1/v2 Ed25519 payment proof bound to a live challenge nonce.
    VerifiedX402 {
        challenge_id: String,
        proof_hash_sha256: String,
    },
    /// Out-of-band gateway / transport identity verified against a registered key record.
    VerifiedTransportIdentity { signer_kid: String },
}

/// Authenticated East-West caller identity bound to a verified [`CompanyId`] and [`PrincipalId`] (`RT-01`, `RT-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedCaller {
    pub caller_id: PrincipalId,
    pub company_id: CompanyId,
    pub auth_proof: VerifiedA2aAuthProof,
}

/// Cryptographic execution context wired into [`handle_a2a_jsonrpc_with_context`] (`RT-01`).
pub struct A2aExecutionContext<'a> {
    pub agent_card: &'a AgentCard,
    pub raw_extension_header: Option<&'a str>,
    pub caller: Option<AuthenticatedCaller>,
    pub webmcp_policy: &'a WebMcpGatePolicy,
    pub sales_policy: &'a SalesGatePolicy,
    pub idempotency_ledger: &'a mut IdempotencyLedger,
    pub x402_replay_ledger: &'a mut X402ReplayLedger,
    pub reputation_ledger: &'a ReputationLedger,
    pub reputation_policy: &'a ReputationTrustPolicy,
    pub worm_log: &'a mut CheckpointedMerkleWormLog,
    pub gate_signer: &'a Ed25519Identity,
    pub projected_tools: &'a BTreeMap<String, ProjectedWebMcpTool>,
    pub now_unix: u64,
}

fn mint_csprng_hex128(prefix: &str, fallback_seq: u64) -> String {
    let mut buf = [0_u8; 16];
    if getrandom::getrandom(&mut buf).is_ok() {
        let mut out = String::with_capacity(prefix.len() + 33);
        out.push_str(prefix);
        out.push('-');
        for b in buf {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    } else {
        format!("{prefix}-{fallback_seq:032x}")
    }
}

/// Deterministic bounded in-memory task store backing [`handle_a2a_jsonrpc_with_context`] and
/// [`handle_a2a_jsonrpc`] (`RT-01`, `RT-16`, `RT-17`, `RT-35`).
#[derive(Debug, Clone)]
pub struct A2aTaskStore {
    tasks: BTreeMap<String, A2aTask>,
    task_owners: BTreeMap<String, (CompanyId, PrincipalId)>,
    task_security_locks: BTreeMap<String, bool>,
    context_security_locks: BoundedLruMap<String, bool>,
    issued_x402_challenges: BoundedLruMap<String, X402Challenge>,
    dpop_jti_cache: BoundedLruMap<String, u64>,
    next_seq: u64,
    require_bearer_or_x402_auth: bool,
}

impl Default for A2aTaskStore {
    fn default() -> Self {
        Self::new()
    }
}

impl A2aTaskStore {
    /// Creates an empty [`A2aTaskStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            tasks: BTreeMap::new(),
            task_owners: BTreeMap::new(),
            task_security_locks: BTreeMap::new(),
            context_security_locks: BoundedLruMap::new(MAX_A2A_CONTEXT_LOCKS, A2A_STATE_TTL_SECS),
            issued_x402_challenges: BoundedLruMap::new(MAX_A2A_X402_CHALLENGES, A2A_STATE_TTL_SECS),
            dpop_jti_cache: BoundedLruMap::new(MAX_A2A_DPOP_JTIS, A2A_STATE_TTL_SECS),
            next_seq: 0,
            require_bearer_or_x402_auth: false,
        }
    }

    /// Configures whether all incoming `message/send` requests must present a verified auth proof
    /// (otherwise pausing in [`TaskState::AuthRequired`]).
    #[must_use]
    pub fn with_require_auth(mut self, require_auth: bool) -> Self {
        self.require_bearer_or_x402_auth = require_auth;
        self
    }

    /// Number of stored tasks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    /// Returns `true` when no tasks are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Looks up a task by `task_id`.
    #[must_use]
    pub fn get_task(&self, task_id: &str) -> Option<&A2aTask> {
        self.tasks.get(task_id)
    }

    /// Looks up a mutable task reference by `task_id`.
    pub fn get_task_mut(&mut self, task_id: &str) -> Option<&mut A2aTask> {
        self.tasks.get_mut(task_id)
    }

    /// Returns the most recently issued `x402` challenge for `task_id`, when active.
    #[must_use]
    pub fn get_issued_x402_challenge(
        &mut self,
        task_id: &str,
        now_unix: u64,
    ) -> Option<X402Challenge> {
        let key = task_id.to_string();
        self.issued_x402_challenges.get_at(&key, now_unix).cloned()
    }

    /// Inserts a pre-constructed [`A2aTask`], enforcing bounded capacity and rejecting duplicate IDs.
    pub fn insert_task(&mut self, task: A2aTask) -> Result<(), WebMcpGateError> {
        if self.tasks.contains_key(&task.id) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "duplicate A2A task id '{}'",
                task.id
            )));
        }
        if self.tasks.len() >= MAX_A2A_STORE_TASKS {
            // Evict oldest terminal task if possible; otherwise reject fail-closed (`RT-35`).
            if let Some(evict_id) = self
                .tasks
                .iter()
                .find(|(_, t)| t.status.state.is_terminal())
                .map(|(k, _)| k.clone())
            {
                self.tasks.remove(&evict_id);
                self.task_owners.remove(&evict_id);
                self.task_security_locks.remove(&evict_id);
            } else {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "A2aTaskStore".to_string(),
                    limit: MAX_A2A_STORE_TASKS,
                });
            }
        }
        self.tasks.insert(task.id.clone(), task);
        Ok(())
    }

    /// Cancels an active non-terminal task, rejecting unknown or already-terminal tasks.
    pub fn cancel_task(&mut self, task_id: &str) -> Result<&A2aTask, WebMcpGateError> {
        let Some(task) = self.tasks.get_mut(task_id) else {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "task '{task_id}' not found"
            )));
        };
        task.transition_to(
            TaskState::Canceled,
            None,
            Some("canceled via tasks/cancel".to_string()),
        )?;
        Ok(task)
    }

    fn verify_task_access(&self, task_id: &str, caller: Option<&AuthenticatedCaller>) -> bool {
        let Some(task_owner) = self.task_owners.get(task_id) else {
            return true;
        };
        let Some(auth) = caller else {
            return false;
        };
        auth.company_id == task_owner.0 && auth.caller_id == task_owner.1
    }

    fn is_security_locked(&self, context_id: &str, task_id: Option<&str>, now_unix: u64) -> bool {
        let key = context_id.to_string();
        let ctx_locked = self.context_security_locks.contains_key_at(&key, now_unix);
        let task_locked = task_id
            .and_then(|id| self.task_security_locks.get(id).copied())
            .unwrap_or(false);
        ctx_locked || task_locked
    }

    fn latch_security_lock(&mut self, context_id: &str, task_id: &str, now_unix: u64) {
        self.context_security_locks
            .insert(context_id.to_string(), true, now_unix);
        self.task_security_locks.insert(task_id.to_string(), true);
    }

    fn allocate_ids(&mut self, preferred_context_id: Option<&str>) -> (String, String) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        let task_id = mint_csprng_hex128("task", seq);
        let ctx_id = match preferred_context_id {
            Some(c) if !c.trim().is_empty() && !c.chars().any(char::is_control) => {
                c.trim().to_string()
            }
            _ => mint_csprng_hex128("ctx", seq),
        };
        (task_id, ctx_id)
    }
}

const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
const A2A_ERR_TASK_NOT_FOUND: i64 = -32001;
const A2A_ERR_ILLEGAL_STATE: i64 = -32002;

const CONTROL_SECURITY_KEYS: &[&str] = &[
    "action",
    "toolName",
    "tool_name",
    "skillId",
    "decision",
    "reject",
    "rejectTask",
    "reject_task",
    "fail",
    "failTask",
    "fail_task",
    "requireAuth",
    "require_auth",
    "authRequired",
    "requireX402",
    "require_x402",
    "x402Required",
    "requireHitl",
    "require_hitl",
    "consequential",
    "humanPresent",
    "human_present",
    "expectedStateVersion",
    "expected_state_version",
    "stateVersion",
    "state_version",
];

fn jsonrpc_ok(id: Value, result: &impl Serialize) -> Value {
    match serde_json::to_value(result) {
        Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": val,
        }),
        Err(e) => jsonrpc_err(id, -32603, &format!("internal serialization error: {e}")),
    }
}

fn jsonrpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

struct SeparatedMessagePayload {
    /// Control-plane metadata merged strictly from `message.metadata` + `params.metadata`
    /// (`params.metadata` wins over `message.metadata`; untrusted `A2aPart::Data` can NEVER overwrite!).
    control_meta: serde_json::Map<String, Value>,
    /// Combined view where `control_meta` unconditionally overrides `data_fields` on every control/security key.
    effective: Value,
    /// Set to `true` when `A2aPart::Data` attempts to override an explicit control-plane action/security directive.
    control_override_conflict: bool,
}

fn separate_message_directives(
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

fn bool_field(obj: &Value, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
}

fn str_field<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
}

fn has_any_present_key(obj: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| !matches!(obj.get(*k), None | Some(Value::Null)))
}

fn append_bounded_history(task: &mut A2aTask, message: A2aMessage) -> Result<(), WebMcpGateError> {
    if task.history.len() >= MAX_A2A_TASK_HISTORY {
        return Err(WebMcpGateError::CapacityExceeded {
            container: "A2aTask.history".to_string(),
            limit: MAX_A2A_TASK_HISTORY,
        });
    }
    task.history.push(message);
    Ok(())
}

const fn to_kernel_lifecycle(state: TaskState) -> KernelA2aTaskLifecycle {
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

const fn to_kernel_safety_tier(tier: SalesToolSafetyTier) -> KernelSafetyTier {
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

fn issue_and_store_x402_challenge(
    store: &mut A2aTaskStore,
    task: &A2aTask,
    directives: &Value,
    endpoint_url: &str,
    now_unix: u64,
) -> X402Challenge {
    let challenge = X402Challenge {
        version: X402ProtocolVersion::V2,
        challenge_id: mint_csprng_hex128("x402", store.next_seq),
        resource_uri: endpoint_url.to_string(),
        payee_address: str_field(directives, &["payeeAddress", "payee_address"])
            .unwrap_or("0x1111222233334444555566667777888899990000")
            .to_string(),
        amount_minor: directives
            .get("amountMinor")
            .or_else(|| directives.get("amount_minor"))
            .and_then(Value::as_u64)
            .unwrap_or(100)
            .max(1),
        asset_symbol: str_field(directives, &["currency", "asset"])
            .unwrap_or("USDC")
            .to_string(),
        caip2_network: str_field(directives, &["caip2Network", "caip2_network"])
            .unwrap_or("eip155:8453")
            .to_string(),
        checkout_hash_sha256: str_field(
            directives,
            &["checkoutHashSha256", "checkout_hash_sha256"],
        )
        .map(str::to_string),
        expires_at_unix: now_unix.saturating_add(900),
        nonce: mint_csprng_hex128("nonce", store.next_seq),
    };
    store
        .issued_x402_challenges
        .insert(task.id.clone(), challenge.clone(), now_unix);
    challenge
}

fn verify_inline_or_context_caller_auth(
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    task: &A2aTask,
    directives: &Value,
    needs_x402: bool,
) -> Result<Option<AuthenticatedCaller>, WebMcpGateError> {
    let endpoint_url = ctx
        .agent_card
        .effective_interfaces()
        .first()
        .map(|i| i.url.clone())
        .unwrap_or_else(|| "https://seller.example.com/a2a/v1/rpc".to_string());

    if needs_x402 {
        if let Some(ref existing_caller) = ctx.caller
            && matches!(
                existing_caller.auth_proof,
                VerifiedA2aAuthProof::VerifiedX402 { .. }
            )
        {
            return Ok(Some(existing_caller.clone()));
        }

        let raw_proof_val = directives
            .get("x402PaymentProof")
            .or_else(|| directives.get("x402_payment_proof"))
            .or_else(|| directives.get("paymentSignature"))
            .or_else(|| directives.get("xPayment"));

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

        let proof: X402PaymentProof = if let Some(b64_hdr) = proof_val.as_str() {
            let hdr_name = if directives.get("xPayment").is_some() {
                "X-PAYMENT"
            } else {
                "PAYMENT-SIGNATURE"
            };
            X402PaymentProof::decode_header(hdr_name, b64_hdr)?
        } else {
            serde_json::from_value(proof_val.clone()).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!("invalid X402PaymentProof payload: {e}"))
            })?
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
        let proof_hash = ctx.x402_replay_ledger.verify_and_record_proof(
            &proof,
            &challenge,
            &key_rec.verifying_key,
            ctx.now_unix,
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

    if let Some(dpop_jws) = str_field(directives, &["dpopProof", "dpop_proof"]) {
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
        let caller_id = PrincipalId::parse(caller_id_str)?;
        let company_id = CompanyId::parse(company_id_str)?;
        let key_rec =
            ctx.sales_policy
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
        return Ok(Some(AuthenticatedCaller {
            caller_id,
            company_id,
            auth_proof: VerifiedA2aAuthProof::DpopBoundJwt {
                sub: caller_id_str.to_string(),
                aud: endpoint_url,
                jti: verified_dpop.claims.jti,
                cnf_jkt: verified_dpop.jkt,
            },
        }));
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

fn apply_working_step_with_context(
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    negotiated: &NegotiatedExtensions,
    task: &mut A2aTask,
    separated: &SeparatedMessagePayload,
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

    let verified_caller =
        match verify_inline_or_context_caller_auth(store, ctx, task, directives, needs_x402) {
            Ok(c) => c,
            Err(err) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("authentication proof verification failed: {err}")),
                );
            }
        };

    if let Some(ref c) = verified_caller {
        store
            .task_owners
            .entry(task.id.clone())
            .or_insert_with(|| (c.company_id.clone(), c.caller_id.clone()));
    }

    if needs_auth && verified_caller.is_none() {
        if was_resuming_auth_required {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("resumed auth-required task without verified cryptographic proof".to_string()),
            );
        }
        let endpoint_url = ctx
            .agent_card
            .effective_interfaces()
            .first()
            .map(|i| i.url.clone())
            .unwrap_or_else(|| "https://seller.example.com/a2a/v1/rpc".to_string());
        let (scheme, challenge_payload) = if needs_x402 {
            let chal = issue_and_store_x402_challenge(
                store,
                task,
                directives,
                &endpoint_url,
                ctx.now_unix,
            );
            (
                "x402",
                serde_json::to_value(&chal).unwrap_or_else(|_| json!({})),
            )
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
        let art_id = format!("{}-auth-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_auth_challenge_artifact(
            &art_id,
            scheme,
            challenge_payload,
            "Verified cryptographic DPoP or x402 payment signature required before proceeding",
        );
        task.artifacts.push(challenge_art);
        return task.transition_to(
            TaskState::AuthRequired,
            None,
            Some(format!("paused awaiting verified '{scheme}' proof")),
        );
    }

    // 3. Consequential AP2 Mandate + HITL Approval Gate (`RT-01`, `RT-02`)
    let prior_locked = store.is_security_locked(&task.context_id, Some(&task.id), ctx.now_unix);
    let effective_security_locked = prior_locked || negotiated.security_locked;
    if effective_security_locked {
        store.latch_security_lock(&task.context_id, &task.id, ctx.now_unix);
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
            let computed_hash = jcs_sha256_hex(directives).unwrap_or_else(|_| "0".repeat(64));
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
            task.artifacts.push(challenge_art);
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

        let gate_res = verify_ap2_checkout_gate_with_witness(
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
                task.artifacts.push(challenge_artifact);
                return task.transition_to(
                    TaskState::InputRequired,
                    None,
                    Some("paused awaiting Trusted-Surface HitlApprovalTicket".to_string()),
                );
            }
            Ok((SalesGateOutcome::Authorized { settlement_receipt }, Some(ap2_witness))) => {
                let has_x402 =
                    matches!(caller.auth_proof, VerifiedA2aAuthProof::VerifiedX402 { .. });
                let completion_witness = match decide_a2a_completion(
                    task.id.clone(),
                    to_kernel_lifecycle(task.status.state),
                    prior_locked,
                    negotiated.security_locked,
                    needs_auth,
                    true,
                    KernelSafetyTier::ConsequentialMandateGated,
                    Some(&ap2_witness),
                    has_x402,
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
                let hitl_verified = settlement_receipt.hitl_ticket_hash_sha256.is_some();
                task.artifacts.push(A2aArtifact {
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
                            "verifiedTaskId": completion_witness.task_id(),
                            "settlementReceipt": settlement_receipt,
                        }),
                        mime_type: Some("application/json".to_string()),
                    }],
                    metadata: None,
                    extensions: negotiated.active_extensions.clone(),
                });
                return task.transition_to(
                    TaskState::Completed,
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
    let has_x402 = verified_caller
        .as_ref()
        .is_some_and(|c| matches!(c.auth_proof, VerifiedA2aAuthProof::VerifiedX402 { .. }));
    let completion_witness = match decide_a2a_completion(
        task.id.clone(),
        to_kernel_lifecycle(task.status.state),
        prior_locked,
        negotiated.security_locked,
        needs_auth,
        has_auth,
        to_kernel_safety_tier(tier),
        None,
        has_x402,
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
    task.artifacts.push(A2aArtifact {
        artifact_id: art_id,
        name: Some("a2a.task_result".to_string()),
        description: Some("Completed non-consequential A2A sales task execution".to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "status": "completed",
                "action": action_name,
                "hitlVerified": false,
                "authVerified": has_auth,
                "verifiedTaskId": completion_witness.task_id(),
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: negotiated.active_extensions.clone(),
    });
    task.transition_to(
        TaskState::Completed,
        None,
        Some("non-consequential task completed cleanly".to_string()),
    )
}

/// Fail-closed evaluation step for legacy context-free [`handle_a2a_jsonrpc`] (`RT-01`):
/// - Never accepts self-asserted `hitlApproved`, unverified `hitlApprovalTicket`, or unverified
///   `authToken` strings.
/// - Pauses initial unverified auth/consequential requests in [`TaskState::AuthRequired`] /
///   [`TaskState::InputRequired`], and transitions any unverified resume or forged approval attempt
///   strictly to [`TaskState::Rejected`].
fn apply_working_step_without_context(
    task: &mut A2aTask,
    separated: &SeparatedMessagePayload,
    store_requires_auth: bool,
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
            json!({
                "header": "PAYMENT-REQUIRED",
                "caip2Network": str_field(directives, &["caip2Network", "caip2_network"]).unwrap_or("eip155:8453"),
                "asset": str_field(directives, &["currency", "asset"]).unwrap_or("USDC"),
                "amountMinor": directives.get("amountMinor").or_else(|| directives.get("amount_minor")).and_then(Value::as_u64).unwrap_or(100),
            })
        } else {
            json!({
                "header": "DPoP",
                "typ": "dpop+jwt",
                "alg": "EdDSA",
            })
        };
        let art_id = format!("{}-auth-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_auth_challenge_artifact(
            &art_id,
            scheme,
            challenge_payload,
            "Authentication or x402 payment signature required before proceeding",
        );
        task.artifacts.push(challenge_art);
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
        let computed_hash = jcs_sha256_hex(directives).unwrap_or_else(|_| "0".repeat(64));
        let checkout_hash = str_field(directives, &["checkoutHashSha256", "checkout_hash_sha256"])
            .unwrap_or(&computed_hash);

        let art_id = format!("{}-hitl-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_hitl_challenge_artifact(
            &art_id,
            checkout_hash,
            state_version,
            merchant_origin,
            action_name,
            "Explicit HITL approval ticket and AP2 PaymentMandate required for consequential sales action",
        );
        task.artifacts.push(challenge_art);
        return task.transition_to(
            TaskState::InputRequired,
            None,
            Some("paused awaiting HITL approval ticket".to_string()),
        );
    }

    let art_id = format!("{}-result-{}", task.id, task.artifacts.len() + 1);
    task.artifacts.push(A2aArtifact {
        artifact_id: art_id,
        name: Some("a2a.task_result".to_string()),
        description: Some("Completed non-consequential A2A discovery task".to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "status": "completed",
                "action": action_name,
                "hitlVerified": false,
                "authVerified": false,
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: Vec::new(),
    });
    task.transition_to(
        TaskState::Completed,
        None,
        Some("non-consequential task completed cleanly".to_string()),
    )
}

/// Processes a Google A2A v1.0 JSON-RPC 2.0 request against `store` with full cryptographic
/// [`A2aExecutionContext`] verification (`RT-01`, `RT-02`, `RT-16`, `RT-17`).
pub fn handle_a2a_jsonrpc_with_context(
    req: &Value,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid JSON-RPC version: expected '2.0'",
        );
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, "Missing string 'method'");
    };
    let params = req.get("params").unwrap_or(&Value::Null);

    let negotiated = match negotiate_a2a_extensions(ctx.agent_card, ctx.raw_extension_header) {
        Ok(neg) => neg,
        Err(e) => return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, &e.to_string()),
    };

    match method {
        "message/send" | "SendMessage" => {
            let Some(msg_val) = params.get("message") else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "message/send requires 'params.message'",
                );
            };
            let mut message: A2aMessage = match serde_json::from_value(msg_val.clone()) {
                Ok(m) => m,
                Err(e) => {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("invalid A2aMessage payload: {e}"),
                    );
                }
            };

            let target_task_id = message
                .task_id
                .clone()
                .or_else(|| {
                    params
                        .get("taskId")
                        .or_else(|| params.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .filter(|s| !s.trim().is_empty());

            let separated = separate_message_directives(&message, params.get("metadata"));

            if let Some(existing_id) = target_task_id {
                if !store.verify_task_access(&existing_id, ctx.caller.as_ref()) {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                }
                let Some(expected_ctx_id) =
                    store.get_task(&existing_id).map(|t| t.context_id.clone())
                else {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                };

                let previously_locked =
                    store.is_security_locked(&expected_ctx_id, Some(&existing_id), ctx.now_unix);
                if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                let supplied_ctx = message
                    .context_id
                    .as_deref()
                    .or_else(|| params.get("contextId").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if supplied_ctx != Some(expected_ctx_id.as_str()) {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!(
                            "non-empty matching contextId required when resuming task '{existing_id}'"
                        ),
                    );
                }

                let (was_input_required, was_auth_required, task_id_cl, task_ctx_cl) = {
                    let Some(task) = store.get_task_mut(&existing_id) else {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{existing_id}' not found"),
                        );
                    };
                    if task.status.state.is_terminal() {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_ILLEGAL_STATE,
                            &format!(
                                "A2A task '{}' is in immutable terminal state '{}'",
                                task.id,
                                task.status.state.as_kebab_str()
                            ),
                        );
                    }
                    let was_ir = task.status.state == TaskState::InputRequired;
                    let was_ar = task.status.state == TaskState::AuthRequired;
                    message.task_id = Some(task.id.clone());
                    message.context_id = Some(task.context_id.clone());
                    if let Err(e) = append_bounded_history(task, message) {
                        return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                    }
                    if task.status.state != TaskState::Working
                        && let Err(e) = task.transition_to(
                            TaskState::Working,
                            None,
                            Some("resumed task via message/send".to_string()),
                        )
                    {
                        return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                    }
                    (was_ir, was_ar, task.id.clone(), task.context_id.clone())
                };

                let mut task_owned = match store.tasks.remove(&task_id_cl) {
                    Some(t) => t,
                    None => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{existing_id}' not found"),
                        );
                    }
                };
                if negotiated.security_locked {
                    store.latch_security_lock(&task_ctx_cl, &task_id_cl, ctx.now_unix);
                }
                let step_res = apply_working_step_with_context(
                    store,
                    ctx,
                    &negotiated,
                    &mut task_owned,
                    &separated,
                    was_input_required,
                    was_auth_required,
                );
                let snapshot = task_owned.clone();
                store.tasks.insert(task_id_cl, task_owned);
                if let Err(e) = step_res {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            } else {
                let (task_id, context_id) = store.allocate_ids(message.context_id.as_deref());
                let previously_locked = store.is_security_locked(&context_id, None, ctx.now_unix);
                if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                if negotiated.security_locked {
                    store.latch_security_lock(&context_id, &task_id, ctx.now_unix);
                }
                if let Some(ref caller) = ctx.caller {
                    store.task_owners.insert(
                        task_id.clone(),
                        (caller.company_id.clone(), caller.caller_id.clone()),
                    );
                }

                message.task_id = Some(task_id.clone());
                message.context_id = Some(context_id.clone());

                let mut task = A2aTask::new_submitted(task_id, context_id);
                if let Err(e) = append_bounded_history(&mut task, message) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                if let Err(e) = task.transition_to(
                    TaskState::Working,
                    None,
                    Some("started task via message/send".to_string()),
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                if let Err(e) = apply_working_step_with_context(
                    store,
                    ctx,
                    &negotiated,
                    &mut task,
                    &separated,
                    false,
                    false,
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                let snapshot = task.clone();
                if let Err(e) = store.insert_task(task) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            }
        }
        "tasks/get" | "GetTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/get requires string 'params.id' (or 'params.taskId')",
                );
            };
            if !store.verify_task_access(task_id, ctx.caller.as_ref()) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            let Some(found) = store.get_task(task_id) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };

            let mut task_view = found.clone();
            if let Some(history_len_u64) = params
                .get("historyLength")
                .or_else(|| params.get("history_length"))
                .and_then(Value::as_u64)
            {
                let keep = usize::try_from(history_len_u64).unwrap_or(task_view.history.len());
                if keep < task_view.history.len() {
                    let start = task_view.history.len() - keep;
                    task_view.history = task_view.history.split_off(start);
                }
            }
            jsonrpc_ok(id, &task_view)
        }
        "tasks/cancel" | "CancelTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/cancel requires string 'params.id' (or 'params.taskId')",
                );
            };
            if !store.verify_task_access(task_id, ctx.caller.as_ref())
                || store.get_task(task_id).is_none()
            {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            match store.cancel_task(task_id) {
                Ok(canceled) => {
                    let snapshot = canceled.clone();
                    jsonrpc_ok(id, &snapshot)
                }
                Err(e) => jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string()),
            }
        }
        other => jsonrpc_err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Unsupported Google A2A JSON-RPC method '{other}'"),
        ),
    }
}

/// Legacy context-free JSON-RPC 2.0 handler (`message/send` / `SendMessage`,
/// `tasks/get` / `GetTask`, `tasks/cancel` / `CancelTask`).
///
/// **Fail-Closed Contract (`RT-01`):** Without [`A2aExecutionContext`], any consequential or
/// auth-gated task pauses at [`TaskState::InputRequired`] / [`TaskState::AuthRequired`] on initial
/// submission and transitions strictly to [`TaskState::Rejected`] if resumed or presented with
/// unverified mandates, tickets, or tokens. Use [`handle_a2a_jsonrpc_with_context`] for verified
/// AP2/HITL/DPoP/x402 settlement.
pub fn handle_a2a_jsonrpc(req: &Value, store: &mut A2aTaskStore) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid JSON-RPC version: expected '2.0'",
        );
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, "Missing string 'method'");
    };
    let params = req.get("params").unwrap_or(&Value::Null);

    match method {
        "message/send" | "SendMessage" => {
            let Some(msg_val) = params.get("message") else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "message/send requires 'params.message'",
                );
            };
            let mut message: A2aMessage = match serde_json::from_value(msg_val.clone()) {
                Ok(m) => m,
                Err(e) => {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("invalid A2aMessage payload: {e}"),
                    );
                }
            };

            let target_task_id = message
                .task_id
                .clone()
                .or_else(|| {
                    params
                        .get("taskId")
                        .or_else(|| params.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .filter(|s| !s.trim().is_empty());

            let separated = separate_message_directives(&message, params.get("metadata"));
            let store_requires_auth = store.require_bearer_or_x402_auth;

            if let Some(existing_id) = target_task_id {
                if !store.verify_task_access(&existing_id, None) {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                }
                let Some(task) = store.get_task_mut(&existing_id) else {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                };
                if task.status.state.is_terminal() {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_ILLEGAL_STATE,
                        &format!(
                            "A2A task '{}' is in immutable terminal state '{}'",
                            task.id,
                            task.status.state.as_kebab_str()
                        ),
                    );
                }
                let supplied_ctx = message
                    .context_id
                    .as_deref()
                    .or_else(|| params.get("contextId").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if supplied_ctx != Some(task.context_id.as_str()) {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!(
                            "non-empty matching contextId required when resuming task '{}'",
                            task.id
                        ),
                    );
                }

                let was_input_required = task.status.state == TaskState::InputRequired;
                let was_auth_required = task.status.state == TaskState::AuthRequired;
                message.task_id = Some(task.id.clone());
                message.context_id = Some(task.context_id.clone());
                if let Err(e) = append_bounded_history(task, message) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if task.status.state != TaskState::Working
                    && let Err(e) = task.transition_to(
                        TaskState::Working,
                        None,
                        Some("resumed task via message/send".to_string()),
                    )
                {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = apply_working_step_without_context(
                    task,
                    &separated,
                    store_requires_auth,
                    was_input_required,
                    was_auth_required,
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                let snapshot = task.clone();
                jsonrpc_ok(id, &snapshot)
            } else {
                let (task_id, context_id) = store.allocate_ids(message.context_id.as_deref());
                message.task_id = Some(task_id.clone());
                message.context_id = Some(context_id.clone());

                let mut task = A2aTask::new_submitted(task_id, context_id);
                if let Err(e) = append_bounded_history(&mut task, message) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = task.transition_to(
                    TaskState::Working,
                    None,
                    Some("started task via message/send".to_string()),
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = apply_working_step_without_context(
                    &mut task,
                    &separated,
                    store_requires_auth,
                    false,
                    false,
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                let snapshot = task.clone();
                if let Err(e) = store.insert_task(task) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            }
        }
        "tasks/get" | "GetTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/get requires string 'params.id' (or 'params.taskId')",
                );
            };
            if !store.verify_task_access(task_id, None) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            let Some(found) = store.get_task(task_id) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };

            let mut task_view = found.clone();
            if let Some(history_len_u64) = params
                .get("historyLength")
                .or_else(|| params.get("history_length"))
                .and_then(Value::as_u64)
            {
                let keep = usize::try_from(history_len_u64).unwrap_or(task_view.history.len());
                if keep < task_view.history.len() {
                    let start = task_view.history.len() - keep;
                    task_view.history = task_view.history.split_off(start);
                }
            }
            jsonrpc_ok(id, &task_view)
        }
        "tasks/cancel" | "CancelTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/cancel requires string 'params.id' (or 'params.taskId')",
                );
            };

            if !store.verify_task_access(task_id, None) || store.get_task(task_id).is_none() {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }

            match store.cancel_task(task_id) {
                Ok(canceled) => {
                    let snapshot = canceled.clone();
                    jsonrpc_ok(id, &snapshot)
                }
                Err(e) => jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string()),
            }
        }
        other => jsonrpc_err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Unsupported Google A2A JSON-RPC method '{other}'"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::WebMcpToolAnnotations;

    fn sample_projected_tools() -> Vec<ProjectedWebMcpTool> {
        vec![
            ProjectedWebMcpTool {
                name: "search_products".to_string(),
                title: "Search Seller Products".to_string(),
                description: "Read-only catalog search.".to_string(),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                annotations: WebMcpToolAnnotations {
                    read_only_hint: true,
                    untrusted_content_hint: true,
                    consequential_hint: false,
                    debugging: false,
                    autosubmit: None,
                },
                origin: "https://seller.example.com".to_string(),
                tool_id: None,
                frame_id: None,
                source_kind: WebMcpToolSourceKind::Imperative,
                schema_jcs_blake3: String::new(),
            },
            ProjectedWebMcpTool {
                name: "submit_purchase_order".to_string(),
                title: "Submit Purchase Order".to_string(),
                description: "Submits a binding enterprise order.".to_string(),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                annotations: WebMcpToolAnnotations {
                    read_only_hint: false,
                    untrusted_content_hint: false,
                    consequential_hint: true,
                    debugging: false,
                    autosubmit: None,
                },
                origin: "https://seller.example.com".to_string(),
                tool_id: None,
                frame_id: None,
                source_kind: WebMcpToolSourceKind::Imperative,
                schema_jcs_blake3: String::new(),
            },
            ProjectedWebMcpTool {
                name: "debug_dump_dom_state".to_string(),
                title: "Debug DOM State".to_string(),
                description: "Internal dev-only tool that must be filtered.".to_string(),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                annotations: WebMcpToolAnnotations {
                    read_only_hint: true,
                    untrusted_content_hint: false,
                    consequential_hint: false,
                    debugging: true,
                    autosubmit: None,
                },
                origin: "https://seller.example.com".to_string(),
                tool_id: None,
                frame_id: None,
                source_kind: WebMcpToolSourceKind::Imperative,
                schema_jcs_blake3: String::new(),
            },
        ]
    }

    #[test]
    fn agent_card_v1_roundtrips_protojson_and_supports_legacy_url_fallback()
    -> Result<(), WebMcpGateError> {
        let tools = sample_projected_tools();
        let card = build_seller_sales_agent_card(
            "Acme Enterprise Cloud",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            true,
            true,
            &tools,
        );
        card.validate()?;

        // Debugging tool must be filtered out; 4 canonical + 2 non-debug projected tools = 6 skills.
        assert_eq!(card.skills.len(), 6);
        assert!(
            !card.skills.iter().any(|s| s.id == "debug_dump_dom_state"),
            "debugging WebMCP tools must never leak into public AgentCard skills"
        );
        let po_skill = card.skills.iter().find(|s| s.id == "submit_purchase_order");
        assert!(po_skill.is_some());
        if let Some(skill) = po_skill {
            assert!(
                skill
                    .tags
                    .contains(&"safety:consequential_mandate_gated".to_string())
            );
            assert!(skill.tags.contains(&"ap2:mandate-required".to_string()));
        }

        let serialized =
            serde_json::to_value(&card).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            serialized["supportedInterfaces"][0]["protocolBinding"],
            "JSONRPC"
        );
        assert_eq!(
            serialized["supportedInterfaces"][0]["protocolVersion"],
            "1.0"
        );
        assert!(serialized.get("url").is_none());

        let roundtripped: AgentCard = serde_json::from_value(serialized)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(roundtripped, card);

        // Legacy v0.3 card with only top-level `url` ingests cleanly and synthesizes v1.0 interface.
        let legacy_v03: AgentCard = serde_json::from_value(json!({
            "name": "Legacy Seller v0.3",
            "description": "v0.3 card using top-level url",
            "version": "0.3.0",
            "url": "https://legacy.example.com/a2a",
            "defaultInputModes": ["application/json"],
            "defaultOutputModes": ["application/json"],
            "skills": []
        }))
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        legacy_v03.validate()?;
        let effective = legacy_v03.effective_interfaces();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].protocol_binding, ProtocolBinding::JsonRpc);
        assert_eq!(effective[0].protocol_version, "1.0");
        Ok(())
    }

    #[test]
    fn extension_negotiation_rejects_missing_required_and_latches_security_locked()
    -> Result<(), WebMcpGateError> {
        let required_card = build_seller_sales_agent_card(
            "Strict AP2 Seller",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            true,
            true,
            &[],
        );

        // Missing required AP2 extension MUST fail closed.
        assert!(matches!(
            negotiate_a2a_extensions(&required_card, None),
            Err(WebMcpGateError::A2aProtocolError(_))
        ));
        assert!(matches!(
            negotiate_a2a_extensions(&required_card, Some(EXT_UCP_REFERENCE_2026)),
            Err(WebMcpGateError::A2aProtocolError(_))
        ));

        // Supplying required AP2 + x402 activates both, echoes only supported URIs, and locks UCP-E-000006.
        let header =
            format!("{EXT_UCP_AP2_MANDATE}, {EXT_X402_V2}, https://unknown.example.org/ext/v9");
        let negotiated = negotiate_a2a_extensions(&required_card, Some(&header))?;
        assert!(negotiated.ap2_mandate_active);
        assert!(negotiated.x402_active);
        assert!(negotiated.security_locked);
        assert_eq!(
            negotiated.ucp_registry_id.as_deref(),
            Some(UCP_REGISTRY_ID_AP2)
        );
        assert_eq!(
            negotiated.active_extensions,
            vec![EXT_UCP_AP2_MANDATE.to_string(), EXT_X402_V2.to_string()]
        );

        // Once security_locked, downgrading on an optional card fails closed.
        let optional_card = build_seller_sales_agent_card(
            "Hybrid Seller",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            false,
            false,
            &[],
        );
        let unlocked = negotiate_a2a_extensions(&optional_card, None)?;
        assert!(!unlocked.security_locked);
        assert!(matches!(
            unlocked.verify_no_downgrade(true),
            Err(WebMcpGateError::A2aProtocolError(_))
        ));
        Ok(())
    }

    #[test]
    fn task_state_serializes_kebab_case_and_deserializes_protojson_aliases()
    -> Result<(), WebMcpGateError> {
        let pairs = [
            (
                TaskState::Submitted,
                "\"submitted\"",
                "\"TASK_STATE_SUBMITTED\"",
            ),
            (TaskState::Working, "\"working\"", "\"TASK_STATE_WORKING\""),
            (
                TaskState::InputRequired,
                "\"input-required\"",
                "\"TASK_STATE_INPUT_REQUIRED\"",
            ),
            (
                TaskState::AuthRequired,
                "\"auth-required\"",
                "\"TASK_STATE_AUTH_REQUIRED\"",
            ),
            (
                TaskState::Completed,
                "\"completed\"",
                "\"TASK_STATE_COMPLETED\"",
            ),
            (TaskState::Failed, "\"failed\"", "\"TASK_STATE_FAILED\""),
            (
                TaskState::Rejected,
                "\"rejected\"",
                "\"TASK_STATE_REJECTED\"",
            ),
            (
                TaskState::Canceled,
                "\"canceled\"",
                "\"TASK_STATE_CANCELED\"",
            ),
        ];

        for (state, expected_kebab, proto_alias) in pairs {
            let ser = serde_json::to_string(&state)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(ser, expected_kebab);

            let from_kebab: TaskState = serde_json::from_str(expected_kebab)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            let from_proto: TaskState = serde_json::from_str(proto_alias)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(from_kebab, state);
            assert_eq!(from_proto, state);
        }
        Ok(())
    }

    #[test]
    fn jsonrpc_lifecycle_enforces_hitl_pause_resume_completion_and_terminal_immutability()
    -> Result<(), WebMcpGateError> {
        use crate::sales::{
            SalesLineItem, SalesPaymentRail, VCT_CART_MANDATE_V1, VCT_INTENT_MANDATE_V1,
            VCT_PAYMENT_MANDATE_V1,
        };

        let seed = [0x42_u8; 32];
        let buyer = Ed25519Identity::derive_scoped("webmcp-gate.a2a.test", "buyer-01", &seed);
        let merchant = Ed25519Identity::derive_scoped("webmcp-gate.a2a.test", "merchant-01", &seed);
        let hitl_surface =
            Ed25519Identity::derive_scoped("webmcp-gate.a2a.test", "hitl-ui-01", &seed);
        let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.a2a.test", "gate-01", &seed);

        let card = build_seller_sales_agent_card(
            "Acme Enterprise Cloud",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            true,
            true,
            &[],
        );
        let ext_hdr = format!("{EXT_UCP_AP2_MANDATE}, {EXT_AP2_A2A_V1}");

        let webmcp_policy = WebMcpGatePolicy {
            cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/a2a-1".to_string(),
            allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
            read_only_only_mvp: false,
            enable_ap2_gated_sales: true,
            ..WebMcpGatePolicy::default()
        };
        let mut sales_policy = SalesGatePolicy {
            enable_ap2_gated_sales: true,
            require_security_locked_ucp: true,
            allow_autonomous_hnp: false,
            hnp_spend_ceiling_minor: 0,
            ..SalesGatePolicy::default()
        };
        let company_id = CompanyId::parse("tenant_acme_corp")?;
        let buyer_agent_id = PrincipalId::parse("buyer_sales_agent")?;
        let merchant_id = PrincipalId::parse("merchant_cloud_01")?;
        let seller_origin = CanonicalOrigin::parse("https://seller.example.com")?;
        sales_policy.bind_buyer_identity(
            &buyer,
            company_id.clone(),
            BTreeSet::from([buyer_agent_id.clone()]),
        );
        sales_policy.bind_merchant_identity(
            &merchant,
            merchant_id,
            BTreeSet::from([seller_origin]),
        );
        sales_policy
            .bind_hitl_surface_identity(&hitl_surface, BTreeSet::from([company_id.clone()]));

        let mut idem_ledger = IdempotencyLedger::new();
        let mut x402_ledger = X402ReplayLedger::new();
        let rep_ledger = ReputationLedger::new();
        let rep_policy = ReputationTrustPolicy::default();
        let mut worm_log = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
        let projected_map = BTreeMap::new();
        let mut store = A2aTaskStore::new();

        let auth_caller = AuthenticatedCaller {
            caller_id: buyer_agent_id,
            company_id,
            auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
                signer_kid: buyer.kid().to_string(),
            },
        };

        let mut intent = IntentMandate {
            vct: VCT_INTENT_MANDATE_V1.to_string(),
            mandate_id: "intent-a2a-001".to_string(),
            buyer_agent_id: "buyer_sales_agent".to_string(),
            buyer_company_id: "tenant_acme_corp".to_string(),
            allowed_merchants: BTreeSet::from(["merchant_cloud_01".to_string()]),
            max_amount_minor: 50_000,
            currency: "USD".to_string(),
            allowed_categories: BTreeSet::from(["saas_seats".to_string()]),
            human_present: true,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            nonce: "nonce-a2a-001".to_string(),
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let intent_hash = intent.sign_with(&buyer)?;

        let mut cart = CartMandate {
            vct: VCT_CART_MANDATE_V1.to_string(),
            cart_id: "cart-a2a-001".to_string(),
            quote_id: "quote-a2a-001".to_string(),
            intent_hash_sha256: intent_hash.clone(),
            merchant_id: "merchant_cloud_01".to_string(),
            merchant_origin: "https://seller.example.com".to_string(),
            state_version: 3,
            line_items: vec![SalesLineItem {
                sku: "SKU-ENT-SEAT".to_string(),
                name: "Enterprise Seat Annual".to_string(),
                category: "saas_seats".to_string(),
                quantity: 2,
                unit_price_minor: 10_000,
                subtotal_minor: 20_000,
            }],
            discount_minor: 500,
            tax_minor: 250,
            total_amount_minor: 19_750,
            currency: "USD".to_string(),
            expires_at_unix: 1_700_003_600,
            accepted_proposal_hash_sha256: None,
            negotiated_terms: None,
            merchant_kid: String::new(),
            merchant_authorization_jws: String::new(),
            buyer_kid: String::new(),
            buyer_confirmation_jws: String::new(),
        };
        let checkout_hash = cart.sign_dual(&merchant, &buyer)?;
        let tx_id = cart.transaction_id()?;

        let mut payment = PaymentMandate {
            vct: VCT_PAYMENT_MANDATE_V1.to_string(),
            mandate_id: "pay-a2a-001".to_string(),
            transaction_id: tx_id,
            checkout_hash_sha256: checkout_hash.clone(),
            intent_hash_sha256: intent_hash,
            payee_merchant_id: "merchant_cloud_01".to_string(),
            payment_amount_minor: 19_750,
            currency: "USD".to_string(),
            payment_rail: SalesPaymentRail::CardNetworkAp2,
            payment_instrument_ref: "tok_ap2_card_9f8a7b6c".to_string(),
            human_present: true,
            hitl_ticket_hash: None,
            idempotency_key: "idem-a2a-001".to_string(),
            issued_at_unix: 1_700_000_010,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        payment.sign_with(&buyer)?;

        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(&ext_hdr),
            caller: Some(auth_caller),
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem_ledger,
            x402_replay_ledger: &mut x402_ledger,
            reputation_ledger: &rep_ledger,
            reputation_policy: &rep_policy,
            worm_log: &mut worm_log,
            gate_signer: &gate_signer,
            projected_tools: &projected_map,
            now_unix: 1_700_000_100,
        };

        // 1. Consequential checkout without HITL ticket pauses in `input-required` with challenge artifact.
        let send_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "msg-1",
                    "role": "user",
                    "parts": [
                        {
                            "kind": "data",
                            "data": {
                                "action": "sales.checkout.complete",
                                "intentMandate": intent,
                                "cartMandate": cart,
                                "paymentMandate": payment,
                                "stateVersion": 3
                            }
                        }
                    ]
                }
            }
        });
        let resp1 = handle_a2a_jsonrpc_with_context(&send_req, &mut store, &mut ctx);
        assert_eq!(resp1["result"]["status"]["state"], "input-required");
        assert_eq!(
            resp1["result"]["artifacts"][0]["name"],
            "ap2.hitl_challenge"
        );
        let task_id = resp1["result"]["id"].as_str().unwrap_or("").to_string();
        let context_id = resp1["result"]["contextId"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(task_id.starts_with("task-") && task_id.len() == 37);

        // 2. tasks/get (`GetTask` v1.0 alias) retrieves the paused task cleanly for the owning caller.
        let get_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "GetTask",
            "params": { "id": task_id }
        });
        let get_resp = handle_a2a_jsonrpc_with_context(&get_req, &mut store, &mut ctx);
        assert_eq!(get_resp["result"]["status"]["state"], "input-required");

        // Unauthenticated or cross-tenant `tasks/get` returns uniform -32001 (`RT-16`).
        let unauth_get = handle_a2a_jsonrpc(&get_req, &mut store);
        assert_eq!(unauth_get["error"]["code"], A2A_ERR_TASK_NOT_FOUND);

        // 3. Wrong or missing contextId on resume is rejected.
        let wrong_ctx_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": "msg-bad-ctx",
                    "role": "user",
                    "taskId": task_id,
                    "contextId": "ctx-spoofed",
                    "parts": [{ "text": "resume" }]
                }
            }
        });
        let wrong_ctx_resp = handle_a2a_jsonrpc_with_context(&wrong_ctx_req, &mut store, &mut ctx);
        assert_eq!(wrong_ctx_resp["error"]["code"], JSONRPC_INVALID_PARAMS);

        // 4. Resuming with matching taskId + contextId + real signed HitlApprovalTicket completes and appends WORM receipt!
        let mut ticket = HitlApprovalTicket {
            ticket_id: "hitl-a2a-001".to_string(),
            checkout_hash_sha256: checkout_hash,
            state_version: 3,
            merchant_origin: "https://seller.example.com".to_string(),
            tool_name: "sales.checkout.complete".to_string(),
            approver_id: "human_cfo_01".to_string(),
            issued_at_unix: 1_700_000_050,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let ticket_hash = ticket.sign_with(&hitl_surface)?;
        payment.hitl_ticket_hash = Some(ticket_hash);
        payment.sign_with(&buyer)?;

        let resume_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "msg-2",
                    "role": "user",
                    "taskId": task_id,
                    "contextId": context_id,
                    "parts": [
                        {
                            "kind": "data",
                            "data": {
                                "action": "sales.checkout.complete",
                                "intentMandate": intent,
                                "cartMandate": cart,
                                "paymentMandate": payment,
                                "hitlApprovalTicket": ticket,
                                "stateVersion": 3
                            }
                        }
                    ]
                }
            }
        });
        let resume_resp = handle_a2a_jsonrpc_with_context(&resume_req, &mut store, &mut ctx);
        assert_eq!(resume_resp["result"]["status"]["state"], "completed");
        assert_eq!(ctx.worm_log.tree_size(), 1);

        // 5. Terminal state immutability: neither tasks/cancel nor message/send can mutate a completed task!
        let cancel_completed = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tasks/cancel",
            "params": { "id": task_id }
        });
        let cancel_err = handle_a2a_jsonrpc_with_context(&cancel_completed, &mut store, &mut ctx);
        assert_eq!(cancel_err["error"]["code"], A2A_ERR_ILLEGAL_STATE);

        let send_completed = json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "msg-3",
                    "role": "user",
                    "taskId": task_id,
                    "contextId": context_id,
                    "parts": [{ "kind": "text", "text": "try reopen" }]
                }
            }
        });
        let reopen_err = handle_a2a_jsonrpc_with_context(&send_completed, &mut store, &mut ctx);
        assert_eq!(reopen_err["error"]["code"], A2A_ERR_ILLEGAL_STATE);
        Ok(())
    }

    #[test]
    fn rt01_rejects_self_asserted_hitl_approved_fake_tickets_camelcase_bypass_and_data_override()
    -> Result<(), WebMcpGateError> {
        let mut store = A2aTaskStore::new();

        // 1. Self-asserted `"hitlApproved": true` MUST be rejected (`TaskState::Rejected`).
        let self_assert_req = json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{
                        "kind": "data",
                        "data": {
                            "action": "sales.checkout.complete",
                            "hitlApproved": true
                        }
                    }]
                }
            }
        });
        let r1 = handle_a2a_jsonrpc(&self_assert_req, &mut store);
        assert_eq!(r1["result"]["status"]["state"], "rejected");

        // 2. Fake string `"hitlApprovalTicket": "jws-signed-ticket"` MUST be rejected.
        let fake_ticket_req = json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{
                        "kind": "data",
                        "data": {
                            "action": "sales.checkout.complete",
                            "hitlApprovalTicket": "jws-signed-ticket",
                            "paymentMandate": "jws-signed-payment"
                        }
                    }]
                }
            }
        });
        let r2 = handle_a2a_jsonrpc(&fake_ticket_req, &mut store);
        assert_eq!(r2["result"]["status"]["state"], "rejected");

        // 3. camelCase `"completeCheckout"` and unknown `"customWireFunds"` MUST classify fail-closed as consequential!
        for action in ["completeCheckout", "COMPLETE_CHECKOUT", "customWireFunds"] {
            let camel_req = json!({
                "jsonrpc": "2.0",
                "id": 103,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "parts": [{ "kind": "data", "data": { "action": action } }]
                    }
                }
            });
            let r3 = handle_a2a_jsonrpc(&camel_req, &mut store);
            assert_eq!(
                r3["result"]["status"]["state"], "input-required",
                "expected consequential HITL challenge for '{action}'"
            );
        }

        // 4. `A2aPart::Data` attempting to overwrite `params.metadata.action` (`complete_checkout` -> `sales.catalog.search`) MUST reject!
        let override_req = json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "message/send",
            "params": {
                "metadata": { "action": "complete_checkout" },
                "message": {
                    "role": "user",
                    "parts": [{
                        "kind": "data",
                        "data": { "action": "sales.catalog.search" }
                    }]
                }
            }
        });
        let r4 = handle_a2a_jsonrpc(&override_req, &mut store);
        assert_eq!(r4["result"]["status"]["state"], "rejected");

        // 5. Raw CRLF control characters in `X-A2A-Extensions` MUST fail closed before `.trim()` (`RT-38`).
        let card = build_seller_sales_agent_card(
            "Strict Seller",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            false,
            false,
            &[],
        );
        assert!(
            negotiate_a2a_extensions(&card, Some(&format!("{EXT_UCP_AP2_MANDATE}\r\n"))).is_err()
        );

        Ok(())
    }

    #[test]
    fn jsonrpc_supports_auth_required_x402_challenge_and_cancel_of_paused_task() {
        let mut store = A2aTaskStore::new().with_require_auth(true);

        let send_req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": "m-auth-1",
                    "role": "user",
                    "parts": [
                        {
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireX402": true,
                                "caip2Network": "eip155:8453",
                                "amountMinor": 250
                            }
                        }
                    ]
                }
            }
        });
        let resp = handle_a2a_jsonrpc(&send_req, &mut store);
        assert_eq!(resp["result"]["status"]["state"], "auth-required");
        assert_eq!(resp["result"]["artifacts"][0]["name"], "a2a.auth_challenge");
        let task_id = resp["result"]["id"].as_str().unwrap_or("").to_string();

        // Canceling a paused (`auth-required`) task transitions cleanly to `canceled`, and subsequent cancel fails closed.
        let cancel_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "CancelTask",
            "params": { "taskId": task_id }
        });
        let cancel_resp = handle_a2a_jsonrpc(&cancel_req, &mut store);
        assert_eq!(cancel_resp["result"]["status"]["state"], "canceled");

        let second_cancel = handle_a2a_jsonrpc(&cancel_req, &mut store);
        assert_eq!(second_cancel["error"]["code"], A2A_ERR_ILLEGAL_STATE);
    }

    #[test]
    fn exhaustive_8x8_state_matrix_and_protojson_parts_and_security_schemes()
    -> Result<(), WebMcpGateError> {
        let all_states = [
            TaskState::Submitted,
            TaskState::Working,
            TaskState::InputRequired,
            TaskState::AuthRequired,
            TaskState::Completed,
            TaskState::Failed,
            TaskState::Rejected,
            TaskState::Canceled,
        ];

        // Terminal states must have ZERO outgoing transitions across all 8 target states.
        for term in [
            TaskState::Completed,
            TaskState::Failed,
            TaskState::Rejected,
            TaskState::Canceled,
        ] {
            assert!(term.is_terminal());
            assert!(!term.is_paused());
            for target in all_states {
                assert!(
                    !term.can_transition_to(target),
                    "terminal state {term:?} must not transition to {target:?}"
                );
            }
        }

        // Non-terminal legal/illegal edges.
        assert!(TaskState::Submitted.can_transition_to(TaskState::Working));
        assert!(!TaskState::Submitted.can_transition_to(TaskState::InputRequired));
        assert!(!TaskState::Submitted.can_transition_to(TaskState::AuthRequired));
        assert!(TaskState::Working.can_transition_to(TaskState::InputRequired));
        assert!(TaskState::Working.can_transition_to(TaskState::AuthRequired));
        assert!(TaskState::InputRequired.is_paused());
        assert!(TaskState::AuthRequired.is_paused());
        assert!(TaskState::InputRequired.can_transition_to(TaskState::Working));
        assert!(TaskState::AuthRequired.can_transition_to(TaskState::Working));
        assert!(!TaskState::InputRequired.can_transition_to(TaskState::AuthRequired));

        // ProtocolBinding all 3 bindings roundtrip.
        for (binding, wire) in [
            (ProtocolBinding::JsonRpc, "\"JSONRPC\""),
            (ProtocolBinding::HttpJson, "\"HTTP+JSON\""),
            (ProtocolBinding::Grpc, "\"GRPC\""),
        ] {
            let s = serde_json::to_string(&binding)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(s, wire);
            let parsed: ProtocolBinding = serde_json::from_str(&s)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(parsed, binding);
        }
        assert!(serde_json::from_str::<ProtocolBinding>("\"SOAP\"").is_err());

        // SecurityScheme variants + ProtoJSON oneof A2aPart (`text`, `data`, `file`) deserialization.
        let schemes: BTreeMap<String, SecurityScheme> = serde_json::from_value(json!({
            "apiKeyHdr": { "type": "apiKey", "in": "header", "name": "X-API-Key" },
            "mtls": { "type": "mutualTLS", "description": "mTLS client cert" },
            "oidc": { "type": "openIdConnect", "openIdConnectUrl": "https://id.example.com/.well-known/openid-configuration" },
            "oauth": { "type": "oauth2", "flows": { "clientCredentials": { "tokenUrl": "https://id.example.com/token", "scopes": {} } } }
        }))
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(schemes.len(), 4);

        let parts: Vec<A2aPart> = serde_json::from_value(json!([
            { "text": "hello protojson" },
            { "data": { "sku": "ENT-1" }, "mimeType": "application/json" },
            { "file": { "name": "quote.pdf", "mimeType": "application/pdf", "uri": "https://seller.example.com/q.pdf" } }
        ]))
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(parts.len(), 3);

        // Declarative form tool projection tags autosubmit:false and human_staged tier.
        let decl_tool = ProjectedWebMcpTool {
            name: "checkout_staged_form".to_string(),
            title: String::new(),
            description: "Human-staged checkout form without toolautosubmit.".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: WebMcpToolAnnotations::default(),
            origin: "https://seller.example.com".to_string(),
            tool_id: None,
            frame_id: None,
            source_kind: WebMcpToolSourceKind::DeclarativeForm {
                autosubmit: false,
                backend_node_id: Some(42),
            },
            schema_jcs_blake3: String::new(),
        };
        let projected = project_webmcp_tools_to_agent_skills(&[decl_tool]);
        assert_eq!(projected.len(), 1);
        assert!(
            projected[0]
                .tags
                .contains(&"safety:human_staged_form_or_cart_draft".to_string())
        );
        assert!(projected[0].tags.contains(&"autosubmit:false".to_string()));

        // JSON-RPC error branches + rejected/failed task states + historyLength truncation.
        let mut store = A2aTaskStore::new();
        assert_eq!(
            handle_a2a_jsonrpc(
                &json!({"jsonrpc": "1.0", "id": 1, "method": "tasks/get"}),
                &mut store
            )["error"]["code"],
            JSONRPC_INVALID_REQUEST
        );
        assert_eq!(
            handle_a2a_jsonrpc(
                &json!({"jsonrpc": "2.0", "id": 1, "method": "unknown/op"}),
                &mut store
            )["error"]["code"],
            JSONRPC_METHOD_NOT_FOUND
        );
        assert_eq!(
            handle_a2a_jsonrpc(
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"id": "missing"}}),
                &mut store
            )["error"]["code"],
            A2A_ERR_TASK_NOT_FOUND
        );

        let reject_resp = handle_a2a_jsonrpc(
            &json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "parts": [{ "data": { "decision": "reject" } }]
                    }
                }
            }),
            &mut store,
        );
        assert_eq!(reject_resp["result"]["status"]["state"], "rejected");

        let fail_resp = handle_a2a_jsonrpc(
            &json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "parts": [{ "data": { "failTask": true } }]
                    }
                }
            }),
            &mut store,
        );
        assert_eq!(fail_resp["result"]["status"]["state"], "failed");
        Ok(())
    }
}
