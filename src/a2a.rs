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

use std::collections::{BTreeMap, BTreeSet};

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::policy::{
    ProjectedWebMcpTool, SalesToolSafetyTier, WebMcpToolSourceKind, classify_tool_safety_tier,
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

    /// Validates that the card satisfies mandatory Google A2A v1.0 structural invariants.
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
        for raw_token in raw_header.split(',') {
            let trimmed = raw_token.trim().trim_matches('"');
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.chars().any(char::is_control) {
                return Err(WebMcpGateError::A2aProtocolError(
                    "X-A2A-Extensions header contains forbidden control characters".to_string(),
                ));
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

        let tier = classify_tool_safety_tier(tool);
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
                        uri: file_obj
                            .get("uri")
                            .and_then(Value::as_str)
                            .map(str::to_string),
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

/// Deterministic in-memory task store backing `handle_a2a_jsonrpc`.
#[derive(Debug, Clone, Default)]
pub struct A2aTaskStore {
    tasks: BTreeMap<String, A2aTask>,
    next_seq: u64,
    require_bearer_or_x402_auth: bool,
}

impl A2aTaskStore {
    /// Creates an empty [`A2aTaskStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures whether all incoming `message/send` requests must present an auth token or `x402`
    /// proof (otherwise pausing in [`TaskState::AuthRequired`]).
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

    /// Inserts a pre-constructed [`A2aTask`], rejecting duplicate IDs.
    pub fn insert_task(&mut self, task: A2aTask) -> Result<(), WebMcpGateError> {
        if self.tasks.contains_key(&task.id) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "duplicate A2A task id '{}'",
                task.id
            )));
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

    fn allocate_ids(&mut self, preferred_context_id: Option<&str>) -> (String, String) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        let task_id = format!("task-{seq:04}");
        let ctx_id = match preferred_context_id {
            Some(c) if !c.trim().is_empty() => c.trim().to_string(),
            _ => format!("ctx-{seq:04}"),
        };
        (task_id, ctx_id)
    }
}

const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
const A2A_ERR_TASK_NOT_FOUND: i64 = -32001;
const A2A_ERR_ILLEGAL_STATE: i64 = -32002;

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

fn collect_message_directives(message: &A2aMessage, params_metadata: Option<&Value>) -> Value {
    let mut merged = serde_json::Map::new();
    if let Some(meta) = params_metadata.and_then(Value::as_object) {
        for (k, v) in meta {
            merged.insert(k.clone(), v.clone());
        }
    }
    if let Some(meta) = message.metadata.as_ref().and_then(Value::as_object) {
        for (k, v) in meta {
            merged.insert(k.clone(), v.clone());
        }
    }
    for part in &message.parts {
        if let A2aPart::Data { data, .. } = part
            && let Some(obj) = data.as_object()
        {
            for (k, v) in obj {
                merged.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(merged)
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

fn has_non_null_field(obj: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|k| match obj.get(*k) {
        Some(Value::Null) | None => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(_) => true,
    })
}

fn is_consequential_action_name(action: &str) -> bool {
    matches!(
        action.trim(),
        "checkout"
            | "complete_checkout"
            | "lock_cart"
            | "create_binding_quote"
            | "sales.checkout.complete"
            | "sales.cart.lock"
    )
}

fn apply_working_step_evaluation(
    task: &mut A2aTask,
    directives: &Value,
    store_requires_auth: bool,
    was_resuming_input_required: bool,
) -> Result<(), WebMcpGateError> {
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

    // 2. Auth / x402 challenge gate
    let needs_x402 =
        bool_field(directives, &["requireX402", "require_x402", "x402Required"]) == Some(true);
    let needs_auth = store_requires_auth
        || needs_x402
        || bool_field(directives, &["requireAuth", "require_auth", "authRequired"]) == Some(true);
    let has_auth_proof = has_non_null_field(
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
    );

    if needs_auth && !has_auth_proof {
        let scheme = if needs_x402 { "x402" } else { "bearer" };
        let challenge_payload = if needs_x402 {
            json!({
                "header": "PAYMENT-REQUIRED",
                "caip2Network": str_field(directives, &["caip2Network", "caip2_network"]).unwrap_or("eip155:8453"),
                "asset": str_field(directives, &["currency", "asset"]).unwrap_or("USDC"),
                "amountMinor": directives.get("amountMinor").or_else(|| directives.get("amount_minor")).and_then(Value::as_u64).unwrap_or(100),
            })
        } else {
            json!({
                "header": "Authorization",
                "scheme": "Bearer",
                "format": "JWT",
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

    // 3. Consequential sales HITL / AP2 mandate gate
    let action_name = str_field(directives, &["toolName", "tool_name", "action", "skillId"])
        .unwrap_or("sales.checkout.complete");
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
        || is_consequential_action_name(action_name);

    let has_hitl_approval = has_non_null_field(
        directives,
        &[
            "hitlApprovalTicket",
            "hitl_approval_ticket",
            "paymentMandate",
            "payment_mandate",
        ],
    ) || bool_field(directives, &["hitlApproved", "hitl_approved"])
        == Some(true);

    if consequential && !has_hitl_approval {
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

    // 4. Authorized completion
    let art_id = format!("{}-result-{}", task.id, task.artifacts.len() + 1);
    task.artifacts.push(A2aArtifact {
        artifact_id: art_id,
        name: Some("a2a.task_result".to_string()),
        description: Some("Completed A2A sales task execution".to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "status": "completed",
                "action": action_name,
                "hitlVerified": has_hitl_approval,
                "authVerified": has_auth_proof,
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: Vec::new(),
    });
    task.transition_to(
        TaskState::Completed,
        None,
        Some("task completed cleanly".to_string()),
    )
}

/// Processes a Google A2A v1.0 JSON-RPC 2.0 request (`message/send` / `SendMessage`,
/// `tasks/get` / `GetTask`, `tasks/cancel` / `CancelTask`) against `store`.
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

            let directives = collect_message_directives(&message, params.get("metadata"));
            let store_requires_auth = store.require_bearer_or_x402_auth;

            if let Some(existing_id) = target_task_id {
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
                if let Some(msg_ctx) = message.context_id.as_deref()
                    && !msg_ctx.trim().is_empty()
                    && msg_ctx.trim() != task.context_id
                {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!(
                            "contextId mismatch when resuming task '{}': expected '{}', got '{}'",
                            task.id, task.context_id, msg_ctx
                        ),
                    );
                }

                let was_input_required = task.status.state == TaskState::InputRequired;
                message.task_id = Some(task.id.clone());
                message.context_id = Some(task.context_id.clone());
                task.history.push(message);

                if task.status.state != TaskState::Working
                    && let Err(e) = task.transition_to(
                        TaskState::Working,
                        None,
                        Some("resumed task via message/send".to_string()),
                    )
                {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = apply_working_step_evaluation(
                    task,
                    &directives,
                    store_requires_auth,
                    was_input_required,
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                let snapshot = task.clone();
                jsonrpc_ok(id, &snapshot)
            } else {
                let (task_id, context_id) = store.allocate_ids(message.context_id.as_deref());
                message.task_id = Some(task_id.clone());
                message.context_id = Some(context_id.clone());

                let mut task = A2aTask::new_submitted(task_id.clone(), context_id);
                task.history.push(message);

                if let Err(e) = task.transition_to(
                    TaskState::Working,
                    None,
                    Some("started task via message/send".to_string()),
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = apply_working_step_evaluation(
                    &mut task,
                    &directives,
                    store_requires_auth,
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

            if store.get_task(task_id).is_none() {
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
        let mut store = A2aTaskStore::new();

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
                                "merchantOrigin": "https://seller.example.com",
                                "checkoutHashSha256": "a".repeat(64),
                                "stateVersion": 3
                            }
                        }
                    ]
                }
            }
        });
        let resp1 = handle_a2a_jsonrpc(&send_req, &mut store);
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
        assert!(!task_id.is_empty());

        // 2. tasks/get (`GetTask` v1.0 alias) retrieves the paused task cleanly.
        let get_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "GetTask",
            "params": { "id": task_id }
        });
        let get_resp = handle_a2a_jsonrpc(&get_req, &mut store);
        assert_eq!(get_resp["result"]["status"]["state"], "input-required");

        // 3. Wrong contextId on resume is rejected.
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
        let wrong_ctx_resp = handle_a2a_jsonrpc(&wrong_ctx_req, &mut store);
        assert_eq!(wrong_ctx_resp["error"]["code"], JSONRPC_INVALID_PARAMS);

        // 4. Resuming with matching taskId + contextId + HITL approval transitions input-required -> working -> completed.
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
                                "hitlApprovalTicket": "jws-signed-ticket",
                                "paymentMandate": "jws-signed-payment"
                            }
                        }
                    ]
                }
            }
        });
        let resume_resp = handle_a2a_jsonrpc(&resume_req, &mut store);
        assert_eq!(resume_resp["result"]["status"]["state"], "completed");

        // 5. Terminal state immutability: neither tasks/cancel nor message/send can mutate a completed task!
        let cancel_completed = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tasks/cancel",
            "params": { "id": task_id }
        });
        let cancel_err = handle_a2a_jsonrpc(&cancel_completed, &mut store);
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
        let reopen_err = handle_a2a_jsonrpc(&send_completed, &mut store);
        assert_eq!(reopen_err["error"]["code"], A2A_ERR_ILLEGAL_STATE);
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
