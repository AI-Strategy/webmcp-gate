use std::collections::{BTreeMap, BTreeSet};

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;

use crate::error::WebMcpGateError;
use crate::policy::{
    ProjectedWebMcpTool, SalesToolSafetyTier, WebMcpToolSourceKind, classify_tool_safety_tier,
};
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};
use crate::verified_kernel::{
    KernelSafetyTier, KernelToolSourceKind, classify_tool_safety_tier_kernel,
};

use super::*;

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
        // Inspect raw `X-A2A-Extensions` BEFORE `.trim()` or `.split(',')` (`RT-38`).
        if !raw_header.is_ascii()
            || has_invisible_bidi_or_control(raw_header)
            || raw_header.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "X-A2A-Extensions header contains forbidden control, invisible, or non-ASCII characters"
                    .to_string(),
            ));
        }
        for raw_token in raw_header.split(',') {
            let trimmed = raw_token.trim().trim_matches('"');
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.chars().any(|c| c.is_ascii_whitespace()) {
                return Err(WebMcpGateError::A2aProtocolError(format!(
                    "X-A2A-Extensions URI token '{trimmed}' contains interior whitespace"
                )));
            }
            if requested_set.insert(trimmed.to_string()) {
                requested_extensions.push(trimmed.to_string());
            }
        }
    }

    let mut supported_uris = BTreeSet::new();
    for ext in &card.capabilities.extensions {
        if !ext.uri.is_ascii()
            || has_invisible_bidi_or_control(&ext.uri)
            || ext.uri.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "AgentCard capability extension URI contains forbidden control characters"
                    .to_string(),
            ));
        }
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
        signatures: Vec::new(),
    }
}
