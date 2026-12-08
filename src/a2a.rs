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
//! - **Cryptographically Wired Complete Mediation (`v0.4.0` — `RT-01`, `RT-16`, `RT-17`, `RT-21`, `RT-38`, `SOTA-09`):**
//!   JSON-presence and self-asserted `"hitlApproved": true` shortcuts are eliminated. Consequential
//!   and authenticated A2A transitions require [`handle_a2a_jsonrpc_with_context`] carrying an
//!   [`A2aExecutionContext`] that verifies RFC 9449 DPoP / `x402` caller proofs, enforces strict
//!   tenant/principal `(CompanyId, PrincipalId)` task ownership (`RT-16`), persists monotonic
//!   `UCP-E-000006` `security_locked` latches across snapshot deserialization and RPC calls (`RT-17`),
//!   propagates mid-chain workflow failure taints ("Pizza Coupon Guard", `RT-21`), signs/verifies
//!   `AgentCard` detached JWS signatures (`SOTA-09`), isolates control metadata from untrusted
//!   `A2aPart::Data` overrides, classifies actions fail-closed through the verified kernel safety
//!   lattice, and requires an [`AdmittedAp2Settlement`] + [`AdmittedA2aCompletion`] kernel witness
//!   before entering `TaskState::Completed`.
//! - **Wave 3 Task/Pause Bounds, `x402` Header Parity & SSRF/Header Guards (`v0.4.0` — `RT-35`, `RT-36`, `RT-38`):**
//!   - `RT-35`: [`A2aTaskStore`] enforces [`MAX_A2A_TASKS`] (`4,096`, with true monotonic-sequence
//!     LRU eviction of terminal tasks and fail-closed [`WebMcpGateError::CapacityExceeded`] when
//!     all slots are non-terminal), [`MAX_A2A_TASK_HISTORY`] (`64` messages/task),
//!     [`MAX_A2A_TASK_ARTIFACTS`] (`32` artifacts/task), [`MAX_A2A_PAUSE_CYCLES`] (`8`
//!     `InputRequired`/`AuthRequired` pauses/task, preventing infinite pause-resume loops), and
//!     zero-clone `historyLength` view slicing on `tasks/get`.
//!   - `RT-36`: Inline A2A `x402` authentication enforces `paymentSignature` <-> `V2` and
//!     `xPayment` <-> `V1` header/field parity and routes proofs through
//!     [`X402PaymentProof::verify_against_challenge_with_ledger`].
//!   - `RT-38`: [`validate_external_https_url`] blocks non-HTTPS schemes, userinfo, backslashes,
//!     control/whitespace chars, single-label internal hosts, pure-integer/octal/hex/shorthand IPv4,
//!     and all loopback, RFC 1918, link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), CGNAT
//!     (`100.64.0.0/10`), ULA (`fc00::/7`), unspecified, multicast, and `::ffff:...` IPv6-mapped
//!     IPv4 literals across [`AgentCard::validate`], [`A2aPart::File`], and metadata; [`A2aMessage`]
//!     enforces strict `user`/`agent` [`A2aRole`]s; [`A2aPart`] rejects unknown fields and multi-arm
//!     oneof polyglots; and [`negotiate_a2a_extensions`] rejects raw C0/C1 control characters
//!     (`\r`, `\n`) *before* `.trim()`.

use std::collections::{BTreeMap, BTreeSet};

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};

use crate::attestation::{
    CheckpointedMerkleWormLog, Ed25519Identity, JwsArtifactTyp, JwsHeader,
    verify_detached_jws_with_typ, verify_dpop_proof,
};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::policy::{
    ProjectedWebMcpTool, SalesToolSafetyTier, WebMcpGatePolicy, WebMcpToolSourceKind,
    classify_tool_safety_tier,
};
use crate::reputation::{ReputationLedger, ReputationTrustPolicy};
use crate::sales::{
    Ap2CheckoutGateInput, Ap2CheckoutSecurityContext, CartMandate, HitlApprovalTicket,
    IdempotencyLedger, IntentMandate, PaymentMandate, SalesGateOutcome, SalesGatePolicy,
    SdJwtDisclosure, X402Challenge, X402PaymentProof, X402ProtocolVersion, X402ReplayLedger,
    reject_confused_deputy_metadata, verify_ap2_checkout_gate_extended,
};
use crate::types::{
    BoundedLruMap, CanonicalHex64, CanonicalOrigin, CompanyId, PrincipalId, ProvenanceRecord,
};
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};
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

/// Maximum tasks retained simultaneously in [`A2aTaskStore`] (`RT-35`).
pub const MAX_A2A_TASKS: usize = 4_096;

/// Maximum conversational history messages retained on a single [`A2aTask`] (`RT-35`).
pub const MAX_A2A_TASK_HISTORY: usize = 64;

/// Maximum artifacts retained on a single [`A2aTask`] (`RT-35`).
pub const MAX_A2A_TASK_ARTIFACTS: usize = 32;

/// Maximum `InputRequired` / `AuthRequired` pause cycles allowed on a single [`A2aTask`] (`RT-35`).
pub const MAX_A2A_PAUSE_CYCLES: usize = 8;

/// Maximum state transition records allowed on a single [`A2aTask`] (`RT-35`).
pub const MAX_A2A_STATE_TRANSITIONS: usize = 64;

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
    let (protected_b64, sig_b64) = detached_jws.split_once("..").ok_or_else(|| {
        WebMcpGateError::A2aProtocolError(
            "expected RFC 7515 Appendix F detached JWS ('<protected>..<signature>')".to_string(),
        )
    })?;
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

        match verify_detached_jws_with_typ(
            &candidate_jws,
            &unsigned,
            expected_vk_bytes,
            JwsArtifactTyp::A2aAgentCard,
        ) {
            Ok(hdr) => {
                if hdr.kid != sig_entry.signer_kid {
                    return Err(WebMcpGateError::A2aProtocolError(format!(
                        "AgentCardSignature JWS header kid '{}' != signerKid '{}'",
                        hdr.kid, sig_entry.signer_kid
                    )));
                }
                return Ok(hdr);
            }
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

impl A2aPart {
    /// Validates external HTTPS file URIs on [`A2aPart::File`] (`RT-38`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if let Self::File {
            uri: Some(u),
            name,
            mime_type,
            ..
        } = self
        {
            validate_external_https_url(u)?;
            if let Some(n) = name
                && (has_invisible_bidi_or_control(n) || n.chars().any(is_any_control_char))
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "A2aPart::File 'name' contains forbidden control characters".to_string(),
                ));
            }
            if let Some(m) = mime_type
                && (has_invisible_bidi_or_control(m) || m.chars().any(is_any_control_char))
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "A2aPart::File 'mimeType' contains forbidden control characters".to_string(),
                ));
            }
        }
        Ok(())
    }
}

fn ensure_only_allowed_part_keys<E: serde::de::Error>(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
    ctx_label: &str,
) -> Result<(), E> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(E::custom(format!(
                "{ctx_label} contains unknown or polyglot field '{k}' (RT-38)"
            )));
        }
    }
    if let Some(meta) = obj.get("metadata")
        && !meta.is_null()
    {
        reject_confused_deputy_metadata(meta).map_err(E::custom)?;
    }
    Ok(())
}

fn parse_a2a_file_part_fields<E: serde::de::Error>(
    source: &serde_json::Map<String, Value>,
) -> Result<A2aPart, E> {
    let name = match source.get("name") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| E::custom("A2aPart(file) 'name' must be a string"))?
                .to_string(),
        ),
    };
    let mime_val = source.get("mimeType").or_else(|| source.get("mime_type"));
    let mime_type = match mime_val {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| E::custom("A2aPart(file) 'mimeType' must be a string"))?
                .to_string(),
        ),
    };
    let uri = match source.get("uri") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| E::custom("A2aPart(file) 'uri' must be a string"))?;
            validate_external_https_url(s).map_err(E::custom)?;
            Some(s.to_string())
        }
    };
    let b64_val = source
        .get("bytesB64")
        .or_else(|| source.get("bytes_b64"))
        .or_else(|| source.get("bytes"));
    let bytes_b64 = match b64_val {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| E::custom("A2aPart(file) 'bytesB64' must be a string"))?
                .to_string(),
        ),
    };
    let part = A2aPart::File {
        name,
        mime_type,
        uri,
        bytes_b64,
    };
    part.validate().map_err(E::custom)?;
    Ok(part)
}

impl<'de> Deserialize<'de> for A2aPart {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = Value::deserialize(deserializer)?;
        let Some(obj) = val.as_object() else {
            return Err(D::Error::custom("A2aPart must be a JSON object"));
        };

        let kind = match (obj.get("kind"), obj.get("type")) {
            (Some(k), None) => Some(
                k.as_str()
                    .ok_or_else(|| D::Error::custom("A2aPart 'kind' must be a string"))?,
            ),
            (None, Some(t)) => Some(
                t.as_str()
                    .ok_or_else(|| D::Error::custom("A2aPart 'type' must be a string"))?,
            ),
            (Some(k), Some(t)) => {
                let ks = k
                    .as_str()
                    .ok_or_else(|| D::Error::custom("A2aPart 'kind' must be a string"))?;
                let ts = t
                    .as_str()
                    .ok_or_else(|| D::Error::custom("A2aPart 'type' must be a string"))?;
                if ks != ts {
                    return Err(D::Error::custom(
                        "A2aPart conflicting 'kind' and 'type' discriminators",
                    ));
                }
                Some(ks)
            }
            (None, None) => None,
        };

        match kind {
            Some("text") => {
                ensure_only_allowed_part_keys(
                    obj,
                    &["kind", "type", "text", "metadata"],
                    "A2aPart(text)",
                )?;
                let text = obj
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or_else(|| D::Error::custom("A2aPart(text) missing string field 'text'"))?;
                Ok(Self::Text {
                    text: text.to_string(),
                })
            }
            Some("data") => {
                ensure_only_allowed_part_keys(
                    obj,
                    &["kind", "type", "data", "mimeType", "mime_type", "metadata"],
                    "A2aPart(data)",
                )?;
                let data = obj
                    .get("data")
                    .cloned()
                    .ok_or_else(|| D::Error::custom("A2aPart(data) missing field 'data'"))?;
                let mime_type = match obj.get("mimeType").or_else(|| obj.get("mime_type")) {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| {
                                D::Error::custom("A2aPart(data) 'mimeType' must be a string")
                            })?
                            .to_string(),
                    ),
                };
                Ok(Self::Data { data, mime_type })
            }
            Some("file") => {
                if let Some(nested_val) = obj.get("file") {
                    ensure_only_allowed_part_keys(
                        obj,
                        &["kind", "type", "file", "metadata"],
                        "A2aPart(file)",
                    )?;
                    let file_obj = nested_val.as_object().ok_or_else(|| {
                        D::Error::custom("A2aPart(file) nested 'file' must be a JSON object")
                    })?;
                    ensure_only_allowed_part_keys(
                        file_obj,
                        &[
                            "name",
                            "mimeType",
                            "mime_type",
                            "uri",
                            "bytesB64",
                            "bytes_b64",
                            "bytes",
                        ],
                        "A2aPart(file.file)",
                    )?;
                    parse_a2a_file_part_fields(file_obj)
                } else {
                    ensure_only_allowed_part_keys(
                        obj,
                        &[
                            "kind",
                            "type",
                            "name",
                            "mimeType",
                            "mime_type",
                            "uri",
                            "bytesB64",
                            "bytes_b64",
                            "bytes",
                            "metadata",
                        ],
                        "A2aPart(file)",
                    )?;
                    parse_a2a_file_part_fields(obj)
                }
            }
            Some(other) => Err(D::Error::custom(format!("unknown A2aPart kind '{other}'"))),
            None => {
                // Google A2A v1.0 ProtoJSON oneof (`{"text": "..."}` | `{"data": {...}}` | `{"file": {...}}`)
                let arm_count = usize::from(obj.contains_key("text"))
                    + usize::from(obj.contains_key("data"))
                    + usize::from(obj.contains_key("file"));
                if arm_count > 1 {
                    return Err(D::Error::custom(
                        "A2aPart ProtoJSON oneof cannot specify multiple arms ('text'/'data'/'file') simultaneously (RT-38)",
                    ));
                }
                if obj.contains_key("text") {
                    ensure_only_allowed_part_keys(
                        obj,
                        &["text", "metadata"],
                        "A2aPart(oneof text)",
                    )?;
                    let text = obj.get("text").and_then(Value::as_str).ok_or_else(|| {
                        D::Error::custom("A2aPart(oneof text) 'text' must be a string")
                    })?;
                    return Ok(Self::Text {
                        text: text.to_string(),
                    });
                }
                if let Some(data) = obj.get("data") {
                    ensure_only_allowed_part_keys(
                        obj,
                        &["data", "mimeType", "mime_type", "metadata"],
                        "A2aPart(oneof data)",
                    )?;
                    let mime_type = match obj.get("mimeType").or_else(|| obj.get("mime_type")) {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(
                            v.as_str()
                                .ok_or_else(|| {
                                    D::Error::custom(
                                        "A2aPart(oneof data) 'mimeType' must be a string",
                                    )
                                })?
                                .to_string(),
                        ),
                    };
                    return Ok(Self::Data {
                        data: data.clone(),
                        mime_type,
                    });
                }
                if let Some(file_val) = obj.get("file") {
                    ensure_only_allowed_part_keys(
                        obj,
                        &["file", "metadata"],
                        "A2aPart(oneof file)",
                    )?;
                    let file_obj = file_val.as_object().ok_or_else(|| {
                        D::Error::custom("A2aPart(oneof file) 'file' must be a JSON object")
                    })?;
                    ensure_only_allowed_part_keys(
                        file_obj,
                        &[
                            "name",
                            "mimeType",
                            "mime_type",
                            "uri",
                            "bytesB64",
                            "bytes_b64",
                            "bytes",
                        ],
                        "A2aPart(oneof file.file)",
                    )?;
                    return parse_a2a_file_part_fields(file_obj);
                }
                Err(D::Error::custom(
                    "A2aPart object must specify 'kind' ('text' | 'data' | 'file') or ProtoJSON oneof field",
                ))
            }
        }
    }
}

fn normalize_a2a_message_role(raw: &str) -> Result<&'static str, WebMcpGateError> {
    if raw.is_empty()
        || raw != raw.trim()
        || has_invisible_bidi_or_control(raw)
        || raw.chars().any(is_any_control_char)
    {
        return Err(WebMcpGateError::A2aProtocolError(
            "A2aMessage 'role' must be trimmed printable 'user' or 'agent' without control characters (RT-38)"
                .to_string(),
        ));
    }
    match raw {
        "user" | "ROLE_USER" => Ok("user"),
        "agent" | "ROLE_AGENT" => Ok("agent"),
        other => Err(WebMcpGateError::A2aProtocolError(format!(
            "invalid A2aMessage role '{other}': expected strict 'user' or 'agent' (RT-38)"
        ))),
    }
}

/// Conversational or structured M2M message exchanged inside an [`A2aTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aMessage {
    #[serde(default)]
    pub message_id: String,
    pub role: String,
    pub parts: Vec<A2aPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl A2aMessage {
    /// Validates strict `user` / `agent` role membership, non-empty parts, external HTTPS file URIs,
    /// ID control-character hygiene, and confused-deputy metadata guards (`RT-38`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let _ = normalize_a2a_message_role(&self.role)?;
        if self.parts.is_empty() {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aMessage requires at least one part in 'parts'".to_string(),
            ));
        }
        if self.message_id.len() > 256
            || has_invisible_bidi_or_control(&self.message_id)
            || self.message_id.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aMessage 'messageId' exceeds 256 bytes or contains control characters"
                    .to_string(),
            ));
        }
        if let Some(ref tid) = self.task_id
            && (tid.len() > 256
                || has_invisible_bidi_or_control(tid)
                || tid.chars().any(is_any_control_char))
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aMessage 'taskId' exceeds 256 bytes or contains control characters".to_string(),
            ));
        }
        if let Some(ref cid) = self.context_id
            && (cid.len() > 256
                || has_invisible_bidi_or_control(cid)
                || cid.chars().any(is_any_control_char))
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aMessage 'contextId' exceeds 256 bytes or contains control characters"
                    .to_string(),
            ));
        }
        for part in &self.parts {
            part.validate()?;
        }
        if let Some(ref meta) = self.metadata {
            reject_confused_deputy_metadata(meta)?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for A2aMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawA2aMessage {
            #[serde(default, alias = "message_id")]
            message_id: String,
            role: String,
            parts: Vec<A2aPart>,
            #[serde(default, alias = "task_id")]
            task_id: Option<String>,
            #[serde(default, alias = "context_id")]
            context_id: Option<String>,
            #[serde(default)]
            metadata: Option<Value>,
        }

        let raw = RawA2aMessage::deserialize(deserializer)?;
        let canonical_role = normalize_a2a_message_role(&raw.role)
            .map_err(D::Error::custom)?
            .to_string();
        let msg = Self {
            message_id: raw.message_id,
            role: canonical_role,
            parts: raw.parts,
            task_id: raw.task_id,
            context_id: raw.context_id,
            metadata: raw.metadata,
        };
        msg.validate().map_err(D::Error::custom)?;
        Ok(msg)
    }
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

impl A2aArtifact {
    /// Validates non-empty `artifact_id`, part file URLs, extension URIs, and metadata (`RT-38`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.artifact_id.trim().is_empty()
            || self.artifact_id.len() > 256
            || has_invisible_bidi_or_control(&self.artifact_id)
            || self.artifact_id.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aArtifact 'artifactId' must be 1..=256 non-control characters".to_string(),
            ));
        }
        for part in &self.parts {
            part.validate()?;
        }
        if let Some(ref meta) = self.metadata {
            reject_confused_deputy_metadata(meta)?;
        }
        for ext in &self.extensions {
            validate_external_https_url(ext)?;
        }
        Ok(())
    }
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

/// Cryptographically pinned mid-chain workflow step failure taint ("Pizza Coupon Guard", `RT-21`).
///
/// Any non-empty failure taint recorded on an [`A2aTask`] or `context_id` permanently forbids
/// autonomous Human-Not-Present (`HNP`) checkout settlement until a human countersigns a
/// [`HitlApprovalTicket`] explicitly acknowledging every `failure_hash_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MidChainFailureTaint {
    #[serde(alias = "failed_step")]
    pub failed_step: String,
    #[serde(alias = "failure_hash_sha256")]
    pub failure_hash_sha256: String,
}

impl MidChainFailureTaint {
    /// Constructs a validated [`MidChainFailureTaint`] with an explicit 64-hex SHA-256 failure digest.
    pub fn new(
        failed_step: impl Into<String>,
        failure_hash_sha256: impl Into<String>,
    ) -> Result<Self, WebMcpGateError> {
        let taint = Self {
            failed_step: failed_step.into(),
            failure_hash_sha256: failure_hash_sha256.into(),
        };
        taint.validate()?;
        Ok(taint)
    }

    /// Computes a canonical RFC 8785 JCS SHA-256 failure digest over `(failed_step, failure_detail)`
    /// and seals a validated [`MidChainFailureTaint`] (`RT-21`).
    pub fn seal(
        failed_step: impl Into<String>,
        failure_detail: &Value,
    ) -> Result<Self, WebMcpGateError> {
        let step_str = failed_step.into();
        let trimmed = step_str.trim();
        if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(WebMcpGateError::A2aProtocolError(
                "MidChainFailureTaint 'failed_step' must be 1..=256 non-control characters"
                    .to_string(),
            ));
        }
        let digest = jcs_sha256_hex(&json!({
            "failedStep": trimmed,
            "detail": failure_detail,
        }))?;
        Ok(Self {
            failed_step: trimmed.to_string(),
            failure_hash_sha256: digest,
        })
    }

    /// Validates `failed_step` syntax and canonical 64-lowercase-hex `failure_hash_sha256`.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let trimmed = self.failed_step.trim();
        if trimmed.is_empty()
            || trimmed != self.failed_step
            || trimmed.len() > 256
            || trimmed.chars().any(char::is_control)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "MidChainFailureTaint 'failed_step' must be 1..=256 trimmed non-control characters"
                    .to_string(),
            ));
        }
        let _ = CanonicalHex64::parse(&self.failure_hash_sha256).map_err(|e| {
            WebMcpGateError::A2aProtocolError(format!(
                "MidChainFailureTaint invalid failure_hash_sha256: {e}"
            ))
        })?;
        Ok(())
    }
}

/// Google A2A v1.0 stateful task object managed by [`A2aTaskStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aTask {
    pub id: String,
    pub context_id: String,
    pub status: TaskStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<A2aArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<A2aMessage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_transitions: Vec<TaskStateTransition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    /// Tenant company bound at task creation / initial authentication (`RT-16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_company_id: Option<CompanyId>,
    /// Caller principal bound at task creation / initial authentication (`RT-16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_caller_id: Option<PrincipalId>,
    /// Monotonic `UCP-E-000006` session security lock (`RT-17`).
    #[serde(default)]
    pub security_locked: bool,
    /// Tracks whether AP2/UCP mandate mode has been activated on this task (`RT-17`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ap2_mandate_active: bool,
    /// Unacknowledged mid-chain workflow failure taints ("Pizza Coupon Guard", `RT-21`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mid_chain_failure_taints: Vec<MidChainFailureTaint>,
}

impl<'de> Deserialize<'de> for A2aTask {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawA2aTask {
            id: String,
            #[serde(alias = "context_id")]
            context_id: String,
            status: TaskStatus,
            #[serde(default)]
            artifacts: Vec<A2aArtifact>,
            #[serde(default)]
            history: Vec<A2aMessage>,
            #[serde(default, alias = "state_transitions")]
            state_transitions: Vec<TaskStateTransition>,
            #[serde(default)]
            metadata: Option<Value>,
            #[serde(default, alias = "owner_company_id")]
            owner_company_id: Option<CompanyId>,
            #[serde(default, alias = "owner_caller_id")]
            owner_caller_id: Option<PrincipalId>,
            #[serde(default, alias = "security_locked")]
            security_locked: bool,
            #[serde(default, alias = "ap2_mandate_active")]
            ap2_mandate_active: bool,
            #[serde(default, alias = "mid_chain_failure_taints")]
            mid_chain_failure_taints: Vec<MidChainFailureTaint>,
        }

        let raw = RawA2aTask::deserialize(deserializer)?;
        let has_ap2_artifact = raw.artifacts.iter().any(|art| {
            art.extensions
                .iter()
                .any(|u| is_ap2_mandate_extension_uri(u))
        });
        let task = Self {
            id: raw.id,
            context_id: raw.context_id,
            status: raw.status,
            artifacts: raw.artifacts,
            history: raw.history,
            state_transitions: raw.state_transitions,
            metadata: raw.metadata,
            owner_company_id: raw.owner_company_id,
            owner_caller_id: raw.owner_caller_id,
            security_locked: raw.security_locked,
            ap2_mandate_active: raw.ap2_mandate_active || has_ap2_artifact,
            mid_chain_failure_taints: raw.mid_chain_failure_taints,
        };
        task.validate_snapshot_invariants()
            .map_err(D::Error::custom)?;
        Ok(task)
    }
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
            owner_company_id: None,
            owner_caller_id: None,
            security_locked: false,
            ap2_mandate_active: false,
            mid_chain_failure_taints: Vec::new(),
        }
    }

    /// Creates a new task initialized in [`TaskState::Submitted`] and immediately bound to an
    /// authenticated tenant `(company_id, caller_id)` (`RT-16`).
    #[must_use]
    pub fn new_submitted_for_owner(
        id: impl Into<String>,
        context_id: impl Into<String>,
        company_id: CompanyId,
        caller_id: PrincipalId,
    ) -> Self {
        let mut task = Self::new_submitted(id, context_id);
        task.owner_company_id = Some(company_id);
        task.owner_caller_id = Some(caller_id);
        task
    }

    /// Binds `(company_id, caller_id)` onto an unowned task, rejecting cross-tenant rebinding
    /// fail-closed (`RT-16`).
    pub fn bind_owner(
        &mut self,
        company_id: CompanyId,
        caller_id: PrincipalId,
    ) -> Result<(), WebMcpGateError> {
        match (&self.owner_company_id, &self.owner_caller_id) {
            (Some(existing_co), Some(existing_id)) => {
                if existing_co != &company_id || existing_id != &caller_id {
                    return Err(WebMcpGateError::A2aProtocolError(format!(
                        "A2aTask '{}' owner cannot be rebound across tenants/callers (RT-16)",
                        self.id
                    )));
                }
                Ok(())
            }
            (None, None) => {
                self.owner_company_id = Some(company_id);
                self.owner_caller_id = Some(caller_id);
                Ok(())
            }
            _ => Err(WebMcpGateError::A2aProtocolError(
                "corrupted partial A2aTask owner state".to_string(),
            )),
        }
    }

    /// Monotonically latches `security_locked = true` (and `ap2_mandate_active` when `ap2_active`
    /// is `true`) (`UCP-E-000006`, `RT-17`).
    pub fn latch_security_lock(&mut self, ap2_active: bool) {
        self.security_locked = true;
        if ap2_active {
            self.ap2_mandate_active = true;
        }
    }

    /// Appends a validated [`MidChainFailureTaint`] onto this task, deduplicating by
    /// `failure_hash_sha256` ("Pizza Coupon Guard", `RT-21`).
    pub fn record_mid_chain_failure(
        &mut self,
        taint: MidChainFailureTaint,
    ) -> Result<(), WebMcpGateError> {
        taint.validate()?;
        if !self
            .mid_chain_failure_taints
            .iter()
            .any(|t| t.failure_hash_sha256 == taint.failure_hash_sha256)
        {
            self.mid_chain_failure_taints.push(taint);
        }
        Ok(())
    }

    /// Returns all deduplicated unacknowledged 64-hex failure digests on this task (`RT-21`).
    #[must_use]
    pub fn unacknowledged_failure_hashes(&self) -> Vec<String> {
        self.mid_chain_failure_taints
            .iter()
            .map(|t| t.failure_hash_sha256.clone())
            .collect()
    }

    /// Counts how many times this task has entered a paused state (`InputRequired` or
    /// `AuthRequired`) across its lifecycle (`RT-35`).
    #[must_use]
    pub fn pause_cycle_count(&self) -> usize {
        let recorded = self
            .state_transitions
            .iter()
            .filter(|t| t.to.is_paused())
            .count();
        if recorded == 0 && self.status.state.is_paused() {
            1
        } else {
            recorded
        }
    }

    /// Appends a validated [`A2aArtifact`] onto this task, enforcing [`MAX_A2A_TASK_ARTIFACTS`]
    /// (`32`) fail-closed (`RT-35`, `RT-38`).
    pub fn push_artifact(&mut self, artifact: A2aArtifact) -> Result<(), WebMcpGateError> {
        artifact.validate()?;
        if self.artifacts.len() >= MAX_A2A_TASK_ARTIFACTS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.artifacts".to_string(),
                limit: MAX_A2A_TASK_ARTIFACTS,
            });
        }
        self.artifacts.push(artifact);
        Ok(())
    }

    /// Validates task structural, capacity (`MAX_A2A_TASK_HISTORY`, `MAX_A2A_TASK_ARTIFACTS`,
    /// `MAX_A2A_PAUSE_CYCLES`, `MAX_A2A_STATE_TRANSITIONS`), owner-pairing (`RT-16`), UCP security-lock
    /// (`RT-17`), and confused-deputy metadata (`RT-38`) invariants.
    pub fn validate_snapshot_invariants(&self) -> Result<(), WebMcpGateError> {
        if self.id.trim().is_empty()
            || self.context_id.trim().is_empty()
            || self.id.len() > 256
            || self.context_id.len() > 256
            || has_invisible_bidi_or_control(&self.id)
            || has_invisible_bidi_or_control(&self.context_id)
            || self.id.chars().any(is_any_control_char)
            || self.context_id.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aTask 'id' and 'contextId' must be 1..=256 non-control characters".to_string(),
            ));
        }
        if self.owner_company_id.is_some() != self.owner_caller_id.is_some() {
            return Err(WebMcpGateError::A2aProtocolError(
                "invalid A2aTask snapshot: ownerCompanyId and ownerCallerId must both be present or both absent (RT-16)"
                    .to_string(),
            ));
        }
        let has_ap2_artifact = self.artifacts.iter().any(|art| {
            art.extensions
                .iter()
                .any(|u| is_ap2_mandate_extension_uri(u))
        });
        if (self.ap2_mandate_active || has_ap2_artifact) && !self.security_locked {
            return Err(WebMcpGateError::A2aProtocolError(
                "invalid A2aTask snapshot: ap2MandateActive requires securityLocked=true (UCP-E-000006, RT-17)"
                    .to_string(),
            ));
        }
        if self.history.len() > MAX_A2A_TASK_HISTORY {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.history".to_string(),
                limit: MAX_A2A_TASK_HISTORY,
            });
        }
        if self.artifacts.len() > MAX_A2A_TASK_ARTIFACTS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.artifacts".to_string(),
                limit: MAX_A2A_TASK_ARTIFACTS,
            });
        }
        if self.state_transitions.len() > MAX_A2A_STATE_TRANSITIONS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.state_transitions".to_string(),
                limit: MAX_A2A_STATE_TRANSITIONS,
            });
        }
        if self.pause_cycle_count() > MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        for (idx, tr) in self.state_transitions.iter().enumerate() {
            if !tr.from.can_transition_to(tr.to) {
                return Err(WebMcpGateError::A2aProtocolError(format!(
                    "invalid A2aTask state_transitions[{idx}]: '{}' -> '{}'",
                    tr.from.as_kebab_str(),
                    tr.to.as_kebab_str()
                )));
            }
            if let Some(next_tr) = self.state_transitions.get(idx + 1)
                && tr.to != next_tr.from
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "discontinuous A2aTask state_transitions chain".to_string(),
                ));
            }
        }
        if let Some(last_tr) = self.state_transitions.last()
            && last_tr.to != self.status.state
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aTask final state_transitions target does not match status.state".to_string(),
            ));
        }
        if let Some(ref status_msg) = self.status.message {
            status_msg.validate()?;
        }
        for msg in &self.history {
            msg.validate()?;
        }
        for art in &self.artifacts {
            art.validate()?;
        }
        if let Some(ref meta) = self.metadata {
            reject_confused_deputy_metadata(meta)?;
        }
        for taint in &self.mid_chain_failure_taints {
            taint.validate()?;
        }
        Ok(())
    }

    /// Transitions the task to `next_state`, rejecting illegal, post-terminal, or bounded
    /// pause-loop (`> 8` pauses, `RT-35`) transitions fail-closed.
    pub fn transition_to(
        &mut self,
        next_state: TaskState,
        status_message: Option<A2aMessage>,
        reason: Option<String>,
    ) -> Result<(), WebMcpGateError> {
        if let Some(ref msg) = status_message {
            msg.validate()?;
        }
        let current = self.status.state;
        if !current.can_transition_to(next_state) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "illegal A2A task state transition on '{}': '{}' -> '{}'",
                self.id,
                current.as_kebab_str(),
                next_state.as_kebab_str()
            )));
        }
        if next_state.is_paused() && self.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        if self.state_transitions.len() >= MAX_A2A_STATE_TRANSITIONS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.state_transitions".to_string(),
                limit: MAX_A2A_STATE_TRANSITIONS,
            });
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

    fn force_reject_terminal(&mut self, reason: String) {
        if self.status.state.is_terminal() {
            return;
        }
        let current = self.status.state;
        if self.state_transitions.len() < MAX_A2A_STATE_TRANSITIONS
            && current.can_transition_to(TaskState::Rejected)
        {
            self.state_transitions.push(TaskStateTransition {
                from: current,
                to: TaskState::Rejected,
                reason: Some(reason),
            });
        }
        self.status.state = TaskState::Rejected;
    }
}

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

impl A2aExecutionContext<'_> {
    /// Verifies an RFC 9449 Ed25519 DPoP proof (`typ = "dpop+jwt"`) against the registered
    /// `(company_id, caller_id, signer_kid)` Buyer key record and this context's [`AgentCard`]
    /// endpoint URL (`htu`), enforcing bounded `jti` anti-replay in `store` and binding `self.caller`
    /// to [`VerifiedA2aAuthProof::DpopBoundJwt`] (`SOTA-09`).
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_dpop_caller(
        &mut self,
        store: &mut A2aTaskStore,
        caller_id_str: &str,
        company_id_str: &str,
        signer_kid: &str,
        dpop_jws: &str,
        access_token: Option<&str>,
        http_method: &str,
    ) -> Result<AuthenticatedCaller, WebMcpGateError> {
        let endpoint_url = self
            .agent_card
            .effective_interfaces()
            .first()
            .map(|i| i.url.clone())
            .unwrap_or_else(|| "https://seller.example.com/a2a/v1/rpc".to_string());
        let caller_id = PrincipalId::parse(caller_id_str)?;
        let company_id = CompanyId::parse(company_id_str)?;
        let key_rec =
            self.sales_policy
                .resolve_bound_buyer_key(signer_kid, &company_id, &caller_id)?;
        let expected_jkt =
            crate::attestation::compute_ed25519_jwk_thumbprint_rfc7638(&key_rec.verifying_key)?;
        let verified_dpop = verify_dpop_proof(
            dpop_jws,
            http_method,
            &endpoint_url,
            access_token,
            Some(&expected_jkt),
            self.now_unix,
            300,
            &mut store.dpop_jti_cache,
        )?;
        let auth_caller = AuthenticatedCaller {
            caller_id,
            company_id,
            auth_proof: VerifiedA2aAuthProof::DpopBoundJwt {
                sub: caller_id_str.to_string(),
                aud: endpoint_url,
                jti: verified_dpop.claims.jti,
                cnf_jkt: verified_dpop.jkt,
            },
        };
        self.caller = Some(auth_caller.clone());
        Ok(auth_caller)
    }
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
/// [`handle_a2a_jsonrpc`] (`RT-01`, `RT-16`, `RT-17`, `RT-21`, `RT-35`).
#[derive(Debug, Clone)]
pub struct A2aTaskStore {
    tasks: BTreeMap<String, A2aTask>,
    task_touch_seq: BTreeMap<String, u64>,
    touch_clock: u64,
    max_tasks: usize,
    task_owners: BTreeMap<String, (CompanyId, PrincipalId)>,
    task_security_locks: BTreeMap<String, bool>,
    context_security_locks: BoundedLruMap<String, bool>,
    context_failure_taints: BoundedLruMap<String, Vec<MidChainFailureTaint>>,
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
    /// Creates an empty [`A2aTaskStore`] bounded to [`MAX_A2A_TASKS`] (`4_096`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            tasks: BTreeMap::new(),
            task_touch_seq: BTreeMap::new(),
            touch_clock: 0,
            max_tasks: MAX_A2A_TASKS,
            task_owners: BTreeMap::new(),
            task_security_locks: BTreeMap::new(),
            context_security_locks: BoundedLruMap::new(MAX_A2A_CONTEXT_LOCKS, A2A_STATE_TTL_SECS),
            context_failure_taints: BoundedLruMap::new(MAX_A2A_CONTEXT_LOCKS, A2A_STATE_TTL_SECS),
            issued_x402_challenges: BoundedLruMap::new(MAX_A2A_X402_CHALLENGES, A2A_STATE_TTL_SECS),
            dpop_jti_cache: BoundedLruMap::new(MAX_A2A_DPOP_JTIS, A2A_STATE_TTL_SECS),
            next_seq: 0,
            require_bearer_or_x402_auth: false,
        }
    }

    /// Configures an explicit maximum task capacity (`1..=MAX_A2A_TASKS`) with terminal-task LRU
    /// eviction (`RT-35`).
    #[must_use]
    pub fn with_max_tasks(mut self, max_tasks: usize) -> Self {
        self.max_tasks = max_tasks.clamp(1, MAX_A2A_TASKS);
        self
    }

    /// Configured maximum task capacity for this store (`RT-35`).
    #[must_use]
    pub const fn max_tasks(&self) -> usize {
        self.max_tasks
    }

    fn touch_task(&mut self, task_id: &str) {
        if self.tasks.contains_key(task_id) {
            self.touch_clock = self.touch_clock.saturating_add(1);
            self.task_touch_seq
                .insert(task_id.to_string(), self.touch_clock);
        }
    }

    /// Configures whether all incoming `message/send` requests must present a verified auth proof
    /// (otherwise pausing in [`TaskState::AuthRequired`]) and blocks unauthenticated `tasks/get`
    /// and `tasks/cancel` calls fail-closed (`RT-16`).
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

    /// Looks up a mutable task reference by `task_id` and updates its LRU touch sequence.
    pub fn get_task_mut(&mut self, task_id: &str) -> Option<&mut A2aTask> {
        self.touch_task(task_id);
        self.tasks.get_mut(task_id)
    }

    /// Returns `true` when `context_id` has been monotonically latched into `UCP-E-000006`
    /// `security_locked` mode (`RT-17`).
    #[must_use]
    pub fn is_context_security_locked(&self, context_id: &str, now_unix: u64) -> bool {
        let key = context_id.to_string();
        self.context_security_locks.contains_key_at(&key, now_unix)
            || self
                .tasks
                .values()
                .any(|t| t.context_id == context_id && (t.security_locked || t.ap2_mandate_active))
    }

    /// Records a validated [`MidChainFailureTaint`] against `context_id` (and optional `task_id`),
    /// forbidding autonomous HNP checkout until acknowledged by a human HITL ticket (`RT-21`).
    pub fn record_context_mid_chain_failure(
        &mut self,
        context_id: &str,
        task_id: Option<&str>,
        taint: MidChainFailureTaint,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        taint.validate()?;
        let ctx_key = context_id.to_string();
        let mut taints = self
            .context_failure_taints
            .get_at(&ctx_key, now_unix)
            .cloned()
            .unwrap_or_default();
        if !taints
            .iter()
            .any(|t| t.failure_hash_sha256 == taint.failure_hash_sha256)
        {
            taints.push(taint.clone());
        }
        self.context_failure_taints
            .insert(ctx_key, taints, now_unix);
        if let Some(tid) = task_id
            && let Some(task) = self.tasks.get_mut(tid)
        {
            task.record_mid_chain_failure(taint)?;
        }
        Ok(())
    }

    /// Collects all deduplicated unacknowledged mid-chain failure SHA-256 digests across
    /// `context_id` and `task_id` (`RT-21`).
    #[must_use]
    pub fn context_unacknowledged_failure_hashes(
        &mut self,
        context_id: &str,
        task_id: Option<&str>,
        now_unix: u64,
    ) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let ctx_key = context_id.to_string();
        if let Some(list) = self.context_failure_taints.get_at(&ctx_key, now_unix) {
            for t in list {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        if let Some(tid) = task_id
            && let Some(task) = self.tasks.get(tid)
        {
            for t in &task.mid_chain_failure_taints {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        for task in self.tasks.values().filter(|t| t.context_id == context_id) {
            for t in &task.mid_chain_failure_taints {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        out
    }

    fn clear_acknowledged_context_failures(
        &mut self,
        context_id: &str,
        acknowledged_hashes: &[String],
        now_unix: u64,
    ) {
        if acknowledged_hashes.is_empty() {
            return;
        }
        let ack_set: BTreeSet<&str> = acknowledged_hashes.iter().map(String::as_str).collect();
        let ctx_key = context_id.to_string();
        if let Some(existing) = self
            .context_failure_taints
            .get_at(&ctx_key, now_unix)
            .cloned()
        {
            let remaining: Vec<MidChainFailureTaint> = existing
                .into_iter()
                .filter(|t| !ack_set.contains(t.failure_hash_sha256.as_str()))
                .collect();
            if remaining.is_empty() {
                self.context_failure_taints.remove(&ctx_key);
            } else {
                self.context_failure_taints
                    .insert(ctx_key, remaining, now_unix);
            }
        }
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

    /// Inserts a pre-constructed [`A2aTask`], enforcing bounded capacity, snapshot security-lock
    /// invariants (`RT-17`), owner pairing (`RT-16`), and rejecting duplicate IDs.
    pub fn insert_task(&mut self, task: A2aTask) -> Result<(), WebMcpGateError> {
        self.insert_task_at(task, 0)
    }

    fn insert_task_at(&mut self, task: A2aTask, now_unix: u64) -> Result<(), WebMcpGateError> {
        if self.tasks.contains_key(&task.id) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "duplicate A2A task id '{}'",
                task.id
            )));
        }
        task.validate_snapshot_invariants()?;
        if self.tasks.len() >= self.max_tasks {
            // Evict least-recently-used terminal task if possible; otherwise reject fail-closed (`RT-35`).
            if let Some(evict_id) = self
                .tasks
                .iter()
                .filter(|(_, t)| t.status.state.is_terminal())
                .min_by_key(|(k, _)| {
                    (
                        self.task_touch_seq.get(*k).copied().unwrap_or(0),
                        (*k).clone(),
                    )
                })
                .map(|(k, _)| k.clone())
            {
                self.tasks.remove(&evict_id);
                self.task_touch_seq.remove(&evict_id);
                self.task_owners.remove(&evict_id);
                self.task_security_locks.remove(&evict_id);
                self.issued_x402_challenges.remove(&evict_id);
            } else {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "A2aTaskStore".to_string(),
                    limit: self.max_tasks,
                });
            }
        }
        if let (Some(co), Some(caller)) = (&task.owner_company_id, &task.owner_caller_id) {
            self.task_owners
                .insert(task.id.clone(), (co.clone(), caller.clone()));
        }
        if task.security_locked {
            self.task_security_locks.insert(task.id.clone(), true);
            if now_unix > 0
                || !self
                    .context_security_locks
                    .contains_key_at(&task.context_id, 0)
            {
                self.context_security_locks
                    .insert(task.context_id.clone(), true, now_unix);
            }
        }
        if !task.mid_chain_failure_taints.is_empty() && now_unix > 0 {
            for t in &task.mid_chain_failure_taints {
                self.record_context_mid_chain_failure(&task.context_id, None, t.clone(), now_unix)?;
            }
        }
        let task_id = task.id.clone();
        self.tasks.insert(task_id.clone(), task);
        self.touch_task(&task_id);
        Ok(())
    }

    /// Cancels an active non-terminal task, rejecting unknown or already-terminal tasks.
    pub fn cancel_task(&mut self, task_id: &str) -> Result<&A2aTask, WebMcpGateError> {
        if !self.tasks.contains_key(task_id) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "task '{task_id}' not found"
            )));
        }
        self.touch_task(task_id);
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
        self.issued_x402_challenges.remove(&task_id.to_string());
        Ok(task)
    }

    /// Verifies whether `caller` is authorized to inspect or subscribe to `task_id` (`RT-36`).
    #[must_use]
    pub fn verify_task_access(
        &self,
        task_id: &str,
        caller: Option<&AuthenticatedCaller>,
        allow_unowned_auth_resume: bool,
    ) -> bool {
        let Some(task) = self.tasks.get(task_id) else {
            return false;
        };
        let resolved_owner: Option<(&CompanyId, &PrincipalId)> =
            match (&task.owner_company_id, &task.owner_caller_id) {
                (Some(co), Some(id)) => Some((co, id)),
                _ => self.task_owners.get(task_id).map(|(co, id)| (co, id)),
            };
        if let Some((owner_co, owner_id)) = resolved_owner {
            let Some(auth) = caller else {
                return false;
            };
            return &auth.company_id == owner_co && &auth.caller_id == owner_id;
        }
        if allow_unowned_auth_resume && task.status.state == TaskState::AuthRequired {
            return true;
        }
        if caller.is_some() {
            // An authenticated tenant caller must never read, mutate, or claim unowned tasks (`RT-16`).
            return false;
        }
        !self.require_bearer_or_x402_auth
    }

    /// Returns `true` if `context_id` or `task_id` has an active monotonic security latch (`RT-17`).
    #[must_use]
    pub fn is_security_locked(
        &self,
        context_id: &str,
        task_id: Option<&str>,
        now_unix: u64,
    ) -> bool {
        let ctx_locked = self.is_context_security_locked(context_id, now_unix);
        let task_map_locked = task_id
            .and_then(|id| self.task_security_locks.get(id).copied())
            .unwrap_or(false);
        let task_field_locked = task_id
            .and_then(|id| self.tasks.get(id))
            .is_some_and(|t| t.security_locked || t.ap2_mandate_active);
        ctx_locked || task_map_locked || task_field_locked
    }

    fn latch_security_lock(&mut self, context_id: &str, task_id: &str, now_unix: u64) {
        self.context_security_locks
            .insert(context_id.to_string(), true, now_unix);
        self.task_security_locks.insert(task_id.to_string(), true);
        if let Some(task) = self.tasks.get_mut(task_id) {
            task.security_locked = true;
        }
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
        challenge_id: mint_csprng_hex128("x402", store.next_seq),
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
        nonce: mint_csprng_hex128("nonce", store.next_seq),
    };
    challenge.validate(now_unix)?;
    store
        .issued_x402_challenges
        .insert(task.id.clone(), challenge.clone(), now_unix);
    Ok(challenge)
}

fn try_resolve_inline_dpop_caller(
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

fn verify_inline_or_context_caller_auth(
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

fn ingest_directive_mid_chain_failures(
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

#[allow(clippy::too_many_arguments)]
fn apply_working_step_with_context(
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

    let verified_caller = match verify_inline_or_context_caller_auth(
        store,
        ctx,
        task,
        directives,
        needs_x402,
        pre_verified_dpop,
    ) {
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
        if let Err(owner_err) = task.bind_owner(c.company_id.clone(), c.caller_id.clone()) {
            return task.transition_to(TaskState::Rejected, None, Some(owner_err.to_string()));
        }
        store
            .task_owners
            .insert(task.id.clone(), (c.company_id.clone(), c.caller_id.clone()));
    }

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
        let (scheme, challenge_payload) = if needs_x402 {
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

    // 3. Consequential AP2 Mandate + HITL Approval Gate (`RT-01`, `RT-02`, `RT-17`)
    let prior_locked = store.is_security_locked(&task.context_id, Some(&task.id), ctx.now_unix)
        || task.security_locked
        || task.ap2_mandate_active;
    let effective_security_locked = prior_locked || negotiated.security_locked;
    if effective_security_locked {
        task.latch_security_lock(negotiated.ap2_mandate_active || task.ap2_mandate_active);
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
            store.latch_security_lock(&task.context_id, &task.id, ctx.now_unix);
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

        let mut active_failure_hashes =
            store.context_unacknowledged_failure_hashes(&task.context_id, None, ctx.now_unix);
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
                store.latch_security_lock(&task.context_id, &task.id, ctx.now_unix);
                task.push_artifact(challenge_artifact)?;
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

                if !active_failure_hashes.is_empty() {
                    store.clear_acknowledged_context_failures(
                        &task.context_id,
                        &active_failure_hashes,
                        ctx.now_unix,
                    );
                    let ack_set: BTreeSet<&str> =
                        active_failure_hashes.iter().map(String::as_str).collect();
                    task.mid_chain_failure_taints
                        .retain(|t| !ack_set.contains(t.failure_hash_sha256.as_str()));
                }
                task.latch_security_lock(true);
                store.latch_security_lock(&task.context_id, &task.id, ctx.now_unix);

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
                            "verifiedTaskId": completion_witness.task_id(),
                            "settlementReceipt": settlement_receipt,
                        }),
                        mime_type: Some("application/json".to_string()),
                    }],
                    metadata: None,
                    extensions: negotiated.active_extensions.clone(),
                })?;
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
                "verifiedTaskId": completion_witness.task_id(),
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: negotiated.active_extensions.clone(),
    })?;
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
            let caip2_network = str_field(directives, &["caip2Network", "caip2_network"])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::A2aProtocolError(
                        "x402 challenge requires explicit non-empty 'caip2Network'".to_string(),
                    )
                })?;
            let asset = str_field(directives, &["currency", "asset"])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::A2aProtocolError(
                        "x402 challenge requires explicit non-empty 'currency' or 'asset'"
                            .to_string(),
                    )
                })?;
            let amount_minor = directives
                .get("amountMinor")
                .or_else(|| directives.get("amount_minor"))
                .and_then(Value::as_u64)
                .filter(|&amt| amt > 0)
                .ok_or_else(|| {
                    WebMcpGateError::A2aProtocolError(
                        "x402 challenge requires explicit positive integer 'amountMinor'"
                            .to_string(),
                    )
                })?;
            json!({
                "header": "PAYMENT-REQUIRED",
                "caip2Network": caip2_network,
                "asset": asset,
                "amountMinor": amount_minor,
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
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: Vec::new(),
    })?;
    task.transition_to(
        TaskState::Completed,
        None,
        Some("non-consequential task completed cleanly".to_string()),
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct A2aTaskView<'a> {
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

fn serialize_task_view_jsonrpc(id: Value, found: &A2aTask, params: &Value) -> Value {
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

/// Parses and validates a raw JSON string strictly via RFC 7493 [`crate::jcs::parse_strict_ijson`]
/// (`depth <= 32`, zero duplicate keys, zero NUL keys, `±(2^53 - 1)` safe integers, `SOTA-05`)
/// before dispatching to [`handle_a2a_jsonrpc_with_context`].
pub fn handle_a2a_jsonrpc_str_with_context(
    raw_json: &str,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
) -> Value {
    let req = match crate::jcs::parse_strict_ijson(raw_json, crate::jcs::MAX_JCS_DEPTH) {
        Ok(v) => v,
        Err(e) => {
            return jsonrpc_err(
                Value::Null,
                -32700,
                &format!("RFC 7493 strict I-JSON parse error: {e}"),
            );
        }
    };
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    handle_a2a_jsonrpc_with_context(&req, store, ctx)
}

/// Parses and validates a raw JSON string strictly via RFC 7493 [`crate::jcs::parse_strict_ijson`]
/// (`depth <= 32`, zero duplicate keys, zero NUL keys, `±(2^53 - 1)` safe integers, `SOTA-05`)
/// before dispatching to [`handle_a2a_jsonrpc`].
pub fn handle_a2a_jsonrpc_str(raw_json: &str, store: &mut A2aTaskStore) -> Value {
    let req = match crate::jcs::parse_strict_ijson(raw_json, crate::jcs::MAX_JCS_DEPTH) {
        Ok(v) => v,
        Err(e) => {
            return jsonrpc_err(
                Value::Null,
                -32700,
                &format!("RFC 7493 strict I-JSON parse error: {e}"),
            );
        }
    };
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    handle_a2a_jsonrpc(&req, store)
}

/// Processes a Google A2A v1.0 JSON-RPC 2.0 request against `store` with full cryptographic
/// [`A2aExecutionContext`] verification (`RT-01`, `RT-02`, `RT-16`, `RT-17`, `RT-35`..`RT-38`, `SOTA-05`).
pub fn handle_a2a_jsonrpc_with_context(
    req: &Value,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
) -> Value {
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if let Err(e) = crate::jcs::validate_strict_ijson_value(req, crate::jcs::MAX_JCS_DEPTH) {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            &format!("RFC 7493 I-JSON ingress violation: {e}"),
        );
    }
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
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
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
                let needs_x402_resume = bool_field(
                    &separated.effective,
                    &["requireX402", "require_x402", "x402Required"],
                ) == Some(true);
                let pre_dpop = if ctx.caller.is_none() && !needs_x402_resume {
                    Some(try_resolve_inline_dpop_caller(
                        store,
                        ctx,
                        &separated.effective,
                    ))
                } else {
                    None
                };
                let inline_caller_opt = match &pre_dpop {
                    Some(Ok(Some(c))) => Some(c),
                    _ => None,
                };
                let effective_caller = ctx.caller.as_ref().or(inline_caller_opt);

                if !store.verify_task_access(&existing_id, effective_caller, true) {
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
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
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
                        let msg = e.to_string();
                        task.force_reject_terminal(msg.clone());
                        return jsonrpc_err(id, e.jsonrpc_error_code(), &msg);
                    }
                    if task.status.state != TaskState::Working
                        && let Err(e) = task.transition_to(
                            TaskState::Working,
                            None,
                            Some("resumed task via message/send".to_string()),
                        )
                    {
                        let msg = e.to_string();
                        task.force_reject_terminal(msg.clone());
                        return jsonrpc_err(id, e.jsonrpc_error_code(), &msg);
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
                if negotiated.security_locked || previously_locked {
                    task_owned.latch_security_lock(
                        negotiated.ap2_mandate_active || task_owned.ap2_mandate_active,
                    );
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
                    pre_dpop,
                );
                if let Err(ref e) = step_res {
                    task_owned.force_reject_terminal(e.to_string());
                }
                let snapshot = task_owned.clone();
                store.tasks.insert(task_id_cl.clone(), task_owned);
                store.touch_task(&task_id_cl);
                if let Err(e) = step_res {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            } else {
                let (task_id, context_id) = store.allocate_ids(message.context_id.as_deref());
                let previously_locked = store.is_security_locked(&context_id, None, ctx.now_unix);
                if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }

                message.task_id = Some(task_id.clone());
                message.context_id = Some(context_id.clone());

                let mut task = if let Some(ref caller) = ctx.caller {
                    A2aTask::new_submitted_for_owner(
                        task_id,
                        context_id,
                        caller.company_id.clone(),
                        caller.caller_id.clone(),
                    )
                } else {
                    A2aTask::new_submitted(task_id, context_id)
                };
                if negotiated.security_locked || previously_locked {
                    task.latch_security_lock(negotiated.ap2_mandate_active);
                }
                if let Err(e) = append_bounded_history(&mut task, message) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                if let Err(e) = task.transition_to(
                    TaskState::Working,
                    None,
                    Some("started task via message/send".to_string()),
                ) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                if let Err(e) = apply_working_step_with_context(
                    store,
                    ctx,
                    &negotiated,
                    &mut task,
                    &separated,
                    false,
                    false,
                    None,
                ) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                let snapshot = task.clone();
                if let Err(e) = store.insert_task_at(task, ctx.now_unix) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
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
            let inline_caller = if ctx.caller.is_none() {
                match params
                    .get("metadata")
                    .map(|m| try_resolve_inline_dpop_caller(store, ctx, m))
                {
                    Some(Ok(c)) => c,
                    Some(Err(_)) => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{task_id}' not found"),
                        );
                    }
                    None => None,
                }
            } else {
                None
            };
            let effective_caller = ctx.caller.as_ref().or(inline_caller.as_ref());
            if !store.verify_task_access(task_id, effective_caller, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some(found_ctx_id) = store.get_task(task_id).map(|t| t.context_id.clone()) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            let previously_locked =
                store.is_security_locked(&found_ctx_id, Some(task_id), ctx.now_unix);
            if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
            }
            if negotiated.security_locked {
                store.latch_security_lock(&found_ctx_id, task_id, ctx.now_unix);
            }
            store.touch_task(task_id);
            let Some(found) = store.get_task(task_id) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            serialize_task_view_jsonrpc(id, found, params)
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
            let inline_caller = if ctx.caller.is_none() {
                match params
                    .get("metadata")
                    .map(|m| try_resolve_inline_dpop_caller(store, ctx, m))
                {
                    Some(Ok(c)) => c,
                    Some(Err(_)) => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{task_id}' not found"),
                        );
                    }
                    None => None,
                }
            } else {
                None
            };
            let effective_caller = ctx.caller.as_ref().or(inline_caller.as_ref());
            if !store.verify_task_access(task_id, effective_caller, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some(found_ctx_id) = store.get_task(task_id).map(|t| t.context_id.clone()) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            let previously_locked =
                store.is_security_locked(&found_ctx_id, Some(task_id), ctx.now_unix);
            if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
            }
            if negotiated.security_locked {
                store.latch_security_lock(&found_ctx_id, task_id, ctx.now_unix);
            }
            match store.cancel_task(task_id) {
                Ok(canceled) => {
                    let snapshot = canceled.clone();
                    jsonrpc_ok(id, &snapshot)
                }
                Err(e) => jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string()),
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
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if let Err(e) = crate::jcs::validate_strict_ijson_value(req, crate::jcs::MAX_JCS_DEPTH) {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            &format!("RFC 7493 I-JSON ingress violation: {e}"),
        );
    }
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
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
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
                if !store.verify_task_access(&existing_id, None, true) {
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
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
                }

                if task.status.state != TaskState::Working
                    && let Err(e) = task.transition_to(
                        TaskState::Working,
                        None,
                        Some("resumed task via message/send".to_string()),
                    )
                {
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
                }

                if let Err(e) = apply_working_step_without_context(
                    task,
                    &separated,
                    store_requires_auth,
                    was_input_required,
                    was_auth_required,
                ) {
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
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
            if !store.verify_task_access(task_id, None, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            store.touch_task(task_id);
            let Some(found) = store.get_task(task_id) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            serialize_task_view_jsonrpc(id, found, params)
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

            if !store.verify_task_access(task_id, None, false) || store.get_task(task_id).is_none()
            {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }

            match store.cancel_task(task_id) {
                Ok(canceled) => {
                    let snapshot = canceled.clone();
                    jsonrpc_ok(id, &snapshot)
                }
                Err(e) => jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string()),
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
                is_top_frame: None,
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
                is_top_frame: None,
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
                is_top_frame: None,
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
        let mut strict_auth_store = A2aTaskStore::new().with_require_auth(true);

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
                                "currency": "USDC",
                                "amountMinor": 250
                            }
                        }
                    ]
                }
            }
        });
        let strict_resp = handle_a2a_jsonrpc(&send_req, &mut strict_auth_store);
        assert_eq!(strict_resp["result"]["status"]["state"], "auth-required");
        assert_eq!(
            strict_resp["result"]["artifacts"][0]["name"],
            "a2a.auth_challenge"
        );
        let strict_task_id = strict_resp["result"]["id"]
            .as_str()
            .unwrap_or("")
            .to_string();

        // On an auth-required store (`with_require_auth(true)`), unauthenticated `CancelTask` & `GetTask`
        // MUST fail closed with uniform `-32001` (`RT-16`)!
        let strict_cancel_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "CancelTask",
            "params": { "taskId": strict_task_id }
        });
        let strict_cancel_resp = handle_a2a_jsonrpc(&strict_cancel_req, &mut strict_auth_store);
        assert_eq!(strict_cancel_resp["error"]["code"], A2A_ERR_TASK_NOT_FOUND);

        // On a public discovery store where a specific message requested `x402`, canceling the unowned
        // paused (`auth-required`) task transitions to `canceled`, and subsequent cancel fails closed.
        let mut public_store = A2aTaskStore::new();
        let resp = handle_a2a_jsonrpc(&send_req, &mut public_store);
        assert_eq!(resp["result"]["status"]["state"], "auth-required");
        let task_id = resp["result"]["id"].as_str().unwrap_or("").to_string();

        let cancel_req = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "CancelTask",
            "params": { "taskId": task_id }
        });
        let cancel_resp = handle_a2a_jsonrpc(&cancel_req, &mut public_store);
        assert_eq!(cancel_resp["result"]["status"]["state"], "canceled");

        let second_cancel = handle_a2a_jsonrpc(&cancel_req, &mut public_store);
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
            is_top_frame: None,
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

    #[test]
    fn rt16_enforces_tenant_principal_ownership_uniform_32001_and_context_id_resume()
    -> Result<(), WebMcpGateError> {
        let seed = [0x61_u8; 32];
        let buyer_a = Ed25519Identity::derive_scoped("webmcp-gate.rt16", "buyer-a", &seed);
        let buyer_a2 = Ed25519Identity::derive_scoped("webmcp-gate.rt16", "buyer-a2", &seed);
        let buyer_b = Ed25519Identity::derive_scoped("webmcp-gate.rt16", "buyer-b", &seed);
        let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.rt16", "gate", &seed);

        let card = build_seller_sales_agent_card(
            "Acme Seller",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            false,
            false,
            &[],
        );
        let webmcp_policy = WebMcpGatePolicy {
            cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/rt16".to_string(),
            allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
            read_only_only_mvp: false,
            enable_ap2_gated_sales: true,
            ..WebMcpGatePolicy::default()
        };
        let mut sales_policy = SalesGatePolicy {
            enable_ap2_gated_sales: true,
            ..SalesGatePolicy::default()
        };
        let co_acme = CompanyId::parse("tenant_acme_corp")?;
        let co_globex = CompanyId::parse("tenant_globex_inc")?;
        let ag_a = PrincipalId::parse("buyer_agent_alpha")?;
        let ag_a2 = PrincipalId::parse("buyer_agent_beta")?;
        let ag_b = PrincipalId::parse("globex_buyer_agent")?;
        sales_policy.bind_buyer_identity(&buyer_a, co_acme.clone(), BTreeSet::from([ag_a.clone()]));
        sales_policy.bind_buyer_identity(
            &buyer_a2,
            co_acme.clone(),
            BTreeSet::from([ag_a2.clone()]),
        );
        sales_policy.bind_buyer_identity(
            &buyer_b,
            co_globex.clone(),
            BTreeSet::from([ag_b.clone()]),
        );

        let mut idem = IdempotencyLedger::new();
        let mut x402 = X402ReplayLedger::new();
        let rep = ReputationLedger::new();
        let rep_pol = ReputationTrustPolicy::default();
        let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
        let projected = BTreeMap::new();
        let mut store = A2aTaskStore::new().with_require_auth(true);

        let caller_a = AuthenticatedCaller {
            caller_id: ag_a.clone(),
            company_id: co_acme.clone(),
            auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
                signer_kid: buyer_a.kid().to_string(),
            },
        };
        let caller_same_co_other_agent = AuthenticatedCaller {
            caller_id: ag_a2,
            company_id: co_acme.clone(),
            auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
                signer_kid: buyer_a2.kid().to_string(),
            },
        };
        let caller_cross_tenant = AuthenticatedCaller {
            caller_id: ag_b,
            company_id: co_globex,
            auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
                signer_kid: buyer_b.kid().to_string(),
            },
        };

        // 1. Tenant A creates a paused `input-required` consequential task.
        let create_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "m-rt16-1",
                    "role": "user",
                    "parts": [{ "kind": "data", "data": { "action": "sales.checkout.complete" } }]
                }
            }
        });
        let (task_id, context_id) = {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
                caller: Some(caller_a.clone()),
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix: 1_700_000_100,
            };
            let r = handle_a2a_jsonrpc_with_context(&create_req, &mut store, &mut ctx);
            assert_eq!(r["result"]["status"]["state"], "input-required");
            let tid = r["result"]["id"].as_str().unwrap_or("").to_string();
            let cid = r["result"]["contextId"].as_str().unwrap_or("").to_string();
            (tid, cid)
        };

        // Verify 128-bit CSPRNG hex ID format (`task-<32hex>`, `ctx-<32hex>`) and persisted owner fields.
        assert_eq!(task_id.len(), 37);
        assert_eq!(context_id.len(), 36);
        let stored_task = store
            .get_task(&task_id)
            .ok_or_else(|| WebMcpGateError::A2aProtocolError("missing created task".to_string()))?;
        assert_eq!(stored_task.owner_company_id.as_ref(), Some(&co_acme));
        assert_eq!(stored_task.owner_caller_id.as_ref(), Some(&ag_a));

        // 2. Cross-tenant caller AND same-tenant-different-agent caller AND unauthenticated caller
        // MUST all receive uniform `-32001` (`A2A_ERR_TASK_NOT_FOUND`) across `tasks/get`,
        // `tasks/cancel`, and `message/send` resume (even with a bogus `contextId`, proving no oracle!).
        for unauthorized in [
            Some(caller_cross_tenant.clone()),
            Some(caller_same_co_other_agent),
            None,
        ] {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
                caller: unauthorized,
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix: 1_700_000_110,
            };
            let g = handle_a2a_jsonrpc_with_context(
                &json!({"jsonrpc": "2.0", "id": 2, "method": "tasks/get", "params": {"id": task_id}}),
                &mut store,
                &mut ctx,
            );
            assert_eq!(g["error"]["code"], A2A_ERR_TASK_NOT_FOUND);

            let c = handle_a2a_jsonrpc_with_context(
                &json!({"jsonrpc": "2.0", "id": 3, "method": "tasks/cancel", "params": {"id": task_id}}),
                &mut store,
                &mut ctx,
            );
            assert_eq!(c["error"]["code"], A2A_ERR_TASK_NOT_FOUND);

            let s = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "taskId": task_id,
                            "contextId": "ctx-probe-guess",
                            "parts": [{ "text": "hijack" }]
                        }
                    }
                }),
                &mut store,
                &mut ctx,
            );
            assert_eq!(s["error"]["code"], A2A_ERR_TASK_NOT_FOUND);
        }

        // 3. Authenticated caller probing an unowned task also receives `-32001`.
        store.insert_task(A2aTask::new_submitted("task-unowned-01", "ctx-unowned-01"))?;
        {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: None,
                caller: Some(caller_cross_tenant),
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix: 1_700_000_115,
            };
            let probe = handle_a2a_jsonrpc_with_context(
                &json!({"jsonrpc": "2.0", "id": 5, "method": "tasks/get", "params": {"id": "task-unowned-01"}}),
                &mut store,
                &mut ctx,
            );
            assert_eq!(probe["error"]["code"], A2A_ERR_TASK_NOT_FOUND);
        }

        // 4. Owning caller resuming without `contextId` or with empty `contextId` fails closed (`-32602`).
        {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
                caller: Some(caller_a),
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix: 1_700_000_120,
            };
            for bad_ctx in [Value::Null, json!(""), json!("   ")] {
                let bad_resume = handle_a2a_jsonrpc_with_context(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "message/send",
                        "params": {
                            "contextId": bad_ctx,
                            "message": {
                                "role": "user",
                                "taskId": task_id,
                                "parts": [{ "text": "missing context" }]
                            }
                        }
                    }),
                    &mut store,
                    &mut ctx,
                );
                assert_eq!(bad_resume["error"]["code"], JSONRPC_INVALID_PARAMS);
            }
        }

        // 5. Partial owner snapshot deserialization MUST reject fail-closed.
        let partial_owner_json = json!({
            "id": "task-half-owner",
            "contextId": "ctx-half-owner",
            "status": { "state": "submitted" },
            "ownerCompanyId": "tenant_acme_corp"
        });
        assert!(serde_json::from_value::<A2aTask>(partial_owner_json).is_err());

        Ok(())
    }

    #[test]
    fn rt17_persists_monotonic_ucp_security_lock_across_rpcs_and_snapshot_deserialization()
    -> Result<(), WebMcpGateError> {
        let seed = [0x62_u8; 32];
        let buyer = Ed25519Identity::derive_scoped("webmcp-gate.rt17", "buyer", &seed);
        let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.rt17", "gate", &seed);

        // Card advertises AP2 as optional (`require_ap2 = false`) to test dynamic session latching.
        let card = build_seller_sales_agent_card(
            "Hybrid UCP Seller",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            false,
            false,
            &[],
        );
        let webmcp_policy = WebMcpGatePolicy::default();
        let sales_policy = SalesGatePolicy::default();
        let mut idem = IdempotencyLedger::new();
        let mut x402 = X402ReplayLedger::new();
        let rep = ReputationLedger::new();
        let rep_pol = ReputationTrustPolicy::default();
        let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
        let projected = BTreeMap::new();
        let mut store = A2aTaskStore::new();

        let caller = AuthenticatedCaller {
            caller_id: PrincipalId::parse("buyer_rt17")?,
            company_id: CompanyId::parse("tenant_rt17")?,
            auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
                signer_kid: buyer.kid().to_string(),
            },
        };

        // Turn 1: Activate `EXT_UCP_AP2_MANDATE` on `"ctx-monotonic-rt17"`, pausing in `input-required`.
        let task_id = {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
                caller: Some(caller.clone()),
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix: 1_700_000_200,
            };
            let resp = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "contextId": "ctx-monotonic-rt17",
                            "parts": [{ "kind": "data", "data": { "action": "sales.checkout.complete" } }]
                        }
                    }
                }),
                &mut store,
                &mut ctx,
            );
            assert_eq!(resp["result"]["status"]["state"], "input-required");
            assert_eq!(resp["result"]["securityLocked"], true);
            resp["result"]["id"].as_str().unwrap_or("").to_string()
        };
        assert!(store.is_context_security_locked("ctx-monotonic-rt17", 1_700_000_201));

        // Turn 2: Dropping `X-A2A-Extensions` (`None`) MUST be rejected across `tasks/get`,
        // `tasks/cancel`, `message/send` resume, AND `message/send` new-task on the locked context!
        {
            let mut downgraded_ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: None,
                caller: Some(caller.clone()),
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix: 1_700_000_205,
            };

            let dg_get = handle_a2a_jsonrpc_with_context(
                &json!({"jsonrpc": "2.0", "id": 2, "method": "tasks/get", "params": {"id": task_id}}),
                &mut store,
                &mut downgraded_ctx,
            );
            assert_eq!(dg_get["error"]["code"], A2A_ERR_ILLEGAL_STATE);

            let dg_cancel = handle_a2a_jsonrpc_with_context(
                &json!({"jsonrpc": "2.0", "id": 3, "method": "tasks/cancel", "params": {"id": task_id}}),
                &mut store,
                &mut downgraded_ctx,
            );
            assert_eq!(dg_cancel["error"]["code"], A2A_ERR_ILLEGAL_STATE);

            let dg_resume = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "taskId": task_id,
                            "contextId": "ctx-monotonic-rt17",
                            "parts": [{ "text": "downgrade resume" }]
                        }
                    }
                }),
                &mut store,
                &mut downgraded_ctx,
            );
            assert_eq!(dg_resume["error"]["code"], A2A_ERR_ILLEGAL_STATE);

            let dg_new_on_ctx = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "contextId": "ctx-monotonic-rt17",
                            "parts": [{ "kind": "data", "data": { "action": "sales.catalog.search" } }]
                        }
                    }
                }),
                &mut store,
                &mut downgraded_ctx,
            );
            assert_eq!(dg_new_on_ctx["error"]["code"], A2A_ERR_ILLEGAL_STATE);
        }

        // Snapshot deserialization of `A2aTask` & `NegotiatedExtensions` MUST reject `ap2MandateActive && !securityLocked`.
        assert!(
            serde_json::from_value::<A2aTask>(json!({
                "id": "task-forged-snap",
                "contextId": "ctx-forged-snap",
                "status": { "state": "input-required" },
                "ap2MandateActive": true,
                "securityLocked": false
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<A2aTask>(json!({
                "id": "task-forged-art-snap",
                "contextId": "ctx-forged-art-snap",
                "status": { "state": "input-required" },
                "securityLocked": false,
                "artifacts": [{
                    "artifactId": "art-1",
                    "parts": [{ "text": "challenge" }],
                    "extensions": [EXT_UCP_AP2_MANDATE]
                }]
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<NegotiatedExtensions>(json!({
                "requestedExtensions": [EXT_UCP_AP2_MANDATE],
                "activeExtensions": [EXT_UCP_AP2_MANDATE],
                "ap2MandateActive": true,
                "x402Active": false,
                "securityLocked": false
            }))
            .is_err()
        );

        Ok(())
    }

    #[test]
    fn sota09_signs_and_verifies_agent_card_jws_and_enforces_dpop_bound_a2a_auth()
    -> Result<(), WebMcpGateError> {
        use crate::attestation::{
            DpopProofClaims, compute_dpop_access_token_hash, sign_dpop_proof,
        };

        let seed = [0x63_u8; 32];
        let seller_signer = Ed25519Identity::derive_scoped("webmcp-gate.sota09", "seller", &seed);
        let buyer_signer = Ed25519Identity::derive_scoped("webmcp-gate.sota09", "buyer", &seed);
        let attacker_signer =
            Ed25519Identity::derive_scoped("webmcp-gate.sota09", "attacker", &seed);
        let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.sota09", "gate", &seed);

        let endpoint = "https://seller.example.com/a2a/v1/rpc";
        let mut card = build_seller_sales_agent_card(
            "Signed SOTA Seller",
            "https://seller.example.com",
            endpoint,
            true,
            true,
            &[],
        );

        // Unsigned card MUST fail `verify_agent_card_signature`.
        assert!(verify_agent_card_signature(&card, &seller_signer.verifying_key_bytes()).is_err());

        // Sign card and verify JWS header (`typ = "a2a-agent-card+jws"`) + JSON roundtrip.
        let sig_entry = sign_agent_card(&mut card, &seller_signer)?;
        assert_eq!(sig_entry.signer_kid, seller_signer.kid());
        let hdr = verify_agent_card_signature(&card, &seller_signer.verifying_key_bytes())?;
        assert_eq!(hdr.typ.as_deref(), Some("a2a-agent-card+jws"));

        let wire =
            serde_json::to_value(&card).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let parsed_card: AgentCard = serde_json::from_value(wire)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        parsed_card.verify_signature(&seller_signer.verifying_key_bytes())?;

        // Wrong verifying key OR 1-field tamper (`description` / `required` downgrade) MUST fail closed!
        assert!(
            verify_agent_card_signature(&parsed_card, &attacker_signer.verifying_key_bytes())
                .is_err()
        );
        let mut tampered_card = parsed_card.clone();
        tampered_card.capabilities.extensions[1].required = false;
        assert!(
            verify_agent_card_signature(&tampered_card, &seller_signer.verifying_key_bytes())
                .is_err()
        );

        // Cross-artifact JWS `typ` replay (`Ap2CartMerchant` stuffed into `AgentCardSignature`) MUST fail closed!
        let mut wrong_typ_card = card.unsigned_projection();
        let wrong_jws = seller_signer
            .sign_detached_jws_typed(&wrong_typ_card, JwsArtifactTyp::Ap2CartMerchantAuth)?;
        wrong_typ_card.signatures.push(AgentCardSignature {
            signer_kid: seller_signer.kid().to_string(),
            detached_jws: wrong_jws,
            protected: None,
            signature: None,
            header: None,
        });
        assert!(
            verify_agent_card_signature(&wrong_typ_card, &seller_signer.verifying_key_bytes())
                .is_err()
        );

        // RFC 9449 DPoP authentication (`authenticate_dpop_caller` + inline `dpopProof` + `jti` anti-replay).
        let mut sales_policy = SalesGatePolicy {
            enable_ap2_gated_sales: true,
            ..SalesGatePolicy::default()
        };
        let company_id = CompanyId::parse("tenant_sota09")?;
        let caller_id = PrincipalId::parse("buyer_dpop_agent")?;
        sales_policy.bind_buyer_identity(&buyer_signer, company_id, BTreeSet::from([caller_id]));

        let webmcp_policy = WebMcpGatePolicy::default();
        let mut idem = IdempotencyLedger::new();
        let mut x402 = X402ReplayLedger::new();
        let rep = ReputationLedger::new();
        let rep_pol = ReputationTrustPolicy::default();
        let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
        let projected = BTreeMap::new();
        let mut store = A2aTaskStore::new().with_require_auth(true);

        let access_tok = "eyJhbGciOiJFZERTQSJ9.sota09_access_token";
        let ath = compute_dpop_access_token_hash(access_tok);
        let dpop_1 = sign_dpop_proof(
            &buyer_signer,
            &DpopProofClaims {
                jti: "dpop-sota09-1".to_string(),
                htm: "POST".to_string(),
                htu: endpoint.to_string(),
                iat: 1_700_000_300,
                ath: Some(ath.clone()),
                nonce: None,
            },
        )?;

        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_300,
        };
        let verified_caller = ctx.authenticate_dpop_caller(
            &mut store,
            "buyer_dpop_agent",
            "tenant_sota09",
            buyer_signer.kid(),
            &dpop_1,
            Some(access_tok),
            "POST",
        )?;
        assert!(matches!(
            verified_caller.auth_proof,
            VerifiedA2aAuthProof::DpopBoundJwt { .. }
        ));

        // Replaying the exact same `dpop_1` (`jti = "dpop-sota09-1"`) MUST fail closed!
        assert!(
            ctx.authenticate_dpop_caller(
                &mut store,
                "buyer_dpop_agent",
                "tenant_sota09",
                buyer_signer.kid(),
                &dpop_1,
                Some(access_tok),
                "POST",
            )
            .is_err()
        );

        // Wrong `htu` DPoP proof MUST fail closed!
        let bad_htu_dpop = sign_dpop_proof(
            &buyer_signer,
            &DpopProofClaims {
                jti: "dpop-sota09-bad-htu".to_string(),
                htm: "POST".to_string(),
                htu: "https://evil.example.com/a2a/v1/rpc".to_string(),
                iat: 1_700_000_300,
                ath: Some(ath),
                nonce: None,
            },
        )?;
        assert!(
            ctx.authenticate_dpop_caller(
                &mut store,
                "buyer_dpop_agent",
                "tenant_sota09",
                buyer_signer.kid(),
                &bad_htu_dpop,
                Some(access_tok),
                "POST",
            )
            .is_err()
        );

        Ok(())
    }

    #[test]
    fn rt21_sota04_sota10_a2a_jsonrpc_enforces_pizza_coupon_guard_quote_provenance_and_sd_jwt()
    -> Result<(), WebMcpGateError> {
        use crate::sales::{
            HnpCurrencyBudget, SalesLineItem, SalesPaymentRail, VCT_CART_MANDATE_V1,
            VCT_INTENT_SD_JWT_V02, VCT_PAYMENT_MANDATE_V1,
        };
        use crate::types::{CurrencyCode, CurrencySpec};

        let seed = [0x64_u8; 32];
        let buyer = Ed25519Identity::derive_scoped("webmcp-gate.rt21.a2a", "buyer", &seed);
        let merchant = Ed25519Identity::derive_scoped("webmcp-gate.rt21.a2a", "merchant", &seed);
        let hitl_surface = Ed25519Identity::derive_scoped("webmcp-gate.rt21.a2a", "hitl", &seed);
        let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.rt21.a2a", "gate", &seed);

        let card = build_seller_sales_agent_card(
            "Acme Pizza & Cloud",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            true,
            false,
            &[],
        );
        let webmcp_policy = WebMcpGatePolicy {
            cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/rt21".to_string(),
            allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
            read_only_only_mvp: false,
            enable_ap2_gated_sales: true,
            ..WebMcpGatePolicy::default()
        };
        let mut sales_policy = SalesGatePolicy {
            enable_ap2_gated_sales: true,
            require_security_locked_ucp: true,
            allow_autonomous_hnp: true,
            require_hitl_payment_binding: true,
            hnp_budgets_by_currency: BTreeMap::from([(
                CurrencyCode::USD,
                HnpCurrencyBudget::new(CurrencyCode::USD, 50_000, 100_000, 3_600)?,
            )]),
            ..SalesGatePolicy::default()
        };
        let co = CompanyId::parse("tenant_pizza_buyer")?;
        let ag = PrincipalId::parse("buyer_pizza_agent")?;
        let merch_id = PrincipalId::parse("merchant_pizza_01")?;
        let seller_origin = CanonicalOrigin::parse("https://seller.example.com")?;
        sales_policy.bind_buyer_identity(&buyer, co.clone(), BTreeSet::from([ag.clone()]));
        sales_policy.bind_merchant_identity(
            &merchant,
            merch_id,
            BTreeSet::from([seller_origin.clone()]),
        );
        sales_policy.bind_hitl_surface_identity(&hitl_surface, BTreeSet::from([co.clone()]));

        // Blinded SD-JWT-VC IntentMandate (`max_amount_minor == 0` on wire, actual ceiling `$400.00`).
        let mut intent = IntentMandate {
            vct: VCT_INTENT_SD_JWT_V02.to_string(),
            mandate_id: "intent-pizza-sd-01".to_string(),
            buyer_agent_id: "buyer_pizza_agent".to_string(),
            buyer_company_id: "tenant_pizza_buyer".to_string(),
            allowed_merchants: BTreeSet::from(["merchant_pizza_01".to_string()]),
            max_amount_minor: 0,
            currency: "USD".to_string(),
            allowed_categories: BTreeSet::from(["catering".to_string()]),
            human_present: false,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            nonce: "nonce-pizza-01".to_string(),
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let sd_disclosure = SdJwtDisclosure::new_max_amount("salt-pizza-secret-01", 40_000)?;
        let intent_hash = intent.sign_with_sd_disclosure(&buyer, &sd_disclosure)?;
        assert_eq!(intent.max_amount_minor, 0);

        let mut cart = CartMandate {
            vct: VCT_CART_MANDATE_V1.to_string(),
            cart_id: "cart-pizza-01".to_string(),
            quote_id: "quote-pizza-01".to_string(),
            intent_hash_sha256: intent_hash.clone(),
            merchant_id: "merchant_pizza_01".to_string(),
            merchant_origin: "https://seller.example.com".to_string(),
            state_version: 2,
            line_items: vec![SalesLineItem {
                sku: "SKU-CATERING-PACK".to_string(),
                name: "Team Catering Pack".to_string(),
                category: "catering".to_string(),
                quantity: 2,
                unit_price_minor: 10_000,
                subtotal_minor: 20_000,
            }],
            discount_minor: 0,
            tax_minor: 0,
            total_amount_minor: 20_000,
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

        // Seal CaMeL Quote Provenance (`SOTA-04`) pinning exact `(quoteId, sku, unitPriceMinor, currency, stateVersion)`.
        let quote_prov = ProvenanceRecord::seal(
            "prov-pizza-quote-01",
            seller_origin,
            "sales.quote.configure",
            "quote-pizza-01",
            "SKU-CATERING-PACK",
            10_000,
            CurrencySpec::from_code(CurrencyCode::USD),
            2,
        )?;

        let mut payment = PaymentMandate {
            vct: VCT_PAYMENT_MANDATE_V1.to_string(),
            mandate_id: "pay-pizza-01".to_string(),
            transaction_id: tx_id,
            checkout_hash_sha256: checkout_hash.clone(),
            intent_hash_sha256: intent_hash,
            payee_merchant_id: "merchant_pizza_01".to_string(),
            payment_amount_minor: 20_000,
            currency: "USD".to_string(),
            payment_rail: SalesPaymentRail::CardNetworkAp2,
            payment_instrument_ref: "tok_ap2_pizza_card_01".to_string(),
            human_present: false,
            hitl_ticket_hash: None,
            idempotency_key: "idem-pizza-01".to_string(),
            issued_at_unix: 1_700_000_010,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        payment.sign_with(&buyer)?;

        let coupon_taint = MidChainFailureTaint::seal(
            "apply_coupon_HALF_OFF",
            &json!({"code": "COUPON_INVALID", "requestedDiscountMinor": 10_000}),
        )?;

        let mut idem = IdempotencyLedger::new();
        let mut x402 = X402ReplayLedger::new();
        let rep = ReputationLedger::new();
        let rep_pol = ReputationTrustPolicy::default();
        let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
        let projected = BTreeMap::new();
        let mut store = A2aTaskStore::new();
        let auth_caller = AuthenticatedCaller {
            caller_id: ag,
            company_id: co,
            auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
                signer_kid: buyer.kid().to_string(),
            },
        };

        // 1. Even though `$200.00 <= $500.00` HNP budget and `human_present == false`, the mid-chain
        // coupon failure taint FORBIDS autonomous HNP and pauses in `input-required` (`RT-21`)!
        let (paused_tid, paused_cid) = {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
                caller: Some(auth_caller.clone()),
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix: 1_700_000_100,
            };
            let r1 = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "contextId": "ctx-pizza-guard",
                            "parts": [{
                                "kind": "data",
                                "data": {
                                    "action": "sales.checkout.complete",
                                    "intentMandate": intent,
                                    "cartMandate": cart,
                                    "paymentMandate": payment,
                                    "midChainFailureTaint": coupon_taint,
                                    "requiredQuoteProvenance": quote_prov,
                                    "sdDisclosures": [sd_disclosure],
                                    "stateVersion": 2
                                }
                            }]
                        }
                    }
                }),
                &mut store,
                &mut ctx,
            );
            assert_eq!(r1["result"]["status"]["state"], "input-required");
            (
                r1["result"]["id"].as_str().unwrap_or("").to_string(),
                r1["result"]["contextId"].as_str().unwrap_or("").to_string(),
            )
        };

        // 2. Resuming with a bound `HitlApprovalTicket` acknowledging `coupon_taint.failure_hash_sha256`
        // + `requiredQuoteProvenance` + `sdDisclosures` completes cleanly and seals a WORM receipt!
        let mut ticket = HitlApprovalTicket {
            ticket_id: "hitl-pizza-ack-01".to_string(),
            checkout_hash_sha256: checkout_hash,
            state_version: 2,
            merchant_origin: "https://seller.example.com".to_string(),
            tool_name: "sales.checkout.complete".to_string(),
            approver_id: "human_vp_ops".to_string(),
            issued_at_unix: 1_700_000_110,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let ticket_hash = ticket.sign_for_checkout(
            &intent,
            &cart,
            &payment,
            vec![coupon_taint.failure_hash_sha256.clone()],
            None,
            &hitl_surface,
        )?;
        payment.hitl_ticket_hash = Some(ticket_hash);
        payment.sign_with(&buyer)?;

        {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
                caller: Some(auth_caller),
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix: 1_700_000_120,
            };
            let r2 = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "taskId": paused_tid,
                            "contextId": paused_cid,
                            "parts": [{
                                "kind": "data",
                                "data": {
                                    "action": "sales.checkout.complete",
                                    "intentMandate": intent,
                                    "cartMandate": cart,
                                    "paymentMandate": payment,
                                    "hitlApprovalTicket": ticket,
                                    "requiredQuoteProvenance": quote_prov,
                                    "sdDisclosures": [sd_disclosure],
                                    "stateVersion": 2
                                }
                            }]
                        }
                    }
                }),
                &mut store,
                &mut ctx,
            );
            assert_eq!(r2["result"]["status"]["state"], "completed");
            assert_eq!(ctx.worm_log.tree_size(), 1);
        }
        assert!(
            store
                .context_unacknowledged_failure_hashes("ctx-pizza-guard", None, 1_700_000_121)
                .is_empty()
        );

        Ok(())
    }

    #[test]
    fn rt35_a2a_enforces_pause_cycle_cap_history_artifact_caps_and_terminal_lru_eviction()
    -> Result<(), WebMcpGateError> {
        assert_eq!(MAX_A2A_TASKS, 4_096);
        assert_eq!(MAX_A2A_TASK_HISTORY, 64);
        assert_eq!(MAX_A2A_TASK_ARTIFACTS, 32);
        assert_eq!(MAX_A2A_PAUSE_CYCLES, 8);

        // 1. Direct `A2aTask::transition_to` pause-loop cap: pauses 1..=8 succeed; pause #9 fails
        //    with `WebMcpGateError::CapacityExceeded { limit: 8 }`!
        let mut task = A2aTask::new_submitted("task-pause-cap-01", "ctx-pause-cap-01");
        task.transition_to(TaskState::Working, None, None)?;
        for cycle in 1..=MAX_A2A_PAUSE_CYCLES {
            let pause_state = if cycle % 2 == 0 {
                TaskState::AuthRequired
            } else {
                TaskState::InputRequired
            };
            task.transition_to(pause_state, None, Some(format!("pause #{cycle}")))?;
            assert_eq!(task.pause_cycle_count(), cycle);
            task.transition_to(TaskState::Working, None, Some(format!("resume #{cycle}")))?;
        }
        assert!(matches!(
            task.transition_to(TaskState::InputRequired, None, Some("pause #9".to_string())),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_A2A_PAUSE_CYCLES,
                ..
            })
        ));
        assert!(matches!(
            task.transition_to(
                TaskState::AuthRequired,
                None,
                Some("pause #9 auth".to_string())
            ),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_A2A_PAUSE_CYCLES,
                ..
            })
        ));

        // JSON-RPC `message/send` resuming a task already at `MAX_A2A_PAUSE_CYCLES` (8) into a 9th
        // pause returns `A2A_ERR_ILLEGAL_STATE` (`-32002`) AND permanently closes the task as `Rejected`!
        let mut rpc_store = A2aTaskStore::new();
        let mut capped_task = A2aTask::new_submitted("task-rpc-pause8", "ctx-rpc-pause8");
        capped_task.transition_to(TaskState::Working, None, None)?;
        for cycle in 1..MAX_A2A_PAUSE_CYCLES {
            capped_task.transition_to(TaskState::AuthRequired, None, None)?;
            capped_task.transition_to(TaskState::Working, None, None)?;
            let _ = cycle;
        }
        capped_task.transition_to(TaskState::AuthRequired, None, None)?;
        assert_eq!(capped_task.pause_cycle_count(), MAX_A2A_PAUSE_CYCLES);
        rpc_store.insert_task(capped_task)?;

        // Construct a scenario where `handle_a2a_jsonrpc_with_context` attempts a 9th pause:
        // caller resumes without auth proof when `needs_x402` on an `InputRequired` -> `AuthRequired`
        // transition after 8 prior pauses!
        let mut rpc_task_ir = A2aTask::new_submitted("task-rpc-ir8", "ctx-rpc-ir8");
        rpc_task_ir.transition_to(TaskState::Working, None, None)?;
        for _ in 1..MAX_A2A_PAUSE_CYCLES {
            rpc_task_ir.transition_to(TaskState::InputRequired, None, None)?;
            rpc_task_ir.transition_to(TaskState::Working, None, None)?;
        }
        rpc_task_ir.transition_to(TaskState::InputRequired, None, None)?;
        assert_eq!(rpc_task_ir.pause_cycle_count(), MAX_A2A_PAUSE_CYCLES);
        rpc_store.insert_task(rpc_task_ir)?;

        let ninth_pause_resp = handle_a2a_jsonrpc(
            &json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "taskId": "task-rpc-ir8",
                        "contextId": "ctx-rpc-ir8",
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireAuth": true
                            }
                        }]
                    }
                }
            }),
            &mut rpc_store,
        );
        assert_eq!(ninth_pause_resp["error"]["code"], A2A_ERR_ILLEGAL_STATE);
        let rejected_after_cap = rpc_store
            .get_task("task-rpc-ir8")
            .ok_or_else(|| WebMcpGateError::A2aProtocolError("missing task-rpc-ir8".to_string()))?;
        assert_eq!(rejected_after_cap.status.state, TaskState::Rejected);

        // Snapshot deserialization with 9 paused transitions MUST fail closed!
        let mut bad_transitions = Vec::new();
        bad_transitions.push(json!({"from": "submitted", "to": "working"}));
        for idx in 0..9_u8 {
            bad_transitions.push(json!({"from": "working", "to": "input-required"}));
            if idx < 8 {
                bad_transitions.push(json!({"from": "input-required", "to": "working"}));
            }
        }
        assert!(
            serde_json::from_value::<A2aTask>(json!({
                "id": "task-snap-9pauses",
                "contextId": "ctx-snap-9pauses",
                "status": { "state": "input-required" },
                "stateTransitions": bad_transitions
            }))
            .is_err()
        );

        // 2. History cap (`MAX_A2A_TASK_HISTORY = 64`) & Artifact cap (`MAX_A2A_TASK_ARTIFACTS = 32`).
        let mut hist_task = A2aTask::new_submitted("task-hist-cap", "ctx-hist-cap");
        let sample_msg = A2aMessage {
            message_id: "m-cap".to_string(),
            role: "user".to_string(),
            parts: vec![A2aPart::Text {
                text: "ping".to_string(),
            }],
            task_id: None,
            context_id: None,
            metadata: None,
        };
        for _ in 0..MAX_A2A_TASK_HISTORY {
            append_bounded_history(&mut hist_task, sample_msg.clone())?;
        }
        assert!(matches!(
            append_bounded_history(&mut hist_task, sample_msg),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_A2A_TASK_HISTORY,
                ..
            })
        ));

        let sample_art = A2aArtifact {
            artifact_id: "art-cap".to_string(),
            name: Some("quote".to_string()),
            description: None,
            parts: vec![A2aPart::Text {
                text: "ok".to_string(),
            }],
            metadata: None,
            extensions: Vec::new(),
        };
        for _ in 0..MAX_A2A_TASK_ARTIFACTS {
            hist_task.push_artifact(sample_art.clone())?;
        }
        assert!(matches!(
            hist_task.push_artifact(sample_art),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_A2A_TASK_ARTIFACTS,
                ..
            })
        ));

        // 3. `A2aTaskStore` bounded capacity & true terminal-task LRU eviction (`RT-35`).
        let mut lru_store = A2aTaskStore::new().with_max_tasks(3);
        assert_eq!(lru_store.max_tasks(), 3);

        // Note lexicographical order: `"task-a-first"` < `"task-b-second"`. Touching `"task-a-first"`
        // via `tasks/get` MUST cause LRU eviction to evict `"task-b-second"`, NOT `"task-a-first"`!
        let mut t_a = A2aTask::new_submitted("task-a-first", "ctx-lru");
        t_a.transition_to(TaskState::Working, None, None)?;
        t_a.transition_to(TaskState::Completed, None, None)?;
        lru_store.insert_task(t_a)?;

        let mut t_b = A2aTask::new_submitted("task-b-second", "ctx-lru");
        t_b.transition_to(TaskState::Working, None, None)?;
        t_b.transition_to(TaskState::Completed, None, None)?;
        lru_store.insert_task(t_b)?;

        let mut t_c_active = A2aTask::new_submitted("task-c-active", "ctx-lru");
        t_c_active.transition_to(TaskState::Working, None, None)?;
        t_c_active.transition_to(TaskState::InputRequired, None, None)?;
        lru_store.insert_task(t_c_active)?;

        // Touch `task-a-first` via `tasks/get` (also verifying zero-clone `historyLength` slicing).
        let touch_resp = handle_a2a_jsonrpc(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tasks/get",
                "params": { "id": "task-a-first", "historyLength": 1 }
            }),
            &mut lru_store,
        );
        assert_eq!(touch_resp["result"]["id"], "task-a-first");

        let t_d = A2aTask::new_submitted("task-d-fourth", "ctx-lru");
        lru_store.insert_task(t_d)?;
        assert_eq!(lru_store.len(), 3);
        assert!(
            lru_store.get_task("task-a-first").is_some(),
            "recently touched terminal task must survive LRU eviction"
        );
        assert!(
            lru_store.get_task("task-b-second").is_none(),
            "least-recently-touched terminal task must be evicted"
        );
        assert!(lru_store.get_task("task-c-active").is_some());

        // When all slots are occupied by non-terminal tasks, insertion MUST fail closed with `CapacityExceeded`!
        let mut full_active_store = A2aTaskStore::new().with_max_tasks(2);
        full_active_store.insert_task(A2aTask::new_submitted("active-1", "ctx-1"))?;
        full_active_store.insert_task(A2aTask::new_submitted("active-2", "ctx-2"))?;
        assert!(matches!(
            full_active_store.insert_task(A2aTask::new_submitted("active-3", "ctx-3")),
            Err(WebMcpGateError::CapacityExceeded { limit: 2, .. })
        ));

        Ok(())
    }

    #[test]
    fn rt36_a2a_x402_enforces_field_version_parity_and_single_use_replay_ledger()
    -> Result<(), WebMcpGateError> {
        let seed = [0x74_u8; 32];
        let buyer = Ed25519Identity::derive_scoped("webmcp-gate.rt36.a2a", "buyer", &seed);
        let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.rt36.a2a", "gate", &seed);

        let card = build_seller_sales_agent_card(
            "x402 v2 Seller",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            false,
            true,
            &[],
        );
        let webmcp_policy = WebMcpGatePolicy::default();
        let mut sales_policy = SalesGatePolicy {
            enable_ap2_gated_sales: true,
            ..SalesGatePolicy::default()
        };
        sales_policy.bind_buyer_identity(
            &buyer,
            CompanyId::parse("tenant_x402_buyer")?,
            BTreeSet::from([PrincipalId::parse("buyer_x402_agent")?]),
        );

        let mut idem = IdempotencyLedger::new();
        let mut x402_ledger = X402ReplayLedger::new();
        let rep = ReputationLedger::new();
        let rep_pol = ReputationTrustPolicy::default();
        let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
        let projected = BTreeMap::new();
        let mut store = A2aTaskStore::new();
        let now_unix = 1_700_200_000_u64;

        // 1. Start an x402-gated catalog search -> pauses in `auth-required` and stores V2 challenge.
        let (tid1, cid1) = {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_X402_V2),
                caller: None,
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402_ledger,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix,
            };
            let r = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "parts": [{
                                "kind": "data",
                                "data": {
                                    "action": "sales.catalog.search",
                                    "requireX402": true,
                                    "payeeAddress": "0x1111222233334444555566667777888899990000",
                                    "currency": "USDC",
                                    "caip2Network": "eip155:8453",
                                    "amountMinor": 300
                                }
                            }]
                        }
                    }
                }),
                &mut store,
                &mut ctx,
            );
            assert_eq!(r["result"]["status"]["state"], "auth-required");
            (
                r["result"]["id"].as_str().unwrap_or("").to_string(),
                r["result"]["contextId"].as_str().unwrap_or("").to_string(),
            )
        };

        let challenge = store
            .get_issued_x402_challenge(&tid1, now_unix)
            .ok_or_else(|| {
                WebMcpGateError::A2aProtocolError("missing x402 challenge".to_string())
            })?;
        assert_eq!(challenge.resource_uri, "https://seller.example.com/a2a/v1");

        let proof_v2 = X402PaymentProof::sign_for_challenge(
            &challenge,
            "buyer_x402_agent",
            now_unix,
            now_unix + 300,
            &buyer,
        )?;
        let (_, proof_v2_hdr_val) = proof_v2.encode_header()?;

        // 2. Cross-version field spoofing (`V2` proof stuffed into `xPayment` v1 field) on a cloned
        //    store MUST transition to `rejected`!
        {
            let mut bad_store = store.clone();
            let mut bad_x402 = x402_ledger.clone();
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_X402_V2),
                caller: None,
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut bad_x402,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix,
            };
            let bad_resp = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "taskId": tid1,
                            "contextId": cid1,
                            "parts": [{
                                "kind": "data",
                                "data": {
                                    "action": "sales.catalog.search",
                                    "requireX402": true,
                                    "xPayment": proof_v2_hdr_val
                                }
                            }]
                        }
                    }
                }),
                &mut bad_store,
                &mut ctx,
            );
            assert_eq!(bad_resp["result"]["status"]["state"], "rejected");
        }

        // 3. Valid `PAYMENT-SIGNATURE` (`paymentSignature`) submission completes and records nonce.
        {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_X402_V2),
                caller: None,
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402_ledger,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix,
            };
            let ok_resp = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "taskId": tid1,
                            "contextId": cid1,
                            "parts": [{
                                "kind": "data",
                                "data": {
                                    "action": "sales.catalog.search",
                                    "requireX402": true,
                                    "paymentSignature": proof_v2_hdr_val
                                }
                            }]
                        }
                    }
                }),
                &mut store,
                &mut ctx,
            );
            assert_eq!(ok_resp["result"]["status"]["state"], "completed");
        }
        assert_eq!(x402_ledger.len(), 1);

        // 4. Replaying the exact same `proof_v2` against another task holding the same challenge
        //    tuple MUST be rejected by `x402_replay_ledger` (`RT-36`)!
        let mut replay_task = A2aTask::new_submitted("task-x402-replay-2", "ctx-x402-replay-2");
        replay_task.transition_to(TaskState::Working, None, None)?;
        replay_task.transition_to(TaskState::AuthRequired, None, None)?;
        store.insert_task(replay_task)?;
        store
            .issued_x402_challenges
            .insert("task-x402-replay-2".to_string(), challenge, now_unix);
        {
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: Some(EXT_X402_V2),
                caller: None,
                webmcp_policy: &webmcp_policy,
                sales_policy: &sales_policy,
                idempotency_ledger: &mut idem,
                x402_replay_ledger: &mut x402_ledger,
                reputation_ledger: &rep,
                reputation_policy: &rep_pol,
                worm_log: &mut worm,
                gate_signer: &gate_signer,
                projected_tools: &projected,
                now_unix,
            };
            let replay_resp = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "message/send",
                    "params": {
                        "message": {
                            "role": "user",
                            "taskId": "task-x402-replay-2",
                            "contextId": "ctx-x402-replay-2",
                            "parts": [{
                                "kind": "data",
                                "data": {
                                    "action": "sales.catalog.search",
                                    "requireX402": true,
                                    "paymentSignature": proof_v2
                                }
                            }]
                        }
                    }
                }),
                &mut store,
                &mut ctx,
            );
            assert_eq!(replay_resp["result"]["status"]["state"], "rejected");
        }

        Ok(())
    }

    #[test]
    fn rt38_a2a_blocks_ssrf_urls_in_agent_card_file_parts_metadata_enforces_strict_roles_and_raw_crlf_headers()
    -> Result<(), WebMcpGateError> {
        // 1. Valid external HTTPS URLs pass.
        validate_external_https_url("https://seller.example.com/a2a/v1")?;
        validate_external_https_url("https://8.8.8.8/dns-query")?;

        // 2. Full `RT-38` SSRF vector matrix MUST fail closed across `validate_external_https_url`,
        //    `AgentCard::validate` (`interfaces[*].url`, `documentation_url`, `provider.url`,
        //    `open_id_connect_url`), `A2aPart::File.uri`, and JSON-RPC `params.metadata`.
        let ssrf_vectors = [
            "http://seller.example.com/a2a/v1",
            "https://user:secret@seller.example.com/a2a/v1",
            "https://seller.example.com\\evil",
            "https://seller.example.com/a2a\r\nX-Injected: 1",
            "https://localhost/a2a",
            "https://sub.localhost/a2a",
            "https://printer.local/a2a",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://intranet/a2a",
            "https://0.0.0.0/a2a",
            "https://127.0.0.1/a2a",
            "https://127.1/a2a",
            "https://2130706433/a2a",
            "https://0177.0.0.1/a2a",
            "https://0x7f000001/a2a",
            "https://0x7f.0.0.1/a2a",
            "https://10.0.0.1/a2a",
            "https://172.16.0.1/a2a",
            "https://192.168.1.1/a2a",
            "https://100.64.0.1/a2a",
            "https://169.254.169.254/latest/meta-data/",
            "https://169.254.170.2/v2/credentials",
            "https://224.0.0.1/a2a",
            "https://[::1]/a2a",
            "https://[::]/a2a",
            "https://[::ffff:127.0.0.1]/a2a",
            "https://[::ffff:7f00:1]/a2a",
            "https://[::ffff:8.8.8.8]/a2a",
            "https://[fc00::1]/a2a",
            "https://[fe80::1]/a2a",
            "https://[ff02::1]/a2a",
        ];

        let base_card = build_seller_sales_agent_card(
            "Hardened Seller",
            "https://seller.example.com",
            "https://seller.example.com/a2a/v1",
            false,
            false,
            &[],
        );
        base_card.validate()?;

        for bad_url in ssrf_vectors {
            assert!(
                validate_external_https_url(bad_url).is_err(),
                "expected validate_external_https_url to reject '{bad_url}'"
            );

            let mut bad_iface_card = base_card.clone();
            bad_iface_card.supported_interfaces[0].url = bad_url.to_string();
            assert!(
                bad_iface_card.validate().is_err(),
                "expected AgentCard interface.url to reject '{bad_url}'"
            );

            let mut bad_doc_card = base_card.clone();
            bad_doc_card.documentation_url = Some(bad_url.to_string());
            assert!(
                bad_doc_card.validate().is_err(),
                "expected AgentCard documentation_url to reject '{bad_url}'"
            );

            let mut bad_prov_card = base_card.clone();
            bad_prov_card.provider = Some(AgentProvider {
                organization: "Acme".to_string(),
                url: bad_url.to_string(),
            });
            assert!(
                bad_prov_card.validate().is_err(),
                "expected AgentCard provider.url to reject '{bad_url}'"
            );

            let mut bad_oidc_card = base_card.clone();
            bad_oidc_card.security_schemes.insert(
                "oidc".to_string(),
                SecurityScheme::OpenIdConnect {
                    open_id_connect_url: bad_url.to_string(),
                    description: None,
                },
            );
            assert!(
                bad_oidc_card.validate().is_err(),
                "expected AgentCard open_id_connect_url to reject '{bad_url}'"
            );

            assert!(
                serde_json::from_value::<A2aPart>(json!({
                    "kind": "file",
                    "uri": bad_url
                }))
                .is_err(),
                "expected A2aPart::File to reject '{bad_url}'"
            );
        }

        // 3. Missing or empty `protocolVersion` in `AgentCard.supportedInterfaces` MUST fail closed!
        assert!(
            serde_json::from_value::<AgentCard>(json!({
                "name": "Missing ProtocolVersion Card",
                "description": "invalid interface",
                "version": "1.0.0",
                "supportedInterfaces": [{
                    "url": "https://seller.example.com/a2a/v1",
                    "protocolBinding": "JSONRPC"
                }],
                "defaultInputModes": ["application/json"],
                "defaultOutputModes": ["application/json"],
                "skills": []
            }))
            .is_err()
        );
        let mut empty_proto_card = base_card.clone();
        empty_proto_card.supported_interfaces[0].protocol_version = "   ".to_string();
        assert!(empty_proto_card.validate().is_err());

        // 4. Strict `user` / `agent` roles & strict `A2aPart` key hygiene (`RT-38`).
        for valid_role in ["user", "agent", "ROLE_USER", "ROLE_AGENT"] {
            let msg: A2aMessage = serde_json::from_value(json!({
                "role": valid_role,
                "parts": [{ "text": "hello" }]
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert!(msg.role == "user" || msg.role == "agent");
        }
        for bad_role in [
            "system",
            "developer",
            "admin",
            "tool",
            "",
            " user ",
            "user\n",
        ] {
            assert!(
                serde_json::from_value::<A2aMessage>(json!({
                    "role": bad_role,
                    "parts": [{ "text": "hello" }]
                }))
                .is_err(),
                "expected A2aMessage to reject role {bad_role:?}"
            );
        }
        // Empty parts, multi-arm oneof polyglot, and unknown `A2aPart` keys MUST fail closed!
        assert!(
            serde_json::from_value::<A2aMessage>(json!({
                "role": "user",
                "parts": []
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<A2aPart>(json!({
                "text": "benign",
                "data": { "action": "sales.checkout.complete" }
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<A2aPart>(json!({
                "kind": "text",
                "text": "benign",
                "unexpectedKey": true
            }))
            .is_err()
        );

        // Confused-deputy SSRF metadata in `params.metadata` or `message.metadata` fails with `-32602`.
        let mut store = A2aTaskStore::new();
        let bad_meta_resp = handle_a2a_jsonrpc(
            &json!({
                "jsonrpc": "2.0",
                "id": 501,
                "method": "message/send",
                "params": {
                    "metadata": { "webhookUrl": "https://169.254.169.254/latest/meta-data/" },
                    "message": {
                        "role": "user",
                        "parts": [{ "text": "hi" }]
                    }
                }
            }),
            &mut store,
        );
        assert_eq!(bad_meta_resp["error"]["code"], JSONRPC_INVALID_PARAMS);

        // 5. Raw `X-A2A-Extensions` header control-character inspection BEFORE `.trim()` (`RT-38`).
        for bad_hdr in [
            format!("\r\n{EXT_UCP_AP2_MANDATE}"),
            format!("{EXT_UCP_AP2_MANDATE}\r\n"),
            format!("{EXT_UCP_AP2_MANDATE}\n"),
            format!("{EXT_UCP_AP2_MANDATE}\r"),
            format!("{EXT_UCP_AP2_MANDATE}\t"),
            format!("{EXT_UCP_AP2_MANDATE}\0"),
            format!("{EXT_UCP_AP2_MANDATE}\u{0085}"),
            "https://ucp.dev/spec with space".to_string(),
        ] {
            assert!(
                negotiate_a2a_extensions(&base_card, Some(&bad_hdr)).is_err(),
                "expected negotiate_a2a_extensions to reject raw control/whitespace header {bad_hdr:?}"
            );
        }

        Ok(())
    }

    #[test]
    fn x402_challenge_fails_closed_when_required_payment_directives_missing() {
        let mut store = A2aTaskStore::new();
        let task = A2aTask {
            id: "task-x402-missing".to_string(),
            context_id: "ctx-x402-missing".to_string(),
            status: TaskStatus {
                state: TaskState::Submitted,
                message: None,
                timestamp: None,
            },
            history: Vec::new(),
            artifacts: Vec::new(),
            state_transitions: Vec::new(),
            metadata: None,
            owner_company_id: None,
            owner_caller_id: None,
            security_locked: false,
            ap2_mandate_active: false,
            mid_chain_failure_taints: Vec::new(),
        };

        // Missing payeeAddress must fail closed rather than substituting a dummy address.
        let missing_payee = json!({
            "requireX402": true,
            "amountMinor": 300,
            "currency": "USDC",
            "caip2Network": "eip155:8453"
        });
        assert!(
            issue_and_store_x402_challenge(
                &mut store,
                &task,
                &missing_payee,
                "https://seller.example.com/a2a/v1/rpc",
                1_750_000_000,
            )
            .is_err()
        );

        // Missing or zero amountMinor must fail closed rather than substituting 100.
        let zero_amount = json!({
            "requireX402": true,
            "payeeAddress": "0x1111222233334444555566667777888899990000",
            "amountMinor": 0,
            "currency": "USDC",
            "caip2Network": "eip155:8453"
        });
        assert!(
            issue_and_store_x402_challenge(
                &mut store,
                &task,
                &zero_amount,
                "https://seller.example.com/a2a/v1/rpc",
                1_750_000_000,
            )
            .is_err()
        );

        // Stateless handle_a2a_jsonrpc path must also fail closed on missing currency/amountMinor.
        let resp = handle_a2a_jsonrpc(
            &json!({
                "jsonrpc": "2.0",
                "id": 901,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireX402": true,
                                "caip2Network": "eip155:8453"
                            }
                        }]
                    }
                }
            }),
            &mut store,
        );
        assert!(resp.get("error").is_some());
    }
}
