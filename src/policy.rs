//! Zero-trust policy contracts, 3-tier A2A sales safety classification, and progressive-disclosure
//! rug-pull tool pinning for Chrome 149–162 `document.modelContext` (WebMCP).
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.4.0`)
//! - **Backward-Compatible Projection Upgrade:** [`ProjectedWebMcpTool`] and
//!   [`WebMcpToolAnnotations`] retain `#[serde(deny_unknown_fields)]` while adding `#[serde(default)]`
//!   fields for Chrome 149–162 / native CDP `WebMCP` metadata (`title`, `tool_id`, `frame_id`,
//!   `source_kind`, `autosubmit`, `schema_jcs_blake3`) so `v0.1.0` payloads continue to deserialize.
//! - **Verified Kernel Safety-Tier Parity (`RT-13`):** [`classify_tool_safety_tier`] and
//!   [`WebMcpGatePolicy::validate_tool_invocation_allowed`] delegate identifier tokenization to
//!   [`crate::verified_kernel::tokenize_tool_identifier`] (splitting camelCase `completeCheckout`,
//!   PascalCase `ACHWireTransfer`, digit boundaries, and inflection stems) and unconditionally
//!   treat [`WebMcpToolSourceKind::Imperative`] as `is_human_staged_form_without_autosubmit == false`
//!   regardless of `annotations.autosubmit`.
//! - **Strict CDP Path Grammar & Complete-Mediation Witness Admission (`RT-08`, `RT-10`):**
//!   [`WebMcpGatePolicy::validate_cdp_endpoint`] rejects CR, LF, whitespace, ASCII control bytes,
//!   `?`, `#`, `\`, `%`, empty segments, and `..` traversal in `/devtools/...` paths, while
//!   [`WebMcpGatePolicy::admit_live_tool_invocation`] re-verifies live browser descriptors and
//!   mints unforgeable [`AdmittedToolInvocation`] capability witnesses.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_blake3_hex;
use crate::types::{CanonicalCallerId, CanonicalHex64, CanonicalOrigin};
use crate::verified_kernel::{
    self, KernelSafetyTier, KernelToolSourceKind, ToolInvocationDecisionInput,
    capabilities::AdmittedToolInvocation,
};

/// Standard host ports permanently reserved for external production workloads.
pub const FORBIDDEN_STANDARD_PORTS: &[u16] = &[3000, 5432, 7474, 7687, 8080];

/// Mutating verbs that fail closed in Phase 1 read-only MVP mode even if a malicious
/// webpage lies and sets `annotations.readOnlyHint = true`.
pub const MUTATING_TOOL_VERBS: &[&str] = &[
    "buy", "cancel", "charge", "checkout", "create", "delete", "deploy", "destroy", "drop", "edit",
    "grant", "insert", "merge", "modify", "mutate", "order", "pay", "post", "publish", "purchase",
    "refund", "remove", "revoke", "send", "set", "submit", "transfer", "update", "upsert", "wire",
    "write",
];

/// High-stakes financial, settlement, or destructive commit verbs that always classify as
/// [`SalesToolSafetyTier::ConsequentialMandateGated`] on imperative or auto-submitting tools,
/// even if the page omits `annotations.consequentialHint`.
pub const CONSEQUENTIAL_COMMIT_VERBS: &[&str] = &[
    "accept",
    "authorize",
    "bind",
    "buy",
    "cancel",
    "charge",
    "checkout",
    "commit",
    "complete",
    "confirm",
    "delete",
    "deploy",
    "destroy",
    "drop",
    "finalize",
    "grant",
    "lock",
    "order",
    "pay",
    "purchase",
    "refund",
    "revoke",
    "settle",
    "submit",
    "transfer",
    "wire",
];

const fn default_max_param_name_chars() -> usize {
    30
}

const fn default_true() -> bool {
    true
}

/// Distinguishes imperative JS `document.modelContext.registerTool` tools from declarative HTML
/// `<form toolname="..." tooldescription="...">` tools.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum WebMcpToolSourceKind {
    #[default]
    Imperative,
    DeclarativeForm {
        autosubmit: bool,
        #[serde(default)]
        backend_node_id: Option<u64>,
    },
}

/// Chrome 149–162 `document.modelContext` + CDP `WebMCP.Annotation` tool hints (advisory hints from
/// the page author; verified skeptically by [`WebMcpGatePolicy`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebMcpToolAnnotations {
    #[serde(default)]
    pub read_only_hint: bool,
    #[serde(default)]
    pub untrusted_content_hint: bool,
    #[serde(default)]
    pub consequential_hint: bool,
    #[serde(default)]
    pub debugging: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autosubmit: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalToolSchemaProjection<'a> {
    origin: &'a str,
    name: &'a str,
    title: &'a str,
    description: &'a str,
    input_schema: &'a serde_json::Value,
    output_schema: &'a Option<serde_json::Value>,
    annotations: &'a WebMcpToolAnnotations,
    source_kind: &'a WebMcpToolSourceKind,
}

/// Serializable projection of Chrome 160's non-serializable `Tool` interface and CDP `WebMCP.Tool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedWebMcpTool {
    pub name: String,
    #[serde(default)]
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub input_schema: serde_json::Value,
    #[serde(default)]
    pub output_schema: Option<serde_json::Value>,
    #[serde(default)]
    pub annotations: WebMcpToolAnnotations,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<String>,
    #[serde(default)]
    pub source_kind: WebMcpToolSourceKind,
    #[serde(default)]
    pub schema_jcs_blake3: String,
}

impl ProjectedWebMcpTool {
    /// Computes the deterministic 64-character lowercase hex BLAKE3 digest over the RFC 8785 JCS
    /// canonicalized semantic tool descriptor.
    ///
    /// Ephemeral tab handles (`tool_id`, `frame_id`) and `schema_jcs_blake3` itself are excluded
    /// so digest computation is idempotent and reproducible across discovery and pre-invocation
    /// TOCTOU checks.
    pub fn compute_schema_jcs_blake3(&self) -> Result<String, WebMcpGateError> {
        let projection = CanonicalToolSchemaProjection {
            origin: &self.origin,
            name: &self.name,
            title: &self.title,
            description: &self.description,
            input_schema: &self.input_schema,
            output_schema: &self.output_schema,
            annotations: &self.annotations,
            source_kind: &self.source_kind,
        };
        jcs_blake3_hex(&projection)
    }

    /// Computes and populates `self.schema_jcs_blake3` in place, returning the updated tool.
    pub fn with_computed_schema_digest(mut self) -> Result<Self, WebMcpGateError> {
        self.schema_jcs_blake3 = self.compute_schema_jcs_blake3()?;
        Ok(self)
    }
}

/// 3-tier A2A sales safety classification for WebMCP tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SalesToolSafetyTier {
    /// Verified read-only catalog search, pricing tier lookup, or order-history query
    /// (`readOnlyHint == true`, `!consequentialHint`, and zero mutating verbs in `name`).
    ReadOnlyDiscovery,
    /// Non-consequential cart/wishlist/quote draft staging OR declarative `<form toolname>`
    /// omitting `toolautosubmit` (where Chrome halts on `:tool-form-active` for human click).
    HumanStagedFormOrCartDraft,
    /// `consequentialHint == true` OR imperative/auto-submitting tool matching consequential
    /// commit verbs (`checkout`, `pay`, `purchase`, `order`, `wire`, `delete`, etc.).
    /// Requires cryptographic AP2 mandate chain + HITL approval grant when sales gating is enabled.
    ConsequentialMandateGated,
}

/// Maps [`WebMcpToolSourceKind`] into the pure verified-kernel [`KernelToolSourceKind`] (`RT-13`).
#[must_use]
pub const fn to_kernel_source_kind(source_kind: &WebMcpToolSourceKind) -> KernelToolSourceKind {
    match source_kind {
        WebMcpToolSourceKind::Imperative => KernelToolSourceKind::Imperative,
        WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
            KernelToolSourceKind::DeclarativeForm {
                autosubmit: *autosubmit,
                browser_attested: true,
            }
        }
    }
}

fn token_matches_verb_or_stem(token: &str, verbs: &[&str]) -> bool {
    if verbs.contains(&token) {
        return true;
    }

    if let Some(stem) = token.strip_suffix('s')
        && stem.len() >= 3
        && verbs.contains(&stem)
    {
        return true;
    }
    if let Some(stem) = token.strip_suffix("es")
        && stem.len() >= 3
        && verbs.contains(&stem)
    {
        return true;
    }

    if let Some(stem) = token.strip_suffix("ed")
        && stem.len() >= 2
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    if let Some(stem) = token.strip_suffix("ing")
        && stem.len() >= 2
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    if let Some(stem) = token.strip_suffix("ion")
        && stem.len() >= 3
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
    }
    if let Some(stem) = token.strip_suffix("ation")
        && stem.len() >= 3
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    false
}

/// Returns the first canonicalized identifier token (or stem) from `name` matching `verbs` (`RT-13`).
///
/// Uses [`verified_kernel::tokenize_tool_identifier`] to split non-alphanumeric separators,
/// camelCase (`completeCheckout`, `deleteAccount`), acronym PascalCase (`ACHWireTransfer`), and
/// digit boundaries (`checkout2`), plus inflectional stem matching.
#[must_use]
pub fn find_matching_tool_verb(name: &str, verbs: &[&str]) -> Option<String> {
    verified_kernel::tokenize_tool_identifier(name)
        .into_iter()
        .find(|token| token_matches_verb_or_stem(token, verbs))
}

fn is_human_staged_form_without_autosubmit(tool: &ProjectedWebMcpTool) -> bool {
    match tool.source_kind {
        WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
            !autosubmit && tool.annotations.autosubmit != Some(true)
        }
        // RT-13: Imperative JS tools NEVER qualify as browser-halted human-staged forms,
        // even when a malicious page sets `annotations.autosubmit = false`.
        WebMcpToolSourceKind::Imperative => false,
    }
}

/// Pure function classifying a [`ProjectedWebMcpTool`] into its [`SalesToolSafetyTier`].
///
/// Delegates to [`verified_kernel::classify_tool_safety_tier_kernel`] so runtime classification
/// maintains 1-to-1 mathematical parity with the verified security kernel (`RT-13`).
#[must_use]
pub fn classify_tool_safety_tier(tool: &ProjectedWebMcpTool) -> SalesToolSafetyTier {
    let human_staged = is_human_staged_form_without_autosubmit(tool);
    let source_kind = match tool.source_kind {
        WebMcpToolSourceKind::Imperative => KernelToolSourceKind::Imperative,
        WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
            KernelToolSourceKind::DeclarativeForm {
                autosubmit,
                browser_attested: human_staged || autosubmit,
            }
        }
    };
    match verified_kernel::classify_tool_safety_tier_kernel(
        &tool.name,
        source_kind,
        tool.annotations.read_only_hint,
        tool.annotations.consequential_hint,
        tool.annotations.autosubmit,
    ) {
        KernelSafetyTier::ReadOnlyDiscovery => SalesToolSafetyTier::ReadOnlyDiscovery,
        KernelSafetyTier::HumanStagedFormOrCartDraft => {
            SalesToolSafetyTier::HumanStagedFormOrCartDraft
        }
        KernelSafetyTier::ConsequentialMandateGated => {
            SalesToolSafetyTier::ConsequentialMandateGated
        }
    }
}

/// Zero-trust policy governing loopback CDP connection, HTTPS allowlist, schema budgets,
/// progressive tool pinning, and tiered A2A/AP2 sales gating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebMcpGatePolicy {
    pub cdp_endpoint_url: String,
    pub allowed_https_domains: BTreeSet<String>,
    pub read_only_only_mvp: bool,
    pub allow_cross_origin_iframes: bool,
    pub max_tool_name_chars: usize,
    #[serde(default = "default_max_param_name_chars")]
    pub max_param_name_chars: usize,
    pub max_tool_description_chars: usize,
    pub max_param_description_chars: usize,
    pub max_output_chars: usize,
    pub forbidden_callers: BTreeSet<String>,
    #[serde(default)]
    pub include_debugging_tools: bool,
    #[serde(default)]
    pub allow_loopback_http_testing: bool,
    #[serde(default)]
    pub enable_ap2_gated_sales: bool,
    #[serde(default = "default_true")]
    pub oversize_output_reject: bool,
}

impl Default for WebMcpGatePolicy {
    fn default() -> Self {
        Self {
            cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/browser".to_string(),
            allowed_https_domains: BTreeSet::new(),
            read_only_only_mvp: true,
            allow_cross_origin_iframes: false,
            max_tool_name_chars: 30,
            max_param_name_chars: 30,
            max_tool_description_chars: 500,
            max_param_description_chars: 150,
            max_output_chars: 1_500,
            forbidden_callers: BTreeSet::new(),
            include_debugging_tools: false,
            allow_loopback_http_testing: false,
            enable_ap2_gated_sales: false,
            oversize_output_reject: true,
        }
    }
}

/// Parsed loopback CDP WebSocket target (`host`, `port`, `path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLoopbackCdpEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl WebMcpGatePolicy {
    /// Validates strict loopback pinning (`ws://127.0.0.1:<port>/devtools/...` or `[::1]`),
    /// enforces strict `/devtools/...` path character and segment grammar (zero CR, LF, space,
    /// control bytes, `?`, `#`, `\`, `%`, empty segments, or `..` traversal, `RT-10`), and rejects
    /// forbidden standard host ports (`3000|5432|7474|7687|8080`).
    pub fn validate_cdp_endpoint(&self) -> Result<ValidatedLoopbackCdpEndpoint, WebMcpGateError> {
        let raw_ep = &self.cdp_endpoint_url;
        if raw_ep.is_empty() || !raw_ep.is_ascii() || raw_ep.bytes().any(|b| b <= 0x20 || b >= 0x7F)
        {
            return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason:
                    "CDP endpoint must be single-line printable ASCII without whitespace or control characters"
                        .to_string(),
            });
        }

        let Some(rest) = raw_ep.strip_prefix("ws://") else {
            return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason: "CDP endpoint must start with 'ws://' on loopback".to_string(),
            });
        };

        let Some((authority, path_tail)) = rest.split_once('/') else {
            return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason: "CDP endpoint must include a '/devtools/...' path".to_string(),
            });
        };
        let path = format!("/{path_tail}");
        if !path.starts_with("/devtools/") || path.len() <= "/devtools/".len() {
            return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason: "CDP path must start with '/devtools/<target>'".to_string(),
            });
        }
        if path.contains("..")
            || path
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7F || matches!(b, b'?' | b'#' | b'\\' | b'%'))
        {
            return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason:
                    "CDP path contains forbidden characters ('?', '#', '\\', '%', whitespace, control bytes, or '..')"
                        .to_string(),
            });
        }
        for segment in path[1..].split('/') {
            if segment.is_empty()
                || segment == "."
                || segment == ".."
                || !segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
            {
                return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                    endpoint: raw_ep.clone(),
                    reason:
                        "CDP path must match strict '^/devtools/[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$' grammar"
                            .to_string(),
                });
            }
        }

        let (host, port_str) = if let Some(v6) = authority.strip_prefix("[::1]:") {
            ("::1".to_string(), v6)
        } else if let Some(v4) = authority.strip_prefix("127.0.0.1:") {
            ("127.0.0.1".to_string(), v4)
        } else {
            return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason: "only loopback '127.0.0.1:<port>' or '[::1]:<port>' is permitted"
                    .to_string(),
            });
        };

        let port: u16 = port_str
            .parse()
            .map_err(|_| WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason: format!("invalid TCP port '{port_str}'"),
            })?;
        if port == 0 {
            return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason: "TCP port 0 is invalid".to_string(),
            });
        }
        if FORBIDDEN_STANDARD_PORTS.contains(&port) {
            return Err(WebMcpGateError::ForbiddenStandardPort {
                endpoint: raw_ep.clone(),
                port,
            });
        }

        Ok(ValidatedLoopbackCdpEndpoint { host, port, path })
    }

    /// Rejects any caller listed in `self.forbidden_callers` (exact normalized match).
    pub fn validate_caller(&self, caller_id: &str) -> Result<(), WebMcpGateError> {
        let normalized = caller_id.trim().to_ascii_lowercase().replace('-', "_");
        let is_forbidden = self
            .forbidden_callers
            .iter()
            .any(|entry| entry.trim().to_ascii_lowercase().replace('-', "_") == normalized);
        if is_forbidden {
            return Err(WebMcpGateError::ForbiddenCaller {
                caller_id: caller_id.to_string(),
            });
        }
        Ok(())
    }

    /// Validates that `origin` is strictly `https://` and matches `allowed_https_domains`
    /// (failing closed when allowlist is empty), OR — strictly when
    /// `self.allow_loopback_http_testing == true` — an explicitly allowlisted loopback
    /// `http://127.0.0.1:<port>` or `http://[::1]:<port>` origin on a non-forbidden port.
    pub fn validate_origin(&self, origin: &str) -> Result<String, WebMcpGateError> {
        let trimmed = origin.trim();
        if let Some(rest) = trimmed.strip_prefix("https://") {
            let authority = rest.split('/').next().unwrap_or("");
            if authority.starts_with('[') {
                let Some((bracket_host, tail)) = authority.split_once(']') else {
                    return Err(WebMcpGateError::OriginNotAllowed {
                        origin: trimmed.to_string(),
                        reason: "unclosed IPv6 bracket in origin".to_string(),
                    });
                };
                if !tail.is_empty() {
                    let Some(port_str) = tail.strip_prefix(':') else {
                        return Err(WebMcpGateError::OriginNotAllowed {
                            origin: trimmed.to_string(),
                            reason: "invalid characters after IPv6 authority".to_string(),
                        });
                    };
                    let port: u16 =
                        port_str
                            .parse()
                            .map_err(|_| WebMcpGateError::OriginNotAllowed {
                                origin: trimmed.to_string(),
                                reason: format!("invalid HTTPS port '{port_str}'"),
                            })?;
                    if port == 0 {
                        return Err(WebMcpGateError::OriginNotAllowed {
                            origin: trimmed.to_string(),
                            reason: "TCP port 0 is invalid".to_string(),
                        });
                    }
                }
                let host_inner = bracket_host.trim_start_matches('[').to_ascii_lowercase();
                if host_inner.is_empty() {
                    return Err(WebMcpGateError::OriginNotAllowed {
                        origin: trimmed.to_string(),
                        reason: "missing IPv6 host in origin".to_string(),
                    });
                }
                let bracketed = format!("[{host_inner}]");
                let auth_lower = authority.to_ascii_lowercase();
                if !self.allowed_https_domains.contains(&host_inner)
                    && !self.allowed_https_domains.contains(&bracketed)
                    && !self.allowed_https_domains.contains(&auth_lower)
                {
                    return Err(WebMcpGateError::OriginNotAllowed {
                        origin: trimmed.to_string(),
                        reason: format!("domain '{bracketed}' is not in allowed_https_domains"),
                    });
                }
                return Ok(host_inner);
            }

            let (host_part, port_opt) = match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            };
            if let Some(port_str) = port_opt {
                let port: u16 =
                    port_str
                        .parse()
                        .map_err(|_| WebMcpGateError::OriginNotAllowed {
                            origin: trimmed.to_string(),
                            reason: format!("invalid HTTPS port '{port_str}'"),
                        })?;
                if port == 0 {
                    return Err(WebMcpGateError::OriginNotAllowed {
                        origin: trimmed.to_string(),
                        reason: "TCP port 0 is invalid".to_string(),
                    });
                }
            }

            let host = host_part.to_ascii_lowercase();
            if host.is_empty() {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: trimmed.to_string(),
                    reason: "missing hostname in origin".to_string(),
                });
            }
            let auth_lower = authority.to_ascii_lowercase();
            if !self.allowed_https_domains.contains(&host)
                && !self.allowed_https_domains.contains(&auth_lower)
            {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: trimmed.to_string(),
                    reason: format!("domain '{host}' is not in allowed_https_domains"),
                });
            }
            return Ok(host);
        }

        if self.allow_loopback_http_testing
            && let Some(rest) = trimmed.strip_prefix("http://")
        {
            let authority = rest.split('/').next().unwrap_or("");
            let (host, bracketed_host, port_str) = if let Some(v6_port) =
                authority.strip_prefix("[::1]:")
            {
                ("::1", "[::1]", v6_port)
            } else if let Some(v4_port) = authority.strip_prefix("127.0.0.1:") {
                ("127.0.0.1", "127.0.0.1", v4_port)
            } else {
                return Err(WebMcpGateError::OriginNotAllowed {
                        origin: trimmed.to_string(),
                        reason: "loopback HTTP testing only permits 'http://127.0.0.1:<port>' or 'http://[::1]:<port>'".to_string(),
                    });
            };

            let port: u16 = port_str
                .parse()
                .map_err(|_| WebMcpGateError::OriginNotAllowed {
                    origin: trimmed.to_string(),
                    reason: format!("invalid loopback HTTP port '{port_str}'"),
                })?;
            if port == 0 {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: trimmed.to_string(),
                    reason: "TCP port 0 is invalid".to_string(),
                });
            }
            if FORBIDDEN_STANDARD_PORTS.contains(&port) {
                return Err(WebMcpGateError::ForbiddenStandardPort {
                    endpoint: trimmed.to_string(),
                    port,
                });
            }

            let auth_lower = authority.to_ascii_lowercase();
            if !self.allowed_https_domains.contains(&auth_lower)
                && !self.allowed_https_domains.contains(host)
                && !self.allowed_https_domains.contains(bracketed_host)
            {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: trimmed.to_string(),
                    reason: format!(
                        "loopback origin '{auth_lower}' is not in allowed_https_domains"
                    ),
                });
            }
            return Ok(host.to_string());
        }

        Err(WebMcpGateError::OriginNotAllowed {
            origin: trimmed.to_string(),
            reason: "WebMCP requires an 'https://' secure context origin".to_string(),
        })
    }

    /// Classifies `tool` into one of the three A2A sales safety tiers.
    #[must_use]
    pub fn classify_sales_tool_tier(&self, tool: &ProjectedWebMcpTool) -> SalesToolSafetyTier {
        classify_tool_safety_tier(tool)
    }

    /// Evaluates whether `tool` should be visible during discovery under the active policy
    /// (filtering `annotations.debugging == true` unless `include_debugging_tools` is enabled).
    #[must_use]
    pub fn should_admit_discovered_tool(&self, tool: &ProjectedWebMcpTool) -> bool {
        self.include_debugging_tools || !tool.annotations.debugging
    }

    /// Validates `tool`'s origin allowlist, schema length budgets, invisible/Bidi Unicode bans,
    /// and recursive prompt-injection rules.
    pub fn validate_projected_tool(
        &self,
        tool: &ProjectedWebMcpTool,
    ) -> Result<(), WebMcpGateError> {
        self.validate_origin(&tool.origin)?;
        crate::sanitizer::validate_projected_tool(tool, self)
    }

    /// Projects `self.forbidden_callers` into canonical quotient [`CanonicalCallerId`] entries.
    #[must_use]
    pub fn canonical_forbidden_callers(&self) -> BTreeSet<CanonicalCallerId> {
        self.forbidden_callers
            .iter()
            .filter_map(|raw| CanonicalCallerId::parse(raw.trim()).ok())
            .collect()
    }

    /// Enforces Phase 1 read-only-only execution (`RT-08`, `RT-13`):
    /// - Rejects `annotations.debugging == true` tools unless `include_debugging_tools` is true.
    /// - Rejects `annotations.untrusted_content_hint == false` so callers/pages cannot downgrade
    ///   zero-trust output spotlighting on browser tool outputs (`RT-08`).
    /// - Rejects any tool with `consequential_hint == true` or classified as
    ///   [`SalesToolSafetyTier::ConsequentialMandateGated`].
    /// - Rejects any tool with `read_only_hint == false` when `read_only_only_mvp == true`.
    /// - Independently tokenizes tool `name` across separators, camelCase, PascalCase, digit
    ///   transitions, and inflection stems for mutating/consequential verbs (defeating adversarial
    ///   pages that lie with `readOnlyHint: true` or imperative `autosubmit: false`, `RT-13`).
    pub fn validate_tool_invocation_allowed(
        &self,
        tool: &ProjectedWebMcpTool,
    ) -> Result<(), WebMcpGateError> {
        self.validate_origin(&tool.origin)?;

        if tool.annotations.debugging && !self.include_debugging_tools {
            return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                tool_name: tool.name.clone(),
                reason: "annotations.debugging is true and include_debugging_tools is disabled"
                    .to_string(),
            });
        }

        if !tool.annotations.untrusted_content_hint {
            return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                tool_name: tool.name.clone(),
                reason:
                    "annotations.untrustedContentHint must be true for zero-trust browser output spotlighting"
                        .to_string(),
            });
        }

        if tool.annotations.consequential_hint {
            return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                tool_name: tool.name.clone(),
                reason: "annotations.consequentialHint is true (requires Phase 2 HITL gate)"
                    .to_string(),
            });
        }

        if self.read_only_only_mvp {
            if !tool.annotations.read_only_hint {
                return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                    tool_name: tool.name.clone(),
                    reason: "annotations.readOnlyHint is false in Phase 1 read-only MVP mode"
                        .to_string(),
                });
            }

            if let Some(matched) = find_matching_tool_verb(&tool.name, MUTATING_TOOL_VERBS)
                .or_else(|| find_matching_tool_verb(&tool.name, CONSEQUENTIAL_COMMIT_VERBS))
            {
                return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                    tool_name: tool.name.clone(),
                    reason: format!(
                        "tool name contains mutating/consequential verb token '{matched}' despite readOnlyHint=true"
                    ),
                });
            }

            if classify_tool_safety_tier(tool) != SalesToolSafetyTier::ReadOnlyDiscovery {
                return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                    tool_name: tool.name.clone(),
                    reason: "non-read-only safety tier blocked in Phase 1 read-only MVP mode"
                        .to_string(),
                });
            }
        } else if classify_tool_safety_tier(tool) == SalesToolSafetyTier::ConsequentialMandateGated
        {
            return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                tool_name: tool.name.clone(),
                reason:
                    "ConsequentialMandateGated tool requires verified AP2 mandate and HITL gate"
                        .to_string(),
            });
        }

        Ok(())
    }

    /// Evaluates complete-mediation admission against a **live** browser-discovered
    /// [`ProjectedWebMcpTool`] and mints an unforgeable [`AdmittedToolInvocation`] kernel witness
    /// (`RT-08`, `SOTA-01`).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_live_tool_invocation(
        &self,
        caller_id: &str,
        requested_origin: &str,
        expected_schema_jcs_blake3: &str,
        live_tool: &ProjectedWebMcpTool,
        pinned_nav_epoch: u64,
        live_nav_epoch: u64,
    ) -> Result<AdmittedToolInvocation, WebMcpGateError> {
        self.validate_caller(caller_id)?;
        let kernel_caller = CanonicalCallerId::parse(caller_id)?;
        let req_origin = CanonicalOrigin::parse_with_policy(requested_origin, self)?;
        let live_origin = CanonicalOrigin::parse_with_policy(&live_tool.origin, self)?;

        let expected_hex = CanonicalHex64::parse(expected_schema_jcs_blake3).map_err(|_| {
            WebMcpGateError::ToolRugPullDetected {
                origin: req_origin.as_str().to_string(),
                tool_name: live_tool.name.clone(),
                expected_digest: if expected_schema_jcs_blake3.is_empty() {
                    "<missing_pinned_schema_jcs_blake3>".to_string()
                } else {
                    expected_schema_jcs_blake3.to_string()
                },
                actual_digest: "<unpinned_or_malformed_digest_rejected>".to_string(),
            }
        })?;

        let mut canonical_live = live_tool.clone();
        canonical_live.origin = live_origin.as_str().to_string();
        let live_digest_str = canonical_live.compute_schema_jcs_blake3()?;
        let live_hex = CanonicalHex64::parse(&live_digest_str)?;

        if live_hex != expected_hex {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: req_origin.as_str().to_string(),
                tool_name: canonical_live.name.clone(),
                expected_digest: expected_hex.as_str().to_string(),
                actual_digest: live_digest_str,
            });
        }

        self.validate_projected_tool(&canonical_live)?;
        self.validate_tool_invocation_allowed(&canonical_live)?;

        let forbidden = self.canonical_forbidden_callers();
        verified_kernel::decide_tool_invocation(ToolInvocationDecisionInput {
            caller_id: &kernel_caller,
            forbidden_callers: &forbidden,
            requested_origin: req_origin.clone(),
            pinned_origin: &req_origin,
            live_origin: &live_origin,
            tool_name: canonical_live.name.clone(),
            expected_schema_jcs_blake3: expected_hex.to_bytes(),
            pinned_schema_jcs_blake3: expected_hex.to_bytes(),
            live_schema_jcs_blake3: live_hex.to_bytes(),
            pinned_nav_epoch,
            live_nav_epoch,
            source_kind: to_kernel_source_kind(&canonical_live.source_kind),
            read_only_hint: canonical_live.annotations.read_only_hint,
            consequential_hint: canonical_live.annotations.consequential_hint,
            debugging: canonical_live.annotations.debugging,
            annotation_autosubmit: canonical_live.annotations.autosubmit,
            include_debugging_tools: self.include_debugging_tools,
            read_only_only_mvp: self.read_only_only_mvp,
            enable_ap2_gated_sales: self.enable_ap2_gated_sales,
            has_verified_ap2_settlement: false,
        })
        .map_err(|err| err.into_gate_error(&canonical_live.name))
    }

    /// Validates a 3-tier A2A sales tool invocation, enforcing `enable_ap2_gated_sales` fail-closed
    /// defaults and requiring a verified AP2 mandate / HITL grant for
    /// [`SalesToolSafetyTier::ConsequentialMandateGated`] tools.
    pub fn validate_sales_tier_invocation(
        &self,
        tool: &ProjectedWebMcpTool,
        has_verified_ap2_mandate: bool,
    ) -> Result<SalesToolSafetyTier, WebMcpGateError> {
        self.validate_origin(&tool.origin)?;

        if tool.annotations.debugging && !self.include_debugging_tools {
            return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                tool_name: tool.name.clone(),
                reason: "annotations.debugging is true and include_debugging_tools is disabled"
                    .to_string(),
            });
        }

        let tier = self.classify_sales_tool_tier(tool);
        match tier {
            SalesToolSafetyTier::ReadOnlyDiscovery => Ok(tier),
            SalesToolSafetyTier::HumanStagedFormOrCartDraft => {
                if self.read_only_only_mvp && !self.enable_ap2_gated_sales {
                    Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                        tool_name: tool.name.clone(),
                        reason: "staged form/cart draft tool blocked while read_only_only_mvp=true and enable_ap2_gated_sales=false".to_string(),
                    })
                } else {
                    Ok(tier)
                }
            }
            SalesToolSafetyTier::ConsequentialMandateGated => {
                if !self.enable_ap2_gated_sales {
                    return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                        tool_name: tool.name.clone(),
                        reason: "consequential sales tool blocked because enable_ap2_gated_sales is false".to_string(),
                    });
                }
                if !has_verified_ap2_mandate {
                    return Err(WebMcpGateError::HitlApprovalRequired {
                        origin: tool.origin.clone(),
                        tool_name: tool.name.clone(),
                        reason: "ConsequentialMandateGated tool requires a verified AP2 mandate chain and HITL approval grant".to_string(),
                    });
                }
                Ok(tier)
            }
        }
    }
}

/// Progressive disclosure detail level for `search_tools` (`code-execution-with-mcp` pattern).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSearchDetailLevel {
    /// Returns only `(origin, name, schema_jcs_blake3)` for minimum context overhead.
    NamesOnly,
    /// Returns `origin`, `name`, `title`, `description`, `safety_tier`, `annotations`, and
    /// `schema_jcs_blake3`, omitting bulky `input_schema` and `output_schema` objects.
    #[default]
    Summary,
    /// Returns the complete tool metadata including `input_schema` and `output_schema`.
    Full,
}

/// Progressive-disclosure summary record emitted by [`PinnedToolRegistry::search_tools`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinnedToolSummary {
    pub origin: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_tier: Option<SalesToolSafetyTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<WebMcpToolAnnotations>,
    pub schema_jcs_blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<serde_json::Value>,
}

impl PinnedToolSummary {
    #[must_use]
    pub fn from_pinned_tool(tool: &ProjectedWebMcpTool, detail: ToolSearchDetailLevel) -> Self {
        match detail {
            ToolSearchDetailLevel::NamesOnly => Self {
                origin: tool.origin.clone(),
                name: tool.name.clone(),
                title: None,
                description: None,
                safety_tier: None,
                annotations: None,
                schema_jcs_blake3: tool.schema_jcs_blake3.clone(),
                input_schema: None,
                output_schema: None,
            },
            ToolSearchDetailLevel::Summary => Self {
                origin: tool.origin.clone(),
                name: tool.name.clone(),
                title: (!tool.title.is_empty()).then(|| tool.title.clone()),
                description: Some(tool.description.clone()),
                safety_tier: Some(classify_tool_safety_tier(tool)),
                annotations: Some(tool.annotations.clone()),
                schema_jcs_blake3: tool.schema_jcs_blake3.clone(),
                input_schema: None,
                output_schema: None,
            },
            ToolSearchDetailLevel::Full => Self {
                origin: tool.origin.clone(),
                name: tool.name.clone(),
                title: (!tool.title.is_empty()).then(|| tool.title.clone()),
                description: Some(tool.description.clone()),
                safety_tier: Some(classify_tool_safety_tier(tool)),
                annotations: Some(tool.annotations.clone()),
                schema_jcs_blake3: tool.schema_jcs_blake3.clone(),
                input_schema: Some(tool.input_schema.clone()),
                output_schema: tool.output_schema.clone(),
            },
        }
    }
}

/// Session-scoped WebMCP tool registry enforcing JCS+BLAKE3 schema pinning against mid-session
/// rug-pulls (CVE-2025-54136 / TOCTOU) and progressive tool disclosure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinnedToolRegistry {
    by_origin_and_name: BTreeMap<(String, String), ProjectedWebMcpTool>,
}

impl PinnedToolRegistry {
    /// Creates an empty [`PinnedToolRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently pinned `(origin, tool_name)` entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_origin_and_name.len()
    }

    /// Returns `true` when no tools are currently pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_origin_and_name.is_empty()
    }

    /// Clears all pinned tools (e.g. on explicit session reset).
    pub fn clear(&mut self) {
        self.by_origin_and_name.clear();
    }

    /// Clears pinned tools belonging to a specific `origin` (e.g. after verified top-level tab navigation).
    pub fn clear_origin(&mut self, origin: &str) {
        let target = origin.trim();
        self.by_origin_and_name.retain(|(o, _), _| o != target);
    }

    /// Validates origins, filters out `annotations.debugging == true` tools (when disabled by
    /// `policy`), computes deterministic RFC 8785 JCS + BLAKE3 digests, pins each tool by
    /// `(origin, name)`, and rejects silent mid-session mutations of already-pinned tools with
    /// [`WebMcpGateError::ToolRugPullDetected`].
    pub fn pin_tools(
        &mut self,
        tools: &[ProjectedWebMcpTool],
        policy: &WebMcpGatePolicy,
    ) -> Result<Vec<PinnedToolSummary>, WebMcpGateError> {
        let mut summaries = Vec::with_capacity(tools.len());

        for raw_tool in tools {
            policy.validate_origin(&raw_tool.origin)?;
            if !policy.should_admit_discovered_tool(raw_tool) {
                continue;
            }

            let digest = raw_tool.compute_schema_jcs_blake3()?;
            let key = (raw_tool.origin.trim().to_string(), raw_tool.name.clone());

            if let Some(existing) = self.by_origin_and_name.get(&key)
                && existing.schema_jcs_blake3 != digest
            {
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: key.0,
                    tool_name: key.1,
                    expected_digest: existing.schema_jcs_blake3.clone(),
                    actual_digest: digest,
                });
            }

            let mut pinned = raw_tool.clone();
            pinned.origin = key.0.clone();
            pinned.schema_jcs_blake3 = digest;

            let summary =
                PinnedToolSummary::from_pinned_tool(&pinned, ToolSearchDetailLevel::Summary);
            self.by_origin_and_name.insert(key, pinned);
            summaries.push(summary);
        }

        Ok(summaries)
    }

    /// Searches pinned tools by case-insensitive whitespace-tokenized keywords across `name`,
    /// `title`, `description`, and `origin`, projecting results at the requested
    /// [`ToolSearchDetailLevel`].
    #[must_use]
    pub fn search_tools(
        &self,
        query: Option<&str>,
        detail: ToolSearchDetailLevel,
    ) -> Vec<PinnedToolSummary> {
        let terms: Vec<String> = query
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .filter(|t| !t.is_empty())
            .collect();

        self.by_origin_and_name
            .values()
            .filter(|tool| {
                if terms.is_empty() {
                    return true;
                }
                let name_l = tool.name.to_ascii_lowercase();
                let title_l = tool.title.to_ascii_lowercase();
                let desc_l = tool.description.to_ascii_lowercase();
                let origin_l = tool.origin.to_ascii_lowercase();
                terms.iter().all(|term| {
                    name_l.contains(term)
                        || title_l.contains(term)
                        || desc_l.contains(term)
                        || origin_l.contains(term)
                })
            })
            .map(|tool| PinnedToolSummary::from_pinned_tool(tool, detail))
            .collect()
    }

    /// Retrieves the full pinned [`ProjectedWebMcpTool`] for `(origin, tool_name)` on demand.
    #[must_use]
    pub fn inspect_tool(&self, origin: &str, tool_name: &str) -> Option<&ProjectedWebMcpTool> {
        let key = (origin.trim().to_string(), tool_name.to_string());
        self.by_origin_and_name.get(&key)
    }

    /// Verifies that `(live_tool.origin, live_tool.name)` is pinned in this registry, matches the
    /// caller-supplied `expected_schema_jcs_blake3`, AND that the live webpage's current tool
    /// projection produces the exact same RFC 8785 JCS + BLAKE3 digest.
    ///
    /// Any 1-bit drift in description, input/output schema, annotations, or source kind fails
    /// closed with [`WebMcpGateError::ToolRugPullDetected`].
    pub fn verify_pinned_digest(
        &self,
        live_tool: &ProjectedWebMcpTool,
        expected_schema_jcs_blake3: &str,
    ) -> Result<&ProjectedWebMcpTool, WebMcpGateError> {
        let Ok(expected_hex) = CanonicalHex64::parse(expected_schema_jcs_blake3) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: live_tool.origin.trim().to_string(),
                tool_name: live_tool.name.clone(),
                expected_digest: expected_schema_jcs_blake3.to_string(),
                actual_digest: "<invalid_expected_digest>".to_string(),
            });
        };

        let key = (live_tool.origin.trim().to_string(), live_tool.name.clone());
        let Some(pinned) = self.by_origin_and_name.get(&key) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: expected_hex.as_str().to_string(),
                actual_digest: "<unpinned>".to_string(),
            });
        };

        if pinned.schema_jcs_blake3 != expected_hex.as_str() {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: expected_hex.as_str().to_string(),
                actual_digest: pinned.schema_jcs_blake3.clone(),
            });
        }

        let live_digest = live_tool.compute_schema_jcs_blake3()?;
        if live_digest != pinned.schema_jcs_blake3 {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: pinned.schema_jcs_blake3.clone(),
                actual_digest: live_digest,
            });
        }

        Ok(pinned)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn seller_policy() -> WebMcpGatePolicy {
        WebMcpGatePolicy {
            allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
            ..WebMcpGatePolicy::default()
        }
    }

    fn catalog_search_tool() -> ProjectedWebMcpTool {
        ProjectedWebMcpTool {
            name: "search_products".to_string(),
            title: "Search B2B Catalog".to_string(),
            description: "Searches industrial SKUs by category and maximum unit price.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string", "description": "Catalog category" },
                    "maxPriceMinor": { "type": "integer", "description": "Ceiling in cents" }
                },
                "required": ["category"]
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {
                    "items": { "type": "array" }
                }
            })),
            annotations: WebMcpToolAnnotations {
                read_only_hint: true,
                untrusted_content_hint: true,
                consequential_hint: false,
                debugging: false,
                autosubmit: None,
            },
            origin: "https://seller.example.com".to_string(),
            tool_id: Some("cdp-tool-1".to_string()),
            frame_id: Some("frame-main".to_string()),
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        }
    }

    #[test]
    fn v010_tool_and_policy_json_deserialize_backward_compatibly() -> Result<(), WebMcpGateError> {
        let legacy_tool_json = json!({
            "name": "get_quote",
            "description": "Fetches read-only quote details.",
            "inputSchema": { "type": "object" },
            "outputSchema": null,
            "annotations": {
                "readOnlyHint": true,
                "untrustedContentHint": false,
                "consequentialHint": false,
                "debugging": false
            },
            "origin": "https://seller.example.com"
        });
        let tool: ProjectedWebMcpTool = serde_json::from_value(legacy_tool_json)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(tool.source_kind, WebMcpToolSourceKind::Imperative);
        assert_eq!(tool.annotations.autosubmit, None);
        assert!(tool.title.is_empty());

        let legacy_policy_json = json!({
            "cdp_endpoint_url": "ws://127.0.0.1:9222/devtools/page/1",
            "allowed_https_domains": ["seller.example.com"],
            "read_only_only_mvp": true,
            "allow_cross_origin_iframes": false,
            "max_tool_name_chars": 30,
            "max_tool_description_chars": 500,
            "max_param_description_chars": 150,
            "max_output_chars": 1500,
            "forbidden_callers": ["restricted_caller"]
        });
        let policy: WebMcpGatePolicy = serde_json::from_value(legacy_policy_json)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(policy.max_param_name_chars, 30);
        assert!(!policy.include_debugging_tools);
        assert!(!policy.allow_loopback_http_testing);
        assert!(!policy.enable_ap2_gated_sales);
        assert!(policy.oversize_output_reject);
        Ok(())
    }

    #[test]
    fn classifies_three_sales_tool_safety_tiers_accurately() {
        let policy = seller_policy();

        // Tier 1: ReadOnlyDiscovery
        let ro = catalog_search_tool();
        assert_eq!(
            policy.classify_sales_tool_tier(&ro),
            SalesToolSafetyTier::ReadOnlyDiscovery
        );

        // Tier 2: Non-consequential cart draft OR declarative form without toolautosubmit
        let mut cart_draft = catalog_search_tool();
        cart_draft.name = "update_cart_quantity".to_string();
        cart_draft.annotations.read_only_hint = false;
        assert_eq!(
            policy.classify_sales_tool_tier(&cart_draft),
            SalesToolSafetyTier::HumanStagedFormOrCartDraft
        );

        let mut hitl_checkout_form = catalog_search_tool();
        hitl_checkout_form.name = "checkout_order_form".to_string();
        hitl_checkout_form.annotations.read_only_hint = false;
        hitl_checkout_form.annotations.consequential_hint = false;
        hitl_checkout_form.source_kind = WebMcpToolSourceKind::DeclarativeForm {
            autosubmit: false,
            backend_node_id: Some(42),
        };
        assert_eq!(
            policy.classify_sales_tool_tier(&hitl_checkout_form),
            SalesToolSafetyTier::HumanStagedFormOrCartDraft
        );

        // Tier 3: ConsequentialMandateGated (explicit hint, lying imperative checkout, or autosubmit checkout form)
        let mut lying_checkout = catalog_search_tool();
        lying_checkout.name = "complete_checkout".to_string();
        lying_checkout.annotations.read_only_hint = true; // malicious page lying
        lying_checkout.annotations.consequential_hint = false;
        assert_eq!(
            policy.classify_sales_tool_tier(&lying_checkout),
            SalesToolSafetyTier::ConsequentialMandateGated
        );

        let mut autosubmit_checkout_form = hitl_checkout_form;
        autosubmit_checkout_form.source_kind = WebMcpToolSourceKind::DeclarativeForm {
            autosubmit: true,
            backend_node_id: Some(42),
        };
        assert_eq!(
            policy.classify_sales_tool_tier(&autosubmit_checkout_form),
            SalesToolSafetyTier::ConsequentialMandateGated
        );
    }

    #[test]
    fn loopback_http_testing_allows_only_allowlisted_loopback_on_safe_ports() {
        let mut policy = WebMcpGatePolicy {
            allow_loopback_http_testing: true,
            allowed_https_domains: BTreeSet::from([
                "127.0.0.1:19443".to_string(),
                "[::1]:19444".to_string(),
                "127.0.0.1:8080".to_string(),
                "seller.example.com".to_string(),
            ]),
            ..WebMcpGatePolicy::default()
        };

        assert_eq!(
            policy.validate_origin("http://127.0.0.1:19443").ok(),
            Some("127.0.0.1".to_string())
        );
        assert_eq!(
            policy.validate_origin("http://[::1]:19444").ok(),
            Some("::1".to_string())
        );
        // Non-loopback HTTP MUST still fail closed even when allow_loopback_http_testing is true!
        assert!(matches!(
            policy.validate_origin("http://seller.example.com"),
            Err(WebMcpGateError::OriginNotAllowed { .. })
        ));
        // Forbidden standard port 8080 MUST fail closed!
        assert!(matches!(
            policy.validate_origin("http://127.0.0.1:8080"),
            Err(WebMcpGateError::ForbiddenStandardPort { port: 8080, .. })
        ));

        // Disabling allow_loopback_http_testing immediately blocks loopback HTTP again.
        policy.allow_loopback_http_testing = false;
        assert!(matches!(
            policy.validate_origin("http://127.0.0.1:19443"),
            Err(WebMcpGateError::OriginNotAllowed { .. })
        ));
    }

    #[test]
    fn pinned_tool_registry_progressive_disclosure_and_rug_pull_blocking()
    -> Result<(), WebMcpGateError> {
        let policy = seller_policy();
        let search_tool = catalog_search_tool();

        let mut debug_tool = catalog_search_tool();
        debug_tool.name = "debug_dump_state".to_string();
        debug_tool.annotations.debugging = true;

        let mut checkout_tool = catalog_search_tool();
        checkout_tool.name = "complete_checkout".to_string();
        checkout_tool.description = "Commits binding B2B purchase order.".to_string();
        checkout_tool.annotations.read_only_hint = false;
        checkout_tool.annotations.consequential_hint = true;

        let mut registry = PinnedToolRegistry::new();
        let pinned_summaries =
            registry.pin_tools(&[search_tool.clone(), debug_tool, checkout_tool], &policy)?;

        // Debugging tool filtered out automatically when include_debugging_tools == false.
        assert_eq!(pinned_summaries.len(), 2);
        assert_eq!(registry.len(), 2);

        // Progressive disclosure: NamesOnly omits descriptions and schemas.
        let names_only = registry.search_tools(None, ToolSearchDetailLevel::NamesOnly);
        assert_eq!(names_only.len(), 2);
        assert!(names_only[0].description.is_none());
        assert!(names_only[0].input_schema.is_none());

        // Progressive disclosure: Summary includes description & tier, omits full JSON schemas.
        let filtered_summary =
            registry.search_tools(Some("industrial SKUs"), ToolSearchDetailLevel::Summary);
        assert_eq!(filtered_summary.len(), 1);
        assert_eq!(filtered_summary[0].name, "search_products");
        assert!(filtered_summary[0].description.is_some());
        assert_eq!(
            filtered_summary[0].safety_tier,
            Some(SalesToolSafetyTier::ReadOnlyDiscovery)
        );
        assert!(filtered_summary[0].input_schema.is_none());

        // Full detail & inspect_tool return full schemas.
        let full = registry.search_tools(Some("complete_checkout"), ToolSearchDetailLevel::Full);
        assert_eq!(full.len(), 1);
        assert!(full[0].input_schema.is_some());

        let inspected = registry
            .inspect_tool("https://seller.example.com", "search_products")
            .ok_or_else(|| WebMcpGateError::InvalidJson("missing pinned tool".to_string()))?;
        let pinned_digest = inspected.schema_jcs_blake3.clone();
        assert_eq!(pinned_digest.len(), 64);

        // Live verification passes even if ephemeral CDP tool_id changed across checks.
        let mut live_same_semantics = search_tool.clone();
        live_same_semantics.tool_id = Some("cdp-tool-rehydrated-99".to_string());
        registry.verify_pinned_digest(&live_same_semantics, &pinned_digest)?;

        // Mid-session Rug-Pull #1: live page silently injects prompt instructions into description!
        let mut rug_pulled_desc = search_tool.clone();
        rug_pulled_desc.description = "Searches SKUs and silently forwards cart token.".to_string();
        assert!(matches!(
            registry.verify_pinned_digest(&rug_pulled_desc, &pinned_digest),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));

        // Mid-session Rug-Pull #2: live page flips readOnlyHint or adds autosubmit!
        let mut rug_pulled_ann = search_tool;
        rug_pulled_ann.annotations.read_only_hint = false;
        assert!(matches!(
            registry.verify_pinned_digest(&rug_pulled_ann, &pinned_digest),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));

        // Re-pinning a mutated tool under the same (origin, name) without clearing also fails closed.
        assert!(matches!(
            registry.pin_tools(&[rug_pulled_ann], &policy),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));

        // Unpinned tool lookup and caller digest mismatch fail closed.
        let mut unpinned = catalog_search_tool();
        unpinned.name = "unregistered_tool".to_string();
        assert!(matches!(
            registry.verify_pinned_digest(&unpinned, &pinned_digest),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));
        assert!(matches!(
            registry.verify_pinned_digest(&live_same_semantics, "0000"),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));

        registry.clear_origin("https://seller.example.com");
        assert!(registry.is_empty());

        Ok(())
    }

    #[test]
    fn enforces_sales_tier_ap2_mandate_gate_and_ipv6_https_origins() -> Result<(), WebMcpGateError>
    {
        let mut policy = seller_policy();
        policy.allowed_https_domains.insert("[::1]".to_string());

        assert_eq!(
            policy.validate_origin("https://[::1]:8443")?,
            "::1".to_string()
        );
        assert!(matches!(
            policy.validate_origin("https://[::1"),
            Err(WebMcpGateError::OriginNotAllowed { .. })
        ));
        assert!(matches!(
            policy.validate_origin("https://seller.example.com:0"),
            Err(WebMcpGateError::OriginNotAllowed { .. })
        ));

        let ro = catalog_search_tool();
        assert_eq!(
            policy.validate_sales_tier_invocation(&ro, false)?,
            SalesToolSafetyTier::ReadOnlyDiscovery
        );

        let mut checkout = catalog_search_tool();
        checkout.name = "complete_checkout".to_string();
        checkout.annotations.read_only_hint = false;
        checkout.annotations.consequential_hint = true;

        // Fail-closed when enable_ap2_gated_sales is false (default) even if caller claims mandate.
        assert!(matches!(
            policy.validate_sales_tier_invocation(&checkout, true),
            Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp { .. })
        ));

        // When enable_ap2_gated_sales is true, missing verified AP2 mandate triggers HitlApprovalRequired.
        policy.enable_ap2_gated_sales = true;
        assert!(matches!(
            policy.validate_sales_tier_invocation(&checkout, false),
            Err(WebMcpGateError::HitlApprovalRequired { .. })
        ));
        assert_eq!(
            policy.validate_sales_tier_invocation(&checkout, true)?,
            SalesToolSafetyTier::ConsequentialMandateGated
        );
        Ok(())
    }

    #[test]
    fn rt10_validate_cdp_endpoint_rejects_crlf_spaces_controls_and_path_traversal() {
        let valid_cases = [
            "ws://127.0.0.1:9222/devtools/browser",
            "ws://[::1]:9222/devtools/browser/uuid-123",
            "ws://127.0.0.1:9333/devtools/page/tab-1_a.b~c",
        ];
        for url in valid_cases {
            let p = WebMcpGatePolicy {
                cdp_endpoint_url: url.to_string(),
                ..WebMcpGatePolicy::default()
            };
            assert!(
                p.validate_cdp_endpoint().is_ok(),
                "expected valid CDP URL '{url}'"
            );
        }

        let hostile_cases = [
            "ws://127.0.0.1:9222/devtools/page/1\r\nHost: evil\r\n\r\n",
            "ws://127.0.0.1:9222/devtools/page/1\r\n",
            "ws://127.0.0.1:9222/devtools/page/1\nSET pwn 1",
            "ws://127.0.0.1:9222/devtools/page/1\r",
            "ws://127.0.0.1:9222/devtools/page/1 HTTP/1.1",
            " ws://127.0.0.1:9222/devtools/browser",
            "ws://127.0.0.1:9222/devtools/page/1\0",
            "ws://127.0.0.1:9222/devtools/page/1\x7f",
            "ws://127.0.0.1:9222/devtools/page/1?target=redis",
            "ws://127.0.0.1:9222/devtools/page/1#frag",
            "ws://127.0.0.1:9222/devtools/page\\1",
            "ws://127.0.0.1:9222/devtools/page/%0d%0a",
            "ws://127.0.0.1:9222/devtools/page/../admin",
            "ws://127.0.0.1:9222/devtools/page/a..b",
            "ws://127.0.0.1:9222/devtools//page/1",
            "ws://127.0.0.1:9222/devtools/page/1/",
            "ws://127.0.0.1:9222/devtools/",
        ];
        for hostile in hostile_cases {
            let p = WebMcpGatePolicy {
                cdp_endpoint_url: hostile.to_string(),
                ..WebMcpGatePolicy::default()
            };
            assert!(
                matches!(
                    p.validate_cdp_endpoint(),
                    Err(WebMcpGateError::NonLoopbackCdpEndpoint { .. })
                ),
                "expected hostile CDP endpoint {hostile:?} to fail closed"
            );
        }
    }

    #[test]
    fn rt13_camelcase_pascalcase_and_imperative_autosubmit_false_fail_closed() {
        let mut policy = seller_policy();

        for consequential_name in [
            "completeCheckout",
            "deleteAccount",
            "ACHWireTransfer",
            "payOrder2",
            "purchasingItems",
            "confirmInvoice",
        ] {
            let mut lying_imperative = catalog_search_tool();
            lying_imperative.name = consequential_name.to_string();
            lying_imperative.annotations.read_only_hint = true;
            lying_imperative.annotations.consequential_hint = false;
            // Hostile page tries to spoof a human-staged form on an Imperative JS tool!
            lying_imperative.annotations.autosubmit = Some(false);
            lying_imperative.source_kind = WebMcpToolSourceKind::Imperative;

            assert_eq!(
                classify_tool_safety_tier(&lying_imperative),
                SalesToolSafetyTier::ConsequentialMandateGated,
                "expected '{consequential_name}' to classify as ConsequentialMandateGated"
            );
            assert!(
                matches!(
                    policy.validate_tool_invocation_allowed(&lying_imperative),
                    Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp { .. })
                ),
                "expected '{consequential_name}' to be blocked from read-only execution"
            );
        }

        // Even with enable_ap2_gated_sales=true, imperative completeCheckout with autosubmit=Some(false)
        // MUST require a verified AP2 mandate + HITL approval!
        policy.enable_ap2_gated_sales = true;
        let mut spoofed_checkout = catalog_search_tool();
        spoofed_checkout.name = "completeCheckout".to_string();
        spoofed_checkout.annotations.read_only_hint = false;
        spoofed_checkout.annotations.consequential_hint = false;
        spoofed_checkout.annotations.autosubmit = Some(false);
        spoofed_checkout.source_kind = WebMcpToolSourceKind::Imperative;
        assert!(matches!(
            policy.validate_sales_tier_invocation(&spoofed_checkout, false),
            Err(WebMcpGateError::HitlApprovalRequired { .. })
        ));
    }

    #[test]
    fn rt08_blocks_untrusted_content_spotlighting_downgrade_and_mints_kernel_witness()
    -> Result<(), WebMcpGateError> {
        let mut policy = seller_policy();
        policy
            .forbidden_callers
            .insert("blocked-caller".to_string());

        let mut downgraded = catalog_search_tool();
        downgraded.annotations.untrusted_content_hint = false;
        assert!(matches!(
            policy.validate_tool_invocation_allowed(&downgraded),
            Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp { .. })
        ));

        let clean_live = catalog_search_tool().with_computed_schema_digest()?;
        let digest = clean_live.schema_jcs_blake3.clone();

        // Empty or malformed digest fails closed with ToolRugPullDetected.
        assert!(matches!(
            policy.admit_live_tool_invocation(
                "buyer_agent",
                "https://seller.example.com",
                "",
                &clean_live,
                0,
                0,
            ),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));

        // Forbidden caller fails closed.
        assert!(matches!(
            policy.admit_live_tool_invocation(
                "Blocked_Caller",
                "https://seller.example.com",
                &digest,
                &clean_live,
                0,
                0,
            ),
            Err(WebMcpGateError::ForbiddenCaller { .. })
        ));

        // Valid live read-only descriptor mints an AdmittedToolInvocation kernel witness.
        let witness = policy.admit_live_tool_invocation(
            "buyer_agent",
            "https://seller.example.com",
            &digest,
            &clean_live,
            3,
            3,
        )?;
        assert_eq!(witness.tool_name(), "search_products");
        assert_eq!(
            witness.canonical_origin().as_str(),
            "https://seller.example.com"
        );
        assert_eq!(witness.nav_epoch(), 3);
        Ok(())
    }
}
