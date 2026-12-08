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
//!   [`WebMcpGatePolicy::validate_cdp_endpoint`] restricts targets strictly to `/devtools/browser`,
//!   `/devtools/browser/<id>`, or `/devtools/page/<id>` (`1..=128` `[A-Za-z0-9._~-]` bytes; zero CR,
//!   LF, whitespace, ASCII control bytes, `?`, `#`, `\`, `%`, empty segments, or `..` traversal),
//!   while [`WebMcpGatePolicy::admit_live_tool_invocation`] re-verifies live browser descriptors and
//!   mints unforgeable [`AdmittedToolInvocation`] capability witnesses.
//! - **Epoch-Bound `WebMcpCapabilityToken` (`SOTA-06`):** [`PinnedToolRegistry`] maintains a
//!   `Zeroizing<[u8; 32]>` per-session keyed-BLAKE3 MAC key and per-origin monotonic `nav_epoch`
//!   counters. [`PinnedToolRegistry::issue_capability_token`] and
//!   [`PinnedToolRegistry::verify_capability_token`] cryptographically bind
//!   `(canonical_origin, tool_name, safety_tier, schema_jcs_blake3, nav_epoch)`, while
//!   [`PinnedToolRegistry::bump_navigation_epoch`] invalidates pre-navigation capability tokens on
//!   SPA or top-level frame navigation.
//! - **RFC 6454 Canonical Origin Quotient, Caller Quotient & Bounded Registry (`RT-33`, `RT-34`, `RT-35`):**
//!   [`WebMcpGatePolicy::validate_origin`] enforces strict [`CanonicalOrigin`] grammar (rejecting
//!   paths, trailing slashes, queries, fragments, userinfo, backslashes, [`FORBIDDEN_STANDARD_PORTS`],
//!   and the active CDP debugger port on both `https://` and loopback `http://`, while requiring
//!   explicit `host:port` allowlist entries for non-443 HTTPS and loopback HTTP testing).
//!   [`WebMcpGatePolicy::validate_caller`] normalizes callers via [`CanonicalCallerId`] fail-closed,
//!   and [`PinnedToolRegistry`] keys pins on canonical origins (`https://SHOP.EXAMPLE.COM:443` ==
//!   `https://shop.example.com`) bounded by [`MAX_PINNED_TOOLS_PER_ORIGIN`] (`64`) and
//!   [`MAX_PINNED_TOOLS_TOTAL`] (`256`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::WebMcpGateError;
use crate::jcs::jcs_blake3_hex;
use crate::sanitizer::SpotlightingMode;
use crate::types::{CanonicalCallerId, CanonicalHex64, CanonicalOrigin};
use crate::verified_kernel::{
    self, KernelSafetyTier, KernelToolSourceKind, ToolInvocationDecisionInput,
    capabilities::AdmittedToolInvocation,
};

/// Standard host ports permanently reserved for external production workloads.
pub const FORBIDDEN_STANDARD_PORTS: &[u16] = &[3000, 5432, 7474, 7687, 8080];

/// Maximum pinned WebMCP tools permitted per canonical origin in [`PinnedToolRegistry`] (`RT-35`).
pub const MAX_PINNED_TOOLS_PER_ORIGIN: usize = 64;

/// Maximum total pinned WebMCP tools permitted across a session [`PinnedToolRegistry`] (`RT-35`).
pub const MAX_PINNED_TOOLS_TOTAL: usize = 256;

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

const fn default_untrusted_spotlighting_mode() -> SpotlightingMode {
    SpotlightingMode::XmlDelimiter
}

const fn default_max_tools_per_origin() -> usize {
    16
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_top_frame: Option<bool>,
    #[serde(default)]
    pub source_kind: WebMcpToolSourceKind,
    #[serde(default)]
    pub schema_jcs_blake3: String,
}

impl ProjectedWebMcpTool {
    /// Computes the deterministic 64-character lowercase hex BLAKE3 digest over the RFC 8785 JCS
    /// canonicalized semantic tool descriptor.
    ///
    /// Ephemeral tab handles (`tool_id`, `frame_id`, `is_top_frame`) and `schema_jcs_blake3` itself
    /// are excluded so the 8-field canonical projection and
    /// `ToolAndOriginGuard.lean::Full8FieldToolProjection` remain 100% bit-identical across
    /// discovery and pre-invocation TOCTOU checks.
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
    #[serde(default = "default_untrusted_spotlighting_mode")]
    pub untrusted_spotlighting_mode: SpotlightingMode,
    #[serde(default = "default_max_tools_per_origin")]
    pub max_tools_per_origin: usize,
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
            untrusted_spotlighting_mode: SpotlightingMode::XmlDelimiter,
            max_tools_per_origin: 16,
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
        let segments: Vec<&str> = path[1..].split('/').collect();
        for segment in &segments {
            if segment.is_empty()
                || segment.len() > 128
                || *segment == "."
                || *segment == ".."
                || !segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
            {
                return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                    endpoint: raw_ep.clone(),
                    reason:
                        "CDP path must match strict '^/devtools/(browser(/[A-Za-z0-9._~-]{1,128})?|page/[A-Za-z0-9._~-]{1,128})$' grammar"
                            .to_string(),
                });
            }
        }
        let valid_target_shape = matches!(
            segments.as_slice(),
            ["devtools", "browser"] | ["devtools", "browser", _] | ["devtools", "page", _]
        );
        if !valid_target_shape {
            return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
                endpoint: raw_ep.clone(),
                reason:
                    "CDP path must target '/devtools/browser', '/devtools/browser/<id>', or '/devtools/page/<id>'"
                        .to_string(),
            });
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

    /// Extracts the configured TCP port of `self.cdp_endpoint_url` (even if the path is custom) so
    /// [`Self::validate_origin`] always excludes the active loopback CDP debugger port (`RT-33`).
    #[must_use]
    pub fn cdp_port(&self) -> Option<u16> {
        if let Ok(ep) = self.validate_cdp_endpoint() {
            return Some(ep.port);
        }
        let raw = self.cdp_endpoint_url.trim();
        let rest = raw
            .strip_prefix("ws://")
            .or_else(|| raw.strip_prefix("wss://"))?;
        let authority = rest.split(['/', '?', '#', '\\']).next()?;
        let port_str = if let Some(after_open) = authority.strip_prefix('[') {
            let (_, tail) = after_open.split_once(']')?;
            tail.strip_prefix(':')?
        } else {
            let (_, p) = authority.split_once(':')?;
            p
        };
        port_str.parse::<u16>().ok().filter(|&p| p > 0)
    }

    /// Validates `caller_id` via [`CanonicalCallerId::parse`] (rejecting empty, leading/trailing or
    /// interior whitespace, non-ASCII, control, and invisible/Bidi Unicode while folding ASCII
    /// uppercase to lowercase and `'-' | '.' | ':' -> '_'`), failing closed on any malformed entry
    /// in `self.forbidden_callers` or on a normalized denylist match (`RT-34`).
    pub fn validate_caller(&self, caller_id: &str) -> Result<(), WebMcpGateError> {
        let _ = self.validate_and_canonicalize_caller(caller_id)?;
        Ok(())
    }

    /// Canonicalizes `caller_id` into [`CanonicalCallerId`] and verifies it is not excluded by
    /// `self.forbidden_callers`, failing closed if any configured `forbidden_callers` entry is
    /// itself malformed (`RT-34`).
    pub fn validate_and_canonicalize_caller(
        &self,
        caller_id: &str,
    ) -> Result<CanonicalCallerId, WebMcpGateError> {
        let canonical = CanonicalCallerId::parse(caller_id)?;
        let forbidden = self.try_canonical_forbidden_callers()?;
        if forbidden.contains(&canonical) {
            return Err(WebMcpGateError::ForbiddenCaller {
                caller_id: caller_id.to_string(),
            });
        }
        Ok(canonical)
    }

    /// Validates `origin` against strict RFC 6454 [`CanonicalOrigin`] grammar and
    /// `self.allowed_https_domains`, returning the normalized canonical origin string (`RT-33`):
    /// - Rejects empty strings, whitespace, paths (`/`), trailing slashes, queries (`?`),
    ///   fragments (`#`), userinfo (`@`), backslashes (`\`), non-ASCII, and invisible/control chars.
    /// - Rejects [`FORBIDDEN_STANDARD_PORTS`] (`3000, 5432, 7474, 7687, 8080`) AND `self.cdp_port()`
    ///   on **both** `https://` and loopback `http://`.
    /// - Requires explicit `host:port` in `allowed_https_domains` for non-443 `https://` origins
    ///   and for all loopback `http://127.0.0.1:<port>` / `http://[::1]:<port>` testing origins.
    /// - Normalizes scheme and host to lowercase ASCII and strips default `:443` (`https`) / `:80`
    ///   (`http` loopback) ports.
    pub fn validate_origin(&self, origin: &str) -> Result<String, WebMcpGateError> {
        let parsed = CanonicalOrigin::parse_strict(
            origin,
            self.allow_loopback_http_testing,
            self.cdp_port(),
        )?;

        if self.allowed_https_domains.is_empty() {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: origin.to_string(),
                reason: "allowed_https_domains is empty (fail-closed)".to_string(),
            });
        }

        if parsed.scheme() == "http" {
            let explicit_host_port = format!("{}:{}", parsed.host(), parsed.effective_port());
            let explicit_http_origin = format!("http://{explicit_host_port}");
            let allowed = self.allowed_https_domains.iter().any(|entry| {
                let t = entry.trim();
                t.eq_ignore_ascii_case(&explicit_host_port)
                    || t.eq_ignore_ascii_case(&explicit_http_origin)
            });
            if !allowed {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: origin.to_string(),
                    reason: format!(
                        "loopback HTTP origin requires explicit '{explicit_host_port}' in allowed_https_domains"
                    ),
                });
            }
            return Ok(parsed.as_str().to_string());
        }

        if parsed.port().is_some() {
            let explicit_auth = parsed.authority();
            let explicit_https_origin = format!("https://{explicit_auth}");
            let allowed = self.allowed_https_domains.iter().any(|entry| {
                let t = entry.trim();
                t.eq_ignore_ascii_case(&explicit_auth)
                    || t.eq_ignore_ascii_case(&explicit_https_origin)
            });
            if !allowed {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: origin.to_string(),
                    reason: format!(
                        "non-default HTTPS port requires explicit '{explicit_auth}' in allowed_https_domains"
                    ),
                });
            }
            return Ok(parsed.as_str().to_string());
        }

        let host = parsed.host();
        let host_443 = format!("{host}:443");
        let full_https = format!("https://{host}");
        let full_https_443 = format!("https://{host}:443");
        let allowed = self.allowed_https_domains.iter().any(|entry| {
            let t = entry.trim();
            t.eq_ignore_ascii_case(host)
                || t.eq_ignore_ascii_case(&host_443)
                || t.eq_ignore_ascii_case(&full_https)
                || t.eq_ignore_ascii_case(&full_https_443)
        });
        if !allowed {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: origin.to_string(),
                reason: format!("domain '{host}' is not in allowed_https_domains"),
            });
        }
        Ok(parsed.as_str().to_string())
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

    /// Fail-closed projection of `self.forbidden_callers` into canonical quotient
    /// [`CanonicalCallerId`] entries (`RT-34`).
    pub fn try_canonical_forbidden_callers(
        &self,
    ) -> Result<BTreeSet<CanonicalCallerId>, WebMcpGateError> {
        let mut out = BTreeSet::new();
        for raw in &self.forbidden_callers {
            out.insert(CanonicalCallerId::parse(raw)?);
        }
        Ok(out)
    }

    /// Projects valid `self.forbidden_callers` entries into canonical quotient [`CanonicalCallerId`]s.
    #[must_use]
    pub fn canonical_forbidden_callers(&self) -> BTreeSet<CanonicalCallerId> {
        self.forbidden_callers
            .iter()
            .filter_map(|raw| CanonicalCallerId::parse(raw).ok())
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
        let kernel_caller = self.validate_and_canonicalize_caller(caller_id)?;
        let _ = self.validate_origin(requested_origin)?;
        let _ = self.validate_origin(&live_tool.origin)?;
        let cdp_port = self.cdp_port();
        let req_origin = CanonicalOrigin::parse_strict(
            requested_origin,
            self.allow_loopback_http_testing,
            cdp_port,
        )?;
        let live_origin = CanonicalOrigin::parse_strict(
            &live_tool.origin,
            self.allow_loopback_http_testing,
            cdp_port,
        )?;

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

        let forbidden = self.try_canonical_forbidden_callers()?;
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

/// Progressive-disclosure summary record emitted by [`PinnedToolRegistry::pin_tools`] and
/// [`PinnedToolRegistry::search_tools`].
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
    #[serde(
        rename = "capability_token",
        alias = "capabilityToken",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub capability_token: Option<WebMcpCapabilityToken>,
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
                capability_token: None,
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
                capability_token: None,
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
                capability_token: None,
                input_schema: Some(tool.input_schema.clone()),
                output_schema: tool.output_schema.clone(),
            },
        }
    }
}

/// Per-session, navigation-epoch-bound keyed-BLAKE3 capability token authorizing invocation of a
/// pinned WebMCP tool (`SOTA-06`).
///
/// Binds `(origin, tool_name, safety_tier, schema_jcs_blake3, nav_epoch)` under the session's
/// non-exportable 256-bit `PinnedToolRegistry` MAC key so SPA or frame navigation immediately
/// invalidates stale capability tokens even if the same tool name is re-registered afterward.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebMcpCapabilityToken {
    pub origin: String,
    #[serde(alias = "tool_name")]
    pub tool_name: String,
    #[serde(alias = "safety_tier")]
    pub safety_tier: SalesToolSafetyTier,
    #[serde(alias = "schema_jcs_blake3")]
    pub schema_jcs_blake3: String,
    #[serde(alias = "nav_epoch")]
    pub nav_epoch: u64,
    #[serde(alias = "mac_blake3_hex")]
    pub mac_blake3_hex: String,
}

static REGISTRY_FALLBACK_NONCE: AtomicU64 = AtomicU64::new(1);

fn generate_session_mac_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0_u8; 32]);
    if getrandom::getrandom(&mut *key).is_ok() && *key != [0_u8; 32] {
        return key;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x517c_c1b7_2722_0a95);
    let seq = REGISTRY_FALLBACK_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut h = blake3::Hasher::new_derive_key("webmcp-gate.registry-fallback-mac-key.v1");
    h.update(&nanos.to_le_bytes());
    h.update(&seq.to_le_bytes());
    *key = *h.finalize().as_bytes();
    key
}

fn safety_tier_domain_tag(tier: SalesToolSafetyTier) -> u8 {
    match tier {
        SalesToolSafetyTier::ReadOnlyDiscovery => 0x01,
        SalesToolSafetyTier::HumanStagedFormOrCartDraft => 0x02,
        SalesToolSafetyTier::ConsequentialMandateGated => 0x03,
    }
}

fn hash_len_prefixed_field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
}

fn compute_capability_token_mac(
    session_mac_key: &[u8; 32],
    origin: &CanonicalOrigin,
    tool_name: &str,
    safety_tier: SalesToolSafetyTier,
    schema_digest_bytes: &[u8; 32],
    nav_epoch: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(session_mac_key);
    hash_len_prefixed_field(&mut h, b"webmcp-gate.capability-token.v1");
    hash_len_prefixed_field(&mut h, origin.as_str().as_bytes());
    hash_len_prefixed_field(&mut h, tool_name.as_bytes());
    h.update(&[safety_tier_domain_tag(safety_tier)]);
    h.update(schema_digest_bytes);
    h.update(&nav_epoch.to_be_bytes());
    *h.finalize().as_bytes()
}

fn constant_time_eq_32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    let mut i = 0;
    while i < 32 {
        diff |= lhs[i] ^ rhs[i];
        i += 1;
    }
    diff == 0
}

fn canonicalize_registry_origin(raw: &str) -> Result<String, WebMcpGateError> {
    CanonicalOrigin::parse(raw).map(|c| c.as_str().to_string())
}

/// Deterministic diff emitted by [`PinnedToolRegistry::diff_and_repin_origin`] (`P1-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolSurfaceDiff {
    pub origin: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
    pub previous_epoch: u64,
    pub new_epoch: u64,
}

/// Session-scoped WebMCP tool registry enforcing JCS+BLAKE3 schema pinning against mid-session
/// rug-pulls (CVE-2025-54136 / TOCTOU), progressive tool disclosure, `nav_epoch`-bound
/// [`WebMcpCapabilityToken`] issuance/verification (`SOTA-06`), and untrusted-output taint
/// tracking (`P1-5`).
#[derive(Clone, PartialEq, Eq)]
pub struct PinnedToolRegistry {
    by_origin_and_name: BTreeMap<(String, String), ProjectedWebMcpTool>,
    nav_epochs_by_origin: BTreeMap<String, u64>,
    tainted_origins: BTreeSet<String>,
    session_mac_key: Zeroizing<[u8; 32]>,
}

impl Default for PinnedToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PinnedToolRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedToolRegistry")
            .field("by_origin_and_name", &self.by_origin_and_name)
            .field("nav_epochs_by_origin", &self.nav_epochs_by_origin)
            .field("tainted_origins", &self.tainted_origins)
            .field("session_mac_key", &"[REDACTED]")
            .finish()
    }
}

impl PinnedToolRegistry {
    /// Creates an empty [`PinnedToolRegistry`] with a fresh 256-bit per-session CSPRNG MAC key.
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_origin_and_name: BTreeMap::new(),
            nav_epochs_by_origin: BTreeMap::new(),
            tainted_origins: BTreeSet::new(),
            session_mac_key: generate_session_mac_key(),
        }
    }

    /// Fallible CSPRNG constructor failing closed if OS entropy is unavailable.
    pub fn try_new_csprng() -> Result<Self, WebMcpGateError> {
        let mut key = Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(&mut *key).map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "OS CSPRNG failed minting PinnedToolRegistry session MAC key: {e}"
            ))
        })?;
        if *key == [0_u8; 32] {
            return Err(WebMcpGateError::AttestationError(
                "rejected all-zero PinnedToolRegistry session MAC key".to_string(),
            ));
        }
        Ok(Self {
            by_origin_and_name: BTreeMap::new(),
            nav_epochs_by_origin: BTreeMap::new(),
            tainted_origins: BTreeSet::new(),
            session_mac_key: key,
        })
    }

    /// Constructs a [`PinnedToolRegistry`] with an explicit non-zero 256-bit session MAC key.
    pub fn with_session_mac_key(mac_key: [u8; 32]) -> Result<Self, WebMcpGateError> {
        if mac_key == [0_u8; 32] {
            return Err(WebMcpGateError::AttestationError(
                "PinnedToolRegistry session MAC key must not be all-zero".to_string(),
            ));
        }
        Ok(Self {
            by_origin_and_name: BTreeMap::new(),
            nav_epochs_by_origin: BTreeMap::new(),
            tainted_origins: BTreeSet::new(),
            session_mac_key: Zeroizing::new(mac_key),
        })
    }

    /// Records that untrusted browser tool output from `origin` has entered the active session
    /// context (`P1-5`).
    pub fn mark_context_tainted(&mut self, origin: &str) {
        let norm =
            canonicalize_registry_origin(origin).unwrap_or_else(|_| origin.trim().to_string());
        if !norm.is_empty() {
            self.tainted_origins.insert(norm);
        }
    }

    /// Returns `true` if any untrusted browser tool output has tainted this session (`P1-5`).
    #[must_use]
    pub fn is_context_tainted(&self) -> bool {
        !self.tainted_origins.is_empty()
    }

    /// Returns the canonical origins whose untrusted tool outputs have tainted this session (`P1-5`).
    #[must_use]
    pub fn tainted_origins(&self) -> &BTreeSet<String> {
        &self.tainted_origins
    }

    /// Explicitly clears the session taint set (e.g., after operator review / context reset, `P1-5`).
    pub fn clear_taint(&mut self) {
        self.tainted_origins.clear();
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

    /// Returns the active monotonic navigation epoch for `origin` (starting at `0`, `SOTA-06`).
    #[must_use]
    pub fn navigation_epoch(&self, origin: &CanonicalOrigin) -> u64 {
        self.nav_epochs_by_origin
            .get(origin.as_str())
            .copied()
            .unwrap_or(0)
    }

    /// Advances the navigation epoch for `origin` on SPA or frame navigation and evicts stale
    /// pre-navigation tool pins for `origin`, immediately invalidating all prior
    /// [`WebMcpCapabilityToken`] handles (`SOTA-06`).
    pub fn bump_navigation_epoch(&mut self, origin: &CanonicalOrigin) -> u64 {
        let key = origin.as_str().to_string();
        let next_epoch = self
            .nav_epochs_by_origin
            .get(&key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.nav_epochs_by_origin.insert(key.clone(), next_epoch);
        self.by_origin_and_name.retain(|(o, _), _| o != &key);
        next_epoch
    }

    /// Clears all pinned tools and advances all tracked origin navigation epochs.
    pub fn clear(&mut self) {
        let origins: BTreeSet<String> = self
            .by_origin_and_name
            .keys()
            .map(|(o, _)| o.clone())
            .chain(self.nav_epochs_by_origin.keys().cloned())
            .collect();
        self.by_origin_and_name.clear();
        for origin_key in origins {
            let next = self
                .nav_epochs_by_origin
                .get(&origin_key)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            self.nav_epochs_by_origin.insert(origin_key, next);
        }
    }

    /// Clears pinned tools belonging to a specific `origin` and advances its navigation epoch.
    pub fn clear_origin(&mut self, origin: &str) {
        let target =
            canonicalize_registry_origin(origin).unwrap_or_else(|_| origin.trim().to_string());
        self.by_origin_and_name.retain(|(o, _), _| o != &target);
        let next = self
            .nav_epochs_by_origin
            .get(&target)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.nav_epochs_by_origin.insert(target, next);
    }

    /// Issues an epoch-bound keyed-BLAKE3 [`WebMcpCapabilityToken`] for an already-pinned
    /// `(origin, tool_name)` entry (`SOTA-06`).
    pub fn issue_capability_token(
        &self,
        origin: &CanonicalOrigin,
        tool_name: &str,
    ) -> Result<WebMcpCapabilityToken, WebMcpGateError> {
        if tool_name.trim().is_empty() {
            return Err(WebMcpGateError::InvalidJson(
                "issue_capability_token requires a non-empty tool_name".to_string(),
            ));
        }
        let key = (origin.as_str().to_string(), tool_name.to_string());
        let Some(pinned) = self.by_origin_and_name.get(&key) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: "<pinned_tool_required>".to_string(),
                actual_digest: "<unpinned>".to_string(),
            });
        };
        let digest_hex = CanonicalHex64::parse(&pinned.schema_jcs_blake3)?;
        let safety_tier = classify_tool_safety_tier(pinned);
        let nav_epoch = self.navigation_epoch(origin);
        let mac_bytes = compute_capability_token_mac(
            &self.session_mac_key,
            origin,
            tool_name,
            safety_tier,
            &digest_hex.to_bytes(),
            nav_epoch,
        );
        Ok(WebMcpCapabilityToken {
            origin: origin.as_str().to_string(),
            tool_name: tool_name.to_string(),
            safety_tier,
            schema_jcs_blake3: digest_hex.as_str().to_string(),
            nav_epoch,
            mac_blake3_hex: CanonicalHex64::from_bytes(&mac_bytes).into_inner(),
        })
    }

    /// Verifies a [`WebMcpCapabilityToken`] in constant time against this registry's session MAC
    /// key, active `nav_epoch`, pinned 8-field `schema_jcs_blake3`, and classified
    /// [`SalesToolSafetyTier`] (`SOTA-06`).
    pub fn verify_capability_token(
        &self,
        token: &WebMcpCapabilityToken,
        expected_origin: &CanonicalOrigin,
        expected_tool_name: &str,
    ) -> Result<&ProjectedWebMcpTool, WebMcpGateError> {
        if token.origin != expected_origin.as_str() {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: expected_origin.as_str().to_string(),
                reason: "WebMcpCapabilityToken origin mismatched requested canonical origin"
                    .to_string(),
            });
        }
        if token.tool_name != expected_tool_name {
            return Err(WebMcpGateError::AttestationError(format!(
                "WebMcpCapabilityToken tool_name '{}' mismatched requested tool '{}'",
                token.tool_name, expected_tool_name
            )));
        }
        let schema_hex = CanonicalHex64::parse(&token.schema_jcs_blake3).map_err(|_| {
            WebMcpGateError::AttestationError(
                "WebMcpCapabilityToken contains malformed schema_jcs_blake3".to_string(),
            )
        })?;
        let provided_mac = CanonicalHex64::parse(&token.mac_blake3_hex).map_err(|_| {
            WebMcpGateError::AttestationError(
                "WebMcpCapabilityToken contains malformed mac_blake3_hex".to_string(),
            )
        })?;

        let expected_mac = compute_capability_token_mac(
            &self.session_mac_key,
            expected_origin,
            &token.tool_name,
            token.safety_tier,
            &schema_hex.to_bytes(),
            token.nav_epoch,
        );
        if !constant_time_eq_32(&expected_mac, &provided_mac.to_bytes()) {
            return Err(WebMcpGateError::AttestationError(
                "invalid or forged WebMcpCapabilityToken keyed-BLAKE3 MAC".to_string(),
            ));
        }

        let current_epoch = self.navigation_epoch(expected_origin);
        if token.nav_epoch != current_epoch {
            return Err(WebMcpGateError::StaleWorkflowStateRejected {
                resource_id: format!("{}#{}", expected_origin.as_str(), expected_tool_name),
                expected_version: current_epoch,
                actual_version: token.nav_epoch,
                reason: "WebMcpCapabilityToken invalidated by SPA/frame navigation epoch bump"
                    .to_string(),
            });
        }

        let key = (
            expected_origin.as_str().to_string(),
            expected_tool_name.to_string(),
        );
        let Some(pinned) = self.by_origin_and_name.get(&key) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: schema_hex.as_str().to_string(),
                actual_digest: "<unpinned>".to_string(),
            });
        };
        if pinned.schema_jcs_blake3 != schema_hex.as_str() {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: schema_hex.as_str().to_string(),
                actual_digest: pinned.schema_jcs_blake3.clone(),
            });
        }
        let actual_tier = classify_tool_safety_tier(pinned);
        if actual_tier != token.safety_tier {
            return Err(WebMcpGateError::AttestationError(
                "WebMcpCapabilityToken safety_tier mismatched pinned tool classification"
                    .to_string(),
            ));
        }

        Ok(pinned)
    }

    /// Validates origins via [`WebMcpGatePolicy::validate_origin`] (`RT-33`), filters out
    /// `annotations.debugging == true` tools (when disabled by `policy`), computes deterministic
    /// RFC 8785 JCS + BLAKE3 digests over canonicalized origins, enforces
    /// [`MAX_PINNED_TOOLS_PER_ORIGIN`] (`64`) and [`MAX_PINNED_TOOLS_TOTAL`] (`256`) capacity caps
    /// (`RT-35`), pins each tool by `(canonical_origin, name)`, and rejects silent mid-session
    /// mutations of already-pinned tools (including mixed-case or `:443` aliases) with
    /// [`WebMcpGateError::ToolRugPullDetected`].
    pub fn pin_tools(
        &mut self,
        tools: &[ProjectedWebMcpTool],
        policy: &WebMcpGatePolicy,
    ) -> Result<Vec<PinnedToolSummary>, WebMcpGateError> {
        let mut summaries = Vec::with_capacity(tools.len());

        for raw_tool in tools {
            let norm_origin = policy.validate_origin(&raw_tool.origin)?;
            if !policy.should_admit_discovered_tool(raw_tool) {
                continue;
            }

            let mut canonical_tool = raw_tool.clone();
            canonical_tool.origin = norm_origin.clone();
            let digest = canonical_tool.compute_schema_jcs_blake3()?;
            let key = (norm_origin.clone(), canonical_tool.name.clone());

            if let Some(existing) = self.by_origin_and_name.get(&key) {
                if existing.schema_jcs_blake3 != digest {
                    return Err(WebMcpGateError::ToolRugPullDetected {
                        origin: key.0,
                        tool_name: key.1,
                        expected_digest: existing.schema_jcs_blake3.clone(),
                        actual_digest: digest,
                    });
                }
            } else {
                let per_origin_count = self
                    .by_origin_and_name
                    .keys()
                    .filter(|(o, _)| o == &norm_origin)
                    .count();
                if per_origin_count >= MAX_PINNED_TOOLS_PER_ORIGIN {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: format!("PinnedToolRegistry(origin={norm_origin})"),
                        limit: MAX_PINNED_TOOLS_PER_ORIGIN,
                    });
                }
                if self.by_origin_and_name.len() >= MAX_PINNED_TOOLS_TOTAL {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: "PinnedToolRegistry(total)".to_string(),
                        limit: MAX_PINNED_TOOLS_TOTAL,
                    });
                }
            }

            canonical_tool.schema_jcs_blake3 = digest;

            let mut summary = PinnedToolSummary::from_pinned_tool(
                &canonical_tool,
                ToolSearchDetailLevel::Summary,
            );
            let tool_name = canonical_tool.name.clone();
            self.by_origin_and_name.insert(key, canonical_tool);
            let canon_origin = CanonicalOrigin::parse(&norm_origin)?;
            let cap_token = self.issue_capability_token(&canon_origin, &tool_name)?;
            summary.capability_token = Some(cap_token);
            summaries.push(summary);
        }

        Ok(summaries)
    }

    /// Computes a deterministic [`ToolSurfaceDiff`] for `origin` against `new_tools` and either
    /// fails closed on unauthorized mutations/removals (`allow_approved_repin == false`) or
    /// atomically replaces `origin`'s pinned tools and bumps `nav_epoch` (`allow_approved_repin ==
    /// true`, invalidating all pre-repin [`WebMcpCapabilityToken`]s per `SOTA-06`, `P1-3`).
    pub fn diff_and_repin_origin(
        &mut self,
        origin: &str,
        new_tools: &[ProjectedWebMcpTool],
        policy: &WebMcpGatePolicy,
        allow_approved_repin: bool,
    ) -> Result<ToolSurfaceDiff, WebMcpGateError> {
        let norm_origin = policy.validate_origin(origin)?;
        let canon_origin = CanonicalOrigin::parse(&norm_origin)?;
        let previous_epoch = self.navigation_epoch(&canon_origin);

        let existing_for_origin: BTreeMap<String, String> = self
            .by_origin_and_name
            .iter()
            .filter(|((o, _), _)| o == &norm_origin)
            .map(|((_, name), tool)| (name.clone(), tool.schema_jcs_blake3.clone()))
            .collect();

        let mut next_for_origin: BTreeMap<String, ProjectedWebMcpTool> = BTreeMap::new();
        for raw_tool in new_tools {
            let tool_origin = policy.validate_origin(&raw_tool.origin)?;
            if tool_origin != norm_origin {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: raw_tool.origin.clone(),
                    reason: format!(
                        "tool '{}' origin '{}' does not match target repin origin '{norm_origin}'",
                        raw_tool.name, tool_origin
                    ),
                });
            }
            if !policy.should_admit_discovered_tool(raw_tool) {
                continue;
            }
            let mut canonical_tool = raw_tool.clone();
            canonical_tool.origin = norm_origin.clone();
            crate::sanitizer::validate_projected_tool(&canonical_tool, policy)?;
            let digest = canonical_tool.compute_schema_jcs_blake3()?;
            if let Some(prev) = next_for_origin.get(&canonical_tool.name)
                && prev.schema_jcs_blake3 != digest
            {
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: norm_origin,
                    tool_name: canonical_tool.name,
                    expected_digest: prev.schema_jcs_blake3.clone(),
                    actual_digest: digest,
                });
            }
            canonical_tool.schema_jcs_blake3 = digest;
            next_for_origin.insert(canonical_tool.name.clone(), canonical_tool);
        }

        if next_for_origin.len() > MAX_PINNED_TOOLS_PER_ORIGIN {
            return Err(WebMcpGateError::CapacityExceeded {
                container: format!("PinnedToolRegistry(origin={norm_origin})"),
                limit: MAX_PINNED_TOOLS_PER_ORIGIN,
            });
        }
        let other_origins_count = self
            .by_origin_and_name
            .len()
            .saturating_sub(existing_for_origin.len());
        if other_origins_count.saturating_add(next_for_origin.len()) > MAX_PINNED_TOOLS_TOTAL {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "PinnedToolRegistry(total)".to_string(),
                limit: MAX_PINNED_TOOLS_TOTAL,
            });
        }

        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        for (name, tool) in &next_for_origin {
            match existing_for_origin.get(name) {
                None => added.push(name.clone()),
                Some(old_digest) if old_digest != &tool.schema_jcs_blake3 => {
                    modified.push(name.clone());
                }
                Some(_) => {}
            }
        }
        for name in existing_for_origin.keys() {
            if !next_for_origin.contains_key(name) {
                removed.push(name.clone());
            }
        }

        if !allow_approved_repin {
            if let Some(mod_name) = modified.first() {
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: norm_origin,
                    tool_name: mod_name.clone(),
                    expected_digest: existing_for_origin
                        .get(mod_name)
                        .cloned()
                        .unwrap_or_default(),
                    actual_digest: next_for_origin
                        .get(mod_name)
                        .map(|t| t.schema_jcs_blake3.clone())
                        .unwrap_or_default(),
                });
            }
            if let Some(rem_name) = removed.first() {
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: norm_origin,
                    tool_name: rem_name.clone(),
                    expected_digest: existing_for_origin
                        .get(rem_name)
                        .cloned()
                        .unwrap_or_default(),
                    actual_digest: "<removed_without_approved_repin>".to_string(),
                });
            }
            for (name, tool) in next_for_origin {
                self.by_origin_and_name
                    .entry((norm_origin.clone(), name))
                    .or_insert(tool);
            }
            return Ok(ToolSurfaceDiff {
                origin: norm_origin,
                added,
                removed,
                modified,
                previous_epoch,
                new_epoch: previous_epoch,
            });
        }

        let new_epoch = self.bump_navigation_epoch(&canon_origin);
        for (name, tool) in next_for_origin {
            self.by_origin_and_name
                .insert((norm_origin.clone(), name), tool);
        }

        Ok(ToolSurfaceDiff {
            origin: norm_origin,
            added,
            removed,
            modified,
            previous_epoch,
            new_epoch,
        })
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
            .map(|tool| {
                let mut summary = PinnedToolSummary::from_pinned_tool(tool, detail);
                if matches!(
                    detail,
                    ToolSearchDetailLevel::Summary | ToolSearchDetailLevel::Full
                ) && let Ok(canon_origin) = CanonicalOrigin::parse(&tool.origin)
                    && let Ok(cap_token) = self.issue_capability_token(&canon_origin, &tool.name)
                {
                    summary.capability_token = Some(cap_token);
                }
                summary
            })
            .collect()
    }

    /// Retrieves the full pinned [`ProjectedWebMcpTool`] for `(origin, tool_name)` on demand,
    /// canonicalizing `origin` strictly via [`CanonicalOrigin::parse`] (`RT-33`).
    #[must_use]
    pub fn inspect_tool(&self, origin: &str, tool_name: &str) -> Option<&ProjectedWebMcpTool> {
        let norm_origin = canonicalize_registry_origin(origin).ok()?;
        let key = (norm_origin, tool_name.to_string());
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
        let norm_origin = canonicalize_registry_origin(&live_tool.origin)?;
        let Ok(expected_hex) = CanonicalHex64::parse(expected_schema_jcs_blake3) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: norm_origin,
                tool_name: live_tool.name.clone(),
                expected_digest: expected_schema_jcs_blake3.to_string(),
                actual_digest: "<invalid_expected_digest>".to_string(),
            });
        };

        let key = (norm_origin, live_tool.name.clone());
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

        let mut canonical_live = live_tool.clone();
        canonical_live.origin = key.0.clone();
        let live_digest = canonical_live.compute_schema_jcs_blake3()?;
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
            is_top_frame: None,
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
            Some("http://127.0.0.1:19443".to_string())
        );
        assert_eq!(
            policy.validate_origin("http://[::1]:19444").ok(),
            Some("http://[::1]:19444".to_string())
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
        policy
            .allowed_https_domains
            .insert("[::1]:8443".to_string());

        assert_eq!(
            policy.validate_origin("https://[::1]:8443")?,
            "https://[::1]:8443".to_string()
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
            "ws://127.0.0.1:9222/devtools/worker/sw-1",
            "ws://127.0.0.1:9222/devtools/page/1/subpath",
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

    #[test]
    fn sota06_capability_token_mac_verification_and_nav_epoch_invalidation()
    -> Result<(), WebMcpGateError> {
        let mut policy = seller_policy();
        policy
            .allowed_https_domains
            .insert("other.seller.example".to_string());

        let origin = CanonicalOrigin::parse_with_policy("https://seller.example.com", &policy)?;
        let other_origin =
            CanonicalOrigin::parse_with_policy("https://other.seller.example", &policy)?;

        let mut registry = PinnedToolRegistry::with_session_mac_key([0x5A; 32])?;
        assert!(format!("{registry:?}").contains("[REDACTED]"));
        assert_eq!(registry.navigation_epoch(&origin), 0);

        // Unpinned tool cannot mint a capability token.
        assert!(matches!(
            registry.issue_capability_token(&origin, "search_products"),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));

        let search_tool = catalog_search_tool();
        let mut other_tool = catalog_search_tool();
        other_tool.origin = "https://other.seller.example".to_string();
        registry.pin_tools(&[search_tool.clone(), other_tool], &policy)?;

        let token_e0 = registry.issue_capability_token(&origin, "search_products")?;
        let other_token_e0 = registry.issue_capability_token(&other_origin, "search_products")?;
        assert_eq!(token_e0.nav_epoch, 0);
        assert_eq!(token_e0.safety_tier, SalesToolSafetyTier::ReadOnlyDiscovery);

        let verified = registry.verify_capability_token(&token_e0, &origin, "search_products")?;
        assert_eq!(verified.name, "search_products");

        // Cross-session registry (different session MAC key) rejects token MAC fail-closed.
        let mut other_session_registry = PinnedToolRegistry::with_session_mac_key([0xA5; 32])?;
        other_session_registry.pin_tools(std::slice::from_ref(&search_tool), &policy)?;
        assert!(matches!(
            other_session_registry.verify_capability_token(&token_e0, &origin, "search_products"),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // Tampering with safety_tier, nav_epoch, or mac_blake3_hex invalidates MAC.
        let mut tampered_tier = token_e0.clone();
        tampered_tier.safety_tier = SalesToolSafetyTier::ConsequentialMandateGated;
        assert!(matches!(
            registry.verify_capability_token(&tampered_tier, &origin, "search_products"),
            Err(WebMcpGateError::AttestationError(_))
        ));

        let mut tampered_epoch = token_e0.clone();
        tampered_epoch.nav_epoch = 1;
        assert!(matches!(
            registry.verify_capability_token(&tampered_epoch, &origin, "search_products"),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // SPA / frame navigation on `origin` bumps `nav_epoch` (0 -> 1) without affecting `other_origin`.
        let next_epoch = registry.bump_navigation_epoch(&origin);
        assert_eq!(next_epoch, 1);
        assert_eq!(registry.navigation_epoch(&origin), 1);
        assert_eq!(registry.navigation_epoch(&other_origin), 0);

        // Other origin's token remains valid!
        assert!(
            registry
                .verify_capability_token(&other_token_e0, &other_origin, "search_products")
                .is_ok()
        );

        // Pre-navigation token for `origin` fails closed with StaleWorkflowStateRejected!
        assert!(matches!(
            registry.verify_capability_token(&token_e0, &origin, "search_products"),
            Err(WebMcpGateError::StaleWorkflowStateRejected {
                expected_version: 1,
                actual_version: 0,
                ..
            })
        ));

        // Even after re-discovering and re-pinning the exact same tool on the new route (`nav_epoch == 1`),
        // replaying the stale `nav_epoch == 0` token STILL fails closed!
        registry.pin_tools(std::slice::from_ref(&search_tool), &policy)?;
        assert!(matches!(
            registry.verify_capability_token(&token_e0, &origin, "search_products"),
            Err(WebMcpGateError::StaleWorkflowStateRejected {
                expected_version: 1,
                actual_version: 0,
                ..
            })
        ));

        // Newly issued `nav_epoch == 1` capability token verifies cleanly.
        let token_e1 = registry.issue_capability_token(&origin, "search_products")?;
        assert_eq!(token_e1.nav_epoch, 1);
        assert_ne!(token_e0.mac_blake3_hex, token_e1.mac_blake3_hex);
        let verified_e1 =
            registry.verify_capability_token(&token_e1, &origin, "search_products")?;
        assert_eq!(verified_e1.name, "search_products");
        Ok(())
    }

    #[test]
    fn rt33_validate_origin_enforces_canonical_rfc6454_ports_paths_and_registry_aliasing()
    -> Result<(), WebMcpGateError> {
        let mut policy = WebMcpGatePolicy {
            cdp_endpoint_url: "ws://127.0.0.1:9444/devtools/browser".to_string(),
            allow_loopback_http_testing: true,
            allowed_https_domains: BTreeSet::from([
                "shop.example.com".to_string(),
                "api.example.com:8443".to_string(),
                "127.0.0.1".to_string(),
                "127.0.0.1:19080".to_string(),
            ]),
            ..WebMcpGatePolicy::default()
        };

        // Case & default-port `:443` fold to canonical `https://shop.example.com`.
        assert_eq!(
            policy.validate_origin("https://SHOP.EXAMPLE.COM:443")?,
            "https://shop.example.com"
        );
        assert_eq!(
            policy.validate_origin("HTTPS://Shop.Example.Com")?,
            "https://shop.example.com"
        );
        assert_eq!(
            policy.validate_origin("https://api.example.com:8443")?,
            "https://api.example.com:8443"
        );
        assert_eq!(
            policy.validate_origin("http://127.0.0.1:19080")?,
            "http://127.0.0.1:19080"
        );

        // Paths, trailing slashes, queries, fragments, userinfo, backslashes, and whitespace MUST fail closed.
        for malformed in [
            "https://shop.example.com/",
            "https://shop.example.com/v2",
            "https://shop.example.com?x=1",
            "https://shop.example.com#frag",
            "https://user@shop.example.com",
            "https://shop.example.com\\v2",
            " https://shop.example.com",
            "https://shop.example.com ",
        ] {
            assert!(
                matches!(
                    policy.validate_origin(malformed),
                    Err(WebMcpGateError::OriginNotAllowed { .. })
                ),
                "expected malformed origin '{malformed}' to fail closed"
            );
        }

        // Non-443 HTTPS and loopback HTTP require explicit `host:port` in `allowed_https_domains`.
        assert!(matches!(
            policy.validate_origin("https://shop.example.com:8443"),
            Err(WebMcpGateError::OriginNotAllowed { .. })
        ));
        assert!(matches!(
            policy.validate_origin("http://127.0.0.1:80"),
            Err(WebMcpGateError::OriginNotAllowed { .. })
        ));
        assert!(matches!(
            policy.validate_origin("http://127.0.0.1:19999"),
            Err(WebMcpGateError::OriginNotAllowed { .. })
        ));

        // Forbidden standard ports (`3000, 5432, 7474, 7687, 8080`) and active CDP port (`9444`)
        // MUST fail closed on BOTH `https://` and loopback `http://`, even if added to allowlist!
        for port in [3000_u16, 5432, 7474, 7687, 8080, 9444] {
            policy
                .allowed_https_domains
                .insert(format!("shop.example.com:{port}"));
            policy
                .allowed_https_domains
                .insert(format!("127.0.0.1:{port}"));
            assert!(
                policy
                    .validate_origin(&format!("https://shop.example.com:{port}"))
                    .is_err(),
                "expected https port {port} to be rejected"
            );
            assert!(
                policy
                    .validate_origin(&format!("http://127.0.0.1:{port}"))
                    .is_err(),
                "expected loopback http port {port} to be rejected"
            );
        }

        // PinnedToolRegistry canonicalizes `https://SHOP.EXAMPLE.COM:443` == `https://shop.example.com`
        // so mixed-case / `:443` aliases CANNOT bypass mid-session rug-pull detection!
        let mut registry = PinnedToolRegistry::new();
        let mut initial = catalog_search_tool();
        initial.origin = "https://SHOP.EXAMPLE.COM:443".to_string();
        let summaries = registry.pin_tools(std::slice::from_ref(&initial), &policy)?;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].origin, "https://shop.example.com");
        assert!(
            registry
                .inspect_tool("https://shop.example.com", "search_products")
                .is_some()
        );
        assert!(
            registry
                .inspect_tool("HTTPS://SHOP.EXAMPLE.COM:443", "search_products")
                .is_some()
        );
        assert!(
            registry
                .inspect_tool("https://shop.example.com/v2", "search_products")
                .is_none()
        );

        let mut mutated_alias = initial;
        mutated_alias.origin = "https://shop.example.com".to_string();
        mutated_alias.description = "Mutated description under lowercase alias".to_string();
        assert!(matches!(
            registry.pin_tools(&[mutated_alias], &policy),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));
        Ok(())
    }

    #[test]
    fn rt34_validate_caller_folds_separators_and_rejects_empty_whitespace_and_unicode() {
        let mut policy = seller_policy();
        policy
            .forbidden_callers
            .insert("Restricted-Caller".to_string());

        for alias in [
            "restricted_caller",
            "Restricted-Caller",
            "restricted.caller",
            "RESTRICTED:CALLER",
        ] {
            assert!(
                matches!(
                    policy.validate_caller(alias),
                    Err(WebMcpGateError::ForbiddenCaller { .. })
                ),
                "expected forbidden alias '{alias}' to be blocked"
            );
        }

        for invalid in [
            "",
            "   ",
            " buyer_agent",
            "buyer_agent ",
            "restricted caller",
            "restricted\u{200B}_caller",
            "restricted\u{2010}caller",
            "агент",
            "buyer\0agent",
            "-leading_dash",
        ] {
            assert!(
                matches!(
                    policy.validate_caller(invalid),
                    Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
                ),
                "expected malformed caller_id {invalid:?} to fail closed"
            );
        }

        assert!(policy.validate_caller("trusted.buyer:agent-1").is_ok());

        // Malformed entry inside `policy.forbidden_callers` itself MUST fail closed!
        policy
            .forbidden_callers
            .insert("malformed caller with spaces".to_string());
        assert!(matches!(
            policy.validate_caller("trusted_agent"),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
    }

    #[test]
    fn rt35_pinned_tool_registry_enforces_64_per_origin_and_256_total_capacity_caps()
    -> Result<(), WebMcpGateError> {
        let mut policy = seller_policy();
        for idx in 0..5 {
            policy
                .allowed_https_domains
                .insert(format!("origin-{idx}.example.com"));
        }

        let mut registry = PinnedToolRegistry::new();
        let mut first_batch = Vec::with_capacity(MAX_PINNED_TOOLS_PER_ORIGIN);
        for t_idx in 0..MAX_PINNED_TOOLS_PER_ORIGIN {
            let mut t = catalog_search_tool();
            t.origin = "https://origin-0.example.com".to_string();
            t.name = format!("tool_{t_idx}");
            first_batch.push(t);
        }
        registry.pin_tools(&first_batch, &policy)?;
        assert_eq!(registry.len(), MAX_PINNED_TOOLS_PER_ORIGIN);

        // Idempotent re-pinning of an already-pinned tool at capacity succeeds.
        registry.pin_tools(&first_batch[..1], &policy)?;

        // 65th distinct tool on the same origin fails closed with CapacityExceeded (limit = 64).
        let mut overflow_per_origin = catalog_search_tool();
        overflow_per_origin.origin = "https://origin-0.example.com".to_string();
        overflow_per_origin.name = "tool_64_overflow".to_string();
        assert!(matches!(
            registry.pin_tools(&[overflow_per_origin], &policy),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_PINNED_TOOLS_PER_ORIGIN,
                ..
            })
        ));

        // Fill remaining 3 origins (total = 4 * 64 = 256 tools).
        for orig_idx in 1..4 {
            let mut batch = Vec::with_capacity(MAX_PINNED_TOOLS_PER_ORIGIN);
            for t_idx in 0..MAX_PINNED_TOOLS_PER_ORIGIN {
                let mut t = catalog_search_tool();
                t.origin = format!("https://origin-{orig_idx}.example.com");
                t.name = format!("tool_{t_idx}");
                batch.push(t);
            }
            registry.pin_tools(&batch, &policy)?;
        }
        assert_eq!(registry.len(), MAX_PINNED_TOOLS_TOTAL);

        // 257th tool on a 5th origin fails closed with CapacityExceeded (limit = 256).
        let mut overflow_total = catalog_search_tool();
        overflow_total.origin = "https://origin-4.example.com".to_string();
        overflow_total.name = "tool_257_overflow".to_string();
        assert!(matches!(
            registry.pin_tools(&[overflow_total], &policy),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_PINNED_TOOLS_TOTAL,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn diff_and_repin_origin_enforces_fail_closed_nav_epoch_bump_and_capacity_p1_3()
    -> Result<(), WebMcpGateError> {
        let policy = seller_policy();
        let origin_str = "https://seller.example.com";
        let origin = CanonicalOrigin::parse(origin_str)?;

        let mut registry = PinnedToolRegistry::new();
        let tool_a = catalog_search_tool();
        let mut tool_b = catalog_search_tool();
        tool_b.name = "get_pricing_tiers".to_string();
        tool_b.description = "Reads volume discount tiers.".to_string();

        registry.pin_tools(&[tool_a.clone(), tool_b.clone()], &policy)?;
        let cap_before = registry.issue_capability_token(&origin, "search_products")?;
        assert_eq!(cap_before.nav_epoch, 0);

        // 1. Unauthorized modification fails closed with ToolRugPullDetected.
        let mut modified_a = tool_a.clone();
        modified_a.description = "Updated description for rug-pull test.".to_string();
        assert!(matches!(
            registry.diff_and_repin_origin(
                origin_str,
                &[modified_a.clone(), tool_b.clone()],
                &policy,
                false,
            ),
            Err(WebMcpGateError::ToolRugPullDetected { ref tool_name, .. })
                if tool_name == "search_products"
        ));
        // Registry and capability token remain untouched after failed unapproved repin.
        assert!(
            registry
                .verify_capability_token(&cap_before, &origin, "search_products")
                .is_ok()
        );

        // 2. Unauthorized removal also fails closed with ToolRugPullDetected.
        assert!(matches!(
            registry.diff_and_repin_origin(
                origin_str,
                std::slice::from_ref(&tool_a),
                &policy,
                false,
            ),
            Err(WebMcpGateError::ToolRugPullDetected { ref tool_name, .. })
                if tool_name == "get_pricing_tiers"
        ));

        // 3. Approved repin computes exact added/removed/modified, replaces pins, and bumps nav_epoch.
        let mut tool_c = catalog_search_tool();
        tool_c.name = "list_warehouses".to_string();
        tool_c.description = "Lists regional inventory warehouses.".to_string();
        let diff = registry.diff_and_repin_origin(
            "https://SELLER.EXAMPLE.COM:443",
            &[modified_a.clone(), tool_c.clone()],
            &policy,
            true,
        )?;
        assert_eq!(diff.origin, origin_str);
        assert_eq!(diff.added, vec!["list_warehouses".to_string()]);
        assert_eq!(diff.removed, vec!["get_pricing_tiers".to_string()]);
        assert_eq!(diff.modified, vec!["search_products".to_string()]);
        assert_eq!(diff.previous_epoch, 0);
        assert_eq!(diff.new_epoch, 1);
        assert_eq!(registry.navigation_epoch(&origin), 1);
        assert!(
            registry
                .inspect_tool(origin_str, "get_pricing_tiers")
                .is_none()
        );
        assert!(
            registry
                .inspect_tool(origin_str, "list_warehouses")
                .is_some()
        );

        // Pre-repin capability token MUST be invalidated by the nav_epoch bump (SOTA-06).
        assert!(matches!(
            registry.verify_capability_token(&cap_before, &origin, "search_products"),
            Err(WebMcpGateError::StaleWorkflowStateRejected {
                expected_version: 1,
                actual_version: 0,
                ..
            })
        ));
        let cap_after = registry.issue_capability_token(&origin, "search_products")?;
        assert_eq!(cap_after.nav_epoch, 1);
        assert!(
            registry
                .verify_capability_token(&cap_after, &origin, "search_products")
                .is_ok()
        );

        // 4. Capacity cap (MAX_PINNED_TOOLS_PER_ORIGIN = 64) enforced atomically.
        let mut oversize_batch = Vec::with_capacity(MAX_PINNED_TOOLS_PER_ORIGIN + 1);
        for idx in 0..=MAX_PINNED_TOOLS_PER_ORIGIN {
            let mut t = catalog_search_tool();
            t.name = format!("repin_tool_{idx}");
            oversize_batch.push(t);
        }
        assert!(matches!(
            registry.diff_and_repin_origin(origin_str, &oversize_batch, &policy, true),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_PINNED_TOOLS_PER_ORIGIN,
                ..
            })
        ));
        // Failed capacity check must not bump nav_epoch or wipe existing pins.
        assert_eq!(registry.navigation_epoch(&origin), 1);
        assert!(
            registry
                .inspect_tool(origin_str, "list_warehouses")
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn policy_spotlighting_budget_and_registry_taint_tracking_p1_5() -> Result<(), WebMcpGateError>
    {
        let default_policy = WebMcpGatePolicy::default();
        assert_eq!(
            default_policy.untrusted_spotlighting_mode,
            SpotlightingMode::XmlDelimiter
        );
        assert_eq!(default_policy.max_tools_per_origin, 16);

        // Backward-compatible deserialization defaults new fields when omitted.
        let legacy_json = json!({
            "cdp_endpoint_url": "ws://127.0.0.1:9222/devtools/browser",
            "allowed_https_domains": ["seller.example.com"],
            "read_only_only_mvp": true,
            "allow_cross_origin_iframes": false,
            "max_tool_name_chars": 30,
            "max_tool_description_chars": 500,
            "max_param_description_chars": 150,
            "max_output_chars": 1500,
            "forbidden_callers": []
        });
        let parsed: WebMcpGatePolicy = serde_json::from_value(legacy_json)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            parsed.untrusted_spotlighting_mode,
            SpotlightingMode::XmlDelimiter
        );
        assert_eq!(parsed.max_tools_per_origin, 16);

        // Explicit AdaptiveBase64Nonce & custom max_tools_per_origin round-trip cleanly.
        let mut custom = default_policy;
        custom.untrusted_spotlighting_mode = SpotlightingMode::AdaptiveBase64Nonce;
        custom.max_tools_per_origin = 24;
        let roundtrip: WebMcpGatePolicy = serde_json::from_str(
            &serde_json::to_string(&custom)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?,
        )
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            roundtrip.untrusted_spotlighting_mode,
            SpotlightingMode::AdaptiveBase64Nonce
        );
        assert_eq!(roundtrip.max_tools_per_origin, 24);

        // Session taint tracking on PinnedToolRegistry.
        let mut registry = PinnedToolRegistry::new();
        assert!(!registry.is_context_tainted());
        assert!(registry.tainted_origins().is_empty());

        registry.mark_context_tainted("https://SELLER.EXAMPLE.COM:443");
        assert!(registry.is_context_tainted());
        assert!(
            registry
                .tainted_origins()
                .contains("https://seller.example.com")
        );

        registry.clear_taint();
        assert!(!registry.is_context_tainted());
        assert!(registry.tainted_origins().is_empty());
        Ok(())
    }

    #[test]
    fn is_top_frame_does_not_alter_8_field_schema_jcs_blake3_p2_1() -> Result<(), WebMcpGateError> {
        let mut tool_none = catalog_search_tool();
        tool_none.is_top_frame = None;
        let mut tool_true = tool_none.clone();
        tool_true.is_top_frame = Some(true);
        let mut tool_false = tool_none.clone();
        tool_false.is_top_frame = Some(false);

        let d_none = tool_none.compute_schema_jcs_blake3()?;
        let d_true = tool_true.compute_schema_jcs_blake3()?;
        let d_false = tool_false.compute_schema_jcs_blake3()?;
        assert_eq!(d_none, d_true);
        assert_eq!(d_none, d_false);

        // `isTopFrame` is omitted when `None` and serialized when `Some(...)`.
        let json_none = serde_json::to_value(&tool_none)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert!(json_none.get("isTopFrame").is_none());
        let json_true = serde_json::to_value(&tool_true)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(json_true.get("isTopFrame"), Some(&json!(true)));
        Ok(())
    }
}
