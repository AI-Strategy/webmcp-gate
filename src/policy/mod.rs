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


mod registry;
mod tool_model;
#[cfg(test)]
mod tests;

pub use self::registry::{
    DeclarativeFormAttestation, FrameTreePin, MAX_RUGGED_TOMBSTONES, PinnedToolRegistry,
    PinnedToolSummary, ToolSearchDetailLevel, ToolSurfaceDiff, WebMcpCapabilityToken,
};
use self::tool_model::to_kernel_source_kind;
pub use self::tool_model::{
    ProjectedWebMcpTool, SalesToolSafetyTier, WebMcpToolAnnotations, WebMcpToolSourceKind,
    classify_tool_safety_tier, find_matching_tool_verb,
};

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::sanitizer::SpotlightingMode;
use crate::types::{CanonicalCallerId, CanonicalHex64, CanonicalOrigin};
use crate::verified_kernel::{
    self, ToolInvocationDecisionInput, capabilities::AdmittedToolInvocation,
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

pub(super) const fn default_max_param_name_chars() -> usize {
    30
}

pub(super) const fn default_true() -> bool {
    true
}

pub(super) const fn default_untrusted_spotlighting_mode() -> SpotlightingMode {
    SpotlightingMode::XmlDelimiter
}

pub(super) const fn default_max_tools_per_origin() -> usize {
    16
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

    /// Returns the effective per-origin tool cap enforced across discovery, sanitization, and
    /// pinning (`max_tools_per_origin.clamp(1, MAX_PINNED_TOOLS_PER_ORIGIN)`, `RT2-43`).
    #[must_use]
    pub fn effective_max_tools_per_origin(&self) -> usize {
        self.max_tools_per_origin
            .clamp(1, MAX_PINNED_TOOLS_PER_ORIGIN)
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
