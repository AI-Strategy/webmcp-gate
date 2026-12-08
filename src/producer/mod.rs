//! Pure-Rust Seller / Producer WebMCP surface builder for Chrome 149–162 & Edge 150+ A2A Sales storefronts.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.4.0-w5`)
//! - **Multi-Browser Origin Trial 1P vs. 3P Split ([`OriginTrialDeliveryMode`], [`OriginTrialProvider`]):**
//!   Chrome (`4163014905550602241`, Chrome 149–162, `ot_has_third_party_support: true`) and Microsoft
//!   Edge (`0b76fe60-b266-458e-a285-04e375c0c31a`, Edge 150+) enforce a hard browser invariant:
//!   third-party embedded widget tokens **do not activate** if placed in an `Origin-Trial` HTTP
//!   header or static HTML `<meta>` tag on the host page. They *must* be injected programmatically
//!   (`document.createElement('meta')`) from an external `<script src>` served by the third-party
//!   origin registered in the token, *before* any `document.modelContext` access.
//!   [`build_seller_webmcp_http_headers`] therefore emits `Origin-Trial` headers strictly for
//!   [`OriginTrialDeliveryMode::FirstPartyOrigin`], while
//!   [`render_third_party_origin_trial_loader_js`] generates the compliant external 3P loader.
//! - **W3C Tool Name Grammar (`P0-1`):** Both declarative and imperative producers enforce the W3C
//!   WebMCP tool name charset `^[A-Za-z0-9_.-]{1,128}$` via [`crate::types::is_valid_webmcp_tool_name_charset`]
//!   and [`crate::types::WebMcpToolName::parse`] alongside the stricter 30-character Producer budget.
//! - **Permissions-Policy Zero-Trust & 3-Gate Cross-Origin Symmetry (`Sec 4 #1`):** Both declarative
//!   and imperative WebMCP surfaces are gated by `Permissions-Policy: tools=(self ...)`.
//!   [`render_cross_origin_delegation_kit`] validates symmetry across all three browser gates
//!   (host `Permissions-Policy`, host `<iframe allow="tools">`, provider `exposedTo`) plus consumer
//!   `fromOrigins`, failing closed if `iframe_src_url` diverges from `provider_origin`.
//! - **Native HITL Pause Enforcement & Resilient Fetch Cancellation (`RT-13`, `P1-2`):** In Chrome's
//!   Declarative WebMCP API, omitting `toolautosubmit` causes Chrome to pre-fill form controls,
//!   apply `:tool-form-active` / `:tool-submit-active`, dispatch `toolactivated`, and **halt for the
//!   human user to inspect and click Submit**. [`render_seller_declarative_sales_form_html`] fails
//!   closed with [`WebMcpGateError::HitlApprovalRequired`] whenever `auto_submit == true` is
//!   combined with `consequential == true` or a consequential commit verb in `tool_name`.
//!   In `respondWith`, `toolcancel` aborts the in-flight `fetch()` via `AbortController`, and HTTP
//!   `429` (`Retry-After`) / non-OK responses normalize to structured retry metadata with
//!   `manualFallbackAvailable: true`.
//! - **Imperative Registration Atomicity & Lifecycle Resilience (`P1-2`, `Sec 4 #2`):**
//!   [`render_seller_imperative_sales_bundle_js`] defaults to [`RegistrationAtomicity::AllOrNothingRollback`]
//!   (atomic `AbortController` rollback + `waitForToolsUntil`), while
//!   [`render_seller_imperative_sales_bundle_js_with_options`] additionally supports
//!   [`RegistrationAtomicity::BestEffortSettled`] (`Promise.allSettled`), optional `webmcp-types`
//!   JSDoc annotations, and `@w3c/webmcp-polyfill` feature-detection advisories. Every `registerTool`
//!   call explicitly emits `exposedTo: EXPOSED_TO` even when empty `[]`, checks `signal?.aborted`
//!   before invoking handlers, and flushes UI paint via `__WEBMCP_UI_SYNC__` / `requestAnimationFrame`.


mod delegation;
mod origin_trials;
mod render_forms;
#[cfg(test)]
mod tests;

pub use self::delegation::*;
pub use self::origin_trials::*;
pub use self::render_forms::*;

use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;

use crate::error::WebMcpGateError;
use crate::policy::{
    CONSEQUENTIAL_COMMIT_VERBS, MUTATING_TOOL_VERBS, WebMcpGatePolicy, find_matching_tool_verb,
};
use crate::sanitizer::{reject_prompt_injection, reject_schema_unicode_and_controls};
use crate::types::{
    CanonicalOrigin, WEBMCP_SPEC_MAX_TOOL_NAME_CHARS, WebMcpToolName,
    is_valid_webmcp_tool_name_charset,
};
use crate::verified_kernel::tokenize_tool_identifier;

/// Maximum permitted byte length of an Origin Trial token (`RT2-22`).
pub const MAX_ORIGIN_TRIAL_TOKEN_BYTES: usize = 4_096;

/// Official Chrome Origin Trial ID for WebMCP (`document.modelContext`, Chrome 149–162, 1P + 3P).
pub const WEBMCP_CHROME_ORIGIN_TRIAL_ID: &str = "4163014905550602241";

/// Official Microsoft Edge Origin Trial ID for WebMCP (`document.modelContext`, Edge 150+).
pub const WEBMCP_EDGE_ORIGIN_TRIAL_ID: &str = "0b76fe60-b266-458e-a285-04e375c0c31a";

/// Browser Origin Trial registry provider for multi-browser WebMCP enrollment
/// (Chrome 149+ and Microsoft Edge 150+).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OriginTrialProvider {
    /// Google Chrome WebMCP Origin Trial (`4163014905550602241`, Chrome 149–162, 1P + 3P).
    Chrome,
    /// Microsoft Edge WebMCP Origin Trial (`0b76fe60-b266-458e-a285-04e375c0c31a`, Edge 150+).
    Edge,
}

impl OriginTrialProvider {
    /// Returns the official Origin Trial ID registered for this browser vendor.
    #[must_use]
    pub const fn trial_id(self) -> &'static str {
        match self {
            Self::Chrome => WEBMCP_CHROME_ORIGIN_TRIAL_ID,
            Self::Edge => WEBMCP_EDGE_ORIGIN_TRIAL_ID,
        }
    }

    /// Returns the canonical human-readable browser provider name.
    #[must_use]
    pub const fn browser_name(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Edge => "Edge",
        }
    }

    /// Returns the minimum browser milestone supporting this WebMCP Origin Trial.
    #[must_use]
    pub const fn min_milestone(self) -> u16 {
        match self {
            Self::Chrome => 149,
            Self::Edge => 150,
        }
    }

    /// Returns all supported WebMCP Origin Trial browser providers.
    #[must_use]
    pub const fn all() -> [Self; 2] {
        [Self::Chrome, Self::Edge]
    }
}

/// Registration failure handling mode for imperative `document.modelContext.registerTool` batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RegistrationAtomicity {
    /// Atomic batch: abort the shared `AbortController` on any registration error so partial
    /// toolsets are never exposed (default).
    #[default]
    AllOrNothingRollback,
    /// Independent dynamic tools: settle every registration via `Promise.allSettled` so a single
    /// failing tool does not roll back healthy sibling tools.
    BestEffortSettled,
}

/// Configuration options for [`render_seller_imperative_sales_bundle_js_with_options`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImperativeBundleOptions {
    /// Controls whether registration failures roll back the entire batch or settle independently.
    #[serde(default)]
    pub atomicity: RegistrationAtomicity,
    /// When `true`, emits `@type {import('webmcp-types').ModelContextTool}` JSDoc annotations.
    #[serde(default)]
    pub emit_webmcp_types_jsdoc: bool,
    /// When `true`, includes a `@w3c/webmcp-polyfill` feature-detection advisory comment/guard.
    #[serde(default)]
    pub include_polyfill_advisory: bool,
}

/// Unified 3-gate cross-origin WebMCP delegation bundle validating symmetry across host
/// `Permissions-Policy`, host `<iframe allow="tools">`, provider `exposedTo`, and consumer
/// `fromOrigins`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrossOriginDelegationKit {
    pub host_origin: String,
    pub provider_origin: String,
    pub iframe_src_url: String,
    /// Gate 1: Host HTTP `Permissions-Policy` header tuple `("Permissions-Policy", "tools=(self \"<provider_origin>\")")`.
    pub host_permissions_policy_header: (String, String),
    /// Gate 2: Host HTML `<iframe src="..." title="..." allow="tools"></iframe>` markup.
    pub host_iframe_html: String,
    /// Gate 3: Provider `registerTool(..., { exposedTo: ["<host_origin>"] })` origins array.
    pub provider_exposed_to: Vec<String>,
    /// Consumer-side discovery filter `fromOrigins: ["<provider_origin>"]`.
    pub consumer_from_origins: Vec<String>,
    /// Optional external 3P Origin Trial loader script when `third_party_ot_token` is supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub third_party_ot_loader_js: Option<String>,
}

/// Canonical WebMCP schema character budgets enforced on Producer/Seller surfaces.
pub const WEBMCP_MAX_TOOL_NAME_CHARS: usize = 30;
pub const WEBMCP_MAX_PARAM_NAME_CHARS: usize = 30;
pub const WEBMCP_MAX_TOOL_DESCRIPTION_CHARS: usize = 500;
pub const WEBMCP_MAX_PARAM_DESCRIPTION_CHARS: usize = 150;

pub(super) fn default_submit_label() -> String {
    "Review & Submit".to_string()
}

/// Origin Trial (`4163014905550602241`) token delivery mode for Rust Seller HTTP / widget surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "mode")]
pub enum OriginTrialDeliveryMode {
    /// First-party document origin: valid in `Origin-Trial` HTTP headers and `<head>` `<meta>` tags.
    FirstPartyOrigin { tokens: Vec<String> },
    /// Third-party embedded sales widget (`ot_has_third_party_support: true`): MUST be injected via
    /// external `<script src="https://...">` using [`render_third_party_origin_trial_loader_js`],
    /// and MUST NOT be emitted as an `Origin-Trial` HTTP header on the host response.
    ThirdPartyExternalScript { token: String },
}

/// Supported HTML control kinds for declarative WebMCP `<form toolname tooldescription>` fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum SellerFieldInputKind {
    Text,
    Number,
    Email,
    Hidden,
    Textarea,
    Select {
        /// `(option_value, option_display_label)` pairs synthesized into `enum` + `anyOf`.
        options: Vec<(String, String)>,
    },
}

/// Field specification for a declarative WebMCP sales form control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SellerFormFieldSpec {
    pub name: String,
    pub label: String,
    pub param_description: String,
    pub required: bool,
    pub input_kind: SellerFieldInputKind,
    #[serde(default)]
    pub default_value: Option<String>,
}

impl SellerFormFieldSpec {
    /// Convenience constructor for a declarative sales form field.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        label: impl Into<String>,
        param_description: impl Into<String>,
        required: bool,
        input_kind: SellerFieldInputKind,
    ) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            param_description: param_description.into(),
            required,
            input_kind,
            default_value: None,
        }
    }
}

/// Declarative `<form toolname tooldescription>` specification for a Seller storefront route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SellerDeclarativeFormSpec {
    pub tool_name: String,
    pub tool_description: String,
    pub action_path: String,
    /// `true` ONLY for read-only catalog search or non-binding quote preview; MUST be `false` when
    /// `consequential == true` so Chrome halts on `:tool-form-active` for human confirmation.
    pub auto_submit: bool,
    /// Marks financial, binding, or irreversible sales actions requiring HITL browser pause.
    #[serde(default)]
    pub consequential: bool,
    #[serde(default = "default_submit_label")]
    pub submit_label: String,
    pub fields: Vec<SellerFormFieldSpec>,
}

impl SellerDeclarativeFormSpec {
    /// Convenience constructor for a Seller declarative sales form specification.
    #[must_use]
    pub fn new(
        tool_name: impl Into<String>,
        tool_description: impl Into<String>,
        action_path: impl Into<String>,
        auto_submit: bool,
        consequential: bool,
        fields: Vec<SellerFormFieldSpec>,
    ) -> Self {
        Self {
            tool_name: tool_name.into(),
            tool_description: tool_description.into(),
            action_path: action_path.into(),
            auto_submit,
            consequential,
            submit_label: default_submit_label(),
            fields,
        }
    }
}

pub(super) fn producer_schema_policy() -> WebMcpGatePolicy {
    WebMcpGatePolicy {
        max_tool_name_chars: WEBMCP_MAX_TOOL_NAME_CHARS,
        max_param_name_chars: WEBMCP_MAX_PARAM_NAME_CHARS,
        max_tool_description_chars: WEBMCP_MAX_TOOL_DESCRIPTION_CHARS,
        max_param_description_chars: WEBMCP_MAX_PARAM_DESCRIPTION_CHARS,
        ..WebMcpGatePolicy::default()
    }
}

pub(super) fn validate_metadata_text(
    field: &str,
    text: &str,
    require_non_empty: bool,
    max_chars: Option<usize>,
    single_line_ident: bool,
) -> Result<(), WebMcpGateError> {
    reject_schema_unicode_and_controls(field, text, single_line_ident)?;
    let char_count = text.chars().count();
    if let Some(limit) = max_chars {
        if (require_non_empty && text.trim().is_empty()) || char_count > limit {
            return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
                field: field.to_string(),
                actual_chars: char_count,
                max_chars: limit,
            });
        }
    } else if require_non_empty && text.trim().is_empty() {
        return Err(WebMcpGateError::InvalidJson(format!(
            "required Producer field '{field}' cannot be empty"
        )));
    }
    reject_prompt_injection(field, text)?;
    Ok(())
}

pub(super) fn validate_origin_trial_token(raw: &str) -> Result<&str, WebMcpGateError> {
    reject_schema_unicode_and_controls("origin_trial.token", raw, true)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WebMcpGateError::InvalidJson(
            "Origin Trial token cannot be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_ORIGIN_TRIAL_TOKEN_BYTES {
        return Err(WebMcpGateError::InvalidJson(format!(
            "Origin Trial token exceeds {MAX_ORIGIN_TRIAL_TOKEN_BYTES}-byte safety cap"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return Err(WebMcpGateError::InvalidJson(
            "Origin Trial token contains non-Base64 or unsafe header/HTML characters".to_string(),
        ));
    }
    Ok(trimmed)
}

/// Validates an Origin Trial token's syntax, `4,096`-byte safety cap, and—when the token carries
/// a Chromium/Edge v2/v3 binary envelope (`version ∈ {2, 3}`, 64-byte Ed25519 signature, 4-byte BE
/// payload length, UTF-8 JSON)—verifies `isThirdParty` parity against `expect_third_party` (`RT2-22`).
pub(super) fn validate_origin_trial_token_for_mode(
    raw: &str,
    expect_third_party: bool,
) -> Result<&str, WebMcpGateError> {
    let trimmed = validate_origin_trial_token(raw)?;
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, trimmed)
        .or_else(|_| base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE, trimmed))
        .or_else(|_| {
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, trimmed)
        });
    if let Ok(bytes) = decoded
        && bytes.len() >= 69
        && matches!(bytes[0], 2 | 3)
    {
        let payload_len =
            u32::from_be_bytes([bytes[65], bytes[66], bytes[67], bytes[68]]) as usize;
        if let Some(payload_end) = 69_usize.checked_add(payload_len)
            && payload_end == bytes.len()
            && let Ok(payload_val) =
                crate::jcs::parse_strict_ijson_slice(&bytes[69..payload_end], 8)
        {
            let token_is_third_party = payload_val
                .get("isThirdParty")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if token_is_third_party != expect_third_party {
                return Err(WebMcpGateError::InvalidJson(format!(
                    "Origin Trial token isThirdParty={token_is_third_party} mismatches expected delivery mode (expect_third_party={expect_third_party})"
                )));
            }
        }
    }
    Ok(trimmed)
}

fn has_leading_zero_port(authority: &str) -> bool {
    let port_part = if let Some(after_open) = authority.strip_prefix('[') {
        after_open
            .split_once(']')
            .and_then(|(_, tail)| tail.strip_prefix(':'))
    } else {
        authority.split_once(':').map(|(_, p)| p)
    };
    matches!(port_part, Some(p) if p.len() > 1 && p.starts_with('0'))
}

pub(super) fn validate_strict_https_origin(raw: &str) -> Result<String, WebMcpGateError> {
    reject_schema_unicode_and_controls("https_origin", raw, true)?;
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: trimmed.to_string(),
            reason: "delegated/exposed WebMCP origin must use 'https://' secure context"
                .to_string(),
        });
    };
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', '"', '\'', '\\', ' ', '\t', '\r', '\n'])
    {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: trimmed.to_string(),
            reason:
                "origin must be 'https://<host>[:<port>]' without path, query, userinfo, or quotes"
                    .to_string(),
        });
    }
    // RT2-22: Reject leading-zero ports (`:0443`, `:08443`) to prevent parser differentials.
    if has_leading_zero_port(rest) {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: trimmed.to_string(),
            reason: "leading-zero TCP port in HTTPS origin is forbidden".to_string(),
        });
    }

    // RT2-22: Delegate to `CanonicalOrigin::parse_strict` (enforces RFC 6454 grammar, strips
    // default `:443`, and blocks FORBIDDEN_STANDARD_PORTS) AND `validate_external_https_url`
    // (blocks SSRF targets: loopback, private, link-local, cloud metadata, `.local`/`.internal`,
    // and malformed DNS labels).
    let parsed = CanonicalOrigin::parse_strict(trimmed, false, None)?;
    crate::a2a::validate_external_https_url(parsed.as_str())?;
    Ok(parsed.as_str().to_string())
}

pub(super) fn name_has_consequential_verb(tool_name: &str) -> bool {
    tokenize_tool_identifier(tool_name)
        .iter()
        .any(|tok| CONSEQUENTIAL_COMMIT_VERBS.contains(&tok.as_str()))
        || find_matching_tool_verb(tool_name, CONSEQUENTIAL_COMMIT_VERBS).is_some()
}

pub(super) fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '`' => out.push_str("&#x60;"),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn serialize_json_for_inline_script<T: Serialize + ?Sized>(
    value: &T,
) -> Result<String, WebMcpGateError> {
    let raw =
        serde_json::to_string(value).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    // Escape `</` -> `<\/` and `<!--` -> `<\!--` so inline `<script>` blocks can never break out.
    Ok(raw.replace("</", "<\\/").replace("<!--", "<\\!--"))
}

pub(super) fn sanitize_dom_id_fragment(raw: &str) -> String {
    let mut slug = String::with_capacity(raw.len().min(32));
    for ch in raw.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch);
        } else {
            slug.push('_');
        }
    }
    if slug.is_empty() {
        slug.push_str("tool");
    }
    let digest = blake3::hash(raw.as_bytes()).to_hex();
    format!("{slug}-{}", &digest.as_str()[..12])
}

