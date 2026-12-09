use std::collections::BTreeSet;

use crate::error::WebMcpGateError;

use super::*;

/// Builds the locked-down `Permissions-Policy: tools=()` HTTP response header pair for admin,
/// internal security, and restricted-isolation routes where WebMCP tool registration and
/// discovery must be completely disabled.
#[must_use]
pub fn build_locked_down_permissions_policy_header() -> (String, String) {
    ("Permissions-Policy".to_string(), "tools=()".to_string())
}

/// Builds the HTTP response headers for a WebMCP-enabled Seller storefront page:
/// - Emits `Origin-Trial` **only** when `ot` is [`OriginTrialDeliveryMode::FirstPartyOrigin`]
///   (validating all Base64 tokens and omitting the header for `ThirdPartyExternalScript`).
/// - Validates every entry in `delegated_tool_iframe_origins` as a strict `https://` origin and
///   emits `Permissions-Policy: tools=(self ...)` so cross-origin checkout/quote `<iframe allow="tools">`
///   surfaces are explicitly authorized.
pub fn build_seller_webmcp_http_headers(
    ot: Option<&OriginTrialDeliveryMode>,
    delegated_tool_iframe_origins: &[String],
) -> Result<Vec<(String, String)>, WebMcpGateError> {
    let mut headers = Vec::with_capacity(2);

    if let Some(delivery) = ot {
        match delivery {
            OriginTrialDeliveryMode::FirstPartyOrigin { tokens } => {
                if tokens.is_empty() {
                    return Err(WebMcpGateError::InvalidJson(
                        "FirstPartyOrigin tokens list cannot be empty".to_string(),
                    ));
                }
                let mut clean_tokens = Vec::with_capacity(tokens.len());
                for tok in tokens {
                    clean_tokens.push(validate_origin_trial_token_for_mode(tok, false)?);
                }
                headers.push(("Origin-Trial".to_string(), clean_tokens.join(", ")));
            }
            OriginTrialDeliveryMode::ThirdPartyExternalScript { token } => {
                // Validate token syntax & `isThirdParty` parity fail-closed, but NEVER emit
                // `Origin-Trial` HTTP header because Chrome ignores/rejects 3P OT tokens on host headers.
                let _ = validate_origin_trial_token_for_mode(token, true)?;
            }
        }
    }

    let mut seen = BTreeSet::new();
    let mut quoted_origins = Vec::with_capacity(delegated_tool_iframe_origins.len());
    for raw_origin in delegated_tool_iframe_origins {
        let normalized = validate_strict_https_origin(raw_origin)?;
        if seen.insert(normalized.clone()) {
            quoted_origins.push(format!("\"{normalized}\""));
        }
    }

    let permissions_policy = if quoted_origins.is_empty() {
        "tools=(self)".to_string()
    } else {
        format!("tools=(self {})", quoted_origins.join(" "))
    };
    headers.push(("Permissions-Policy".to_string(), permissions_policy));

    Ok(headers)
}

/// Renders `<meta http-equiv="origin-trial" content="...">` `<head>` tags for first-party origins,
/// rejecting [`OriginTrialDeliveryMode::ThirdPartyExternalScript`] (which Chrome requires to be
/// injected from an external `<script src>` via [`render_third_party_origin_trial_loader_js`]).
pub fn render_first_party_origin_trial_meta_tags_html(
    ot: &OriginTrialDeliveryMode,
) -> Result<String, WebMcpGateError> {
    match ot {
        OriginTrialDeliveryMode::FirstPartyOrigin { tokens } => {
            if tokens.is_empty() {
                return Err(WebMcpGateError::InvalidJson(
                    "FirstPartyOrigin tokens list cannot be empty".to_string(),
                ));
            }
            let mut lines = Vec::with_capacity(tokens.len());
            for tok in tokens {
                let validated = validate_origin_trial_token_for_mode(tok, false)?;
                let escaped = escape_html(validated);
                lines.push(format!(
                    r#"<meta http-equiv="origin-trial" content="{escaped}">"#
                ));
            }
            Ok(lines.join("\n"))
        }
        OriginTrialDeliveryMode::ThirdPartyExternalScript { .. } => {
            Err(WebMcpGateError::InvalidJson(
                "Third-party WebMCP Origin Trial (4163014905550602241) tokens do not work in static HTML <meta> tags; serve render_third_party_origin_trial_loader_js() from an external <script src> matching the token's 3P origin".to_string(),
            ))
        }
    }
}

/// Renders the external third-party `<script src="https://widget.seller.example/webmcp-ot.js">`
/// loader for Chrome Origin Trial `4163014905550602241` (`ot_has_third_party_support: true`),
/// programmatically injecting `<meta http-equiv="origin-trial">` into `document.head` before any
/// `document.modelContext` access.
pub fn render_third_party_origin_trial_loader_js(token: &str) -> Result<String, WebMcpGateError> {
    render_third_party_origin_trial_loader_js_for_provider(OriginTrialProvider::Chrome, token)
}

/// Renders an external third-party `<script src="https://...">` Origin Trial loader for a specific
/// browser [`OriginTrialProvider`] (Chrome 149+ or Edge 150+).
pub fn render_third_party_origin_trial_loader_js_for_provider(
    provider: OriginTrialProvider,
    token: &str,
) -> Result<String, WebMcpGateError> {
    let validated = validate_origin_trial_token_for_mode(token, true)?;
    let encoded_token = serialize_json_for_inline_script(validated)?;
    Ok(format!(
        r#"(() => {{
  'use strict';
  // {browser} WebMCP Origin Trial ({trial_id}) 3P external-script activation loader.
  // MUST be loaded via <script src="https://<3p-registered-origin>/..."> prior to accessing document.modelContext.
  if (typeof document === 'undefined') {{
    return;
  }}
  const otMeta = document.createElement('meta');
  otMeta.httpEquiv = 'origin-trial';
  otMeta.content = {encoded_token};
  const target = document.head || document.getElementsByTagName('head')[0] || document.documentElement;
  if (target) {{
    target.append(otMeta);
  }}
}})();"#,
        browser = provider.browser_name(),
        trial_id = provider.trial_id(),
    ))
}

/// Builds multi-browser first-party `Origin-Trial` + `Permissions-Policy` HTTP headers for
/// Chrome 149+ and Edge 150+ storefronts.
pub fn build_multi_browser_origin_trial_headers(
    provider_tokens: &[(OriginTrialProvider, String)],
    delegated_tool_iframe_origins: &[String],
) -> Result<Vec<(String, String)>, WebMcpGateError> {
    if provider_tokens.is_empty() {
        return build_seller_webmcp_http_headers(None, delegated_tool_iframe_origins);
    }
    let tokens: Vec<String> = provider_tokens.iter().map(|(_, tok)| tok.clone()).collect();
    let mode = OriginTrialDeliveryMode::FirstPartyOrigin { tokens };
    build_seller_webmcp_http_headers(Some(&mode), delegated_tool_iframe_origins)
}

/// Renders `<meta http-equiv="origin-trial" content="...">` `<head>` tags annotated by browser
/// [`OriginTrialProvider`] (Chrome 149+ / Edge 150+).
pub fn render_multi_browser_origin_trial_meta_tags_html(
    provider_tokens: &[(OriginTrialProvider, String)],
) -> Result<String, WebMcpGateError> {
    if provider_tokens.is_empty() {
        return Err(WebMcpGateError::InvalidJson(
            "provider_tokens list cannot be empty".to_string(),
        ));
    }
    let mut lines = Vec::with_capacity(provider_tokens.len() * 2);
    for (provider, tok) in provider_tokens {
        let validated = validate_origin_trial_token_for_mode(tok, false)?;
        let escaped = escape_html(validated);
        lines.push(format!(
            "<!-- {browser} WebMCP Origin Trial ({trial_id}, {browser} {min_ver}+) -->",
            browser = provider.browser_name(),
            trial_id = provider.trial_id(),
            min_ver = provider.min_milestone(),
        ));
        lines.push(format!(
            r#"<meta http-equiv="origin-trial" content="{escaped}">"#
        ));
    }
    Ok(lines.join("\n"))
}

pub(super) fn validate_strict_https_url(
    field: &str,
    raw: &str,
) -> Result<(String, String), WebMcpGateError> {
    reject_schema_unicode_and_controls(field, raw, true)?;
    reject_prompt_injection(field, raw)?;
    if raw.is_empty() {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: String::new(),
            reason: format!("{field} cannot be empty"),
        });
    }
    let lower = raw.to_ascii_lowercase();
    if raw.chars().any(char::is_whitespace) || raw.contains('\\') || lower.contains("%5c") {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: raw.to_string(),
            reason: format!("{field} must not contain whitespace or backslashes"),
        });
    }
    if !lower.starts_with("https://") {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: raw.to_string(),
            reason: format!(
                "{field} must use strict 'https://' scheme (rejected http://, javascript:, data:, or relative URL)"
            ),
        });
    }
    let after_scheme = &raw["https://".len()..];
    let split_idx = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..split_idx];
    let normalized_origin = validate_strict_https_origin(&format!("https://{authority}"))?;
    let remainder = &after_scheme[split_idx..];
    if remainder.starts_with('/') {
        let path_only = remainder.split(['?', '#']).next().unwrap_or(remainder);
        validate_clean_url_path_segments(path_only)?;
    }
    let full_url = format!("{normalized_origin}{remainder}");
    Ok((normalized_origin, full_url))
}
