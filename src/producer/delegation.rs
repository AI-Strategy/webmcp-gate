use std::collections::BTreeSet;

use crate::error::WebMcpGateError;

use super::*;

/// Renders a validated `<iframe src="https://..." title="..." allow="tools..." [sandbox="..."]></iframe>`
/// snippet for cross-origin WebMCP tool delegation (`P1-2`):
/// - Enforces strict `https://` `src_url` (rejecting `http://`, `javascript:`, `data:`, backslashes,
///   userinfo, and path traversal).
/// - Guarantees `tools` is present in the `allow` Permissions-Policy attribute alongside any
///   validated `extra_allow` directives.
/// - HTML-attribute escapes every emitted attribute value.
pub fn render_delegated_tools_iframe_html(
    src_url: &str,
    title: &str,
    extra_allow: &[&str],
    sandbox: Option<&str>,
) -> Result<String, WebMcpGateError> {
    let (_, validated_src) = validate_strict_https_url("iframe.src_url", src_url)?;
    validate_metadata_text(
        "iframe.title",
        title,
        true,
        Some(WEBMCP_MAX_TOOL_DESCRIPTION_CHARS),
        false,
    )?;

    let mut allow_directives: Vec<String> = vec!["tools".to_string()];
    let mut seen_allow: BTreeSet<String> = BTreeSet::from(["tools".to_string()]);
    for raw_directive in extra_allow {
        reject_schema_unicode_and_controls("iframe.allow", raw_directive, true)?;
        reject_prompt_injection("iframe.allow", raw_directive)?;
        let trimmed = raw_directive.trim();
        if trimmed.is_empty()
            || trimmed.contains([';', '"', '\'', '<', '>', '\\'])
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b' ' | b'(' | b')' | b'*'))
        {
            return Err(WebMcpGateError::InvalidJson(format!(
                "invalid iframe allow directive '{raw_directive}'"
            )));
        }
        let dedup_key = trimmed.to_ascii_lowercase();
        if seen_allow.insert(dedup_key) {
            allow_directives.push(trimmed.to_string());
        }
    }

    let sandbox_attr = match sandbox {
        Some(raw_sandbox) => {
            reject_schema_unicode_and_controls("iframe.sandbox", raw_sandbox, true)?;
            reject_prompt_injection("iframe.sandbox", raw_sandbox)?;
            let mut tokens = Vec::new();
            for tok in raw_sandbox.split_whitespace() {
                if !tok.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
                    return Err(WebMcpGateError::InvalidJson(format!(
                        "invalid iframe sandbox token '{tok}'"
                    )));
                }
                tokens.push(tok);
            }
            let esc_sb = escape_html(&tokens.join(" "));
            format!(r#" sandbox="{esc_sb}""#)
        }
        None => String::new(),
    };

    let esc_src = escape_html(&validated_src);
    let esc_title = escape_html(title.trim());
    let esc_allow = escape_html(&allow_directives.join("; "));

    Ok(format!(
        r#"<iframe src="{esc_src}" title="{esc_title}" allow="{esc_allow}"{sandbox_attr}></iframe>"#
    ))
}

/// Renders a unified, symmetry-checked 3-gate Cross-Origin WebMCP Delegation Kit (`Sec 4 #1`):
/// - Gate 1 (Host HTTP): `Permissions-Policy: tools=(self "<provider_origin>")`
/// - Gate 2 (Host HTML): `<iframe src="<iframe_src_url>" title="..." allow="tools"></iframe>`
/// - Gate 3 (Provider JS): `exposedTo: ["<host_origin>"]`
/// - Consumer Discovery: `fromOrigins: ["<provider_origin>"]`
/// - Optional 3P OT Loader: external `<script src>` loader when `third_party_ot_token` is provided.
///
/// Fails closed if `host_origin` or `provider_origin` is not strict `https://`, if both origins
/// are identical, or if `iframe_src_url`'s origin does not exactly match `provider_origin`.
pub fn render_cross_origin_delegation_kit(
    host_origin: &str,
    provider_origin: &str,
    iframe_src_url: &str,
    iframe_title: &str,
    third_party_ot_token: Option<&str>,
) -> Result<CrossOriginDelegationKit, WebMcpGateError> {
    let norm_host = validate_strict_https_origin(host_origin)?;
    let norm_provider = validate_strict_https_origin(provider_origin)?;
    if norm_host == norm_provider {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: norm_provider,
            reason: "cross-origin delegation kit requires distinct host_origin and provider_origin"
                .to_string(),
        });
    }
    let (iframe_origin, validated_iframe_src) =
        validate_strict_https_url("iframe.src_url", iframe_src_url)?;
    if iframe_origin != norm_provider {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: iframe_origin,
            reason: format!(
                "iframe src_url origin must match provider_origin '{norm_provider}' for 3-gate symmetry"
            ),
        });
    }

    let headers = build_seller_webmcp_http_headers(None, std::slice::from_ref(&norm_provider))?;
    let host_permissions_policy_header = headers
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Permissions-Policy"))
        .ok_or_else(|| {
            WebMcpGateError::InvalidJson(
                "internal error: Permissions-Policy header missing from delegation kit".to_string(),
            )
        })?;
    let host_iframe_html =
        render_delegated_tools_iframe_html(&validated_iframe_src, iframe_title, &[], None)?;
    let third_party_ot_loader_js = match third_party_ot_token {
        Some(token) => Some(render_third_party_origin_trial_loader_js(token)?),
        None => None,
    };

    Ok(CrossOriginDelegationKit {
        host_origin: norm_host.clone(),
        provider_origin: norm_provider.clone(),
        iframe_src_url: validated_iframe_src,
        host_permissions_policy_header,
        host_iframe_html,
        provider_exposed_to: vec![norm_host],
        consumer_from_origins: vec![norm_provider],
        third_party_ot_loader_js,
    })
}

/// Renders a `@w3c/webmcp-polyfill` feature-detection snippet and compatibility advisory (`Sec 4 #2`).
///
/// Explicitly documents that `@w3c/webmcp-polyfill` covers the imperative `document.modelContext`
/// API only and does **not** polyfill declarative `<form toolname>` HTML attributes (which require
/// native browser support in Chrome 149+ / Edge 150+).
#[must_use]
pub fn render_webmcp_polyfill_snippet_js() -> String {
    r#"// @w3c/webmcp-polyfill feature-detection helper (imperative API only).
// NOTE: Declarative <form toolname="..."> HTML attributes are NOT covered by @w3c/webmcp-polyfill
// and require native browser support (Chrome 149+ / Edge 150+ with WebMCP enabled).
export async function ensureImperativeWebMcpPolyfill() {
  if (typeof document === 'undefined') {
    return { supported: false, polyfilled: false, declarativeSupported: false };
  }
  if (document.modelContext && typeof document.modelContext.registerTool === 'function') {
    return { supported: true, polyfilled: false, declarativeSupported: true };
  }
  await import('@w3c/webmcp-polyfill');
  const supported = Boolean(
    document.modelContext && typeof document.modelContext.registerTool === 'function'
  );
  return { supported, polyfilled: supported, declarativeSupported: false };
}"#
    .to_string()
}

pub(super) fn validate_clean_url_path_segments(path_part: &str) -> Result<(), WebMcpGateError> {
    if path_part.contains("//") {
        return Err(WebMcpGateError::ToolPoisoningDetected {
            field: "form.action_path".to_string(),
            pattern: "unsafe_form_action_double_slash".to_string(),
        });
    }
    for seg in path_part.split('/') {
        if seg == "."
            || seg == ".."
            || seg.eq_ignore_ascii_case("%2e")
            || seg.eq_ignore_ascii_case("%2e%2e")
        {
            return Err(WebMcpGateError::ToolPoisoningDetected {
                field: "form.action_path".to_string(),
                pattern: "unsafe_form_action_dot_segment".to_string(),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_form_action_path(action_path: &str) -> Result<&str, WebMcpGateError> {
    // RT-43: Inspect raw `action_path` BEFORE any `.trim()` so leading/trailing/interior
    // whitespace (`/\t/evil.com`), control characters, or WHATWG backslashes (`/\evil.com`)
    // can never normalize into a cross-origin authority redirect!
    reject_schema_unicode_and_controls("form.action_path", action_path, true)?;
    reject_prompt_injection("form.action_path", action_path)?;
    if action_path.is_empty() {
        return Err(WebMcpGateError::InvalidJson(
            "declarative sales form action_path cannot be empty".to_string(),
        ));
    }
    let lower = action_path.to_ascii_lowercase();
    if action_path.chars().any(char::is_whitespace)
        || action_path.contains('\\')
        || lower.contains("%5c")
    {
        return Err(WebMcpGateError::ToolPoisoningDetected {
            field: "form.action_path".to_string(),
            pattern: "unsafe_form_action_backslash_or_whitespace".to_string(),
        });
    }
    if lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("file:")
        || lower.starts_with("http://")
        || lower.starts_with("//")
    {
        return Err(WebMcpGateError::ToolPoisoningDetected {
            field: "form.action_path".to_string(),
            pattern: "unsafe_form_action_scheme".to_string(),
        });
    }
    if action_path.starts_with('/') {
        let path_only = action_path.split(['?', '#']).next().unwrap_or(action_path);
        validate_clean_url_path_segments(path_only)?;
        return Ok(action_path);
    }
    if lower.starts_with("https://") {
        let after_scheme = &action_path["https://".len()..];
        let split_idx = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..split_idx];
        let _ = validate_strict_https_origin(&format!("https://{authority}"))?;
        let remainder = &after_scheme[split_idx..];
        if remainder.starts_with('/') {
            let path_only = remainder.split(['?', '#']).next().unwrap_or(remainder);
            validate_clean_url_path_segments(path_only)?;
        }
        return Ok(action_path);
    }
    Err(WebMcpGateError::InvalidJson(
        "declarative sales form action_path must start with '/' or valid 'https://<host>'"
            .to_string(),
    ))
}
