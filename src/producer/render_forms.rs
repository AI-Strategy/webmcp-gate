use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::policy::{ProjectedWebMcpTool, WebMcpGatePolicy};
use crate::sanitizer::{SchemaScanBudget, validate_schema_node_with_budget};

use super::*;

/// Renders a spec-exact, XSS-escaped Chrome 149–162 Declarative WebMCP sales `<form>` surface:
/// - Rejects `auto_submit == true` when `consequential == true` (or when `tool_name` contains a
///   consequential commit verb), enforcing Chrome's `:tool-form-active` HITL browser review pause.
/// - Enforces `30 / 500 / 150` WebMCP character budgets, invisible-Unicode rejection, and
///   prompt-injection rejection across every attribute and option.
/// - Emits `<form toolname="..." tooldescription="..." [toolautosubmit]>`, `:tool-form-active` and
///   `:tool-submit-active` CSS rules, `SubmitEvent` interception (`if (e.agentInvoked) {
///   e.preventDefault(); e.respondWith(...); }`), and `document.modelContext` `toolactivated` /
///   `toolcancel` listeners.
pub fn render_seller_declarative_sales_form_html(
    spec: &SellerDeclarativeFormSpec,
) -> Result<String, WebMcpGateError> {
    render_seller_declarative_sales_form_html_with_nonce(spec, None)
}

/// Renders a spec-exact, XSS-escaped Chrome 149–162 Declarative WebMCP sales `<form>` surface
/// with optional CSP `nonce` attributes on the inline `<style>` and `<script>` tags (`RT2-22`).
pub fn render_seller_declarative_sales_form_html_with_nonce(
    spec: &SellerDeclarativeFormSpec,
    csp_nonce: Option<&str>,
) -> Result<String, WebMcpGateError> {
    let nonce_attr = match csp_nonce {
        Some(raw_nonce) => {
            reject_schema_unicode_and_controls("form.csp_nonce", raw_nonce, true)?;
            let trimmed = raw_nonce.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
            {
                return Err(WebMcpGateError::InvalidJson(
                    "CSP nonce must be 1..=128 Base64/URL-safe characters".to_string(),
                ));
            }
            format!(r#" nonce="{}""#, escape_html(trimmed))
        }
        None => String::new(),
    };
    validate_metadata_text(
        "form.tool_name",
        &spec.tool_name,
        true,
        Some(WEBMCP_MAX_TOOL_NAME_CHARS.min(WEBMCP_SPEC_MAX_TOOL_NAME_CHARS)),
        true,
    )?;
    if !is_valid_webmcp_tool_name_charset(&spec.tool_name) {
        WebMcpToolName::parse(&spec.tool_name)?;
    }
    validate_metadata_text(
        "form.tool_description",
        &spec.tool_description,
        true,
        Some(WEBMCP_MAX_TOOL_DESCRIPTION_CHARS),
        false,
    )?;
    validate_metadata_text("form.submit_label", &spec.submit_label, true, None, false)?;
    let clean_action = validate_form_action_path(&spec.action_path)?;

    if spec.auto_submit && (spec.consequential || name_has_consequential_verb(&spec.tool_name)) {
        return Err(WebMcpGateError::HitlApprovalRequired {
            origin: "declarative-form".to_string(),
            tool_name: spec.tool_name.clone(),
            reason: "consequential declarative sales forms must set auto_submit=false (omitting toolautosubmit) to enforce Chrome's :tool-form-active HITL review pause".to_string(),
        });
    }

    if spec.fields.is_empty() {
        return Err(WebMcpGateError::InvalidJson(
            "declarative sales form must define at least one field".to_string(),
        ));
    }

    let mut seen_fields = BTreeSet::new();
    for field in &spec.fields {
        validate_metadata_text(
            &format!("form({}).field.name", spec.tool_name),
            &field.name,
            true,
            Some(WEBMCP_MAX_PARAM_NAME_CHARS),
            true,
        )?;
        if !seen_fields.insert(field.name.clone()) {
            return Err(WebMcpGateError::InvalidJson(format!(
                "duplicate field name '{}' in declarative sales form '{}'",
                field.name, spec.tool_name
            )));
        }
        let require_visible_label = !matches!(field.input_kind, SellerFieldInputKind::Hidden);
        validate_metadata_text(
            &format!("form({}).field({}).label", spec.tool_name, field.name),
            &field.label,
            require_visible_label,
            None,
            false,
        )?;
        validate_metadata_text(
            &format!(
                "form({}).field({}).param_description",
                spec.tool_name, field.name
            ),
            &field.param_description,
            true,
            Some(WEBMCP_MAX_PARAM_DESCRIPTION_CHARS),
            false,
        )?;
        if let Some(ref def_val) = field.default_value {
            validate_metadata_text(
                &format!(
                    "form({}).field({}).default_value",
                    spec.tool_name, field.name
                ),
                def_val,
                false,
                None,
                false,
            )?;
        }
        if let SellerFieldInputKind::Select { options } = &field.input_kind {
            if options.is_empty() {
                return Err(WebMcpGateError::InvalidJson(format!(
                    "select field '{}' in form '{}' must have at least one option",
                    field.name, spec.tool_name
                )));
            }
            for (opt_val, opt_label) in options {
                validate_metadata_text(
                    &format!(
                        "form({}).field({}).option.value",
                        spec.tool_name, field.name
                    ),
                    opt_val,
                    false,
                    None,
                    false,
                )?;
                validate_metadata_text(
                    &format!(
                        "form({}).field({}).option.label",
                        spec.tool_name, field.name
                    ),
                    opt_label,
                    true,
                    None,
                    false,
                )?;
            }
        }
    }

    let form_dom_id = format!(
        "webmcp-sales-form-{}",
        sanitize_dom_id_fragment(&spec.tool_name)
    );
    let esc_form_id = escape_html(&form_dom_id);
    let esc_tool_name = escape_html(spec.tool_name.trim());
    let esc_tool_desc = escape_html(spec.tool_description.trim());
    let esc_action = escape_html(clean_action);
    let esc_submit_label = escape_html(spec.submit_label.trim());
    let autosubmit_attr = if spec.auto_submit {
        " toolautosubmit"
    } else {
        ""
    };

    let mut controls_html = String::new();
    for (idx, field) in spec.fields.iter().enumerate() {
        let ctrl_id = format!(
            "{}-f{}-{}",
            form_dom_id,
            idx,
            sanitize_dom_id_fragment(&field.name)
        );
        let esc_ctrl_id = escape_html(&ctrl_id);
        let esc_name = escape_html(field.name.trim());
        let esc_label = escape_html(field.label.trim());
        let esc_param_desc = escape_html(field.param_description.trim());
        let req_attr = if field.required { " required" } else { "" };
        let default_raw = field.default_value.as_deref().unwrap_or("");
        let esc_default = escape_html(default_raw);

        match &field.input_kind {
            SellerFieldInputKind::Hidden => {
                controls_html.push_str(&format!(
                    "  <input id=\"{esc_ctrl_id}\" type=\"hidden\" name=\"{esc_name}\" toolparamdescription=\"{esc_param_desc}\" value=\"{esc_default}\"{req_attr}>\n"
                ));
            }
            SellerFieldInputKind::Text
            | SellerFieldInputKind::Number
            | SellerFieldInputKind::Email => {
                let input_type = match field.input_kind {
                    SellerFieldInputKind::Number => "number",
                    SellerFieldInputKind::Email => "email",
                    _ => "text",
                };
                let val_attr = if field.default_value.is_some() {
                    format!(" value=\"{esc_default}\"")
                } else {
                    String::new()
                };
                controls_html.push_str(&format!(
                    "  <div class=\"webmcp-form-field\">\n    <label for=\"{esc_ctrl_id}\">{esc_label}</label>\n    <input id=\"{esc_ctrl_id}\" type=\"{input_type}\" name=\"{esc_name}\" toolparamdescription=\"{esc_param_desc}\"{val_attr}{req_attr}>\n  </div>\n"
                ));
            }
            SellerFieldInputKind::Textarea => {
                controls_html.push_str(&format!(
                    "  <div class=\"webmcp-form-field\">\n    <label for=\"{esc_ctrl_id}\">{esc_label}</label>\n    <textarea id=\"{esc_ctrl_id}\" name=\"{esc_name}\" toolparamdescription=\"{esc_param_desc}\"{req_attr}>{esc_default}</textarea>\n  </div>\n"
                ));
            }
            SellerFieldInputKind::Select { options } => {
                controls_html.push_str(&format!(
                    "  <div class=\"webmcp-form-field\">\n    <label for=\"{esc_ctrl_id}\">{esc_label}</label>\n    <select id=\"{esc_ctrl_id}\" name=\"{esc_name}\" toolparamdescription=\"{esc_param_desc}\"{req_attr}>\n"
                ));
                for (opt_val, opt_label) in options {
                    let esc_ov = escape_html(opt_val);
                    let esc_ol = escape_html(opt_label.trim());
                    let selected_attr = if field.default_value.as_deref() == Some(opt_val.as_str())
                    {
                        " selected"
                    } else {
                        ""
                    };
                    controls_html.push_str(&format!(
                        "      <option value=\"{esc_ov}\"{selected_attr}>{esc_ol}</option>\n"
                    ));
                }
                controls_html.push_str("    </select>\n  </div>\n");
            }
        }
    }

    let js_form_id = serialize_json_for_inline_script(&form_dom_id)?;
    let js_tool_name = serialize_json_for_inline_script(spec.tool_name.trim())?;

    Ok(format!(
        r#"<style{nonce_attr}>
form[toolname]:tool-form-active {{
  outline: light-dark(blue, cyan) dashed 2px;
  outline-offset: 2px;
}}
form[toolname] button[type="submit"]:tool-submit-active,
form[toolname] input[type="submit"]:tool-submit-active {{
  outline: light-dark(red, pink) dashed 2px;
  outline-offset: 2px;
}}
</style>
<form id="{esc_form_id}" method="post" action="{esc_action}" toolname="{esc_tool_name}" tooldescription="{esc_tool_desc}"{autosubmit_attr}>
{controls_html}  <button type="submit">{esc_submit_label}</button>
</form>
<script{nonce_attr}>
(() => {{
  'use strict';
  const form = document.getElementById({js_form_id});
  const expectedToolName = {js_tool_name};
  if (!form) {{
    return;
  }}
  let activeFetchAbortController = null;
  form.addEventListener('submit', (e) => {{
    if (e.agentInvoked) {{
      e.preventDefault();
      if (typeof e.respondWith === 'function') {{
        e.respondWith((async () => {{
          const formData = new FormData(form);
          const payload = Object.create(null);
          for (const [key, value] of formData.entries()) {{
            if (key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {{
              payload[key] = value;
            }}
          }}
          const rawAction = Element.prototype.getAttribute.call(form, 'action');
          if (typeof rawAction !== 'string' || rawAction.length === 0 || rawAction.includes('\\')) {{
            throw new Error('Invalid declarative WebMCP form action attribute');
          }}
          const resolvedActionUrl = new URL(rawAction, window.location.origin);
          if (resolvedActionUrl.origin !== window.location.origin) {{
            throw new Error('Cross-origin declarative WebMCP form action blocked');
          }}
          const fetchAbortController = new AbortController();
          activeFetchAbortController = fetchAbortController;
          try {{
            const response = await fetch(resolvedActionUrl.href, {{
              method: 'POST',
              headers: {{
                'Accept': 'application/json',
                'Content-Type': 'application/json',
              }},
              credentials: 'same-origin',
              signal: fetchAbortController.signal,
              body: JSON.stringify(payload),
            }});
            if (!response.ok) {{
              const retryAfterHeader = response.headers.get('retry-after');
              let retryAfterSeconds = null;
              if (typeof retryAfterHeader === 'string' && retryAfterHeader.trim().length > 0) {{
                const parsedSeconds = Number(retryAfterHeader.trim());
                if (Number.isFinite(parsedSeconds) && parsedSeconds >= 0) {{
                  retryAfterSeconds = Math.ceil(parsedSeconds);
                }} else {{
                  const retryDateMs = Date.parse(retryAfterHeader);
                  if (Number.isFinite(retryDateMs)) {{
                    retryAfterSeconds = Math.max(0, Math.ceil((retryDateMs - Date.now()) / 1000));
                  }}
                }}
              }}
              const errorBody = String(await response.text()).slice(0, 512);
              return {{
                ok: false,
                status: response.status,
                retryable: response.status === 429 || (response.status >= 500 && response.status < 600),
                retryAfterSeconds,
                error: errorBody || response.statusText || `HTTP ${{response.status}}`,
                manualFallbackAvailable: true,
              }};
            }}
            const contentType = String(response.headers.get('content-type') || '');
            if (contentType.includes('application/json')) {{
              return await response.json();
            }}
            return {{ status: response.status, ok: response.ok, body: String(await response.text()).slice(0, 512) }};
          }} finally {{
            if (activeFetchAbortController === fetchAbortController) {{
              activeFetchAbortController = null;
            }}
          }}
        }})());
      }}
    }}
  }});
  if (document.modelContext && typeof document.modelContext.addEventListener === 'function') {{
    document.modelContext.addEventListener('toolactivated', (ev) => {{
      if (ev && ev.toolName === expectedToolName) {{
        Element.prototype.setAttribute.call(form, 'data-webmcp-status', 'activated');
      }}
    }});
    document.modelContext.addEventListener('toolcancel', (ev) => {{
      if (ev && ev.toolName === expectedToolName) {{
        Element.prototype.setAttribute.call(form, 'data-webmcp-status', 'canceled');
        if (activeFetchAbortController) {{
          activeFetchAbortController.abort(new DOMException('Tool canceled', 'AbortError'));
          activeFetchAbortController = null;
        }}
      }}
    }});
  }}
}})();
</script>"#
    ))
}

pub(super) fn validate_json_schema_tree(
    tool_name: &str,
    schema_label: &str,
    schema: &Value,
    policy: &WebMcpGatePolicy,
    budget: &mut SchemaScanBudget,
) -> Result<(), WebMcpGateError> {
    let root_path = format!("tool({tool_name}).{schema_label}");
    validate_schema_node_with_budget(&root_path, schema, policy, 0, budget)
}

/// Renders a Chrome 160 imperative `document.modelContext` JavaScript registration bundle for
/// dynamic A2A quote, cart, and catalog state machines using default [`ImperativeBundleOptions`]
/// ([`RegistrationAtomicity::AllOrNothingRollback`]):
/// - Enforces W3C `^[A-Za-z0-9_.-]{1,128}$` tool name charset, `30 / 500 / 150` character budgets,
///   invisible-Unicode rejection, and prompt-injection rejection on every tool and schema node.
/// - Validates every origin in `exposed_to_origins` as a strict `https://` origin and always emits
///   explicit `exposedTo: EXPOSED_TO` (even when `[]`).
/// - Registers all tools atomically with a shared `AbortController` (`{ signal: controller.signal,
///   exposedTo: EXPOSED_TO }`), wires `document.modelContext.waitForToolsUntil(registrationPromise)`,
///   and triggers `controller.abort()` rollback if any tool registration fails.
pub fn render_seller_imperative_sales_bundle_js(
    tools: &[ProjectedWebMcpTool],
    exposed_to_origins: &[String],
) -> Result<String, WebMcpGateError> {
    render_seller_imperative_sales_bundle_js_with_options(
        tools,
        exposed_to_origins,
        &ImperativeBundleOptions::default(),
    )
}

/// Renders an imperative `document.modelContext` JavaScript registration bundle with configurable
/// [`ImperativeBundleOptions`] (atomicity mode, `webmcp-types` JSDoc annotations, and
/// `@w3c/webmcp-polyfill` feature-detection advisory).
pub fn render_seller_imperative_sales_bundle_js_with_options(
    tools: &[ProjectedWebMcpTool],
    exposed_to_origins: &[String],
    options: &ImperativeBundleOptions,
) -> Result<String, WebMcpGateError> {
    if tools.is_empty() {
        return Err(WebMcpGateError::InvalidJson(
            "imperative sales bundle requires at least one ProjectedWebMcpTool".to_string(),
        ));
    }

    let mut normalized_exposed = Vec::with_capacity(exposed_to_origins.len());
    let mut seen_exposed = BTreeSet::new();
    for raw_origin in exposed_to_origins {
        let valid = validate_strict_https_origin(raw_origin)?;
        if seen_exposed.insert(valid.clone()) {
            normalized_exposed.push(valid);
        }
    }

    let schema_policy = producer_schema_policy();
    let mut seen_names = BTreeSet::new();
    let mut serialized_specs = Vec::with_capacity(tools.len());

    for tool in tools {
        let mut schema_budget = SchemaScanBudget::new();
        validate_metadata_text(
            "tool.name",
            &tool.name,
            true,
            Some(WEBMCP_MAX_TOOL_NAME_CHARS.min(WEBMCP_SPEC_MAX_TOOL_NAME_CHARS)),
            true,
        )?;
        if !is_valid_webmcp_tool_name_charset(&tool.name) {
            WebMcpToolName::parse(&tool.name)?;
        }
        if !seen_names.insert(tool.name.clone()) {
            return Err(WebMcpGateError::InvalidJson(format!(
                "duplicate tool name '{}' in imperative sales bundle",
                tool.name
            )));
        }
        if !tool.title.is_empty() {
            validate_metadata_text(
                &format!("tool({}).title", tool.name),
                &tool.title,
                false,
                Some(WEBMCP_MAX_TOOL_DESCRIPTION_CHARS),
                false,
            )?;
        }
        validate_metadata_text(
            &format!("tool({}).description", tool.name),
            &tool.description,
            true,
            Some(WEBMCP_MAX_TOOL_DESCRIPTION_CHARS),
            false,
        )?;
        validate_json_schema_tree(
            &tool.name,
            "inputSchema",
            &tool.input_schema,
            &schema_policy,
            &mut schema_budget,
        )?;
        if let Some(ref out_schema) = tool.output_schema {
            validate_json_schema_tree(
                &tool.name,
                "outputSchema",
                out_schema,
                &schema_policy,
                &mut schema_budget,
            )?;
        }

        // RT2-22: Reject lying imperative annotations where `readOnlyHint: true` is paired with a
        // mutating/consequential verb or `consequentialHint: true`.
        if tool.annotations.read_only_hint
            && (tool.annotations.consequential_hint
                || find_matching_tool_verb(&tool.name, MUTATING_TOOL_VERBS).is_some()
                || name_has_consequential_verb(&tool.name))
        {
            return Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp {
                tool_name: tool.name.clone(),
                reason: "imperative producer tool cannot declare readOnlyHint=true with mutating/consequential verb or consequentialHint=true (RT2-22)"
                    .to_string(),
            });
        }

        let input_schema = if tool.input_schema.is_null() {
            json!({ "type": "object", "properties": {} })
        } else {
            tool.input_schema.clone()
        };

        serialized_specs.push(json!({
            "name": tool.name,
            "title": tool.title,
            "description": tool.description,
            "inputSchema": input_schema,
            "outputSchema": tool.output_schema,
            "annotations": {
                "readOnlyHint": tool.annotations.read_only_hint,
                "untrustedContentHint": tool.annotations.untrusted_content_hint,
                "consequentialHint": tool.annotations.consequential_hint,
                "debugging": tool.annotations.debugging,
            }
        }));
    }

    let tools_js_literal = serialize_json_for_inline_script(&serialized_specs)?;
    let exposed_js_literal = serialize_json_for_inline_script(&normalized_exposed)?;

    let polyfill_advisory = if options.include_polyfill_advisory {
        "  // @w3c/webmcp-polyfill advisory: load @w3c/webmcp-polyfill before this bundle for imperative fallback.\n  // NOTE: Declarative <form toolname> HTML forms are NOT covered by @w3c/webmcp-polyfill.\n"
    } else {
        ""
    };

    let jsdoc_tool_def = if options.emit_webmcp_types_jsdoc {
        "        /** @type {import('webmcp-types').ModelContextTool} */\n"
    } else {
        ""
    };

    let tool_def_block = format!(
        r#"{jsdoc_tool_def}        const toolDefinition = {{
          name: spec.name,
          ...(spec.title ? {{ title: spec.title }} : {{}}),
          description: spec.description,
          inputSchema: spec.inputSchema,
          ...(spec.outputSchema ? {{ outputSchema: spec.outputSchema }} : {{}}),
          annotations: spec.annotations,
          execute: async (inputObject, {{ signal }} = {{}}) => {{
            if (signal && signal.aborted) {{
              throw signal.reason ?? new DOMException('Aborted', 'AbortError');
            }}
            const registry = globalThis.__WEBMCP_SALES_HANDLERS__;
            const handler = (registry !== null && typeof registry === 'object' && Object.hasOwn(registry, spec.name))
              ? registry[spec.name]
              : undefined;
            if (typeof handler !== 'function') {{
              throw new Error(`No WebMCP sales handler bound for '${{spec.name}}'`);
            }}
            const result = await handler(inputObject, {{ signal }});
            if (typeof globalThis.__WEBMCP_UI_SYNC__ === 'function') {{
              await globalThis.__WEBMCP_UI_SYNC__(spec.name, result);
            }} else if (typeof requestAnimationFrame === 'function') {{
              await new Promise((resolve) => requestAnimationFrame(() => resolve()));
            }}
            return result;
          }},
        }};
        const registerOptions = {{ signal: controller.signal, exposedTo: EXPOSED_TO }};
        await document.modelContext.registerTool(toolDefinition, registerOptions);"#
    );

    let registration_body = match options.atomicity {
        RegistrationAtomicity::AllOrNothingRollback => format!(
            r#"  const registrationPromise = (async () => {{
    try {{
      for (const spec of TOOL_SPECS) {{
{tool_def_block}
      }}
    }} catch (err) {{
      controller.abort();
      throw err;
    }}
  }})();"#
        ),
        RegistrationAtomicity::BestEffortSettled => format!(
            r#"  const registrationPromise = (async () => {{
    const settled = await Promise.allSettled(
      TOOL_SPECS.map(async (spec) => {{
{tool_def_block}
        return spec.name;
      }})
    );
    const registered = [];
    const failed = [];
    for (let i = 0; i < settled.length; i += 1) {{
      if (settled[i].status === 'fulfilled') {{
        registered.push(settled[i].value);
      }} else {{
        failed.push({{ name: TOOL_SPECS[i].name, reason: settled[i].reason }});
      }}
    }}
    return {{ registered, failed }};
  }})();"#
        ),
    };

    Ok(format!(
        r#"(() => {{
  'use strict';
{polyfill_advisory}  if (typeof window === 'undefined' || !window.isSecureContext) {{
    throw new Error('WebMCP requires a [SecureContext] (https://) document');
  }}
  if (!document.modelContext || typeof document.modelContext.registerTool !== 'function') {{
    return null;
  }}
  const TOOL_SPECS = {tools_js_literal};
  const EXPOSED_TO = {exposed_js_literal};
  // Chrome 153+ non-destructive teardown guard: aborting controller.signal detaches only
  // tools registered by this controller without disturbing sibling tool registrations.
  const controller = new AbortController();

{registration_body}

  if (typeof document.modelContext.waitForToolsUntil === 'function') {{
    document.modelContext.waitForToolsUntil(registrationPromise);
  }}

  return {{ controller, ready: registrationPromise }};
}})();"#
    ))
}

