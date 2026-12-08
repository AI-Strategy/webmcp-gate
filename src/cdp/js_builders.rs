use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::policy::{ProjectedWebMcpTool, WebMcpGatePolicy, WebMcpToolSourceKind};

/// Derives the explicit `fromOrigins` secure-origin list from `policy` when
/// `policy.allow_cross_origin_iframes` is enabled (returning an empty `Vec` when disabled),
/// filtering and canonicalizing every candidate through [`WebMcpGatePolicy::validate_origin`] (`RT-33`).
#[must_use]
pub fn policy_allowed_from_origins(policy: &WebMcpGatePolicy) -> Vec<String> {
    if !policy.allow_cross_origin_iframes {
        return Vec::new();
    }
    let mut origins = Vec::with_capacity(policy.allowed_https_domains.len());
    for entry in &policy.allowed_https_domains {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            if let Ok(canon) = policy.validate_origin(trimmed) {
                origins.push(canon);
            }
        } else if policy.allow_loopback_http_testing
            && (lower.starts_with("127.0.0.1:") || lower.starts_with("[::1]:"))
        {
            for candidate in [format!("http://{trimmed}"), format!("https://{trimmed}")] {
                if let Ok(canon) = policy.validate_origin(&candidate) {
                    origins.push(canon);
                }
            }
        } else {
            let candidate = format!("https://{trimmed}");
            if let Ok(canon) = policy.validate_origin(&candidate) {
                origins.push(canon);
            }
        }
    }
    origins.sort();
    origins.dedup();
    origins
}

/// Builds the `v0.1.0`-compatible Chrome 160 `document.modelContext.getTools()` JS expression that
/// projects non-serializable `Tool` interface instances into plain JSON-serializable objects while
/// preserving per-tool `t.origin`.
///
/// Chrome 160 treats `getTools({})` as same-origin-only (never cross-origin), so this legacy
/// helper always emits `{ fromOrigins: [] }`. Callers requiring explicit cross-origin iframe
/// discovery MUST use [`build_chrome160_get_tools_with_origins_js`].
#[must_use]
pub fn build_chrome160_get_tools_js(_allow_cross_origin_iframes: bool) -> String {
    let from_origins_arg = "{ fromOrigins: [] }";
    format!(
        r#"(async () => {{
  if (!document.modelContext || typeof document.modelContext.getTools !== 'function') {{
    return JSON.stringify({{ supported: false, origin: location.origin, tools: [] }});
  }}
  const tools = await document.modelContext.getTools({from_origins_arg});
  const projected = Array.from(tools).map((t) => ({{
    name: String(t.name ?? ''),
    title: String(t.title ?? ''),
    description: String(t.description ?? ''),
    inputSchema: t.inputSchema ?? {{}},
    outputSchema: t.outputSchema ?? null,
    annotations: {{
      readOnlyHint: Boolean(t.annotations?.readOnlyHint),
      untrustedContentHint: true,
      consequentialHint: Boolean(t.annotations?.consequentialHint),
      debugging: Boolean(t.annotations?.debugging),
    }},
    origin: String(t.origin || location.origin || ''),
  }}));
  return JSON.stringify({{ supported: true, origin: location.origin, tools: projected }});
}})()"#
    )
}

/// Builds the Chrome 160 `document.modelContext.getTools({ fromOrigins })` + declarative
/// `<form[toolname][tooldescription]>` DOM schema synthesizer JS expression.
///
/// - Passes explicit `{ fromOrigins: [...] }` (never `{}` for cross-origin discovery).
/// - Preserves `origin: String(t.origin || location.origin || '')` and `title: String(t.title ?? '')`.
/// - Filters out `annotations.debugging == true` tools when `!include_debugging`.
/// - Synthesizes declarative `<form toolname tooldescription [toolautosubmit]>` tools (following
///   `toolparamdescription` -> associated `<label>` skipping labelable descendants -> `aria-description`
///   and `<select>` `enum` + `oneOf` option schemas) when not already emitted by `getTools()`.
/// - Projects `isTopFrame: (t.source === window.top)` (or `window === window.top` for declarative
///   forms) onto `ProjectedWebMcpTool.is_top_frame` without altering the 8-field JCS+BLAKE3 digest.
#[must_use]
pub fn build_chrome160_get_tools_with_origins_js(
    allowed_cross_origins: &[String],
    include_debugging: bool,
) -> String {
    let encoded_origins =
        serde_json::to_string(allowed_cross_origins).unwrap_or_else(|_| "[]".to_string());
    let include_debugging_lit = if include_debugging { "true" } else { "false" };

    format!(
        r#"(async () => {{
  const pageOrigin = String(location.origin || '');
  const includeDebugging = {include_debugging_lit};
  const fromOrigins = {encoded_origins};
  const hasImperative = Boolean(document.modelContext && typeof document.modelContext.getTools === 'function');
  const getAttr = (el, attr) => Element.prototype.getAttribute.call(el, attr);
  const hasAttr = (el, attr) => Element.prototype.hasAttribute.call(el, attr);
  const qsaDoc = (sel) => typeof Document !== 'undefined' && typeof Document.prototype.querySelectorAll === 'function'
    ? Array.from(Document.prototype.querySelectorAll.call(document, sel))
    : (typeof document.querySelectorAll === 'function' ? Array.from(document.querySelectorAll(sel)) : []);
  const qsaEl = (el, sel) => typeof Element !== 'undefined' && typeof Element.prototype.querySelectorAll === 'function'
    ? Array.from(Element.prototype.querySelectorAll.call(el, sel))
    : (typeof el.querySelectorAll === 'function' ? Array.from(el.querySelectorAll(sel)) : []);
  const isSafeKey = (k) => k !== '__proto__' && k !== 'constructor' && k !== 'prototype';

  const domDeclarativeForms = Object.create(null);
  const discoveredForms = qsaDoc('form[toolname][tooldescription]');
  for (const form of discoveredForms) {{
    const fName = String(getAttr(form, 'toolname') || '').trim();
    const fDesc = String(getAttr(form, 'tooldescription') || '').trim();
    if (fName && fDesc && isSafeKey(fName) && domDeclarativeForms[fName] === undefined) {{
      domDeclarativeForms[fName] = {{ form, autosubmit: Boolean(hasAttr(form, 'toolautosubmit')) }};
    }}
  }}

  const projected = [];
  const seenKeys = new Set();

  if (hasImperative) {{
    const tools = await document.modelContext.getTools({{ fromOrigins }});
    for (const t of Array.from(tools)) {{
      const toolOrigin = String(t.origin || pageOrigin || '');
      const toolName = String(t.name ?? '');
      const debugging = Boolean(t.annotations?.debugging);
      const matchedForm = (toolOrigin === pageOrigin && isSafeKey(toolName))
        ? domDeclarativeForms[toolName]
        : undefined;
      const rawAutosubmit = typeof t.annotations?.autosubmit === 'boolean' ? t.annotations.autosubmit : undefined;
      const effectiveAutosubmit = matchedForm !== undefined ? matchedForm.autosubmit : rawAutosubmit;
      const annotations = {{
        readOnlyHint: Boolean(t.annotations?.readOnlyHint),
        untrustedContentHint: true,
        consequentialHint: Boolean(t.annotations?.consequentialHint),
        debugging,
      }};
      if (effectiveAutosubmit !== undefined) {{
        annotations.autosubmit = effectiveAutosubmit;
      }}
      seenKeys.add(toolOrigin + '\u0000' + toolName);
      if (includeDebugging || !debugging) {{
        projected.push({{
          name: toolName,
          title: String(t.title ?? ''),
          description: String(t.description ?? ''),
          inputSchema: t.inputSchema ?? {{}},
          outputSchema: t.outputSchema ?? null,
          annotations,
          origin: toolOrigin,
          isTopFrame: (t.source === window.top),
          sourceKind: matchedForm !== undefined
            ? {{ kind: 'declarativeForm', autosubmit: matchedForm.autosubmit }}
            : {{ kind: 'imperative' }},
        }});
      }}
    }}
  }}

  const extractLabelDescription = (ctrl, form) => {{
    let labelEl = (ctrl.labels && ctrl.labels.length > 0) ? ctrl.labels[0] : null;
    const ctrlId = String(getAttr(ctrl, 'id') || '');
    if (!labelEl && ctrlId) {{
      for (const candidate of qsaEl(form, 'label[for]')) {{
        if (getAttr(candidate, 'for') === ctrlId) {{
          labelEl = candidate;
          break;
        }}
      }}
    }}
    if (!labelEl && typeof Element !== 'undefined' && typeof Element.prototype.closest === 'function') {{
      labelEl = Element.prototype.closest.call(ctrl, 'label');
    }}
    if (!labelEl) {{
      return '';
    }}
    const clone = Node.prototype.cloneNode.call(labelEl, true);
    for (const nested of qsaEl(clone, 'input, select, textarea, button')) {{
      nested.remove();
    }}
    return String(clone.textContent || '').replace(/\s+/g, ' ').trim();
  }};

  for (const form of discoveredForms) {{
    const toolName = String(getAttr(form, 'toolname') || '').trim();
    const toolDesc = String(getAttr(form, 'tooldescription') || '').trim();
    if (!toolName || !toolDesc || !isSafeKey(toolName)) {{
      continue;
    }}
    const key = pageOrigin + '\u0000' + toolName;
    if (seenKeys.has(key)) {{
      continue;
    }}
    seenKeys.add(key);

    const autosubmit = Boolean(hasAttr(form, 'toolautosubmit'));
    const properties = Object.create(null);
    const required = [];
    const controls = qsaEl(form, 'input[name], select[name], textarea[name]');
    for (const ctrl of controls) {{
      if (Boolean(ctrl.disabled) || hasAttr(ctrl, 'disabled')) {{
        continue;
      }}
      const tag = String(ctrl.tagName || '').toUpperCase();
      const inputType = tag === 'INPUT' ? String(getAttr(ctrl, 'type') || 'text').toLowerCase() : '';
      if (tag === 'INPUT' && (inputType === 'submit' || inputType === 'button' || inputType === 'reset' || inputType === 'image')) {{
        continue;
      }}
      const paramName = String(getAttr(ctrl, 'name') || '').trim();
      if (!paramName || !isSafeKey(paramName)) {{
        continue;
      }}
      const explicitDesc = String(getAttr(ctrl, 'toolparamdescription') || '').trim();
      const labelDesc = explicitDesc ? '' : extractLabelDescription(ctrl, form);
      const ariaDesc = (explicitDesc || labelDesc) ? '' : String(getAttr(ctrl, 'aria-description') || '').trim();
      const finalDesc = explicitDesc || labelDesc || ariaDesc;

      let propSchema;
      if (tag === 'SELECT') {{
        const opts = qsaEl(ctrl, 'option');
        const enumValues = opts.map((o) => String(hasAttr(o, 'value') ? getAttr(o, 'value') : (o.textContent || '').trim()));
        const oneOf = opts.map((o) => ({{
          type: 'string',
          const: String(hasAttr(o, 'value') ? getAttr(o, 'value') : (o.textContent || '').trim()),
          title: String(o.textContent || '').replace(/\s+/g, ' ').trim(),
        }}));
        propSchema = {{ type: 'string', enum: enumValues, oneOf }};
      }} else if (tag === 'INPUT' && (inputType === 'number' || inputType === 'range')) {{
        propSchema = {{ type: 'number' }};
      }} else if (tag === 'INPUT' && inputType === 'checkbox') {{
        propSchema = {{ type: 'boolean' }};
      }} else {{
        propSchema = {{ type: 'string' }};
      }}
      if (finalDesc) {{
        propSchema.description = finalDesc;
      }}
      properties[paramName] = propSchema;
      if (hasAttr(ctrl, 'required') && !required.includes(paramName)) {{
        required.push(paramName);
      }}
    }}

    const inputSchema = required.length > 0
      ? {{ type: 'object', properties, required }}
      : {{ type: 'object', properties }};

    projected.push({{
      name: toolName,
      title: String(getAttr(form, 'title') || ''),
      description: toolDesc,
      inputSchema,
      outputSchema: null,
      annotations: {{
        readOnlyHint: false,
        untrustedContentHint: true,
        consequentialHint: false,
        debugging: false,
        autosubmit,
      }},
      origin: pageOrigin,
      isTopFrame: (window === window.top),
      sourceKind: {{ kind: 'declarativeForm', autosubmit }},
    }});
  }}

  return JSON.stringify({{
    supported: hasImperative || projected.length > 0,
    origin: pageOrigin,
    tools: projected,
  }});
}})()"#
    )
}

/// Builds the `v0.1.0`-compatible Chrome 160 `document.modelContext.executeTool(tool, inputObject)`
/// JS expression for a validated tool name and JSON object input (parsing arguments via
/// `JSON.parse` to prevent ECMAScript Annex B `__proto__` prototype mutation, `RT-12`).
pub fn build_chrome160_execute_tool_js(
    tool_name: &str,
    input_object: &Value,
) -> Result<String, WebMcpGateError> {
    if !input_object.is_object() {
        return Err(WebMcpGateError::InvalidJson(
            "WebMCP executeTool input_object must be a JSON object (deprecated Chrome 155 JSON-stringified arguments are rejected)"
                .to_string(),
        ));
    }
    let encoded_name = serde_json::to_string(tool_name)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let encoded_input = serde_json::to_string(input_object)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let double_encoded_input = serde_json::to_string(&encoded_input)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    Ok(format!(
        r#"(async () => {{
  if (!document.modelContext || typeof document.modelContext.getTools !== 'function') {{
    return JSON.stringify({{ ok: false, error: 'document.modelContext unavailable' }});
  }}
  const tools = await document.modelContext.getTools({{ fromOrigins: [] }});
  const target = Array.from(tools).find((t) => t.name === {encoded_name});
  if (!target) {{
    return JSON.stringify({{ ok: false, error: 'tool not found in active document' }});
  }}
  const parsedInput = JSON.parse({double_encoded_input});
  const result = await document.modelContext.executeTool(target, parsedInput);
  return JSON.stringify({{ ok: true, origin: String(target.origin || location.origin || ''), result }});
}})()"#
    ))
}

/// Builds a standalone Chrome 160 `document.modelContext.executeTool(target, inputObject, { signal })`
/// JS template with explicit `fromOrigins`, `AbortController` timeout enforcement, `JSON.parse`
/// argument deserialization (`RT-12`), and cross-document navigation (`result === null`) reporting.
///
/// **Security Note (`RT-08`):** [`LoopbackCdpClient::execute_webmcp_tool`] and
/// [`LoopbackCdpClient::execute_admitted_webmcp_tool`] NEVER invoke this unpinned template; live
/// CDP execution exclusively uses 8-field JCS-pinned verification after live browser re-discovery.
pub fn build_chrome160_execute_tool_with_signal_js(
    tool_name: &str,
    expected_from_origins: &[String],
    input_object: &Value,
    abort_timeout_ms: u64,
) -> Result<String, WebMcpGateError> {
    if tool_name.trim().is_empty() {
        return Err(WebMcpGateError::InvalidJson(
            "WebMCP tool_name cannot be empty".to_string(),
        ));
    }
    if !input_object.is_object() {
        return Err(WebMcpGateError::InvalidJson(
            "WebMCP executeTool input_object must be a JSON object".to_string(),
        ));
    }
    let encoded_name = serde_json::to_string(tool_name)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let encoded_origins = serde_json::to_string(expected_from_origins)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let encoded_input = serde_json::to_string(input_object)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let double_encoded_input = serde_json::to_string(&encoded_input)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

    Ok(format!(
        r#"(async () => {{
  if (!document.modelContext || typeof document.modelContext.getTools !== 'function' || typeof document.modelContext.executeTool !== 'function') {{
    return JSON.stringify({{ ok: false, error: 'document.modelContext unavailable' }});
  }}
  const fromOrigins = {encoded_origins};
  const tools = await document.modelContext.getTools({{ fromOrigins }});
  const target = Array.from(tools).find((t) => t.name === {encoded_name});
  if (!target) {{
    return JSON.stringify({{ ok: false, error: 'tool not found in active document or allowed fromOrigins' }});
  }}
  const targetOrigin = String(target.origin || location.origin || '');
  const parsedInput = JSON.parse({double_encoded_input});
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new DOMException('WebMCP tool execution timed out', 'TimeoutError')),
    {abort_timeout_ms}
  );
  const preExecHref = typeof location !== 'undefined' ? String(location.href || '') : '';
  try {{
    const result = await document.modelContext.executeTool(target, parsedInput, {{ signal: controller.signal }});
    const postExecHref = typeof location !== 'undefined' ? String(location.href || '') : '';
    const navigationTriggered = (preExecHref !== '' && postExecHref !== '' && postExecHref !== preExecHref);
    return JSON.stringify({{
      ok: true,
      origin: targetOrigin,
      navigationTriggered,
      result: result ?? null,
    }});
  }} catch (err) {{
    return JSON.stringify({{
      ok: false,
      origin: targetOrigin,
      aborted: Boolean(controller.signal.aborted),
      error: String(err && err.message ? err.message : err),
    }});
  }} finally {{
    clearTimeout(timer);
  }}
}})()"#
    ))
}

/// Internal TOCTOU-hardened `Runtime.evaluate` fallback builder used exclusively by
/// [`LoopbackCdpClient::execute_webmcp_tool`] and [`LoopbackCdpClient::execute_admitted_webmcp_tool`].
///
/// Canonically compares the full 8-field live in-page `target` (`origin`, `name`, `title`,
/// `description`, `annotations` including `autosubmit`, `inputSchema`, `outputSchema`, and
/// DOM-verified `sourceKind`, `RT-12`) against the live-verified [`ProjectedWebMcpTool`] in the
/// same single CDP round-trip prior to calling `document.modelContext.executeTool(...)`. Any 1-bit
/// drift aborts execution before side effects and returns `{ ok: false, rugPull: true, ... }`.
pub(super) fn build_chrome160_pinned_execute_tool_with_signal_js(
    tool: &ProjectedWebMcpTool,
    expected_from_origins: &[String],
    input_object: &Value,
    abort_timeout_ms: u64,
) -> Result<String, WebMcpGateError> {
    if tool.name.trim().is_empty() {
        return Err(WebMcpGateError::InvalidJson(
            "WebMCP tool_name cannot be empty".to_string(),
        ));
    }
    if !input_object.is_object() {
        return Err(WebMcpGateError::InvalidJson(
            "WebMCP executeTool input_object must be a JSON object".to_string(),
        ));
    }
    let annotations_val = serde_json::to_value(&tool.annotations)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let source_kind_val = serde_json::to_value(&tool.source_kind)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let expected_backend_node_id = match tool.source_kind {
        WebMcpToolSourceKind::DeclarativeForm {
            backend_node_id, ..
        } => serde_json::to_string(&backend_node_id)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?,
        WebMcpToolSourceKind::Imperative => "null".to_string(),
    };
    let pinned_snapshot = json!({
        "origin": tool.origin,
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "annotations": annotations_val,
        "inputSchema": tool.input_schema,
        "outputSchema": tool.output_schema,
        "sourceKind": source_kind_val,
    });
    let expected_canonical_bytes = crate::jcs::canonicalize_jcs(&pinned_snapshot)?;
    let expected_canonical_str = String::from_utf8(expected_canonical_bytes)
        .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;
    let encoded_expected_canonical = serde_json::to_string(&expected_canonical_str)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let encoded_name = serde_json::to_string(&tool.name)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let encoded_origin = serde_json::to_string(&tool.origin)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let encoded_origins = serde_json::to_string(expected_from_origins)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let encoded_input = serde_json::to_string(input_object)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let double_encoded_input = serde_json::to_string(&encoded_input)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

    Ok(format!(
        r#"(async () => {{
  if (!document.modelContext || typeof document.modelContext.getTools !== 'function' || typeof document.modelContext.executeTool !== 'function') {{
    return JSON.stringify({{ ok: false, error: 'document.modelContext unavailable' }});
  }}
  const getAttr = (el, attr) => Element.prototype.getAttribute.call(el, attr);
  const hasAttr = (el, attr) => Element.prototype.hasAttribute.call(el, attr);
  const qsaDoc = (sel) => typeof Document !== 'undefined' && typeof Document.prototype.querySelectorAll === 'function'
    ? Array.from(Document.prototype.querySelectorAll.call(document, sel))
    : (typeof document.querySelectorAll === 'function' ? Array.from(document.querySelectorAll(sel)) : []);
  const canonicalJson = (v) => {{
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map((item) => canonicalJson(item === undefined ? null : item)).join(',') + ']';
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return '{{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(v[k])).join(',') + '}}';
  }};
  const pageOrigin = String(location.origin || '');
  const fromOrigins = {encoded_origins};
  const tools = await document.modelContext.getTools({{ fromOrigins }});
  const list = Array.from(tools);
  const target = list.find((t) => t.name === {encoded_name} && String(t.origin || pageOrigin || '') === {encoded_origin});
  if (!target) {{
    return JSON.stringify({{ ok: false, error: 'tool not found for pinned origin in active document' }});
  }}
  const targetOrigin = String(target.origin || pageOrigin || '');
  let matchedForm = undefined;
  if (targetOrigin === pageOrigin) {{
    for (const form of qsaDoc('form[toolname][tooldescription]')) {{
      const fName = String(getAttr(form, 'toolname') || '').trim();
      const fDesc = String(getAttr(form, 'tooldescription') || '').trim();
      if (fName === {encoded_name} && fDesc) {{
        // RT2-21: Reject submitter `formaction` overrides or cross-origin `<form action>` rug-pulls.
        const formActionOverrides = typeof Element !== 'undefined' && typeof Element.prototype.querySelectorAll === 'function'
          ? Array.from(Element.prototype.querySelectorAll.call(form, '[formaction]'))
          : [];
        if (formActionOverrides.length > 0) {{
          return JSON.stringify({{
            ok: false,
            rugPull: true,
            origin: targetOrigin,
            error: 'declarative form contains disallowed submitter formaction override',
          }});
        }}
        const rawFormAction = String(getAttr(form, 'action') || '').trim();
        if (rawFormAction !== '') {{
          try {{
            const resolvedFormUrl = new URL(rawFormAction, pageOrigin);
            if (resolvedFormUrl.origin !== pageOrigin) {{
              return JSON.stringify({{
                ok: false,
                rugPull: true,
                origin: targetOrigin,
                error: 'declarative form action origin drifted from pinned page origin',
              }});
            }}
          }} catch (_) {{
            return JSON.stringify({{
              ok: false,
              rugPull: true,
              origin: targetOrigin,
              error: 'declarative form action URL is invalid',
            }});
          }}
        }}
        matchedForm = {{ autosubmit: Boolean(hasAttr(form, 'toolautosubmit')) }};
        break;
      }}
    }}
  }}
  // RT2-21: Clone descriptor properties once into null-prototype snapshots before canonical
  // digest verification so stateful JS getters cannot mutate values between check and execution.
  const clonePlain = (v, depth) => {{
    if (depth > 32 || v === null || typeof v !== 'object') return v;
    if (Array.isArray(v)) return v.map((item) => clonePlain(item, depth + 1));
    const out = Object.create(null);
    for (const k of Object.keys(v)) {{
      if (k !== '__proto__' && k !== 'constructor' && k !== 'prototype') {{
        out[k] = clonePlain(v[k], depth + 1);
      }}
    }}
    return out;
  }};
  const snapAnn = target.annotations && typeof target.annotations === 'object' ? target.annotations : Object.create(null);
  const rawAutosubmit = typeof snapAnn.autosubmit === 'boolean' ? snapAnn.autosubmit : undefined;
  const effectiveAutosubmit = matchedForm !== undefined ? matchedForm.autosubmit : rawAutosubmit;
  const liveAnnotations = Object.create(null);
  liveAnnotations.readOnlyHint = Boolean(snapAnn.readOnlyHint);
  liveAnnotations.untrustedContentHint = true;
  liveAnnotations.consequentialHint = Boolean(snapAnn.consequentialHint);
  liveAnnotations.debugging = Boolean(snapAnn.debugging);
  if (effectiveAutosubmit !== undefined) {{
    liveAnnotations.autosubmit = effectiveAutosubmit;
  }}
  const liveSourceKind = matchedForm !== undefined
    ? {{ kind: 'declarativeForm', autosubmit: matchedForm.autosubmit, backendNodeId: {expected_backend_node_id} }}
    : {{ kind: 'imperative' }};
  const liveSnapshot = Object.create(null);
  liveSnapshot.origin = targetOrigin;
  liveSnapshot.name = String(target.name ?? '');
  liveSnapshot.title = String(target.title ?? '');
  liveSnapshot.description = String(target.description ?? '');
  liveSnapshot.annotations = liveAnnotations;
  liveSnapshot.inputSchema = clonePlain(target.inputSchema ?? {{}}, 0);
  liveSnapshot.outputSchema = target.outputSchema == null ? null : clonePlain(target.outputSchema, 0);
  liveSnapshot.sourceKind = liveSourceKind;
  const liveCanonical = canonicalJson(liveSnapshot);
  if (liveCanonical !== {encoded_expected_canonical}) {{
    return JSON.stringify({{
      ok: false,
      rugPull: true,
      origin: targetOrigin,
      error: 'live WebMCP tool descriptor drifted from pinned schema before execution',
      liveSnapshot,
    }});
  }}
  const parsedInput = JSON.parse({double_encoded_input});
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new DOMException('WebMCP tool execution timed out', 'TimeoutError')),
    {abort_timeout_ms}
  );
  const preExecHref = typeof location !== 'undefined' ? String(location.href || '') : '';
  try {{
    const result = await document.modelContext.executeTool(target, parsedInput, {{ signal: controller.signal }});
    const postExecHref = typeof location !== 'undefined' ? String(location.href || '') : '';
    const navigationTriggered = (preExecHref !== '' && postExecHref !== '' && postExecHref !== preExecHref);
    return JSON.stringify({{
      ok: true,
      origin: targetOrigin,
      navigationTriggered,
      result: result ?? null,
    }});
  }} catch (err) {{
    return JSON.stringify({{
      ok: false,
      origin: targetOrigin,
      aborted: Boolean(controller.signal.aborted),
      error: String(err && err.message ? err.message : err),
    }});
  }} finally {{
    clearTimeout(timer);
  }}
}})()"#
    ))
}

