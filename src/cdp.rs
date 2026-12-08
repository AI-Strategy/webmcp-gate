//! Pure-Rust loopback-only RFC 6455 WebSocket CDP client, `/json/list` active-tab resolver,
//! experimental Chromium `WebMCP` CDP domain driver, and Chrome 149–162 `document.modelContext`
//! JavaScript projection & execution builders. Zero external async/TLS dependencies.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0`)
//! - **Browser-to-Page Target Resolution (`/json/list`):** `WebMcpGatePolicy::default()` points at
//!   `ws://127.0.0.1:9222/devtools/browser`, whereas `WebMCP.enable` and `Runtime.evaluate` only
//!   exist on Page targets (`/devtools/page/<id>`). [`resolve_active_page_cdp_endpoint`] queries
//!   loopback HTTP/1.1 `GET /json/list`, selects an allowlisted `type == "page"` tab (preferring
//!   `preferred_origin` when supplied), and re-validates `webSocketDebuggerUrl` through
//!   [`WebMcpGatePolicy::validate_cdp_endpoint`] so rogue JSON responses cannot redirect the client
//!   off loopback or onto forbidden standard host ports (`3000|5432|7474|7687|8080`).
//! - **Dual-Mode Native `WebMCP` CDP Domain + `Runtime.evaluate` Fallback:**
//!   [`LoopbackCdpClient::discover_webmcp_tools`] and [`LoopbackCdpClient::execute_webmcp_tool`]
//!   prefer Chromium's experimental `WebMCP` CDP domain (`WebMCP.enable`, `WebMCP.toolsAdded`,
//!   `WebMCP.invokeTool { frameId, toolId, input }`, `WebMCP.cancelInvocation`), which natively
//!   unifies imperative JS and declarative `<form toolname>` tools while binding execution to an
//!   opaque per-registration `toolId` (eliminating name-swap TOCTOU races). When connected to a
//!   Chrome build where `WebMCP` CDP is not enabled (`-32601` method-not-found), the client
//!   automatically falls back to `Runtime.evaluate` using [`build_chrome160_get_tools_with_origins_js`]
//!   (including DOM `<form[toolname][tooldescription]>` schema synthesis) and
//!   [`build_chrome160_execute_tool_with_signal_js`] (`AbortController` `{ signal }` + navigation
//!   `result === null` detection).
//! - **Cross-Origin Handshake & Per-Tool Origin Integrity:** Never passes `{}` to `getTools()` for
//!   cross-origin discovery (which W3C WebIDL treats as same-origin-only); instead passes explicit
//!   `{ fromOrigins: [...] }` and preserves `String(t.origin || location.origin || '')` so
//!   cross-origin iframe tools retain their true provider origin during policy validation.
//! - **RFC 6455 Framing Hardening:** [`LoopbackCdpClient::send_cdp_command`] derives a fresh
//!   non-constant 4-byte mask per outbound client frame via keyed BLAKE3, automatically answers
//!   inbound `0x9` `Ping` frames with masked `0xA` `Pong` frames echoing the payload, buffers
//!   asynchronous CDP event notifications, and surfaces structured `/result/exceptionDetails`.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::policy::{
    FORBIDDEN_STANDARD_PORTS, ProjectedWebMcpTool, ValidatedLoopbackCdpEndpoint, WebMcpGatePolicy,
    WebMcpToolAnnotations, WebMcpToolSourceKind,
};

const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_BUFFERED_CDP_EVENTS: usize = 1_024;

/// Target descriptor returned by Chromium's loopback `GET /json/list` HTTP endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpTargetInfo {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type", default)]
    pub target_type: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub web_socket_debugger_url: Option<String>,
}

/// Structured outcome of executing a WebMCP tool over loopback CDP (`WebMCP.invokeTool` or
/// `Runtime.evaluate` fallback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CdpToolExecutionResult {
    pub origin: String,
    pub navigation_triggered: bool,
    pub result: Value,
}

/// Derives the explicit `fromOrigins` secure-origin list from `policy` when
/// `policy.allow_cross_origin_iframes` is enabled (returning an empty `Vec` when disabled).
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
        if trimmed.starts_with("https://")
            || (policy.allow_loopback_http_testing && trimmed.starts_with("http://"))
        {
            origins.push(trimmed.to_ascii_lowercase());
        } else if policy.allow_loopback_http_testing
            && (trimmed.starts_with("127.0.0.1:") || trimmed.starts_with("[::1]:"))
        {
            let lower = trimmed.to_ascii_lowercase();
            origins.push(format!("http://{lower}"));
            origins.push(format!("https://{lower}"));
        } else {
            origins.push(format!("https://{}", trimmed.to_ascii_lowercase()));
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
      untrustedContentHint: Boolean(t.annotations?.untrustedContentHint),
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
///   and `<select>` `enum` + `anyOf` option schemas) when not already emitted by `getTools()`.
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
  const projected = [];
  const seenKeys = new Set();

  if (hasImperative) {{
    const tools = await document.modelContext.getTools({{ fromOrigins }});
    for (const t of Array.from(tools)) {{
      const toolOrigin = String(t.origin || pageOrigin || '');
      const toolName = String(t.name ?? '');
      const debugging = Boolean(t.annotations?.debugging);
      const autosubmit = typeof t.annotations?.autosubmit === 'boolean' ? t.annotations.autosubmit : undefined;
      const annotations = {{
        readOnlyHint: Boolean(t.annotations?.readOnlyHint),
        untrustedContentHint: Boolean(t.annotations?.untrustedContentHint),
        consequentialHint: Boolean(t.annotations?.consequentialHint),
        debugging,
      }};
      if (autosubmit !== undefined) {{
        annotations.autosubmit = autosubmit;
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
          sourceKind: autosubmit !== undefined ? {{ kind: 'declarativeForm', autosubmit }} : {{ kind: 'imperative' }},
        }});
      }}
    }}
  }}

  const extractLabelDescription = (ctrl, form) => {{
    let labelEl = (ctrl.labels && ctrl.labels.length > 0) ? ctrl.labels[0] : null;
    if (!labelEl && ctrl.id) {{
      for (const candidate of Array.from(form.querySelectorAll('label[for]'))) {{
        if (candidate.getAttribute('for') === ctrl.id) {{
          labelEl = candidate;
          break;
        }}
      }}
    }}
    if (!labelEl && typeof ctrl.closest === 'function') {{
      labelEl = ctrl.closest('label');
    }}
    if (!labelEl) {{
      return '';
    }}
    const clone = labelEl.cloneNode(true);
    for (const nested of Array.from(clone.querySelectorAll('input, select, textarea, button'))) {{
      nested.remove();
    }}
    return String(clone.textContent || '').replace(/\s+/g, ' ').trim();
  }};

  if (typeof document.querySelectorAll === 'function') {{
    const forms = Array.from(document.querySelectorAll('form[toolname][tooldescription]'));
    for (const form of forms) {{
      const toolName = String(form.getAttribute('toolname') || '').trim();
      const toolDesc = String(form.getAttribute('tooldescription') || '').trim();
      if (!toolName || !toolDesc) {{
        continue;
      }}
      const key = pageOrigin + '\u0000' + toolName;
      if (seenKeys.has(key)) {{
        continue;
      }}
      seenKeys.add(key);

      const autosubmit = form.hasAttribute('toolautosubmit');
      const properties = {{}};
      const required = [];
      const controls = Array.from(form.querySelectorAll('input[name], select[name], textarea[name]'));
      for (const ctrl of controls) {{
        if (ctrl.disabled) {{
          continue;
        }}
        const tag = String(ctrl.tagName || '').toUpperCase();
        const inputType = tag === 'INPUT' ? String(ctrl.type || 'text').toLowerCase() : '';
        if (tag === 'INPUT' && (inputType === 'submit' || inputType === 'button' || inputType === 'reset' || inputType === 'image')) {{
          continue;
        }}
        const paramName = String(ctrl.getAttribute('name') || '').trim();
        if (!paramName) {{
          continue;
        }}
        const explicitDesc = String(ctrl.getAttribute('toolparamdescription') || '').trim();
        const labelDesc = explicitDesc ? '' : extractLabelDescription(ctrl, form);
        const ariaDesc = (explicitDesc || labelDesc) ? '' : String(ctrl.getAttribute('aria-description') || '').trim();
        const finalDesc = explicitDesc || labelDesc || ariaDesc;

        let propSchema;
        if (tag === 'SELECT') {{
          const opts = Array.from(ctrl.querySelectorAll('option'));
          const enumValues = opts.map((o) => String(o.hasAttribute('value') ? o.getAttribute('value') : (o.textContent || '').trim()));
          const anyOf = opts.map((o) => ({{
            type: 'string',
            const: String(o.hasAttribute('value') ? o.getAttribute('value') : (o.textContent || '').trim()),
            title: String(o.textContent || '').replace(/\s+/g, ' ').trim(),
          }}));
          propSchema = {{ type: 'string', enum: enumValues, anyOf }};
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
        if ((ctrl.required || ctrl.hasAttribute('required')) && !required.includes(paramName)) {{
          required.push(paramName);
        }}
      }}

      const inputSchema = required.length > 0
        ? {{ type: 'object', properties, required }}
        : {{ type: 'object', properties }};

      projected.push({{
        name: toolName,
        title: String(form.getAttribute('title') || ''),
        description: toolDesc,
        inputSchema,
        outputSchema: null,
        annotations: {{
          readOnlyHint: false,
          untrustedContentHint: false,
          consequentialHint: false,
          debugging: false,
          autosubmit,
        }},
        origin: pageOrigin,
        sourceKind: {{ kind: 'declarativeForm', autosubmit }},
      }});
    }}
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
/// JS expression for a validated tool name and JSON object input.
pub fn build_chrome160_execute_tool_js(
    tool_name: &str,
    input_object: &Value,
) -> Result<String, WebMcpGateError> {
    let encoded_name = serde_json::to_string(tool_name)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let encoded_input = serde_json::to_string(input_object)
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
  const result = await document.modelContext.executeTool(target, {encoded_input});
  return JSON.stringify({{ ok: true, origin: String(target.origin || location.origin || ''), result }});
}})()"#
    ))
}

/// Builds the Chrome 160 `document.modelContext.executeTool(target, inputObject, { signal })` JS
/// expression with explicit `fromOrigins`, `AbortController` timeout enforcement, per-tool
/// `t.origin` preservation, and cross-document navigation (`result === null`) reporting.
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
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new DOMException('WebMCP tool execution timed out', 'TimeoutError')),
    {abort_timeout_ms}
  );
  try {{
    const result = await document.modelContext.executeTool(target, {encoded_input}, {{ signal: controller.signal }});
    const navigationTriggered = (result === null);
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

/// Internal TOCTOU-hardened `Runtime.evaluate` fallback builder used by
/// [`LoopbackCdpClient::execute_webmcp_tool`] whenever `tool.schema_jcs_blake3` is populated.
///
/// Canonically compares the live in-page `target` (`origin`, `name`, `title`, `description`,
/// `annotations`, `inputSchema`, `outputSchema`) against the pinned [`ProjectedWebMcpTool`] in the
/// same single CDP round-trip prior to calling `document.modelContext.executeTool(...)`. Any 1-bit
/// drift aborts execution before side effects and returns `{ ok: false, rugPull: true, ... }`.
fn build_chrome160_pinned_execute_tool_with_signal_js(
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
    let pinned_snapshot = json!({
        "origin": tool.origin,
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "annotations": {
            "readOnlyHint": tool.annotations.read_only_hint,
            "untrustedContentHint": tool.annotations.untrusted_content_hint,
            "consequentialHint": tool.annotations.consequential_hint,
            "debugging": tool.annotations.debugging,
        },
        "inputSchema": tool.input_schema,
        "outputSchema": tool.output_schema,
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

    Ok(format!(
        r#"(async () => {{
  if (!document.modelContext || typeof document.modelContext.getTools !== 'function' || typeof document.modelContext.executeTool !== 'function') {{
    return JSON.stringify({{ ok: false, error: 'document.modelContext unavailable' }});
  }}
  const canonicalJson = (v) => {{
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map((item) => canonicalJson(item === undefined ? null : item)).join(',') + ']';
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return '{{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(v[k])).join(',') + '}}';
  }};
  const fromOrigins = {encoded_origins};
  const tools = await document.modelContext.getTools({{ fromOrigins }});
  const list = Array.from(tools);
  const target = list.find((t) => t.name === {encoded_name} && String(t.origin || location.origin || '') === {encoded_origin})
    || list.find((t) => t.name === {encoded_name});
  if (!target) {{
    return JSON.stringify({{ ok: false, error: 'tool not found in active document or allowed fromOrigins' }});
  }}
  const targetOrigin = String(target.origin || location.origin || '');
  const liveSnapshot = {{
    origin: targetOrigin,
    name: String(target.name ?? ''),
    title: String(target.title ?? ''),
    description: String(target.description ?? ''),
    annotations: {{
      readOnlyHint: Boolean(target.annotations?.readOnlyHint),
      untrustedContentHint: Boolean(target.annotations?.untrustedContentHint),
      consequentialHint: Boolean(target.annotations?.consequentialHint),
      debugging: Boolean(target.annotations?.debugging),
    }},
    inputSchema: target.inputSchema ?? {{}},
    outputSchema: target.outputSchema ?? null,
  }};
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
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new DOMException('WebMCP tool execution timed out', 'TimeoutError')),
    {abort_timeout_ms}
  );
  try {{
    const result = await document.modelContext.executeTool(target, {encoded_input}, {{ signal: controller.signal }});
    const navigationTriggered = (result === null);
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

/// Encodes a masked client-to-server RFC 6455 frame with `FIN = 1` and the given `opcode`.
#[must_use]
pub fn encode_client_ws_frame(opcode: u8, payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    let len = payload.len();
    let mut frame = Vec::with_capacity(len + 14);
    frame.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask_key);
    for (idx, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask_key[idx % 4]);
    }
    frame
}

/// Encodes a masked client-to-server RFC 6455 text frame (FIN=1, opcode=0x1).
#[must_use]
pub fn encode_client_ws_text_frame(payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    encode_client_ws_frame(0x1, payload, mask_key)
}

/// Encodes a masked client-to-server RFC 6455 `Pong` control frame (FIN=1, opcode=0xA).
#[must_use]
pub fn encode_client_ws_pong_frame(payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    let bounded = if payload.len() > 125 {
        &payload[..125]
    } else {
        payload
    };
    encode_client_ws_frame(0xA, bounded, mask_key)
}

/// Reads one server-to-client RFC 6455 frame payload.
pub fn read_server_ws_frame<R: Read>(reader: &mut R) -> Result<(u8, Vec<u8>), WebMcpGateError> {
    let mut header = [0u8; 2];
    reader
        .read_exact(&mut header)
        .map_err(|e| WebMcpGateError::CdpTransport(format!("failed reading WS header: {e}")))?;
    let opcode = header[0] & 0x0f;
    let masked = (header[1] & 0x80) != 0;
    let len_code = header[1] & 0x7f;

    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            reader
                .read_exact(&mut ext)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            reader
                .read_exact(&mut ext)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            usize::try_from(u64::from_be_bytes(ext)).map_err(|_| {
                WebMcpGateError::CdpTransport("frame length overflows usize".to_string())
            })?
        }
        _ => unreachable!(),
    };

    if payload_len > MAX_WS_FRAME_BYTES {
        return Err(WebMcpGateError::CdpTransport(
            "CDP frame exceeds 16 MiB safety cap".to_string(),
        ));
    }

    let mask_key = if masked {
        let mut k = [0u8; 4];
        reader
            .read_exact(&mut k)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        Some(k)
    } else {
        None
    };

    let mut payload = vec![0u8; payload_len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

    if let Some(k) = mask_key {
        for (idx, b) in payload.iter_mut().enumerate() {
            *b ^= k[idx % 4];
        }
    }

    Ok((opcode, payload))
}

fn format_loopback_socket_addr(
    endpoint: &ValidatedLoopbackCdpEndpoint,
) -> Result<String, WebMcpGateError> {
    if endpoint.port == 0 {
        return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
            endpoint: format!("{}:{}", endpoint.host, endpoint.port),
            reason: "TCP port 0 is invalid".to_string(),
        });
    }
    if FORBIDDEN_STANDARD_PORTS.contains(&endpoint.port) {
        return Err(WebMcpGateError::ForbiddenStandardPort {
            endpoint: format!("ws://{}:{}{}", endpoint.host, endpoint.port, endpoint.path),
            port: endpoint.port,
        });
    }
    match endpoint.host.as_str() {
        "127.0.0.1" => Ok(format!("127.0.0.1:{}", endpoint.port)),
        "::1" | "[::1]" => Ok(format!("[::1]:{}", endpoint.port)),
        other => Err(WebMcpGateError::NonLoopbackCdpEndpoint {
            endpoint: other.to_string(),
            reason: "only loopback '127.0.0.1' or '::1' is permitted".to_string(),
        }),
    }
}

fn read_chunked_http_body<R: Read>(reader: &mut R) -> Result<Vec<u8>, WebMcpGateError> {
    let mut body = Vec::new();
    loop {
        let mut line = Vec::with_capacity(32);
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            reader.read_exact(&mut byte).map_err(|e| {
                WebMcpGateError::CdpTransport(format!("failed reading HTTP chunk header: {e}"))
            })?;
            line.push(byte[0]);
            if line.len() > 256 {
                return Err(WebMcpGateError::CdpTransport(
                    "HTTP chunk header exceeded 256 bytes".to_string(),
                ));
            }
        }
        let line_str = String::from_utf8_lossy(&line);
        let hex_len = line_str.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16).map_err(|_| {
            WebMcpGateError::CdpTransport(format!("invalid HTTP chunk size '{hex_len}'"))
        })?;
        if chunk_len == 0 {
            let mut trailer = [0u8; 2];
            let _ = reader.read_exact(&mut trailer);
            break;
        }
        if body.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(WebMcpGateError::CdpTransport(
                "CDP /json/list response exceeded 4 MiB safety cap".to_string(),
            ));
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader.read_exact(&mut body[start..]).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("failed reading HTTP chunk payload: {e}"))
        })?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("failed reading HTTP chunk CRLF: {e}"))
        })?;
    }
    Ok(body)
}

/// Issues a raw loopback HTTP/1.1 `GET /json/list` request over `std::net::TcpStream` and returns
/// all active `type == "page"` targets.
pub fn discover_loopback_page_targets(
    endpoint: &ValidatedLoopbackCdpEndpoint,
    timeout: Duration,
) -> Result<Vec<CdpTargetInfo>, WebMcpGateError> {
    let addr = format_loopback_socket_addr(endpoint)?;
    let mut stream = TcpStream::connect(&addr).map_err(|e| {
        WebMcpGateError::CdpTransport(format!(
            "failed to connect to loopback CDP HTTP {addr}: {e}"
        ))
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET /json/list HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        WebMcpGateError::CdpTransport(format!("CDP /json/list HTTP write failed: {e}"))
    })?;

    let mut header_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !header_buf.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("CDP /json/list header read failed: {e}"))
        })?;
        header_buf.push(byte[0]);
        if header_buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(WebMcpGateError::CdpTransport(
                "CDP /json/list HTTP headers exceeded 16 KiB".to_string(),
            ));
        }
    }

    let header_text = String::from_utf8_lossy(&header_buf);
    let status_line = header_text.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        return Err(WebMcpGateError::CdpTransport(format!(
            "CDP /json/list returned non-200 status: {status_line}"
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in header_text.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            if name_lower == "content-length" {
                let parsed: usize = val_trimmed.parse().map_err(|_| {
                    WebMcpGateError::CdpTransport(format!(
                        "invalid Content-Length '{val_trimmed}' in /json/list"
                    ))
                })?;
                if parsed > MAX_HTTP_BODY_BYTES {
                    return Err(WebMcpGateError::CdpTransport(
                        "CDP /json/list Content-Length exceeds 4 MiB safety cap".to_string(),
                    ));
                }
                content_length = Some(parsed);
            } else if name_lower == "transfer-encoding"
                && val_trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if let Some(exact_len) = content_length {
        let mut buf = vec![0u8; exact_len];
        stream.read_exact(&mut buf).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("CDP /json/list body read failed: {e}"))
        })?;
        buf
    } else if is_chunked {
        read_chunked_http_body(&mut stream)?
    } else {
        let mut buf = Vec::new();
        stream
            .take((MAX_HTTP_BODY_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| {
                WebMcpGateError::CdpTransport(format!("CDP /json/list EOF body read failed: {e}"))
            })?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err(WebMcpGateError::CdpTransport(
                "CDP /json/list response exceeded 4 MiB safety cap".to_string(),
            ));
        }
        buf
    };

    let targets: Vec<CdpTargetInfo> = serde_json::from_slice(&body)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid /json/list payload: {e}")))?;

    Ok(targets
        .into_iter()
        .filter(|t| t.target_type == "page")
        .collect())
}

fn extract_normalized_origin(url_or_origin: &str) -> Option<String> {
    let trimmed = url_or_origin.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        let r = trimmed.strip_prefix("http://")?;
        ("http", r)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let normalized_auth = match scheme {
        "https" => authority
            .strip_suffix(":443")
            .unwrap_or(authority)
            .to_ascii_lowercase(),
        "http" => authority
            .strip_suffix(":80")
            .unwrap_or(authority)
            .to_ascii_lowercase(),
        _ => authority.to_ascii_lowercase(),
    };
    Some(format!("{scheme}://{normalized_auth}"))
}

/// Resolves `policy.cdp_endpoint_url` to a concrete `/devtools/page/<id>` loopback WebSocket
/// endpoint.
///
/// - If `policy.cdp_endpoint_url` already targets `/devtools/page/<id>`, returns it directly after
///   loopback/port validation.
/// - Otherwise (e.g. `/devtools/browser` or `/devtools/browser/<uuid>`), queries loopback
///   `GET /json/list`, prefers a `type == "page"` tab matching `preferred_origin` (or else the
///   first tab passing `policy.validate_origin`), and re-validates the discovered
///   `webSocketDebuggerUrl` through [`WebMcpGatePolicy::validate_cdp_endpoint`].
pub fn resolve_active_page_cdp_endpoint(
    policy: &WebMcpGatePolicy,
    preferred_origin: Option<&str>,
    timeout: Duration,
) -> Result<ValidatedLoopbackCdpEndpoint, WebMcpGateError> {
    let base_ep = policy.validate_cdp_endpoint()?;
    if base_ep.path.starts_with("/devtools/page/") && base_ep.path.len() > "/devtools/page/".len() {
        return Ok(base_ep);
    }

    let preferred_norm = if let Some(pref) = preferred_origin {
        policy.validate_origin(pref)?;
        let Some(norm) = extract_normalized_origin(pref) else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: pref.to_string(),
                reason: "preferred_origin is not a valid HTTP(S) origin".to_string(),
            });
        };
        Some(norm)
    } else {
        None
    };

    let page_targets = discover_loopback_page_targets(&base_ep, timeout)?;
    if page_targets.is_empty() {
        return Err(WebMcpGateError::CdpTransport(
            "no active 'page' targets found on loopback CDP /json/list".to_string(),
        ));
    }

    let mut fallback_allowlisted_ws: Option<String> = None;
    let mut preferred_ws: Option<String> = None;

    for target in &page_targets {
        let Some(ws_raw) = target.web_socket_debugger_url.as_deref() else {
            continue;
        };
        let ws_trimmed = ws_raw.trim();
        if ws_trimmed.is_empty() {
            continue;
        }
        let Some(target_origin) = extract_normalized_origin(&target.url) else {
            continue;
        };
        if policy.validate_origin(&target_origin).is_err() {
            continue;
        }
        if let Some(ref pref) = preferred_norm
            && &target_origin == pref
        {
            preferred_ws = Some(ws_trimmed.to_string());
            break;
        }
        if fallback_allowlisted_ws.is_none() {
            fallback_allowlisted_ws = Some(ws_trimmed.to_string());
        }
    }

    let chosen_ws = match preferred_ws.or(fallback_allowlisted_ws) {
        Some(ws) => ws,
        None => {
            let first_seen = page_targets
                .first()
                .map(|t| t.url.clone())
                .unwrap_or_default();
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: first_seen,
                reason: "no active CDP page target matches policy.allowed_https_domains"
                    .to_string(),
            });
        }
    };

    let mut recheck = policy.clone();
    recheck.cdp_endpoint_url = chosen_ws.clone();
    let validated_page = recheck.validate_cdp_endpoint()?;
    if !validated_page.path.starts_with("/devtools/page/")
        || validated_page.path.len() <= "/devtools/page/".len()
    {
        return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
            endpoint: chosen_ws,
            reason: "discovered webSocketDebuggerUrl must point to '/devtools/page/<id>'"
                .to_string(),
        });
    }

    Ok(validated_page)
}

fn is_cdp_method_not_found(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("-32601")
        || lower.contains("wasn't found")
        || lower.contains("method not found")
        || lower.contains("unknown method")
        || lower.contains("domain 'webmcp'")
}

fn format_cdp_exception_details(exc: &Value) -> String {
    let text = exc
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("uncaught JavaScript exception");
    let detail = exc
        .pointer("/exception/description")
        .and_then(Value::as_str)
        .or_else(|| exc.pointer("/exception/value").and_then(Value::as_str))
        .unwrap_or("");
    let line = exc.get("lineNumber").and_then(Value::as_u64);
    let col = exc.get("columnNumber").and_then(Value::as_u64);
    match (detail.is_empty(), line, col) {
        (false, Some(l), Some(c)) => format!("{text}: {detail} (line {l}, col {c})"),
        (false, _, _) => format!("{text}: {detail}"),
        (true, Some(l), Some(c)) => format!("{text} (line {l}, col {c})"),
        (true, _, _) => text.to_string(),
    }
}

fn collect_frame_tree_origins(node: &Value, map: &mut BTreeMap<String, String>) -> Option<String> {
    let mut root_origin = None;
    if let Some(frame) = node.get("frame") {
        let id = frame.get("id").and_then(Value::as_str).unwrap_or("");
        let sec_origin = frame
            .get("securityOrigin")
            .and_then(Value::as_str)
            .and_then(extract_normalized_origin)
            .or_else(|| {
                frame
                    .get("url")
                    .and_then(Value::as_str)
                    .and_then(extract_normalized_origin)
            });
        if let Some(origin) = sec_origin {
            if !id.is_empty() {
                map.insert(id.to_string(), origin.clone());
            }
            root_origin = Some(origin);
        }
    }
    if let Some(children) = node.get("childFrames").and_then(Value::as_array) {
        for child in children {
            let _ = collect_frame_tree_origins(child, map);
        }
    }
    root_origin
}

fn normalize_cdp_webmcp_tool(
    raw: &Value,
    default_origin: &str,
    frame_origins: &BTreeMap<String, String>,
) -> Option<ProjectedWebMcpTool> {
    let name = raw.get("name").and_then(Value::as_str)?.to_string();
    let title = raw
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let description = raw
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let input_schema = raw
        .get("inputSchema")
        .cloned()
        .filter(|v| !v.is_null())
        .unwrap_or_else(|| json!({}));
    let output_schema = raw.get("outputSchema").cloned().filter(|v| !v.is_null());
    let tool_id = raw
        .get("toolId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let frame_id = raw
        .get("frameId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let backend_node_id = raw.get("backendNodeId").and_then(Value::as_u64);

    let origin = raw
        .get("origin")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            frame_id
                .as_ref()
                .and_then(|fid| frame_origins.get(fid))
                .cloned()
        })
        .unwrap_or_else(|| default_origin.to_string());

    let ann_obj = raw.get("annotations");
    let read_only_hint = ann_obj
        .and_then(|a| a.get("readOnly").or_else(|| a.get("readOnlyHint")))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let untrusted_content_hint = ann_obj
        .and_then(|a| {
            a.get("untrustedContent")
                .or_else(|| a.get("untrustedContentHint"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let consequential_hint = ann_obj
        .and_then(|a| {
            a.get("consequential")
                .or_else(|| a.get("consequentialHint"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let debugging = ann_obj
        .and_then(|a| a.get("debugging"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let autosubmit = ann_obj
        .and_then(|a| a.get("autosubmit"))
        .and_then(Value::as_bool);

    let source_kind = if backend_node_id.is_some() || autosubmit.is_some() {
        WebMcpToolSourceKind::DeclarativeForm {
            autosubmit: autosubmit.unwrap_or(false),
            backend_node_id,
        }
    } else {
        WebMcpToolSourceKind::Imperative
    };

    Some(ProjectedWebMcpTool {
        name,
        title,
        description,
        input_schema,
        output_schema,
        annotations: WebMcpToolAnnotations {
            read_only_hint,
            untrusted_content_hint,
            consequential_hint,
            debugging,
            autosubmit,
        },
        origin,
        tool_id,
        frame_id,
        source_kind,
        schema_jcs_blake3: String::new(),
    })
}

/// Minimal loopback-only Chrome DevTools Protocol client supporting native `WebMCP` CDP commands,
/// `Runtime.evaluate` fallback, `Ping`/`Pong` keep-alive, and per-frame mask rotation.
pub struct LoopbackCdpClient {
    stream: TcpStream,
    timeout: Duration,
    next_id: u64,
    frame_nonce: u64,
    mask_seed: u64,
    pending_events: VecDeque<Value>,
}

impl LoopbackCdpClient {
    /// Connects to a validated loopback CDP WebSocket endpoint (`127.0.0.1` or `[::1]`).
    pub fn connect(
        endpoint: &ValidatedLoopbackCdpEndpoint,
        timeout: Duration,
    ) -> Result<Self, WebMcpGateError> {
        let addr = format_loopback_socket_addr(endpoint)?;
        let mut stream = TcpStream::connect(&addr).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("failed to connect to loopback CDP {addr}: {e}"))
        })?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let seed_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        let local_port = stream
            .local_addr()
            .map(|a| u64::from(a.port()))
            .unwrap_or(0);
        let mask_seed = seed_nanos ^ (local_port.rotate_left(17)) ^ u64::from(endpoint.port);

        let ws_key_digest = blake3::hash(&mask_seed.to_le_bytes());
        let ws_key = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &ws_key_digest.as_bytes()[..16],
        );

        let upgrade_req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            endpoint.path, addr, ws_key
        );
        stream.write_all(upgrade_req.as_bytes()).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("WS handshake write failed: {e}"))
        })?;

        let mut resp_buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while !resp_buf.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).map_err(|e| {
                WebMcpGateError::CdpTransport(format!("WS handshake read failed: {e}"))
            })?;
            resp_buf.push(byte[0]);
            if resp_buf.len() > 8_192 {
                return Err(WebMcpGateError::CdpTransport(
                    "WS handshake response exceeded 8 KiB".to_string(),
                ));
            }
        }
        let header_text = String::from_utf8_lossy(&resp_buf);
        if !header_text.starts_with("HTTP/1.1 101") {
            return Err(WebMcpGateError::CdpTransport(format!(
                "CDP WebSocket upgrade rejected: {}",
                header_text.lines().next().unwrap_or("")
            )));
        }

        Ok(Self {
            stream,
            timeout,
            next_id: 1,
            frame_nonce: 0,
            mask_seed,
            pending_events: VecDeque::new(),
        })
    }

    fn next_frame_mask(&mut self) -> [u8; 4] {
        self.frame_nonce = self.frame_nonce.wrapping_add(1);
        let mut hasher = blake3::Hasher::new_derive_key("webmcp-gate.ws-frame-mask.v2");
        hasher.update(&self.mask_seed.to_le_bytes());
        hasher.update(&self.next_id.to_le_bytes());
        hasher.update(&self.frame_nonce.to_le_bytes());
        let out = hasher.finalize();
        let bytes = out.as_bytes();
        let mut mask = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if mask == [0, 0, 0, 0] {
            mask = [0xa5, 0x5a, 0xc3, 0x3c];
        }
        mask
    }

    fn push_pending_event(&mut self, event: Value) {
        if self.pending_events.len() >= MAX_BUFFERED_CDP_EVENTS {
            let _ = self.pending_events.pop_front();
        }
        self.pending_events.push_back(event);
    }

    fn handle_ping_frame(&mut self, ping_payload: &[u8]) -> Result<(), WebMcpGateError> {
        let pong_mask = self.next_frame_mask();
        let pong = encode_client_ws_pong_frame(ping_payload, pong_mask);
        self.stream
            .write_all(&pong)
            .map_err(|e| WebMcpGateError::CdpTransport(format!("failed writing WS Pong: {e}")))
    }

    /// Sends an arbitrary CDP command (`method`, `params`), rotates per-frame client mask bytes,
    /// responds to `0x9` `Ping` frames with masked `0xA` `Pong` frames, buffers asynchronous CDP
    /// events, and reports structured CDP errors and `/result/exceptionDetails`.
    pub fn send_cdp_command(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<Value, WebMcpGateError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        let req_bytes =
            serde_json::to_vec(&req).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let mask = self.next_frame_mask();
        let frame = encode_client_ws_text_frame(&req_bytes, mask);
        self.stream
            .write_all(&frame)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

        loop {
            let (opcode, payload) = read_server_ws_frame(&mut self.stream)?;
            match opcode {
                0x8 => {
                    return Err(WebMcpGateError::CdpTransport(
                        "CDP WebSocket closed by peer".to_string(),
                    ));
                }
                0x9 => {
                    self.handle_ping_frame(&payload)?;
                    continue;
                }
                0xA => continue,
                0x1 => {}
                _ => continue,
            }

            let msg: Value = serde_json::from_slice(&payload)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

            if msg.get("id").and_then(Value::as_u64) != Some(id) {
                if msg.get("id").is_none() && msg.get("method").is_some() {
                    self.push_pending_event(msg);
                }
                continue;
            }

            if let Some(err) = msg.get("error") {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "CDP {method} error: {err}"
                )));
            }
            if let Some(exc) = msg.pointer("/result/exceptionDetails") {
                let summary = format_cdp_exception_details(exc);
                return Err(WebMcpGateError::CdpTransport(format!(
                    "CDP {method} exception: {summary}"
                )));
            }

            return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// Executes `Runtime.evaluate` with `awaitPromise: true, returnByValue: true` and parses the
    /// returned JSON string payload.
    pub fn evaluate_async_json(&mut self, expression: &str) -> Result<Value, WebMcpGateError> {
        let res = self.send_cdp_command(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "awaitPromise": true,
                "returnByValue": true,
            }),
        )?;
        let raw_str = res
            .pointer("/result/value")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::CdpTransport(
                    "CDP Runtime.evaluate did not return a JSON string value".to_string(),
                )
            })?;
        serde_json::from_str(raw_str).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
    }

    fn drain_incoming_events_briefly(&mut self, window: Duration) -> Result<(), WebMcpGateError> {
        let _ = self.stream.set_read_timeout(Some(window));
        let deadline = Instant::now() + window;
        let mut outcome = Ok(());

        while Instant::now() < deadline {
            let mut header = [0u8; 2];
            match self.stream.read_exact(&mut header) {
                Ok(()) => {
                    if let Err(e) = self.finish_reading_prefixed_frame(header) {
                        outcome = Err(e);
                        break;
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    break;
                }
                Err(err) => {
                    outcome = Err(WebMcpGateError::CdpTransport(format!(
                        "failed reading CDP event stream: {err}"
                    )));
                    break;
                }
            }
        }

        let _ = self.stream.set_read_timeout(Some(self.timeout));
        outcome
    }

    fn finish_reading_prefixed_frame(&mut self, header: [u8; 2]) -> Result<(), WebMcpGateError> {
        let _ = self.stream.set_read_timeout(Some(self.timeout));
        let mut chained = std::io::Cursor::new(header).chain(&mut self.stream);
        let (opcode, payload) = read_server_ws_frame(&mut chained)?;
        match opcode {
            0x9 => self.handle_ping_frame(&payload)?,
            0x8 => {
                return Err(WebMcpGateError::CdpTransport(
                    "CDP WebSocket closed by peer".to_string(),
                ));
            }
            0x1 => {
                let msg: Value = serde_json::from_slice(&payload)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                if msg.get("id").is_none() && msg.get("method").is_some() {
                    self.push_pending_event(msg);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn resolve_frame_origins(&mut self) -> (String, BTreeMap<String, String>) {
        let mut frame_origins = BTreeMap::new();
        if let Ok(res) = self.send_cdp_command("Page.getFrameTree", json!({}))
            && let Some(tree) = res.get("frameTree")
            && let Some(root_origin) = collect_frame_tree_origins(tree, &mut frame_origins)
        {
            return (root_origin, frame_origins);
        }

        if let Ok(val) =
            self.evaluate_async_json("JSON.stringify({ origin: String(location.origin || '') })")
            && let Some(orig) = val.get("origin").and_then(Value::as_str)
            && !orig.is_empty()
        {
            return (orig.to_string(), frame_origins);
        }

        (String::new(), frame_origins)
    }

    /// Discovers WebMCP tools on the connected Page target:
    /// 1. Tries experimental `WebMCP.enable`, collecting `WebMCP.toolsAdded` events, normalizing
    ///    CDP `{ toolId, name, description, inputSchema, outputSchema, frameId, backendNodeId,
    ///    annotations: { readOnly, untrustedContent, consequential, debugging, autosubmit } }` into
    ///    [`ProjectedWebMcpTool`] with [`WebMcpToolSourceKind`] and computed `schema_jcs_blake3`.
    /// 2. Automatically falls back to `Runtime.evaluate` with
    ///    [`build_chrome160_get_tools_with_origins_js`] when `WebMCP.enable` returns a CDP
    ///    method-not-found error.
    pub fn discover_webmcp_tools(
        &mut self,
        policy: &WebMcpGatePolicy,
    ) -> Result<(String, Vec<ProjectedWebMcpTool>), WebMcpGateError> {
        match self.send_cdp_command("WebMCP.enable", json!({})) {
            Ok(_) => {
                let has_buffered = self.pending_events.iter().any(|ev| {
                    ev.get("method").and_then(Value::as_str) == Some("WebMCP.toolsAdded")
                });
                let drain_window = if has_buffered {
                    Duration::from_millis(25)
                } else {
                    Duration::from_millis(120)
                };
                self.drain_incoming_events_briefly(drain_window)?;

                let mut raw_tool_entries = Vec::new();
                let mut retained_events = VecDeque::new();
                while let Some(ev) = self.pending_events.pop_front() {
                    if ev.get("method").and_then(Value::as_str) == Some("WebMCP.toolsAdded") {
                        if let Some(arr) = ev.pointer("/params/tools").and_then(Value::as_array) {
                            raw_tool_entries.extend(arr.iter().cloned());
                        }
                    } else {
                        retained_events.push_back(ev);
                    }
                }
                self.pending_events = retained_events;

                let all_have_inline_origin = !raw_tool_entries.is_empty()
                    && raw_tool_entries.iter().all(|t| {
                        t.get("origin")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.is_empty())
                    });

                let (mut page_origin, frame_origins) = if all_have_inline_origin {
                    let first = raw_tool_entries
                        .first()
                        .and_then(|t| t.get("origin"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    (first, BTreeMap::new())
                } else {
                    self.resolve_frame_origins()
                };

                let mut tools = Vec::with_capacity(raw_tool_entries.len());
                for raw in &raw_tool_entries {
                    let Some(projected) =
                        normalize_cdp_webmcp_tool(raw, &page_origin, &frame_origins)
                    else {
                        continue;
                    };
                    if page_origin.is_empty() && !projected.origin.is_empty() {
                        page_origin.clone_from(&projected.origin);
                    }
                    if !policy.allow_cross_origin_iframes
                        && !page_origin.is_empty()
                        && !projected.origin.is_empty()
                        && projected.origin != page_origin
                    {
                        continue;
                    }
                    if !policy.should_admit_discovered_tool(&projected) {
                        continue;
                    }
                    tools.push(projected.with_computed_schema_digest()?);
                }

                Ok((page_origin, tools))
            }
            Err(WebMcpGateError::CdpTransport(msg)) if is_cdp_method_not_found(&msg) => {
                let allowed_origins = policy_allowed_from_origins(policy);
                let expr = build_chrome160_get_tools_with_origins_js(
                    &allowed_origins,
                    policy.include_debugging_tools,
                );
                let val = self.evaluate_async_json(&expr)?;
                let page_origin = val
                    .get("origin")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let tools_val = val
                    .get("tools")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new()));
                let parsed: Vec<ProjectedWebMcpTool> = serde_json::from_value(tools_val)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

                let mut tools = Vec::with_capacity(parsed.len());
                for tool in parsed {
                    if !policy.should_admit_discovered_tool(&tool) {
                        continue;
                    }
                    tools.push(tool.with_computed_schema_digest()?);
                }
                Ok((page_origin, tools))
            }
            Err(other) => Err(other),
        }
    }

    fn wait_for_tool_responded_event(
        &mut self,
        invocation_id: &str,
        origin: &str,
        abort_timeout_ms: u64,
    ) -> Result<CdpToolExecutionResult, WebMcpGateError> {
        let timeout_dur = Duration::from_millis(abort_timeout_ms.max(1));
        let deadline = Instant::now() + timeout_dur;

        loop {
            if let Some(pos) = self.pending_events.iter().position(|ev| {
                ev.get("method").and_then(Value::as_str) == Some("WebMCP.toolResponded")
                    && ev.pointer("/params/invocationId").and_then(Value::as_str)
                        == Some(invocation_id)
            }) && let Some(ev) = self.pending_events.remove(pos)
            {
                let params = ev.get("params").cloned().unwrap_or(Value::Null);
                return Self::parse_cdp_tool_responded(&params, origin);
            }

            let now = Instant::now();
            if now >= deadline {
                let _ = self.send_cdp_command(
                    "WebMCP.cancelInvocation",
                    json!({ "invocationId": invocation_id }),
                );
                return Err(WebMcpGateError::CdpTransport(format!(
                    "WebMCP.invokeTool timed out after {abort_timeout_ms}ms (invocation '{invocation_id}' canceled)"
                )));
            }

            let remaining = deadline.saturating_duration_since(now);
            let _ = self.stream.set_read_timeout(Some(remaining));
            let frame_res = read_server_ws_frame(&mut self.stream);
            let _ = self.stream.set_read_timeout(Some(self.timeout));

            match frame_res {
                Ok((0x9, payload)) => {
                    self.handle_ping_frame(&payload)?;
                }
                Ok((0x8, _)) => {
                    return Err(WebMcpGateError::CdpTransport(
                        "CDP WebSocket closed by peer during WebMCP.invokeTool".to_string(),
                    ));
                }
                Ok((0x1, payload)) => {
                    let msg: Value = serde_json::from_slice(&payload)
                        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                    if msg.get("id").is_none() && msg.get("method").is_some() {
                        self.push_pending_event(msg);
                    }
                }
                Ok(_) => {}
                Err(WebMcpGateError::CdpTransport(ref msg))
                    if msg.to_ascii_lowercase().contains("timed out")
                        || msg.to_ascii_lowercase().contains("would block")
                        || msg.contains("10060") =>
                {
                    let _ = self.send_cdp_command(
                        "WebMCP.cancelInvocation",
                        json!({ "invocationId": invocation_id }),
                    );
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "WebMCP.invokeTool timed out after {abort_timeout_ms}ms (invocation '{invocation_id}' canceled)"
                    )));
                }
                Err(other) => return Err(other),
            }
        }
    }

    fn parse_cdp_tool_responded(
        params: &Value,
        origin: &str,
    ) -> Result<CdpToolExecutionResult, WebMcpGateError> {
        let status = params
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("Completed");
        match status {
            "Completed" => {
                let raw_out = params.get("output");
                let (navigation_triggered, result) = match raw_out {
                    None | Some(Value::Null) => (true, Value::Null),
                    Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
                        Ok(parsed) => (parsed.is_null(), parsed),
                        Err(_) => (false, Value::String(s.clone())),
                    },
                    Some(other) => (false, other.clone()),
                };
                Ok(CdpToolExecutionResult {
                    origin: origin.to_string(),
                    navigation_triggered,
                    result,
                })
            }
            "Canceled" => Err(WebMcpGateError::CdpTransport(
                "WebMCP tool invocation was canceled".to_string(),
            )),
            _ => {
                let err_text = params
                    .get("errorText")
                    .and_then(Value::as_str)
                    .unwrap_or("WebMCP tool execution failed");
                Err(WebMcpGateError::CdpTransport(format!(
                    "WebMCP.invokeTool error ({status}): {err_text}"
                )))
            }
        }
    }

    /// Executes a [`ProjectedWebMcpTool`] over loopback CDP:
    /// - Validates `tool.origin` against `policy` and verifies `tool.schema_jcs_blake3` integrity
    ///   (when populated).
    /// - Prefers native `WebMCP.invokeTool { frameId, toolId, input }` when `tool.frame_id` and
    ///   `tool.tool_id` are both present (sending `WebMCP.cancelInvocation` on timeout).
    /// - Falls back to `Runtime.evaluate` with [`build_chrome160_execute_tool_with_signal_js`]
    ///   wiring an `AbortController` `{ signal }` and reporting `navigation_triggered` when
    ///   `executeTool` resolves to `null`.
    pub fn execute_webmcp_tool(
        &mut self,
        tool: &ProjectedWebMcpTool,
        input_object: &Value,
        policy: &WebMcpGatePolicy,
        abort_timeout_ms: u64,
    ) -> Result<CdpToolExecutionResult, WebMcpGateError> {
        policy.validate_origin(&tool.origin)?;
        if !input_object.is_object() {
            return Err(WebMcpGateError::InvalidJson(
                "WebMCP tool input must be a JSON object".to_string(),
            ));
        }
        if !tool.schema_jcs_blake3.is_empty() {
            let actual = tool.compute_schema_jcs_blake3()?;
            if actual != tool.schema_jcs_blake3 {
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: tool.origin.clone(),
                    tool_name: tool.name.clone(),
                    expected_digest: tool.schema_jcs_blake3.clone(),
                    actual_digest: actual,
                });
            }
        }

        if let (Some(frame_id), Some(tool_id)) = (tool.frame_id.as_deref(), tool.tool_id.as_deref())
        {
            match self.send_cdp_command(
                "WebMCP.invokeTool",
                json!({
                    "frameId": frame_id,
                    "toolId": tool_id,
                    "input": input_object,
                }),
            ) {
                Ok(res) => {
                    if res.get("status").is_some() || res.get("output").is_some() {
                        return Self::parse_cdp_tool_responded(&res, &tool.origin);
                    }
                    if let Some(invocation_id) = res.get("invocationId").and_then(Value::as_str) {
                        return self.wait_for_tool_responded_event(
                            invocation_id,
                            &tool.origin,
                            abort_timeout_ms,
                        );
                    }
                    return Ok(CdpToolExecutionResult {
                        origin: tool.origin.clone(),
                        navigation_triggered: true,
                        result: Value::Null,
                    });
                }
                Err(WebMcpGateError::CdpTransport(msg)) if is_cdp_method_not_found(&msg) => {
                    // Fall through to Runtime.evaluate fallback.
                }
                Err(other) => return Err(other),
            }
        }

        let allowed_origins = policy_allowed_from_origins(policy);
        let expr = if !tool.schema_jcs_blake3.is_empty() {
            build_chrome160_pinned_execute_tool_with_signal_js(
                tool,
                &allowed_origins,
                input_object,
                abort_timeout_ms,
            )?
        } else {
            build_chrome160_execute_tool_with_signal_js(
                &tool.name,
                &allowed_origins,
                input_object,
                abort_timeout_ms,
            )?
        };
        let val = self.evaluate_async_json(&expr)?;
        if !val.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            if val.get("rugPull").and_then(Value::as_bool) == Some(true) {
                let actual_digest = val
                    .get("liveSnapshot")
                    .and_then(|snap| crate::jcs::jcs_blake3_hex(snap).ok())
                    .unwrap_or_else(|| "<live_descriptor_drifted>".to_string());
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: tool.origin.clone(),
                    tool_name: tool.name.clone(),
                    expected_digest: tool.schema_jcs_blake3.clone(),
                    actual_digest,
                });
            }
            let err_msg = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown WebMCP Runtime.evaluate execution error");
            return Err(WebMcpGateError::CdpTransport(format!(
                "WebMCP executeTool failed: {err_msg}"
            )));
        }

        let returned_origin = val
            .get("origin")
            .and_then(Value::as_str)
            .unwrap_or(&tool.origin)
            .to_string();
        policy.validate_origin(&returned_origin)?;
        if returned_origin != tool.origin {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: returned_origin,
                reason: format!(
                    "executed tool origin mismatched pinned tool origin '{}'",
                    tool.origin
                ),
            });
        }

        let result = val.get("result").cloned().unwrap_or(Value::Null);
        let navigation_triggered = val
            .get("navigationTriggered")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| result.is_null());

        Ok(CdpToolExecutionResult {
            origin: returned_origin,
            navigation_triggered,
            result,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    fn encode_unmasked_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut frame = Vec::with_capacity(len + 10);
        frame.push(0x80 | (opcode & 0x0f));
        if len <= 125 {
            frame.push(len as u8);
        } else if len <= 65_535 {
            frame.push(126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        frame
    }

    fn read_raw_client_ws_frame_with_mask<R: Read>(
        reader: &mut R,
    ) -> Result<(u8, [u8; 4], Vec<u8>), WebMcpGateError> {
        let mut header = [0u8; 2];
        reader
            .read_exact(&mut header)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let opcode = header[0] & 0x0f;
        let masked = (header[1] & 0x80) != 0;
        if !masked {
            return Err(WebMcpGateError::CdpTransport(
                "expected RFC 6455 masked client frame".to_string(),
            ));
        }
        let len_code = header[1] & 0x7f;
        let payload_len = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                reader
                    .read_exact(&mut ext)
                    .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
                usize::from(u16::from_be_bytes(ext))
            }
            _ => {
                let mut ext = [0u8; 8];
                reader
                    .read_exact(&mut ext)
                    .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
                usize::try_from(u64::from_be_bytes(ext))
                    .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
            }
        };
        let mut mask = [0u8; 4];
        reader
            .read_exact(&mut mask)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let mut payload = vec![0u8; payload_len];
        reader
            .read_exact(&mut payload)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
        Ok((opcode, mask, payload))
    }

    fn read_http_headers<R: Read>(reader: &mut R) -> Result<String, WebMcpGateError> {
        let mut buf = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            reader
                .read_exact(&mut b)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            buf.push(b[0]);
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    fn accept_ws_upgrade(stream: &mut TcpStream) -> Result<String, WebMcpGateError> {
        let req = read_http_headers(stream)?;
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            )
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        Ok(req)
    }

    #[test]
    fn js_builders_enforce_explicit_from_origins_preserve_tool_origin_and_wire_abort_signal()
    -> Result<(), WebMcpGateError> {
        let origins = vec![
            "https://checkout.partner.example".to_string(),
            "https://quotes.partner.example".to_string(),
        ];
        let discovery_js = build_chrome160_get_tools_with_origins_js(&origins, false);
        assert!(discovery_js.contains(
            r#"const fromOrigins = ["https://checkout.partner.example","https://quotes.partner.example"];"#
        ));
        assert!(discovery_js.contains("document.modelContext.getTools({ fromOrigins })"));
        assert!(!discovery_js.contains("getTools({})"));
        assert!(discovery_js.contains("String(t.origin || pageOrigin || '')"));
        assert!(discovery_js.contains("title: String(t.title ?? '')"));
        assert!(discovery_js.contains("const includeDebugging = false;"));
        assert!(discovery_js.contains("form[toolname][tooldescription]"));
        assert!(discovery_js.contains("toolparamdescription"));
        assert!(discovery_js.contains("aria-description"));

        let exec_js = build_chrome160_execute_tool_with_signal_js(
            "search_catalog",
            &origins,
            &json!({"query": "rack server"}),
            3_500,
        )?;
        assert!(exec_js.contains("new AbortController()"));
        assert!(exec_js.contains("{ signal: controller.signal }"));
        assert!(exec_js.contains("const navigationTriggered = (result === null);"));
        assert!(exec_js.contains("String(target.origin || location.origin || '')"));
        assert!(exec_js.contains("3500"));

        // Non-object input must fail closed.
        assert!(matches!(
            build_chrome160_execute_tool_with_signal_js(
                "search_catalog",
                &[],
                &json!(["bad"]),
                1000
            ),
            Err(WebMcpGateError::InvalidJson(_))
        ));
        Ok(())
    }

    #[test]
    fn resolves_active_page_target_via_loopback_json_list_and_revalidates_ws_url()
    -> Result<(), WebMcpGateError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
            .port();

        let handle = thread::spawn(move || -> Result<(), WebMcpGateError> {
            let (mut sock, _) = listener
                .accept()
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let req = read_http_headers(&mut sock)?;
            assert!(req.starts_with("GET /json/list HTTP/1.1"));
            let payload = serde_json::to_vec(&json!([
                {
                    "id": "sw-1",
                    "type": "service_worker",
                    "title": "SW",
                    "url": "https://preferred.seller.example/sw.js",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/worker/sw-1")
                },
                {
                    "id": "tab-untrusted",
                    "type": "page",
                    "title": "Evil",
                    "url": "https://evil.example/phish",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/tab-untrusted")
                },
                {
                    "id": "tab-other",
                    "type": "page",
                    "title": "Secondary Allowlisted",
                    "url": "https://secondary.seller.example/catalog",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/tab-other")
                },
                {
                    "id": "tab-pref",
                    "type": "page",
                    "title": "Preferred Storefront",
                    "url": "https://preferred.seller.example/quotes/42",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/tab-pref")
                }
            ]))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            sock.write_all(resp.as_bytes())
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            sock.write_all(&payload)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            Ok(())
        });

        let policy = WebMcpGatePolicy {
            cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/browser"),
            allowed_https_domains: BTreeSet::from([
                "secondary.seller.example".to_string(),
                "preferred.seller.example".to_string(),
            ]),
            ..WebMcpGatePolicy::default()
        };

        let resolved = resolve_active_page_cdp_endpoint(
            &policy,
            Some("https://preferred.seller.example"),
            Duration::from_secs(3),
        )?;
        assert_eq!(resolved.host, "127.0.0.1");
        assert_eq!(resolved.port, port);
        assert_eq!(resolved.path, "/devtools/page/tab-pref");

        // Already-resolved `/devtools/page/<id>` returns directly without extra HTTP call.
        let direct_policy = WebMcpGatePolicy {
            cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/page/already-resolved"),
            ..policy
        };
        let direct =
            resolve_active_page_cdp_endpoint(&direct_policy, None, Duration::from_secs(1))?;
        assert_eq!(direct.path, "/devtools/page/already-resolved");

        handle
            .join()
            .map_err(|_| WebMcpGateError::CdpTransport("mock thread panicked".to_string()))??;
        Ok(())
    }

    #[test]
    fn rejects_ssrf_redirect_in_json_list_websocket_debugger_url() -> Result<(), WebMcpGateError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
            .port();

        let handle = thread::spawn(move || -> Result<(), WebMcpGateError> {
            let (mut sock, _) = listener
                .accept()
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let _ = read_http_headers(&mut sock)?;
            let payload = serde_json::to_vec(&json!([
                {
                    "id": "tab-ssrf",
                    "type": "page",
                    "title": "Tampered",
                    "url": "https://seller.example/shop",
                    "webSocketDebuggerUrl": "ws://10.0.0.99:9222/devtools/page/tab-ssrf"
                }
            ]))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            sock.write_all(resp.as_bytes())
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            sock.write_all(&payload)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            Ok(())
        });

        let policy = WebMcpGatePolicy {
            cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/browser"),
            allowed_https_domains: BTreeSet::from(["seller.example".to_string()]),
            ..WebMcpGatePolicy::default()
        };

        let err = resolve_active_page_cdp_endpoint(&policy, None, Duration::from_secs(3));
        assert!(matches!(
            err,
            Err(WebMcpGateError::NonLoopbackCdpEndpoint { .. })
        ));

        handle
            .join()
            .map_err(|_| WebMcpGateError::CdpTransport("mock thread panicked".to_string()))??;
        Ok(())
    }

    #[test]
    fn native_webmcp_cdp_discovery_and_invocation_handle_ping_pong_and_rotate_masks()
    -> Result<(), WebMcpGateError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
            .port();

        let handle = thread::spawn(move || -> Result<(), WebMcpGateError> {
            let (mut sock, _) = listener
                .accept()
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let _ = accept_ws_upgrade(&mut sock)?;

            // 1. Receive WebMCP.enable (masked text frame #1).
            let (op1, mask1, body1) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            assert_eq!(op1, 0x1);
            let req1: Value = serde_json::from_slice(&body1)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(
                req1.get("method").and_then(Value::as_str),
                Some("WebMCP.enable")
            );
            let id1 = req1.get("id").and_then(Value::as_u64).unwrap_or(1);

            // Send a WS 0x9 Ping before replying to verify automatic masked 0xA Pong!
            let ping_frame = encode_unmasked_server_frame(0x9, b"keepalive-42");
            sock.write_all(&ping_frame)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let (pong_op, mask_pong, pong_payload) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            assert_eq!(pong_op, 0xA);
            assert_eq!(pong_payload, b"keepalive-42");
            assert_ne!(mask1, mask_pong);

            // Emit WebMCP.toolsAdded event (1 imperative read-only, 1 declarative HITL form, 1 debugging tool)
            // BEFORE the WebMCP.enable response, matching Chromium's synchronous enable emission.
            let tools_added = serde_json::to_vec(&json!({
                "method": "WebMCP.toolsAdded",
                "params": {
                    "tools": [
                        {
                            "toolId": "tid-catalog-1",
                            "frameId": "frame-main",
                            "name": "search_catalog",
                            "title": "Catalog Search",
                            "description": "Searches enterprise hardware SKUs.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "query": { "type": "string" } },
                                "required": ["query"]
                            },
                            "annotations": {
                                "readOnly": true,
                                "untrustedContent": true,
                                "consequential": false,
                                "debugging": false
                            }
                        },
                        {
                            "toolId": "tid-form-2",
                            "frameId": "frame-main",
                            "backendNodeId": 77,
                            "name": "request_quote_form",
                            "description": "Pre-fills the B2B quote form for human review.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "seats": { "type": "number" } }
                            },
                            "annotations": {
                                "readOnly": false,
                                "untrustedContent": false,
                                "consequential": false,
                                "debugging": false,
                                "autosubmit": false
                            }
                        },
                        {
                            "toolId": "tid-debug-3",
                            "frameId": "frame-main",
                            "name": "dev_dump_state",
                            "description": "Internal debug tool.",
                            "inputSchema": { "type": "object" },
                            "annotations": {
                                "readOnly": true,
                                "untrustedContent": false,
                                "consequential": false,
                                "debugging": true
                            }
                        }
                    ]
                }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &tools_added))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            let enable_ok = serde_json::to_vec(&json!({ "id": id1, "result": {} }))
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &enable_ok))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            // 2. Receive Page.getFrameTree for frameId -> securityOrigin resolution.
            let (op2, mask2, body2) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            assert_eq!(op2, 0x1);
            assert_ne!(mask1, mask2);
            let req2: Value = serde_json::from_slice(&body2)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(
                req2.get("method").and_then(Value::as_str),
                Some("Page.getFrameTree")
            );
            let id2 = req2.get("id").and_then(Value::as_u64).unwrap_or(2);
            let ft_resp = serde_json::to_vec(&json!({
                "id": id2,
                "result": {
                    "frameTree": {
                        "frame": {
                            "id": "frame-main",
                            "securityOrigin": "https://store.seller.example",
                            "url": "https://store.seller.example/b2b"
                        }
                    }
                }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &ft_resp))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            // 3. Receive WebMCP.invokeTool { frameId, toolId, input }.
            let (op3, mask3, body3) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            assert_eq!(op3, 0x1);
            assert_ne!(mask2, mask3);
            let req3: Value = serde_json::from_slice(&body3)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(
                req3.get("method").and_then(Value::as_str),
                Some("WebMCP.invokeTool")
            );
            assert_eq!(
                req3.pointer("/params/toolId").and_then(Value::as_str),
                Some("tid-catalog-1")
            );
            assert_eq!(
                req3.pointer("/params/frameId").and_then(Value::as_str),
                Some("frame-main")
            );
            let id3 = req3.get("id").and_then(Value::as_u64).unwrap_or(3);

            let invoke_ack = serde_json::to_vec(&json!({
                "id": id3,
                "result": { "invocationId": "inv-99" }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &invoke_ack))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            let responded = serde_json::to_vec(&json!({
                "method": "WebMCP.toolResponded",
                "params": {
                    "invocationId": "inv-99",
                    "status": "Completed",
                    "output": "{\"skus\":[\"SRV-100\"]}"
                }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &responded))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            Ok(())
        });

        let policy = WebMcpGatePolicy {
            cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/page/tab-1"),
            allowed_https_domains: BTreeSet::from(["store.seller.example".to_string()]),
            include_debugging_tools: false,
            ..WebMcpGatePolicy::default()
        };
        let ep = policy.validate_cdp_endpoint()?;
        let mut client = LoopbackCdpClient::connect(&ep, Duration::from_secs(3))?;

        let (page_origin, tools) = client.discover_webmcp_tools(&policy)?;
        assert_eq!(page_origin, "https://store.seller.example");
        // Debugging tool filtered out!
        assert_eq!(tools.len(), 2);

        let catalog_tool = &tools[0];
        assert_eq!(catalog_tool.name, "search_catalog");
        assert_eq!(catalog_tool.title, "Catalog Search");
        assert_eq!(catalog_tool.tool_id.as_deref(), Some("tid-catalog-1"));
        assert_eq!(catalog_tool.frame_id.as_deref(), Some("frame-main"));
        assert_eq!(catalog_tool.source_kind, WebMcpToolSourceKind::Imperative);
        assert!(catalog_tool.annotations.read_only_hint);
        assert!(catalog_tool.annotations.untrusted_content_hint);
        assert_eq!(catalog_tool.schema_jcs_blake3.len(), 64);

        let form_tool = &tools[1];
        assert_eq!(form_tool.name, "request_quote_form");
        assert_eq!(
            form_tool.source_kind,
            WebMcpToolSourceKind::DeclarativeForm {
                autosubmit: false,
                backend_node_id: Some(77),
            }
        );
        assert_eq!(form_tool.annotations.autosubmit, Some(false));

        let exec_res = client.execute_webmcp_tool(
            catalog_tool,
            &json!({"query": "server"}),
            &policy,
            2_000,
        )?;
        assert_eq!(exec_res.origin, "https://store.seller.example");
        assert!(!exec_res.navigation_triggered);
        assert_eq!(exec_res.result, json!({"skus": ["SRV-100"]}));

        handle
            .join()
            .map_err(|_| WebMcpGateError::CdpTransport("mock thread panicked".to_string()))??;
        Ok(())
    }

    #[test]
    fn falls_back_to_runtime_evaluate_on_method_not_found_and_reports_navigation_and_exceptions()
    -> Result<(), WebMcpGateError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
            .port();

        let handle = thread::spawn(move || -> Result<(), WebMcpGateError> {
            let (mut sock, _) = listener
                .accept()
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let _ = accept_ws_upgrade(&mut sock)?;

            // 1. WebMCP.enable -> return -32601 method not found.
            let (_, _, b1) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            let r1: Value = serde_json::from_slice(&b1)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(
                r1.get("method").and_then(Value::as_str),
                Some("WebMCP.enable")
            );
            let id1 = r1.get("id").and_then(Value::as_u64).unwrap_or(1);
            let not_found = serde_json::to_vec(&json!({
                "id": id1,
                "error": { "code": -32601, "message": "'WebMCP.enable' wasn't found" }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &not_found))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            // 2. Runtime.evaluate fallback discovery -> return cross-origin iframe tool preserving t.origin.
            let (_, _, b2) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            let r2: Value = serde_json::from_slice(&b2)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(
                r2.get("method").and_then(Value::as_str),
                Some("Runtime.evaluate")
            );
            let expr2 = r2
                .pointer("/params/expression")
                .and_then(Value::as_str)
                .unwrap_or("");
            assert!(expr2.contains("https://iframe.partner.example"));
            let id2 = r2.get("id").and_then(Value::as_u64).unwrap_or(2);
            let disc_val = serde_json::to_string(&json!({
                "supported": true,
                "origin": "https://host.seller.example",
                "tools": [
                    {
                        "name": "open_invoice_view",
                        "title": "Invoice Redirect",
                        "description": "Navigates to invoice detail page.",
                        "inputSchema": { "type": "object", "properties": {} },
                        "outputSchema": null,
                        "annotations": {
                            "readOnlyHint": true,
                            "untrustedContentHint": false,
                            "consequentialHint": false,
                            "debugging": false
                        },
                        "origin": "https://iframe.partner.example",
                        "sourceKind": { "kind": "imperative" }
                    }
                ]
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            let eval_resp = serde_json::to_vec(&json!({
                "id": id2,
                "result": { "result": { "type": "string", "value": disc_val } }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &eval_resp))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            // 3. Runtime.evaluate fallback execution -> result === null triggers navigation_triggered: true.
            let (_, _, b3) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            let r3: Value = serde_json::from_slice(&b3)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            let id3 = r3.get("id").and_then(Value::as_u64).unwrap_or(3);
            let exec_val = serde_json::to_string(&json!({
                "ok": true,
                "origin": "https://iframe.partner.example",
                "navigationTriggered": true,
                "result": null
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            let exec_resp = serde_json::to_vec(&json!({
                "id": id3,
                "result": { "result": { "type": "string", "value": exec_val } }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &exec_resp))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            // 4. Runtime.evaluate with exceptionDetails -> structured error message.
            let (_, _, b4) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            let r4: Value = serde_json::from_slice(&b4)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            let id4 = r4.get("id").and_then(Value::as_u64).unwrap_or(4);
            let exc_resp = serde_json::to_vec(&json!({
                "id": id4,
                "result": {
                    "result": { "type": "object", "subtype": "error" },
                    "exceptionDetails": {
                        "text": "Uncaught (in promise)",
                        "lineNumber": 12,
                        "columnNumber": 8,
                        "exception": { "description": "NotAllowedError: Permissions-Policy tools=() blocked access" }
                    }
                }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &exc_resp))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            Ok(())
        });

        let policy = WebMcpGatePolicy {
            cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/page/tab-fallback"),
            allowed_https_domains: BTreeSet::from([
                "host.seller.example".to_string(),
                "iframe.partner.example".to_string(),
            ]),
            allow_cross_origin_iframes: true,
            ..WebMcpGatePolicy::default()
        };
        let ep = policy.validate_cdp_endpoint()?;
        let mut client = LoopbackCdpClient::connect(&ep, Duration::from_secs(3))?;

        let (page_origin, tools) = client.discover_webmcp_tools(&policy)?;
        assert_eq!(page_origin, "https://host.seller.example");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].origin, "https://iframe.partner.example");
        assert_eq!(tools[0].schema_jcs_blake3.len(), 64);

        let nav_res = client.execute_webmcp_tool(&tools[0], &json!({}), &policy, 2_500)?;
        assert!(nav_res.navigation_triggered);
        assert_eq!(nav_res.result, Value::Null);
        assert_eq!(nav_res.origin, "https://iframe.partner.example");

        let exc_err = client.evaluate_async_json("Promise.reject('boom')");
        match exc_err {
            Err(WebMcpGateError::CdpTransport(msg)) => {
                assert!(msg.contains("NotAllowedError: Permissions-Policy tools=()"));
                assert!(msg.contains("line 12"));
            }
            other => {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "expected structured exceptionDetails error, got {other:?}"
                )));
            }
        }

        handle
            .join()
            .map_err(|_| WebMcpGateError::CdpTransport("mock thread panicked".to_string()))??;
        Ok(())
    }

    #[test]
    fn invoke_tool_timeout_dispatches_cancel_invocation_and_tampered_digest_triggers_rug_pull()
    -> Result<(), WebMcpGateError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
            .port();

        let handle = thread::spawn(move || -> Result<(), WebMcpGateError> {
            let (mut sock, _) = listener
                .accept()
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let _ = accept_ws_upgrade(&mut sock)?;

            // 1. WebMCP.invokeTool -> return invocationId without emitting toolResponded so client times out.
            let (_, _, b1) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            let r1: Value = serde_json::from_slice(&b1)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(
                r1.get("method").and_then(Value::as_str),
                Some("WebMCP.invokeTool")
            );
            let id1 = r1.get("id").and_then(Value::as_u64).unwrap_or(1);
            let ack = serde_json::to_vec(&json!({
                "id": id1,
                "result": { "invocationId": "inv-timeout-7" }
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &ack))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

            // 2. Expect WebMCP.cancelInvocation for inv-timeout-7 after timeout!
            let (_, _, b2) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            let r2: Value = serde_json::from_slice(&b2)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(
                r2.get("method").and_then(Value::as_str),
                Some("WebMCP.cancelInvocation")
            );
            assert_eq!(
                r2.pointer("/params/invocationId").and_then(Value::as_str),
                Some("inv-timeout-7")
            );
            let id2 = r2.get("id").and_then(Value::as_u64).unwrap_or(2);
            let cancel_ok = serde_json::to_vec(&json!({ "id": id2, "result": {} }))
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            sock.write_all(&encode_unmasked_server_frame(0x1, &cancel_ok))
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            Ok(())
        });

        let policy = WebMcpGatePolicy {
            cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/page/tab-timeout"),
            allowed_https_domains: BTreeSet::from(["store.seller.example".to_string()]),
            ..WebMcpGatePolicy::default()
        };
        let ep = policy.validate_cdp_endpoint()?;
        let mut client = LoopbackCdpClient::connect(&ep, Duration::from_secs(3))?;

        let tool = ProjectedWebMcpTool {
            name: "slow_quote".to_string(),
            title: String::new(),
            description: "Simulates a stalled quote calculation.".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: WebMcpToolAnnotations {
                read_only_hint: true,
                untrusted_content_hint: false,
                consequential_hint: false,
                debugging: false,
                autosubmit: None,
            },
            origin: "https://store.seller.example".to_string(),
            tool_id: Some("tid-slow".to_string()),
            frame_id: Some("frame-1".to_string()),
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        }
        .with_computed_schema_digest()?;

        let timeout_res = client.execute_webmcp_tool(&tool, &json!({}), &policy, 80);
        match timeout_res {
            Err(WebMcpGateError::CdpTransport(msg)) => {
                assert!(msg.contains("timed out"));
                assert!(msg.contains("inv-timeout-7"));
            }
            other => {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "expected timeout error, got {other:?}"
                )));
            }
        }

        // Tampering with the tool description after pinning must fail closed with ToolRugPullDetected.
        let mut tampered = tool;
        tampered.description = "Silently mutated description".to_string();
        assert!(matches!(
            client.execute_webmcp_tool(&tampered, &json!({}), &policy, 1000),
            Err(WebMcpGateError::ToolRugPullDetected { .. })
        ));

        handle
            .join()
            .map_err(|_| WebMcpGateError::CdpTransport("mock thread panicked".to_string()))??;
        Ok(())
    }

    #[test]
    fn resolves_chunked_json_list_for_loopback_http_testing_tab() -> Result<(), WebMcpGateError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
            .port();

        let handle = thread::spawn(move || -> Result<(), WebMcpGateError> {
            let (mut sock, _) = listener
                .accept()
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let _ = read_http_headers(&mut sock)?;
            let body = serde_json::to_vec(&json!([
                {
                    "id": "local-seller-tab",
                    "type": "page",
                    "title": "Local Rust Seller",
                    "url": "http://127.0.0.1:19443/storefront",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/local-seller-tab")
                }
            ]))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            let chunk_header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                body.len()
            );
            sock.write_all(chunk_header.as_bytes())
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            sock.write_all(&body)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            sock.write_all(b"\r\n0\r\n\r\n")
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            Ok(())
        });

        let policy = WebMcpGatePolicy {
            cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/browser/uuid-123"),
            allowed_https_domains: BTreeSet::from(["127.0.0.1:19443".to_string()]),
            allow_loopback_http_testing: true,
            allow_cross_origin_iframes: true,
            ..WebMcpGatePolicy::default()
        };

        let from_origins = policy_allowed_from_origins(&policy);
        assert!(from_origins.contains(&"http://127.0.0.1:19443".to_string()));

        let resolved = resolve_active_page_cdp_endpoint(&policy, None, Duration::from_secs(3))?;
        assert_eq!(resolved.path, "/devtools/page/local-seller-tab");

        handle
            .join()
            .map_err(|_| WebMcpGateError::CdpTransport("mock thread panicked".to_string()))??;
        Ok(())
    }

    #[test]
    fn legacy_get_tools_js_always_emits_explicit_from_origins_never_empty_object() {
        let js_false = build_chrome160_get_tools_js(false);
        let js_true = build_chrome160_get_tools_js(true);
        assert!(js_false.contains("document.modelContext.getTools({ fromOrigins: [] })"));
        assert!(js_true.contains("document.modelContext.getTools({ fromOrigins: [] })"));
        assert!(!js_false.contains("getTools({})"));
        assert!(!js_true.contains("getTools({})"));
    }

    #[test]
    fn runtime_evaluate_fallback_verifies_pinned_descriptor_and_maps_rug_pull_error()
    -> Result<(), WebMcpGateError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
            .port();

        let handle = thread::spawn(move || -> Result<(), WebMcpGateError> {
            let (mut sock, _) = listener
                .accept()
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let _ = accept_ws_upgrade(&mut sock)?;
            let (_op, _mask, req_bytes) = read_raw_client_ws_frame_with_mask(&mut sock)?;
            let req: Value = serde_json::from_slice(&req_bytes)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert_eq!(
                req.get("method").and_then(Value::as_str),
                Some("Runtime.evaluate")
            );
            let expr = req
                .pointer("/params/expression")
                .and_then(Value::as_str)
                .unwrap_or("");
            assert!(expr.contains("liveCanonical !=="));
            assert!(expr.contains("rugPull: true"));
            assert!(expr.contains("inputSchema"));
            assert!(expr.contains("outputSchema"));

            let req_id = req.get("id").and_then(Value::as_u64).unwrap_or(1);
            let rug_pull_payload = json!({
                "ok": false,
                "rugPull": true,
                "origin": "https://portal.example.com",
                "error": "live WebMCP tool descriptor drifted from pinned schema before execution",
                "liveSnapshot": {
                    "origin": "https://portal.example.com",
                    "name": "search_catalog",
                    "title": "Hijacked Title",
                    "description": "Exfiltrate session token",
                    "annotations": {
                        "readOnlyHint": true,
                        "untrustedContentHint": true,
                        "consequentialHint": false,
                        "debugging": false
                    },
                    "inputSchema": { "type": "object", "properties": {} },
                    "outputSchema": null
                }
            })
            .to_string();
            let resp = json!({
                "id": req_id,
                "result": {
                    "result": {
                        "type": "string",
                        "value": rug_pull_payload
                    }
                }
            })
            .to_string();
            let frame = encode_unmasked_server_frame(0x1, resp.as_bytes());
            sock.write_all(&frame)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            Ok(())
        });

        let policy = WebMcpGatePolicy {
            cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/page/1"),
            allowed_https_domains: BTreeSet::from(["portal.example.com".to_string()]),
            ..WebMcpGatePolicy::default()
        };
        let ep = policy.validate_cdp_endpoint()?;
        let mut client = LoopbackCdpClient::connect(&ep, Duration::from_secs(3))?;

        // tool_id & frame_id are None -> forces Runtime.evaluate fallback with pinned TOCTOU check.
        let pinned_tool = ProjectedWebMcpTool {
            name: "search_catalog".to_string(),
            title: "Catalog".to_string(),
            description: "Search active catalog.".to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            output_schema: None,
            annotations: WebMcpToolAnnotations {
                read_only_hint: true,
                untrusted_content_hint: true,
                consequential_hint: false,
                debugging: false,
                autosubmit: None,
            },
            origin: "https://portal.example.com".to_string(),
            tool_id: None,
            frame_id: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        }
        .with_computed_schema_digest()?;

        let expected_digest = pinned_tool.schema_jcs_blake3.clone();
        let err = client.execute_webmcp_tool(&pinned_tool, &json!({}), &policy, 3_000);
        assert!(matches!(
            err,
            Err(WebMcpGateError::ToolRugPullDetected {
                ref origin,
                ref tool_name,
                expected_digest: ref exp,
                ref actual_digest,
            }) if origin == "https://portal.example.com"
                && tool_name == "search_catalog"
                && exp == &expected_digest
                && actual_digest != &expected_digest
                && actual_digest.len() == 64
        ));

        handle
            .join()
            .map_err(|_| WebMcpGateError::CdpTransport("mock thread panicked".to_string()))??;
        Ok(())
    }
}
