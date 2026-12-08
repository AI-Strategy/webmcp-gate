//! Pure-Rust loopback-only RFC 6455 WebSocket CDP client, `/json/list` active-tab resolver,
//! experimental Chromium `WebMCP` CDP domain driver, and Chrome 149–162 `document.modelContext`
//! JavaScript projection & execution builders. Zero external async/TLS dependencies.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.4.0`)
//! - **Live-Pinned Complete-Mediation Execution (`RT-08`, `SOTA-01`):** Retires all unpinned tool
//!   execution paths. [`LoopbackCdpClient::execute_webmcp_tool`] and
//!   [`LoopbackCdpClient::execute_admitted_webmcp_tool`] reject empty or malformed
//!   `schema_jcs_blake3` digests before touching the browser, never trust caller-supplied
//!   `frameId`, `toolId`, `annotations`, `outputSchema`, or `origin`, always re-query the live
//!   browser (`WebMCP.enable` + authoritative `Page.getFrameTree`, or `Runtime.evaluate` fallback),
//!   recompute the full 8-field JCS+BLAKE3 descriptor digest (including `annotations.autosubmit`
//!   and `sourceKind`), re-run [`WebMcpGatePolicy::validate_projected_tool`] and
//!   [`WebMcpGatePolicy::validate_tool_invocation_allowed`] against the **live** descriptor, mint
//!   an [`AdmittedToolInvocation`] kernel witness, and dispatch exclusively with live-verified
//!   handles.
//! - **Strict `/json/list` Host:Port Pinning & Exact-Origin Tab Isolation (`RT-10`, `RT-14`):**
//!   [`resolve_active_page_cdp_endpoint`] enforces `(validated_page.host, validated_page.port) ==
//!   (base_ep.host, base_ep.port)` so tampered `/json/list` responses cannot pivot onto other
//!   loopback services (e.g. Redis `6379`), requires an exact origin match whenever
//!   `preferred_origin` is supplied (zero cross-tab fallback), and redacts non-allowlisted tab URLs
//!   to normalized origins (`RT-11`).
//! - **DOM-Clobbering & Prototype-Safe 8-Field JS Projections (`RT-12`, `RT-13`, `SOTA-06`):** In-page
//!   JS builders invoke `Element.prototype.getAttribute.call`, accumulate maps inside
//!   `Object.create(null)`, parse arguments via `JSON.parse(<double_encoded_json>)`, enforce
//!   `untrustedContentHint: true` on all live browser projections, execute inside isolated V8
//!   worlds (`Page.createIsolatedWorld` + `Page.addScriptToEvaluateOnNewDocument` primordial freeze,
//!   [`LoopbackCdpClient::install_primordial_freeze_bootstrap`]), and tag `DeclarativeForm`
//!   strictly from browser-attested DOM `<form>` nodes verified via `DOM.describeNode`
//!   (`nodeName == "FORM"`, `toolname == name`, `toolautosubmit` attribute check), never from
//!   page-supplied `annotations.autosubmit`.
//! - **Sanitized Webpage Error Channel (`RT-11`):** Routes all webpage-controlled error strings
//!   (`Runtime.evaluate` `exceptionDetails`, JS thrown errors, `WebMCP.toolResponded` `errorText`,
//!   and CDP JSON-RPC error payloads) through
//!   [`crate::sanitizer::sanitize_untrusted_error_channel`] (`2,048`-byte cap, secret scrubbing,
//!   invisible Unicode stripping, Zero-HTML, and `<untrusted_webmcp_error_...>` spotlighting), and
//!   strips paths, queries, fragments, and backslash authorities from non-allowlisted tab URLs.
//! - **RFC 6455 SHA-1 Handshake, Continuation Reassembly & Wall-Clock Bounds (`RT-33`, `RT-35`, `RT-46`):**
//!   Connects via `TcpStream::connect_timeout` on parsed loopback [`SocketAddr`]s, validates
//!   `HTTP/1.1 101`, `Upgrade: websocket`, `Connection: Upgrade`, zero unrequested extensions, and
//!   constant-time `Sec-WebSocket-Accept` (inline pure-Rust RFC 3174 [`sha1_digest`]), preserves
//!   pipelined post-header bytes, rejects `RSV != 0` and server-masked frames, reassembles
//!   fragmented `FIN == 0` + `0x0` continuation messages (servicing interleaved `Ping`/`Close`) up
//!   to `16 MiB`, enforces wall-clock `Instant` deadlines across all HTTP/WS loops (restoring
//!   remaining drain windows), caps buffered CDP event bytes at `8 MiB`, and filters `fromOrigins`
//!   through [`WebMcpGatePolicy::validate_origin`].

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::policy::{
    FORBIDDEN_STANDARD_PORTS, ProjectedWebMcpTool, ValidatedLoopbackCdpEndpoint, WebMcpGatePolicy,
    WebMcpToolAnnotations, WebMcpToolSourceKind,
};
use crate::sanitizer::{sanitize_untrusted_error_channel, validate_value_against_output_schema};
use crate::types::{CanonicalHex64, CanonicalOrigin};
use crate::unicode_guard::{contains_ignore_ascii_case, starts_with_ignore_ascii_case};
use crate::verified_kernel::capabilities::AdmittedToolInvocation;

const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_WS_HANDSHAKE_HEADER_BYTES: usize = 8 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_BUFFERED_CDP_EVENTS: usize = 1_024;
/// Maximum cumulative byte footprint of asynchronous CDP notifications buffered in memory (`RT-35`).
pub const MAX_BUFFERED_CDP_EVENT_BYTES: usize = 8 * 1024 * 1024;
const RFC6455_WEBSOCKET_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const DEFAULT_ADMITTED_TOOL_EXEC_TIMEOUT_MS: u64 = 15_000;
const MAX_WEBPAGE_ERROR_PREFLIGHT_BYTES: usize = 4_096;

/// Isolated V8 `DOMWrapperWorld` name used for DOM/origin/declarative-form inspection (`RT-12`, `SOTA-06`).
pub const WEBMCP_ISOLATED_WORLD_NAME: &str = "webmcp_gate_isolated_v1";

/// Primordial-freezing bootstrap script installed into [`WEBMCP_ISOLATED_WORLD_NAME`] via
/// `Page.addScriptToEvaluateOnNewDocument` prior to document script execution (`SOTA-06`).
pub const PRIMORDIAL_FREEZE_BOOTSTRAP_JS: &str = r#"(() => {
  'use strict';
  const freeze = Object.freeze;
  const targets = [
    Object.prototype,
    Array.prototype,
    Function.prototype,
    String.prototype,
    JSON,
    Reflect,
    typeof Element !== 'undefined' ? Element.prototype : null,
    typeof Document !== 'undefined' ? Document.prototype : null,
    typeof Node !== 'undefined' ? Node.prototype : null,
    typeof AbortController !== 'undefined' ? AbortController.prototype : null,
    typeof DOMException !== 'undefined' ? DOMException.prototype : null,
  ];
  for (const t of targets) {
    if (t) {
      try { freeze(t); } catch (_) {}
    }
  }
})();"#;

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

/// Typed representation of Chromium `WebMCP` CDP lifecycle notification events
/// (`WebMCP.toolsRemoved`, `WebMCP.toolsUpdated`, and `WebMCP.toolInvoked`) (`P1-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WebMcpLifecycleEvent {
    ToolsRemoved {
        frame_id: Option<String>,
        tool_ids: Vec<String>,
    },
    ToolsUpdated {
        frame_id: Option<String>,
        tool_ids: Vec<String>,
    },
    ToolInvoked {
        frame_id: Option<String>,
        tool_id: String,
        invocation_id: Option<String>,
    },
}

/// Read-only diagnostic report returned by [`probe_loopback_cdp_browser`] for `doctor --probe-cdp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpBrowserProbeReport {
    pub endpoint: String,
    pub browser: String,
    pub browser_engine: String,
    pub browser_version: Option<String>,
    pub protocol_version: Option<String>,
    pub page_target_count: usize,
    pub active_page_origin: Option<String>,
    pub webmcp_cdp_domain_supported: bool,
    pub model_context_available: bool,
    pub model_context_get_tools_available: bool,
    pub model_context_execute_tool_available: bool,
    pub transport_mode: String,
}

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
  try {{
    const result = await document.modelContext.executeTool(target, parsedInput, {{ signal: controller.signal }});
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

/// Internal TOCTOU-hardened `Runtime.evaluate` fallback builder used exclusively by
/// [`LoopbackCdpClient::execute_webmcp_tool`] and [`LoopbackCdpClient::execute_admitted_webmcp_tool`].
///
/// Canonically compares the full 8-field live in-page `target` (`origin`, `name`, `title`,
/// `description`, `annotations` including `autosubmit`, `inputSchema`, `outputSchema`, and
/// DOM-verified `sourceKind`, `RT-12`) against the live-verified [`ProjectedWebMcpTool`] in the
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
        matchedForm = {{ autosubmit: Boolean(hasAttr(form, 'toolautosubmit')) }};
        break;
      }}
    }}
  }}
  const rawAutosubmit = typeof target.annotations?.autosubmit === 'boolean' ? target.annotations.autosubmit : undefined;
  const effectiveAutosubmit = matchedForm !== undefined ? matchedForm.autosubmit : rawAutosubmit;
  const liveAnnotations = {{
    readOnlyHint: Boolean(target.annotations?.readOnlyHint),
    untrustedContentHint: true,
    consequentialHint: Boolean(target.annotations?.consequentialHint),
    debugging: Boolean(target.annotations?.debugging),
  }};
  if (effectiveAutosubmit !== undefined) {{
    liveAnnotations.autosubmit = effectiveAutosubmit;
  }}
  const liveSourceKind = matchedForm !== undefined
    ? {{ kind: 'declarativeForm', autosubmit: matchedForm.autosubmit, backendNodeId: {expected_backend_node_id} }}
    : {{ kind: 'imperative' }};
  const liveSnapshot = {{
    origin: targetOrigin,
    name: String(target.name ?? ''),
    title: String(target.title ?? ''),
    description: String(target.description ?? ''),
    annotations: liveAnnotations,
    inputSchema: target.inputSchema ?? {{}},
    outputSchema: target.outputSchema ?? null,
    sourceKind: liveSourceKind,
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
  const parsedInput = JSON.parse({double_encoded_input});
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new DOMException('WebMCP tool execution timed out', 'TimeoutError')),
    {abort_timeout_ms}
  );
  try {{
    const result = await document.modelContext.executeTool(target, parsedInput, {{ signal: controller.signal }});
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

/// Pure-Rust RFC 3174 SHA-1 digest used strictly for RFC 6455 §4.2.2 `Sec-WebSocket-Accept`
/// handshake verification (`RT-46`).
#[must_use]
pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let rem = (data.len() + 1) % 64;
    let pad_zeros = if rem <= 56 { 56 - rem } else { 120 - rem };
    let mut padded = Vec::with_capacity(data.len() + 1 + pad_zeros + 8);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(data.len() + 1 + pad_zeros, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for (i, word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Computes the RFC 6455 §4.2.2 `Sec-WebSocket-Accept` Base64 token for `sec_websocket_key` (`RT-46`).
#[must_use]
pub fn compute_sec_websocket_accept(sec_websocket_key: &str) -> String {
    let trimmed = sec_websocket_key.trim();
    let mut preimage = Vec::with_capacity(trimmed.len() + RFC6455_WEBSOCKET_ACCEPT_GUID.len());
    preimage.extend_from_slice(trimmed.as_bytes());
    preimage.extend_from_slice(RFC6455_WEBSOCKET_ACCEPT_GUID.as_bytes());
    let digest = sha1_digest(&preimage);
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, digest)
}

fn constant_time_eq_bytes(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn validate_ws_upgrade_handshake(
    raw_headers_without_final_crlfcrlf: &[u8],
    expected_accept: &str,
) -> Result<(), WebMcpGateError> {
    let header_text = std::str::from_utf8(raw_headers_without_final_crlfcrlf).map_err(|_| {
        WebMcpGateError::CdpTransport(
            "WS handshake response contained non-UTF-8 header bytes".to_string(),
        )
    })?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if status_line != "HTTP/1.1 101" && !status_line.starts_with("HTTP/1.1 101 ") {
        return Err(WebMcpGateError::CdpTransport(format!(
            "CDP WebSocket upgrade rejected: {status_line}"
        )));
    }

    let mut has_upgrade_websocket = false;
    let mut has_connection_upgrade = false;
    let mut accept_values: Vec<&str> = Vec::new();

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(WebMcpGateError::CdpTransport(format!(
                "malformed HTTP header in CDP WebSocket upgrade: '{line}'"
            )));
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            {
                has_upgrade_websocket = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            accept_values.push(val);
        } else if name.eq_ignore_ascii_case("sec-websocket-extensions") && !val.is_empty() {
            return Err(WebMcpGateError::CdpTransport(format!(
                "RFC 6455 §4.1 violation: unrequested Sec-WebSocket-Extensions '{val}' rejected"
            )));
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") && !val.is_empty() {
            return Err(WebMcpGateError::CdpTransport(format!(
                "RFC 6455 §4.1 violation: unrequested Sec-WebSocket-Protocol '{val}' rejected"
            )));
        }
    }

    if !has_upgrade_websocket {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §4.1 violation: missing 'Upgrade: websocket' response header".to_string(),
        ));
    }
    if !has_connection_upgrade {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §4.1 violation: missing 'Connection: Upgrade' response header".to_string(),
        ));
    }
    if accept_values.len() != 1 {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §4.1 violation: response must contain exactly one 'Sec-WebSocket-Accept' header"
                .to_string(),
        ));
    }
    if !constant_time_eq_bytes(accept_values[0].as_bytes(), expected_accept.as_bytes()) {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §4.1 violation: Sec-WebSocket-Accept digest mismatch".to_string(),
        ));
    }

    Ok(())
}

#[derive(Debug)]
struct RawServerWsFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

fn parse_and_validate_ws_frame_header(header: [u8; 2]) -> Result<(bool, u8, u8), WebMcpGateError> {
    let fin = (header[0] & 0x80) != 0;
    let rsv = header[0] & 0x70;
    if rsv != 0 {
        return Err(WebMcpGateError::CdpTransport(format!(
            "RFC 6455 §5.2 violation: non-zero RSV bits (0x{rsv:02x}) without negotiated extension"
        )));
    }
    let opcode = header[0] & 0x0f;
    if !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
        return Err(WebMcpGateError::CdpTransport(format!(
            "RFC 6455 §5.2 violation: unsupported or reserved WebSocket opcode 0x{opcode:x}"
        )));
    }
    let masked = (header[1] & 0x80) != 0;
    if masked {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §5.1 violation: server-to-client WebSocket frame must not be masked"
                .to_string(),
        ));
    }
    let len_code = header[1] & 0x7f;
    if opcode >= 0x8 {
        if !fin {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 6455 §5.5 violation: WebSocket control frames must not be fragmented (FIN=0)"
                    .to_string(),
            ));
        }
        if len_code > 125 {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 6455 §5.5 violation: WebSocket control frame payload exceeds 125 bytes"
                    .to_string(),
            ));
        }
    }
    Ok((fin, opcode, len_code))
}

fn read_single_server_ws_frame<R: Read>(
    reader: &mut R,
    max_payload_bytes: usize,
) -> Result<RawServerWsFrame, WebMcpGateError> {
    let mut header = [0u8; 2];
    reader
        .read_exact(&mut header)
        .map_err(|e| WebMcpGateError::CdpTransport(format!("failed reading WS header: {e}")))?;
    let (fin, opcode, len_code) = parse_and_validate_ws_frame_header(header)?;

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
            let raw_u64 = u64::from_be_bytes(ext);
            if (raw_u64 & 0x8000_0000_0000_0000) != 0 {
                return Err(WebMcpGateError::CdpTransport(
                    "RFC 6455 §5.2 violation: 64-bit WebSocket payload length MSB must be 0"
                        .to_string(),
                ));
            }
            usize::try_from(raw_u64).map_err(|_| {
                WebMcpGateError::CdpTransport("frame length overflows usize".to_string())
            })?
        }
        128..=255 => {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 6455 §5.2 violation: invalid 7-bit WebSocket payload length".to_string(),
            ));
        }
    };

    if payload_len > max_payload_bytes {
        return Err(WebMcpGateError::CdpTransport(
            "CDP WebSocket frame/message exceeds 16 MiB safety cap".to_string(),
        ));
    }

    let mut payload = vec![0u8; payload_len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

    Ok(RawServerWsFrame {
        fin,
        opcode,
        payload,
    })
}

/// Reads one complete server-to-client RFC 6455 WebSocket message (reassembling `FIN == 0` text or
/// binary frames across `opcode == 0x0` continuation frames up to `MAX_WS_FRAME_BYTES` = `16 MiB`,
/// and rejecting `RSV != 0`, server-masked frames, fragmented control frames, or unexpected
/// continuations, `RT-46`).
pub fn read_server_ws_frame<R: Read>(reader: &mut R) -> Result<(u8, Vec<u8>), WebMcpGateError> {
    let first = read_single_server_ws_frame(reader, MAX_WS_FRAME_BYTES)?;
    if first.opcode == 0x0 {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §5.4 violation: unexpected continuation frame (opcode 0x0) without initial frame"
                .to_string(),
        ));
    }
    if first.fin {
        return Ok((first.opcode, first.payload));
    }

    let initial_opcode = first.opcode;
    let mut assembled = first.payload;
    loop {
        let remaining_cap = MAX_WS_FRAME_BYTES
            .checked_sub(assembled.len())
            .ok_or_else(|| {
                WebMcpGateError::CdpTransport(
                    "reassembled CDP WebSocket message exceeds 16 MiB safety cap".to_string(),
                )
            })?;
        let next = read_single_server_ws_frame(reader, remaining_cap)?;
        if next.opcode >= 0x8 {
            if next.opcode == 0x8 {
                return Ok((0x8, next.payload));
            }
            continue;
        }
        if next.opcode != 0x0 {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 6455 §5.4 violation: new data frame received before fragmented message completed"
                    .to_string(),
            ));
        }
        assembled.extend_from_slice(&next.payload);
        if next.fin {
            return Ok((initial_opcode, assembled));
        }
    }
}

fn parse_loopback_socket_addr(
    endpoint: &ValidatedLoopbackCdpEndpoint,
) -> Result<(SocketAddr, String), WebMcpGateError> {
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
        "127.0.0.1" => Ok((
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), endpoint.port),
            format!("127.0.0.1:{}", endpoint.port),
        )),
        "::1" | "[::1]" => Ok((
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), endpoint.port),
            format!("[::1]:{}", endpoint.port),
        )),
        other => Err(WebMcpGateError::NonLoopbackCdpEndpoint {
            endpoint: other.to_string(),
            reason: "only loopback '127.0.0.1' or '::1' is permitted".to_string(),
        }),
    }
}

fn remaining_timeout(deadline: Instant, context: &str) -> Result<Duration, WebMcpGateError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(WebMcpGateError::CdpTransport(format!(
            "{context} timed out (wall-clock deadline exceeded)"
        )));
    }
    Ok(deadline
        .saturating_duration_since(now)
        .max(Duration::from_millis(1)))
}

fn refill_preread_until(
    stream: &mut TcpStream,
    preread: &mut VecDeque<u8>,
    deadline: Instant,
    context: &str,
) -> Result<(), WebMcpGateError> {
    let mut buf = [0_u8; 4096];
    loop {
        let rem = remaining_timeout(deadline, context)?;
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut buf) {
            Ok(0) => {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "{context}: unexpected EOF"
                )));
            }
            Ok(n) => {
                preread.extend(&buf[..n]);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "{context} timed out (wall-clock deadline exceeded: {e})"
                )));
            }
            Err(e) => {
                return Err(WebMcpGateError::CdpTransport(format!("{context}: {e}")));
            }
        }
    }
}

fn read_crlf_line_until(
    stream: &mut TcpStream,
    preread: &mut VecDeque<u8>,
    deadline: Instant,
    max_len: usize,
    context: &str,
) -> Result<Vec<u8>, WebMcpGateError> {
    let mut line = Vec::with_capacity(32);
    while !line.ends_with(b"\r\n") {
        if preread.is_empty() {
            refill_preread_until(stream, preread, deadline, context)?;
        }
        if let Some(b) = preread.pop_front() {
            line.push(b);
            if line.len() > max_len {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "HTTP chunk header exceeded {max_len} bytes"
                )));
            }
        }
    }
    Ok(line)
}

fn read_exact_stream_until(
    stream: &mut TcpStream,
    preread: &mut VecDeque<u8>,
    mut dst: &mut [u8],
    deadline: Instant,
    context: &str,
) -> Result<(), WebMcpGateError> {
    while !dst.is_empty() && !preread.is_empty() {
        match Read::read(preread, dst) {
            Ok(0) => break,
            Ok(n) => dst = &mut dst[n..],
            Err(_) => break,
        }
    }
    while !dst.is_empty() {
        let rem = remaining_timeout(deadline, context)?;
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(dst) {
            Ok(0) => {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "{context}: unexpected EOF"
                )));
            }
            Ok(n) => {
                dst = &mut dst[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "{context} timed out (wall-clock deadline exceeded: {e})"
                )));
            }
            Err(e) => {
                return Err(WebMcpGateError::CdpTransport(format!("{context}: {e}")));
            }
        }
    }
    Ok(())
}

fn read_chunked_http_body_until(
    stream: &mut TcpStream,
    preread: &mut VecDeque<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, WebMcpGateError> {
    let mut body = Vec::new();
    loop {
        let line = read_crlf_line_until(
            stream,
            preread,
            deadline,
            256,
            "failed reading HTTP chunk header",
        )?;
        let line_str = String::from_utf8_lossy(&line);
        let hex_len = line_str.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16).map_err(|_| {
            WebMcpGateError::CdpTransport(format!("invalid HTTP chunk size '{hex_len}'"))
        })?;
        if chunk_len == 0 {
            let mut trailer = [0u8; 2];
            read_exact_stream_until(
                stream,
                preread,
                &mut trailer,
                deadline,
                "HTTP chunk trailer",
            )?;
            break;
        }
        if body.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(WebMcpGateError::CdpTransport(
                "CDP /json/list response exceeded 4 MiB safety cap".to_string(),
            ));
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        read_exact_stream_until(
            stream,
            preread,
            &mut body[start..],
            deadline,
            "failed reading HTTP chunk payload",
        )?;
        let mut crlf = [0u8; 2];
        read_exact_stream_until(
            stream,
            preread,
            &mut crlf,
            deadline,
            "failed reading HTTP chunk CRLF",
        )?;
    }
    Ok(body)
}

fn fetch_loopback_cdp_http_json(
    endpoint: &ValidatedLoopbackCdpEndpoint,
    http_path: &str,
    deadline: Instant,
) -> Result<Value, WebMcpGateError> {
    let (sock_addr, addr) = parse_loopback_socket_addr(endpoint)?;
    let connect_rem = remaining_timeout(deadline, &format!("CDP {http_path} connect"))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, connect_rem).map_err(|e| {
        WebMcpGateError::CdpTransport(format!(
            "failed to connect to loopback CDP HTTP {addr}: {e}"
        ))
    })?;
    let _ = stream.set_write_timeout(Some(remaining_timeout(
        deadline,
        &format!("CDP {http_path} write"),
    )?));

    let req = format!(
        "GET {http_path} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        WebMcpGateError::CdpTransport(format!("CDP {http_path} HTTP write failed: {e}"))
    })?;

    let mut raw_buf = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    let header_end = loop {
        if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw_buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(WebMcpGateError::CdpTransport(format!(
                "CDP {http_path} HTTP headers exceeded 16 KiB"
            )));
        }
        let rem = remaining_timeout(deadline, &format!("CDP {http_path} header read"))?;
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "CDP {http_path} header read failed: unexpected EOF"
                )));
            }
            Ok(n) => {
                raw_buf.extend_from_slice(&chunk[..n]);
                if raw_buf.len() > MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES {
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "CDP {http_path} response exceeded 4 MiB safety cap"
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(WebMcpGateError::CdpTransport(format!(
                    "CDP {http_path} header read failed: {e}"
                )));
            }
        }
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err(WebMcpGateError::CdpTransport(format!(
            "CDP {http_path} HTTP headers exceeded 16 KiB"
        )));
    }

    let header_text = String::from_utf8_lossy(&raw_buf[..header_end]);
    let status_line = header_text.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        return Err(WebMcpGateError::CdpTransport(format!(
            "CDP {http_path} returned non-200 status: {status_line}"
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in header_text.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let name_trimmed = name.trim();
            let val_trimmed = val.trim();
            if name_trimmed.eq_ignore_ascii_case("content-length") {
                let parsed: usize = val_trimmed.parse().map_err(|_| {
                    WebMcpGateError::CdpTransport(format!(
                        "invalid Content-Length '{val_trimmed}' in {http_path}"
                    ))
                })?;
                if parsed > MAX_HTTP_BODY_BYTES {
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "CDP {http_path} Content-Length exceeds 4 MiB safety cap"
                    )));
                }
                content_length = Some(parsed);
            } else if name_trimmed.eq_ignore_ascii_case("transfer-encoding")
                && contains_ignore_ascii_case(val_trimmed, "chunked")
            {
                is_chunked = true;
            }
        }
    }

    let mut preread = VecDeque::from(raw_buf[header_end..].to_vec());
    let body = if let Some(exact_len) = content_length {
        let mut buf = vec![0u8; exact_len];
        read_exact_stream_until(
            &mut stream,
            &mut preread,
            &mut buf,
            deadline,
            &format!("CDP {http_path} body read failed"),
        )?;
        buf
    } else if is_chunked {
        read_chunked_http_body_until(&mut stream, &mut preread, deadline)?
    } else {
        let mut buf: Vec<u8> = preread.into_iter().collect();
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err(WebMcpGateError::CdpTransport(format!(
                "CDP {http_path} response exceeded 4 MiB safety cap"
            )));
        }
        loop {
            let rem = remaining_timeout(deadline, &format!("CDP {http_path} EOF body read"))?;
            let _ = stream.set_read_timeout(Some(rem));
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > MAX_HTTP_BODY_BYTES {
                        return Err(WebMcpGateError::CdpTransport(format!(
                            "CDP {http_path} response exceeded 4 MiB safety cap"
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "CDP {http_path} EOF body read failed: {e}"
                    )));
                }
            }
        }
        buf
    };

    crate::jcs::parse_strict_ijson_slice(&body, crate::jcs::MAX_JCS_DEPTH)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid {http_path} payload: {e}")))
}

/// Issues a raw loopback HTTP/1.1 `GET /json/list` request over `std::net::TcpStream` with
/// `connect_timeout` and wall-clock `Instant` deadlines (`RT-35`, `RT-46`) and returns all active
/// `type == "page"` targets.
pub fn discover_loopback_page_targets(
    endpoint: &ValidatedLoopbackCdpEndpoint,
    timeout: Duration,
) -> Result<Vec<CdpTargetInfo>, WebMcpGateError> {
    let effective_timeout = timeout.max(Duration::from_millis(1));
    let deadline = Instant::now() + effective_timeout;
    let raw_list_val = fetch_loopback_cdp_http_json(endpoint, "/json/list", deadline)?;
    let targets: Vec<CdpTargetInfo> = serde_json::from_value(raw_list_val)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid /json/list payload: {e}")))?;

    Ok(targets
        .into_iter()
        .filter(|t| t.target_type == "page")
        .collect())
}

fn identify_browser_engine(
    browser_field: Option<&str>,
    user_agent: Option<&str>,
) -> (String, Option<String>) {
    let browser = browser_field.unwrap_or("").trim();
    let ua = user_agent.unwrap_or("").trim();
    let combined = format!("{browser} {ua}").to_ascii_lowercase();

    let engine = if combined.contains("edg/") || combined.contains("edge") {
        "Edge"
    } else if combined.contains("brave") {
        "Brave"
    } else if combined.contains("chromium") {
        "Chromium"
    } else if combined.contains("chrome") {
        "Chrome"
    } else {
        "Unknown"
    };

    let version = browser
        .split_once('/')
        .map(|(_, ver)| ver.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_string);

    (engine.to_string(), version)
}

/// Performs a fail-safe, strictly read-only loopback CDP probe for `doctor --probe-cdp`:
/// - Reuses [`WebMcpGatePolicy::validate_cdp_endpoint`] + loopback-only wall-clock `Instant`
///   deadlines (`RT-10`, `RT-35`).
/// - Queries `GET /json/version` and `GET /json/list` to identify browser engine/version
///   (Chrome/Edge/Brave/Chromium) and active page targets (redacting URLs to normalized origins,
///   `RT-11`).
/// - Connects to the active host:port-pinned loopback page target, probes whether `WebMCP.enable`
///   is natively supported vs `Runtime.evaluate` fallback, and checks whether
///   `document.modelContext` is present (never executes any tool).
pub fn probe_loopback_cdp_browser(
    endpoint: &str,
    timeout: Duration,
) -> Result<CdpBrowserProbeReport, WebMcpGateError> {
    let base_policy = WebMcpGatePolicy {
        cdp_endpoint_url: endpoint.to_string(),
        ..WebMcpGatePolicy::default()
    };
    let base_ep = base_policy.validate_cdp_endpoint()?;
    let effective_timeout = timeout.max(Duration::from_millis(1));
    let deadline = Instant::now() + effective_timeout;

    let version_val = fetch_loopback_cdp_http_json(&base_ep, "/json/version", deadline)?;
    let browser_raw = version_val
        .get("Browser")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .trim()
        .to_string();
    let protocol_version = version_val
        .get("Protocol-Version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let user_agent = version_val.get("User-Agent").and_then(Value::as_str);
    let (browser_engine, browser_version) =
        identify_browser_engine(Some(browser_raw.as_str()), user_agent);

    let raw_list_val = fetch_loopback_cdp_http_json(&base_ep, "/json/list", deadline)?;
    let targets: Vec<CdpTargetInfo> = serde_json::from_value(raw_list_val)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid /json/list payload: {e}")))?;
    let page_targets: Vec<CdpTargetInfo> = targets
        .into_iter()
        .filter(|t| t.target_type == "page")
        .collect();
    let page_target_count = page_targets.len();

    let mut active_page_origin: Option<String> = None;
    let target_page_ep: Option<ValidatedLoopbackCdpEndpoint> =
        if base_ep.path.starts_with("/devtools/page/")
            && base_ep.path.len() > "/devtools/page/".len()
        {
            if let Some(matched) = page_targets.iter().find(|t| {
                t.web_socket_debugger_url
                    .as_deref()
                    .is_some_and(|u| u.trim().ends_with(&base_ep.path))
            }) {
                active_page_origin = extract_normalized_origin(&matched.url);
            }
            Some(base_ep.clone())
        } else {
            let mut chosen: Option<ValidatedLoopbackCdpEndpoint> = None;
            for target in &page_targets {
                let Some(ws_raw) = target.web_socket_debugger_url.as_deref() else {
                    continue;
                };
                let ws_trimmed = ws_raw.trim();
                if ws_trimmed.is_empty() {
                    continue;
                }
                let recheck = WebMcpGatePolicy {
                    cdp_endpoint_url: ws_trimmed.to_string(),
                    ..WebMcpGatePolicy::default()
                };
                let Ok(validated_page) = recheck.validate_cdp_endpoint() else {
                    continue;
                };
                // RT-10: Strict host:port pinning against configured loopback CDP endpoint.
                if validated_page.host != base_ep.host || validated_page.port != base_ep.port {
                    continue;
                }
                if !validated_page.path.starts_with("/devtools/page/")
                    || validated_page.path.len() <= "/devtools/page/".len()
                {
                    continue;
                }
                active_page_origin = extract_normalized_origin(&target.url);
                chosen = Some(validated_page);
                break;
            }
            chosen
        };

    let mut webmcp_cdp_domain_supported = false;
    let mut model_context_available = false;
    let mut model_context_get_tools_available = false;
    let mut model_context_execute_tool_available = false;

    if let Some(page_ep) = target_page_ep {
        let connect_rem = remaining_timeout(deadline, "CDP probe WebSocket connect")?;
        let mut client = LoopbackCdpClient::connect(&page_ep, connect_rem)?;

        let enable_rem = remaining_timeout(deadline, "CDP probe WebMCP.enable")?;
        match client.send_cdp_command_with_timeout("WebMCP.enable", json!({}), enable_rem) {
            Ok(_) => {
                webmcp_cdp_domain_supported = true;
            }
            Err(WebMcpGateError::CdpTransport(msg)) if is_cdp_method_not_found(&msg) => {
                webmcp_cdp_domain_supported = false;
            }
            Err(other) => return Err(other),
        }

        let eval_rem = remaining_timeout(deadline, "CDP probe document.modelContext")?;
        let probe_js = r#"(() => JSON.stringify({
  hasModelContext: Boolean(typeof document !== 'undefined' && document.modelContext),
  hasGetTools: Boolean(typeof document !== 'undefined' && document.modelContext && typeof document.modelContext.getTools === 'function'),
  hasExecuteTool: Boolean(typeof document !== 'undefined' && document.modelContext && typeof document.modelContext.executeTool === 'function'),
  origin: typeof location !== 'undefined' ? String(location.origin || '') : ''
}))()"#;
        match client.evaluate_async_json_in_context_with_timeout(probe_js, None, eval_rem) {
            Ok(probe_val) => {
                model_context_available = probe_val
                    .get("hasModelContext")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                model_context_get_tools_available = probe_val
                    .get("hasGetTools")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                model_context_execute_tool_available = probe_val
                    .get("hasExecuteTool")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if active_page_origin.is_none()
                    && let Some(raw_origin) = probe_val.get("origin").and_then(Value::as_str)
                {
                    active_page_origin = extract_normalized_origin(raw_origin);
                }
            }
            Err(WebMcpGateError::CdpTransport(msg)) if is_cdp_method_not_found(&msg) => {}
            Err(other) => return Err(other),
        }
    }

    let transport_mode = if webmcp_cdp_domain_supported {
        "native_webmcp_cdp"
    } else if model_context_available {
        "runtime_evaluate_fallback"
    } else {
        "unsupported"
    }
    .to_string();

    Ok(CdpBrowserProbeReport {
        endpoint: format!("ws://{}:{}{}", base_ep.host, base_ep.port, base_ep.path),
        browser: browser_raw,
        browser_engine,
        browser_version,
        protocol_version,
        page_target_count,
        active_page_origin,
        webmcp_cdp_domain_supported,
        model_context_available,
        model_context_get_tools_available,
        model_context_execute_tool_available,
        transport_mode,
    })
}

fn extract_normalized_origin(url_or_origin: &str) -> Option<String> {
    let trimmed = url_or_origin.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        let r = trimmed.strip_prefix("http://")?;
        ("http", r)
    };
    let authority = rest
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty()
        || authority.contains('@')
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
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
        let Some(norm) = extract_normalized_origin(pref) else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: "<invalid-preferred-origin>".to_string(),
                reason: "preferred_origin is not a valid HTTP(S) origin".to_string(),
            });
        };
        policy.validate_origin(&norm)?;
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

    let chosen_opt = if preferred_norm.is_some() {
        // RT-14: When an explicit origin is requested, NEVER fall back silently to a different tab!
        preferred_ws
    } else {
        fallback_allowlisted_ws
    };

    let chosen_ws = match chosen_opt {
        Some(ws) => ws,
        None => {
            // RT-11: Redact non-allowlisted tab URLs so OAuth paths/query parameters never leak.
            let redacted_first = page_targets
                .first()
                .and_then(|t| extract_normalized_origin(&t.url))
                .unwrap_or_else(|| "<non-allowlisted-target>".to_string());
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: redacted_first,
                reason: "no active CDP page target matches requested origin and policy.allowed_https_domains"
                    .to_string(),
            });
        }
    };

    let mut recheck = policy.clone();
    recheck.cdp_endpoint_url = chosen_ws.clone();
    let validated_page = recheck.validate_cdp_endpoint()?;
    if validated_page.host != base_ep.host || validated_page.port != base_ep.port {
        return Err(WebMcpGateError::NonLoopbackCdpEndpoint {
            endpoint: chosen_ws,
            reason: format!(
                "discovered webSocketDebuggerUrl host:port '{}:{}' mismatched configured CDP endpoint '{}:{}'",
                validated_page.host, validated_page.port, base_ep.host, base_ep.port
            ),
        });
    }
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

fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> &str {
    if raw.len() <= max_bytes {
        return raw;
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    &raw[..end]
}

fn sanitize_webpage_error_text(raw_err: &str) -> String {
    sanitize_untrusted_error_channel(raw_err, None)
}

fn format_cdp_exception_details(exc: &Value) -> String {
    let text_raw = exc
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("uncaught JavaScript exception");
    let detail_raw = exc
        .pointer("/exception/description")
        .and_then(Value::as_str)
        .or_else(|| exc.pointer("/exception/value").and_then(Value::as_str))
        .unwrap_or("");
    let text = truncate_utf8_bytes(text_raw, 512);
    let detail = truncate_utf8_bytes(detail_raw, MAX_WEBPAGE_ERROR_PREFLIGHT_BYTES);
    let line = exc.get("lineNumber").and_then(Value::as_u64);
    let col = exc.get("columnNumber").and_then(Value::as_u64);
    let raw_summary = match (detail.is_empty(), line, col) {
        (false, Some(l), Some(c)) => format!("{text}: {detail} (line {l}, col {c})"),
        (false, _, _) => format!("{text}: {detail}"),
        (true, Some(l), Some(c)) => format!("{text} (line {l}, col {c})"),
        (true, _, _) => text.to_string(),
    };
    sanitize_webpage_error_text(&raw_summary)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FrameOriginEntry {
    Valid(String),
    OpaqueOrInvalid,
}

fn collect_frame_tree_origins(
    node: &Value,
    map: &mut BTreeMap<String, FrameOriginEntry>,
) -> Option<String> {
    let mut root_origin = None;
    if let Some(frame) = node.get("frame") {
        let id = frame.get("id").and_then(Value::as_str).unwrap_or("");
        // RT-14: Derive frame origin strictly from authoritative `securityOrigin` — NEVER fall back
        // to `frame.url`, which on a `<iframe sandbox src="https://allowlisted.example">` retains
        // the allowlisted URL despite executing inside an opaque `"null"` origin!
        let resolved_entry = match frame.get("securityOrigin").and_then(Value::as_str) {
            Some(s)
                if !s.is_empty()
                    && !s.eq_ignore_ascii_case("null")
                    && !starts_with_ignore_ascii_case(s, "about:")
                    && !starts_with_ignore_ascii_case(s, "data:")
                    && !starts_with_ignore_ascii_case(s, "blob:") =>
            {
                match extract_normalized_origin(s) {
                    Some(norm) => FrameOriginEntry::Valid(norm),
                    None => FrameOriginEntry::OpaqueOrInvalid,
                }
            }
            _ => FrameOriginEntry::OpaqueOrInvalid,
        };

        if !id.is_empty() {
            map.insert(id.to_string(), resolved_entry.clone());
        }
        if let FrameOriginEntry::Valid(origin) = resolved_entry {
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
    frame_origins: &BTreeMap<String, FrameOriginEntry>,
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
    let _ = raw.get("backendNodeId").and_then(Value::as_u64);

    // RT-08 & RT-14: Derive frame origin strictly from authoritative Page.getFrameTree
    // `securityOrigin`, failing closed (`None`) on unknown or opaque (`"null"`, `data:`,
    // `about:srcdoc`, sandboxed) frames and rejecting mismatched inline `origin` claims.
    let fid = frame_id.as_deref()?;
    let FrameOriginEntry::Valid(authoritative_origin) = frame_origins.get(fid)? else {
        return None;
    };
    if let Some(inline_origin) = raw
        .get("origin")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let normalized_inline = extract_normalized_origin(inline_origin)?;
        if &normalized_inline != authoritative_origin {
            return None;
        }
    }
    let origin = authoritative_origin.clone();

    let ann_obj = raw.get("annotations");
    let read_only_hint = ann_obj
        .and_then(|a| a.get("readOnly").or_else(|| a.get("readOnlyHint")))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // RT-08: All live browser tool outputs cross an untrusted web boundary and MUST be spotlighted.
    let untrusted_content_hint = true;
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

    // RT-13: Default all CDP tools to `Imperative` until `backendNodeId` is explicitly attested
    // via `DOM.describeNode` (`nodeName == "FORM"`, `toolname == name`, `toolautosubmit` check).
    let source_kind = WebMcpToolSourceKind::Imperative;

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
        is_top_frame: None,
        source_kind,
        schema_jcs_blake3: String::new(),
    })
}

fn extract_lifecycle_tool_ids(params: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    if let Some(arr) = params.get("toolIds").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                ids.push(s.to_string());
            }
        }
    }
    if ids.is_empty()
        && let Some(arr) = params.get("tools").and_then(Value::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                ids.push(s.to_string());
            } else if let Some(s) = item
                .get("toolId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                ids.push(s.to_string());
            }
        }
    }
    if ids.is_empty()
        && let Some(single) = params
            .get("toolId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        ids.push(single.to_string());
    }
    ids
}

fn parse_webmcp_lifecycle_event(ev: &Value) -> Option<WebMcpLifecycleEvent> {
    let method = ev.get("method").and_then(Value::as_str)?;
    let params = ev.get("params").unwrap_or(&Value::Null);
    let frame_id = params
        .get("frameId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    match method {
        "WebMCP.toolsRemoved" => Some(WebMcpLifecycleEvent::ToolsRemoved {
            frame_id,
            tool_ids: extract_lifecycle_tool_ids(params),
        }),
        "WebMCP.toolsUpdated" => Some(WebMcpLifecycleEvent::ToolsUpdated {
            frame_id,
            tool_ids: extract_lifecycle_tool_ids(params),
        }),
        "WebMCP.toolInvoked" => {
            let tool_id = params
                .get("toolId")
                .and_then(Value::as_str)
                .or_else(|| params.pointer("/tool/toolId").and_then(Value::as_str))
                .filter(|s| !s.is_empty())?
                .to_string();
            let invocation_id = params
                .get("invocationId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Some(WebMcpLifecycleEvent::ToolInvoked {
                frame_id,
                tool_id,
                invocation_id,
            })
        }
        _ => None,
    }
}

/// Minimal loopback-only Chrome DevTools Protocol client supporting native `WebMCP` CDP commands,
/// `Runtime.evaluate` fallback, `Ping`/`Pong` keep-alive, per-frame mask rotation, RFC 6455
/// fragmented continuation reassembly, wall-clock `Instant` deadlines, `8 MiB` buffered event
/// accounting, and complete-mediation [`AdmittedToolInvocation`] witness execution (`RT-08`, `RT-35`, `RT-46`).
pub struct LoopbackCdpClient {
    stream: TcpStream,
    preread_buf: VecDeque<u8>,
    timeout: Duration,
    next_id: u64,
    frame_nonce: u64,
    mask_seed: u64,
    nav_epoch: u64,
    isolated_world_context_id: Option<u64>,
    primordial_freeze_installed: bool,
    pending_events: VecDeque<(usize, Value)>,
    pending_event_bytes: usize,
}

impl LoopbackCdpClient {
    /// Connects to a validated loopback CDP WebSocket endpoint (`127.0.0.1` or `[::1]`) using
    /// `TcpStream::connect_timeout`, wall-clock `Instant` deadlines, and full RFC 6455 §4.1
    /// `Sec-WebSocket-Accept` SHA-1 verification (`RT-35`, `RT-46`).
    pub fn connect(
        endpoint: &ValidatedLoopbackCdpEndpoint,
        timeout: Duration,
    ) -> Result<Self, WebMcpGateError> {
        let effective_timeout = timeout.max(Duration::from_millis(1));
        let deadline = Instant::now() + effective_timeout;
        let (sock_addr, addr) = parse_loopback_socket_addr(endpoint)?;
        let connect_rem = remaining_timeout(deadline, "CDP WebSocket connect")?;
        let mut stream = TcpStream::connect_timeout(&sock_addr, connect_rem).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("failed to connect to loopback CDP {addr}: {e}"))
        })?;
        let _ = stream.set_read_timeout(Some(effective_timeout));
        let _ = stream.set_write_timeout(Some(remaining_timeout(
            deadline,
            "CDP WebSocket handshake write",
        )?));

        let mut entropy = [0_u8; 24];
        getrandom::getrandom(&mut entropy).map_err(|e| {
            WebMcpGateError::CdpTransport(format!(
                "OS CSPRNG unavailable for CDP WebSocket handshake (fail-closed): {e}"
            ))
        })?;
        if entropy[8..24] == [0_u8; 16] {
            return Err(WebMcpGateError::CdpTransport(
                "OS CSPRNG returned all-zero WebSocket key entropy (fail-closed)".to_string(),
            ));
        }
        let mask_seed = u64::from_le_bytes([
            entropy[0], entropy[1], entropy[2], entropy[3], entropy[4], entropy[5], entropy[6],
            entropy[7],
        ]);
        let ws_key =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &entropy[8..24]);

        let upgrade_req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            endpoint.path, addr, ws_key
        );
        stream.write_all(upgrade_req.as_bytes()).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("WS handshake write failed: {e}"))
        })?;

        let mut raw_buf = Vec::with_capacity(512);
        let mut chunk = [0_u8; 512];
        let header_end = loop {
            if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if raw_buf.len() > MAX_WS_HANDSHAKE_HEADER_BYTES {
                return Err(WebMcpGateError::CdpTransport(
                    "WS handshake response exceeded 8 KiB".to_string(),
                ));
            }
            let rem = remaining_timeout(deadline, "WS handshake read")?;
            let _ = stream.set_read_timeout(Some(rem));
            match stream.read(&mut chunk) {
                Ok(0) => {
                    return Err(WebMcpGateError::CdpTransport(
                        "WS handshake read failed: unexpected EOF".to_string(),
                    ));
                }
                Ok(n) => {
                    raw_buf.extend_from_slice(&chunk[..n]);
                    if raw_buf.len() > MAX_WS_HANDSHAKE_HEADER_BYTES + MAX_WS_FRAME_BYTES {
                        return Err(WebMcpGateError::CdpTransport(
                            "WS handshake + pipelined buffer exceeded safety cap".to_string(),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "WS handshake read failed: {e}"
                    )));
                }
            }
        };
        if header_end > MAX_WS_HANDSHAKE_HEADER_BYTES {
            return Err(WebMcpGateError::CdpTransport(
                "WS handshake response exceeded 8 KiB".to_string(),
            ));
        }

        let expected_accept = compute_sec_websocket_accept(&ws_key);
        validate_ws_upgrade_handshake(&raw_buf[..header_end - 4], &expected_accept)?;

        let mut preread_buf = VecDeque::with_capacity(raw_buf.len().saturating_sub(header_end));
        preread_buf.extend(&raw_buf[header_end..]);
        let _ = stream.set_read_timeout(Some(effective_timeout));
        let _ = stream.set_write_timeout(Some(effective_timeout));

        Ok(Self {
            stream,
            preread_buf,
            timeout: effective_timeout,
            next_id: 1,
            frame_nonce: 0,
            mask_seed,
            nav_epoch: 0,
            isolated_world_context_id: None,
            primordial_freeze_installed: false,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
        })
    }

    /// Total bytes of buffered asynchronous CDP notification payloads currently retained (`RT-35`).
    #[must_use]
    pub const fn buffered_event_bytes(&self) -> usize {
        self.pending_event_bytes
    }

    /// Drains and returns all buffered Chromium `WebMCP` lifecycle notifications
    /// (`WebMCP.toolsRemoved`, `WebMCP.toolsUpdated`, `WebMCP.toolInvoked`) in FIFO order,
    /// retaining non-lifecycle CDP events and updating [`Self::buffered_event_bytes`] (`P1-3`).
    pub fn drain_lifecycle_events(&mut self) -> Vec<WebMcpLifecycleEvent> {
        let mut drained = Vec::new();
        let mut retained = VecDeque::with_capacity(self.pending_events.len());
        let mut retained_bytes: usize = 0;

        while let Some((ev_bytes, ev)) = self.pending_events.pop_front() {
            if let Some(lifecycle) = parse_webmcp_lifecycle_event(&ev) {
                drained.push(lifecycle);
            } else {
                retained_bytes = retained_bytes.saturating_add(ev_bytes);
                retained.push_back((ev_bytes, ev));
            }
        }
        self.pending_events = retained;
        self.pending_event_bytes = retained_bytes;
        drained
    }

    fn check_buffered_lifecycle_invalidation(
        &self,
        live_frame_id: &str,
        live_tool_id: &str,
    ) -> Option<String> {
        for (_, ev) in &self.pending_events {
            match parse_webmcp_lifecycle_event(ev) {
                Some(WebMcpLifecycleEvent::ToolsRemoved { frame_id, tool_ids })
                    if (frame_id.is_none() || frame_id.as_deref() == Some(live_frame_id))
                        && tool_ids.iter().any(|id| id == live_tool_id) =>
                {
                    return Some(format!("<lifecycle_tools_removed:{live_tool_id}>"));
                }
                Some(WebMcpLifecycleEvent::ToolsUpdated { frame_id, tool_ids })
                    if (frame_id.is_none() || frame_id.as_deref() == Some(live_frame_id))
                        && tool_ids.iter().any(|id| id == live_tool_id) =>
                {
                    return Some(format!("<lifecycle_tools_updated:{live_tool_id}>"));
                }
                _ => {}
            }
        }
        None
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

    fn push_pending_event_with_size(
        &mut self,
        raw_byte_len: usize,
        event: Value,
    ) -> Result<(), WebMcpGateError> {
        let event_bytes = raw_byte_len.max(1);
        if event_bytes > MAX_BUFFERED_CDP_EVENT_BYTES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "LoopbackCdpClient::pending_event_bytes".to_string(),
                limit: MAX_BUFFERED_CDP_EVENT_BYTES,
            });
        }
        while self.pending_events.len() >= MAX_BUFFERED_CDP_EVENTS
            || self.pending_event_bytes.saturating_add(event_bytes) > MAX_BUFFERED_CDP_EVENT_BYTES
        {
            let Some((evicted_len, _)) = self.pending_events.pop_front() else {
                self.pending_event_bytes = 0;
                break;
            };
            self.pending_event_bytes = self.pending_event_bytes.saturating_sub(evicted_len);
        }
        self.pending_event_bytes = self.pending_event_bytes.saturating_add(event_bytes);
        self.pending_events.push_back((event_bytes, event));
        Ok(())
    }

    fn handle_ping_frame_until(
        &mut self,
        ping_payload: &[u8],
        deadline: Instant,
    ) -> Result<(), WebMcpGateError> {
        let pong_mask = self.next_frame_mask();
        let pong = encode_client_ws_pong_frame(ping_payload, pong_mask);
        let rem = remaining_timeout(deadline, "WS Pong write")?;
        let _ = self.stream.set_write_timeout(Some(rem));
        let res = self
            .stream
            .write_all(&pong)
            .map_err(|e| WebMcpGateError::CdpTransport(format!("failed writing WS Pong: {e}")));
        let _ = self.stream.set_write_timeout(Some(self.timeout));
        res
    }

    fn read_single_ws_frame_until(
        &mut self,
        deadline: Instant,
        max_payload_bytes: usize,
    ) -> Result<RawServerWsFrame, WebMcpGateError> {
        let mut header = [0_u8; 2];
        read_exact_stream_until(
            &mut self.stream,
            &mut self.preread_buf,
            &mut header,
            deadline,
            "failed reading WS header",
        )?;
        let (fin, opcode, len_code) = parse_and_validate_ws_frame_header(header)?;

        let payload_len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0_u8; 2];
                read_exact_stream_until(
                    &mut self.stream,
                    &mut self.preread_buf,
                    &mut ext,
                    deadline,
                    "failed reading 16-bit WS frame length",
                )?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0_u8; 8];
                read_exact_stream_until(
                    &mut self.stream,
                    &mut self.preread_buf,
                    &mut ext,
                    deadline,
                    "failed reading 64-bit WS frame length",
                )?;
                let raw_u64 = u64::from_be_bytes(ext);
                if (raw_u64 & 0x8000_0000_0000_0000) != 0 {
                    return Err(WebMcpGateError::CdpTransport(
                        "RFC 6455 §5.2 violation: 64-bit WebSocket payload length MSB must be 0"
                            .to_string(),
                    ));
                }
                usize::try_from(raw_u64).map_err(|_| {
                    WebMcpGateError::CdpTransport("frame length overflows usize".to_string())
                })?
            }
            128..=255 => {
                return Err(WebMcpGateError::CdpTransport(
                    "RFC 6455 §5.2 violation: invalid 7-bit WebSocket payload length".to_string(),
                ));
            }
        };

        if payload_len > max_payload_bytes {
            return Err(WebMcpGateError::CdpTransport(
                "CDP WebSocket frame/message exceeds 16 MiB safety cap".to_string(),
            ));
        }

        let mut payload = vec![0_u8; payload_len];
        read_exact_stream_until(
            &mut self.stream,
            &mut self.preread_buf,
            &mut payload,
            deadline,
            "failed reading WS frame payload",
        )?;

        Ok(RawServerWsFrame {
            fin,
            opcode,
            payload,
        })
    }

    /// Reads one complete server-to-client WebSocket data message under `deadline`, servicing
    /// interleaved `0x9` `Ping` control frames (`0xA` `Pong`), failing immediately on `0x8`
    /// `Close`, and reassembling `FIN == 0` text/binary frames across `0x0` continuation frames up
    /// to `MAX_WS_FRAME_BYTES` (`16 MiB`, `RT-35`, `RT-46`).
    fn read_next_ws_message_until(
        &mut self,
        deadline: Instant,
    ) -> Result<(u8, Vec<u8>), WebMcpGateError> {
        let mut active_fragment: Option<(u8, Vec<u8>)> = None;

        loop {
            let used_bytes = active_fragment.as_ref().map_or(0, |(_, buf)| buf.len());
            let remaining_cap = MAX_WS_FRAME_BYTES.checked_sub(used_bytes).ok_or_else(|| {
                WebMcpGateError::CdpTransport(
                    "reassembled CDP WebSocket message exceeds 16 MiB safety cap".to_string(),
                )
            })?;
            let frame = self.read_single_ws_frame_until(deadline, remaining_cap)?;

            match frame.opcode {
                0x8 => {
                    return Err(WebMcpGateError::CdpTransport(
                        "CDP WebSocket closed by peer".to_string(),
                    ));
                }
                0x9 => {
                    self.handle_ping_frame_until(&frame.payload, deadline)?;
                    continue;
                }
                0xA => {
                    continue;
                }
                0x0 => {
                    let Some((initial_opcode, mut acc)) = active_fragment.take() else {
                        return Err(WebMcpGateError::CdpTransport(
                            "RFC 6455 §5.4 violation: unexpected continuation frame (opcode 0x0) without initial frame"
                                .to_string(),
                        ));
                    };
                    acc.extend_from_slice(&frame.payload);
                    if frame.fin {
                        return Ok((initial_opcode, acc));
                    }
                    active_fragment = Some((initial_opcode, acc));
                }
                0x1 | 0x2 => {
                    if active_fragment.is_some() {
                        return Err(WebMcpGateError::CdpTransport(
                            "RFC 6455 §5.4 violation: new data frame received before fragmented message completed"
                                .to_string(),
                        ));
                    }
                    if frame.fin {
                        return Ok((frame.opcode, frame.payload));
                    }
                    active_fragment = Some((frame.opcode, frame.payload));
                }
                other => {
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "RFC 6455 §5.2 violation: unsupported WebSocket opcode 0x{other:x}"
                    )));
                }
            }
        }
    }

    /// Sends an arbitrary CDP command (`method`, `params`), rotates per-frame client mask bytes,
    /// responds to `0x9` `Ping` frames with masked `0xA` `Pong` frames, reassembles fragmented
    /// `FIN == 0` responses, buffers asynchronous CDP events under [`MAX_BUFFERED_CDP_EVENT_BYTES`],
    /// enforces a hard wall-clock `Instant` deadline (`RT-35`), and reports structured CDP errors.
    pub fn send_cdp_command(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<Value, WebMcpGateError> {
        self.send_cdp_command_with_timeout(method, params, self.timeout)
    }

    fn send_cdp_command_with_timeout(
        &mut self,
        method: &str,
        params: Value,
        command_timeout: Duration,
    ) -> Result<Value, WebMcpGateError> {
        let deadline = Instant::now() + command_timeout.max(Duration::from_millis(1));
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
        let write_rem = remaining_timeout(deadline, &format!("CDP {method} write"))?;
        let _ = self.stream.set_write_timeout(Some(write_rem));
        let write_res = self
            .stream
            .write_all(&frame)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()));
        let _ = self.stream.set_write_timeout(Some(self.timeout));
        write_res?;

        let outcome = (|| -> Result<Value, WebMcpGateError> {
            loop {
                let (opcode, payload) = self.read_next_ws_message_until(deadline)?;
                if opcode != 0x1 {
                    continue;
                }

                let payload_len = payload.len();
                let msg: Value =
                    crate::jcs::parse_strict_ijson_slice(&payload, crate::jcs::MAX_JCS_DEPTH)
                        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

                if msg.get("id").and_then(Value::as_u64) != Some(id) {
                    if msg.get("id").is_none() && msg.get("method").is_some() {
                        self.push_pending_event_with_size(payload_len, msg)?;
                    }
                    continue;
                }

                if let Some(err) = msg.get("error") {
                    let code = err.get("code").and_then(Value::as_i64);
                    let raw_err_str = err
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| err.to_string());
                    let safe_err = sanitize_webpage_error_text(&raw_err_str);
                    let formatted = match code {
                        Some(c) => format!("CDP {method} error (code {c}): {safe_err}"),
                        None => format!("CDP {method} error: {safe_err}"),
                    };
                    return Err(WebMcpGateError::CdpTransport(formatted));
                }
                if let Some(exc) = msg.pointer("/result/exceptionDetails") {
                    let summary = format_cdp_exception_details(exc);
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "CDP {method} exception: {summary}"
                    )));
                }

                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
        })();

        let _ = self.stream.set_read_timeout(Some(self.timeout));
        outcome
    }

    /// Returns the active monotonic navigation epoch observed on this CDP session (`SOTA-06`).
    #[must_use]
    pub const fn nav_epoch(&self) -> u64 {
        self.nav_epoch
    }

    /// Returns the currently active isolated-world V8 `executionContextId`, if created (`RT-12`).
    #[must_use]
    pub const fn isolated_world_context_id(&self) -> Option<u64> {
        self.isolated_world_context_id
    }

    /// Installs [`PRIMORDIAL_FREEZE_BOOTSTRAP_JS`] into [`WEBMCP_ISOLATED_WORLD_NAME`] via
    /// `Page.addScriptToEvaluateOnNewDocument` so isolated-world primordials are frozen before
    /// document script execution across navigations (`RT-12`, `SOTA-06`).
    pub fn install_primordial_freeze_bootstrap(&mut self) -> Result<String, WebMcpGateError> {
        let res = self.send_cdp_command(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({
                "source": PRIMORDIAL_FREEZE_BOOTSTRAP_JS,
                "worldName": WEBMCP_ISOLATED_WORLD_NAME,
            }),
        )?;
        self.primordial_freeze_installed = true;
        Ok(res
            .get("identifier")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    /// Executes `Runtime.evaluate` with `awaitPromise: true, returnByValue: true` inside an
    /// optional isolated-world `contextId` (`RT-12`, `SOTA-06`) and parses the returned JSON string.
    pub fn evaluate_async_json_in_context(
        &mut self,
        expression: &str,
        context_id: Option<u64>,
    ) -> Result<Value, WebMcpGateError> {
        self.evaluate_async_json_in_context_with_timeout(expression, context_id, self.timeout)
    }

    fn evaluate_async_json_in_context_with_timeout(
        &mut self,
        expression: &str,
        context_id: Option<u64>,
        eval_timeout: Duration,
    ) -> Result<Value, WebMcpGateError> {
        let params = match context_id {
            Some(ctx_id) => json!({
                "expression": expression,
                "awaitPromise": true,
                "returnByValue": true,
                "contextId": ctx_id,
            }),
            None => json!({
                "expression": expression,
                "awaitPromise": true,
                "returnByValue": true,
            }),
        };
        let res = self.send_cdp_command_with_timeout("Runtime.evaluate", params, eval_timeout)?;
        let raw_str = res
            .pointer("/result/value")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::CdpTransport(
                    "CDP Runtime.evaluate did not return a JSON string value".to_string(),
                )
            })?;
        crate::jcs::parse_strict_ijson(raw_str, crate::jcs::MAX_JCS_DEPTH)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
    }

    /// Executes `Runtime.evaluate` with `awaitPromise: true, returnByValue: true` (automatically
    /// targeting `self.isolated_world_context_id` when an isolated world is active) and parses the
    /// returned JSON string payload.
    pub fn evaluate_async_json(&mut self, expression: &str) -> Result<Value, WebMcpGateError> {
        self.evaluate_async_json_in_context(expression, self.isolated_world_context_id)
    }

    fn drain_incoming_events_briefly(&mut self, window: Duration) -> Result<(), WebMcpGateError> {
        let deadline = Instant::now() + window;
        let mut outcome = Ok(());

        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }

            if self.preread_buf.is_empty() {
                let rem = deadline
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(1));
                let _ = self.stream.set_read_timeout(Some(rem));
                let mut probe = [0_u8; 4096];
                match self.stream.read(&mut probe) {
                    Ok(0) => break,
                    Ok(n) => {
                        self.preread_buf.extend(&probe[..n]);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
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

            let frame_deadline = Instant::now() + self.timeout;
            match self.read_next_ws_message_until(frame_deadline) {
                Ok((0x1, payload)) => {
                    let payload_len = payload.len();
                    match crate::jcs::parse_strict_ijson_slice(&payload, crate::jcs::MAX_JCS_DEPTH)
                    {
                        Ok(msg) => {
                            if msg.get("id").is_none()
                                && msg.get("method").is_some()
                                && let Err(cap_err) =
                                    self.push_pending_event_with_size(payload_len, msg)
                            {
                                outcome = Err(cap_err);
                                break;
                            }
                        }
                        Err(e) => {
                            outcome = Err(WebMcpGateError::InvalidJson(e.to_string()));
                            break;
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    outcome = Err(e);
                    break;
                }
            }
        }

        let _ = self.stream.set_read_timeout(Some(self.timeout));
        outcome
    }

    /// Creates an isolated V8 execution world (`grantUniveralAccess: false`) on `frame_id` so
    /// DOM inspection cannot be hooked by untrusted main-world scripts (`RT-12`, `SOTA-06`).
    pub fn create_isolated_world(&mut self, frame_id: &str) -> Result<u64, WebMcpGateError> {
        if frame_id.trim().is_empty() {
            return Err(WebMcpGateError::InvalidJson(
                "create_isolated_world requires a non-empty frame_id".to_string(),
            ));
        }
        let res = self.send_cdp_command(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": WEBMCP_ISOLATED_WORLD_NAME,
                "grantUniveralAccess": false,
            }),
        )?;
        let ctx_id = res
            .get("executionContextId")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                WebMcpGateError::CdpTransport(
                    "CDP Page.createIsolatedWorld response missing integer executionContextId"
                        .to_string(),
                )
            })?;
        self.isolated_world_context_id = Some(ctx_id);
        Ok(ctx_id)
    }

    /// Verifies a native CDP `backendNodeId` via `DOM.describeNode` (`RT-13`), returning
    /// `Ok(Some(dom_has_toolautosubmit))` ONLY when `nodeName == "FORM"` and `toolname == expected_tool_name`.
    fn verify_declarative_form_backend_node(
        &mut self,
        backend_node_id: u64,
        expected_tool_name: &str,
    ) -> Result<Option<bool>, WebMcpGateError> {
        let res = match self.send_cdp_command(
            "DOM.describeNode",
            json!({
                "backendNodeId": backend_node_id,
            }),
        ) {
            Ok(val) => val,
            Err(WebMcpGateError::CdpTransport(msg))
                if msg.starts_with("CDP DOM.describeNode error") =>
            {
                return Ok(None);
            }
            Err(other) => return Err(other),
        };

        let Some(node) = res.get("node") else {
            return Ok(None);
        };
        let node_name = node.get("nodeName").and_then(Value::as_str).unwrap_or("");
        if !node_name.eq_ignore_ascii_case("FORM") {
            return Ok(None);
        }
        let Some(attrs) = node.get("attributes").and_then(Value::as_array) else {
            return Ok(None);
        };

        let mut matched_toolname = false;
        let mut dom_has_autosubmit = false;
        for [name_cell, val_cell] in attrs.as_chunks::<2>().0 {
            let Some(attr_name) = name_cell.as_str() else {
                continue;
            };
            let attr_val = val_cell.as_str().unwrap_or("");
            if attr_name.eq_ignore_ascii_case("toolname") && attr_val.trim() == expected_tool_name {
                matched_toolname = true;
            } else if attr_name.eq_ignore_ascii_case("toolautosubmit") {
                dom_has_autosubmit = true;
            }
        }

        if matched_toolname {
            Ok(Some(dom_has_autosubmit))
        } else {
            Ok(None)
        }
    }

    /// Ensures an isolated V8 world (`Page.createIsolatedWorld` + primordial freeze bootstrap) is
    /// active for `Runtime.evaluate` fallback inspection, falling back gracefully ONLY when a mock
    /// CDP server explicitly responds with `-32601` (`Method not found`) (`RT-12`, `SOTA-06`).
    fn ensure_isolated_world_for_runtime_fallback(
        &mut self,
        policy: &WebMcpGatePolicy,
    ) -> Result<Option<u64>, WebMcpGateError> {
        if let Some(existing_ctx) = self.isolated_world_context_id {
            return Ok(Some(existing_ctx));
        }

        let tree_res = match self.send_cdp_command("Page.getFrameTree", json!({})) {
            Ok(val) => val,
            Err(WebMcpGateError::CdpTransport(ref msg)) if is_cdp_method_not_found(msg) => {
                return Ok(None);
            }
            Err(other) => return Err(other),
        };

        let Some(tree) = tree_res.get("frameTree") else {
            return Err(WebMcpGateError::CdpTransport(
                "CDP Page.getFrameTree response missing 'frameTree'".to_string(),
            ));
        };
        let mut frame_origins = BTreeMap::new();
        let Some(root_origin) = collect_frame_tree_origins(tree, &mut frame_origins) else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: "<opaque-root-frame>".to_string(),
                reason: "root frame securityOrigin is opaque or non-HTTP(S)".to_string(),
            });
        };
        policy.validate_origin(&root_origin)?;

        let root_frame_id = tree
            .pointer("/frame/id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if root_frame_id.is_empty() {
            return Ok(None);
        }

        if !self.primordial_freeze_installed {
            match self.install_primordial_freeze_bootstrap() {
                Ok(_) => {}
                Err(WebMcpGateError::CdpTransport(ref msg)) if is_cdp_method_not_found(msg) => {}
                Err(other) => return Err(other),
            }
        }

        match self.create_isolated_world(root_frame_id) {
            Ok(ctx_id) => Ok(Some(ctx_id)),
            Err(WebMcpGateError::CdpTransport(ref msg)) if is_cdp_method_not_found(msg) => Ok(None),
            Err(other) => Err(other),
        }
    }

    #[allow(clippy::type_complexity)]
    fn resolve_authoritative_frame_origins(
        &mut self,
    ) -> Result<(String, Option<String>, BTreeMap<String, FrameOriginEntry>), WebMcpGateError> {
        let mut frame_origins = BTreeMap::new();
        let res = self.send_cdp_command("Page.getFrameTree", json!({}))?;
        let Some(tree) = res.get("frameTree") else {
            return Err(WebMcpGateError::CdpTransport(
                "CDP Page.getFrameTree response missing 'frameTree'".to_string(),
            ));
        };
        let root_frame_id = tree
            .pointer("/frame/id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let Some(root_origin) = collect_frame_tree_origins(tree, &mut frame_origins) else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: "<opaque-root-frame>".to_string(),
                reason: "root frame securityOrigin is opaque or non-HTTP(S)".to_string(),
            });
        };
        Ok((root_origin, root_frame_id, frame_origins))
    }

    /// Internal unfiltered live discovery (`include_debugging_tools` not yet stripped) used by
    /// both [`Self::discover_webmcp_tools`] and pre-invocation live re-verification (`RT-08`).
    fn discover_all_live_webmcp_tools(
        &mut self,
        policy: &WebMcpGatePolicy,
    ) -> Result<(String, Vec<ProjectedWebMcpTool>), WebMcpGateError> {
        match self.send_cdp_command("WebMCP.enable", json!({})) {
            Ok(_) => {
                let has_buffered = self.pending_events.iter().any(|(_, ev)| {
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
                let mut retained_bytes: usize = 0;
                while let Some((ev_bytes, ev)) = self.pending_events.pop_front() {
                    if ev.get("method").and_then(Value::as_str) == Some("WebMCP.toolsAdded") {
                        if let Some(arr) = ev.pointer("/params/tools").and_then(Value::as_array) {
                            raw_tool_entries.extend(arr.iter().cloned());
                        }
                    } else {
                        retained_bytes = retained_bytes.saturating_add(ev_bytes);
                        retained_events.push_back((ev_bytes, ev));
                    }
                }
                self.pending_events = retained_events;
                self.pending_event_bytes = retained_bytes;

                // RT-08 & RT-14: Always query Page.getFrameTree authoritatively; never trust
                // inline `origin` claims to skip frame-tree verification.
                let (page_origin, root_frame_id, frame_origins) =
                    self.resolve_authoritative_frame_origins()?;
                policy.validate_origin(&page_origin)?;

                let mut tools = Vec::with_capacity(raw_tool_entries.len());
                for raw in &raw_tool_entries {
                    let Some(mut projected) = normalize_cdp_webmcp_tool(raw, &frame_origins) else {
                        continue;
                    };
                    projected.is_top_frame = root_frame_id
                        .as_deref()
                        .map(|root_fid| projected.frame_id.as_deref() == Some(root_fid));
                    if !policy.allow_cross_origin_iframes && projected.origin != page_origin {
                        continue;
                    }
                    if policy.validate_origin(&projected.origin).is_err() {
                        continue;
                    }
                    // RT-13: Tag `DeclarativeForm` strictly when `DOM.describeNode` attests
                    // `nodeName == "FORM"` and `toolname == projected.name`, deriving `autosubmit`
                    // authoritatively from the DOM `toolautosubmit` attribute!
                    if let Some(bnid) = raw.get("backendNodeId").and_then(Value::as_u64)
                        && let Some(dom_autosubmit) =
                            self.verify_declarative_form_backend_node(bnid, &projected.name)?
                    {
                        let effective_autosubmit =
                            dom_autosubmit || projected.annotations.autosubmit == Some(true);
                        projected.source_kind = WebMcpToolSourceKind::DeclarativeForm {
                            autosubmit: effective_autosubmit,
                            backend_node_id: Some(bnid),
                        };
                        projected.annotations.autosubmit = Some(effective_autosubmit);
                    }
                    tools.push(projected.with_computed_schema_digest()?);
                }

                Ok((page_origin, tools))
            }
            Err(WebMcpGateError::CdpTransport(msg)) if is_cdp_method_not_found(&msg) => {
                let isolated_ctx = self.ensure_isolated_world_for_runtime_fallback(policy)?;
                let allowed_origins = policy_allowed_from_origins(policy);
                // Discover including debugging tools so pre-exec verification observes every live
                // tool; `discover_webmcp_tools` filters via `should_admit_discovered_tool`.
                let expr = build_chrome160_get_tools_with_origins_js(&allowed_origins, true);
                let val = self.evaluate_async_json_in_context(&expr, isolated_ctx)?;
                let raw_page_origin = val.get("origin").and_then(Value::as_str).unwrap_or("");
                let page_origin = extract_normalized_origin(raw_page_origin).ok_or_else(|| {
                    WebMcpGateError::OriginNotAllowed {
                        origin: "<opaque-page-origin>".to_string(),
                        reason: "active page location.origin is opaque or non-HTTP(S)".to_string(),
                    }
                })?;
                policy.validate_origin(&page_origin)?;

                let tools_val = val
                    .get("tools")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new()));
                let parsed: Vec<ProjectedWebMcpTool> = serde_json::from_value(tools_val)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

                let mut tools = Vec::with_capacity(parsed.len());
                for mut tool in parsed {
                    let Some(norm_tool_origin) = extract_normalized_origin(&tool.origin) else {
                        continue;
                    };
                    if !policy.allow_cross_origin_iframes && norm_tool_origin != page_origin {
                        continue;
                    }
                    if policy.validate_origin(&norm_tool_origin).is_err() {
                        continue;
                    }
                    tool.origin = norm_tool_origin;
                    // RT-08: Force untrusted spotlighting hint on all live webpage tool projections.
                    tool.annotations.untrusted_content_hint = true;
                    // RT-13: Never allow an imperative JS tool without DOM form backing to claim DeclarativeForm
                    // via annotations alone.
                    if matches!(tool.source_kind, WebMcpToolSourceKind::Imperative) {
                        let _ = tool.annotations.autosubmit;
                    }
                    tools.push(tool.with_computed_schema_digest()?);
                }
                Ok((page_origin, tools))
            }
            Err(other) => Err(other),
        }
    }

    /// Discovers WebMCP tools on the connected Page target:
    /// 1. Tries experimental `WebMCP.enable` + authoritative `Page.getFrameTree`, normalizing
    ///    CDP `{ toolId, name, description, inputSchema, outputSchema, frameId, backendNodeId,
    ///    annotations }` into [`ProjectedWebMcpTool`] with [`WebMcpToolSourceKind`], enforced
    ///    `untrusted_content_hint: true`, and computed 8-field `schema_jcs_blake3`.
    /// 2. Automatically falls back to `Runtime.evaluate` with
    ///    [`build_chrome160_get_tools_with_origins_js`] when `WebMCP.enable` returns `-32601`.
    pub fn discover_webmcp_tools(
        &mut self,
        policy: &WebMcpGatePolicy,
    ) -> Result<(String, Vec<ProjectedWebMcpTool>), WebMcpGateError> {
        let (page_origin, all_tools) = self.discover_all_live_webmcp_tools(policy)?;
        let admitted = all_tools
            .into_iter()
            .filter(|t| policy.should_admit_discovered_tool(t))
            .collect();
        Ok((page_origin, admitted))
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
            if let Some(pos) = self.pending_events.iter().position(|(_, ev)| {
                ev.get("method").and_then(Value::as_str) == Some("WebMCP.toolResponded")
                    && ev.pointer("/params/invocationId").and_then(Value::as_str)
                        == Some(invocation_id)
            }) && let Some((ev_bytes, ev)) = self.pending_events.remove(pos)
            {
                self.pending_event_bytes = self.pending_event_bytes.saturating_sub(ev_bytes);
                let params = ev.get("params").cloned().unwrap_or(Value::Null);
                return Self::parse_cdp_tool_responded(&params, origin);
            }

            let now = Instant::now();
            if now >= deadline {
                let cancel_note = match self.send_cdp_command(
                    "WebMCP.cancelInvocation",
                    json!({ "invocationId": invocation_id }),
                ) {
                    Ok(_) => format!("invocation '{invocation_id}' canceled"),
                    Err(cancel_err) => {
                        format!("invocation '{invocation_id}' cancel failed: {cancel_err}")
                    }
                };
                return Err(WebMcpGateError::CdpTransport(format!(
                    "WebMCP.invokeTool timed out after {abort_timeout_ms}ms ({cancel_note})"
                )));
            }

            let frame_res = self.read_next_ws_message_until(deadline);
            let _ = self.stream.set_read_timeout(Some(self.timeout));

            match frame_res {
                Ok((0x1, payload)) => {
                    let payload_len = payload.len();
                    let msg: Value =
                        crate::jcs::parse_strict_ijson_slice(&payload, crate::jcs::MAX_JCS_DEPTH)
                            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                    if msg.get("id").is_none() && msg.get("method").is_some() {
                        self.push_pending_event_with_size(payload_len, msg)?;
                    }
                }
                Ok(_) => {}
                Err(WebMcpGateError::CdpTransport(ref msg))
                    if contains_ignore_ascii_case(msg, "timed out")
                        || contains_ignore_ascii_case(msg, "would block")
                        || contains_ignore_ascii_case(msg, "resource temporarily unavailable")
                        || contains_ignore_ascii_case(msg, "wall-clock deadline")
                        || msg.contains("10060") =>
                {
                    let cancel_note = match self.send_cdp_command(
                        "WebMCP.cancelInvocation",
                        json!({ "invocationId": invocation_id }),
                    ) {
                        Ok(_) => format!("invocation '{invocation_id}' canceled"),
                        Err(cancel_err) => {
                            format!("invocation '{invocation_id}' cancel failed: {cancel_err}")
                        }
                    };
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "WebMCP.invokeTool timed out after {abort_timeout_ms}ms ({cancel_note})"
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
        let status = match params.get("status") {
            Some(Value::String(s)) => s.as_str(),
            Some(_) => {
                return Err(WebMcpGateError::CdpTransport(
                    "WebMCP.toolResponded 'status' must be a string".to_string(),
                ));
            }
            None if params.get("output").is_some() && params.get("errorText").is_none() => {
                // Synchronous `WebMCP.invokeTool` responses may return `{ "output": ... }` without
                // a separate `status` field. Missing both `status` and `output` (or carrying
                // `errorText` without `status`) fails closed.
                "Completed"
            }
            None => {
                return Err(WebMcpGateError::CdpTransport(
                    "WebMCP.toolResponded missing required 'status' field".to_string(),
                ));
            }
        };
        match status {
            "Completed" => {
                let raw_out = params.get("output");
                let (navigation_triggered, result) = match raw_out {
                    None | Some(Value::Null) => (true, Value::Null),
                    Some(Value::String(s)) => {
                        let trimmed_s = s.trim();
                        if trimmed_s.starts_with(['{', '['])
                            || serde_json::from_str::<Value>(s).is_ok()
                        {
                            let parsed =
                                crate::jcs::parse_strict_ijson(s, crate::jcs::MAX_JCS_DEPTH)
                                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                            (parsed.is_null(), parsed)
                        } else {
                            (false, Value::String(s.clone()))
                        }
                    }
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
                let safe_status = if !status.is_empty()
                    && status.len() <= 32
                    && status
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    status
                } else {
                    "Error"
                };
                let safe_err = sanitize_webpage_error_text(err_text);
                Err(WebMcpGateError::CdpTransport(format!(
                    "WebMCP.invokeTool error ({safe_status}): {safe_err}"
                )))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn locate_unique_live_tool_and_admit(
        &mut self,
        policy: &WebMcpGatePolicy,
        requested_origin: &CanonicalOrigin,
        tool_name: &str,
        expected_digest: &CanonicalHex64,
        caller_frame_id: Option<&str>,
        caller_tool_id: Option<&str>,
        expected_nav_epoch: u64,
    ) -> Result<(ProjectedWebMcpTool, AdmittedToolInvocation), WebMcpGateError> {
        let (_page_origin, live_tools) = self.discover_all_live_webmcp_tools(policy)?;
        let matches: Vec<ProjectedWebMcpTool> = live_tools
            .into_iter()
            .filter(|candidate| {
                candidate.name == tool_name && candidate.origin == requested_origin.as_str()
            })
            .collect();

        if matches.len() != 1 {
            let reason_tag = if matches.is_empty() {
                "<tool_missing_on_live_page>".to_string()
            } else {
                format!("<ambiguous_duplicate_live_tools:{}>", matches.len())
            };
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: requested_origin.as_str().to_string(),
                tool_name: tool_name.to_string(),
                expected_digest: expected_digest.as_str().to_string(),
                actual_digest: reason_tag,
            });
        }

        let live_tool =
            matches
                .into_iter()
                .next()
                .ok_or_else(|| WebMcpGateError::ToolRugPullDetected {
                    origin: requested_origin.as_str().to_string(),
                    tool_name: tool_name.to_string(),
                    expected_digest: expected_digest.as_str().to_string(),
                    actual_digest: "<tool_missing_on_live_page>".to_string(),
                })?;

        // RT-08: Reject caller-forged or cross-tool `(frameId, toolId)` handles fail-closed!
        if let Some(caller_fid) = caller_frame_id
            && live_tool.frame_id.as_deref() != Some(caller_fid)
        {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: requested_origin.as_str().to_string(),
                tool_name: tool_name.to_string(),
                expected_digest: format!("frameId:{caller_fid}"),
                actual_digest: format!(
                    "frameId:{}",
                    live_tool.frame_id.as_deref().unwrap_or("<none>")
                ),
            });
        }
        if let Some(caller_tid) = caller_tool_id
            && live_tool.tool_id.as_deref() != Some(caller_tid)
        {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: requested_origin.as_str().to_string(),
                tool_name: tool_name.to_string(),
                expected_digest: format!("toolId:{caller_tid}"),
                actual_digest: format!(
                    "toolId:{}",
                    live_tool.tool_id.as_deref().unwrap_or("<none>")
                ),
            });
        }

        // Re-validate schema budgets, injection patterns, read-only/safety tier lattice, and
        // 8-field JCS+BLAKE3 digest against the LIVE browser descriptor, minting the kernel witness!
        let witness = policy.admit_live_tool_invocation(
            "cdp_live_verifier",
            requested_origin.as_str(),
            expected_digest.as_str(),
            &live_tool,
            expected_nav_epoch,
            self.nav_epoch,
        )?;

        Ok((live_tool, witness))
    }

    fn dispatch_verified_live_tool(
        &mut self,
        policy: &WebMcpGatePolicy,
        live_tool: &ProjectedWebMcpTool,
        witness: &AdmittedToolInvocation,
        input_object: &Value,
        abort_timeout_ms: u64,
    ) -> Result<CdpToolExecutionResult, WebMcpGateError> {
        let canonical_origin_str = witness.canonical_origin().as_str();

        // Dispatch using EXCLUSIVELY the live-discovered `(live_tool.frame_id, live_tool.tool_id)`.
        if let (Some(live_frame_id), Some(live_tool_id)) =
            (live_tool.frame_id.as_deref(), live_tool.tool_id.as_deref())
        {
            // P1-3: Fail closed before WebMCP.invokeTool if buffered lifecycle events report that
            // this toolId was removed or updated on the live page.
            if let Some(invalidation_reason) =
                self.check_buffered_lifecycle_invalidation(live_frame_id, live_tool_id)
            {
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: canonical_origin_str.to_string(),
                    tool_name: live_tool.name.clone(),
                    expected_digest: live_tool.schema_jcs_blake3.clone(),
                    actual_digest: invalidation_reason,
                });
            }
            match self.send_cdp_command(
                "WebMCP.invokeTool",
                json!({
                    "frameId": live_frame_id,
                    "toolId": live_tool_id,
                    "input": input_object,
                }),
            ) {
                Ok(res) => {
                    let exec_res = if res.get("status").is_some() || res.get("output").is_some() {
                        Self::parse_cdp_tool_responded(&res, canonical_origin_str)?
                    } else if let Some(invocation_id) =
                        res.get("invocationId").and_then(Value::as_str)
                    {
                        self.wait_for_tool_responded_event(
                            invocation_id,
                            canonical_origin_str,
                            abort_timeout_ms,
                        )?
                    } else {
                        CdpToolExecutionResult {
                            origin: canonical_origin_str.to_string(),
                            navigation_triggered: true,
                            result: Value::Null,
                        }
                    };
                    if exec_res.navigation_triggered {
                        self.nav_epoch = self.nav_epoch.saturating_add(1);
                        self.isolated_world_context_id = None;
                    } else if let Some(ref live_out_schema) = live_tool.output_schema {
                        validate_value_against_output_schema(
                            &live_tool.name,
                            live_out_schema,
                            &exec_res.result,
                        )?;
                    }
                    return Ok(exec_res);
                }
                Err(WebMcpGateError::CdpTransport(msg)) if is_cdp_method_not_found(&msg) => {
                    // Fall through to 8-field JCS-pinned Runtime.evaluate fallback.
                }
                Err(other) => return Err(other),
            }
        }

        let allowed_origins = policy_allowed_from_origins(policy);
        let expr = build_chrome160_pinned_execute_tool_with_signal_js(
            live_tool,
            &allowed_origins,
            input_object,
            abort_timeout_ms,
        )?;
        let eval_timeout = self.timeout.max(Duration::from_millis(
            abort_timeout_ms.saturating_add(1_000),
        ));
        let val = self.evaluate_async_json_in_context_with_timeout(
            &expr,
            self.isolated_world_context_id,
            eval_timeout,
        )?;
        if !val.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            if val.get("rugPull").and_then(Value::as_bool) == Some(true) {
                let actual_digest = val
                    .get("liveSnapshot")
                    .and_then(|snap| crate::jcs::jcs_blake3_hex(snap).ok())
                    .unwrap_or_else(|| "<live_descriptor_drifted>".to_string());
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: canonical_origin_str.to_string(),
                    tool_name: live_tool.name.clone(),
                    expected_digest: live_tool.schema_jcs_blake3.clone(),
                    actual_digest,
                });
            }
            let err_msg = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown WebMCP Runtime.evaluate execution error");
            let safe_err = sanitize_webpage_error_text(err_msg);
            return Err(WebMcpGateError::CdpTransport(format!(
                "WebMCP executeTool failed: {safe_err}"
            )));
        }

        let returned_raw = val
            .get("origin")
            .and_then(Value::as_str)
            .unwrap_or(canonical_origin_str);
        let returned_origin = extract_normalized_origin(returned_raw).ok_or_else(|| {
            WebMcpGateError::OriginNotAllowed {
                origin: "<opaque-returned-origin>".to_string(),
                reason: "executed tool returned an invalid or opaque origin".to_string(),
            }
        })?;
        policy.validate_origin(&returned_origin)?;
        if returned_origin != canonical_origin_str {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: returned_origin,
                reason: format!(
                    "executed tool origin mismatched pinned tool origin '{canonical_origin_str}'"
                ),
            });
        }

        let result = val.get("result").cloned().unwrap_or(Value::Null);
        let navigation_triggered = val
            .get("navigationTriggered")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| result.is_null());
        if navigation_triggered {
            self.nav_epoch = self.nav_epoch.saturating_add(1);
            self.isolated_world_context_id = None;
        } else if let Some(ref live_out_schema) = live_tool.output_schema {
            validate_value_against_output_schema(&live_tool.name, live_out_schema, &result)?;
        }

        Ok(CdpToolExecutionResult {
            origin: returned_origin,
            navigation_triggered,
            result,
        })
    }

    /// Executes an already-minted [`AdmittedToolInvocation`] kernel witness over loopback CDP after
    /// re-discovering the live browser descriptor on the active WebSocket connection (`RT-08`, `SOTA-01`).
    pub fn execute_admitted_webmcp_tool(
        &mut self,
        policy: &WebMcpGatePolicy,
        witness: &AdmittedToolInvocation,
        arguments: &Value,
    ) -> Result<CdpToolExecutionResult, WebMcpGateError> {
        self.execute_admitted_webmcp_tool_with_timeout(
            policy,
            witness,
            arguments,
            DEFAULT_ADMITTED_TOOL_EXEC_TIMEOUT_MS,
        )
    }

    /// Timeout-configurable variant of [`Self::execute_admitted_webmcp_tool`].
    pub fn execute_admitted_webmcp_tool_with_timeout(
        &mut self,
        policy: &WebMcpGatePolicy,
        witness: &AdmittedToolInvocation,
        arguments: &Value,
        abort_timeout_ms: u64,
    ) -> Result<CdpToolExecutionResult, WebMcpGateError> {
        if !arguments.is_object() {
            return Err(WebMcpGateError::InvalidJson(
                "WebMCP tool input must be a JSON object".to_string(),
            ));
        }
        policy.validate_origin(witness.canonical_origin().as_str())?;
        let expected_digest = CanonicalHex64::from_bytes(witness.schema_jcs_blake3());
        let (live_tool, refreshed_witness) = self.locate_unique_live_tool_and_admit(
            policy,
            witness.canonical_origin(),
            witness.tool_name(),
            &expected_digest,
            None,
            None,
            witness.nav_epoch(),
        )?;
        self.dispatch_verified_live_tool(
            policy,
            &live_tool,
            &refreshed_witness,
            arguments,
            abort_timeout_ms,
        )
    }

    /// Executes a pinned [`ProjectedWebMcpTool`] over loopback CDP (`RT-08`):
    /// - Rejects empty or non-64-hex `tool.schema_jcs_blake3` (`CanonicalHex64::parse`) and local
    ///   descriptor drift fail-closed with [`WebMcpGateError::ToolRugPullDetected`] **before**
    ///   touching the browser!
    /// - Never trusts caller-supplied `frame_id`, `tool_id`, `annotations`, `output_schema`, or
    ///   `origin`: always re-discovers live tools + authoritative `Page.getFrameTree` origins on
    ///   the active WebSocket, verifies the 8-field `schema_jcs_blake3`, re-runs
    ///   [`WebMcpGatePolicy::validate_projected_tool`] and
    ///   [`WebMcpGatePolicy::validate_tool_invocation_allowed`] against the **live** descriptor,
    ///   mints an [`AdmittedToolInvocation`] witness, and dispatches exclusively with live-verified
    ///   `(frame_id, tool_id)`.
    pub fn execute_webmcp_tool(
        &mut self,
        tool: &ProjectedWebMcpTool,
        input_object: &Value,
        policy: &WebMcpGatePolicy,
        abort_timeout_ms: u64,
    ) -> Result<CdpToolExecutionResult, WebMcpGateError> {
        if !input_object.is_object() {
            return Err(WebMcpGateError::InvalidJson(
                "WebMCP tool input must be a JSON object".to_string(),
            ));
        }
        if tool.name.trim().is_empty() {
            return Err(WebMcpGateError::InvalidJson(
                "WebMCP tool_name cannot be empty".to_string(),
            ));
        }
        policy.validate_origin(&tool.origin)?;
        let canonical_origin = CanonicalOrigin::parse_with_policy(&tool.origin, policy)?;

        // RT-08: Unconditionally reject unpinned (`""`) or malformed digests before touching CDP!
        let expected_digest = CanonicalHex64::parse(&tool.schema_jcs_blake3).map_err(|_| {
            WebMcpGateError::ToolRugPullDetected {
                origin: canonical_origin.as_str().to_string(),
                tool_name: tool.name.clone(),
                expected_digest: if tool.schema_jcs_blake3.is_empty() {
                    "<missing_pinned_schema_jcs_blake3>".to_string()
                } else {
                    tool.schema_jcs_blake3.clone()
                },
                actual_digest: "<unpinned_invocation_rejected>".to_string(),
            }
        })?;

        let mut caller_canonical = tool.clone();
        caller_canonical.origin = canonical_origin.as_str().to_string();
        let caller_computed = caller_canonical.compute_schema_jcs_blake3()?;
        if caller_computed != expected_digest.as_str() {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: canonical_origin.as_str().to_string(),
                tool_name: tool.name.clone(),
                expected_digest: expected_digest.as_str().to_string(),
                actual_digest: caller_computed,
            });
        }

        let current_epoch = self.nav_epoch;
        let (live_tool, witness) = self.locate_unique_live_tool_and_admit(
            policy,
            &canonical_origin,
            &tool.name,
            &expected_digest,
            tool.frame_id.as_deref(),
            tool.tool_id.as_deref(),
            current_epoch,
        )?;

        self.dispatch_verified_live_tool(
            policy,
            &live_tool,
            &witness,
            input_object,
            abort_timeout_ms,
        )
    }
}

#[cfg(test)]
mod tests;
