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


mod client;
mod client_webmcp;
mod discovery;
mod error_channel;
mod js_builders;
mod ws_frame;

pub use self::client::LoopbackCdpClient;
pub use self::discovery::{
    discover_loopback_page_targets, probe_loopback_cdp_browser, resolve_active_page_cdp_endpoint,
};
pub use self::js_builders::{
    build_chrome160_execute_tool_js, build_chrome160_execute_tool_with_signal_js,
    build_chrome160_get_tools_js, build_chrome160_get_tools_with_origins_js,
    policy_allowed_from_origins,
};
pub use self::ws_frame::{
    compute_sec_websocket_accept, encode_client_ws_frame, encode_client_ws_pong_frame,
    encode_client_ws_text_frame, read_server_ws_frame,
};

#[cfg(test)]
#[allow(unused_imports)]
use self::{
    client::*, discovery::*, error_channel::*, js_builders::*, ws_frame::*,
};
#[cfg(test)]
#[allow(unused_imports)]
use std::collections::{BTreeMap, VecDeque};
#[cfg(test)]
#[allow(unused_imports)]
use std::io::{Read, Write};
#[cfg(test)]
#[allow(unused_imports)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
#[cfg(test)]
#[allow(unused_imports)]
use std::time::{Duration, Instant};
#[cfg(test)]
#[allow(unused_imports)]
use serde_json::json;
#[cfg(test)]
#[allow(unused_imports)]
use crate::error::WebMcpGateError;
#[cfg(test)]
#[allow(unused_imports)]
use crate::policy::{
    FORBIDDEN_STANDARD_PORTS, ProjectedWebMcpTool, ValidatedLoopbackCdpEndpoint, WebMcpGatePolicy,
    WebMcpToolAnnotations, WebMcpToolSourceKind,
};
#[cfg(test)]
#[allow(unused_imports)]
use crate::sanitizer::{sanitize_untrusted_error_channel, validate_value_against_output_schema};
#[cfg(test)]
#[allow(unused_imports)]
use crate::types::{CanonicalHex64, CanonicalOrigin};
#[cfg(test)]
#[allow(unused_imports)]
use crate::unicode_guard::{contains_ignore_ascii_case, starts_with_ignore_ascii_case};
#[cfg(test)]
#[allow(unused_imports)]
use crate::verified_kernel::capabilities::AdmittedToolInvocation;

use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_WS_FRAGMENTS: usize = 1_024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_WS_HANDSHAKE_HEADER_BYTES: usize = 8 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_BUFFERED_CDP_EVENTS: usize = 1_024;
/// Maximum sticky `(frame_id, tool_id)` rug-pull lifecycle tombstones retained per CDP client (`RT2-19`).
pub const MAX_INVALIDATED_TOMBSTONES: usize = 4_096;
/// Maximum cumulative byte footprint of asynchronous CDP notifications buffered in memory (`RT-35`).
pub const MAX_BUFFERED_CDP_EVENT_BYTES: usize = 8 * 1024 * 1024;
const RFC6455_WEBSOCKET_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const DEFAULT_ADMITTED_TOOL_EXEC_TIMEOUT_MS: u64 = 15_000;
const MAX_WEBPAGE_ERROR_PREFLIGHT_BYTES: usize = 4_096;

/// Isolated V8 `DOMWrapperWorld` name used for DOM/origin/declarative-form inspection (`RT-12`, `SOTA-06`).
pub const WEBMCP_ISOLATED_WORLD_NAME: &str = "webmcp_gate_isolated_v1";

/// Primordial-freezing bootstrap script installed into [`WEBMCP_ISOLATED_WORLD_NAME`] via
/// `Page.addScriptToEvaluateOnNewDocument` AND evaluated immediately inside every newly created
/// isolated world (`RT2-21`, `SOTA-06`).
pub const PRIMORDIAL_FREEZE_BOOTSTRAP_JS: &str = r#"(() => {
  'use strict';
  const freeze = Object.freeze;
  const targets = [
    Object,
    Object.prototype,
    Array,
    Array.prototype,
    Function,
    Function.prototype,
    String,
    String.prototype,
    Set,
    Set.prototype,
    Map,
    Map.prototype,
    Promise,
    Promise.prototype,
    JSON,
    Reflect,
    typeof URL !== 'undefined' ? URL : null,
    typeof URL !== 'undefined' ? URL.prototype : null,
    typeof Element !== 'undefined' ? Element.prototype : null,
    typeof Document !== 'undefined' ? Document.prototype : null,
    typeof Node !== 'undefined' ? Node.prototype : null,
    typeof AbortController !== 'undefined' ? AbortController : null,
    typeof AbortController !== 'undefined' ? AbortController.prototype : null,
    typeof DOMException !== 'undefined' ? DOMException : null,
    typeof DOMException !== 'undefined' ? DOMException.prototype : null,
  ];
  for (const t of targets) {
    if (t) {
      try { freeze(t); } catch (_) {}
    }
  }
  try {
    if (typeof globalThis !== 'undefined') {
      for (const timerName of ['setTimeout', 'clearTimeout']) {
        const desc = Object.getOwnPropertyDescriptor(globalThis, timerName);
        if (desc && desc.configurable && typeof globalThis[timerName] === 'function') {
          Object.defineProperty(globalThis, timerName, {
            value: globalThis[timerName],
            writable: false,
            configurable: false,
            enumerable: desc.enumerable,
          });
        }
      }
    }
  } catch (_) {}
  return 'ok';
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


#[cfg(test)]
mod tests;
