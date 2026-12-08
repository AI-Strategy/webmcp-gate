use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::policy::{ProjectedWebMcpTool, WebMcpGatePolicy, WebMcpToolSourceKind};
use crate::sanitizer::validate_value_against_output_schema;
use crate::types::{CanonicalHex64, CanonicalOrigin};
use crate::unicode_guard::contains_ignore_ascii_case;
use crate::verified_kernel::capabilities::AdmittedToolInvocation;

use super::client::LoopbackCdpClient;
use super::discovery::extract_normalized_origin;
use super::error_channel::{
    FrameOriginEntry, collect_frame_tree_origins, is_cdp_method_not_found,
    normalize_cdp_webmcp_tool, sanitize_webpage_error_text,
};
use super::js_builders::{
    build_chrome160_get_tools_with_origins_js, build_chrome160_pinned_execute_tool_with_signal_js,
    policy_allowed_from_origins,
};
use super::{CdpToolExecutionResult, DEFAULT_ADMITTED_TOOL_EXEC_TIMEOUT_MS};

impl LoopbackCdpClient {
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

    pub(super) fn parse_cdp_tool_responded(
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
