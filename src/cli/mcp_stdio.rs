use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use webmcp_gate::build_mcp_elicitation_create_hitl_request;
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::jcs::{MAX_JCS_DEPTH, parse_strict_ijson};
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::skills::{
    handle_prompts_get_with_forbidden, handle_prompts_list, handle_resources_read,
    handle_signed_skills_get, try_handle_resources_list, try_handle_signed_skills_list,
    try_mcp_skills_capabilities_for_version,
};
use webmcp_gate::types::CanonicalCallerId;

use super::env_config::load_policy_from_env;
use super::mcp_gates::enforce_universal_mcp_caller_gate;
use super::mcp_handlers::dispatch_mcp_tool;
use super::mcp_schemas::{build_mcp_tools_list_for_version, negotiate_protocol_version};
use super::mcp_summary::render_tool_markdown_summary;
use super::session::{McpSessionState, current_server_now_unix};
use super::{MAX_MCP_STDIN_LINE_BYTES, is_known_mcp_tool};

pub(super) fn handle_mcp_request(
    req: &Value,
    policy: &WebMcpGatePolicy,
    session: &mut McpSessionState,
) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned();

    if method == "notifications/initialized" || id.is_none() {
        return None;
    }

    let result = match method {
        "initialize" => {
            // RT2-17: Once protocol version and elicitation capabilities are negotiated for this
            // session, lock them so subsequent unauthenticated `initialize` calls cannot downgrade
            // `negotiated_protocol_version` (e.g., to `2024-11-05`) or strip HITL elicitation.
            let negotiated = if session.initialize_locked {
                session.negotiated_protocol_version
            } else {
                let negotiated = negotiate_protocol_version(req);
                session.negotiated_protocol_version = negotiated;
                session.client_supports_elicitation = req
                    .pointer("/params/capabilities/elicitation")
                    .is_some_and(|v| !v.is_null());
                session.initialize_locked = true;
                negotiated
            };
            try_mcp_skills_capabilities_for_version(negotiated)
                .map(|capabilities| {
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": capabilities,
                        "serverInfo": {
                            "name": "webmcp-gate",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    })
                })
                .map_err(|e| (-32603, e.to_string()))
        }
        "ping" => Ok(json!({})),
        "skills/list" => {
            let now_unix = current_server_now_unix(session).unwrap_or(1_790_000_000);
            try_handle_signed_skills_list(&session.gate_signer, now_unix)
        }
        "skills/get" => {
            let now_unix = current_server_now_unix(session).unwrap_or(1_790_000_000);
            let params = req.get("params").unwrap_or(&Value::Null);
            let target = params
                .get("uri")
                .or_else(|| params.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            handle_signed_skills_get(target, &session.gate_signer, now_unix)
        }
        "resources/list" => try_handle_resources_list(),
        "resources/templates/list" => Ok(json!({ "resourceTemplates": [] })),
        "resources/read" => {
            let uri = req
                .pointer("/params/uri")
                .and_then(Value::as_str)
                .unwrap_or("");
            handle_resources_read(uri)
        }
        "prompts/list" => Ok(handle_prompts_list()),
        "prompts/get" => {
            let name = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match enforce_universal_mcp_caller_gate("prompts/get", &args, policy, session) {
                Ok(Some(bound_caller)) => {
                    if let Some(obj) = args.as_object_mut()
                        && obj.get("caller_id").is_none_or(Value::is_null)
                    {
                        obj.insert("caller_id".to_string(), Value::String(bound_caller));
                    }
                    let canonical_forbidden: BTreeSet<String> = policy
                        .canonical_forbidden_callers()
                        .into_iter()
                        .map(CanonicalCallerId::into_inner)
                        .collect();
                    handle_prompts_get_with_forbidden(name, &args, &canonical_forbidden)
                }
                Ok(None) => {
                    let canonical_forbidden: BTreeSet<String> = policy
                        .canonical_forbidden_callers()
                        .into_iter()
                        .map(CanonicalCallerId::into_inner)
                        .collect();
                    handle_prompts_get_with_forbidden(name, &args, &canonical_forbidden)
                }
                Err(e) => Err((
                    i32::try_from(e.jsonrpc_error_code()).unwrap_or(-32603),
                    e.to_string(),
                )),
            }
        }
        "tools/list" => Ok(build_mcp_tools_list_for_version(
            session.negotiated_protocol_version,
        )),
        "tools/call" => {
            let tool_name = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !is_known_mcp_tool(tool_name) {
                Err((-32602, format!("Unknown MCP tool '{tool_name}'")))
            } else {
                let args = req
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                match dispatch_mcp_tool(tool_name, &args, policy, session) {
                    Ok(data) => {
                        let summary_md = render_tool_markdown_summary(tool_name, &data);
                        let data_json = match serde_json::to_string(&data) {
                            Ok(s) => s,
                            Err(err) => {
                                return Some(json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {
                                        "code": -32603,
                                        "message": format!("Failed to serialize MCP tool '{tool_name}' response: {err}")
                                    }
                                }));
                            }
                        };
                        let mut payload = json!({
                            "content": [
                                { "type": "text", "text": summary_md },
                                { "type": "text", "text": data_json }
                            ],
                            "isError": false
                        });
                        if session.negotiated_protocol_version >= "2025-06-18"
                            && let Some(obj) = payload.as_object_mut()
                        {
                            obj.insert("structuredContent".to_string(), data);
                        }
                        Ok(payload)
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        let mut content = vec![
                            json!({ "type": "text", "text": format!("### Error (`{tool_name}`)\n- {msg}") }),
                        ];
                        if session.negotiated_protocol_version >= "2025-11-25"
                            && session.client_supports_elicitation
                            && let WebMcpGateError::HitlApprovalRequired {
                                ref origin,
                                ref tool_name,
                                ref reason,
                            } = err
                        {
                            let fallback_digest =
                                blake3::hash(format!("{origin}\0{tool_name}\0{reason}").as_bytes())
                                    .to_hex()
                                    .to_string();
                            let action_digest = session
                                .registry
                                .inspect_tool(origin, tool_name)
                                .map(|t| t.schema_jcs_blake3.as_str())
                                .unwrap_or(fallback_digest.as_str());
                            let elicitation_id = id
                                .clone()
                                .map(|v| json!(format!("elicit-{v}")))
                                .unwrap_or_else(|| json!("elicit-hitl-1"));
                            if let Ok(elicitation_req) = build_mcp_elicitation_create_hitl_request(
                                elicitation_id,
                                origin,
                                tool_name,
                                action_digest,
                                0,
                                reason,
                                policy,
                            ) && let Ok(serialized_elicit) =
                                serde_json::to_string(&elicitation_req)
                            {
                                content.push(json!({
                                    "type": "text",
                                    "text": serialized_elicit
                                }));
                            }
                        }
                        // Per MCP 2025-06-18/2025-11-25, NEVER emit structuredContent when isError is true.
                        Ok(json!({
                            "content": content,
                            "isError": true
                        }))
                    }
                }
            }
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BoundedJsonRpcLine {
    Eof,
    Line(String),
    Oversize { observed_bytes: usize },
    InvalidUtf8,
}

/// Reads a single `\n`-delimited JSON-RPC line from `reader` without ever allocating more than
/// `max_bytes` (+ 1 byte for `\r\n` normalization), draining oversize lines in constant memory
/// via `BufRead::fill_buf` / `consume` so lines exceeding `4 MiB` return JSON-RPC `-32600` cleanly
/// without OOM or framing desynchronization (`RT-35`).
pub(super) fn read_bounded_jsonrpc_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<BoundedJsonRpcLine> {
    let mut buf: Vec<u8> = Vec::new();
    let mut oversize = false;
    let mut total_bytes: usize = 0;

    loop {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            if total_bytes == 0 {
                return Ok(BoundedJsonRpcLine::Eof);
            }
            break;
        }

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let (line_chunk, found_newline, consume_count) = match newline_pos {
            Some(pos) => (&available[..pos], true, pos + 1),
            None => (available, false, available.len()),
        };

        total_bytes = total_bytes.saturating_add(line_chunk.len());
        if !oversize {
            let allowed_with_cr = max_bytes.saturating_add(1);
            if buf.len().saturating_add(line_chunk.len()) <= allowed_with_cr {
                buf.extend_from_slice(line_chunk);
            } else {
                oversize = true;
                buf.clear();
                buf.shrink_to_fit();
            }
        }

        reader.consume(consume_count);
        if found_newline {
            break;
        }
    }

    if !oversize {
        if buf.last() == Some(&b'\r') {
            let _ = buf.pop();
        }
        if buf.len() > max_bytes {
            oversize = true;
            buf.clear();
            buf.shrink_to_fit();
        }
    }

    if oversize {
        return Ok(BoundedJsonRpcLine::Oversize {
            observed_bytes: total_bytes,
        });
    }

    match String::from_utf8(buf) {
        Ok(line) => Ok(BoundedJsonRpcLine::Line(line)),
        Err(_) => Ok(BoundedJsonRpcLine::InvalidUtf8),
    }
}

pub(super) fn write_jsonrpc_error_line<W: Write>(stdout: &mut W, code: i32, message: &str) -> bool {
    let err_resp = json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {
            "code": code,
            "message": message
        }
    });
    match serde_json::to_string(&err_resp) {
        Ok(encoded) => writeln!(stdout, "{encoded}").is_ok() && stdout.flush().is_ok(),
        Err(_) => false,
    }
}

pub(super) fn run_mcp_stdio_with_io<R: BufRead, W: Write>(
    reader: &mut R,
    stdout: &mut W,
    policy: &WebMcpGatePolicy,
    session: &mut McpSessionState,
) -> i32 {
    loop {
        match read_bounded_jsonrpc_line(reader, MAX_MCP_STDIN_LINE_BYTES) {
            Ok(BoundedJsonRpcLine::Eof) => break,
            Err(err) => {
                eprintln!("webmcp-gate MCP stdin read error: {err}");
                return 1;
            }
            Ok(BoundedJsonRpcLine::Oversize { observed_bytes }) => {
                if !write_jsonrpc_error_line(
                    stdout,
                    -32600,
                    &format!(
                        "MCP JSON-RPC line ({observed_bytes} bytes) exceeds maximum {MAX_MCP_STDIN_LINE_BYTES} bytes"
                    ),
                ) {
                    return 1;
                }
            }
            Ok(BoundedJsonRpcLine::InvalidUtf8) => {
                if !write_jsonrpc_error_line(
                    stdout,
                    -32700,
                    "MCP JSON-RPC line contains invalid UTF-8 bytes",
                ) {
                    return 1;
                }
            }
            Ok(BoundedJsonRpcLine::Line(line)) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let req = match parse_strict_ijson(trimmed, MAX_JCS_DEPTH) {
                    Ok(v) => v,
                    Err(e) => {
                        if !write_jsonrpc_error_line(
                            stdout,
                            -32700,
                            &format!("Invalid JSON-RPC / RFC 7493 I-JSON payload: {e}"),
                        ) {
                            return 1;
                        }
                        continue;
                    }
                };
                if !req.is_object() {
                    if !write_jsonrpc_error_line(
                        stdout,
                        -32600,
                        "JSON-RPC request must be a JSON object",
                    ) {
                        return 1;
                    }
                    continue;
                }
                if let Some(resp) = handle_mcp_request(&req, policy, session) {
                    match serde_json::to_string(&resp) {
                        Ok(encoded) => {
                            if writeln!(stdout, "{encoded}").is_err() || stdout.flush().is_err() {
                                return 1;
                            }
                        }
                        Err(err) => {
                            eprintln!("webmcp-gate MCP response serialization error: {err}");
                            return 1;
                        }
                    }
                }
            }
        }
    }
    0
}

pub(super) fn run_mcp_stdio() -> i32 {
    let policy = match load_policy_from_env() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("webmcp-gate policy initialization failed: {e}");
            return 1;
        }
    };
    let mut session = match McpSessionState::try_new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("webmcp-gate custody/session initialization failed: {e}");
            return 1;
        }
    };
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    run_mcp_stdio_with_io(&mut reader, &mut stdout, &policy, &mut session)
}
