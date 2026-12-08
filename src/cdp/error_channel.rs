use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::policy::{ProjectedWebMcpTool, WebMcpToolAnnotations, WebMcpToolSourceKind};
use crate::sanitizer::sanitize_untrusted_error_channel;
use crate::unicode_guard::starts_with_ignore_ascii_case;

use super::discovery::extract_normalized_origin;
use super::{MAX_WEBPAGE_ERROR_PREFLIGHT_BYTES, WebMcpLifecycleEvent};

pub(super) fn is_cdp_method_not_found(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("-32601")
        || lower.contains("wasn't found")
        || lower.contains("method not found")
        || lower.contains("unknown method")
        || lower.contains("domain 'webmcp'")
}

pub(super) fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> &str {
    if raw.len() <= max_bytes {
        return raw;
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    &raw[..end]
}

pub(super) fn sanitize_webpage_error_text(raw_err: &str) -> String {
    sanitize_untrusted_error_channel(raw_err, None)
}

pub(super) fn format_cdp_exception_details(exc: &Value) -> String {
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
pub(super) enum FrameOriginEntry {
    Valid(String),
    OpaqueOrInvalid,
}

pub(super) fn collect_frame_tree_origins(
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

pub(super) fn normalize_cdp_webmcp_tool(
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

pub(super) fn extract_lifecycle_tool_ids(params: &Value) -> Vec<String> {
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

pub(super) fn parse_webmcp_lifecycle_event(ev: &Value) -> Option<WebMcpLifecycleEvent> {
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

