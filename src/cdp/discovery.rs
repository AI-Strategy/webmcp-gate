use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::policy::{FORBIDDEN_STANDARD_PORTS, ValidatedLoopbackCdpEndpoint, WebMcpGatePolicy};
use crate::unicode_guard::contains_ignore_ascii_case;

use super::client::LoopbackCdpClient;
use super::error_channel::is_cdp_method_not_found;
use super::{CdpBrowserProbeReport, CdpTargetInfo, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES};

pub(super) fn parse_loopback_socket_addr(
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

pub(super) fn remaining_timeout(
    deadline: Instant,
    context: &str,
) -> Result<Duration, WebMcpGateError> {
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

pub(super) fn refill_preread_until(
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

pub(super) fn read_crlf_line_until(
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

pub(super) fn read_exact_stream_until_counting(
    stream: &mut TcpStream,
    preread: &mut VecDeque<u8>,
    mut dst: &mut [u8],
    deadline: Instant,
    context: &str,
) -> Result<(), (usize, WebMcpGateError)> {
    let mut consumed: usize = 0;
    while !dst.is_empty() && !preread.is_empty() {
        match Read::read(preread, dst) {
            Ok(0) => break,
            Ok(n) => {
                consumed = consumed.saturating_add(n);
                dst = &mut dst[n..];
            }
            Err(_) => break,
        }
    }
    while !dst.is_empty() {
        let rem = match remaining_timeout(deadline, context) {
            Ok(r) => r,
            Err(e) => return Err((consumed, e)),
        };
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(dst) {
            Ok(0) => {
                return Err((
                    consumed,
                    WebMcpGateError::CdpTransport(format!("{context}: unexpected EOF")),
                ));
            }
            Ok(n) => {
                consumed = consumed.saturating_add(n);
                dst = &mut dst[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err((
                    consumed,
                    WebMcpGateError::CdpTransport(format!(
                        "{context} timed out (wall-clock deadline exceeded: {e})"
                    )),
                ));
            }
            Err(e) => {
                return Err((
                    consumed,
                    WebMcpGateError::CdpTransport(format!("{context}: {e}")),
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn read_exact_stream_until(
    stream: &mut TcpStream,
    preread: &mut VecDeque<u8>,
    dst: &mut [u8],
    deadline: Instant,
    context: &str,
) -> Result<(), WebMcpGateError> {
    read_exact_stream_until_counting(stream, preread, dst, deadline, context).map_err(|(_, e)| e)
}

pub(super) fn read_chunked_http_body_until(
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
            if &trailer != b"\r\n" {
                return Err(WebMcpGateError::CdpTransport(
                    "RFC 9112 §7.1 violation: invalid HTTP chunked terminal trailer delimiter"
                        .to_string(),
                ));
            }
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
        if &crlf != b"\r\n" {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 9112 §7.1 violation: HTTP chunk payload missing strict CRLF terminator"
                    .to_string(),
            ));
        }
    }
    Ok(body)
}

pub(super) fn fetch_loopback_cdp_http_json(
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
    let mut has_transfer_encoding = false;
    for line in header_text.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let name_trimmed = name.trim();
            let val_trimmed = val.trim();
            if name_trimmed.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "RFC 9112 §6.3 violation: duplicate Content-Length header in {http_path}"
                    )));
                }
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
            } else if name_trimmed.eq_ignore_ascii_case("transfer-encoding") {
                has_transfer_encoding = true;
                if contains_ignore_ascii_case(val_trimmed, "chunked") {
                    is_chunked = true;
                }
            }
        }
    }
    if content_length.is_some() && has_transfer_encoding {
        return Err(WebMcpGateError::CdpTransport(format!(
            "RFC 9112 §6.3 violation: simultaneous Content-Length and Transfer-Encoding rejected in {http_path}"
        )));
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

pub(super) fn identify_browser_engine(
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

        // RT2-21: Always create an isolated V8 world with frozen primordials before any
        // `Runtime.evaluate` call; never execute probe JS in the webpage's untrusted main world.
        let isolated_ctx = match client.send_cdp_command_with_timeout(
            "Page.getFrameTree",
            json!({}),
            remaining_timeout(deadline, "CDP probe Page.getFrameTree")?,
        ) {
            Ok(tree_res) => {
                let root_fid = tree_res
                    .pointer("/frameTree/frame/id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                match root_fid {
                    Some(fid) => Some(client.create_isolated_world(&fid)?),
                    None => {
                        return Err(WebMcpGateError::CdpTransport(
                            "CDP probe Page.getFrameTree missing root frame id for isolated world"
                                .to_string(),
                        ));
                    }
                }
            }
            Err(WebMcpGateError::CdpTransport(msg)) if is_cdp_method_not_found(&msg) => None,
            Err(other) => return Err(other),
        };

        if let Some(ctx_id) = isolated_ctx {
            let eval_rem = remaining_timeout(deadline, "CDP probe document.modelContext")?;
            let probe_js = r#"(() => JSON.stringify({
  hasModelContext: Boolean(typeof document !== 'undefined' && document.modelContext),
  hasGetTools: Boolean(typeof document !== 'undefined' && document.modelContext && typeof document.modelContext.getTools === 'function'),
  hasExecuteTool: Boolean(typeof document !== 'undefined' && document.modelContext && typeof document.modelContext.executeTool === 'function'),
  origin: typeof location !== 'undefined' ? String(location.origin || '') : ''
}))()"#;
            match client.evaluate_async_json_in_context_with_timeout(
                probe_js,
                Some(ctx_id),
                eval_rem,
            ) {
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

pub(super) fn extract_normalized_origin(url_or_origin: &str) -> Option<String> {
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
