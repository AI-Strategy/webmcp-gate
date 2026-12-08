//! Loopback end-to-end integration tests for `webmcp-gate serve` (`src/http_server.rs`)
//! and `v0.5.0` error-handling hardening.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use webmcp_gate::a2a::{
    A2aTask, EXT_UCP_AP2_MANDATE, UCP_CAPABILITY_AP2_MANDATE, UCP_REGISTRY_ID_AP2,
};
use webmcp_gate::attestation::Ed25519Identity;
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::http_server::{
    HttpGateRuntime, HttpServerConfig, LoopbackHttpServer, validate_http_bind_addr,
};
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::types::{CompanyId, PrincipalId};

#[derive(Debug)]
struct RawHttpResponse {
    status_code: u16,
    headers: std::collections::BTreeMap<String, String>,
    body: String,
}

fn send_raw_http(addr: SocketAddr, raw_request: &[u8]) -> Result<RawHttpResponse, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| format!("set_write_timeout failed: {e}"))?;
    stream
        .write_all(raw_request)
        .map_err(|e| format!("write failed: {e}"))?;
    stream.flush().map_err(|e| format!("flush failed: {e}"))?;

    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;

    let raw = String::from_utf8(buf).map_err(|e| format!("utf8 decode failed: {e}"))?;
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "missing HTTP header/body separator".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing status line".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "missing status code".to_string())?
        .parse::<u16>()
        .map_err(|e| format!("invalid status code: {e}"))?;

    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok(RawHttpResponse {
        status_code,
        headers,
        body: body.to_string(),
    })
}

fn assert_zero_trust_headers(resp: &RawHttpResponse) {
    assert_eq!(
        resp.headers.get("permissions-policy").map(String::as_str),
        Some("tools=()")
    );
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
}

#[test]
fn loopback_http_server_enforces_all_routes_sse_and_security_invariants() -> Result<(), String> {
    let mut policy = WebMcpGatePolicy {
        allowed_https_domains: BTreeSet::from(["seller.webmcp-gate.example".to_string()]),
        ..WebMcpGatePolicy::default()
    };
    policy
        .forbidden_callers
        .insert("restricted_caller".to_string());

    // 1. Bind guard checks (0.0.0.0 rejected, 8080 rejected, active CDP port 9222 rejected).
    assert!(matches!(
        validate_http_bind_addr("0.0.0.0:9440", &policy),
        Err(WebMcpGateError::HttpBindForbidden { .. })
    ));
    assert!(matches!(
        validate_http_bind_addr("127.0.0.1:8080", &policy),
        Err(WebMcpGateError::ForbiddenStandardPort { port: 8080, .. })
    ));
    assert!(matches!(
        validate_http_bind_addr("127.0.0.1:9222", &policy),
        Err(WebMcpGateError::ForbiddenStandardPort { port: 9222, .. })
    ));

    let signer = Ed25519Identity::from_secret_bytes("http-e2e-gate-signer", [0x42_u8; 32]);
    let mut runtime = HttpGateRuntime::new(
        policy.clone(),
        signer,
        |req: &Value, _pol: &WebMcpGatePolicy| {
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            if method == "notifications/initialized" || req.get("id").is_none() {
                return None;
            }
            Some(json!({
                "jsonrpc": "2.0",
                "id": req.get("id").cloned().unwrap_or(Value::Null),
                "result": { "echoMethod": method }
            }))
        },
    );

    // Seed one tenant-owned task so we can verify unauthorized SSE access returns 404 (oracle protection).
    let owner_co = CompanyId::parse("acme-buyer-corp").map_err(|e| e.to_string())?;
    let owner_id = PrincipalId::parse("buyer-agent-1").map_err(|e| e.to_string())?;
    let owned_task = A2aTask::new_submitted_for_owner(
        "task-owned-secret",
        "ctx-owned-secret",
        owner_co,
        owner_id,
    );
    runtime
        .a2a_store
        .insert_task(owned_task)
        .map_err(|e| e.to_string())?;

    let total_requests = 16;
    let config = HttpServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        max_body_bytes: 1024,
        max_requests: Some(total_requests),
        now_unix_override: Some(1_790_000_000),
        ..HttpServerConfig::default()
    };
    let server = LoopbackHttpServer::bind(config, &policy).map_err(|e| e.to_string())?;
    let addr = server.local_addr();

    let handle = thread::spawn(move || server.serve(&mut runtime));

    // Request 1: GET /healthz
    let r1 = send_raw_http(addr, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
    assert_eq!(r1.status_code, 200);
    assert_zero_trust_headers(&r1);
    let health: Value = serde_json::from_str(&r1.body).map_err(|e| e.to_string())?;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["cdp_endpoint_valid"], true);
    assert_eq!(health["forbidden_callers_enforced"], true);

    // Request 2: GET /.well-known/agent-card.json
    let r2 = send_raw_http(
        addr,
        b"GET /.well-known/agent-card.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )?;
    assert_eq!(r2.status_code, 200);
    assert_zero_trust_headers(&r2);
    let card: Value = serde_json::from_str(&r2.body).map_err(|e| e.to_string())?;
    assert_eq!(card["name"], "WebMCP Gate Seller Agent");

    // Request 3: GET /.well-known/agent.json (legacy alias)
    let r3 = send_raw_http(
        addr,
        b"GET /.well-known/agent.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )?;
    assert_eq!(r3.status_code, 200);
    assert_zero_trust_headers(&r3);

    // Request 4: GET /.well-known/ucp
    let r4 = send_raw_http(
        addr,
        b"GET /.well-known/ucp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )?;
    assert_eq!(r4.status_code, 200);
    assert_zero_trust_headers(&r4);
    let ucp: Value = serde_json::from_str(&r4.body).map_err(|e| e.to_string())?;
    assert_eq!(ucp["ucp"]["version"], "2026-08-25");
    assert_eq!(
        ucp["ucp"]["capabilities"][0]["name"],
        UCP_CAPABILITY_AP2_MANDATE
    );
    assert_eq!(
        ucp["ucp"]["capabilities"][0]["registryId"],
        UCP_REGISTRY_ID_AP2
    );

    // Request 5: POST /a2a (consequential sales checkout pauses at input-required with HITL artifact)
    let a2a_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": "a2a-1",
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "parts": [{
                    "kind": "data",
                    "data": {
                        "action": "sales.checkout.complete",
                        "merchantOrigin": "https://seller.webmcp-gate.example"
                    }
                }]
            }
        }
    }))
    .map_err(|e| e.to_string())?;
    let req5 = format!(
        "POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-A2A-Extensions: {EXT_UCP_AP2_MANDATE}\r\nContent-Length: {}\r\n\r\n{}",
        a2a_body.len(),
        a2a_body
    );
    let r5 = send_raw_http(addr, req5.as_bytes())?;
    assert_eq!(r5.status_code, 200);
    assert_zero_trust_headers(&r5);
    let a2a_resp: Value = serde_json::from_str(&r5.body).map_err(|e| e.to_string())?;
    assert_eq!(a2a_resp["result"]["status"]["state"], "input-required");
    let created_task_id = a2a_resp["result"]["id"]
        .as_str()
        .ok_or_else(|| "missing created task id".to_string())?
        .to_string();

    // Request 6: GET /a2a/v1/tasks/{id}/events for created task -> SSE frames
    let req6 = format!(
        "GET /a2a/v1/tasks/{created_task_id}/events HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A2A-Extensions: {EXT_UCP_AP2_MANDATE}\r\n\r\n"
    );
    let r6 = send_raw_http(addr, req6.as_bytes())?;
    assert_eq!(r6.status_code, 200);
    assert_zero_trust_headers(&r6);
    assert!(
        r6.headers
            .get("content-type")
            .is_some_and(|ct| ct.starts_with("text/event-stream"))
    );
    assert!(r6.body.contains("event: task_status\ndata: "));
    assert!(r6.body.contains("event: task_artifact\ndata: "));

    // Request 7: POST /a2a/stream -> SSE response directly from message/send
    let stream_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": "stream-1",
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "parts": [{ "kind": "text", "text": "hello catalog" }]
            }
        }
    }))
    .map_err(|e| e.to_string())?;
    let req7 = format!(
        "POST /a2a/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-A2A-Extensions: {EXT_UCP_AP2_MANDATE}\r\nContent-Length: {}\r\n\r\n{}",
        stream_body.len(),
        stream_body
    );
    let r7 = send_raw_http(addr, req7.as_bytes())?;
    assert_eq!(r7.status_code, 200);
    assert_zero_trust_headers(&r7);
    assert!(r7.body.contains("event: task_status\ndata: "));

    // Request 8: GET /a2a/v1/tasks/task-owned-secret/events without DPoP -> 404 oracle protection!
    let r8 = send_raw_http(
        addr,
        format!(
            "GET /a2a/v1/tasks/task-owned-secret/events HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A2A-Extensions: {EXT_UCP_AP2_MANDATE}\r\n\r\n"
        )
        .as_bytes(),
    )?;
    assert_eq!(r8.status_code, 404);
    assert_zero_trust_headers(&r8);

    // Request 9: GET /a2a/v1/tasks/nonexistent/events -> 404
    let r9 = send_raw_http(
        addr,
        format!(
            "GET /a2a/v1/tasks/nonexistent/events HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A2A-Extensions: {EXT_UCP_AP2_MANDATE}\r\n\r\n"
        )
        .as_bytes(),
    )?;
    assert_eq!(r9.status_code, 404);

    // Request 10: POST /mcp -> 200 OK JSON-RPC response
    let mcp_body = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#;
    let req10 = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        mcp_body.len(),
        mcp_body
    );
    let r10 = send_raw_http(addr, req10.as_bytes())?;
    assert_eq!(r10.status_code, 200);
    assert_zero_trust_headers(&r10);
    let mcp_resp: Value = serde_json::from_str(&r10.body).map_err(|e| e.to_string())?;
    assert_eq!(mcp_resp["result"]["echoMethod"], "ping");

    // Request 11: POST /mcp notification -> 202 Accepted
    let mcp_notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let req11 = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        mcp_notif.len(),
        mcp_notif
    );
    let r11 = send_raw_http(addr, req11.as_bytes())?;
    assert_eq!(r11.status_code, 202);
    assert_zero_trust_headers(&r11);

    // Request 12: 413 PayloadTooLarge (Content-Length > 1024 configured cap)
    let r12 = send_raw_http(
        addr,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2048\r\n\r\n{}",
    )?;
    assert_eq!(r12.status_code, 413);
    assert_zero_trust_headers(&r12);
    let err12: Value = serde_json::from_str(&r12.body).map_err(|e| e.to_string())?;
    assert_eq!(err12["error"]["slug"], "payload_too_large");

    // Request 13: 405 MethodNotAllowed (DELETE /healthz)
    let r13 = send_raw_http(addr, b"DELETE /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
    assert_eq!(r13.status_code, 405);
    assert_eq!(r13.headers.get("allow").map(String::as_str), Some("GET"));

    // Request 14: 400 HttpProtocolError (Transfer-Encoding + Content-Length smuggling)
    let r14 = send_raw_http(
        addr,
        b"POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
    )?;
    assert_eq!(r14.status_code, 400);
    let err14: Value = serde_json::from_str(&r14.body).map_err(|e| e.to_string())?;
    assert_eq!(err14["error"]["slug"], "http_protocol_error");

    // Request 15: 403 OriginNotAllowed (cross-origin DNS rebinding blocked)
    let r15 = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.rebinding.example\r\n\r\n",
    )?;
    assert_eq!(r15.status_code, 403);
    let err15: Value = serde_json::from_str(&r15.body).map_err(|e| e.to_string())?;
    assert_eq!(err15["error"]["slug"], "origin_not_allowed");

    // Request 16: 401 DpopVerificationFailed (incomplete DPoP headers rejected fail-closed)
    let r16 = send_raw_http(
        addr,
        b"POST /a2a/v1/rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nDPoP: forged.jwt.token\r\nContent-Length: 2\r\n\r\n{}",
    )?;
    assert_eq!(r16.status_code, 401);
    let err16: Value = serde_json::from_str(&r16.body).map_err(|e| e.to_string())?;
    assert_eq!(err16["error"]["slug"], "dpop_verification_failed");

    let served = handle
        .join()
        .map_err(|_| "server thread panicked".to_string())?
        .map_err(|e| e.to_string())?;
    assert_eq!(served, total_requests);
    Ok(())
}

#[test]
fn cli_serve_rejects_non_loopback_and_enforces_shared_mcp_caller_gate() -> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_webmcp-gate");

    // 1. CLI must reject non-loopback 0.0.0.0 bind with non-zero exit code.
    let bad_bind = Command::new(bin)
        .args(["serve", "--bind", "0.0.0.0:9440"])
        .output()
        .map_err(|e| format!("failed spawning webmcp-gate: {e}"))?;
    assert!(!bad_bind.status.success());

    // 2. Reserve an ephemeral loopback port, release it, and launch `webmcp-gate serve` on it.
    let probe = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = probe.local_addr().map_err(|e| e.to_string())?.port();
    drop(probe);
    let bind_arg = format!("127.0.0.1:{port}");
    let addr: SocketAddr = bind_arg
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;

    let mut child = Command::new(bin)
        .args(["serve", "--bind", &bind_arg, "--max-requests", "2"])
        .env("WEBMCP_GATE_FORBIDDEN_CALLERS", "restricted_caller")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning webmcp-gate serve: {e}"))?;

    // Wait briefly for the listener to bind.
    let mut r_health = None;
    for _ in 0..30 {
        if let Ok(resp) = send_raw_http(addr, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") {
            r_health = Some(resp);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let health = r_health.ok_or_else(|| "timed out waiting for webmcp-gate serve".to_string())?;
    assert_eq!(health.status_code, 200);

    // 3. POST /mcp with a forbidden caller MUST be blocked by the exact same universal caller gate!
    let forbidden_mcp = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "webmcp_status",
            "arguments": {
                "caller_id": "restricted_caller"
            }
        }
    }))
    .map_err(|e| e.to_string())?;
    let mcp_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        forbidden_mcp.len(),
        forbidden_mcp
    );
    let r_mcp = send_raw_http(addr, mcp_req.as_bytes())?;
    assert_eq!(r_mcp.status_code, 200);
    assert_zero_trust_headers(&r_mcp);
    let mcp_val: Value = serde_json::from_str(&r_mcp.body).map_err(|e| e.to_string())?;
    assert_eq!(mcp_val["result"]["isError"], true);
    assert!(
        mcp_val["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("restricted_caller"))
    );

    let status = child.wait().map_err(|e| e.to_string())?;
    assert!(status.success());
    Ok(())
}
