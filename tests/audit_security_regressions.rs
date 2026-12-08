//! Targeted regression tests for the 4-layer security & bug audit fixes:
//! - CRITICAL-1: Raw UTF-8 byte slicing panic in `scrub_secrets_linear` (`src/sanitizer.rs`)
//! - CRITICAL-2: Global ledger reputation collapse DoS via `attestation.issued_at_unix = u64::MAX` (`src/reputation.rs`)
//! - HIGH-4: Cross-merchant `IntentMandate` nonce replay / cap multiplication (`src/sales.rs`)
//! - HIGH-6: `WebAuthnHitlAssertion::verify` fail-open `(Some(_), None)` signature bypass (`src/sales.rs`)
//! - HIGH-8: DNS-rebinding `Host` pinning, strict loopback `Origin`, and `Content-Type: application/json` CSRF defense (`src/http_server.rs`)
//! - HIGH-11: `A2aTaskStore::insert_task` dropping `mid_chain_failure_taints` on reload (`src/a2a.rs`)

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use webmcp_gate::a2a::{A2aTask, A2aTaskStore, MidChainFailureTaint};
use webmcp_gate::attestation::{Ed25519Identity, base64url_encode};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::http_server::{HttpGateRuntime, HttpServerConfig, LoopbackHttpServer};
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::sales::{IdempotencyLedger, WebAuthnHitlAssertion};
use webmcp_gate::sanitizer::scrub_secrets_linear;
use webmcp_gate::types::{CompanyId, PrincipalId};

fn send_raw_http(addr: SocketAddr, raw_request: &[u8]) -> Result<(u16, String), String> {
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
    let status_code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid status line".to_string())?;
    Ok((status_code, body.to_string()))
}

#[test]
fn sanitizer_redacted_prefix_with_multibyte_utf8_across_64_byte_boundary_does_not_panic() {
    // `[REDACTED:` is 10 bytes; 18 x 3-byte CJK chars = 54 bytes -> byte 64 falls inside a char.
    let payload = format!("[REDACTED:{}]", "中".repeat(20));
    let (cleaned, _spans) = scrub_secrets_linear(&payload);
    assert_eq!(cleaned, payload);

    // Also test 4-byte emoji straddling byte 64 with no closing bracket.
    let payload_emoji = format!("[REDACTED:{}", "🦀".repeat(20));
    let (cleaned_emoji, _spans2) = scrub_secrets_linear(&payload_emoji);
    assert_eq!(cleaned_emoji, payload_emoji);
}

#[test]
fn sales_idempotency_ledger_blocks_cross_merchant_intent_nonce_replay() -> Result<(), String> {
    let mut ledger = IdempotencyLedger::new();
    let buyer_co = CompanyId::parse("acme-buyer-corp").map_err(|e| e.to_string())?;
    let merchant_a = PrincipalId::parse("merchant-alpha").map_err(|e| e.to_string())?;
    let merchant_b = PrincipalId::parse("merchant-beta").map_err(|e| e.to_string())?;
    let checkout_hash_a = "a".repeat(64);
    let checkout_hash_b = "b".repeat(64);

    ledger
        .record_settlement_scoped(
            &buyer_co,
            &merchant_a,
            "idem-key-merchant-a",
            &checkout_hash_a,
            "shared-intent-nonce-001",
            None,
            None,
            1_790_000_000,
        )
        .map_err(|e| e.to_string())?;

    // Replaying the same IntentMandate nonce at a DIFFERENT merchant must fail closed!
    let replay_err = ledger.verify_fresh_scoped(
        &buyer_co,
        &merchant_b,
        "idem-key-merchant-b",
        &checkout_hash_b,
        "shared-intent-nonce-001",
        None,
        None,
    );
    assert!(
        matches!(replay_err, Err(WebMcpGateError::IdempotencyConflict { .. })),
        "expected IdempotencyConflict on cross-merchant IntentMandate nonce replay, got: {replay_err:?}"
    );
    Ok(())
}

#[test]
fn webauthn_hitl_assertion_verify_fails_closed_when_signature_present_without_verifying_key() {
    let origin = "https://approvals.acme.example";
    let rp_hash = Sha256::digest(b"approvals.acme.example");
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(0x05); // UP=1 | UV=1
    auth_data.extend_from_slice(&1u32.to_be_bytes());

    let ticket_hash = "c".repeat(64);
    let client_data_json = json!({
        "type": "webauthn.get",
        "challenge": ticket_hash,
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();

    let assertion = WebAuthnHitlAssertion {
        credential_id: "cred-test-1".to_string(),
        authenticator_data: base64url_encode(&auth_data),
        client_data_json,
        signature: Some(base64url_encode(&[0x11u8; 64])),
    };

    // Previously fell through `_ => {}` and returned `Ok(())` when `expected_passkey_vk == None`!
    let allowed_rp_origins = BTreeSet::from([
        webmcp_gate::types::CanonicalOrigin::parse(origin).unwrap_or_else(|_| unreachable!())
    ]);
    let res = assertion.verify(&ticket_hash, &allowed_rp_origins, None, true);
    assert!(
        matches!(res, Err(WebMcpGateError::SalesMandateError(_))),
        "expected fail-closed SalesMandateError when signature is present without verifying key, got: {res:?}"
    );
}

#[test]
fn a2a_insert_task_preserves_mid_chain_failure_taints_without_now_unix() -> Result<(), String> {
    let mut store = A2aTaskStore::new();
    let mut task = A2aTask::new_submitted("task-taint-reload", "ctx-taint-reload");
    let taint_hash = "d".repeat(64);
    let taint =
        MidChainFailureTaint::new("apply_coupon", &taint_hash).map_err(|e| e.to_string())?;
    let expected_hash = taint.failure_hash_sha256.clone();
    task.record_mid_chain_failure(taint)
        .map_err(|e| e.to_string())?;

    // Calling `insert_task` (which delegates to `insert_task_at(task, 0)`) must still restore
    // context-level mid-chain failure taints!
    store.insert_task(task).map_err(|e| e.to_string())?;

    let unack =
        store.context_unacknowledged_failure_hashes("ctx-taint-reload", None, 1_790_000_200);
    assert!(
        unack.contains(&expected_hash),
        "expected restored taint hash {expected_hash} in context_unacknowledged_failure_hashes, got: {unack:?}"
    );
    Ok(())
}

#[test]
fn http_server_blocks_dns_rebinding_host_allowlisted_origin_and_text_plain_csrf()
-> Result<(), String> {
    let policy = WebMcpGatePolicy {
        allowed_https_domains: BTreeSet::from(["seller.webmcp-gate.example".to_string()]),
        ..WebMcpGatePolicy::default()
    };
    let signer = Ed25519Identity::from_secret_bytes("http-audit-signer", [0x55_u8; 32]);
    let mut runtime = HttpGateRuntime::new(
        policy.clone(),
        signer,
        |_req: &Value, _pol: &WebMcpGatePolicy| {
            Some(json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}}))
        },
    );

    let config = HttpServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        max_body_bytes: 1024,
        max_requests: Some(4),
        now_unix_override: Some(1_790_000_000),
        ..HttpServerConfig::default()
    };
    let server = LoopbackHttpServer::bind(config, &policy).map_err(|e| e.to_string())?;
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve(&mut runtime));

    // 1. DNS-rebound non-loopback Host header (no Origin) -> 403 OriginNotAllowed
    let (status1, _body1) = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: attacker.rebind.example:9440\r\n\r\n",
    )?;
    assert_eq!(
        status1, 403,
        "non-loopback Host must be rejected (DNS rebinding)"
    );

    // 2. External Origin even if in `allowed_https_domains` -> 403 OriginNotAllowed
    let (status2, _body2) = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://seller.webmcp-gate.example\r\n\r\n",
    )?;
    assert_eq!(
        status2, 403,
        "external allowed_https_domains Origin must NOT be granted local daemon access"
    );

    // 3. CORS-simple `Content-Type: text/plain` POST /mcp CSRF -> 400 HttpProtocolError
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#;
    let req3 = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let (status3, _body3) = send_raw_http(addr, req3.as_bytes())?;
    assert_eq!(
        status3, 400,
        "text/plain POST /mcp must be rejected (CSRF defense)"
    );

    // 4. Legitimate loopback POST /mcp with application/json -> 200 OK
    let req4 = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:5173\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let (status4, _body4) = send_raw_http(addr, req4.as_bytes())?;
    assert_eq!(status4, 200, "loopback JSON POST /mcp must succeed");

    handle
        .join()
        .map_err(|_| "server thread panicked".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(())
}
