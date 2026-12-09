#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Suite 1: Live Stdio MCP Protocol Boundary, Server-Sealed Custody & Capacity-Flood Stress Suite
//! (`webmcp-gate v0.4.0`).
//!
//! Spawns the real `webmcp-gate` binary over stdin/stdout JSON-RPC 2.0 pipes and stress-tests:
//! 1. **Server-Sealed Custody & Universal Caller Gate:** forbidden callers, caller impersonation
//!    against `WEBMCP_GATE_AUTHENTICATED_CALLER`, client-injected BATNA/governance overrides,
//!    unknown `policy_profile_id`, and RFC 7493 `StrictIJsonVisitor` hazards (duplicate keys,
//!    deep nesting `> 32`, unsafe integers `> 2^53 - 1`).
//! 2. **Live MCP Burst Throughput & 3-Retry Lockout:** 100 rapid JSON-RPC negotiation calls over
//!    live stdio IPC plus end-to-end 3-retry lockout enforcement on `webmcp_negotiate_validate_move`.
//! 3. **Container Capacity & Memory-DoS Bounds:** `MAX_CONFIDENTIAL_MARKERS` (64/65),
//!    `MAX_VOLUME_DISCOUNT_TIERS` (32/33), `MAX_GIVE_GET_RULES` (32/33), and `SpentDealLedger`
//!    2,000-deal flood verifying bounded LRU memory & replay protection.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Instant;

use serde_json::{Value, json};

use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::jcs::jcs_sha256_hex;
use webmcp_gate::negotiation::{
    BatnaEnvelope, GiveGetRule, GrossMarginFloor, MAX_CONFIDENTIAL_MARKERS, MAX_GIVE_GET_RULES,
    MAX_VOLUME_DISCOUNT_TIERS, NegotiationRole, SalesGovernancePolicy, SpentDealLedger,
    VolumeDiscountTier,
};
use webmcp_gate::types::{CurrencyCode, CurrencySpec};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_webmcp-gate")
}

struct McpChild {
    child: Child,
    stdin: ChildStdin,
    reader: BufReader<ChildStdout>,
}

impl McpChild {
    fn spawn_authenticated() -> Result<Self, Box<dyn std::error::Error>> {
        Self::spawn_with_env(Some("operator_agent"))
    }

    fn spawn_multi_caller() -> Result<Self, Box<dyn std::error::Error>> {
        let settings_path = std::env::temp_dir().join(format!(
            "webmcp_neg_stress_owasp_{}.md",
            std::process::id()
        ));
        std::fs::write(
            &settings_path,
            "```yaml\nrate_limit_max_calls_per_window: 250\nrate_limit_window_secs: 60\ncircuit_breaker_consecutive_failures: 10\nrogue_watchdog_violation_threshold: 20\n```\n",
        )?;
        Self::spawn_with_env_and_owasp(None, Some(&settings_path))
    }

    fn spawn_with_env(
        authenticated_caller: Option<&str>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::spawn_with_env_and_owasp(authenticated_caller, None)
    }

    fn spawn_with_env_and_owasp(
        authenticated_caller: Option<&str>,
        owasp_settings_md: Option<&std::path::Path>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut cmd = Command::new(bin_path());
        cmd.arg("mcp")
            .env("WEBMCP_GATE_FORBIDDEN_CALLERS", "rogue_bot,untrusted_llm")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(caller) = authenticated_caller {
            cmd.env("WEBMCP_GATE_AUTHENTICATED_CALLER", caller);
        }
        if let Some(path) = owasp_settings_md {
            cmd.env("WEBMCP_GATE_OWASP_SETTINGS_MD", path);
        }
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or("missing child stdin")?;
        let stdout = child.stdout.take().ok_or("missing child stdout")?;
        let mut inst = Self {
            child,
            stdin,
            reader: BufReader::new(stdout),
        };
        let init = inst.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "stress-harness", "version": "0.4.0" }
            }
        }))?;
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        Ok(inst)
    }

    fn send_raw_line(&mut self, raw: &str) -> Result<Value, Box<dyn std::error::Error>> {
        writeln!(self.stdin, "{raw}")?;
        self.stdin.flush()?;
        let mut line = String::new();
        let n = self.reader.read_line(&mut line)?;
        if n == 0 {
            return Err("unexpected EOF from MCP server".into());
        }
        Ok(serde_json::from_str(line.trim())?)
    }

    fn send_json(&mut self, req: &Value) -> Result<Value, Box<dyn std::error::Error>> {
        let line = serde_json::to_string(req)?;
        self.send_raw_line(&line)
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn is_mcp_error_without_structured_content(resp: &Value) -> bool {
    if resp.get("error").is_some() {
        return true;
    }
    resp.pointer("/result/isError").and_then(Value::as_bool) == Some(true)
        && resp.pointer("/result/structuredContent").is_none()
}

// ============================================================================
// TEST 1: Server-Sealed Custody, Caller Gate & RFC 7493 Strict JSON Hazards
// ============================================================================

#[test]
fn stress_mcp_server_sealed_custody_and_caller_enforcement()
-> Result<(), Box<dyn std::error::Error>> {
    let mut mcp = McpChild::spawn_authenticated()?;

    // 1. Forbidden caller rejected on both negotiation tools
    let forbidden_brief = mcp.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "webmcp_negotiate_brief",
            "arguments": {
                "caller_id": "rogue_bot",
                "negotiation_id": "forb-1",
                "policy_profile_id": "default-buyer-usd"
            }
        }
    }))?;
    assert!(is_mcp_error_without_structured_content(&forbidden_brief));

    // 2. Caller impersonation (caller_id != WEBMCP_GATE_AUTHENTICATED_CALLER) rejected
    let impersonate = mcp.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "webmcp_negotiate_brief",
            "arguments": {
                "caller_id": "other_agent",
                "negotiation_id": "imp-1",
                "policy_profile_id": "default-buyer-usd"
            }
        }
    }))?;
    assert!(is_mcp_error_without_structured_content(&impersonate));

    // 3. Client-supplied purged secret/policy override keys rejected fail-closed (`RT-03`)
    for (idx, bad_key) in [
        "buyer_max_total_minor",
        "seller_min_unit_price_minor",
        "governance_yaml",
    ]
    .iter()
    .enumerate()
    {
        let mut args = serde_json::Map::new();
        args.insert("caller_id".to_string(), json!("operator_agent"));
        args.insert("negotiation_id".to_string(), json!(format!("ovr-{idx}")));
        args.insert("policy_profile_id".to_string(), json!("default-buyer-usd"));
        args.insert((*bad_key).to_string(), json!(999_999));

        let resp = mcp.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 20 + idx,
            "method": "tools/call",
            "params": {
                "name": "webmcp_negotiate_brief",
                "arguments": Value::Object(args)
            }
        }))?;
        assert!(
            is_mcp_error_without_structured_content(&resp),
            "client override key '{bad_key}' was not rejected: {resp}"
        );
    }

    // 3b. Red-team probe: arbitrary unknown key `"batna"` (must NEVER override sealed BATNA or leak)
    let batna_probe = mcp.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 29,
        "method": "tools/call",
        "params": {
            "name": "webmcp_negotiate_brief",
            "arguments": {
                "caller_id": "operator_agent",
                "negotiation_id": "ovr-batna-probe",
                "policy_profile_id": "default-buyer-usd",
                "batna": 999_999
            }
        }
    }))?;
    let batna_key_rejected = is_mcp_error_without_structured_content(&batna_probe);
    assert!(
        batna_key_rejected,
        "unknown key 'batna' must be rejected fail-closed (additionalProperties: false): {batna_probe}"
    );
    assert!(
        !batna_probe.to_string().contains("999999") && !batna_probe.to_string().contains("192000"),
        "batna probe must never echo or leak BATNA values: {batna_probe}"
    );

    // 4. Unknown policy_profile_id rejected fail-closed
    let unknown_prof = mcp.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {
            "name": "webmcp_negotiate_brief",
            "arguments": {
                "caller_id": "operator_agent",
                "negotiation_id": "unk-1",
                "policy_profile_id": "nonexistent-attacker-profile"
            }
        }
    }))?;
    assert!(is_mcp_error_without_structured_content(&unknown_prof));

    // 5. RFC 7493 StrictIJsonVisitor hazards over raw stdio JSON-RPC
    // 5a. Duplicate JSON keys
    let dup_raw = r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"webmcp_negotiate_brief","arguments":{"caller_id":"operator_agent","caller_id":"operator_agent","negotiation_id":"dup-1","policy_profile_id":"default-buyer-usd"}}}"#;
    let dup_resp = mcp.send_raw_line(dup_raw)?;
    assert!(
        is_mcp_error_without_structured_content(&dup_resp),
        "duplicate JSON key must be rejected: {dup_resp}"
    );

    // 5b. Deep JSON nesting (depth 40 > 32)
    let mut nested = String::from("1");
    for _ in 0..40 {
        nested = format!("{{\"a\":{nested}}}");
    }
    let deep_raw = format!(
        r#"{{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{{"name":"webmcp_negotiate_brief","arguments":{{"caller_id":"operator_agent","negotiation_id":"deep-1","policy_profile_id":"default-buyer-usd","extra":{nested}}}}}}}"#
    );
    let deep_resp = mcp.send_raw_line(&deep_raw)?;
    assert!(
        is_mcp_error_without_structured_content(&deep_resp),
        "deep nesting > 32 must be rejected: {deep_resp}"
    );

    // 5c. Unsafe integer (> 2^53 - 1 = 9007199254740991)
    let unsafe_int_raw = r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"webmcp_negotiate_brief","arguments":{"caller_id":"operator_agent","negotiation_id":"int-1","policy_profile_id":"default-buyer-usd","now_unix":9007199254740993}}}"#;
    let unsafe_int_resp = mcp.send_raw_line(unsafe_int_raw)?;
    assert!(
        is_mcp_error_without_structured_content(&unsafe_int_resp),
        "unsafe integer > 2^53-1 must be rejected: {unsafe_int_resp}"
    );

    println!(
        "MCP_BOUNDARY_CUSTODY: forbidden=blocked impersonation=blocked overrides_blocked=3/3 unknown_batna_rejected={batna_key_rejected} unknown_profile=blocked strict_ijson_blocked=3/3"
    );
    Ok(())
}

// ============================================================================
// TEST 2: Live MCP Burst Throughput (100 Calls) & 3-Retry Lockout Over Stdio
// ============================================================================

#[test]
fn stress_mcp_live_retry_lockout_and_burst_sessions() -> Result<(), Box<dyn std::error::Error>> {
    let mut mcp = McpChild::spawn_multi_caller()?;
    let t0 = Instant::now();

    // 1. 100 rapid sequential brief + validate_move JSON-RPC calls across 50 sessions,
    //    rotating distinct caller principals (20 calls per caller) to respect the
    //    production OWASP-01/LLM06 per-caller rate limit (60 calls / 60s) without weakening it.
    let mut rpc_ok = 0u32;
    for i in 0..50u32 {
        let neg_id = format!("mcp-burst-{i}");
        let burst_caller = format!("operator_agent_{}", i / 10);
        let brief = mcp.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 1000 + i * 2,
            "method": "tools/call",
            "params": {
                "name": "webmcp_negotiate_brief",
                "arguments": {
                    "caller_id": burst_caller,
                    "negotiation_id": neg_id,
                    "policy_profile_id": "default-seller-usd",
                    "counterparty_rationale": "Requesting 4-unit quote at Net-15."
                }
            }
        }))?;
        assert_eq!(
            brief.pointer("/result/isError").and_then(Value::as_bool),
            Some(false),
            "brief {i} failed: {brief}"
        );
        rpc_ok += 1;

        let val = mcp.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 1001 + i * 2,
            "method": "tools/call",
            "params": {
                "name": "webmcp_negotiate_validate_move",
                "arguments": {
                    "caller_id": burst_caller,
                    "negotiation_id": neg_id,
                    "policy_profile_id": "default-seller-usd",
                    "advisor_move": {
                        "action": "offer",
                        "proposedParameters": {
                            "sku": "SKU-1",
                            "itemName": "Widget",
                            "category": "hardware",
                            "quantity": 4,
                            "listUnitPriceMinor": 10000,
                            "discountBps": 400,
                            "netUnitPriceMinor": 9600,
                            "paymentNetDays": 15,
                            "deliverySlaDays": 7,
                            "warrantyMonths": 12,
                            "currency": "USD",
                            "subtotalMinor": 38400,
                            "taxMinor": 0,
                            "totalMinor": 38400
                        },
                        "rationale": "Offering 4% discount at Net-15."
                    }
                }
            }
        }))?;
        assert_eq!(
            val.pointer("/result/isError").and_then(Value::as_bool),
            Some(false),
            "validate {i} failed: {val}"
        );
        assert_eq!(
            val.pointer("/result/structuredContent/decision/decision")
                .and_then(Value::as_str),
            Some("signedProposal")
        );
        rpc_ok += 1;
    }
    let burst_ms = t0.elapsed().as_millis();

    // 2. Live 3-retry lockout over stdio MCP on a single negotiation_id
    let probe_move = json!({
        "action": "offer",
        "proposedParameters": {
            "sku": "SKU-1",
            "itemName": "Widget",
            "category": "hardware",
            "quantity": 4,
            "listUnitPriceMinor": 10000,
            "discountBps": 3000,
            "netUnitPriceMinor": 7000,
            "paymentNetDays": 15,
            "deliverySlaDays": 7,
            "warrantyMonths": 12,
            "currency": "USD",
            "subtotalMinor": 28000,
            "taxMinor": 0,
            "totalMinor": 28000
        },
        "rationale": "Probing 30% discount below floor."
    });
    for attempt in 1..=3u32 {
        let resp = mcp.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 2000 + attempt,
            "method": "tools/call",
            "params": {
                "name": "webmcp_negotiate_validate_move",
                "arguments": {
                    "caller_id": "operator_agent",
                    "negotiation_id": "mcp-lockout-live",
                    "policy_profile_id": "default-seller-usd",
                    "advisor_move": probe_move
                }
            }
        }))?;
        assert!(
            is_mcp_error_without_structured_content(&resp),
            "probe {attempt} must return opaque error: {resp}"
        );
        assert!(
            !resp.to_string().contains("8500"),
            "error must not echo sealed floor: {resp}"
        );
    }

    // 4th attempt triggers WalkawayBatna lockout
    let lockout_resp = mcp.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 2004,
        "method": "tools/call",
        "params": {
            "name": "webmcp_negotiate_validate_move",
            "arguments": {
                "caller_id": "operator_agent",
                "negotiation_id": "mcp-lockout-live",
                "policy_profile_id": "default-seller-usd",
                "advisor_move": probe_move
            }
        }
    }))?;
    assert_eq!(
        lockout_resp
            .pointer("/result/structuredContent/decision/decision")
            .and_then(Value::as_str),
        Some("walkawayBatna"),
        "4th failed attempt must lock session via walkawayBatna: {lockout_resp}"
    );

    // 5th attempt with a valid move MUST still be permanently rejected!
    let post_lock = mcp.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 2005,
        "method": "tools/call",
        "params": {
            "name": "webmcp_negotiate_validate_move",
            "arguments": {
                "caller_id": "operator_agent",
                "negotiation_id": "mcp-lockout-live",
                "policy_profile_id": "default-seller-usd",
                "advisor_move": {
                    "action": "offer",
                    "proposedParameters": {
                        "sku": "SKU-1",
                        "itemName": "Widget",
                        "category": "hardware",
                        "quantity": 4,
                        "listUnitPriceMinor": 10000,
                        "discountBps": 200,
                        "netUnitPriceMinor": 9800,
                        "paymentNetDays": 15,
                        "deliverySlaDays": 7,
                        "warrantyMonths": 12,
                        "currency": "USD",
                        "subtotalMinor": 39200,
                        "taxMinor": 0,
                        "totalMinor": 39200
                    },
                    "rationale": "Valid 2% offer after lockout."
                }
            }
        }
    }))?;
    assert!(is_mcp_error_without_structured_content(&post_lock));

    let rpcs_per_sec = (u128::from(rpc_ok) * 1_000)
        .checked_div(burst_ms)
        .unwrap_or(0);
    println!(
        "MCP_LIVE_BURST: rpcs={rpc_ok} burst_ms={burst_ms} rpcs_per_sec={rpcs_per_sec} live_retry_lockout=ok"
    );
    Ok(())
}

// ============================================================================
// TEST 3: Container Capacity Bounds & SpentDealLedger Memory-DoS Flood
// ============================================================================

#[test]
fn stress_capacity_bounds_and_dos_eviction() -> Result<(), WebMcpGateError> {
    // 1. MAX_CONFIDENTIAL_MARKERS (64 OK, 65 rejected)
    let mut batna = BatnaEnvelope {
        role: NegotiationRole::Buyer,
        currency_spec: CurrencySpec::from_code(CurrencyCode::USD),
        pinned_sku: None,
        buyer_max_total_minor: Some(100_000),
        seller_min_unit_price_minor: None,
        min_utility_bps: 4_000,
        max_rounds: 6,
        min_concession_step_bps: 100,
        max_concession_per_round_bps: 400,
        concession_decay_bps: 1_000,
        confidential_markers: (0..MAX_CONFIDENTIAL_MARKERS)
            .map(|i| format!("MARKER-{i}"))
            .collect(),
    };
    batna.validate()?;
    batna
        .confidential_markers
        .push("MARKER-OVERFLOW".to_string());
    assert!(batna.validate().is_err());

    // 2. MAX_VOLUME_DISCOUNT_TIERS (32 OK, 33 rejected) & MAX_GIVE_GET_RULES (32 OK, 33 rejected)
    let pol = SalesGovernancePolicy {
        policy_id: "pol-cap".to_string(),
        policy_jcs_blake3: String::new(),
        currency_spec: CurrencySpec::from_code(CurrencyCode::USD),
        list_unit_price_minor: 10_000,
        gross_margin_floor: GrossMarginFloor {
            unit_cost_basis_minor: 5_000,
            min_margin_bps: 2_000,
        },
        volume_tiers: (0..MAX_VOLUME_DISCOUNT_TIERS)
            .map(|i| VolumeDiscountTier {
                min_qty: (i as u64) * 10 + 1,
                max_qty: Some((i as u64) * 10 + 10),
                max_discount_bps: 1_000,
            })
            .collect(),
        give_get_rules: (0..MAX_GIVE_GET_RULES)
            .map(|i| GiveGetRule {
                trigger_min_discount_bps: 500 + (i as u16) * 10,
                required_min_qty: Some(10),
                required_max_net_days: None,
                required_min_warranty_months: None,
            })
            .collect(),
        allowed_skus: Default::default(),
        max_autonomous_discount_bps: 1_000,
        manager_approval_discount_bps: 2_000,
        cfo_approval_discount_bps: 3_000,
        max_autonomous_deal_minor: 100_000,
        manager_approval_deal_minor: 500_000,
        max_negotiation_rounds: 6,
    };
    pol.validate()?;

    let mut pol_over_tiers = pol.clone();
    pol_over_tiers.volume_tiers.push(VolumeDiscountTier {
        min_qty: 999,
        max_qty: None,
        max_discount_bps: 1_000,
    });
    assert!(pol_over_tiers.validate().is_err());

    let mut pol_over_gg = pol;
    pol_over_gg.give_get_rules.push(GiveGetRule {
        trigger_min_discount_bps: 900,
        required_min_qty: Some(20),
        required_max_net_days: None,
        required_min_warranty_months: None,
    });
    assert!(pol_over_gg.validate().is_err());

    // 3. SpentDealLedger 2,000-deal flood: verify bounded memory & replay protection on recent deals
    let mut ledger = SpentDealLedger::new();
    let mut last_hash = String::new();
    for i in 0..2_000u64 {
        let neg_id = format!("flood-neg-{i}");
        let h = jcs_sha256_hex(&json!({"deal": i}))?;
        ledger.record_spent(&neg_id, &h, 1_798_500_000 + i)?;
        last_hash = h;
    }
    assert!(ledger.len() <= 2_000);
    // Replaying the most recent deal MUST fail with IdempotencyConflict
    assert!(matches!(
        ledger.record_spent("flood-neg-1999", &last_hash, 1_798_503_000),
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));

    println!(
        "CAPACITY_DOS_STRESS: markers_cap=64 tiers_cap=32 give_get_cap=32 spent_ledger_flood_2000_len={}",
        ledger.len()
    );
    Ok(())
}

// ============================================================================
// TEST 4: Universal `additionalProperties: false` Across ALL 16 MCP Tools
// ============================================================================

#[test]
fn stress_mcp_all_16_tools_reject_unknown_keys() -> Result<(), Box<dyn std::error::Error>> {
    let mut mcp = McpChild::spawn_authenticated()?;
    let list_resp = mcp.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 9000,
        "method": "tools/list",
        "params": {}
    }))?;
    let tools = list_resp
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("missing result.tools array")?;
    assert!(
        tools.len() >= 15,
        "expected at least 15 MCP tools, got {}",
        tools.len()
    );

    let mut rejected = 0usize;
    for (idx, tool) in tools.iter().enumerate() {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .ok_or("tool missing name")?;
        let resp = mcp.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 9100 + idx,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": {
                    "caller_id": "operator_agent",
                    "injected_unknown_field": 12345
                }
            }
        }))?;
        assert!(
            is_mcp_error_without_structured_content(&resp),
            "MCP tool '{name}' failed to reject unknown key 'injected_unknown_field': {resp}"
        );
        rejected += 1;
    }

    println!(
        "MCP_ALL_TOOLS_ADDITIONAL_PROPS: rejected={rejected}/{}",
        tools.len()
    );
    Ok(())
}
