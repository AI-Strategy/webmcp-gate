//! End-to-End CLI Subcommand Coverage Suite (`src/cli/commands.rs`).
//!
//! Covers happy paths, flag validation, and fail-closed error exits across:
//! - `--help` / unknown subcommands
//! - `doctor` (`--help`, `--probe-cdp`, forbidden CDP port)
//! - `lint` (`--help`, `--tools <valid>`, `--tools <missing>`)
//! - `eval` (`--help`, `--evals <valid>`, `--evals <missing>`)
//! - `simulate` (`--help`, single scenario slug, unknown slug)
//! - `decide` (`--help`, `--dry-run`, missing/invalid flags, fail-closed without API key)
//! - `serve` (`--help`, invalid flags, non-loopback rejection, live `--max-requests 1` GET)

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_webmcp-gate")
}

fn unique_temp_file(stem: &str, ext: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "webmcp_cli_e2e_{stem}_{}_{nanos}.{ext}",
        std::process::id()
    ))
}

#[test]
fn cli_help_and_unknown_subcommand() -> Result<(), Box<dyn std::error::Error>> {
    let help = Command::new(bin_path()).arg("--help").output()?;
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("Usage: webmcp-gate"));
    assert!(help_stdout.contains("decide"));
    assert!(help_stdout.contains("serve"));

    let unknown = Command::new(bin_path())
        .arg("nonexistent-subcmd")
        .output()?;
    assert!(unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stdout).contains("Usage: webmcp-gate"));

    for help_args in [["mcp", "--help"], ["agent-card", "--help"]] {
        let out = Command::new(bin_path()).args(help_args).output()?;
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("Usage: webmcp-gate"));
    }
    Ok(())
}

#[test]
fn cli_doctor_help_probe_cdp_and_forbidden_port() -> Result<(), Box<dyn std::error::Error>> {
    let help = Command::new(bin_path())
        .args(["doctor", "--help"])
        .output()?;
    assert!(help.status.success());

    // Find an unused loopback port so --probe-cdp deterministically observes unreachable
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let unused_port = listener.local_addr()?.port();
    drop(listener);

    let probe = Command::new(bin_path())
        .args(["doctor", "--probe-cdp"])
        .env(
            "WEBMCP_GATE_CDP_URL",
            format!("ws://127.0.0.1:{unused_port}/devtools/browser/test"),
        )
        .output()?;
    assert!(probe.status.success());
    let probe_json: Value = serde_json::from_slice(&probe.stdout)?;
    assert_eq!(
        probe_json
            .pointer("/cdp_probe/reachable")
            .and_then(Value::as_bool),
        Some(false)
    );

    // Forbidden port 8080 must fail closed with exit code 1
    let bad_port = Command::new(bin_path())
        .arg("doctor")
        .env(
            "WEBMCP_GATE_CDP_URL",
            "ws://127.0.0.1:8080/devtools/browser/bad",
        )
        .output()?;
    assert!(!bad_port.status.success());
    let bad_json: Value = serde_json::from_slice(&bad_port.stdout)?;
    assert_eq!(
        bad_json.get("cdp_endpoint_valid").and_then(Value::as_bool),
        Some(false)
    );
    Ok(())
}

#[test]
fn cli_lint_and_eval_flags_and_error_paths() -> Result<(), Box<dyn std::error::Error>> {
    // lint --help
    let lint_help = Command::new(bin_path()).args(["lint", "--help"]).output()?;
    assert!(lint_help.status.success());

    // lint --tools <missing>
    let lint_missing = Command::new(bin_path())
        .args(["lint", "--tools", "nonexistent_webmcp_tools_file.json"])
        .output()?;
    assert!(!lint_missing.status.success());

    // lint --tools <valid file>
    let tools_file = unique_temp_file("tools", "json");
    let tools_payload = json!([
        {
            "origin": "https://seller.webmcp-gate.example",
            "name": "catalog_search",
            "description": "Search read-only product catalog.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search query string" }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        }
    ]);
    std::fs::write(&tools_file, serde_json::to_string_pretty(&tools_payload)?)?;
    let lint_custom = Command::new(bin_path())
        .args(["lint", "--tools", tools_file.to_string_lossy().as_ref()])
        .env("WEBMCP_GATE_ALLOWED_DOMAINS", "seller.webmcp-gate.example")
        .output()?;
    let _ = std::fs::remove_file(&tools_file);
    assert!(
        lint_custom.status.success(),
        "custom lint failed: {}",
        String::from_utf8_lossy(&lint_custom.stdout)
    );

    // eval --help
    let eval_help = Command::new(bin_path()).args(["eval", "--help"]).output()?;
    assert!(eval_help.status.success());

    // eval --evals <missing>
    let eval_missing = Command::new(bin_path())
        .args(["eval", "--evals", "nonexistent_evals_file.json"])
        .output()?;
    assert!(!eval_missing.status.success());

    // eval --evals <valid Chrome evals.json>
    let evals_file = unique_temp_file("evals", "json");
    let evals_payload = json!([
        {
            "name": "search_catalog_case",
            "prompt": "Find widgets",
            "expectedTools": ["catalog_search"]
        }
    ]);
    std::fs::write(&evals_file, serde_json::to_string_pretty(&evals_payload)?)?;
    let eval_custom = Command::new(bin_path())
        .args(["eval", "--evals", evals_file.to_string_lossy().as_ref()])
        .output()?;
    let _ = std::fs::remove_file(&evals_file);
    assert!(
        eval_custom.status.success(),
        "custom eval failed: {}",
        String::from_utf8_lossy(&eval_custom.stdout)
    );
    let eval_json: Value = serde_json::from_slice(&eval_custom.stdout)?;
    assert_eq!(
        eval_json
            .pointer("/customEvals/valid")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        eval_json
            .pointer("/customEvals/parsedCaseCount")
            .and_then(Value::as_u64),
        Some(1)
    );
    Ok(())
}

#[test]
fn cli_simulate_single_slug_help_and_unknown() -> Result<(), Box<dyn std::error::Error>> {
    let sim_help = Command::new(bin_path())
        .args(["simulate", "--help"])
        .output()?;
    assert!(sim_help.status.success());

    let sim_one = Command::new(bin_path())
        .args(["simulate", "b2b-rfp"])
        .output()?;
    assert!(sim_one.status.success());
    let sim_json: Value = serde_json::from_slice(&sim_one.stdout)?;
    assert_eq!(sim_json.get("passed").and_then(Value::as_bool), Some(true));

    let sim_bad = Command::new(bin_path())
        .args(["simulate", "unknown-scenario-slug"])
        .output()?;
    assert!(!sim_bad.status.success());
    let bad_json: Value = serde_json::from_slice(&sim_bad.stdout)?;
    assert_eq!(bad_json.get("passed").and_then(Value::as_bool), Some(false));
    Ok(())
}

#[test]
fn cli_decide_dry_run_and_flag_validation() -> Result<(), Box<dyn std::error::Error>> {
    let help = Command::new(bin_path())
        .args(["decide", "--help"])
        .output()?;
    assert!(help.status.success());

    // Valid --dry-run builds scrubbed CreateDecisionRequest JSON
    let dry = Command::new(bin_path())
        .args([
            "decide",
            "--batch",
            "pre-checkout",
            "--input",
            "Order 50 units for $4500 with token sk_live_secret1234567890",
            "--dry-run",
        ])
        .output()?;
    assert!(dry.status.success());
    let dry_json: Value = serde_json::from_slice(&dry.stdout)?;
    assert_eq!(
        dry_json.get("mode").and_then(Value::as_str),
        Some("dry_run")
    );
    assert_eq!(
        dry_json.get("batch").and_then(Value::as_str),
        Some("pre-checkout")
    );
    assert!(
        dry_json
            .get("question_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0
    );

    // Invalid / missing argument combinations exit with status 2
    for bad_args in [
        vec!["decide", "--batch"],
        vec!["decide", "--input"],
        vec!["decide", "--unknown-flag"],
        vec![
            "decide",
            "--batch",
            "invalid-batch",
            "--input",
            "hi",
            "--dry-run",
        ],
        vec!["decide", "--batch", "pre-checkout", "--dry-run"],
    ] {
        let out = Command::new(bin_path()).args(&bad_args).output()?;
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}"
        );
    }

    // Live decide without GEMINI_API_KEY must fail closed (non-zero)
    let live_no_key = Command::new(bin_path())
        .args([
            "decide",
            "--batch",
            "pre-checkout",
            "--input",
            "Order 10 units",
        ])
        .env_remove("GEMINI_API_KEY")
        .output()?;
    assert!(!live_no_key.status.success());
    Ok(())
}

#[test]
fn cli_serve_flag_validation_and_live_single_request() -> Result<(), Box<dyn std::error::Error>> {
    let help = Command::new(bin_path())
        .args(["serve", "--help"])
        .output()?;
    assert!(help.status.success());

    for bad_args in [
        vec!["serve", "--bind"],
        vec!["serve", "--max-requests"],
        vec!["serve", "--max-requests", "0"],
        vec!["serve", "--unknown-opt"],
        vec!["serve", "--bind", "0.0.0.0:9440"],
    ] {
        let out = Command::new(bin_path()).args(&bad_args).output()?;
        assert!(
            !out.status.success(),
            "expected failure for serve args {bad_args:?}"
        );
    }

    // Live single-request loopback HTTP server via CLI `serve --bind 127.0.0.1:<port> --max-requests 1`
    let probe_listener = TcpListener::bind("127.0.0.1:0")?;
    let port = probe_listener.local_addr()?.port();
    drop(probe_listener);

    let bind_addr = format!("127.0.0.1:{port}");
    let mut child = Command::new(bin_path())
        .args(["serve", "--bind", &bind_addr, "--max-requests", "1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let mut stream_opt = None;
    for _ in 0..40 {
        if let Ok(s) = TcpStream::connect(&bind_addr) {
            stream_opt = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let Some(mut stream) = stream_opt else {
        let _ = child.kill();
        return Err(format!("webmcp-gate serve did not bind {bind_addr} in time").into());
    };

    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    write!(
        stream,
        "GET /.well-known/agent-card.json HTTP/1.1\r\nHost: {bind_addr}\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;

    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK from serve agent-card, got: {response}"
    );
    assert!(
        response.contains("supportedInterfaces") || response.contains("capabilities"),
        "expected A2A AgentCard JSON body, got: {response}"
    );

    let status = child.wait()?;
    assert!(status.success(), "serve --max-requests 1 should exit 0");
    Ok(())
}
