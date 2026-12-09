//! Repository Metadata, Plugin, MCP Surface & Formal Proofs Drift Check.
//!
//! Guards against silent drift between executable sources of truth and
//! documentation / Antigravity plugin manifests across:
//! 1. Package versions (`Cargo.toml` workspace members, live `webmcp-gate doctor`
//!    and `mcp` `initialize`, `plugin/plugin.json`, `plugin/bin/webmcp-gate-manifest.json`,
//!    `plugin/scripts/webmcp-gate-launcher.mjs`, `plugin/` docs/rules/agents/skills,
//!    `README.md`, `CHANGELOG.md`, `proofs/README.md`) using dynamic semver scanning.
//! 2. Live MCP tool, SEP-2640 skill, prompt & commerce simulation surfaces
//!    (`webmcp-gate mcp` `tools/list`, `skills/list`, `prompts/list`, and
//!    `run_all_simulations()`) vs `plugin/skills/webmcp-gate/SKILL.md` `allowed-tools`,
//!    `README.md`, `plugin/README.md`, `plugin/rules/AGENTS.md`, and subagents.
//! 3. Lean 4 theorem count (`proofs/**/*.lean`, comment/string-stripped) and
//!    `#[kani::proof]` harness count + exact function names (`src/verified_kernel.rs`)
//!    vs `proofs/README.md`, `README.md`, and `plugin/` manifests/docs.
//! 4. Antigravity plugin bundle asset/script path integrity (`plugin.json`,
//!    `mcp_config.json`, `webmcp-gate-manifest.json`).
//!
//! Runs automatically under `cargo test --workspace --all-targets` and CI
//! (`WEBMCP_REQUIRE_DRIFT_CHECK=1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use webmcp_gate::simulations::run_all_simulations;

const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_webmcp-gate")
}

/// Returns the repository root when running inside a full workspace checkout.
/// Returns `None` inside a stripped `cargo package` tarball where `plugin/` and
/// `proofs/` are excluded by `Cargo.toml`, unless `WEBMCP_REQUIRE_DRIFT_CHECK=1`.
fn repo_root() -> Option<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let has_repo_dirs = root.join("plugin").is_dir() && root.join("proofs").is_dir();
    if has_repo_dirs {
        return Some(root);
    }
    if std::env::var("WEBMCP_REQUIRE_DRIFT_CHECK")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        panic!(
            "WEBMCP_REQUIRE_DRIFT_CHECK=1 but plugin/ or proofs/ is missing under {}",
            root.display()
        );
    }
    eprintln!(
        "Skipping repo_drift_check: plugin/ or proofs/ absent under {} (packaged crate build)",
        root.display()
    );
    None
}

fn read_text(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => panic!("failed to read {}: {e}", path.display()),
    }
}

fn assert_no_drift(category: &str, drifts: &[String]) {
    if !drifts.is_empty() {
        let mut msg = format!(
            "\n=== {category} DRIFT DETECTED ({} issue(s)) ===\n",
            drifts.len()
        );
        for (i, d) in drifts.iter().enumerate() {
            msg.push_str(&format!("  {}. {d}\n", i + 1));
        }
        panic!("{msg}");
    }
}

fn parse_cargo_toml_package_version(content: &str) -> Option<String> {
    let mut in_package = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some(rest) = line.strip_prefix("version")
            && let Some(after_eq) = rest.trim_start().strip_prefix('=')
        {
            let val = after_eq.trim();
            if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                return Some(inner.to_string());
            }
        }
    }
    None
}

/// Dynamically finds 3-part `0.x.y` package version mentions (e.g. `v0.4.0`,
/// `version: "0.5.0"`, `"version": "0.5.0"`, `0.5.0-fallback`) so future version
/// bumps catch stale references without maintaining a hardcoded list of old versions.
/// Ignores 2-part protocol versions (`v1.0`, `v0.2`) and non-`0.x.y` external
/// toolchain versions (`v4.20.0`, `1.102.2`).
fn find_zero_major_semvers(text: &str) -> Vec<(usize, String, String)> {
    let mut hits = Vec::new();
    for (line_idx, line) in text.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            // Look for `0.<digits>.<digits>`
            if bytes[i] == b'0' && i + 4 < bytes.len() && bytes[i + 1] == b'.' {
                let prev_ok = i == 0
                    || (!bytes[i - 1].is_ascii_digit()
                        && bytes[i - 1] != b'.'
                        && bytes[i - 1] != b'_');
                // Exclude IP addresses like `0.0.0.0` or `127.0.0.1`
                if prev_ok {
                    let mut j = i + 2;
                    let minor_start = j;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j > minor_start && j < bytes.len() && bytes[j] == b'.' {
                        j += 1;
                        let patch_start = j;
                        while j < bytes.len() && bytes[j].is_ascii_digit() {
                            j += 1;
                        }
                        let after_ok =
                            j == bytes.len() || (!bytes[j].is_ascii_digit() && bytes[j] != b'.');
                        if j > patch_start && after_ok {
                            let ver = line[i..j].to_string();
                            hits.push((line_idx + 1, ver, line.trim().to_string()));
                            i = j;
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
    }
    hits
}

fn send_rpc(
    stdin: &mut impl Write,
    reader: &mut impl BufRead,
    req: &Value,
) -> Result<Value, String> {
    let line = serde_json::to_string(req).map_err(|e| format!("serialize RPC: {e}"))?;
    writeln!(stdin, "{line}").map_err(|e| format!("write RPC: {e}"))?;
    stdin.flush().map_err(|e| format!("flush RPC: {e}"))?;
    let mut resp_line = String::new();
    let n = reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("read RPC: {e}"))?;
    if n == 0 {
        return Err("unexpected EOF reading MCP response".to_string());
    }
    serde_json::from_str(resp_line.trim()).map_err(|e| format!("parse RPC JSON: {e}"))
}

struct LiveMcpSnapshot {
    server_version: String,
    tool_names: BTreeSet<String>,
    skill_uris: BTreeSet<String>,
    prompt_names: BTreeSet<String>,
}

fn collect_live_mcp_snapshot() -> LiveMcpSnapshot {
    let mut child = match Command::new(bin_path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn webmcp-gate mcp: {e}"),
    };

    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => panic!("child stdin unavailable"),
    };
    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => panic!("child stdout unavailable"),
    };
    let mut reader = BufReader::new(stdout);

    let init_resp = match send_rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "repo-drift-check", "version": "1.0.0" }
            }
        }),
    ) {
        Ok(v) => v,
        Err(e) => panic!("initialize RPC failed: {e}"),
    };

    let server_version = init_resp
        .pointer("/result/serverInfo/version")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let tools_resp = match send_rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    ) {
        Ok(v) => v,
        Err(e) => panic!("tools/list RPC failed: {e}"),
    };

    let mut tool_names = BTreeSet::new();
    let tools = match tools_resp
        .pointer("/result/tools")
        .and_then(Value::as_array)
    {
        Some(arr) => arr,
        None => panic!("tools/list response missing result.tools array"),
    };
    for t in tools {
        let name = match t.get("name").and_then(Value::as_str) {
            Some(n) => n.to_string(),
            None => panic!("tool entry missing string name: {t}"),
        };
        assert!(
            tool_names.insert(name.clone()),
            "duplicate MCP tool name in tools/list: {name}"
        );
    }

    let skills_resp = match send_rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "skills/list",
            "params": {}
        }),
    ) {
        Ok(v) => v,
        Err(e) => panic!("skills/list RPC failed: {e}"),
    };

    let mut skill_uris = BTreeSet::new();
    if let Some(skills) = skills_resp
        .pointer("/result/skills")
        .and_then(Value::as_array)
    {
        for s in skills {
            if let Some(uri) = s.get("uri").and_then(Value::as_str) {
                skill_uris.insert(uri.to_string());
            }
        }
    }

    let prompts_resp = match send_rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "prompts/list",
            "params": {}
        }),
    ) {
        Ok(v) => v,
        Err(e) => panic!("prompts/list RPC failed: {e}"),
    };

    let mut prompt_names = BTreeSet::new();
    if let Some(prompts) = prompts_resp
        .pointer("/result/prompts")
        .and_then(Value::as_array)
    {
        for p in prompts {
            if let Some(name) = p.get("name").and_then(Value::as_str) {
                prompt_names.insert(name.to_string());
            }
        }
    }

    drop(stdin);
    let _ = child.wait();

    LiveMcpSnapshot {
        server_version,
        tool_names,
        skill_uris,
        prompt_names,
    }
}

fn collect_live_doctor_version() -> String {
    let output = match Command::new(bin_path()).arg("doctor").output() {
        Ok(o) => o,
        Err(e) => panic!("failed to run webmcp-gate doctor: {e}"),
    };
    assert!(
        output.status.success(),
        "webmcp-gate doctor exited with {}",
        output.status
    );
    let parsed: Value = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(e) => panic!("failed to parse doctor JSON output: {e}"),
    };
    parsed
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// Strip Lean 4 line comments (`-- ...`), nested block comments (`/- ... -/`),
/// character literals (`'...'`), and string literal interiors (`"..."`),
/// preserving newlines. Mirrors `scripts/verify_zero_axioms.py`.
fn strip_lean_comments_and_strings(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut block_depth: usize = 0;

    while i < n {
        let ch = chars[i];
        let nxt = if i + 1 < n { Some(chars[i + 1]) } else { None };

        if block_depth > 0 {
            if ch == '/' && nxt == Some('-') {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if ch == '-' && nxt == Some('/') {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if ch == '\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if ch == '/' && nxt == Some('-') {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }

        if ch == '-' && nxt == Some('-') {
            while i < n && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if ch == '\'' {
            if i + 2 < n && chars[i + 1] != '\\' && chars[i + 1] != '\'' && chars[i + 2] == '\'' {
                out.push_str("' '");
                i += 3;
                continue;
            }
            if i + 3 < n && chars[i + 1] == '\\' && chars[i + 3] == '\'' {
                out.push_str("'  '");
                i += 4;
                continue;
            }
        }

        if ch == 'r' && nxt.is_some_and(|c| c == '#' || c == '"') {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while j < n && chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            if j < n && chars[j] == '"' {
                // Lean 4 raw string literal `r#*"..."#*` (`RT2-39`)
                out.push('r');
                for _ in 0..hashes {
                    out.push('#');
                }
                out.push('"');
                i = j + 1;
                while i < n {
                    if chars[i] == '"' {
                        let mut close_hashes = 0usize;
                        while i + 1 + close_hashes < n
                            && chars[i + 1 + close_hashes] == '#'
                            && close_hashes < hashes
                        {
                            close_hashes += 1;
                        }
                        if close_hashes == hashes {
                            out.push('"');
                            for _ in 0..hashes {
                                out.push('#');
                            }
                            i += 1 + hashes;
                            break;
                        }
                    }
                    if chars[i] == '\n' {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                    i += 1;
                }
                continue;
            }
        }

        if ch == '"' {
            out.push('"');
            i += 1;
            while i < n {
                let c = chars[i];
                if c == '\\' && i + 1 < n {
                    out.push_str("  ");
                    i += 2;
                } else if c == '"' {
                    out.push('"');
                    i += 1;
                    break;
                } else if c == '\n' {
                    out.push('\n');
                    i += 1;
                } else {
                    out.push(' ');
                    i += 1;
                }
            }
            continue;
        }

        out.push(ch);
        i += 1;
    }

    out
}

fn is_lean_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || ch == '«'
}

/// Count `theorem` and `lemma` declarations in comment/string-stripped Lean 4 source.
/// When `exported_only` is `true`, skips `private` helper theorems/lemmas.
fn count_lean_theorems_filtered(source: &str, exported_only: bool) -> usize {
    let clean = strip_lean_comments_and_strings(source);
    let mut count = 0usize;

    for raw_line in clean.lines() {
        let mut s = raw_line.trim_start();
        let mut is_private = false;
        while let Some(after_at) = s.strip_prefix('@') {
            let trimmed = after_at.trim_start();
            if let Some(after_bracket) = trimmed.strip_prefix('[')
                && let Some(close_idx) = after_bracket.find(']')
            {
                s = after_bracket[close_idx + 1..].trim_start();
                continue;
            }
            break;
        }
        loop {
            let mut stripped = false;
            for modifier in [
                "protected",
                "private",
                "noncomputable",
                "nonrec",
                "scoped",
                "local",
            ] {
                if let Some(rest) = s.strip_prefix(modifier)
                    && rest.starts_with(char::is_whitespace)
                {
                    if modifier == "private" {
                        is_private = true;
                    }
                    s = rest.trim_start();
                    stripped = true;
                    break;
                }
            }
            if !stripped {
                break;
            }
        }
        if exported_only && is_private {
            continue;
        }
        for kw in ["theorem", "lemma"] {
            if let Some(rest) = s.strip_prefix(kw)
                && rest.starts_with(char::is_whitespace)
            {
                let name_start = rest.trim_start();
                if let Some(first_ch) = name_start.chars().next()
                    && is_lean_ident_start(first_ch)
                {
                    count += 1;
                    break;
                }
            }
        }
    }

    count
}

fn count_lean_theorems(source: &str) -> usize {
    count_lean_theorems_filtered(source, false)
}

fn collect_lean_theorem_counts_filtered(
    proofs_dir: &Path,
    exported_only: bool,
) -> BTreeMap<String, usize> {
    fn walk(base: &Path, dir: &Path, exported_only: bool, acc: &mut BTreeMap<String, usize>) {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(err) => panic!("failed to read {}: {err}", dir.display()),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => panic!("dir entry error under {}: {err}", dir.display()),
            };
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) == Some(".lake") {
                    continue;
                }
                walk(base, &path, exported_only, acc);
            } else if path.extension().and_then(|e| e.to_str()) == Some("lean") {
                let rel = match path.strip_prefix(base) {
                    Ok(r) => r.to_string_lossy().replace('\\', "/"),
                    Err(err) => panic!("strip_prefix failed: {err}"),
                };
                let src = read_text(&path);
                let c = count_lean_theorems_filtered(&src, exported_only);
                if c > 0 {
                    acc.insert(rel, c);
                }
            }
        }
    }

    let mut counts = BTreeMap::new();
    walk(proofs_dir, proofs_dir, exported_only, &mut counts);
    counts
}

fn collect_lean_theorem_counts(proofs_dir: &Path) -> BTreeMap<String, usize> {
    collect_lean_theorem_counts_filtered(proofs_dir, false)
}

/// Recursively collect all `#[kani::proof]` harness function names under `dir`.
fn collect_kani_harness_names_in_dir(dir: &Path) -> BTreeSet<String> {
    fn walk(dir: &Path, acc: &mut BTreeSet<String>) {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(err) => panic!("failed to read {}: {err}", dir.display()),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => panic!("dir entry error under {}: {err}", dir.display()),
            };
            let path = entry.path();
            if path.is_dir() {
                walk(&path, acc);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let src = read_text(&path);
                for name in collect_kani_harness_names(&src) {
                    acc.insert(name);
                }
            }
        }
    }

    let mut names = BTreeSet::new();
    walk(dir, &mut names);
    names
}

/// Extract exact `#[kani::proof]` harness function names from a Rust source file.
fn collect_kani_harness_names(rust_src: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut awaiting_fn = false;

    for raw in rust_src.lines() {
        let line = raw.trim();
        if line == "#[kani::proof]" {
            awaiting_fn = true;
            continue;
        }
        if awaiting_fn {
            if line.starts_with("#[") || line.is_empty() || line.starts_with("//") {
                continue;
            }
            if let Some(after_fn) = line.strip_prefix("fn ") {
                let fn_name: String = after_fn
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !fn_name.is_empty() {
                    names.insert(fn_name);
                }
            }
            awaiting_fn = false;
        }
    }

    names
}

/// Extract numeric claims matching `<number><sep><keyword>` (case-insensitive)
/// such as `261-theorem`, `261 zero-`sorry``, `16-tool`, `16 hardened MCP tools`.
fn find_numeric_claims(text: &str, patterns: &[&str]) -> Vec<(usize, usize, String)> {
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let prev_ok = i == 0
                    || (!bytes[i - 1].is_ascii_alphanumeric()
                        && bytes[i - 1] != b'.'
                        && bytes[i - 1] != b'_');
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if prev_ok {
                    let rest = &lower[i..];
                    for pat in patterns {
                        if rest.starts_with(pat)
                            && let Ok(num) = lower[start..i].parse::<usize>()
                        {
                            hits.push((idx + 1, num, line.trim().to_string()));
                            break;
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    hits
}

fn parse_skill_allowed_tools(skill_md: &str) -> BTreeSet<String> {
    let mut tools = BTreeSet::new();
    let mut in_allowed_tools = false;
    for raw in skill_md.lines() {
        let trimmed = raw.trim();
        if trimmed == "allowed-tools:" {
            in_allowed_tools = true;
            continue;
        }
        if in_allowed_tools {
            if let Some(item) = trimmed.strip_prefix("- ") {
                tools.insert(item.trim().to_string());
            } else if !trimmed.is_empty() {
                break;
            }
        }
    }
    tools
}

#[test]
fn version_drift_across_workspace_binary_plugin_and_docs() {
    let Some(root) = repo_root() else {
        return;
    };
    let mut drifts = Vec::new();
    let expected = PKG_VERSION;
    let v_tag = format!("v{expected}");

    // 1. Workspace Cargo.toml files
    for rel in [
        "Cargo.toml",
        "crates/webmcp-gate-middleware/Cargo.toml",
        "crates/webmcp-gate-wasm/Cargo.toml",
    ] {
        let content = read_text(&root.join(rel));
        match parse_cargo_toml_package_version(&content) {
            Some(v) if v == expected => {}
            other => drifts.push(format!(
                "{rel}: expected version \"{expected}\", got {other:?}"
            )),
        }
    }

    // 2. Live compiled binary runtime versions (`doctor` & `mcp initialize`)
    let doctor_ver = collect_live_doctor_version();
    if doctor_ver != expected {
        drifts.push(format!(
            "live `webmcp-gate doctor` JSON version: expected \"{expected}\", got \"{doctor_ver}\""
        ));
    }
    let mcp = collect_live_mcp_snapshot();
    if mcp.server_version != expected {
        drifts.push(format!(
            "live `webmcp-gate mcp` initialize serverInfo.version: expected \"{expected}\", got \"{}\"",
            mcp.server_version
        ));
    }

    // 3. Antigravity plugin JSON manifests & launcher
    let plugin_json: Value =
        match serde_json::from_str(&read_text(&root.join("plugin/plugin.json"))) {
            Ok(v) => v,
            Err(e) => panic!("invalid plugin/plugin.json: {e}"),
        };
    let p_ver = plugin_json
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if p_ver != expected {
        drifts.push(format!(
            "plugin/plugin.json: expected version \"{expected}\", got \"{p_ver}\""
        ));
    }

    let manifest_json: Value = match serde_json::from_str(&read_text(
        &root.join("plugin/bin/webmcp-gate-manifest.json"),
    )) {
        Ok(v) => v,
        Err(e) => panic!("invalid plugin/bin/webmcp-gate-manifest.json: {e}"),
    };
    let m_ver = manifest_json
        .get("packageVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if m_ver != expected {
        drifts.push(format!(
            "plugin/bin/webmcp-gate-manifest.json: expected packageVersion \"{expected}\", got \"{m_ver}\""
        ));
    }

    let launcher = read_text(&root.join("plugin/scripts/webmcp-gate-launcher.mjs"));
    let expected_fallback = format!("version: \"{expected}-fallback\"");
    if !launcher.contains(&expected_fallback) {
        drifts.push(format!(
            "plugin/scripts/webmcp-gate-launcher.mjs: missing `{expected_fallback}`"
        ));
    }

    // 4. Plugin markdown files (SKILL.md, AGENTS.md, agents/*.md, plugin/README.md)
    let skill_md = read_text(&root.join("plugin/skills/webmcp-gate/SKILL.md"));
    let expected_skill_yaml = format!("version: \"{expected}\"");
    if !skill_md.contains(&expected_skill_yaml) {
        drifts.push(format!(
            "plugin/skills/webmcp-gate/SKILL.md: missing YAML `{expected_skill_yaml}`"
        ));
    }
    if !skill_md.contains(&format!("(`{v_tag}`)")) {
        drifts.push(format!(
            "plugin/skills/webmcp-gate/SKILL.md: heading missing `(`{v_tag}`)`"
        ));
    }

    // Dynamically scan current-release plugin docs/rules/agents for any stale `0.x.y` semver
    for plugin_doc_rel in [
        "plugin/rules/AGENTS.md",
        "plugin/agents/webmcp-negotiator.md",
        "plugin/agents/webmcp-sales-auditor.md",
        "plugin/README.md",
    ] {
        let text = read_text(&root.join(plugin_doc_rel));
        if !text.contains(&v_tag) {
            drifts.push(format!(
                "{plugin_doc_rel}: missing current version `{v_tag}`"
            ));
        }
        for (line_no, found_ver, line_text) in find_zero_major_semvers(&text) {
            if found_ver != expected {
                drifts.push(format!(
                    "{plugin_doc_rel}:{line_no}: stale package version `{found_ver}` (expected `{expected}`) in `{line_text}`"
                ));
            }
        }
    }

    let auditor_md = read_text(&root.join("plugin/agents/webmcp-sales-auditor.md"));
    let expected_auditor_ver = format!("version: \"{expected}\"");
    if !auditor_md.contains(&expected_auditor_ver) {
        drifts.push(format!(
            "plugin/agents/webmcp-sales-auditor.md: doctor check should assert `{expected_auditor_ver}`"
        ));
    }

    let plugin_readme = read_text(&root.join("plugin/README.md"));
    let expected_doctor_sample = format!("\"version\": \"{expected}\"");
    if !plugin_readme.contains(&expected_doctor_sample) {
        drifts.push(format!(
            "plugin/README.md: expected doctor JSON example to contain `{expected_doctor_sample}`"
        ));
    }
    let expected_fallback_doc = format!("{expected}-fallback");
    if !plugin_readme.contains(&expected_fallback_doc) {
        drifts.push(format!(
            "plugin/README.md: troubleshooting table should reference `{expected_fallback_doc}`"
        ));
    }

    // 5. Top-level README.md, CHANGELOG.md, and proofs/README.md
    let root_readme = read_text(&root.join("README.md"));
    let root_h1 = root_readme.lines().next().unwrap_or_default();
    if !root_h1.contains(&format!("`{v_tag}`")) {
        drifts.push(format!(
            "README.md: line 1 heading should reference `{v_tag}`, got: {root_h1}"
        ));
    }
    for required_section in [
        format!("## Core Capabilities (`{v_tag}`)"),
        format!("### Environment Variables (`{v_tag}`)"),
        format!("## MCP Server Surface (`webmcp-gate mcp` & `POST /mcp` — `{v_tag}`)"),
    ] {
        if !root_readme.contains(&required_section) {
            drifts.push(format!("README.md: missing heading `{required_section}`"));
        }
    }

    let changelog = read_text(&root.join("CHANGELOG.md"));
    let first_release_heading = changelog
        .lines()
        .find(|l| l.starts_with("## ["))
        .unwrap_or_default();
    let expected_changelog_prefix = format!("## [{expected}]");
    if !first_release_heading.starts_with(&expected_changelog_prefix) {
        drifts.push(format!(
            "CHANGELOG.md: top release heading should start with `{expected_changelog_prefix}`, got `{first_release_heading}`"
        ));
    }

    let proofs_readme = read_text(&root.join("proofs/README.md"));
    let proofs_h1 = proofs_readme.lines().next().unwrap_or_default();
    if !proofs_h1.contains(&v_tag) {
        drifts.push(format!(
            "proofs/README.md: line 1 heading should reference `{v_tag}`, got: {proofs_h1}"
        ));
    }

    // 6. Lean 4 OracleMain.lean ORACLE_VERSION parity (`RT2-38`, `RT2-53`)
    let oracle_main = read_text(&root.join("proofs/WebMcpKernel/OracleMain.lean"));
    let expected_oracle_ver = format!("def ORACLE_VERSION : String := \"{expected}\"");
    if !oracle_main.contains(&expected_oracle_ver) {
        drifts.push(format!(
            "proofs/WebMcpKernel/OracleMain.lean: missing `{expected_oracle_ver}`"
        ));
    }

    assert_no_drift("VERSION", &drifts);
}

#[test]
fn mcp_tool_skill_prompt_and_simulation_surface_drift() {
    let Some(root) = repo_root() else {
        return;
    };
    let mut drifts = Vec::new();
    let mcp = collect_live_mcp_snapshot();
    let live_tool_count = mcp.tool_names.len();
    assert!(
        live_tool_count > 0,
        "live `webmcp-gate mcp` tools/list returned 0 tools"
    );
    assert!(
        !mcp.prompt_names.is_empty(),
        "live `webmcp-gate mcp` prompts/list returned 0 prompts"
    );

    // 1. Exact set equality between live tools/list and plugin/skills/webmcp-gate/SKILL.md allowed-tools
    let skill_md = read_text(&root.join("plugin/skills/webmcp-gate/SKILL.md"));
    let skill_tools = parse_skill_allowed_tools(&skill_md);
    for missing in mcp.tool_names.difference(&skill_tools) {
        drifts.push(format!(
            "plugin/skills/webmcp-gate/SKILL.md: allowed-tools missing live MCP tool `{missing}`"
        ));
    }
    for extra in skill_tools.difference(&mcp.tool_names) {
        drifts.push(format!(
            "plugin/skills/webmcp-gate/SKILL.md: allowed-tools lists unknown tool `{extra}` not in live tools/list"
        ));
    }

    // 2. Every live MCP tool & skill URI must be documented in README.md and plugin/README.md
    for doc_rel in ["README.md", "plugin/README.md"] {
        let doc = read_text(&root.join(doc_rel));
        let expected_heading = format!("### {live_tool_count} Hardened MCP Tools");
        if !doc.contains(&expected_heading) {
            drifts.push(format!("{doc_rel}: missing heading `{expected_heading}`"));
        }
        for tool in &mcp.tool_names {
            let needle = format!("`{tool}`");
            if !doc.contains(&needle) {
                drifts.push(format!("{doc_rel}: missing live MCP tool {needle}"));
            }
        }
        for uri in &mcp.skill_uris {
            if !doc.contains(uri.as_str()) {
                drifts.push(format!(
                    "{doc_rel}: missing live SEP-2640 skill URI `{uri}`"
                ));
            }
        }
    }

    // 3. Every live MCP fallback prompt must be documented in README.md
    let root_readme = read_text(&root.join("README.md"));
    for prompt in &mcp.prompt_names {
        let needle = format!("`{prompt}`");
        if !root_readme.contains(&needle) {
            drifts.push(format!("README.md: missing live MCP prompt {needle}"));
        }
    }

    // 4. Every live commerce simulation scenario slug must be documented across README, plugin/README, and auditor
    let sim_report = match run_all_simulations() {
        Ok(r) => r,
        Err(e) => panic!("run_all_simulations failed: {e}"),
    };
    let live_sim_slugs: BTreeSet<&'static str> = sim_report
        .scenarios
        .iter()
        .map(|s| s.scenario.slug())
        .collect();
    assert!(
        !live_sim_slugs.is_empty(),
        "run_all_simulations returned 0 scenarios"
    );
    for doc_rel in [
        "README.md",
        "plugin/README.md",
        "plugin/agents/webmcp-sales-auditor.md",
    ] {
        let doc = read_text(&root.join(doc_rel));
        for slug in &live_sim_slugs {
            let needle = format!("`{slug}`");
            if !doc.contains(&needle) {
                drifts.push(format!(
                    "{doc_rel}: missing live commerce simulation slug {needle}"
                ));
            }
        }
    }

    // 5. Tool count claims across docs & plugin files
    let tool_count_patterns = [
        " mcp tools",
        " hardened mcp tools",
        "-tool caller",
        "-tool `forbidden_callers`",
    ];
    for doc_rel in [
        "README.md",
        "plugin/README.md",
        "plugin/rules/AGENTS.md",
        "plugin/skills/webmcp-gate/SKILL.md",
        "plugin/agents/webmcp-sales-auditor.md",
    ] {
        let doc = read_text(&root.join(doc_rel));
        for (line_no, claimed, line_text) in find_numeric_claims(&doc, &tool_count_patterns) {
            if line_text.contains("antigravity_plugin_manager_v030.jpg") {
                continue;
            }
            if claimed != live_tool_count {
                drifts.push(format!(
                    "{doc_rel}:{line_no}: claims {claimed} MCP tools, but live tools/list exposes {live_tool_count} (`{line_text}`)"
                ));
            }
        }
    }

    assert_no_drift("MCP TOOL, SKILL, PROMPT & SIMULATION SURFACE", &drifts);
}

#[test]
fn lean_theorem_and_kani_harness_drift_across_proofs_plugin_and_docs() {
    let Some(root) = repo_root() else {
        return;
    };
    let mut drifts = Vec::new();

    // 1. Authoritative Lean 4 theorem counts from proofs/**/*.lean
    let per_module = collect_lean_theorem_counts(&root.join("proofs"));
    let total_theorems: usize = per_module.values().sum();
    let exported_theorems: usize = collect_lean_theorem_counts_filtered(&root.join("proofs"), true)
        .values()
        .sum();
    assert!(
        total_theorems > 0 && exported_theorems > 0,
        "expected Lean 4 theorems under proofs/, found total={total_theorems} exported={exported_theorems}"
    );

    // 2. Verify proofs/README.md per-module inventory table matches every .lean file
    let proofs_readme = read_text(&root.join("proofs/README.md"));
    for (rel_lean, actual_count) in &per_module {
        let expected_cell = format!("[`{rel_lean}`](./{rel_lean}) | **{actual_count}**");
        if !proofs_readme.contains(&expected_cell) {
            drifts.push(format!(
                "proofs/README.md: module table missing exact count `{expected_cell}`"
            ));
        }
    }
    let expected_total_row_prefix = format!("| **Total** | **{total_theorems}**");
    if !proofs_readme.contains(&expected_total_row_prefix) {
        drifts.push(format!(
            "proofs/README.md: total row missing `{expected_total_row_prefix}`"
        ));
    }

    // 3. Verify theorem count claims across README.md, proofs/README.md, and plugin/
    let theorem_patterns = [
        "-theorem",
        " exported kernel-verified theorems",
        " exported",
        " kernel-verified theorems",
        " zero-`sorry`",
        " zero-sorry",
    ];
    for doc_rel in [
        "README.md",
        "proofs/README.md",
        "plugin/plugin.json",
        "plugin/README.md",
        "plugin/rules/AGENTS.md",
        "plugin/skills/webmcp-gate/SKILL.md",
        "plugin/agents/webmcp-negotiator.md",
        "plugin/agents/webmcp-sales-auditor.md",
    ] {
        let doc = read_text(&root.join(doc_rel));
        let hits = find_numeric_claims(&doc, &theorem_patterns);
        if hits.is_empty() {
            drifts.push(format!(
                "{doc_rel}: expected a Lean 4 theorem count claim ({exported_theorems} exported / {total_theorems} total), found none"
            ));
        }
        for (line_no, claimed, line_text) in hits {
            if line_text.contains("ARCHITECTURE_v4.0.md") {
                continue;
            }
            if claimed != total_theorems && claimed != exported_theorems {
                drifts.push(format!(
                    "{doc_rel}:{line_no}: claims {claimed} Lean 4 theorems, but proofs/ contains {exported_theorems} exported / {total_theorems} total (`{line_text}`)"
                ));
            }
        }
    }

    // 4. Authoritative Kani CBMC harness count & exact function names across src/**/*.rs
    let actual_kani_harnesses = collect_kani_harness_names_in_dir(&root.join("src"));
    assert!(
        !actual_kani_harnesses.is_empty(),
        "expected #[kani::proof] harnesses under src/"
    );

    for harness_name in &actual_kani_harnesses {
        let needle = format!("`{harness_name}`");
        if !proofs_readme.contains(&needle) {
            drifts.push(format!(
                "proofs/README.md: missing Kani CBMC harness {needle} defined under src/"
            ));
        }
    }

    let kani_patterns = [" kani harnesses", " `#[cfg(kani)]`", " kani cbmc"];
    for doc_rel in ["README.md", "proofs/README.md"] {
        let doc = read_text(&root.join(doc_rel));
        for (line_no, claimed, line_text) in find_numeric_claims(&doc, &kani_patterns) {
            if claimed != actual_kani_harnesses.len() {
                drifts.push(format!(
                    "{doc_rel}:{line_no}: claims {claimed} Kani harnesses, but src/ has {} (`{line_text}`)",
                    actual_kani_harnesses.len()
                ));
            }
        }
    }

    assert_no_drift("LEAN 4 & KANI FORMAL PROOFS", &drifts);
}

#[test]
fn plugin_bundle_asset_and_script_paths_exist() {
    let Some(root) = repo_root() else {
        return;
    };
    let plugin_dir = root.join("plugin");
    let mut drifts = Vec::new();

    // 1. plugin/plugin.json logo asset exists
    let plugin_json: Value = match serde_json::from_str(&read_text(&plugin_dir.join("plugin.json")))
    {
        Ok(v) => v,
        Err(e) => panic!("invalid plugin/plugin.json: {e}"),
    };
    match plugin_json.get("logo").and_then(Value::as_str) {
        Some(logo_rel) if plugin_dir.join(logo_rel).is_file() => {}
        other => drifts.push(format!(
            "plugin/plugin.json: logo path {other:?} does not exist under plugin/"
        )),
    }

    // 2. plugin/mcp_config.json ${PLUGIN_ROOT}/... script paths exist
    let mcp_cfg: Value = match serde_json::from_str(&read_text(&plugin_dir.join("mcp_config.json")))
    {
        Ok(v) => v,
        Err(e) => panic!("invalid plugin/mcp_config.json: {e}"),
    };
    let args = mcp_cfg
        .pointer("/mcpServers/webmcp-gate/args")
        .and_then(Value::as_array);
    match args {
        Some(arr) if !arr.is_empty() => {
            for arg in arr {
                if let Some(s) = arg.as_str()
                    && let Some(rel) = s.strip_prefix("${PLUGIN_ROOT}/")
                    && !plugin_dir.join(rel).is_file()
                {
                    drifts.push(format!(
                        "plugin/mcp_config.json: referenced file `{s}` missing at plugin/{rel}"
                    ));
                }
            }
        }
        _ => drifts.push("plugin/mcp_config.json: missing mcpServers.webmcp-gate.args".to_string()),
    }

    // 3. plugin/bin/webmcp-gate-manifest.json declares all 6 release platform targets
    let manifest: Value = match serde_json::from_str(&read_text(
        &plugin_dir.join("bin/webmcp-gate-manifest.json"),
    )) {
        Ok(v) => v,
        Err(e) => panic!("invalid plugin/bin/webmcp-gate-manifest.json: {e}"),
    };
    for target in [
        "win32-x64",
        "win32-arm64",
        "linux-x64",
        "linux-arm64",
        "darwin-arm64",
        "darwin-x64",
    ] {
        if manifest.pointer(&format!("/targets/{target}")).is_none() {
            drifts.push(format!(
                "plugin/bin/webmcp-gate-manifest.json: missing target `{target}`"
            ));
        }
    }

    assert_no_drift("PLUGIN BUNDLE INTEGRITY", &drifts);
}

#[test]
fn lean_scanner_ignores_comments_and_strings() {
    let sample = r##"
-- theorem commented_out : True := trivial
/-
  theorem in_block_comment : True := trivial
  /- nested block comment
     lemma nested_comment : True := trivial
  -/
  theorem still_in_block : True := trivial
-/
def s : String := "theorem in_string : True := trivial"
def rawS : String := r#"theorem in_raw_string : True := trivial \"#
def quoteChar : Char := '"'
theorem real_one : True := trivial
@[simp] private theorem real_two : True := trivial
protected lemma real_three : True := trivial
"##;
    assert_eq!(count_lean_theorems(sample), 3);
    assert_eq!(count_lean_theorems_filtered(sample, true), 2);
}

/// `RT2-53`: Enforce `#![forbid(unsafe_code)]` and zero `.unwrap()`/`.expect(` in non-test
/// production code across workspace sub-crates (`webmcp-gate-middleware` and `webmcp-gate-wasm`).
#[test]
fn subcrate_forbid_unsafe_and_zero_unwrap_hygiene() {
    let Some(root) = repo_root() else {
        return;
    };
    let mut drifts = Vec::new();
    for subcrate in ["crates/webmcp-gate-middleware", "crates/webmcp-gate-wasm"] {
        let lib_rs = root.join(subcrate).join("src/lib.rs");
        let lib_src = read_text(&lib_rs);
        if !lib_src.contains("#![forbid(unsafe_code)]") {
            drifts.push(format!(
                "{subcrate}/src/lib.rs: missing `#![forbid(unsafe_code)]`"
            ));
        }

        let src_dir = root.join(subcrate).join("src");
        let mut stack = vec![src_dir];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    let src = read_text(&path);
                    let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
                    for (idx, line) in prod.lines().enumerate() {
                        let trimmed = line.trim();
                        if trimmed.starts_with("//") {
                            continue;
                        }
                        if trimmed.contains(".unwrap()") || trimmed.contains(".expect(") {
                            let rel = path
                                .strip_prefix(&root)
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|_| path.display().to_string());
                            drifts.push(format!(
                                "{rel}:{}: forbidden `.unwrap()`/`.expect(` in sub-crate production code (`{trimmed}`)",
                                idx + 1
                            ));
                        }
                    }
                }
            }
        }
    }
    assert_no_drift("SUB-CRATE UNSAFE/UNWRAP HYGIENE (RT2-53)", &drifts);
}

#[test]
fn semver_scanner_detects_any_stale_package_version() {
    let sample = r#"
# WebMCP Gate (`v0.5.1`)
Protocol A2A v1.0, AP2 v0.2, Lean v4.20.0, Brave 1.102.2+, bind 0.0.0.0
Stale tags: v0.4.0, v0.5.0, version: "0.99.3", 0.5.0-fallback
"#;
    let found: Vec<String> = find_zero_major_semvers(sample)
        .into_iter()
        .map(|(_, v, _)| v)
        .collect();
    assert_eq!(found, vec!["0.5.1", "0.4.0", "0.5.0", "0.99.3", "0.5.0"]);
}
