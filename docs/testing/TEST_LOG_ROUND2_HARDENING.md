# Round-2 Hardening & Release Verification Test Log (`webmcp-gate v0.5.1`)

This log records the complete end-to-end verification receipts for the Round-2 App-Wide AI Zero-Day
& Financial Fraud Hardening (`RT2-01`–`RT2-53`, 53/53 findings remediated) on `main`.

## 1. Formal Verification & Zero-Axiom `.olean` Audit (`Lean 4.20.0`)

| Check | Command | Result | Details |
|---|---|---|---|
| Lean 4 build | `lake --dir proofs build` | **PASS** | `21/21` targets built (`warningAsError = true`, 0 errors, 0 warnings), including zero-glue `Init`-only `webmcp-spec-oracle` |
| Zero-axiom & `.olean` audit | `python scripts/verify_zero_axioms.py` | **PASS** | `282` mechanized source theorems (`269` exported `#print axioms`), `5,277` compiled `.olean` `Lean.Environment` constants audited (`1,814` theorems + `3,000` defs incl. `OracleMain`), `0` disallowed axioms / `sorryAx` / `opaque` / `unsafe` / `extern` / `csimp` |
| Kani CBMC harnesses | `src/verified_kernel/decisions.rs` | **15 harnesses** | Expanded from `8` to `15` `#[kani::proof]` harnesses (`RT2-51`) |
| Rust <-> Lean DRT | `WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --test lean_differential_oracle --locked` | **PASS (`4/4`)** | `16,501` randomized & boundary JSONL vectors across all `13` domains (`100%` parity in `5.03s`) |

## 2. Static Analysis, Formatting & Supply-Chain Policy

| Check | Command | Result |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` | **PASS** (`0` diffs) |
| Workspace lint (`--all-features`) | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | **PASS** (`0` warnings) |
| Supply-chain audit (`cargo-deny`) | `cargo deny --all-features --locked --config config/deny.toml check advisories bans licenses sources` | **PASS** (`advisories ok, bans ok, licenses ok, sources ok`) |
| Launcher syntax check | `node --check plugin/scripts/webmcp-gate-launcher.mjs` | **PASS** |
| Launcher & manifest signing tests | `node --test scripts/test_sign_release_manifest.mjs scripts/test_webmcp_gate_launcher.mjs` | **PASS (`7/7`)** |

## 3. Workspace Rust Test Matrix (`550 passed; 0 failed; 0 ignored`)

Command: `WEBMCP_REQUIRE_LEAN_ORACLE=1 WEBMCP_REQUIRE_DRIFT_CHECK=1 cargo test --workspace --all-targets --locked`

| Crate / Test Target | Passed | Failed | Ignored | Duration |
|---|---:|---:|---:|---:|
| `webmcp-gate` (`src/lib.rs` unit tests) | 306 | 0 | 0 | 2.57s |
| `webmcp-gate` (`src/main.rs` binary unit tests) | 10 | 0 | 0 | 0.17s |
| `tests/a2a_commerce_integration.rs` | 6 | 0 | 0 | 1.68s |
| `tests/a2a_stress_simulation_matrix.rs` | 1 | 0 | 0 | 2.39s |
| `tests/audit_security_regressions.rs` | 5 | 0 | 0 | 0.00s |
| `tests/cli_subcommands_e2e.rs` | 6 | 0 | 0 | 3.14s |
| `tests/gemini_decision_classifier_stress.rs` | 6 | 0 | 0 | 0.10s |
| `tests/http_server_e2e.rs` | 2 | 0 | 0 | 0.62s |
| `tests/lean_differential_oracle.rs` (`WEBMCP_REQUIRE_LEAN_ORACLE=1`) | 4 | 0 | 0 | 5.03s |
| `tests/mcp_negotiation_boundary_stress.rs` | 4 | 0 | 0 | 0.30s |
| `tests/mcp_protocol_e2e.rs` | 5 | 0 | 0 | 2.53s |
| `tests/negotiation_adaptive_redteam_stress.rs` | 4 | 0 | 0 | 0.05s |
| `tests/negotiation_agent_stress_suite.rs` | 12 | 0 | 0 | 14.28s |
| `tests/negotiation_kernel_proptest_fuzz.rs` | 6 | 0 | 0 | 0.26s |
| `tests/negotiation_reputation_integration.rs` | 4 | 0 | 0 | 1.48s |
| `tests/negotiation_reputation_sybil_stress.rs` | 2 | 0 | 0 | 0.69s |
| `tests/owasp_genai_hardening.rs` | 5 | 0 | 0 | 0.07s |
| `tests/parser_proptest_fuzz.rs` | 6 | 0 | 0 | 0.08s |
| `tests/repo_drift_check.rs` (`WEBMCP_REQUIRE_DRIFT_CHECK=1`) | 7 | 0 | 0 | 0.96s |
| `tests/security_boundary_coverage.rs` | 4 | 0 | 0 | 0.12s |
| `tests/security_regression_round2_v060.rs` (`RT2-01`..`RT2-53`) | 53 | 0 | 0 | 0.14s |
| `tests/security_regression_v040.rs` | 55 | 0 | 0 | 2.44s |
| `tests/webmcp_compliance_suite.rs` | 7 | 0 | 0 | 0.08s |
| `webmcp-gate-middleware` (`src/lib.rs` unit tests) | 10 | 0 | 0 | 0.03s |
| `webmcp-gate-middleware` (`tests/middleware_integration.rs`) | 6 | 0 | 0 | 0.02s |
| `webmcp-gate-wasm` (`src/lib.rs` unit tests) | 8 | 0 | 0 | 0.18s |
| `webmcp-gate-wasm` (`tests/edge_verifier.rs`) | 6 | 0 | 0 | 0.18s |
| **Total (`--workspace --all-targets --locked`)** | **550** | **0** | **0** | |

### All-Features Library Verification (`--all-features --locked --lib`)

Command: `cargo test --workspace --all-features --locked --lib`

- `webmcp-gate`: `306 passed; 0 failed; 0 ignored`
- `webmcp-gate-middleware`: `10 passed; 0 failed; 0 ignored`
- `webmcp-gate-wasm`: `8 passed; 0 failed; 0 ignored`
- **Total (`--all-features --lib`)**: `324 passed; 0 failed; 0 ignored`

## 4. Release Binary & Hygiene Checks

- Release binary (`cargo build --release --locked --bin webmcp-gate`) built cleanly and `webmcp-gate doctor` exited `0`.
- Tracked repository secret & workstation-path scan: `0` live API keys, `0` private keys, `0` workstation paths.
