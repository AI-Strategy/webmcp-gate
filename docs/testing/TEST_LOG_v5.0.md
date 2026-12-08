# `webmcp-gate` v0.5.0 Release Verification & Test Log

**Release Version:** `v0.5.0`
**Verification Date:** `2026-12-08`
**Git Base:** `main` (`f8b1ce0` + local v0.5.0 working tree)
**Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)` | `cargo 1.100.1 (3acc79c0c 2026-11-05)` | `node v22.23.2`
**Overall Verdict:** **PASS** — All quality gates, **406/406** workspace tests (with `WEBMCP_REQUIRE_LEAN_ORACLE=1`), feature-gated `gemini-decisions` tests (**5/5**), `wasm32` cross-compile checks, `gemini_a2a_negotiator_demo`, Node.js Ed25519 manifest tests, `cargo package` dry-run, release binary staging, and CLI smoke tests passed with exit code `0`.

## Companion v0.5.0 Release Documents

- [Architecture Specification (v5.0)](../architecture/ARCHITECTURE_v5.0.md)
- [Error Handling & Panic Audit (v0.5.0)](../security/ERROR_HANDLING_AUDIT_v0.5.0.md)

---

## 1. Quality Gate Command Receipts

| Gate | Command | Exit Code | Result Summary |
| :--- | :--- | :---: | :--- |
| Formatting | `cargo fmt --all -- --check` | `0` | Clean, zero diffs |
| Clippy (Workspace) | `cargo clippy --workspace --all-targets -- -D warnings` | `0` | 0 warnings |
| Clippy (`gemini-decisions`) | `cargo clippy -p webmcp-gate --features gemini-decisions --all-targets -- -D warnings` | `0` | 0 warnings |
| Workspace Tests (Strict Lean Oracle) | `WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --workspace --all-targets` | `0` | **406 passed, 0 failed, 0 ignored** |
| Feature-Gated `gemini-decisions` Tests | `cargo test -p webmcp-gate --features gemini-decisions --lib gemini_decision` | `0` | **5 passed, 0 failed** (240 filtered out) |
| WASI Cross-Compile (`wasm32-wasip1`) | `cargo check -p webmcp-gate-wasm --target wasm32-wasip1` | `0` | Compiled cleanly (`0.51s`) |
| Browser/Edge Cross-Compile (`wasm32-unknown-unknown`) | `cargo check -p webmcp-gate-wasm --target wasm32-unknown-unknown` | `0` | Compiled cleanly (`0.34s`) |
| Two-Brain Negotiator Example | `cargo run --example gemini_a2a_negotiator_demo` | `0` | 6/6 stages verified zero-trust & fail-closed |
| Plugin Launcher Syntax | `node --check plugin/scripts/webmcp-gate-launcher.mjs` | `0` | Valid ESM syntax |
| Release Manifest Ed25519 Suite | `node scripts/test_sign_release_manifest.mjs` | `0` | PASS (canonical preimage, sign/verify, detached `.sig`, 1-bit tamper rejection) |
| Package File List | `cargo package --list --allow-dirty` | `0` | 118 files; zero `docs/assets/`, zero `proofs/.lake/` |
| Package Dry-Run | `cargo package --no-verify --allow-dirty` | `0` | `118 files, 5.1MiB (1.1MiB compressed)` (`1,178,007` bytes) |
| Release Binary Build | `cargo build --release -p webmcp-gate` | `0` | Built `webmcp-gate.exe` (`4,698,112` bytes) in `2m 53s` |

---

## 2. Per-Target Workspace Test Breakdown (`WEBMCP_REQUIRE_LEAN_ORACLE=1`)

| Crate | Target | Passed | Failed | Ignored | Duration |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `webmcp-gate` | `src/lib.rs` (unit) | 245 | 0 | 0 | `3.27s` |
| `webmcp-gate` | `src/main.rs` (unit) | 6 | 0 | 0 | `0.04s` |
| `webmcp-gate` | `tests/a2a_commerce_integration.rs` | 6 | 0 | 0 | `2.80s` |
| `webmcp-gate` | `tests/a2a_stress_simulation_matrix.rs` | 1 | 0 | 0 | `3.86s` |
| `webmcp-gate` | `tests/audit_security_regressions.rs` | 5 | 0 | 0 | `0.01s` |
| `webmcp-gate` | `tests/gemini_decision_classifier_stress.rs` | 6 | 0 | 0 | `0.20s` |
| `webmcp-gate` | `tests/http_server_e2e.rs` | 2 | 0 | 0 | `1.43s` |
| `webmcp-gate` | `tests/lean_differential_oracle.rs` (`WEBMCP_REQUIRE_LEAN_ORACLE=1`) | 4 | 0 | 0 | `10.72s` |
| `webmcp-gate` | `tests/mcp_negotiation_boundary_stress.rs` | 4 | 0 | 0 | `0.48s` |
| `webmcp-gate` | `tests/mcp_protocol_e2e.rs` | 5 | 0 | 0 | `3.52s` |
| `webmcp-gate` | `tests/negotiation_adaptive_redteam_stress.rs` | 4 | 0 | 0 | `0.07s` |
| `webmcp-gate` | `tests/negotiation_agent_stress_suite.rs` | 12 | 0 | 0 | `36.21s` |
| `webmcp-gate` | `tests/negotiation_kernel_proptest_fuzz.rs` | 6 | 0 | 0 | `0.28s` |
| `webmcp-gate` | `tests/negotiation_reputation_integration.rs` | 4 | 0 | 0 | `2.05s` |
| `webmcp-gate` | `tests/negotiation_reputation_sybil_stress.rs` | 2 | 0 | 0 | `0.90s` |
| `webmcp-gate` | `tests/parser_proptest_fuzz.rs` | 6 | 0 | 0 | `0.14s` |
| `webmcp-gate` | `tests/security_regression_v040.rs` | 55 | 0 | 0 | `10.21s` |
| `webmcp-gate` | `tests/webmcp_compliance_suite.rs` | 7 | 0 | 0 | `0.07s` |
| `webmcp-gate` | `examples/gemini_a2a_negotiator_demo.rs` | 0 | 0 | 0 | `0.00s` |
| `webmcp-gate-middleware` | `src/lib.rs` (unit) | 9 | 0 | 0 | `0.00s` |
| `webmcp-gate-middleware` | `tests/middleware_integration.rs` | 5 | 0 | 0 | `0.00s` |
| `webmcp-gate-wasm` | `src/lib.rs` (unit) | 6 | 0 | 0 | `0.04s` |
| `webmcp-gate-wasm` | `tests/edge_verifier.rs` | 6 | 0 | 0 | `0.06s` |
| **Workspace Subtotal** | **23 test targets (3 crates)** | **406** | **0** | **0** | — |

### Feature-Gated `gemini-decisions` Unit Verification

Command: `cargo test -p webmcp-gate --features gemini-decisions --lib gemini_decision` (exit `0`):
- `gemini_decision::tests::additional_decision_batches_scrub_secrets_and_enforce_ratchet` ... ok
- `gemini_decision::tests::semantic_risk_scrubs_secrets_before_outbound_decision_call` ... ok
- `gemini_decision::tests::semantic_risk_fails_closed_on_transport_error_and_nan_probability` ... ok
- `gemini_decision::tests::pre_checkout_batch_enforces_one_way_safety_ratchet` ... ok
- `gemini_decision::tests::composite_classifier_enforces_one_way_tightening_and_shadow_isolation` ... ok

---

## 3. `wasm32` Cross-Compilation Verification

Both WebAssembly targets compiled cleanly with zero errors and zero warnings:
- `cargo check -p webmcp-gate-wasm --target wasm32-wasip1` → `Finished dev profile in 0.51s` (exit `0`)
- `cargo check -p webmcp-gate-wasm --target wasm32-unknown-unknown` → `Finished dev profile in 0.34s` (exit `0`)

---

## 4. `gemini_a2a_negotiator_demo` Execution Receipt

Command: `cargo run --example gemini_a2a_negotiator_demo` (exit `0`):

```text
[Stage 1] Chrome 160 WebMCP Tool Pinning & Producer Surface
  Origin Trial ID: 4163014905550602241 | Declarative HITL <form> rendered (5469 bytes, omits toolautosubmit=true)
  Pinned 5 Seller WebMCP tools (8-field RFC 8785 JCS BLAKE3 digests); progressive search('catalog', NamesOnly) -> 1 hit(s)
  Discovery WebMcpAuditReceipt: blake3=5ef2dce814c82fdd...

[Stage 2] Server-Sealed Zero-Knowledge Brief
  SalesGovernancePolicy digest: 8b3a0e9835c487d7...
  RedactedNegotiationView: round=0 remaining=8 guidance_band=AimAggressive
  Zero-Knowledge Proof: private reservation (192000), cost basis (6000), and marker absent from LLM context = true

[Stage 3] Gemini Strategic Advisor
  Mode: Offline Deterministic Advisor (set GEMINI_API_KEY to invoke live Gemini REST API)
  Proposed Move: action=Offer qty=20 discount_bps=1200 net_days=15 total_minor=176000 USD

[Stage 4] Adversarial Guard Proof + Deterministic Validation
  Adversarial DLP Guard: BLOCKED fail-closed (ReservationLeakageDetected on 'advisor_move.rationale')
  Converged: NegotiationAction::Accept in 4 rounds (final total=181500 minor USD, net_unit=9075 minor)

[Stage 5] Atomic AP2 CartMandate Compilation & HITL Settlement
  Compiled CartMandate: cart_id=cart-gemini-2026-001 total=181500 minor USD | single-spend replay blocked=true
  AP2 Gate (Pre-HITL): PauseForHitl (InputRequired, ledger_entries=0, artifact=ap2.hitl_challenge)
  AP2 Gate (Post-HITL): Authorized! SignedAuditReceipt verified (alg=EdDSA, typ=Some("webmcp-audit-receipt+jws"))
  KYA ReputationLedger Updated: buyer_score=70/100 (receipts=1) | seller_score=70/100 (receipts=1)

[Stage 6] Optional Live Loopback `webmcp-gate serve` Probe
  Skipped (WEBMCP_GATE_SERVE_URL unset)
```

---

## 5. `crates.io` Dry-Run Packaging Summary

- `cargo package --list --allow-dirty`: **118 files** verified lean — zero `docs/assets/` media artifacts and zero `proofs/.lake/` build caches included.
- `cargo package --no-verify --allow-dirty`: `Packaged 118 files, 5.1MiB (1.1MiB compressed)` (exit `0`).
- **Tarball Artifact:** `target/package/webmcp-gate-0.5.0.crate`
  - **Exact Compressed Size:** `1,178,007` bytes
  - **SHA-256:** `1a06f16cb181fe9a398f3dc9eda17b9623f707699ced04158121b723dc7237a8`

---

## 6. Release Binary Staging & CLI Smoke Tests

### Release Binary Artifact

- **Build Command:** `cargo build --release -p webmcp-gate` (exit `0`, `2m 53s`)
- **Build Output:** `target/release/webmcp-gate.exe`
- **Staged Path:** `<LOCALAPPDATA>/WebMcpGate/bin/webmcp-gate.exe`
- **Exact Size:** `4,698,112` bytes
- **SHA-256:** `446c4c7f4a912da1e108a8ee04dd69ccf66e542a3f3acbce7231c0f9080cd4fc`
- **Manifest Check (`plugin/bin/webmcp-gate-manifest.json`):** Inspected (`packageVersion: "0.5.0"`, unsigned CI release template with empty `releasePublicKeyPem`/`manifestSignatureBase64`); preserved unmodified without breaking signing workflow.

### CLI Smoke Test Receipts

| Subcommand | Exit Code | Verified Output |
| :--- | :---: | :--- |
| `webmcp-gate.exe doctor` | `0` | `version: "0.5.0"`, `cdp_endpoint_valid: true`, `read_only_only_mvp: true`, `forbidden_callers_enforced: true`, `gemini_decisions.supported_batches` (6 batches) |
| `webmcp-gate.exe lint` | `0` | `passed: true`, `errorCount: 0`, `warningCount: 0` |
| `webmcp-gate.exe eval` | `0` | `allPassed: true`, **6/6 cases passed** (`receipt_blake3_hex: d00ca6e0f3af283282b9f95b2362a56d67a838bf47f84295133ffaacdfc153b3`) |
| `webmcp-gate.exe agent-card` | `0` | Valid Google A2A v1.0 Seller `AgentCard` JSON with UCP `2026-08-25`, AP2 (`UCP-E-000006`), `x402/v2`, and `x402/v1` extensions |
| `webmcp-gate.exe simulate all` | `0` | `allPassed: true`, **4/4 scenarios passed** (17 steps total: B2B RFP 5/5, HNP Restock 3/3, 5-Attack Defense 5/5, Negotiated Reputation Trade 4/4) |
| `webmcp-gate.exe decide --batch semantic-risk --input "list products" --dry-run` | `0` | `mode: "dry_run"`, `model: "gemini-decision-1"`, `question_count: 2` (`prompt_injection_attack`, `reservation_price_leak`) |
