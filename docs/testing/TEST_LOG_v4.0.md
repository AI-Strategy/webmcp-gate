# `webmcp-gate v0.4.0` — Formal Verification, 10,500-Vector Differential Oracle & 55-Test Security Regression Ledger

- **Repository:** `https://github.com/AI-Strategy/webmcp-gate`
- **Verified Release Candidate Baseline:** `webmcp-gate v0.4.0` (`main`, post-Wave-5A/5B integration of `8da23a5` & `f7a3fd0`)
- **Verification Date:** `2026-12-08`
- **Overall Release Gate Verdict:** **PASS (`9/9` verification gates exit `0`, `299/299` Cargo tests passed across `10` targets, `0` failed, `0` ignored, `55/55` adversarial red-team & post-audit runtime wiring regressions green [`49/49` `RT-01`..`RT-49` + `6/6` `GAP-1`..`GAP-6`], `10,500/10,500` Rust-vs-Lean JSONL differential vectors at 100% parity, `252/252` Lean 4 theorems zero-`sorry` & `#print axioms` audited, `0` Clippy warnings, `0` rustfmt diffs, `0` public-release leak hits)**

---

## 1. Toolchain & Environment Provenance

| Tool / Component | Verified Version |
| :--- | :--- |
| **Rust Compiler (`rustc`)** | `rustc 1.100.1 (20ddd0171 2026-11-25)` (Edition `2024`, `#![forbid(unsafe_code)]`) |
| **Cargo (`cargo`)** | `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| **Lean 4 Prover (`lean`)** | `Lean (version 4.20.0, commit 77cfc4d1a4f6, Release)` (`leanprover/lean4:v4.20.0`) |
| **Lake Build System (`lake`)** | `Lake version 5.0.0-77cfc4d (Lean version 4.20.0)` |
| **Zero-Axiom Auditor (`python`)** | `Python 3.12.5` (`scripts/verify_zero_axioms.py`, stdlib only) |
| **Launcher Runtime (`node`)** | `Node.js v22.23.2` (`plugin/scripts/webmcp-gate-launcher.mjs`, zero npm packages) |

---

## 2. Master Verification Gate Matrix

All mandatory `v0.4.0` formal, static, unit, integration, differential, and CLI gates were executed cleanly on `main`:

| # | Portable Verification Command | Exit Code | Verified Outcome |
| -: | :--- | :---: | :--- |
| 1 | `cargo fmt --all -- --check` | `0` | `0` formatting diffs across all 21 `src/*.rs` modules and 8 `tests/*.rs` suites. |
| 2 | `cargo clippy --all-targets -- -D warnings` | `0` | `0` warnings (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`). |
| 3 | `node --check plugin/scripts/webmcp-gate-launcher.mjs` | `0` | Valid Node ESM syntax on `O_NOFOLLOW` descriptor-pinned Ed25519 + SHA-256 launcher. |
| 4 | `lake --dir proofs build` | `0` | Built all 7 Lean 4 proof modules (`21/21` Lake targets) + `proofs/.lake/build/bin/webmcp-spec-oracle`. |
| 5 | `python scripts/verify_zero_axioms.py` | `0` | **252/252 theorems** (`0` `sorry` / `sorryAx` / banned tokens, `0` non-standard axioms under `#print axioms`). |
| 6 | `WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --all-targets` | `0` | **299/299 passed**, `0` failed, `0` ignored across all **10 Cargo test targets** (including `55/55` `RT-01`..`RT-49` + `GAP-1`..`GAP-6` & `10,500` DRT vectors). |
| 7 | `cargo run --quiet -- doctor` | `0` | `version: "0.4.0"`, `cdp_endpoint_valid: true`, `forbidden_callers_enforced: true`. |
| 8 | `cargo run --quiet -- lint` | `0` | `passed: true`, `toolCount: 5`, `errorCount: 0`, `warningCount: 0`, `reportBlake3Hex: d53d18c2...bbd5ab`. |
| 9 | `cargo run --quiet -- simulate all` | `0` | `allPassed: true`, **`4/4` scenarios (`17/17` steps)**, `summaryBlake3Hex: 5cd80e2f...1a0c2f945`. |

---

## 3. Lean 4 Formal Proof & Zero-Axiom Audit (`252 / 252` Theorems)

### 3.1 Per-Module Theorem Inventory

| Lean 4 Source File | Mechanized Theorems | `#print axioms` Audited | `sorry` / Custom Axioms | Primary Verified Invariants |
| :--- | ---: | ---: | :---: | :--- |
| [`proofs/WebMcpKernel/Types.lean`](../../proofs/WebMcpKernel/Types.lean) | `26` | `26` | `0` | `KernelErrorClass` bijection, checked `u64`/`u128` ceiling math, `u128` 70% anchor (`RT-41`), quotient `PrincipalId` / `CanonicalCallerId` (`RT-06`, `RT-34`), `CurrencySpec` (`RT-07`). |
| [`proofs/WebMcpKernel/ToolAndOriginGuard.lean`](../../proofs/WebMcpKernel/ToolAndOriginGuard.lean) | `29` | `29` | `0` | RFC 6454 origin quotient (`RT-33`), `/devtools/` grammar & `/json/list` `(host, port)` pin (`RT-10`), camelCase/PascalCase tokenization & `Imperative` non-downgrade (`RT-13`), 8-field + `navEpoch` rug-pull non-bypass (`RT-08`, `RT-12`, `SOTA-06`), iframe guard (`RT-14`). |
| [`proofs/WebMcpKernel/SanitizerOrdering.lean`](../../proofs/WebMcpKernel/SanitizerOrdering.lean) | `54` | `54` | `0` | Upfront byte cap (`RT-32`), depth-32 RFC 8259 escape decoding (`RT-09`), decode-before-scrub non-resurrection, space-folding comment anti-reassembly (`RT-22`, `RT-27`), Zero-HTML `<`/`>` elimination, 128-bit CSPRNG delimiter balance (`SOTA-02`), error-channel mediation (`RT-11`). |
| [`proofs/WebMcpKernel/MandateAndA2aGate.lean`](../../proofs/WebMcpKernel/MandateAndA2aGate.lean) | `28` | `28` | `0` | 18-variant `JwsArtifactTyp` separation & simulation exclusion (`RT-30`, `RT-45`), PCI token grammar (`RT-20`), `x402` v1/v2 parity & anti-replay (`RT-36`), principal-key AP2 `kid` binding (`RT-02`), HITL hash/rail parity & failure taint (`RT-18`, `RT-21`), cumulative HNP anti-smurfing (`RT-19`), A2A ownership & `UCP-E-000006` latch (`RT-01`, `RT-16`, `RT-17`), anchored WORM chains (`RT-31`). |
| [`proofs/WebMcpKernel/NegotiationNonInterference.lean`](../../proofs/WebMcpKernel/NegotiationNonInterference.lean) | `37` | `37` | `0` | True GAAP gross-margin ceiling & `cost = 0` positivity (`RT-23`), 5-level gross-list DoA 2D monotonicity (`RT-28`, `RT-41`), 1-indexed concession decay (`RT-28`), Goguen-Meseguer `batna_zero_oracle_non_interference` (`RT-26`, `SOTA-08`), `<= 3` retry lockout, `(sku, currencySpec)` invariance (`RT-07`), conjunctive `AllOf` Give-Get (`RT-24`), split-key single-spend compilation (`RT-04`, `RT-25`). |
| [`proofs/WebMcpKernel/SybilAndSlashing.lean`](../../proofs/WebMcpKernel/SybilAndSlashing.lean) | `22` | `22` | `0` | Rule #1 gate-signed `webMcpAuditReceipt` & cross-company KYA prerequisite (`RT-05`), quotient `PrincipalId` anti-evasion (`RT-06`), counterparty quarantine DoS ban, `[0, 100]` anti-armor pre-penalty clamp, Dinic max-flow zero-anchor Sybil bound (`SOTA-12`), gate-slash zero dominance, `Unverified` debt-preserving epoch transfers (`RT-29`, `RT-40`). |
| [`proofs/ArbiterInvariants.lean`](../../proofs/ArbiterInvariants.lean) | `56` | `56` | `0` | Reconciled `v0.4.0` foundational commercial theorems: GAAP ceiling equivalences, multi-line `CartMandate` conservation, tax-adjusted ZOPA, bilateral single-spend admission, 1-indexed round termination, pairwise Sybil saturation (`<= 185`), A2A terminal irreversibility + `UCP-E-000006` latch, and 4-tier gross-list DoA monotonicity. |
| [`proofs/WebMcpKernel/OracleMain.lean`](../../proofs/WebMcpKernel/OracleMain.lean) + [`proofs/WebMcpKernel.lean`](../../proofs/WebMcpKernel.lean) + [`proofs/lakefile.lean`](../../proofs/lakefile.lean) | `0` *(exe)* | — | `0` | Umbrella kernel module and `--batch-jsonl` executable specification (`webmcp-spec-oracle`). |
| **Total (`proofs/`)** | **`252`** | **`252`** | **`0`** | **100% pure Lean 4 `Init` stdlib, zero Mathlib, zero `sorryAx`** |

### 3.2 Portable `lake build` & `verify_zero_axioms.py` Command Receipt

```text
$ lake --dir proofs build
✔ [2/21] Built WebMcpKernel.Types
✔ [3/21] Built ArbiterInvariants
✔ [5/21] Built WebMcpKernel.SybilAndSlashing
✔ [6/21] Built WebMcpKernel.Types:c.o
✔ [7/21] Built WebMcpKernel.ToolAndOriginGuard
✔ [8/21] Built WebMcpKernel.SybilAndSlashing:c.o
✔ [9/21] Built WebMcpKernel.ToolAndOriginGuard:c.o
✔ [10/21] Built WebMcpKernel.SanitizerOrdering
✔ [11/21] Built WebMcpKernel.MandateAndA2aGate
✔ [12/21] Built WebMcpKernel.NegotiationNonInterference
✔ [13/21] Built WebMcpKernel.NegotiationNonInterference:c.o
✔ [14/21] Built WebMcpKernel.MandateAndA2aGate:c.o
✔ [15/21] Built WebMcpKernel
✔ [17/21] Built WebMcpKernel.SanitizerOrdering:c.o
✔ [18/21] Built WebMcpKernel:c.o
✔ [19/21] Built WebMcpKernel.OracleMain
✔ [20/21] Built WebMcpKernel.OracleMain:c.o
✔ [21/21] Built «webmcp-spec-oracle»
Build completed successfully.

$ python scripts/verify_zero_axioms.py
 Lean 4 Zero-Axiom & Zero-Sorry Audit Report (`proofs/`)
================================================================
  proofs/ArbiterInvariants.lean                :  56 theorem(s)
  proofs/lakefile.lean                         :   0 theorem(s)
  proofs/WebMcpKernel/MandateAndA2aGate.lean   :  28 theorem(s)
  proofs/WebMcpKernel/NegotiationNonInterference.lean :  37 theorem(s)
  proofs/WebMcpKernel/OracleMain.lean          :   0 theorem(s)
  proofs/WebMcpKernel/SanitizerOrdering.lean   :  54 theorem(s)
  proofs/WebMcpKernel/SybilAndSlashing.lean    :  22 theorem(s)
  proofs/WebMcpKernel/ToolAndOriginGuard.lean  :  29 theorem(s)
  proofs/WebMcpKernel/Types.lean               :  26 theorem(s)
  proofs/WebMcpKernel.lean                     :   0 theorem(s)
----------------------------------------------------------------
  Total mechanized theorems/lemmas             : 252
  Kernel `#print axioms` checked               : 252
  Allowed standard axioms                      : ['Classical.choice', 'Quot.sound', 'propext']
  Disallowed axioms / sorryAx / banned tokens  :   0 (PASS)
```

---

## 4. Per-Target Cargo Test Breakdown (`299 / 299` Passed Across 10 Targets)

### 4.1 Summary by Cargo Test Target (10 Targets)

| # | Cargo Test Target | Source Path | Passed | Failed | Ignored | Duration | Key Verification Coverage |
| -: | :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| 1 | `webmcp-gate` (`--lib`) | `src/lib.rs` (20 unit suites) | `207` | `0` | `0` | `3.33s` | All 19 domain modules + root `lib.rs` unit & `proptest` suites. |
| 2 | `webmcp-gate` (`--bin`) | `src/main.rs` | `5` | `0` | `0` | `0.05s` | Universal 15-tool caller gate, `4 MiB` JSON-RPC framing, sealed profiles, `u128` anchor math. |
| 3 | `a2a_commerce_integration` | `tests/a2a_commerce_integration.rs` | `6` | `0` | `0` | `2.40s` | Signed A2A v1.0 + `UCP-E-000006` + AP2 Mandate Triplet + `HitlApprovalTicket` + `x402` v2 + WORM chain. |
| 4 | `a2a_stress_simulation_matrix` | `tests/a2a_stress_simulation_matrix.rs` | `1` | `0` | `0` | `2.46s` | 32-scenario A2A purchase, negotiation, failure, breach & Sybil matrix (`evaluate_system1_one_way_ratchet`). |
| 5 | `lean_differential_oracle` | `tests/lean_differential_oracle.rs` | `4` | `0` | `0` | `9.93s` | **10,500 Rust-vs-Lean JSONL vectors** (`4.18s`), deterministic boundary vectors, live `LeanSpecSidecar`, strict I-JSON. |
| 6 | `mcp_protocol_e2e` | `tests/mcp_protocol_e2e.rs` | `4` | `0` | `0` | `2.55s` | 4-version MCP matrix (`2024-11-05`–`2025-11-25`), 15 tools, 3 `SEP-2640` skills, loopback mock CDP rug-pull defense. |
| 7 | `negotiation_agent_stress_suite` | `tests/negotiation_agent_stress_suite.rs` | `8` | `0` | `0` | `38.94s` | 800-session concurrent throughput, 500-run Monte Carlo sweep, overflow bounds, OWASP ASI07 & DLP probes. |
| 8 | `negotiation_reputation_integration` | `tests/negotiation_reputation_integration.rs` | `4` | `0` | `0` | `1.60s` | Safe YAML governance -> multi-round ZK negotiation -> split-key `CartMandate` -> AP2 -> gate-verified KYA reputation. |
| 9 | `security_regression_v040` | `tests/security_regression_v040.rs` | `55` | `0` | `0` | `2.65s` | 1:1 negative-path adversarial exploit & post-audit runtime wiring regressions (`RT-01`..`RT-49` + `GAP-1`..`GAP-6`). |
| 10 | `webmcp_compliance_suite` | `tests/webmcp_compliance_suite.rs` | `5` | `0` | `0` | `0.07s` | Origin Trial `4163014905550602241` 1P/3P, declarative HITL forms, `30/30/500/150/1500` budgets, RFC 6455 SHA-1 CDP. |
| | **Total (10 Cargo Targets)** | | **`299`** | **`0`** | **`0`** | **`63.98s`** | **100% Pass Rate (`WEBMCP_REQUIRE_LEAN_ORACLE=1`)** |

### 4.2 Library Unit Test Breakdown (`src/lib.rs` — `207 / 207` Passed)

| Module Unit Suite | Passed | Failed | Module Unit Suite | Passed | Failed |
| :--- | ---: | ---: | :--- | ---: | ---: |
| `a2a::tests` | `14` | `0` | `reputation::tests` | `26` | `0` |
| `attestation::tests` | `8` | `0` | `sales::tests` | `15` | `0` |
| `cdp::tests` | `17` | `0` | `sanitizer::tests` | `18` | `0` |
| `error::tests` | `1` | `0` | `simulations::tests` | `3` | `0` |
| `evals::tests` | `11` | `0` | `skills::tests` | `5` | `0` |
| `jcs::tests` | `7` | `0` | `tests` (`lib.rs` root) | `8` | `0` |
| `lean_cosigner::tests` | `3` | `0` | `types::tests` *(new)* | `7` | `0` |
| `negotiation::tests` | `22` | `0` | `unicode_guard::tests` *(new)* | `4` | `0` |
| `policy::tests` | `12` | `0` | `verified_kernel::tests` *(new)* | `10` | `0` |
| `producer::tests` | `7` | `0` | `yaml_safe::tests` | `9` | `0` |

### 4.3 Sanitized Portable Cargo & Differential Oracle Receipt

```text
$ cargo fmt --all -- --check
# exit 0 (0 diffs)

$ cargo clippy --all-targets -- -D warnings
    Checking webmcp-gate v0.4.0 (.)
    Finished `dev` profile [unoptimized + debuginfo] target(s)
# exit 0 (0 warnings)

$ node --check plugin/scripts/webmcp-gate-launcher.mjs
# exit 0

$ WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --all-targets
     Running unittests src/lib.rs (target/debug/deps/webmcp_gate)
test result: ok. 207 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.33s

     Running unittests src/main.rs (target/debug/deps/webmcp_gate)
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s

     Running tests/a2a_commerce_integration.rs (target/debug/deps/a2a_commerce_integration)
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.40s

     Running tests/a2a_stress_simulation_matrix.rs (target/debug/deps/a2a_stress_simulation_matrix)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.46s

     Running tests/lean_differential_oracle.rs (target/debug/deps/lean_differential_oracle)
[lean_differential_oracle] Verified 10500 Rust-vs-Lean JSONL vectors with 100% parity in 4.18s
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 9.93s

     Running tests/mcp_protocol_e2e.rs (target/debug/deps/mcp_protocol_e2e)
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.55s

     Running tests/negotiation_agent_stress_suite.rs (target/debug/deps/negotiation_agent_stress_suite)
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 38.94s

     Running tests/negotiation_reputation_integration.rs (target/debug/deps/negotiation_reputation_integration)
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.60s

     Running tests/security_regression_v040.rs (target/debug/deps/security_regression_v040)
test result: ok. 55 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.65s

     Running tests/webmcp_compliance_suite.rs (target/debug/deps/webmcp_compliance_suite)
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.07s
```

### 4.4 Verified `v0.4.0` CLI & Simulation Cryptographic Digests

- **`webmcp-gate doctor` (`exit 0`):** `"service": "webmcp-gate"`, `"version": "0.4.0"`, `"cdp_endpoint_valid": true`, `"forbidden_callers_enforced": true`, `"forbidden_callers_count": 0`, `"read_only_only_mvp": true`.
- **`webmcp-gate lint` (`exit 0`):** `"passed": true`, `"toolCount": 5`, `"errorCount": 0`, `"warningCount": 0`, `"reportBlake3Hex": "d53d18c23212ea7b6300594bb89bce60218f6eff2b9d628b8cc42d3e79bbd5ab"`.
- **`webmcp-gate simulate all` (`4/4` scenarios, `17/17` steps, `JwsArtifactTyp::WebMcpSimulationReceipt`, `exit 0`):**

| Scenario Slug | Steps | Passed | `summaryBlake3Hex` | Ed25519 `SignedAuditReceipt` (`receipt_blake3_hex`) |
| :--- | :---: | :---: | :--- | :--- |
| `b2b-rfp-quote-to-close` (`b2b-rfp`) | `5/5` | `true` | `adf4a32f051df87fc2b0c34d08efcc504364fc6aeb3126183f88301bad01a4d6` | `58b94be81ae37b817b1bd06d2ff03b7032bb63298c4cdf86b43cfce3caee2019` |
| `hnp-autonomous-restock-x402` (`hnp-restock`) | `3/3` | `true` | `fe25e767c699eec406f0d8aa3a8935e6db7bb539158f6399594b3d5fcd2d267f` | `c1d4f407ec405612ad3bc997925529bad788aeff377dc0d629520e0992aab5cb` |
| `adversarial-commerce-defense` (`adversarial-defense`) | `5/5` | `true` | `2d3253cf98c1ed5f4339a5dad7eb96eb0aa039dad07ad35372bfaa5fbe43f33a` | `a68f5b7cae0e0cdc2bdea1335f06f405eaa5704cfc66704b135c147b7b3785fc` |
| `negotiated-reputation-trade` | `4/4` | `true` | `c458cc1fd01e7a8fd754a6186f02577530c24bd196ac9c3006d7546a4ad286b3` | `13523508c835977ba06d3b1f0225f8d52bb069d8403cfa91460284869758f44b` |
| **Aggregate (`all`)** | **`17/17`** | **`true`** | **`5cd80e2fdf166ffd59b76c2b999c939bf4c385ac096f3363baa72971a0c2f945`** | **`26d5487fe0ede39dbb6ab6862528306e7281ba2394cfd8326cd984727a4922d4`** |

---

## 5. 49-Row Red-Team Finding Traceability Matrix (`RT-01` – `RT-49`)

Every canonical finding in [`docs/security/RED_TEAM_AUDIT_v0.3.0.md`](../security/RED_TEAM_AUDIT_v0.3.0.md) is mapped below to its remediated production modules and its dedicated negative-path regression test in [`tests/security_regression_v040.rs`](../../tests/security_regression_v040.rs):

| Finding ID | Priority / Severity | Remediated Production Modules | Dedicated Regression Test (`tests/security_regression_v040.rs`) | Status |
| :--- | :---: | :--- | :--- | :---: |
| **`RT-01`** | `P0` Critical | `src/a2a.rs`, `src/main.rs`, `src/verified_kernel.rs` | `rt01_a2a_rejects_self_asserted_hitl_and_unverified_auth` (`L482`) | **PASS** |
| **`RT-02`** | `P0` Critical | `src/sales.rs`, `src/verified_kernel.rs` | `rt02_ap2_rejects_cross_tenant_and_mismatched_layer_kid` (`L668`) | **PASS** |
| **`RT-03`** | `P0` Critical | `src/main.rs`, `src/attestation.rs`, `src/negotiation.rs` | `rt03_mcp_seals_keys_batna_stateful_rounds_and_receipts` (`L832`) | **PASS** |
| **`RT-04`** | `P0` Critical | `src/negotiation.rs`, `src/sales.rs`, `src/verified_kernel.rs` | `rt04_cart_compile_rejects_unsigned_expired_or_replayed_accept` (`L1078`) | **PASS** |
| **`RT-05`** | `P0` Critical | `src/reputation.rs`, `src/sales.rs`, `src/verified_kernel.rs` | `rt05_reputation_rejects_forged_receipt_and_unregistered_attestor` (`L1273`) | **PASS** |
| **`RT-06`** | `P0` Critical | `src/types.rs`, `src/reputation.rs`, `src/verified_kernel.rs` | `rt06_reputation_rejects_whitespace_case_and_unicode_id_aliases` (`L1483`) | **PASS** |
| **`RT-07`** | `P0` Critical | `src/types.rs`, `src/negotiation.rs` | `rt07_negotiation_blocks_usd_to_usdc_and_sku_arbitrage` (`L1595`) | **PASS** |
| **`RT-08`** | `P0` Critical | `src/main.rs`, `src/lib.rs`, `src/cdp.rs`, `src/policy.rs` | `rt08_mcp_rejects_legacy_unpinned_tool_and_forged_frame_id` (`L1764`) | **PASS** |
| **`RT-09`** | `P0` Critical | `src/sanitizer.rs`, `src/verified_kernel.rs` | `rt09_sanitizer_blocks_json_escaped_secrets_unicode_and_depth33` (`L2023`) | **PASS** |
| **`RT-10`** | `P1` High | `src/policy.rs`, `src/cdp.rs` | `rt10_cdp_rejects_crlf_path_smuggling_and_cross_port_json_list` (`L2111`) | **PASS** |
| **`RT-11`** | `P1` High | `src/cdp.rs`, `src/sanitizer.rs` | `rt11_cdp_scrubs_spotlight_caps_js_throws_and_redacts_tab_urls` (`L2193`) | **PASS** |
| **`RT-12`** | `P1` High | `src/cdp.rs`, `src/policy.rs` | `rt12_cdp_detects_autosubmit_rugpull_and_isolates_prototype_pollution` (`L2381`) | **PASS** |
| **`RT-13`** | `P1` High | `src/policy.rs`, `src/cdp.rs`, `src/producer.rs`, `src/verified_kernel.rs` | `rt13_policy_gates_camelcase_checkout_and_imperative_autosubmit_false` (`L2617`) | **PASS** |
| **`RT-14`** | `P1` High | `src/cdp.rs`, `src/lib.rs` | `rt14_cdp_rejects_opaque_cross_origin_iframes_and_wrong_tab_fallback` (`L2729`) | **PASS** |
| **`RT-15`** | `P1` High | `plugin/scripts/webmcp-gate-launcher.mjs`, `plugin/bin/webmcp-gate-manifest.json` | `rt15_launcher_blocks_cwd_planting_symlinks_and_unverified_help_exec` (`L2889`) | **PASS** |
| **`RT-16`** | `P1` High | `src/a2a.rs` | `rt16_a2a_blocks_cross_tenant_idor_and_missing_resume_context_id` (`L3042`) | **PASS** |
| **`RT-17`** | `P1` High | `src/a2a.rs`, `proofs/ArbiterInvariants.lean` | `rt17_a2a_enforces_persisted_ucp_e_000006_monotonic_security_latch` (`L3242`) | **PASS** |
| **`RT-18`** | `P1` High | `src/sales.rs` | `rt18_ap2_requires_pinned_hitl_hash_rail_binding_and_single_spend` (`L3409`) | **PASS** |
| **`RT-19`** | `P1` High | `src/sales.rs`, `src/verified_kernel.rs` | `rt19_ap2_blocks_split_order_hnp_smurfing_currency_mix_and_zero_tx` (`L3593`) | **PASS** |
| **`RT-20`** | `P1` High | `src/sales.rs` | `rt20_ap2_blocks_20digit_concat_pan_luhn_cvv_and_uppercase_secrets` (`L3765`) | **PASS** |
| **`RT-21`** | `P1` High | `src/sales.rs`, `src/a2a.rs` | `rt21_ap2_pizza_coupon_mid_chain_failure_taint_forces_hitl` (`L3835`) | **PASS** |
| **`RT-22`** | `P1` High | `src/negotiation.rs`, `src/sanitizer.rs`, `src/unicode_guard.rs` | `rt22_negotiation_blocks_html_comment_split_asi07_and_item_name_dlp` (`L4018`) | **PASS** |
| **`RT-23`** | `P1` High | `src/negotiation.rs`, `src/verified_kernel.rs`, `proofs/ArbiterInvariants.lean` | `rt23_negotiation_enforces_true_gaap_gross_margin_and_zero_cost_guard` (`L4118`) | **PASS** |
| **`RT-24`** | `P1` High | `src/negotiation.rs`, `src/sales.rs` | `rt24_negotiation_enforces_conjunctive_give_get_warranty_and_cart_terms` (`L4178`) | **PASS** |
| **`RT-25`** | `P1` High | `src/negotiation.rs`, `src/verified_kernel.rs` | `rt25_negotiation_rejects_unilateral_expired_accept_and_round_jump` (`L4414`) | **PASS** |
| **`RT-26`** | `P1` High | `src/negotiation.rs` | `rt26_negotiation_opaque_errors_retry_cap_and_jitter_block_batna_oracle` (`L4567`) | **PASS** |
| **`RT-27`** | `P1` High | `src/negotiation.rs`, `src/unicode_guard.rs` | `rt27_negotiation_enforces_inbound_classifier_and_word_homoglyph_dlp` (`L4701`) | **PASS** |
| **`RT-28`** | `P1` High | `src/negotiation.rs`, `src/verified_kernel.rs`, `proofs/WebMcpKernel/NegotiationNonInterference.lean` | `rt28_gross_doa_monotone_and_1indexed_decay_match_lean_oracle` (`L4771`) | **PASS** |
| **`RT-29`** | `P1` High | `src/reputation.rs`, `src/sales.rs`, `src/negotiation.rs`, `src/verified_kernel.rs` | `rt29_reputation_blocks_rival_quarantine_armor_epoch_launder_and_6hop_wash` (`L4859`) | **PASS** |
| **`RT-30`** | `P1` High | `src/attestation.rs`, `src/sales.rs`, `src/negotiation.rs`, `src/reputation.rs` | `rt30_jws_rejects_cross_artifact_typ_confusion_and_empty_typ` (`L5237`) | **PASS** |
| **`RT-31`** | `P1` High | `src/attestation.rs` | `rt31_worm_rejects_empty_chain_and_prefix_truncated_subchain` (`L5289`) | **PASS** |
| **`RT-32`** | `P1` High | `src/sanitizer.rs` | `rt32_sanitizer_linear_time_zero_html_ref_links_aws_slash_and_deep_schema` (`L5379`) | **PASS** |
| **`RT-33`** | `P2` Medium | `src/types.rs`, `src/policy.rs`, `src/cdp.rs` | `rt33_origin_rejects_paths_forbidden_ports_and_case_port443_aliasing` (`L5534`) | **PASS** |
| **`RT-34`** | `P2` Medium | `src/types.rs`, `src/policy.rs`, `src/main.rs` | `rt34_mcp_enforces_canonical_caller_gate_across_all_15_tools` (`L5623`) | **PASS** |
| **`RT-35`** | `P2` Medium | `src/types.rs`, `src/main.rs`, `src/a2a.rs`, `src/cdp.rs`, `src/reputation.rs`, `src/sales.rs` | `rt35_stdio_4mib_cap_lru_bounds_and_cdp_wall_clock_deadlines` (`L5757`) | **PASS** |
| **`RT-36`** | `P2` Medium | `src/sales.rs`, `src/a2a.rs` | `rt36_x402_enforces_resource_uri_header_version_iat_and_replay_ledger` (`L5890`) | **PASS** |
| **`RT-37`** | `P2` Medium | `src/sales.rs` | `rt37_idempotency_tenant_scoped_no_hash_oracle_and_commit_after_seal` (`L5956`) | **PASS** |
| **`RT-38`** | `P2` Medium | `src/a2a.rs`, `src/sales.rs` | `rt38_blocks_private_ip_ssrf_deep_callback_metadata_and_ctrl_headers` (`L6097`) | **PASS** |
| **`RT-39`** | `P2` Medium | `src/evals.rs` | `rt39_linter_reports_masked_poisoning_shadow_tools_and_failed_steps` (`L6179`) | **PASS** |
| **`RT-40`** | `P2` Medium | `src/reputation.rs` | `rt40_reputation_policy_zeroes_wash_discount_and_decouples_buyer_floor` (`L6345`) | **PASS** |
| **`RT-41`** | `P2` Medium | `src/main.rs`, `src/negotiation.rs`, `src/verified_kernel.rs` | `rt41_negotiation_u128_anchor_tax_corridor_deadlock_and_doa_hitl_resume` (`L6498`) | **PASS** |
| **`RT-42`** | `P2` Medium | `src/yaml_safe.rs`, `src/negotiation.rs` | `rt42_recomputes_policy_digest_scans_skill_body_and_rejects_yaml_octals` (`L6770`) | **PASS** |
| **`RT-43`** | `P2` Medium | `src/producer.rs`, `src/skills.rs` | `rt43_producer_blocks_backslash_action_clobbering_and_prompt_injection` (`L6847`) | **PASS** |
| **`RT-44`** | `P2` Medium | `src/attestation.rs`, `src/sanitizer.rs` | `rt44_zeroizes_short_seeds_and_fails_closed_on_ref_combinator_schemas` (`L6932`) | **PASS** |
| **`RT-45`** | `P3` Low | `src/simulations.rs`, `src/evals.rs`, `src/attestation.rs`, `src/reputation.rs` | `rt45_simulation_receipts_rejected_by_prod_ledger_and_sandbox_checked` (`L7000`) | **PASS** |
| **`RT-46`** | `P3` Low | `src/cdp.rs` | `rt46_cdp_verifies_sec_websocket_accept_and_reassembles_fragments` (`L7116`) | **PASS** |
| **`RT-47`** | `P3` Hardening | `src/lib.rs`, `src/skills.rs`, `plugin/scripts/webmcp-gate-launcher.mjs`, `Cargo.toml` | `rt47_length_prefixed_audit_seal_strict_mcp_version_and_skill_err_prop` (`L7243`) | **PASS** |
| **`RT-48`** | `P3` Low | `src/jcs.rs`, `src/verified_kernel.rs`, `proofs/README.md` | `rt48_jcs_rejects_dup_keys_depth33_unsafe_ints_and_passes_lean_drt` (`L7329`) | **PASS** |
| **`RT-49`** | `P3` Hardening | `tests/security_regression_v040.rs`, `tests/a2a_commerce_integration.rs`, `tests/mcp_protocol_e2e.rs`, `tests/a2a_stress_simulation_matrix.rs`, `tests/webmcp_compliance_suite.rs` | `rt49_no_unsigned_hitl_or_mock_ws_accepted_in_integration_suites` (`L7401`) | **PASS** |

---

## 6. Post-Audit Runtime Wiring Regression Matrix (`GAP-1` – `GAP-6`)

Following the independent Wave 5 post-remediation audit, six additional end-to-end runtime wiring regression tests were added to [`tests/security_regression_v040.rs`](../../tests/security_regression_v040.rs) (`55/55` total passing):

| Audit Gap ID | Linked Spec | Remediated Entrypoints | Dedicated Regression Test (`tests/security_regression_v040.rs`) | Status |
| :--- | :---: | :--- | :--- | :---: |
| **`GAP-1`** | `RT-26`, `SOTA-08` | `src/main.rs` (`handle_negotiate_validate_move` stateful retry persistence) | `gap1_rt26_mcp_validate_move_persists_3_retry_walkaway_lockout` (`L7488`) | **PASS** |
| **`GAP-2`** | `SOTA-01` | `src/negotiation.rs` (`ValidatedNegotiationMove`), `src/lean_cosigner.rs`, `src/sales.rs`, `src/main.rs` | `gap2_sota01_production_lean_cosigner_enforces_ap2_checkout_and_negotiation_witness` (`L7652`) | **PASS** |
| **`GAP-3`** | `SOTA-02` | `src/sanitizer.rs`, `src/lib.rs` (fresh 128-bit CSPRNG `SpotlightingNonce` per live CDP invocation) | `gap3_sota02_live_sanitization_uses_fresh_csprng_spotlighting_nonce` (`L7857`) | **PASS** |
| **`GAP-4`** | `SOTA-05` | `src/jcs.rs`, `src/main.rs`, `src/cdp.rs`, `src/a2a.rs`, `src/sales.rs`, `src/attestation.rs`, `src/evals.rs` (`parse_strict_ijson` at ingress) | `gap4_sota05_mcp_and_a2a_ingress_reject_duplicate_keys_and_deep_json` (`L8047`) | **PASS** |
| **`GAP-5`** | `SOTA-06` | `src/policy.rs`, `src/lib.rs`, `src/main.rs` (`nav_epoch`-bound `capability_token` required on `webmcp_invoke_readonly_tool`) | `gap5_sota06_mcp_invoke_enforces_nav_epoch_capability_token` (`L8162`) | **PASS** |
| **`GAP-6`** | `SOTA-09` | `src/main.rs`, `src/a2a.rs` (persistent `a2a_store.dpop_jti_cache` across `webmcp_a2a_rpc` calls) | `gap6_sota09_mcp_a2a_rpc_rejects_replayed_dpop_jti_across_calls` (`L8534`) | **PASS** |

---

## 7. Upstream W3C WebMCP Parity Release Verification (`2026-12-08`, Waves A–E)

Following the Dec 2026 W3C WebMCP multi-browser parity upgrade (`P0-1`, `P0-3`, `P1-2`–`P1-6`, `P2-1`–`P2-3`, Sec 4 `#1`–`#6` — adding `WebMcpToolName`, `webmcp_repin_origin` as the 16th universal-caller-gated MCP tool, Edge OT `0b76fe60-b266-458e-a285-04e375c0c31a` + Chrome OT `4163014905550602241` multi-browser surface, lenient `lint --tools` / `webmcp_lint_tools` `WMCP-COMPAT-002`, `doctor --probe-cdp`, 10 new lint rules, 6th built-in IPI eval case, and `v0.4.0` skills/plugin/doc refresh), the full workspace passed both strict Clippy and all 15 test binaries with **352/352 passing tests, 0 failures, 0 ignored, and 0 warnings**:

```text
$ cargo clippy --all-targets -- -D warnings
    Checking webmcp-gate v0.4.0 (<repo-root>)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 9.62s
(exit code 0, 0 warnings)

$ cargo test --all-targets
     Running unittests src/lib.rs                              -> ok. 236 passed; 0 failed; 0 ignored (3.13s)
     Running unittests src/main.rs                             -> ok.   6 passed; 0 failed; 0 ignored (0.04s)
     Running tests/a2a_commerce_integration.rs                 -> ok.   6 passed; 0 failed; 0 ignored (3.05s)
     Running tests/a2a_stress_simulation_matrix.rs             -> ok.   1 passed; 0 failed; 0 ignored (3.87s)
     Running tests/http_server_e2e.rs                          -> ok.   2 passed; 0 failed; 0 ignored (1.41s)
     Running tests/lean_differential_oracle.rs                 -> ok.   4 passed; 0 failed; 0 ignored (13.80s)
     Running tests/mcp_negotiation_boundary_stress.rs          -> ok.   3 passed; 0 failed; 0 ignored (0.89s)
     Running tests/mcp_protocol_e2e.rs                         -> ok.   5 passed; 0 failed; 0 ignored (4.10s)
     Running tests/negotiation_adaptive_redteam_stress.rs      -> ok.   3 passed; 0 failed; 0 ignored (0.51s)
     Running tests/negotiation_agent_stress_suite.rs           -> ok.  12 passed; 0 failed; 0 ignored (67.30s)
     Running tests/negotiation_kernel_proptest_fuzz.rs         -> ok.   6 passed; 0 failed; 0 ignored (1.28s)
     Running tests/negotiation_reputation_integration.rs       -> ok.   4 passed; 0 failed; 0 ignored (3.17s)
     Running tests/negotiation_reputation_sybil_stress.rs      -> ok.   2 passed; 0 failed; 0 ignored (1.57s)
     Running tests/security_regression_v040.rs                 -> ok.  55 passed; 0 failed; 0 ignored (11.07s)
     Running tests/webmcp_compliance_suite.rs                  -> ok.   7 passed; 0 failed; 0 ignored (0.08s)
TOTAL: 352 passed; 0 failed; 0 ignored (exit code 0)
```
