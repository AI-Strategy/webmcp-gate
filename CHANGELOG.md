# Changelog

All notable changes to **`webmcp-gate`** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.6.1] — 2026-12-08

### Security & Release Pipeline Fixes
- **Ed25519 Root Trust Anchor Rotation (`RT2-16`):** Rotated `PINNED_RELEASE_PUBLIC_KEY_PEM` in `plugin/scripts/webmcp-gate-launcher.mjs` to the official CI release Ed25519 SPKI verifying key (`MCowBQYDK2VwAyEAI/BWBNls2g+ByFcljecNYD+dmKS1a93EzKLfBI145NY=`) so official prebuilt release manifests verify zero-config out of the box without requiring `WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM`, and added unit regression coverage in `scripts/test_webmcp_gate_launcher.mjs`.
- **Isolated Least-Privilege GitHub Release Publisher Fix (`RT2-40`):** Passed `--repo "$GH_REPO"` (`${{ github.repository }}`) to `gh release create` inside the checkout-less `publish-release` job in `.github/workflows/release.yml` (maintaining strict `contents: write` isolation from signing secrets), enabled `overwrite: true` for idempotent job re-runs, and upgraded `actions/upload-artifact` (`v7.0.2`) and `actions/download-artifact` (`v8.0.2`) to 40-char SHA-pinned Node 24-native releases.

---

## [0.6.0] — 2026-12-08

### Security & Added
- **Round-2 Red-Team Hardening Closure (`53/53` `RT2-01`–`RT2-53`, `0` Waivers):** Closed all 15 P0, 26 P1, 11 P2, and 1 P3 findings across every runtime surface, edge verifier, financial settlement rail, formal oracle, and CI pipeline (`tests/security_regression_round2_v060.rs`, `docs/security/POST_REMEDIATION_AUDIT_ROUND2.md`).
- **Unified Cross-Transport Mediation & 17th MCP Tool (`webmcp_emergency_halt`):** Wired a single `OwaspSecurityMonitor` (`AdmittedOwaspGuard`) across stdio MCP, HTTP `POST /mcp`, and HTTP `/a2a*`, backed by Ed25519-signed `SignedOperatorEmergencyCommand` operator kill-switch control, bounded HTTP worker pool (Slowloris defense), RFC 9112 smuggling rejection, and `CanonicalRoutePath` normalization in `webmcp-gate-middleware`.
- **2024–2026 Autonomous Financial Fraud Defenses & Batch 7 `FinancialFraudTriage`:** Added 3-tier non-evicting rolling HNP structuring budgets, `CreditExposureLedger` Net-60 bust-out caps, `ServerSealedX402Challenge` + `AdmittedX402Settlement` BEC payout pinning, `SettledCheckoutRegistry` cross-rail mutual exclusion, explicit `[min, max]` Tax Corridor + recurring HITL guards, Tarjan SCC + hop-decayed Dinic max-flow wash-ring detection, and opt-in `gemini-decision-1` Batch 7 `financial-fraud` triage.
- **282-Theorem (269 Exported) Lean 4 Kernel, Zero-Glue `OracleMain` & 15 Kani Harnesses:** Expanded `proofs/` with 8 Round-2 theorems, zero-glue `Init`-only `OracleMain` (`webmcp-spec-oracle v0.6.0`), `.olean` `Lean.Environment` axiom auditor (`5,277` audited constants in `scripts/verify_zero_axioms.py`), `16,501+` 13-domain Rust-vs-Lean differential vectors, and 15 `#[cfg(kani)]` CBMC harnesses.
- **Live Fraud Flood Stress Harness & Environment Template:** Added `tests/malicious_fraud_endpoint_flood_stress.rs`, `docs/MALICIOUS_FRAUD_FLOOD_STRESS_REPORT.md`, and `config/webmcp-gate.env.example` (with `.env` ignore rules in `.gitignore`).

---

## [0.5.1] — 2026-12-08

### Security & Fixes
- **4-Layer Security Audit Remediation & Parser Fuzzing:** Modularized `a2a`, `negotiation`, `reputation`, `sales`, and `sanitizer` subsystems, added `tests/audit_security_regressions.rs` and `tests/parser_proptest_fuzz.rs`, and added `deny.toml` + `cargo audit` / `cargo deny` supply-chain CI gating.
- **Cross-Platform Unix CDP Timeout Fix:** Normalized `io::ErrorKind::WouldBlock | TimedOut` (`EAGAIN` / `"Resource temporarily unavailable"`) in `refill_preread_until`, `read_exact_stream_until`, and `wait_for_cdp_tool_response` so Linux and macOS reliably dispatch `WebMCP.cancelInvocation` on tool timeout.
- **Fast Formal-Assurance CI Defaults:** Made `kani_principal_and_origin_canonical_idempotence` 100% allocation-free via shared byte predicates/folders in `src/types.rs`, sharded Kani CBMC harnesses across a parallel matrix with `--solver cadical`, added `concurrency: cancel-in-progress` and docs `paths-ignore`, and upgraded GitHub Actions to Node 24-native versions (`checkout@v5`, `setup-node@v5`, `setup-python@v6`).
- **Release Binary Signing Support:** Added `scripts/sign_release_manifest.mjs` and fixed gitignored `Cargo.lock` handling in `.github/workflows/release.yml`.

---

## [0.5.0] — 2026-12-08

### Added
- **Loopback HTTP / A2A / SSE / MCP Server Mode (`webmcp-gate serve`):** Added `src/http_server.rs` (`tests/http_server_e2e.rs`) with project-wide hardened error handling.
- **Companion Workspace Crates:**
  - `crates/webmcp-gate-middleware` — Framework-agnostic pure-Rust HTTP middleware adapter for Chrome/Edge WebMCP Origin Trials, `Permissions-Policy`, A2A v1.0 `AgentCard`, UCP discovery, and `X-A2A-Extensions` negotiation (`9/9` tests).
  - `crates/webmcp-gate-wasm` — `wasm32`-verified zero-I/O edge cryptographic verifier for RFC 8785 JCS digests, signed `AgentCard`s, `NegotiationProposal`s, WORM `SignedAuditReceipt`s, and dual-signed AP2 `CartMandate`s (`6/6` tests).
- **W3C WebMCP Multi-Browser Parity & 16th MCP Tool:** Added `WebMcpToolName`, `webmcp_repin_origin` as the 16th universal-caller-gated MCP tool, Microsoft Edge Origin Trial `0b76fe60-b266-458e-a285-04e375c0c31a` alongside Chrome Origin Trial `4163014905550602241`, `doctor --probe-cdp`, 10 new lint rules (`WMCP-COMPAT-002` lenient mode), and a 6th built-in IPI eval case.
- **Google `gemini-decision-1` Decisions API Adapter:** Opt-in `--features gemini-decisions` adapter integrating the Google `gemini-decision-1` Decisions API, plus a runnable Gemini + Chrome 160 WebMCP A2A negotiator example.
- **Documentation, Stress Reports & GitHub Release Pipeline:** Categorized `docs/` (`architecture/`, `decisions/`, `examples/`, `forms/`, `guides/`, `security/`, `testing/`), advanced negotiation stress suites (`367/367` total workspace tests), cross-platform CI (`.github/workflows/ci.yml`), and tagged multi-platform release automation (`.github/workflows/release.yml`).

---

## [0.4.0] — 2026-12-08

### Added
- **Two-Stage Verified Security Kernel (`SOTA-01`):** Pure functional `src/verified_kernel.rs` minting unforgeable compile-time capability witnesses across live CDP execution, output spotlighting, A2A task completion, AP2 settlement, stateful negotiation signing, split-key bilateral deal compilation, and reputation ledger mutation.
- **252-Theorem Lean 4.20 Formal Proofs & Differential Oracle:** Zero-`sorry`, zero-axiom Lean 4 Lake package (`proofs/`) compiled to `webmcp-spec-oracle --batch-jsonl`, cross-checked against Rust over 10,500+ `proptest` JSONL vectors (`tests/lean_differential_oracle.rs`), 8 `#[cfg(kani)]` CBMC harnesses, and optional high-value `LeanSpecSidecar` co-signing (`src/lean_cosigner.rs`).
- **49/49 Red-Team Hardening & 12/12 SOTA Upgrades (`RT-01`–`RT-49`, `SOTA-01`–`SOTA-12`):**
  - Isolated-world Chrome 149–162 WebMCP consumer (`Page.createIsolatedWorld`, primordial freeze, `DOM.describeNode` form attestation, `nav_epoch`-bound `WebMcpCapabilityToken`, RFC 6455 SHA-1 `Sec-WebSocket-Accept`, `(host, port)` + exact-origin tab pinning).
  - Descriptor-pinned `O_NOFOLLOW` Ed25519 + SHA-256 plugin launcher (`plugin/scripts/webmcp-gate-launcher.mjs`, `plugin/bin/webmcp-gate-manifest.json`), retiring ambient `PATH` / `WEBMCP_GATE_BIN` probing.
  - Parse-first AST sanitizer (`StrictIJsonVisitor`, UTS #39 `skeleton()` + NFKC homoglyph folding, CommonMark EchoLeak + Zero-HTML defense, 128-bit CSPRNG nonce spotlighting, `2 KiB` sanitized error channels).
  - Server-sealed Behavioral-DP Two-Brain negotiation (`policy_profile_id`, `Zeroizing` `IdentityCustodyProvider`, `25 bps` tick quantization, keyed-BLAKE3 step jitter, opaque rejections + 3-retry lockout, split-key `VerifiedBilateralDeal` + `SpentDealLedger`).
  - Complete-mediation Google A2A v1.0 + RFC 9449 `dpop+jwt` + FIDO AP2 v0.2 (`SD-JWT-VC`, WebAuthn `UV=1`, CaMeL `ProvenanceRecord`, `MidChainFailureTaint`, per-currency rolling `HnpCurrencyBudget`, 18-variant `JwsArtifactTyp`, RFC 9162 `CheckpointedMerkleWormLog`).
  - Gate-key-verified KYA / ERC-8004 reputation ledger with directed `2 <= k <= 6` wash detection and Dinic Max-Flow Min-Cut Sybil bounding.
- **Full Adversarial Regression Suite:** 55/55 tests in `tests/security_regression_v040.rs` (`299/299` total RC tests passing across 10 targets) and consolidated audit trail in `docs/security/`.
- **Antigravity Plugin & OSS Polish:** Self-contained Apache-2.0 `plugin/` bundle with `webmcp-negotiator` and `webmcp-sales-auditor` custom agents, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.gitattributes`, cross-platform CI, and tagged release workflows.

---

## [0.3.0] — 2026-12-07

### Added
- **Two-Brain Zero-Knowledge Negotiation Arbiter (`src/negotiation.rs`):** `RedactedNegotiationView`, non-serializable `BatnaEnvelope`, OWASP ASI07 inbound firewall, outbound DLP, Safe YAML `GovernanceYamlRules`, `u128` ceiling gross-margin floor, Give-Get rules, DoA escalation, and atomic AP2 `CartMandate` compilation.
- **KYA / ERC-8004 Receipt-Backed Reputation Engine (`src/reputation.rs`):** Bilateral Buyer & Seller integer scoring (`0..=100`), pairwise anti-Sybil decay, circular wash-trading detection, owner-epoch isolation, asymmetric security slashing, and `RevokedAgentRegistry`.
- **MCP 4-Version Backward Compatibility:** Dynamic version-gating across MCP `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25`, expanding to 15 MCP tools, 3 `SEP-2640` skills, and 4 deterministic Ed25519 commerce simulations (`negotiated-reputation-trade`).
- **Initial Lean 4 Formal Proofs (`proofs/ArbiterInvariants.lean`):** 41 zero-`sorry` formal theorems covering core arbiter, BATNA, margin floor, and anti-Sybil invariants.
- **Open-Source Packaging:** Apache-2.0 `LICENSE` & `NOTICE`, `plugin/` Antigravity bundle, and 32-scenario stress simulation matrix (`tests/a2a_stress_simulation_matrix.rs`).

---

## [0.2.0] — 2026-12-07

### Added
- Chrome 149–162 native `WebMCP` CDP domain support with `Runtime.evaluate` fallback and `/json/list` active-tab resolution.
- Chrome WebMCP Seller Producer (`src/producer.rs`) for Origin Trial `4163014905550602241` (1P/3P), `Permissions-Policy`, declarative HITL forms, and imperative `waitForToolsUntil` bundles.
- Progressive tool disclosure (`PinnedToolRegistry`), RFC 8785 UTF-16 JCS + BLAKE3 schema rug-pull pinning, out-of-context `CatalogFilterSpec`, and bomb-proof Safe YAML parser (`src/yaml_safe.rs`).
- Google A2A v1.0 `AgentCard`, `UCP-E-000006` `SecurityLocked` negotiation, 8-state JSON-RPC task machine, Ed25519 AP2 Mandate Triplet (`Intent -> Cart -> Payment`), `x402` v1/v2 CAIP-2 codec, `IdempotencyLedger`, and WORM `SignedAuditReceipt`s.
- Static WebMCP linter (`lint`), zero-LLM `evals.json` Thompson `$pattern` trajectory engine (`eval`), `SEP-2640` MCP Skills delivery, and 3 reusable Ed25519-sealed commerce simulations (`b2b-rfp`, `hnp-restock`, `adversarial-defense`).

---

## [0.1.0] — 2026-12-07

### Added
- Initial pure-Rust Phase 1 read-only Chrome WebMCP loopback CDP consumer MVP, linear `O(N)` output secret scrubber, XML delimiter spotlighting, and `stdio` MCP server foundation.
