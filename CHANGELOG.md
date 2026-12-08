# Changelog

All notable changes to **`webmcp-gate`** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
