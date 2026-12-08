# `webmcp-gate` Architecture, Decision Rationale & Formal Assurance Guide (`v4.0`)

- **Document Version:** `v4.0` (targeting crate `webmcp-gate v0.4.0`)
- **Date:** `2026-12-08`
- **Standalone Repository:** `https://github.com/AI-Strategy/webmcp-gate` (Edition `2024`, MSRV `1.100`, `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)
- **Direct Dependency Footprint:** **12 direct pure-Rust crates** (`base64`, `blake3` `[pure, std]`, `ed25519-dalek` `[fast, std, zeroize]`, `getrandom`, `hex`, `serde`, `serde_json` `[float_roundtrip]`, `sha2`, `thiserror`, `unicode-normalization`, `unicode-security`, `zeroize`) + dev-only `proptest` — zero `tokio`, zero `rustls`/OpenSSL, zero C/ASM build scripts, zero `serde_yaml`, zero floats in financial, governance, or reputation scoring paths.
- **Formal Verification & Differential Assurance:** [`proofs/`](../../proofs/README.md) (**252 zero-`sorry` Lean 4 theorems** on `leanprover/lean4:v4.20.0`, pure `Init` stdlib, zero Mathlib, zero custom axioms) + **10,500+ `proptest` JSONL differential oracle vectors** ([`tests/lean_differential_oracle.rs`](../../tests/lean_differential_oracle.rs)) + **8 `#[cfg(kani)]` bit-precise CBMC harnesses** ([`src/verified_kernel.rs`](../../src/verified_kernel.rs)).
- **Security Audit & Verification Ledger:** Closes **49/49** canonical red-team findings (`RT-01`–`RT-49` from [`docs/security/RED_TEAM_AUDIT_v0.3.0.md`](../security/RED_TEAM_AUDIT_v0.3.0.md)) and enforces **12/12** 2025–2026 SOTA agentic security enhancements (`SOTA-01`–`SOTA-12` from [`docs/security/REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md`](../security/REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md)), signed off in [`docs/security/POST_REMEDIATION_AUDIT_v0.4.0.md`](../security/POST_REMEDIATION_AUDIT_v0.4.0.md) and verified by **299/299 passing Cargo tests** across 10 targets (`55/55` in `security_regression_v040`) in [`docs/testing/TEST_LOG_v4.0.md`](../testing/TEST_LOG_v4.0.md).
- **Extends & Supersedes:** [`docs/architecture/ARCHITECTURE_v3.0.md`](./ARCHITECTURE_v3.0.md) (`ADR-11`–`ADR-15`), [`docs/architecture/ARCHITECTURE_v2.0.md`](./ARCHITECTURE_v2.0.md) (`ADR-01`–`ADR-10`), and [`docs/architecture/ARCHITECTURE_v1.0.md`](./ARCHITECTURE_v1.0.md).

---

## 1. Architectural Mission: Why `webmcp-gate v0.4.0` Exists

`webmcp-gate v0.3.0` proved that a zero-dependency-bloat pure-Rust gateway could unify Chrome 149–162 `document.modelContext` (WebMCP), `SEP-2640` MCP skills across four MCP protocol versions (`2024-11-05` to `2025-11-25`), Google A2A v1.0 + UCP (`UCP-E-000006`) + AP2 / `x402` commerce, Two-Brain zero-knowledge negotiation, and KYA / ERC-8004 reputation.

However, the five-track adversarial audit ([`docs/security/RED_TEAM_AUDIT_v0.3.0.md`](../security/RED_TEAM_AUDIT_v0.3.0.md)) uncovered **49 canonical vulnerabilities** (`9 P0 Critical`, `23 P1 High`, `12 P2 Medium`, `5 P3 Low/Hardening`) rooted in a systemic **primitive-vs-boundary disconnect**:

1. **Unmediated Protocol Entrypoints (`RT-01`, `RT-03`, `RT-05`, `RT-08`):** Low-level cryptographic verifiers existed in library modules, yet outer protocol handlers (`webmcp_a2a_rpc`, `webmcp_invoke_readonly_tool`, `webmcp_negotiate_*`, `webmcp_reputation_evaluate`) accepted self-asserted `"hitlApproved": true` flags, legacy unpinned `"tool"` descriptors, LLM-supplied BATNAs and `governance_yaml` overrides, hardcoded signing seeds, and unsigned settlement receipts.
2. **Parser-to-Classifier & Pre-Decode Sanitizer Differentials (`RT-09`, `RT-11`, `RT-22`, `RT-27`, `RT-32`, `RT-48`):** Secret scrubbing and invisible-Unicode stripping executed *before* JSON string decoding (`\u005f`, `\/`, `\u200B`), webpage JS exceptions bypassed spotlighting up to `16 MiB`, HTML comment stripping (`<!--x-->` -> `""`) reassembled forbidden tokens after ASI07/DLP checks, and homoglyphs/fullwidth digits evaded raw UTF-8 classifiers.
3. **Proof-to-Implementation Drift (`RT-04`, `RT-17`, `RT-23`, `RT-28`):** Passive `Nat`-modeled theorems in `v0.3.0` drifted from production Rust — most critically, evaluating Delegation-of-Authority (DoA) deal ceilings on *post-discount* net value allowed a larger discount (`0% -> 10%` on a `$550` list deal vs. `$500` cap) to downgrade `SalesManager` HITL back to `Autonomous`.
4. **Adaptive Bargaining Oracles, Zero-Capital Sybil Rings & Host Binary Planting (`RT-10`, `RT-15`, `RT-26`, `RT-29`):** Echoed numeric rejection thresholds and deterministic concession curves leaked private BATNAs in `~14` queries; `$0.01` counterparty tags could permanently quarantine honest rivals; and `PATH`/CWD binary resolution in the Node launcher allowed pre-verification local execution.

`webmcp-gate v0.4.0` eliminates every ad-hoc procedural boundary check in favor of a **Complete-Mediation Reference Monitor** inspired by `seL4` capability architectures and AWS Cedar Verification-Guided Development (VGD).

---

## 2. Two-Stage Imperative Cryptographic Shell + Pure Verified Security Kernel

Every security-critical transition in `webmcp-gate v0.4.0` traverses two strictly separated architectural stages:

1. **Stage 1 — Outer Imperative Cryptographic & Parser Shell (`src/jcs.rs`, `src/yaml_safe.rs`, `src/unicode_guard.rs`, `src/attestation.rs`, `src/cdp.rs`, `src/main.rs`):**
   - Handles bounded stdio (`4 MiB`) and loopback RFC 6455 WebSocket (`16 MiB` reassembly, wall-clock `Instant` deadlines, `Sec-WebSocket-Accept` SHA-1 verification) I/O.
   - Parses untrusted inputs through streaming `StrictIJsonVisitor` (depth `<= 32`, zero duplicate keys, zero NUL member names, RFC 7493 `±(2^53 - 1)` safe integers) and bomb-proof Safe YAML (`<= 16 KiB` policies / `<= 64 KiB` skills, zero octals/quotes confusion).
   - Canonicalizes security text via UAX #15 `nfkc()` + UTS #39 `skeleton()` homoglyph folding (`CanonicalSecurityText`) and identifiers via fail-closed quotient newtypes (`PrincipalId`, `CompanyId`, `CanonicalCallerId`, `CanonicalOrigin`, `CanonicalHex64`, `CurrencySpec`).
   - Verifies Ed25519 signatures (`VerifyingKey::verify_strict`) with mandatory 18-variant RFC 8725 `JwsArtifactTyp` headers, RFC 9449 DPoP sender-constrained proofs, FIDO AP2 v0.2 `SD-JWT-VC` preimages, and WebAuthn `UV=1` assertions.
2. **Stage 2 — Pure Functional Verified Security Kernel (`src/verified_kernel.rs` <-> `proofs/WebMcpKernel/*.lean`):**
   - Contains **zero I/O**, **zero `unsafe`**, **zero `f32`/`f64` floats**, **zero `HashMap` non-determinism**, **zero `dyn Trait` dispatch**, and **zero interior mutability** — making its MIR cleanly extractable via Charon/Aeneas and bit-precisely verifiable via Kani CBMC.
   - Evaluates pure decision functions aligned 1-to-1 with 252 Lean 4 theorems and mints **compile-time private-field capability witnesses (`verified_kernel::capabilities::*`)** carrying `pub(super) _seal: ()`.
   - Side-effect effectors (`LoopbackCdpClient::execute_admitted_webmcp_tool`, `A2aTask` completion, `SignedAuditReceipt` AP2 settlement sealing, `VerifiedBilateralDeal` split-key compilation, and `ReputationLedger` mutation) require these witnesses by type signature, rendering unmediated bypass paths **uncompilable**.
   - Optionally co-evaluates high-value settlements (`>= $10,000.00` default) live against the SHA-256 descriptor-pinned `webmcp-spec-oracle --batch-jsonl` Lean 4 executable sidecar (`src/lean_cosigner.rs`).

```mermaid
flowchart TD
    subgraph Ingress["Untrusted Protocol Ingress"]
        U1["Chrome 149-162 DOM and Loopback CDP (WebMCP)"]
        U2["MCP stdio System-1 LLM Caller (4-Version JSON-RPC)"]
        U3["Remote Google A2A v1.0, AP2 and x402 Counterparty"]
    end

    subgraph Stage1["Stage 1: Outer Imperative Cryptographic and Parser Shell"]
        P1["StrictIJsonVisitor and SafeYaml Firewall (src/jcs.rs, src/yaml_safe.rs)"]
        P2["Quotient IDs and UTS #39 + UAX #15 NFKC Guard (src/types.rs, src/unicode_guard.rs)"]
        P3["Zeroizing IdentityCustodyProvider, 18-Variant JwsArtifactTyp and RFC 9449 DPoP (src/attestation.rs)"]
        P4["Isolated-World CDP, Parse-First AST Scrubber and 128-Bit Nonce Spotlighter (src/cdp.rs, src/sanitizer.rs)"]
    end

    subgraph Stage2["Stage 2: Pure Functional Verified Security Kernel (src/verified_kernel.rs)"]
        K1["decide_tool_invocation -> capabilities::AdmittedToolInvocation"]
        K2["mint_sanitized_output_envelope -> capabilities::SanitizedOutputEnvelope"]
        K3["decide_a2a_completion and decide_ap2_settlement -> AdmittedA2aCompletion / AdmittedAp2Settlement"]
        K4["decide_negotiation_move and decide_bilateral_deal_compilation -> ValidatedNegotiationMove / CompiledBilateralDeal"]
        K5["decide_reputation_mutation and compute_bounded_reputation_score -> VerifiedReputationMutation"]
    end

    subgraph Assurance["Machine-Checked Lean 4 Kernel, DRT Oracle and Kani CBMC"]
        L1["252 Zero-Sorry Lean 4.20 Theorems (proofs/WebMcpKernel/*.lean + ArbiterInvariants.lean)"]
        L2["Compiled Executable Spec (webmcp-spec-oracle --batch-jsonl)"]
        L3["10,500+ proptest DRT Vectors + 8 Kani CBMC Harnesses + verify_zero_axioms.py"]
        L4["Optional Live High-Value Co-Signer (src/lean_cosigner.rs)"]
    end

    subgraph Effectors["Capability-Gated Side-Effect Executors"]
        E1["Live Re-Verified WebMCP Tool Execution (nav_epoch + 8-Field JCS BLAKE3)"]
        E2["Authenticated A2A Task Completion + Principal-Bound AP2 Triplet + Merkle WORM Log"]
        E3["Sealed-Profile Behavioral-DP Arbiter + Split-Key CartMandate + SpentDealLedger"]
        E4["Gate-Verified KYA Reputation Ledger + Dinic Max-Flow Cap + 6-Hop Wash Detector"]
    end

    U1 --> P1
    U2 --> P1
    U3 --> P1
    P1 --> P2
    P2 --> P3
    P3 --> P4
    P4 -->|"Immutable Verified Evidence"| K1
    P4 -->|"Decoded Scrubbed AST"| K2
    P3 -->|"DPoP, SD-JWT-VC, WebAuthn UV=1"| K3
    P3 -->|"Sealed Profile + Signed Proposals"| K4
    P3 -->|"Gate Receipt + KYA Binding"| K5
    K1 -->|"Private _seal Witness"| E1
    K2 -->|"Nonce Spotlighted Envelope"| U2
    K3 -->|"Private _seal Witness"| E2
    K4 -->|"Private _seal Witness"| E3
    K5 -->|"Private _seal Witness"| E4
    L1 --> L2
    L2 <-->|"Bit-for-Bit Verdict Parity"| L3
    L2 <-->|"EnforceHighValue >= $10k"| L4
    L4 <-->|"Fail-Closed Co-Evaluation"| K3
    L3 -.->|"1-to-1 Equivalence"| Stage2
```

---

## 3. Complete `v0.4.0` Repository & Module Inventory

### 3.1 Rust Crate Modules (`src/*.rs` — 21 Files, 19 Domain Modules, `74,920` Lines)

| Source File | Lines | Stage | Primary Responsibilities & Key Exported Types |
| :--- | ---: | :---: | :--- |
| [`src/lib.rs`](../../src/lib.rs) | `739` | Shell | Crate root, progressive discovery/invocation entrypoints, length-prefixed `WebMcpAuditReceipt::seal` (`v2`, `RT-47`), and MCP `2025-11-25` `build_mcp_elicitation_create_hitl_request` (`SOTA-07`). |
| [`src/main.rs`](../../src/main.rs) | `3,841` | Shell | CLI (`mcp`, `doctor`, `lint`, `eval`, `agent-card`, `simulate`) & 4-version stdio MCP server: universal 15-tool `validate_caller` + `WEBMCP_GATE_AUTHENTICATED_CALLER` choke-point (`RT-34`, `SOTA-07`), `4 MiB` framing (`RT-35`), `SealedNegotiationProfile` custody, stateful `NegotiationSession`, and pinned-only `webmcp_invoke_readonly_tool` (`RT-03`, `RT-08`). |
| [`src/verified_kernel.rs`](../../src/verified_kernel.rs) *(new)* | `1,849` | **Kernel** | Pure functional reference monitor (`KernelErrorClass`, `KernelSafetyTier`, `KernelDoaPolicy`, `KernelDoaTier`, `capabilities::*` private-`_seal` witnesses, GAAP ceiling math, gross-list DoA, 1-indexed decay, anti-armor scoring) + **8 `#[cfg(kani)]` harnesses** (`SOTA-01`, `RT-48`). |
| [`src/lean_cosigner.rs`](../../src/lean_cosigner.rs) *(new)* | `980` | Shell ↔ Kernel | Descriptor-pinned SHA-256 `LeanSpecSidecar`, `LeanCosignerMode` (`Off`, `ShadowLog`, `EnforceHighValue`), and shared `--batch-jsonl` wire contract (`KernelOracleRequest` / `KernelOracleResponse`, `SOTA-01`). |
| [`src/types.rs`](../../src/types.rs) *(new)* | `1,408` | Shell / Kernel | Fail-closed quotient identifiers (`PrincipalId`, `CompanyId`, `CanonicalCallerId`, `CanonicalHex64`), RFC 6454 `CanonicalOrigin`, authoritative ISO/asset `CurrencySpec`, deterministic `BTreeMap`-backed `BoundedLruMap`, and CaMeL `ProvenanceRecord` (`RT-06`, `RT-07`, `RT-33`–`RT-35`, `SOTA-04`). |
| [`src/unicode_guard.rs`](../../src/unicode_guard.rs) *(new)* | `419` | Shell | Pre-classifier C0/C1 control rejection, `Default_Ignorable_Code_Point`/Plane-14/VS/Bidi stripping, space-folding HTML comment/entity normalization, UAX #15 `nfkc()`, and ASCII-preserving UTS #39 `skeleton()` homoglyph folding (`CanonicalSecurityText`, `SOTA-03`, `RT-22`, `RT-27`). |
| [`src/jcs.rs`](../../src/jcs.rs) | `801` | Shell | Pure-Rust RFC 8785 UTF-16 JCS canonicalizer (`MAX_JCS_DEPTH = 32`) and streaming `StrictIJsonVisitor` (`parse_strict_ijson`, `canonicalize_jcs_str_ijson_strict`, duplicate-key/NUL-key rejection, RFC 7493 `±(2^53 - 1)` safe integers, `RT-48`, `SOTA-05`). |
| [`src/attestation.rs`](../../src/attestation.rs) | `2,587` | Shell | `Zeroizing` `Ed25519Identity` & `IdentityCustodyProvider` (`RT-03`, `RT-44`), 18-variant `JwsArtifactTyp` & `verify_detached_jws_with_typ` (`RT-30`, `RT-45`), sequenced `WormChainAnchor` (`RT-31`), RFC 9162 `CheckpointedMerkleWormLog` (`SOTA-11`), and RFC 9449 `verify_dpop_proof` (`SOTA-09`). |
| [`src/sanitizer.rs`](../../src/sanitizer.rs) | `6,769` | Shell | Upfront byte cap -> depth-32 parse-first decoded-AST secret/Unicode/Zero-HTML scrubber (`RT-09`), memoized `<= 3N` lookaheads & CommonMark reference/entity EchoLeak defense (`CVE-2025-32711`, `RT-32`), `SpotlightingNonce` (`NonceXmlDelimiter`, `Datamarked`, `AdaptiveBase64Nonce`, `SOTA-02`), `sanitize_untrusted_error_channel` (`RT-11`), `SchemaScanBudget`, and bounded Draft 2020-12 `outputSchema` validator (`RT-44`). |
| [`src/policy.rs`](../../src/policy.rs) | `2,384` | Shell | Loopback `/devtools/` URI grammar (`RT-10`), camelCase/PascalCase/stem verb tokenizer & `Imperative => false` safety-tier classifier (`RT-13`), canonical-origin `PinnedToolRegistry` (`64/origin`, `256/total`), and `nav_epoch`-bound keyed-BLAKE3 `WebMcpCapabilityToken` (`SOTA-06`). |
| [`src/cdp.rs`](../../src/cdp.rs) | `5,421` | Shell | Pure-Rust RFC 6455 loopback client (`connect_timeout`, `Sec-WebSocket-Accept` SHA-1, `FIN=0` continuation reassembly, wall-clock deadlines, `RT-46`), `/json/list` `(host, port)` & exact-origin pinning (`RT-10`, `RT-14`), `Page.createIsolatedWorld` + primordial freeze (`SOTA-06`), `DOM.describeNode` `<form>` attestation (`RT-13`), and live 8-field rug-pull re-verification (`RT-08`, `RT-12`). |
| [`src/producer.rs`](../../src/producer.rs) | `1,559` | Shell | Chrome 149–162 Seller Origin Trial `4163014905550602241` 1P vs. 3P artifacts, `Permissions-Policy`, WHATWG backslash- hardened `action_path` & DOM-clobbering-safe `<form toolname>` HTML (`RT-13`, `RT-43`), and atomic `waitForToolsUntil` JS bundles. |
| [`src/skills.rs`](../../src/skills.rs) | `1,605` | Shell | 3 SHA-256-pinned `SEP-2640` MCP skills (`skills/*`, `resources/*`, `prompts/*`), strict `YYYY-MM-DD` `McpProtocolVersion` parser (`RT-47`), validated `prompts/get` arguments (`RT-43`), and `SignedSkillManifestProvenance` (`mcp-skill-manifest+jws` `allowed_tools` ceiling, `SOTA-07`). |
| [`src/yaml_safe.rs`](../../src/yaml_safe.rs) | `2,055` | Shell | Bomb-proof Safe YAML subset (`<= 16 KiB`, `SKILL.md <= 64 KiB`), `was_quoted` scalar provenance, octal/block-indicator rejection, full Markdown body Unicode/injection scanning, and always-recomputed `GovernanceYamlRules` JCS+BLAKE3 digests (`RT-42`). |
| [`src/a2a.rs`](../../src/a2a.rs) | `7,362` | Shell | Normative Google A2A v1.0 `AgentCard` + `AgentCardSignature` (`a2a-agent-card+jws`), SSRF-hardened `validate_external_https_url` (`RT-38`), `handle_a2a_jsonrpc_with_context` (`A2aExecutionContext`, `RT-01`), tenant-bound `A2aTaskStore` (`4,096` tasks, `<= 8` pauses, `RT-16`, `RT-35`), and persisted `UCP-E-000006` `security_locked` latch (`RT-17`). |
| [`src/sales.rs`](../../src/sales.rs) | `8,797` | Shell | Principal-bound `BuyerKeyRecord`/`MerchantKeyRecord`/`HitlSurfaceKeyRecord` (`RT-02`), AP2 Mandate Triplet + FIDO AP2 v0.2 `SdJwtDisclosure` & `WebAuthnHitlAssertion` (`UV=1`, `SOTA-10`), `HitlTicketScopeBinding` & `MidChainFailureTaint` ("Pizza Coupon Guard", `RT-18`, `RT-21`), per-currency rolling `HnpCurrencyBudget` (`RT-19`), $O(N)$ PCI PAN/SAD scanner (`RT-20`), `x402` v1/v2 `X402ReplayLedger` (`RT-36`), and tenant-scoped commit-after-seal `IdempotencyLedger` (`RT-37`). |
| [`src/negotiation.rs`](../../src/negotiation.rs) | `10,501` | Shell | Zero-knowledge `NegotiationArbiter`, `NonZeroU64` `BatnaEnvelope`, true `u128` GAAP gross-margin floor (`RT-23`), gross-list 4-tier DoA + signed `DoaHitlApprovalTicket` resume (`RT-28`, `RT-41`), Behavioral-DP `25 bps` ticks + keyed-BLAKE3 jitter + opaque rejections + 3-retry lockout (`RT-26`, `SOTA-08`), two-pass UTS #39 ASI07/word-aware DLP (`RT-22`, `RT-27`), conjunctive `AllOf` Give-Get (`RT-24`), and split-key `VerifiedBilateralDeal` + `SpentDealLedger` (`RT-04`). |
| [`src/reputation.rs`](../../src/reputation.rs) | `9,883` | Shell | Gate-key-verified `ReputationLedger` (`WebMcpAuditReceipt` JCS payload verification + cross-company KYA attestors, `RT-05`), `PrincipalId` quotient safety (`RT-06`), anti-armor `[0, 100]` pre-penalty clamp & gate-only `SignedSecuritySlash` dominance (`RT-29`), dual-signed debt-preserving `OwnerEpochTransferProof` (`Unverified` reset), directed 2-core `2 <= k <= 6` micro-USD flow wash detector, and Dinic Max-Flow Min-Cut Sybil trust cap (`SOTA-12`, `RT-40`). |
| [`src/evals.rs`](../../src/evals.rs) | `4,329` | Shell | Non-masking recursive `WMCP-*` static linter (`RT-39`), `16 KiB`-bounded linear-space Thompson `$pattern` matcher, fail-closed unacknowledged-failure trajectory evaluator, and `WebMcpSimulationReceipt`-isolated 5-case A2A sales sandbox (`RT-45`). |
| [`src/simulations.rs`](../../src/simulations.rs) | `2,852` | Shell | 4 deterministic end-to-end cryptographic commerce simulations (`b2b-rfp`, `hnp-restock`, `adversarial-defense`, `negotiated-reputation-trade`, `17/17` steps) wired through `handle_a2a_jsonrpc_with_context` and sealed with `JwsArtifactTyp::WebMcpSimulationReceipt` (`RT-45`). |
| [`src/error.rs`](../../src/error.rs) | `279` | Shared | Structured zero-panic `WebMcpGateError` taxonomy covering all protocol, cryptographic, kernel, sanitizer, governance, and capacity failure modes. |

### 3.2 Lean 4 Verified Security Kernel (`proofs/` — 252 Zero-`sorry` Theorems, `13,494` Lines)

| Proof / Build File | Lines | Theorems | Mechanized Security Domain |
| :--- | ---: | ---: | :--- |
| [`proofs/WebMcpKernel/Types.lean`](../../proofs/WebMcpKernel/Types.lean) | `955` | `26` | `KernelErrorClass` bijection, checked `u64`/`u128` ceiling arithmetic, `u128` 70% anchor non-overflow (`RT-41`), quotient `PrincipalId` / `CanonicalCallerId` idempotence (`RT-06`, `RT-34`), and `CurrencySpec` decimal separation (`RT-07`, `RT-19`). |
| [`proofs/WebMcpKernel/ToolAndOriginGuard.lean`](../../proofs/WebMcpKernel/ToolAndOriginGuard.lean) | `2,191` | `29` | RFC 6454 origin quotient (`RT-33`), CR/LF-free `/devtools/` grammar & `/json/list` `(host, port)` pinning (`RT-10`), camelCase/PascalCase verb tokenization & `Imperative` non-downgrade (`RT-13`), 8-field + `navEpoch` rug-pull non-bypass (`RT-08`, `RT-12`, `SOTA-06`), opaque-origin iframe rejection (`RT-14`), and caller exclusion (`RT-34`). |
| [`proofs/WebMcpKernel/SanitizerOrdering.lean`](../../proofs/WebMcpKernel/SanitizerOrdering.lean) | `2,835` | `54` | Upfront byte cap (`RT-32`), depth-32 RFC 8259 escape/surrogate decoding (`RT-09`), decode-before-scrub non-resurrection, space-folding HTML comment anti-reassembly (`RT-22`, `RT-27`), Zero-HTML `<`/`>` elimination, 128-bit nonce delimiter balance (`SOTA-02`), and error-channel mediation (`RT-11`). |
| [`proofs/WebMcpKernel/MandateAndA2aGate.lean`](../../proofs/WebMcpKernel/MandateAndA2aGate.lean) | `2,040` | `28` | 18-variant `JwsArtifactTyp` injectivity & simulation exclusion (`RT-30`, `RT-45`), PCI token grammar (`RT-20`), `x402` v1/v2 parity & anti-replay (`RT-36`), principal-key AP2 `kid` binding (`RT-02`), HITL hash/rail parity & failure taint (`RT-18`, `RT-21`), cumulative HNP anti-smurfing (`RT-19`), tenant idempotency (`RT-37`), A2A ownership & `UCP-E-000006` latch (`RT-01`, `RT-16`, `RT-17`), and anchored WORM chains (`RT-31`). |
| [`proofs/WebMcpKernel/NegotiationNonInterference.lean`](../../proofs/WebMcpKernel/NegotiationNonInterference.lean) | `2,003` | `37` | True GAAP gross-margin ceiling & `cost = 0` positivity (`RT-23`), 5-level gross-list DoA 2D monotonicity (`RT-28`, `RT-41`), 1-indexed `(10000 - decayBps)` concession decay (`RT-28`), Goguen-Meseguer `batna_zero_oracle_non_interference` (`RT-26`, `SOTA-08`), `<= 3` retry lockout, `(sku, currencySpec)` session invariance (`RT-07`), conjunctive `AllOf` Give-Get (`RT-24`), and split-key single-spend compilation (`RT-04`, `RT-25`). |
| [`proofs/WebMcpKernel/SybilAndSlashing.lean`](../../proofs/WebMcpKernel/SybilAndSlashing.lean) | `1,000` | `22` | Rule #1 gate-signed `webMcpAuditReceipt` & cross-company KYA prerequisite (`RT-05`), quotient `PrincipalId` anti-evasion (`RT-06`), counterparty quarantine DoS ban, `[0, 100]` anti-armor pre-penalty clamp, Dinic max-flow zero-anchor Sybil bound (`SOTA-12`), gate-slash zero dominance (`score = 0`), and `Unverified` debt-preserving epoch transfers (`RT-29`, `RT-40`). |
| [`proofs/ArbiterInvariants.lean`](../../proofs/ArbiterInvariants.lean) | `1,300` | `56` | Reconciled `v0.4.0` commercial foundations: GAAP ceiling equivalences, multi-line `CartMandate` conservation, tax-adjusted ZOPA, bilateral single-spend admission, 1-indexed round termination, pairwise Sybil saturation (`<= 185` across `1,000,000` trades), A2A terminal irreversibility + `UCP-E-000006` latch, and 4-tier gross-list DoA monotonicity. |
| [`proofs/WebMcpKernel/OracleMain.lean`](../../proofs/WebMcpKernel/OracleMain.lean) + [`proofs/WebMcpKernel.lean`](../../proofs/WebMcpKernel.lean) + [`proofs/lakefile.lean`](../../proofs/lakefile.lean) | `1,170` | *(exe)* | Lake package (`warningAsError=true`, `autoImplicit=false`) and `webmcp-spec-oracle --batch-jsonl` executable with pure FIPS 180-4 SHA-256 `decision_digest_hex` commitments across all 7 request domains (`health`, `types_probe`, `tool_guard`, `sanitizer`, `mandate_a2a`, `negotiation`, `reputation`). |
| [`scripts/verify_zero_axioms.py`](../../scripts/verify_zero_axioms.py) | `479` | *(gate)* | Lexical banned-token scanner (`sorry`, `sorryAx`, `admit`, `axiom`, `partial`, `unsafe`, `native_decide`) + fresh `lean --stdin` `#print axioms` auditor across all `252` exported theorems. |

### 3.3 Integration & Differential Test Suites (`tests/*.rs` — 8 Suites, `19,622` Lines)

| Test Target | Lines | Tests | Verification Focus |
| :--- | ---: | ---: | :--- |
| [`tests/security_regression_v040.rs`](../../tests/security_regression_v040.rs) *(new)* | `8,670` | `55` | Dedicated negative-path exploit & post-audit runtime wiring regression suite (`rt01_...` through `rt49_...` + `gap1_...` through `gap6_...`) exercising live crate APIs, stdio MCP subprocesses, Node launcher subprocesses, live `LeanSpecSidecar`, and RFC 6455 loopback CDP sockets (`RT-01`–`RT-49`, `SOTA-01`–`SOTA-09`). |
| [`tests/lean_differential_oracle.rs`](../../tests/lean_differential_oracle.rs) *(new)* | `1,341` | `4` | **10,500+ randomized & boundary `proptest` JSONL vectors** verifying 100% bit-for-bit parity against `webmcp-spec-oracle --batch-jsonl`, plus SHA-256 sidecar co-evaluation and RFC 7493 I-JSON differential checks (`SOTA-01`, `SOTA-05`). |
| [`tests/a2a_stress_simulation_matrix.rs`](../../tests/a2a_stress_simulation_matrix.rs) | `2,950` | `1` | 32-scenario A2A purchase, negotiation, mid-chain failure, payment failure, security breach, and Sybil matrix using production `evaluate_system1_one_way_ratchet` (`RT-49`). |
| [`tests/mcp_protocol_e2e.rs`](../../tests/mcp_protocol_e2e.rs) | `2,104` | `4` | End-to-end stdio JSON-RPC 2.0 server verification across MCP `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25`, all 15 tools, 3 `SEP-2640` skills, loopback mock CDP rug-pull blocking, and signed A2A/AP2 checkouts (`RT-49`). |
| [`tests/negotiation_agent_stress_suite.rs`](../../tests/negotiation_agent_stress_suite.rs) | `1,979` | `8` | 800-session multithreaded throughput stress, 500-run Monte Carlo ZOPA parameter sweep, arithmetic boundary checks, OWASP ASI07 inbound firewall, and outbound DLP evasion probes. |
| [`tests/negotiation_reputation_integration.rs`](../../tests/negotiation_reputation_integration.rs) | `920` | `4` | Safe YAML governance -> multi-round Two-Brain negotiation -> split-key `CartMandate` -> AP2 settlement -> gate-verified KYA reputation, forged receipt rejection, & Simulation 4 E2E. |
| [`tests/a2a_commerce_integration.rs`](../../tests/a2a_commerce_integration.rs) | `871` | `6` | Full A2A v1.0 + `UCP-E-000006` + signed AP2 Mandate Triplet + `HitlApprovalTicket` + `x402` v2 + Simulation 1–3 verification (`RT-49`). |
| [`tests/webmcp_compliance_suite.rs`](../../tests/webmcp_compliance_suite.rs) | `773` | `5` | Chrome 149–162 Origin Trial `4163014905550602241` 1P/3P, declarative HITL forms, `30/30/500/150/1500` budgets, RFC 6455 SHA-1 CDP handshakes, and `evals.json` compliance (`RT-46`, `RT-49`). |

### 3.4 Antigravity Cross-Project Plugin Bundle (`plugin/*`)

| Plugin Asset | Role in `v0.4.0` |
| :--- | :--- |
| [`plugin/plugin.json`](../../plugin/plugin.json) | Antigravity plugin manifest (`"version": "0.4.0"`, metadata, logo, and 3 starter prompts). |
| [`plugin/mcp_config.json`](../../plugin/mcp_config.json) | Stdio MCP server configuration invoking `${PLUGIN_ROOT}/scripts/webmcp-gate-launcher.mjs mcp` with fail-closed loopback defaults. |
| [`plugin/bin/webmcp-gate-manifest.json`](../../plugin/bin/webmcp-gate-manifest.json) *(new)* | Cross-platform release binary integrity manifest (`webmcp-gate.binary-manifest.v1`, per-OS/arch `sha256` & `sizeBytes`, plus Ed25519 signature verification fields). |
| [`plugin/scripts/webmcp-gate-launcher.mjs`](../../plugin/scripts/webmcp-gate-launcher.mjs) | Zero-dependency `O_NOFOLLOW` descriptor-pinned Ed25519 + SHA-256 pre-exec verification gate & `1 MiB`-bounded `0.4.0-fallback` doctor server (`RT-15`, `RT-35`, `RT-47`). |
| [`plugin/rules/AGENTS.md`](../../plugin/rules/AGENTS.md) | Always-on workspace safety invariants for `v0.4.0` WebMCP discovery, pinned-only invocation, sealed negotiation profiles, and gate-verified A2A/AP2/KYA flows. |
| [`plugin/skills/webmcp-gate/SKILL.md`](../../plugin/skills/webmcp-gate/SKILL.md) | `v0.4.0` operational playbook aligned with hardened 15-tool schemas and the 252-theorem Verified Security Kernel. |
| [`plugin/agents/webmcp-negotiator.md`](../../plugin/agents/webmcp-negotiator.md) & [`plugin/agents/webmcp-sales-auditor.md`](../../plugin/agents/webmcp-sales-auditor.md) | Specialized Two-Brain System-1 commercial negotiator and independent zero-trust compliance/receipt auditor subagents (`v0.4.0`). |
| [`plugin/README.md`](../../plugin/README.md) & [`plugin/assets/logo.svg`](../../plugin/assets/logo.svg) | Step-by-step descriptor-pinned binary staging, installation, and troubleshooting guide + vector plugin icon. |

---

## 4. Formal Architecture Decision Records (`ADR-16` through `ADR-22`)

*(Continues the canonical numbering from `ADR-01`–`ADR-10` in [`docs/architecture/ARCHITECTURE_v2.0.md`](./ARCHITECTURE_v2.0.md) and `ADR-11`–`ADR-15` in [`docs/architecture/ARCHITECTURE_v3.0.md`](./ARCHITECTURE_v3.0.md).)*

---

### ADR-16: Two-Stage Verified Security Kernel, Compile-Time Capability Witnesses & Differential Lean 4 Co-Signer (`SOTA-01`, `RT-28`, `RT-48`)

- **Context & Why This Exists:**
  In `v0.3.0`, `proofs/ArbiterInvariants.lean` proved 41 mathematical properties over standalone `Nat` functions, while production handlers in `src/main.rs`, `src/a2a.rs`, `src/cdp.rs`, and `src/reputation.rs` remained free to mutate state or return `"completed"` without calling the proved predicates (`RT-01`, `RT-05`, `RT-08`), and subtle formula divergences (`post-discount` vs. `gross-list` DoA in `RT-28`) opened live HITL-bypass vulnerabilities.
- **Decision:**
  1. **Pure Functional Kernel & Unforgeable Capability Witnesses (`src/verified_kernel.rs`):** Isolate all authorization, arithmetic, safety-tier, DoA, bilateral-deal, and reputation-scoring predicates inside `src/verified_kernel.rs`. Mint seven unforgeable capability tokens in `verified_kernel::capabilities` — `AdmittedToolInvocation`, `SanitizedOutputEnvelope`, `AdmittedA2aCompletion`, `AdmittedAp2Settlement`, `ValidatedNegotiationMove`, `CompiledBilateralDeal`, and `VerifiedReputationMutation` — each containing a private `pub(super) _seal: ()` field constructible **exclusively** by kernel decision functions.
  2. **252-Theorem Zero-`sorry` Lean 4 Kernel (`proofs/WebMcpKernel/*.lean` + `proofs/ArbiterInvariants.lean`):** Mechanize **252 theorems** on `leanprover/lean4:v4.20.0` using pure `Init` stdlib (`0` Mathlib dependencies, `0` custom axioms, enforced in CI by `scripts/verify_zero_axioms.py` `#print axioms` inspection across all 252 theorems).
  3. **10,500-Vector Differential Oracle & Optional Live Co-Signer (`src/lean_cosigner.rs`, `tests/lean_differential_oracle.rs`):** Compile the computable Lean 4 kernel directly into `webmcp-spec-oracle` (`--batch-jsonl`). Cross-check 10,500+ randomized and boundary `proptest` JSONL requests against Rust in CI (`WEBMCP_REQUIRE_LEAN_ORACLE=1`), and expose `LeanSpecSidecar` (`WEBMCP_GATE_LEAN_COSIGNER_MODE = off | shadow_log | enforce_high_value`) so high-value settlements (`>= $10,000.00` default) are co-signed live by the descriptor-pinned Lean 4 binary.
  4. **8 Bit-Precise Kani CBMC Harnesses (`#[cfg(kani)]` in `src/verified_kernel.rs`):** Pair Lean's inductive proofs with exhaustive SAT/SMT bit-vector model checking over concrete Rust `u8`/`u16`/`u32`/`u64`/`u128` widths.
- **Trade-Offs & Rejected Alternatives:**
  - *Keep passive specification-only Lean files without executable differential testing:* Rejected because `RT-28` demonstrated that human-transcribed specs silently drift from production Rust without automated differential oracle enforcement.
  - *Import Mathlib into `proofs/`:* Rejected because Mathlib adds multi-gigabyte cache downloads and expands the proof-dependency TCB, whereas pure `Init` compiles all 252 theorems and `webmcp-spec-oracle` cleanly in seconds.
  - *Require live Lean subprocess IPC on every sub-cent read-only call:* Rejected for latency overhead; compile-time capability witnesses + 10,500-vector CI DRT enforce zero-overhead parity on every call, while `EnforceHighValue` adds independent dual-implementation execution for high-value settlements.
- **Security Rationale:** Makes unmediated side effects a Rust compile error, eliminates proof-to-code semantic drift via continuous differential testing, and shrinks the formal verification TCB to the core Lean 4.20 kernel.

---

### ADR-17: Breaking `v0.4.0` MCP Schema Hardening, Epoch-Bound Isolated-World WebMCP & Server-Sealed Negotiation Custody (`RT-03`, `RT-08`, `RT-12`–`RT-14`, `SOTA-06`)

- **Context & Why This Exists:**
  In `v0.3.0`, three MCP/CDP surfaces trusted caller- or page-supplied control state: (1) `webmcp_invoke_readonly_tool` accepted an optional raw `"tool"` JSON object that bypassed `PinnedToolRegistry` and trusted caller-forged `frameId`, `toolId`, and `untrustedContentHint: false` (`RT-08`); (2) in-page DOM inspection ran in the main page JS world where `Element.prototype.getAttribute` tampering and SPA navigations could spoof declarative `<form>` provenance or stale schemas (`RT-12`, `RT-13`, `SOTA-06`); and (3) `webmcp_negotiate_brief` / `webmcp_negotiate_validate_move` accepted `buyer_max_total_minor`, `seller_min_unit_price_minor`, `unit_cost_basis_minor`, `governance_yaml`, and `current_round` directly from the System-1 LLM caller while recreating stateless `NegotiationSession`s per call (`RT-03`).
- **Decision:**
  1. **Breaking Removal of Legacy `"tool"` Parameter (`RT-08`, `SOTA-06`):** `webmcp_invoke_readonly_tool` removes unpinned `"tool"` and enforces pinned invocation (`caller_id`, `origin`, `tool_name`, `expected_schema_jcs_blake3`, `capability_token`, `input` with `"additionalProperties": false`). Every invocation verifies the session `PinnedToolRegistry` + `nav_epoch`-bound `WebMcpCapabilityToken`, reconnects to the exact-origin tab (`RT-14`, zero cross-tab fallback), re-discovers the live tool via authoritative `Page.getFrameTree`, recomputes the full 8-field `schema_jcs_blake3` (including `annotations.autosubmit` and `sourceKind`), verifies parity before minting `AdmittedToolInvocation`, and forces `untrustedContentHint: true` 128-bit CSPRNG nonce output spotlighting.
  2. **Epoch-Bound `WebMcpCapabilityToken` & Isolated-World CDP (`SOTA-06`, `RT-12`, `RT-13`):** `PinnedToolRegistry` maintains a `Zeroizing<[u8; 32]>` per-session keyed-BLAKE3 MAC key and per-origin monotonic `nav_epoch` counters (`WebMcpCapabilityToken` invalidates pre-navigation pins on SPA/frame navigation). DOM/form inspection runs inside `Page.createIsolatedWorld` (`"webmcp_gate_isolated_v1"`) hardened with `PRIMORDIAL_FREEZE_BOOTSTRAP_JS` via `Page.addScriptToEvaluateOnNewDocument`, and `DeclarativeForm` provenance requires browser-attested `DOM.describeNode` verification (`Imperative` tools unconditionally evaluate `is_human_staged_form_without_autosubmit == false`).
  3. **Breaking Server-Sealed `SealedNegotiationProfile` (`policy_profile_id`) & Stateful `NegotiationSession` (`RT-03`, `RT-07`):** Purge all 10 override keys (`buyer_max_total_minor`, `seller_min_unit_price_minor`, `unit_cost_basis_minor`, `confidential_markers`, `governance_yaml`, `min_utility_bps`, `current_round`, `max_rounds`, `list_unit_price_minor`, `counterparty_offer`) from `webmcp_negotiate_*` schemas and reject them fail-closed in handlers. Callers pass only `(negotiation_id, policy_profile_id, ...)` referencing operator-sealed server profiles (`WEBMCP_GATE_NEGOTIATION_PROFILES_FILE` / `_JSON` or built-in `default-{buyer,seller}-usd`), persisted across rounds in `BoundedLruMap<String, NegotiationSession>` (`1,024` sessions, `24h` TTL).
- **Trade-Offs & Rejected Alternatives:**
  - *Deprecate `"tool"` and inline `governance_yaml` with a warning flag instead of removing them:* Rejected because any surviving unpinned or caller-overridable path allows a prompt-injected System-1 agent to opt out of `CVE-2025-54136` rug-pull pinning or rewrite its own spending ceiling (`max_autonomous_discount_bps: 10000`).
  - *Inspect `<form toolname>` attributes in the webpage's main V8 context:* Rejected because hostile storefronts override `Element.prototype`, `Array.prototype`, and `JSON.stringify` to forge human-staged form attestations.
- **Security Rationale:** Restores a genuine hardware/process trust boundary between untrusted webpage JS, the untrusted System-1 LLM strategist, and the System-2 deterministic Rust arbiter, backed by Lean 4 `rug_pull_non_bypass` and `imperative_autosubmit_no_tier_downgrade`.

---

### ADR-18: Parse-First RFC 7493 Strict I-JSON Firewall, UTS #39 + NFKC Skeleton Guard, 128-Bit CSPRNG Spotlighting & CaMeL Provenance (`RT-09`, `RT-11`, `RT-22`, `RT-32`, `RT-48`, `SOTA-02`–`SOTA-05`)

- **Context & Why This Exists:**
  Raw-byte pre-parse sanitizers lose against structured wire encodings: JSON `\u005f` / `\/` / `\uDB40\uDC61` escapes resurrected secrets and Plane-14 tags *after* scrubbing (`RT-09`); duplicate JSON keys (`{"role":"buyer","role":"seller"}`) and integers outside `±(2^53 - 1)` caused cross-runtime JCS hash splits between Chrome V8 and Rust (`RT-48`); Cyrillic/fullwidth homoglyphs and HTML comments (`ignore<!--x-->previous`) evaded ASI07/DLP scanners (`RT-22`, `RT-27`); static `</untrusted_webmcp_output>` closing tags were predictable; and compromised System-1 agents could mutate quoted `(sku, unit_price_minor)` arguments between discovery and checkout.
- **Decision:**
  1. **Streaming `StrictIJsonVisitor` & Parse-First AST Sanitization (`src/jcs.rs`, `src/sanitizer.rs`, `SOTA-05`, `RT-09`, `RT-48`):** Enforce an upfront raw byte gate (`8 KiB..=256 KiB`), stream JSON through `StrictIJsonVisitor` (`MAX_JCS_DEPTH = 32`, rejecting duplicate object keys at every depth, NUL object keys, trailing tokens, and enforcing RFC 7493 `±9_007_199_254_740_991` safe integers on cross-runtime surfaces), walk every decoded key and string scalar in place (strip invisible/Bidi/control -> memoized `<= 3N` linear secret scrub -> CommonMark reference/angle/entity EchoLeak neutralization + **Zero-HTML** `<` -> `&lt;`, `>` -> `&gt;`), and re-serialize cleanly. Route all webpage/CDP exception channels through `sanitize_untrusted_error_channel` (`2,048`-byte cap + `+256B` boundary lookahead scrub, `RT-11`).
  2. **ASCII-Preserving UTS #39 `skeleton()` + UAX #15 NFKC Guard (`src/unicode_guard.rs`, `SOTA-03`):** `canonicalize_for_security_scan` rejects C0/C1 controls (`\0` token-splitting), strips all `Default_Ignorable_Code_Point`s/Plane-14 tags/Variation Selectors/Bidi overrides, runs UAX #15 `nfkc()` (`"８５００"` -> `"8500"`), folds `<!--...-->` and HTML entities to single spaces (`' '`, never `""`, `RT-22`), and folds non-ASCII confusables via UTS #39 `skeleton()` while preserving exact ASCII digits/letters so `"8500"` is never corrupted into `"85oo"`.
  3. **128-Bit CSPRNG Spotlighting, Datamarking & Adaptive Base64 Escalation (`SpotlightingNonce`, `SOTA-02`):** Mint 128-bit OS CSPRNG nonces (`<untrusted_webmcp_data_{nonce_32hex}>` and `<untrusted_webmcp_error_{nonce_32hex}>`), support token-interleaved `SpotlightingMode::Datamarked { marker }`, and auto-escalate gray-zone heuristic payloads (`3_500..7_000` bps) to `encoding="base64"` (`AdaptiveBase64Nonce`), minting `capabilities::SanitizedOutputEnvelope`.
  4. **CaMeL Data-Flow Provenance Handles (`ProvenanceRecord`, `SOTA-04`):** Pin `(quote_id, sku, unit_price_minor, currency, state_version, origin)` into a JCS-BLAKE3 `ProvenanceRecord` checked prior to consequential AP2 checkout admission (`Ap2CheckoutSecurityContext::expected_quote_provenance`).
- **Trade-Offs & Rejected Alternatives:**
  - *Regex-patching JSON escape sequences on raw text instead of parsing to AST first:* Rejected because nested escaping, surrogate pairs, and key/value boundary ambiguities make raw-string JSON regexes provably incomplete (LangSec anti-pattern).
  - *Applying raw UTS #39 `skeleton()` unconditionally to ASCII characters:* Rejected because UTS #39 maps ASCII `'0' -> 'O'` and `'m' -> "rn"`, breaking numeric DLP price matching (`8500`) and English phrase detection (`system prompt`). Our hybrid NFKC -> ASCII-preserving non-ASCII UTS #39 fold + dual `uts39_skeleton` projection achieves both zero false negatives on homoglyphs and 100% precision on ASCII numbers.
- **Security Rationale:** Mechanized across 54 theorems in `SanitizerOrdering.lean` (`decode_before_scrub_no_secret_or_unicode_resurrection`, `nonce_spotlighting_unforgeable_balance`, `error_channel_complete_mediation`), closing `CVE-2025-32711` EchoLeak, JSON-escape secret exfiltration, and homoglyph prompt-injection vectors.

---

### ADR-19: Sovereign Identity Custody, 18-Variant JOSE `typ` Separation, Principal-Bound AP2/DPoP & FIDO AP2 v0.2 `SD-JWT-VC` / WebAuthn (`RT-01`–`RT-04`, `RT-16`–`RT-21`, `RT-30`, `RT-44`, `RT-45`, `SOTA-09`, `SOTA-10`)

- **Context & Why This Exists:**
  In `v0.3.0`, live MCP signing derived keys from a public source constant (`MCP_NEGOTIATOR_SEED`, `RT-03`); detached JWS verification accepted cross-artifact token replay (such as simulation receipts replayed as production audit receipts, `RT-30`, `RT-45`); flat `trusted_buyer_keys` maps permitted Tenant B's key to sign mandates claiming Tenant A's `buyer_company_id` (`RT-02`); `compile_accepted_proposal_to_cart_mandate` required both Buyer and Merchant private keys in one process and permitted unlimited `CartMandate` re-minting (`RT-04`); and sharing a raw `IntentMandate` exposed the Buyer's confidential `max_amount_minor` ceiling to the Seller.
- **Decision:**
  1. **`Zeroizing` `IdentityCustodyProvider` & Hardened KDF (`src/attestation.rs`, `RT-03`, `RT-44`):** Delete `MCP_NEGOTIATOR_SEED`. Load operator keys strictly via `WEBMCP_GATE_KEY_FILE` or `WEBMCP_GATE_KEY_HEX` (or mint per-boot `getrandom` CSPRNG identities), wrap all seed arrays and length-prefixed BLAKE3 KDF material in `zeroize::Zeroizing`, and reject `< 32`-byte master seeds, all-zero seeds, and small-order weak Ed25519 keys.
  2. **Exhaustive 18-Variant RFC 8725 `JwsArtifactTyp` Registry (`RT-30`, `RT-45`):** Enforce exact `expected_typ: JwsArtifactTyp` verification across all 18 signed artifact classes (`ap2-intent-mandate+jws`, `ap2-cart-merchant+jws`, `ap2-cart-buyer+jws`, `ap2-payment-mandate+jws`, `ap2-hitl-ticket+jws`, `a2a-doa-hitl-ticket+jws`, `x402-payment+jws`, `x402-receipt+jws`, `a2a-negotiation-proposal+jws`, `a2a-agent-card+jws`, `dpop+jwt`, `erc8004-reputation+jws`, `erc8004-epoch-transfer+jws`, `webmcp-security-slash+jws`, `webmcp-audit-receipt+jws`, `webmcp-worm-checkpoint+jws`, `mcp-skill-manifest+jws`, and sandbox-only `webmcp-simulation-receipt+jws`).
  3. **Principal-to-Key Binding & Split-Key Bilateral Compilation (`RT-02`, `RT-04`):** Replace flat key maps with `BuyerKeyRecord` (`(buyer_company_id, allowed_agent_ids)`), `MerchantKeyRecord` (`(merchant_id, allowed_origins)`), and `HitlSurfaceKeyRecord`; commit `merchant_kid`, `buyer_kid`, `negotiation_id`, `accepted_proposal_hash_sha256`, and `NegotiatedCommercialTerms` inside `UnsignedCartClaims`; enforce `intent.signer_kid == cart.buyer_kid == payment.signer_kid`; and split deal compilation into `VerifiedBilateralDeal::verify` (`CompiledBilateralDeal` witness) -> Merchant `compile_merchant_cart_draft` (`SpentDealLedger`) -> Buyer `buyer_countersign_cart_draft`.
  4. **Detached `AgentCardSignature`, RFC 9449 DPoP & FIDO AP2 v0.2 `SD-JWT-VC` + WebAuthn `UV=1` (`SOTA-09`, `SOTA-10`):** Sign discovery `AgentCard`s (`a2a-agent-card+jws`); authenticate A2A RPC callers with sender-constrained RFC 9449 `dpop+jwt` proofs bound to RFC 7638 Ed25519 JWK thumbprints (`cnf.jkt`) and `A2aExecutionContext`; allow Buyers to conceal `max_amount_minor` from Sellers during cart-lock via salted SHA-256 `SdJwtDisclosure` (`mandate.intent.sd.v0.2`) revealed solely at the settlement gate; and verify hardware passkey human presence/verification (`UP=1, UV=1`) via `WebAuthnHitlAssertion`.
- **Trade-Offs & Rejected Alternatives:**
  - *Keep single-step `compile_accepted_proposal_to_cart_mandate(&merchant_sk, &buyer_sk)` for convenience:* Rejected because co-locating opposing counterparties' private signing keys violates zero-trust principal separation in every real distributed deployment.
  - *Plain bearer tokens without DPoP on A2A JSON-RPC:* Rejected because stolen or replayed bearer strings allow cross-agent task hijacking (`tasks/get`, `tasks/cancel`, `message/send` resume, `RT-16`).
- **Security Rationale:** Enforces cryptographic least privilege and domain separation across every protocol hop, mechanized in `MandateAndA2aGate.lean` (`a2a_completed_requires_verified_auth_and_ap2`, `principal_to_key_non_impersonation`, `explicit_jws_typ_domain_separation`).

---

### ADR-20: Behavioral Differential Privacy, Zero-Oracle BATNA Non-Interference, True GAAP Margin & Monotonic Gross-List DoA (`RT-23`–`RT-28`, `RT-41`, `SOTA-08`)

- **Context & Why This Exists:**
  Recent agentic bargaining research (*Behavioral Privacy Leakage in Agentic Negotiation*, `arXiv:2607.06815`) and red-team findings `RT-23`–`RT-28` showed that even when raw BATNA numbers are omitted from LLM prompts, adaptive counterparties extract private reservation prices in `~14` probes by binary-searching verbose rejection errors (echoing `round_cap_bps` or exact floor violations), exploiting Buyer round-1 BATNA clamping, or curve-fitting smooth deterministic concession steps. Simultaneously, `v0.3.0` computed cost-plus markup (`cost * (1 + m)`) instead of GAAP gross margin (`(price - cost) / price >= m`, `RT-23`) and classified DoA deal ceilings on post-discount net totals (`RT-28`).
- **Decision:**
  1. **Zero-Oracle Rejections, 3-Retry Lockout & Redacted Debug (`RT-26`):** Collapse all BATNA, GAAP margin, utility, volume-tier, Give-Get, tax-corridor, and round-cap violations into the single uniform opaque token `OUTSIDE_ADMISSIBLE_ENVELOPE_REASON` (`"OutsideAdmissibleEnvelope"`, leaking `0` bits of which bound tripped); enforce `MAX_ADVISOR_RETRIES_PER_ROUND = 3` in `&mut NegotiationSession` (locking the session into `SessionLifecycle::WalkedAway` on a 4th probe); redact `fmt::Debug` (and omit `Serialize`) on `BatnaEnvelope`, `GrossMarginFloor`, and `GovernanceEvaluation`; and anchor Buyer opening offers from public list targets (`u128_anchor_70_pct`) rather than `buyer_max_total_minor`.
  2. **Behavioral-DP `25 bps` Tick Quantization & Keyed-BLAKE3 Jitter (`SOTA-08`):** Quantize deterministic counter-offer concessions onto coarse `CONCESSION_TICK_QUANTIZATION_BPS = 25` (`0.25%`) plateaus and subtract deterministic keyed-BLAKE3 step jitter (`0..=75 bps`, `MAX_CONCESSION_STEP_JITTER_BPS`) strictly in the conservative direction (never relaxing BATNA, GAAP margin, or round caps).
  3. **True `u128` GAAP Gross Margin & Monotonic 4-Tier Gross-List DoA (`RT-23`, `RT-28`, `RT-41`):** Compute exact ceiling `ceil((cost * 10_000) / (10_000 - min_margin_bps))` in checked `u128` (requiring `net_unit_price_minor >= 1` when `cost == 0 && min_margin_bps > 0`); classify DoA across `Autonomous < SalesManager < Director < CfoOrVpFinance < RejectedExceedsCap` on **gross list deal value** (`list_unit * qty + tax`) within bounded `[min_tax_rate_bps, max_tax_rate_bps]` corridors; detect repeating-parameter oscillation deadlocks (`NegotiationDeadlock`); and resume `EscalateToHitl` moves exclusively via signed `DoaHitlApprovalTicket` (`a2a-doa-hitl-ticket+jws`).
- **Trade-Offs & Rejected Alternatives:**
  - *Unbounded Gaussian/Laplace floating-point DP noise on prices:* Rejected because floating-point noise breaks cross-platform determinism and risks tail-sampling a price that violates hard BATNA or GAAP gross-margin floors. Bounded conservative integer tick-jitter preserves 100% deterministic reproducibility and hard financial safety while destroying trajectory-fit invertibility.
  - *Evaluating DoA on net post-discount payable amount:* Rejected because discounting a `$550` deal by `10%` to `$495` must **increase** or maintain executive scrutiny, never downgrade a `$500`-capped `SalesManager` review to `Autonomous`.
- **Security Rationale:** Mechanized in `NegotiationNonInterference.lean` (`gaap_gross_margin_sound_and_minimal`, `gross_deal_doa_full_4tier_monotone`, `concession_decay_1indexed_matches_rust`, and Goguen-Meseguer `batna_zero_oracle_non_interference`) and verified across all `(u16, u64)` bit-vectors by Kani CBMC.

---

### ADR-21: Anduin/TraceRank Dinic Max-Flow Sybil Trust Cap, Debt-Preserving Epoch Transfers, `2 <= k <= 6` Flow Wash Detection & RFC 9162 Merkle-WORM Audit Trees (`RT-05`, `RT-06`, `RT-29`, `RT-31`, `RT-40`, `SOTA-11`, `SOTA-12`)

- **Context & Why This Exists:**
  Pairwise decay (`100/50/25/10/0%`) and 3-node cycle checks alone cannot stop a zero-capital botnet from spinning up `50` unverified `did:web` identities, trading `$0.01` around a 4-hop or 6-hop ring (or splitting parallel micro-txs), building `100/100` "Reputation Armor" to absorb penalties, weaponizing counterparty `SecurityViolationRugPull` tags against honest rivals, or laundering disputes via ERC-8004 owner transfers (`RT-05`, `RT-06`, `RT-29`). Furthermore, linear hash chains without genesis/checkpoint anchors allow prefix-truncation attacks (`RT-31`) and require $O(N)$ full-chain scans for inclusion verification.
- **Decision:**
  1. **Rule #1 Gate-Signed `WebMcpAuditReceipt` & Gate-Only Slash Dominance (`RT-05`, `RT-06`, `RT-29`):** `ReputationLedger` verifies every `SalesSettlementReceipt.audit_receipt` against `trusted_gate_verifying_keys` (`JwsArtifactTyp::WebMcpAuditReceipt`, rejecting `WebMcpSimulationReceipt` and recomputing the 14-field canonical AP2 JCS payload digest), requires registered cross-company KYA attestors over strict `PrincipalId` / `CompanyId` quotients, bans `SecurityViolation*` tags on counterparty attestations (reserving quarantine exclusively for gate-signed `SignedSecuritySlash` with `webmcp-security-slash+jws`), clamps `(base_prior + positive).min(100)` *before* subtracting penalties, and enforces unconditional `score = 0, quarantined = true` on any gate security slash.
  2. **Dual-Signed Debt-Preserving `Unverified` Epoch Transfers (`RT-29`):** `OwnerEpochTransferProof` (`erc8004-epoch-transfer+jws`, signed by both `old_vk` and `new_vk`) blocks quarantined/revoked transfers, resets `kya_tier` to `KyaVerificationTier::Unverified` (prior `35`), isolates legacy positive boosts, and preserves all negative ratings, `DisputeLost`/`SlaBreach` debt, and wash-trading flags across epochs.
  3. **Directed 2-Core `2 <= k <= 6` Micro-USD Flow Wash Detector & Dinic Max-Flow Min-Cut Sybil Cap (`SOTA-12`, `RT-29`, `RT-35`, `RT-40`):** Enforce a `$10.00` (`10_000_000` micro-USD) settlement floor for trust gain; aggregate parallel `(A -> B)` USD/USDC edges over rolling `30d` windows; peel `in_degree == 0 || out_degree == 0` vertices in $O(V + E)$ into the directed 2-core before bounded DFS flags simple cycles `2 <= k <= 6` conserving flow within `25%` (zeroing autonomous discounts when flagged, `RT-40`); and bound positive reputation gain above `base_prior_score()` via deterministic `BTreeMap` **Dinic Max-Flow Min-Cut** (`compute_max_flow_trust_cap`) rooted at `VerifiedEnterpriseKyb` / `NetworkTokenizedTap` source anchors (`MAX_COMPANY_PAIR_FLOW_MICRO_USD = 25` pts/company pair).
  4. **Anchored WORM Chains & RFC 9162 `CheckpointedMerkleWormLog` (`RT-31`, `SOTA-11`):** Bind monotonic `seq` and `issued_at_unix` into `SignedAuditReceipt`, enforce `WormChainAnchor::{Genesis, Checkpoint}` in `verify_worm_receipt_chain_anchored`, and accumulate receipts into an RFC 9162 domain-separated (`0x00` leaf / `0x01` internal node) BLAKE3 Merkle transparency tree emitting Ed25519-signed `WormLogCheckpoint`s (`webmcp-worm-checkpoint+jws`) with $O(\log N)$ inclusion and prefix-consistency proofs.
- **Trade-Offs & Rejected Alternatives:**
  - *Floating-point PageRank / EigenTrust over the attestation graph:* Rejected because IEEE-754 iterative convergence drifts across CPU architectures and still leaks positive mass into large unanchored Sybil components unless hard min-cut capacity bounds are enforced.
  - *Unbounded graph cycle enumeration:* Rejected for exponential DoS on dense graphs; directed 2-core peeling + `k <= 6` depth cap + deterministic branch/step budgets guarantee bounded sub-millisecond evaluation (`RT-35`).
- **Security Rationale:** Mathematically zeroes zero-capital Sybil clusters (`dinic_zero_anchor_flow_implies_zero_positive_gain` in `SybilAndSlashing.lean`) while providing Certificate-Transparency-grade $O(\log N)$ non-equivocation auditability.

---

### ADR-22: Universal 15-Tool Caller Choke-Point, `O_NOFOLLOW` Descriptor-Pinned Ed25519+SHA-256 Launcher, `elicitation/create` HITL Bridge & Signed Skill Provenance (`RT-15`, `RT-34`, `RT-35`, `RT-47`, `SOTA-07`)

- **Context & Why This Exists:**
  In `v0.3.0`, `validate_caller` ran on only a subset of MCP tools and accepted Unicode/separator aliases (`RT-34`); `WEBMCP_GATE_FORBIDDEN_CALLERS` ignored non-UTF-8 `OsString` corruption; the Node plugin launcher probed ambient writable directories (`PATH`, Windows CWD, `WEBMCP_GATE_BIN`, `../target/release`) and executed `spawnSync(candidate, ["--help"])` *before* verifying binary integrity (`RT-15`); and server-delivered `SEP-2640` skills lacked detached cryptographic provenance or a native MCP `2025-11-25` host-UI HITL bridge.
- **Decision:**
  1. **Universal 15-Tool Caller Gate & Host-Attested Principal (`src/main.rs`, `RT-34`, `SOTA-07`):** Inspect `std::env::var_os` for `WEBMCP_GATE_FORBIDDEN_CALLERS` and `WEBMCP_GATE_AUTHENTICATED_CALLER` (failing closed on invalid UTF-8 or non-canonical tokens). Enforce `CanonicalCallerId` validation at the single top choke-point of `dispatch_mcp_tool` across **all 15 MCP tools** (plus `prompts/get`): when `WEBMCP_GATE_AUTHENTICATED_CALLER` is set by the MCP host, any mismatched caller argument is rejected as an impersonation attempt; when `forbidden_callers` is non-empty, every tool requires an explicit non-forbidden `caller_id`.
  2. **`O_NOFOLLOW` Descriptor-Pinned Ed25519 + SHA-256 Plugin Launcher (`plugin/scripts/webmcp-gate-launcher.mjs`, `RT-15`, `RT-35`, `RT-47`):** Retire legacy `WEBMCP_GATE_BIN`, bare `PATH`/CWD resolution, `..` traversal, and all pre-verification `--help` execution. Resolve strictly to `${PLUGIN_ROOT}/bin/webmcp-gate[.exe]` (or an absolute `WEBMCP_GATE_PINNED_BINARY_PATH` paired with mandatory 64-hex `WEBMCP_GATE_EXPECTED_SHA256`), walk ancestor-to-leaf via `fs.lstatSync` rejecting symlinks and POSIX group/world-writable (`0o022`) modes, verify `plugin/bin/webmcp-gate-manifest.json` (including native `node:crypto` Ed25519 signature verification when populated or required via `WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE=1`), open the binary once with `O_RDONLY | O_NOFOLLOW`, check `fstat` `dev`/`ino`/`size` parity, stream SHA-256 directly from the pinned `fd` via `crypto.timingSafeEqual`, and execute `/proc/${process.pid}/fd/${fd}` on Linux or hold `fd` locked open across `spawn` with `NoDefaultCurrentDirectoryInExePath="1"` on Windows/macOS (falling back to a `1 MiB`-line-bounded `0.4.0-fallback` doctor server only when `${PLUGIN_ROOT}/bin/` is genuinely `ENOENT`).
  3. **MCP `2025-11-25` `elicitation/create` HITL Bridge & Signed Skill Manifests (`src/lib.rs`, `src/skills.rs`, `SOTA-07`):** Provide `build_mcp_elicitation_create_hitl_request` binding `(canonical_origin, tool_name, action_digest_blake3, nav_epoch)` into a strict JSON Schema host confirmation dialog, and `SignedSkillManifestProvenance` (`JwsArtifactTyp::McpSkillManifest`, `"mcp-skill-manifest+jws"`) binding `(skill_name, uri, sha256_digest, size_bytes, version, allowed_tools)` with runtime `check_skill_allowed_tool` least-privilege enforcement.
- **Trade-Offs & Rejected Alternatives:**
  - *Keep `PATH` / `~/.cargo/bin` auto-discovery in the plugin launcher for zero-copy dev convenience:* Rejected because silent fallback to unpinned writable directories on `PATH` or Windows CWD defeats binary integrity on untrusted repository checkouts (`RT-15`). Explicit staging into `${PLUGIN_ROOT}/bin/` with `webmcp-gate-manifest.json` (or explicit `WEBMCP_GATE_PINNED_BINARY_PATH` + `WEBMCP_GATE_EXPECTED_SHA256`) makes binary provenance deterministic and tamper-evident.
- **Security Rationale:** Closes host-level TOCTOU/symlink/CWD binary-planting chains (`Chain 5`), prevents East-West caller spoofing across every MCP tool, and binds `SEP-2640` skills to verifiable Ed25519 tool-capability ceilings.

---

## 5. Breaking `v0.4.0` Migration & Environment Reference

### 5.1 Breaking Wire & API Changes (`v0.3.0` -> `v0.4.0`)

| Surface | `v0.3.0` Behavior (Retired) | `v0.4.0` Hardened Contract |
| :--- | :--- | :--- |
| `webmcp_invoke_readonly_tool` | Accepted optional unpinned `"tool"` JSON object (`RT-08`). | `"tool"` removed; requires pinned `(caller_id, origin, tool_name, expected_schema_jcs_blake3, capability_token, input)` verified against `PinnedToolRegistry` (`nav_epoch`) + live 8-field CDP re-verification. |
| `webmcp_negotiate_brief` & `webmcp_negotiate_validate_move` | Accepted caller-supplied BATNA, cost basis, `governance_yaml`, and `current_round`; stateless per call (`RT-03`). | Purges all 10 override keys; requires server-sealed `policy_profile_id` + `negotiation_id` backed by stateful `NegotiationSession` and `IdentityCustodyProvider`. |
| `webmcp_reputation_evaluate` | Synthesized/self-signed receipts from untrusted caller JSON (`RT-03`, `RT-05`). | Purges inline override keys; evaluates persistent gate-key-bound `ReputationLedger` and accepts only cryptographically verified `{ settlement_receipt, attestation }` bundles. |
| `webmcp_a2a_rpc` (`handle_a2a_jsonrpc`) | Accepted `"hitlApproved": true` and non-null auth strings (`RT-01`). | Routes through `handle_a2a_jsonrpc_with_context` requiring verified RFC 9449 DPoP / `x402` auth and `AdmittedAp2Settlement` + `AdmittedA2aCompletion` kernel witnesses. |
| Bilateral `CartMandate` Compilation | Single-function dual-private-key `compile_accepted_proposal_to_cart_mandate` (`RT-04`). | Split-key `VerifiedBilateralDeal::verify` -> Merchant `compile_merchant_cart_draft` (`SpentDealLedger`) -> Buyer `buyer_countersign_cart_draft`. |
| Plugin Node Launcher | Searched `WEBMCP_GATE_BIN`, `~/.cargo/bin`, `PATH`, CWD; ran pre-check `--help` (`RT-15`). | `WEBMCP_GATE_BIN` retired; pins `${PLUGIN_ROOT}/bin/webmcp-gate[.exe]` verified via `O_NOFOLLOW` + `webmcp-gate-manifest.json` (or `WEBMCP_GATE_PINNED_BINARY_PATH` + `WEBMCP_GATE_EXPECTED_SHA256`). |

### 5.2 Complete `v0.4.0` Environment Variable Matrix

| Environment Variable | Default | Security Role |
| :--- | :--- | :--- |
| `WEBMCP_GATE_CDP_URL` | `ws://127.0.0.1:9222/devtools/browser` | Loopback-only CDP endpoint (`127.0.0.1` / `[::1]`, strict `/devtools/` path grammar, blocks ports `3000, 5432, 7474, 7687, 8080`). |
| `WEBMCP_GATE_ALLOWED_DOMAINS` | *(empty — fail-closed)* | Comma-separated RFC 6454 `https://` hostnames (or explicit `host:port`) permitted for WebMCP discovery and invocation. |
| `WEBMCP_GATE_FORBIDDEN_CALLERS` | *(empty set)* | Comma-separated caller IDs denied fail-closed across all 15 MCP tools (`CanonicalCallerId`, rejects invalid UTF-8). |
| `WEBMCP_GATE_AUTHENTICATED_CALLER` | *(unset)* | Host-attested MCP caller principal enforced across all 15 MCP tools (`SOTA-07`; rejects caller spoofing). |
| `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING` | `false` | Permits local `http://127.0.0.1:<port>` / `http://[::1]:<port>` test harnesses only when `host:port` is explicitly allowlisted. |
| `WEBMCP_GATE_ENABLE_AP2_GATED_SALES` | `false` | Unlocks Phase 2 AP2 mandate-gated consequential execution alongside Phase 1 read-only discovery. |
| `WEBMCP_GATE_KEY_FILE` / `WEBMCP_GATE_KEY_HEX` | *(CSPRNG per boot)* | Operator-managed 32-byte Ed25519 master seed (`Zeroizing` custody in `IdentityCustodyProvider`, `RT-03`). |
| `WEBMCP_GATE_NEGOTIATION_PROFILES_FILE` / `_JSON` | *(built-in USD profiles)* | Server-sealed `SealedNegotiationProfile` definitions (`BATNA`, `CurrencySpec`, `allowed_skus`, Safe YAML governance, `RT-03`). |
| `WEBMCP_GATE_SALES_KEYS_JSON` | *(session defaults)* | Principal-bound `BuyerKeyRecord`, `MerchantKeyRecord`, and `HitlSurfaceKeyRecord` registries (`RT-02`). |
| `WEBMCP_GATE_KYA_BINDINGS_JSON` / `WEBMCP_GATE_TRUSTED_GATE_VKS` | *(gate signer vk)* | Pre-registered KYA `AgentPrincipalBinding` records and trusted gate Ed25519 verifying keys for `ReputationLedger` (`RT-05`). |
| `WEBMCP_GATE_LEAN_COSIGNER_MODE` / `WEBMCP_GATE_COSIGN_THRESHOLD_MINOR` / `WEBMCP_GATE_LEAN_ORACLE_BIN` / `WEBMCP_GATE_LEAN_ORACLE_SHA256` | `off` / `1000000` | Optional runtime Lean 4 sidecar mode (`off`, `shadow_log`, `enforce_high_value`), minor-unit threshold, and explicit oracle binary path + 64-hex SHA-256 pin (`SOTA-01`). |
| `WEBMCP_GATE_PINNED_BINARY_PATH` / `WEBMCP_GATE_EXPECTED_SHA256` | `${PLUGIN_ROOT}/bin/...` | Explicit absolute binary override paired with mandatory 64-hex SHA-256 digest for the descriptor-pinned Node launcher (`RT-15`). |
| `WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM` / `WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE` | *(manifest key / `0`)* | Ed25519 public key PEM and strict signature enforcement flag for `plugin/bin/webmcp-gate-manifest.json` (`RT-15`). |
