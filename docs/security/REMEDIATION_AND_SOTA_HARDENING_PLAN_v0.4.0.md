# SOTA Security Hardening, Lean 4 Interception & 49-Finding Remediation Plan — `webmcp-gate v0.4.0`

---

## 1. Document Control & Architectural North Star (`v0.3.0` -> `v0.4.0`)

| Field | Specification |
| :--- | :--- |
| **Plan Version** | `v0.4.0-arch.1` |
| **Target Crate & Release** | `webmcp-gate v0.4.0` (`edition = "2024"`, `rust-version = "1.100"`) |
| **Baseline Commits** | `f13595c` (`v0.3.0` standalone release) / `28cb6e8` (`docs/security/RED_TEAM_AUDIT_v0.3.0.md` baseline) |
| **Audit Closure Target** | **49 / 49 canonical findings** (`RT-01`–`RT-09` P0, `RT-10`–`RT-32` P1, `RT-33`–`RT-44` P2, `RT-45`–`RT-49` P3) |
| **SOTA Upgrade Scope** | **12 net-new 2025–2026 architectural enhancements** (`SOTA-01` – `SOTA-12`) |
| **Formal Assurance Gate** | **112 zero-`sorry` Lean 4 theorems** (`proofs/WebMcpKernel/*`) + **10k `proptest` batch oracle (`<500 ms`)** + **8 `#[cfg(kani)]` harnesses** |
| **Execution Topology** | **5 parallel waves (`Wave 0` – `Wave 4`)** with strict disjoint file-ownership shards (`workspace: "share"`) |

### 1.1 Architectural North Star: Complete-Mediation Reference Monitor

`webmcp-gate v0.3.0` suffered from a classic **primitive-vs-boundary disconnect**: low-level cryptographic and integer primitives (`VerifyingKey::verify_strict` over RFC 8785 JCS, checked `u64`/`u128` minor-unit arithmetic, absorbing A2A terminal states, and 41 passive `Nat`-modeled Lean 4 theorems) were sound in isolation, while outer protocol entrypoints (`src/main.rs`, `src/a2a.rs`, `src/cdp.rs`, `src/reputation.rs`, `src/sanitizer.rs`) permitted unauthenticated or unpinned bypasses (`hitlApproved: true`, legacy caller-supplied `tool` descriptors, raw JSON pre-parse secret scrubbing, hardcoded `MCP_NEGOTIATOR_SEED`, unsigned settlement receipts, and post-discount DoA tier downgrades falsifying Lean Theorem 7).

`webmcp-gate v0.4.0` eliminates ad-hoc procedural checks by refactoring every security-critical transition into a **Two-Stage Imperative Crypto Shell + Pure Verified Security Kernel** (`seL4` / Anderson Reference Monitor + AWS Cedar Verification-Guided Development):

1. **Stage 1 — Outer Imperative Crypto & Parser Shell (`src/jcs.rs`, `src/unicode_guard.rs`, `src/attestation.rs`, `src/cdp.rs`, `src/main.rs`)**: Performs bounded network/stdio I/O, strict RFC 7493 I-JSON and safe-YAML parsing, UAX #15 NFKC + UTS #39 `skeleton()` Unicode canonicalization, RFC 8785 JCS hashing (`BLAKE3` / `SHA-256`), and RFC 8725 explicit-`typ` Ed25519 signature verification, producing immutable `CryptoVerifiedEvidence` values.
2. **Stage 2 — Pure Functional Verified Security Kernel (`src/verified_kernel.rs` <-> `proofs/WebMcpKernel/*.lean`)**: Contains zero I/O, zero `unsafe`, zero `dyn Trait`, zero floating-point math, and zero `HashMap` non-determinism. Every decision function mirrors an executable (`Decidable` / `#eval`-able) fixed-width Lean 4 specification 1-to-1 and mints **compile-time private-field capability witnesses (`verified_kernel::capabilities::*`)** required by Rust type signatures to execute any browser invocation, A2A completion, AP2 settlement seal, `CartMandate` countersignature, or `ReputationLedger` mutation.

### 1.2 Root Directory Hygiene & Repository Layout Constraints

All work across Waves `0`–`4` MUST preserve a pristine repository root (`/`), keeping only `Cargo.toml`, `Cargo.lock`, `README.md`, `LICENSE`, `NOTICE`, and `.gitignore` at `/`:

- **Lean 4 & Lake Project Isolation**: All formal verification configurations and sources reside strictly inside `proofs/` (`proofs/lean-toolchain`, `proofs/lakefile.lean`, `proofs/ArbiterInvariants.lean`, `proofs/WebMcpKernel.lean`, `proofs/WebMcpKernel/*.lean`). Zero `lakefile.*` or `lean-toolchain` files may ever be placed in `/`.
- **Verification & CI Tooling**: Axiom/proof audit scripts reside strictly in `scripts/` (`scripts/verify_zero_axioms.py`); CI pipelines reside in `.github/workflows/formal-assurance.yml`; signed binary manifests reside in `plugin/bin/webmcp-gate-manifest.json`.
- **Build & Temporary Outputs**: Lean Lake build artifacts stay in `proofs/.lake/` (gitignored); temporary differential test logs use OS temp handles or in-memory stdio pipes—never loose files in `/`.

### 1.3 Dependency & `#![forbid(unsafe_code)]` Policy

`Cargo.toml` retains `[lints.rust] unsafe_code = "forbid"` and `[lints.clippy] unwrap_used = "deny", expect_used = "deny"`. Supply-chain exposure is minimized and hardened as follows:

```toml
[dependencies]
base64 = "0.22"
blake3 = { version = "1.8", default-features = false, features = ["pure", "std"] } # RT-47: zero C/ASM cc build scripts
ed25519-dalek = { version = "2.2", default-features = false, features = ["fast", "std", "zeroize"] }
getrandom = "0.2"                  # OS CSPRNG for boot keys, SpotlightingNonce & 128-bit A2aTask IDs
hex = "0.4"
serde = { version = "1.0", features = ["derive"] }
serde_json = { version = "1.0", features = ["float_roundtrip"] }
sha2 = "0.10"
thiserror = "2.0"
unicode-normalization = "0.1"      # Pure-Rust UAX #15 NFKC pre-classifier folding
unicode-security = "0.1"           # Pure-Rust UTS #39 confusable_detection::skeleton() & RestrictionLevel
zeroize = { version = "1.8", features = ["derive"] } # Secret seed & KDF buffer zeroization (RT-03, RT-44)

[dev-dependencies]
proptest = "1.6"                   # Dev-only: 10,000-case Cedar-style Rust <-> Lean 4 differential oracle
```

---

## 2. 2025–2026 State-of-the-Art (SOTA) Research Synthesis & Net-New Enhancements (`SOTA-01` – `SOTA-12`)

### 2.1 Literature & Normative Standards Synthesis

| Domain | Authoritative 2025–2026 Literature, RFCs & Industry Specifications | Core Security Principle Applied in `v0.4.0` |
| :--- | :--- | :--- |
| **Indirect Prompt Injection & Data/Control Isolation** | Microsoft Research **Spotlighting** (`Hines et al., arXiv:2403.14720`); Google DeepMind & ETH Zurich **CaMeL** (`Debenedetti et al., arXiv:2503.18813`, 2025); **OWASP Agentic Top 10 (`ASI01`–`ASI10`, 2025–2026)**; **`CVE-2025-32711`** ("EchoLeak" zero-click CommonMark exfiltration) | CSPRNG per-session delimiter tags + Zero-HTML `<` escaping + adaptive Base64 escalation reduce indirect injection ASR from `>50%` to `<2%`, while CaMeL capability-pinned provenance handles enforce deterministic non-bypassability even under full System-1 compromise. |
| **Zero-Drift Formal Verification** | **AWS Cedar Verification-Guided Development (VGD)** (`Cutler, Torlak, Hietala et al., OOPSLA 2024`); **Charon + Aeneas -> Lean 4** (`Ho & Protzenko`, SymCrypt/Plonky3/Binder 2025–2026); **Kani CBMC** (`model-checking/kani`); Lean 4 `bv_decide` & post-**`CVE-2026-72844`** `leanchecker` | Executable fixed-width (`BitVec 64`/`128`) Lean 4 reference monitor paired with `<500 ms` 10k-case Differential Random Testing (`proptest`) and Kani CBMC harnesses permanently eliminates proof-to-Rust semantic drift. |
| **Zero-Oracle Agentic Bargaining** | **Behavioral Privacy Leakage in Agentic Negotiation** (`arXiv:2607.06815`, Jul 2026); **Dynamic Bargaining in Supply Chains** (`arXiv:2608.07538`); **BATNA-Aware Reward Critics** (`OpenReview 2025`) | Adaptive counterparts reconstruct private BATNAs from deterministic concession curves and threshold-echoing errors; mitigated via uniform opaque rejection codes, retry caps (`<= 2` bits), tick quantization, and safety-preserving HMAC-DRBG jitter. |
| **Sybil-Resistant Agentic Trust & KYA** | **Anduin & TraceRank** (`Ramji, Vander Vos, Zeng, Le et al., arXiv:2611.05586` / `arXiv:2510.27554`); **ERC-8004 ("Trustless Agents")** 3-registry KYA; **Visa TAP / Mastercard Agent Pay** (**RFC 9421** HTTP Message Signatures) | Max-Flow Min-Cut ($\Pi_{\text{flow}}$) rooted at `VerifiedEnterpriseKyb` / `NetworkTokenizedTap` payment anchors imposes `~23x` higher Sybil attack cost than pairwise heuristics and mathematically zeroes zero-capital `did:web` wash clusters. |
| **Agentic Payments & Settlement Proofs** | **FIDO Alliance AP2 v0.2** (2026) & **Google/Retailer UCP (`2026-08-25`)**; **IETF `draft-ietf-oauth-sd-jwt-vc`**; **FIDO2/WebAuthn**; **Linux Foundation / Coinbase / Cloudflare `x402` v2** | Cryptographic VDC chains (`Intent -> Cart -> Payment`) with salted `_sd` selective disclosure (hiding Buyer BATNA from Sellers), hardware `UV=1` passkey HITL tickets, and `resource_uri`-bound single-use `x402` v2 proofs. |
| **JOSE, Transport Auth & Transparency Logs** | **RFC 8725 §3.11** (explicit JOSE `typ`); **RFC 8032** (`verify_strict`); **RFC 9449** (OAuth 2.0 DPoP), **RFC 8705** (mTLS), **RFC 7638** (`cnf.jkt`), **RFC 8707**; **RFC 9162** (CT v2 Merkle hashing) + **C2SP `tlog-checkpoint`** | Distinct MIME `typ` per signed artifact class blocks cross-protocol JWS replay; DPoP binds tokens to KYA Ed25519 keys; `0x00`/`0x01` BLAKE3 Merkle checkpoints provide $O(\log N)$ inclusion and non-equivocation proofs. |
| **Browser, MCP, Unicode & LangSec Parsers** | **MCP `2025-11-25`** & **`SEP-2640`**; **`CVE-2025-54136`** ("MCPoison" schema rug-pull); **W3C WebMCP**; **RFC 6454 / 6455 / 7493 (I-JSON) / 8785 (JCS) / 9112**; **UTS #39 + UAX #15**; **PCI-DSS v4.0.1 Req. 3.3.1/3.4** | `Page.createIsolatedWorld`, `nav_epoch`-keyed capability tokens, UTS #39 `skeleton()` homoglyph folding, and `StrictIJsonVisitor` (`depth <= 32`, no dup keys, $|n| \le 2^{53}-1$) close parser-differential and DOM-clobbering vectors. |

### 2.2 Twelve Net-New SOTA Architectural Enhancements (`SOTA-01` – `SOTA-12`)

| ID | Enhancement Title | Primary Grounding | Security ROI | Complexity | Wave | Target Modules |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| **`SOTA-01`** | **Complete-Mediation Capability Kernel & Optional Lean 4 Runtime Co-Signer** | AWS Cedar VGD; seL4 Reference Monitor | **Critical**: Makes unverified state transitions uncompilable; `<50 µs` live Lean sidecar co-signs `$10k+` deals. | High | `W0`, `W4` | `src/verified_kernel.rs`, `src/lean_cosigner.rs`, `proofs/WebMcpKernel/*` |
| **`SOTA-02`** | **128-Bit CSPRNG Nonce Spotlighting & Adaptive Base64 Escalation** | Microsoft Spotlighting (`arXiv:2403.14720`) | **High**: Closing-tag spoofing becomes $2^{-128}$ unguessable and syntactically unrepresentable (`&lt;`); auto-Base64 on `3500..7000 bps` gray-zone text. | Low | `W1`, `W2` | `src/sanitizer.rs`, `src/main.rs` |
| **`SOTA-03`** | **Pre-Classifier Unicode UTS #39 `skeleton()` + UAX #15 NFKC Guard** | Unicode UTS #39 & UAX #15 | **High**: Eliminates Cyrillic/Greek/fullwidth homoglyphs, Plane-14 tags, Variation Selectors & Bidi across ASI07, DLP, and ID gates. | Low | `W0`, `W2` | `src/unicode_guard.rs`, `src/sanitizer.rs`, `src/negotiation.rs` |
| **`SOTA-04`** | **CaMeL Provenance-Pinned Commerce Quote Handles** | Google DeepMind CaMeL (`arXiv:2503.18813`); `ASI01`/`ASI02` | **High**: Cross-checks `(quote_id, sku, unit_price_minor, state_version)` against session-pinned `ProvenanceRecord` before `GatedCommit`/AP2 compile. | Medium | `W2`, `W3` | `src/types.rs`, `src/lib.rs`, `src/sales.rs`, `src/main.rs` |
| **`SOTA-05`** | **Streaming RFC 7493 Strict I-JSON Ingress Firewall** | RFC 7493; RFC 8785; LangSec | **High**: Blocks duplicate-key precedence splits, depth `>32` bombs, NUL keys, and `>2^53-1` V8/Rust JCS precision drift prior to AST allocation. | Medium | `W3` | `src/jcs.rs`, `src/main.rs`, `src/cdp.rs`, `src/a2a.rs` |
| **`SOTA-06`** | **Epoch-Bound `WebMcpCapabilityToken` & Persistent Isolated-World CDP Guard** | `CVE-2025-54136`; W3C WebMCP; Blink `DOMWrapperWorld` | **High**: Keyed-BLAKE3 token bound to `nav_epoch` invalidates stale tools on SPA navigation; `Page.addScriptToEvaluateOnNewDocument` + `createIsolatedWorld` defeat prototype tampering. | Medium | `W2`, `W3` | `src/policy.rs`, `src/cdp.rs`, `src/main.rs` |
| **`SOTA-07`** | **Host-Attested MCP Principal, `SEP-2640` JWS Skill Provenance & Elicitation HITL Bridge** | MCP `2025-11-25`; `SEP-2640` | **Medium-High**: Host-bound `WEBMCP_GATE_AUTHENTICATED_CALLER`, `mcp-skill-manifest+jws` `allowed_tools` ceiling, and `elicitation/create` host-UI browser HITL bridge. | Medium | `W3` | `src/main.rs`, `src/skills.rs` |
| **`SOTA-08`** | **Behavioral-DP Tick-Quantized & HMAC-DRBG Jittered Concession Shield** | Behavioral DP (`arXiv:2607.06815`) | **High**: `25 bps` tick plateaus + safety-preserving `0..=75 bps` HMAC-SHA256 step subtraction + `min_price_utility_bps` floor block trajectory-fit BATNA inference. | Low | `W2` | `src/negotiation.rs` |
| **`SOTA-09`** | **Sender-Constrained A2A Auth (`RFC 9449` DPoP) & Detached-JWS `AgentCardSignature`** | Google A2A v1.0; RFC 9449; RFC 7638 | **High**: `dpop+jwt` proof binds access tokens (`cnf.jkt` + `ath`) to KYA Ed25519 keys; `a2a-agent-card+jws` blocks discovery MITM poisoning. | Medium | `W0`, `W2` | `src/attestation.rs`, `src/a2a.rs` |
| **`SOTA-10`** | **FIDO AP2 v0.2 `SD-JWT-VC` Selective-Disclosure Mandates & WebAuthn Passkey HITL** | FIDO AP2 v0.2; `draft-ietf-oauth-sd-jwt-vc`; WebAuthn | **High**: Salted `_sd` hides `max_amount_minor` from Sellers during cart-lock; optional `WebAuthnHitlAssertion` verifies `UV=1` hardware human consent. | Medium | `W2` | `src/sales.rs` |
| **`SOTA-11`** | **Checkpointed RFC 9162 Merkle-WORM Transparency Log (`C2SP tlog-checkpoint`)** | RFC 9162; C2SP `tlog-checkpoint` | **Medium-High**: Domain-separated `0x00`/`0x01` BLAKE3 Merkle accumulator emits signed `WormLogCheckpoint` with $O(\log N)$ inclusion & consistency proofs. | Medium | `W0` | `src/attestation.rs` |
| **`SOTA-12`** | **Anduin / TraceRank Dinic Max-Flow Min-Cut Sybil Trust Bounding** | `arXiv:2611.05586` (`Anduin` / `TraceRank`) | **Critical**: Bounds positive reputation gain by Dinic max-flow $\Pi_{\text{flow}}(S \to T)$ from KYB/TAP source anchors; zero-capital Sybil rings yield `0` gain. | Medium | `W2` | `src/reputation.rs` |

---

## 3. Expanded Lean 4 Active Security Interception Architecture (`proofs/WebMcpKernel/` <-> `src/verified_kernel.rs`)

### 3.1 Two-Stage Reference Monitor & Formal Assurance Topology

```mermaid
flowchart LR
    subgraph Ingress["Untrusted Protocol Ingress"]
        U1["Chrome Webpage DOM & CDP (WebMCP)"]
        U2["MCP stdio System-1 LLM Caller"]
        U3["Remote A2A / x402 Counterparty"]
    end

    subgraph Shell["Stage 1: Imperative Crypto & Parser Shell"]
        S1["StrictIJsonVisitor & SafeYaml (src/jcs.rs, src/yaml_safe.rs)"]
        S2["UTS #39 + NFKC Canonicalizer (src/unicode_guard.rs)"]
        S3["RFC 8725 Explicit-typ Ed25519 & DPoP Verifier (src/attestation.rs)"]
    end

    subgraph Kernel["Stage 2: Pure Verified Security Kernel (src/verified_kernel.rs)"]
        K1["decide_tool_invocation -> AdmittedToolInvocation"]
        K2["sanitize_json_ast -> SanitizedOutputEnvelope"]
        K3["decide_a2a_and_ap2 -> AdmittedA2aCompletion / AdmittedAp2Settlement"]
        K4["decide_negotiation_move -> ValidatedNegotiationMove / CompiledBilateralDeal"]
        K5["decide_reputation_mutation -> VerifiedReputationMutation"]
    end

    subgraph Effectors["Capability-Gated Side-Effect Executors"]
        E1["LoopbackCdpClient::execute_webmcp_tool (src/cdp.rs)"]
        E2["A2aTask::complete & verify_ap2_checkout_gate (src/a2a.rs, src/sales.rs)"]
        E3["Split-Key CartMandate & Checkpointed Merkle-WORM (src/negotiation.rs)"]
        E4["ReputationLedger::commit_entry (src/reputation.rs)"]
    end

    subgraph LeanSuite["Lean 4 Verified Kernel & CI Interception (proofs/WebMcpKernel/)"]
        L1["112 Zero-sorry Theorems (Init + Lean.Data.Json + bv_decide BitVec 64/128)"]
        L2["OracleMain.lean -> lake exe webmcp-spec-oracle (JSONL Pipe <50us/op)"]
        L3["Cedar DRT: 10k proptest Cases <500ms + 8 Kani CBMC Harnesses + leanchecker"]
    end

    U1 --> S1
    U2 --> S1
    U3 --> S1
    S1 --> S2
    S2 --> S3
    S3 -->|"CryptoVerifiedEvidence"| K1
    S3 -->|"CryptoVerifiedEvidence"| K2
    S3 -->|"CryptoVerifiedEvidence"| K3
    S3 -->|"CryptoVerifiedEvidence"| K4
    S3 -->|"CryptoVerifiedEvidence"| K5
    K1 -->|"Private Witness"| E1
    K2 -->|"Nonce Envelope"| U2
    K3 -->|"Private Witness"| E2
    K4 -->|"Private Witness"| E3
    K5 -->|"Private Witness"| E4
    L1 --> L2
    L2 <-->|"Optional Runtime Co-Signer (src/lean_cosigner.rs)"| K3
    L2 <-->|"CI Bit-for-Bit Parity Gate"| L3
    L3 -.->|"Verifies 1-to-1"| Kernel
```

### 3.2 `proofs/` Package Hierarchy & 112-Theorem Inventory (`Zero Mathlib`)

To enforce Root Directory Hygiene and fast, deterministic builds (`<15s` cold compile, zero external network dependencies), the Lake workspace lives strictly inside `proofs/` and imports **only** core `Init` and `Lean.Data.Json`:

```text
proofs/
├── lean-toolchain                              # leanprover/lean4:v4.20.0 (post-CVE-2026-72844 patched kernel)
├── lakefile.lean                               # warningAsError=true, autoImplicit=false; builds webmcp-spec-oracle
├── ArbiterInvariants.lean                      # Reconciled v0.3.0 compatibility facade re-exporting fixed theorems
├── README.md                                   # Truthful verification scope, axiom audit & DRT/Kani reproduction guide
├── WebMcpKernel.lean                           # Umbrella library root
└── WebMcpKernel/
    ├── Types.lean                              # UInt16/32/64, BitVec 128 bv_decide helpers, quotient IDs (8 theorems)
    ├── ToolAndOriginGuard.lean                 # Rug-pull 8-field digest, safety lattice, CDP grammar, callers (20 theorems)
    ├── SanitizerOrdering.lean                  # Parse-first AST scrub, comment-first ASI07/DLP, nonce tags (18 theorems)
    ├── MandateAndA2aGate.lean                  # A2A+AP2 monitor, kid binding, HNP smurfing, x402, WORM (24 theorems)
    ├── NegotiationNonInterference.lean         # GAAP margin, gross DoA, BATNA non-interference, single-spend (24 theorems)
    ├── SybilAndSlashing.lean                   # Gate-receipt rule, quotient IDs, slash dominance, k<=6 flow (18 theorems)
    └── OracleMain.lean                         # High-speed --batch-jsonl stdin/stdout differential & sidecar oracle
```

| Lean 4 Module | Thm Count | Representative Computable Functions | Headline Zero-`sorry` Theorems | `RT-*` Intercepted |
| :--- | :---: | :--- | :--- | :--- |
| `Types.lean` | **8** | `checkedAddU64`, `checkedMulU64ToU128`, `ceilDivU128ToU64`, `canonicalAsciiId` | `ceilDivU128_sound_iff`, `u128_anchor_and_doa_no_overflow`, `canonicalAsciiId_idempotent` | `RT-06, 33, 34, 41, 48` |
| `ToolAndOriginGuard.lean` | **20** | `canonicalizeOrigin`, `validateCdpEndpoint`, `tokenizeToolName`, `classifySafetyTier`, `decideToolInvocation` | `rug_pull_non_bypass`, `full_8field_projection_digest_soundness`, `imperative_autosubmit_no_tier_downgrade`, `safety_tier_monotone_lattice`, `cdp_endpoint_no_crlf_and_port_pinned`, `cross_origin_iframe_and_exact_tab_soundness`, `origin_quotient_pin_uniqueness`, `canonical_caller_exclusion_total` | `RT-08, 10, 12, 13, 14, 33, 34` |
| `SanitizerOrdering.lean` | **18** | `sanitizeJsonOutputPipeline`, `sanitizeNegotiationFields`, `sanitizeWebpageErrorChannel` | `decode_before_scrub_no_secret_or_unicode_resurrection`, `depth_cap_fail_closed`, `html_comment_strip_prevents_asi07_and_dlp_reassembly`, `sanitize_decoded_scalar_idempotent`, `nonce_spotlighting_unforgeable_balance`, `error_channel_complete_mediation`, `raw_byte_cap_linear_bound` | `RT-09, 11, 22, 27, 32` |
| `MandateAndA2aGate.lean` | **24** | `decideA2aRpcTransition`, `stepA2aStore`, `decideAp2CheckoutAdmission`, `validateInstrumentRef`, `verifyWormReceiptChain` | `a2a_completed_requires_verified_auth_and_ap2`, `principal_to_key_non_impersonation`, `a2a_tenant_ownership_and_context_isolation`, `ucp_security_latch_store_irreversible`, `hitl_ticket_cross_layer_rail_and_hash_soundness`, `hnp_cumulative_budget_non_smurfing`, `instrument_token_grammar_zero_pan_soundness`, `mid_chain_failure_taint_forces_hitl`, `explicit_jws_typ_domain_separation`, `worm_chain_no_prefix_truncation` | `RT-01, 02, 16, 17, 18, 19, 20, 21, 30, 31, 36, 37` |
| `NegotiationNonInterference.lean` | **24** | `minAllowedNetUnitPriceGaap`, `classifyProposalDoaGross`, `concessionCapForRound1Indexed`, `decideAdvisorMoveStateful`, `compileCounterSignedDeal` | `gaap_gross_margin_sound_and_minimal`, `gross_deal_doa_full_4tier_monotone`, `concession_decay_1indexed_matches_rust`, `batna_none_fails_closed`, `currency_and_sku_session_invariance`, `no_unilateral_or_stale_accept`, `batna_zero_oracle_non_interference`, `give_get_combinator_and_cart_claims_binding`, `bilateral_countersigned_single_spend_no_replay` | `RT-03, 04, 07, 23, 24, 25, 26, 28, 41` |
| `SybilAndSlashing.lean` | **18** | `canonicalizePrincipalId`, `decideAttestationAdmission`, `computeBoundedScore`, `detectKHopWashAndFlow` | `gate_verified_receipt_prerequisite`, `canonical_principal_no_whitespace_slash_evasion`, `anti_reputation_armor_cap`, `gate_slash_unconditional_quarantine_dominance`, `counterparty_attestation_cannot_quarantine`, `khop_wash_ring_zero_trust_and_zero_discount` | `RT-05, 06, 29, 40` |

#### Canonical `proofs/lakefile.lean` & Representative Zero-`sorry` Theorem Signatures

```lean
-- proofs/lakefile.lean (strictly inside proofs/; zero files added to repository root)
import Lake
open Lake DSL

package «webmcp-proofs» where
  leanOptions := #[⟨`warningAsError, true⟩, ⟨`autoImplicit, false⟩]

lean_lib WebMcpKernel
lean_lib ArbiterInvariants

@[default_target]
lean_exe «webmcp-spec-oracle» where
  root := `WebMcpKernel.OracleMain
```

```lean
-- Representative Mechanized Security Invariants across proofs/WebMcpKernel/*.lean
theorem rug_pull_non_bypass (p : GatePolicy) (reg : PinnedRegistry)
    (req : ToolInvokeReq) (live : LiveBrowserSnapshot) (d : AdmittedToolDecision) :
    decideToolInvocation p reg req live = .ok d →
    ∃ orig pinned, canonicalizeOrigin p.originPolicy req.origin = .ok orig ∧
      reg.lookup orig req.toolName = some pinned ∧
      pinned.fullSchemaJcsBlake3 = req.expectedJcsBlake3 ∧
      live.fullSchemaJcsBlake3 = pinned.fullSchemaJcsBlake3

theorem imperative_autosubmit_no_tier_downgrade (t : PinnedToolDescriptor) :
    t.sourceKind = .imperative →
    hasConsequentialVerb (tokenizeToolName t.name) = true →
    classifySafetyTier t = .consequentialMandateGated

theorem decode_before_scrub_no_secret_or_unicode_resurrection
    (cfg : SanitizerCfg) (nonce : Hex128) (raw : ByteArray) (env : SanitizedEnvelope) :
    sanitizeJsonOutputPipeline cfg nonce raw = .ok env →
    ∀ ast, parseJsonBounded cfg.maxDepth env.innerPayloadBytes = .ok ast →
    ∀ s ∈ ast.allKeysAndStrings,
      containsSecretToken s = false ∧ containsInvisibleOrControl s = false ∧ containsRawHtmlTag s = false

theorem nonce_spotlighting_unforgeable_balance
    (cfg : SanitizerCfg) (nonce : Hex128) (raw : ByteArray) (env : SanitizedEnvelope) :
    sanitizeJsonOutputPipeline cfg nonce raw = .ok env →
    countClosingDelimiter nonce env.innerText = 0 ∧
    countOpeningDelimiter nonce env.wrappedText = 1 ∧
    countClosingDelimiter nonce env.wrappedText = 1

theorem a2a_completed_requires_verified_auth_and_ap2
    (ctx : A2aKernelCtx) (task : A2aTaskState) (req : A2aStepReq) (task' : A2aTaskState) :
    decideA2aRpcTransition ctx task req = .ok task' →
    task'.status = .completed →
    (ctx.requireAuth = true → req.verifiedAuth.isSome = true) ∧
    (classifySafetyTier req.targetTool = .consequentialMandateGated →
      ∃ proof out, req.ap2Bundle = some proof ∧
        decideAp2CheckoutAdmission ctx.salesPolicy task.securityLocked task.unacknowledgedFailures proof = .ok (.admitted out))

theorem gaap_gross_margin_sound_and_minimal (cost netUnit : UInt64) (m : UInt16)
    (hM : m.toNat < 10000) (minPrice : UInt64)
    (hCeil : minAllowedNetUnitPriceGaap cost m = .ok minPrice) :
    netUnit.toNat ≥ minPrice.toNat ↔
      (netUnit.toNat * (10000 - m.toNat) ≥ cost.toNat * 10000 ∧ (m.toNat > 0 → netUnit.toNat > 0))

theorem batna_zero_oracle_non_interference
    (b₁ b₂ : SealedBatna) (pol₁ pol₂ : GovPolicy) (sess : NegSessionState) (mv : AdvisorMove) (now : UInt64)
    (hRole : b₁.role = b₂.role) (hPub : pol₁.publicProjection = pol₂.publicProjection)
    (hRej₁ : isPrivatelyAdmissible b₁ pol₁ sess mv = false)
    (hRej₂ : isPrivatelyAdmissible b₂ pol₂ sess mv = false) :
    decideAdvisorMoveStateful b₁ pol₁ sess mv now = decideAdvisorMoveStateful b₂ pol₂ sess mv now

theorem gate_slash_unconditional_quarantine_dominance
    (led : RepLedger) (subj : CanonicalPrincipalId) (slash : GateSecuritySlash) (epoch : UInt64) :
    slash.subject = subj → slash.isSecurityQuarantineTag = true →
    let b := (led.recordGateSlash slash).scoreAtEpoch subj epoch
    b.quarantined = true ∧ b.score = 0 ∧ evaluateTrustGate b = .hardBlocked
```

### 3.3 Dual Active Interception Mechanisms

#### (a) Runtime Malicious-Actor Interception: Compile-Time Witnesses + Optional Lean 4 Co-Signer Sidecar

1. **Unforgeable Capability Seals (`src/verified_kernel.rs`)**:
   Every effector function in `webmcp-gate` requires a private-field witness constructible **solely** inside `src/verified_kernel.rs`:
   ```rust
   pub mod capabilities {
       pub struct AdmittedToolInvocation {
           pub(super) canonical_origin: crate::types::CanonicalOrigin,
           pub(super) tool_name: String,
           pub(super) schema_jcs_blake3: [u8; 32],
           pub(super) nav_epoch: u64,
           pub(super) tier: super::KernelSafetyTier,
           _seal: (),
       }
       pub struct SanitizedOutputEnvelope { pub(super) text: String, pub(super) nonce_hex: [u8; 32], _seal: () }
       pub struct AdmittedA2aCompletion { pub(super) task_id: String, pub(super) ap2_checkout_hash: Option<[u8; 32]>, _seal: () }
       pub struct AdmittedAp2Settlement { pub(super) checkout_hash: [u8; 32], pub(super) rolling_hnp_after_minor: u64, _seal: () }
       pub struct ValidatedNegotiationMove { pub(super) round: u32, pub(super) doa_tier: super::KernelDoaTier, _seal: () }
       pub struct CompiledBilateralDeal { pub(super) accepted_proposal_hash: [u8; 32], _seal: () }
       pub struct VerifiedReputationMutation {
           pub(super) subject: crate::types::PrincipalId,
           pub(super) attestor: Option<crate::types::PrincipalId>,
           _seal: (),
       }
   }
   ```
   Because `_seal: ()` is private to `verified_kernel`, `LoopbackCdpClient::execute_webmcp_tool(&mut self, witness: &AdmittedToolInvocation, ...)`, `A2aTask::mark_completed(&mut self, witness: AdmittedA2aCompletion, ...)`, `SignedAuditReceipt::seal_ap2_settlement(..., witness: &AdmittedAp2Settlement)`, and `ReputationLedger::commit_verified_mutation(&mut self, witness: VerifiedReputationMutation, ...)` **cannot compile** on any bypass path.

2. **Optional High-Value Runtime Lean 4 Co-Signer (`src/lean_cosigner.rs`, `SOTA-01`)**:
   Controlled via `WEBMCP_GATE_LEAN_COSIGNER_MODE = off | shadow_log | enforce_high_value` (with configurable `WEBMCP_GATE_COSIGN_THRESHOLD_MINOR`, default `1_000_000` / `$10,000.00`):
   - At boot, `LeanSpecSidecar::spawn_verified` validates `${PLUGIN_ROOT}/bin/webmcp-spec-oracle[.exe]` via `O_NOFOLLOW` descriptor-pinned SHA-256 verification (zero `PATH` lookup, matching `RT-15`), spawns `--batch-jsonl` with empty env and stdio pipes, and maintains a mutex-guarded warm JSONL channel (`<50 µs` median RTT, `50 ms` hard deadline).
   - Before minting `AdmittedAp2Settlement` or `CompiledBilateralDeal` above threshold, `verified_kernel` queries `LeanSpecSidecar::co_evaluate(&KernelOracleRequest)`. In `enforce_high_value` mode, any `rust_out != lean_out` mismatch or timeout aborts signature generation fail-closed (`WebMcpGateError::AttestationError`).

   ```rust
   // src/lean_cosigner.rs — JSONL Wire Contract Shared by CI DRT & Runtime Co-Signer
   #[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
   pub enum LeanCosignerMode { Off, ShadowLog, EnforceHighValue }

   #[derive(Serialize, Deserialize)]
   #[serde(tag = "domain", rename_all = "snake_case")]
   pub enum KernelOracleRequest {
       ToolGuard(ToolInvocationKernelInput),
       Sanitizer(SanitizerKernelInput),
       MandateA2a(Ap2AndA2aKernelInput),
       Negotiation(NegotiationMoveKernelInput),
       Reputation(ReputationMutationKernelInput),
   }

   #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
   #[serde(tag = "verdict", rename_all = "snake_case")]
   pub enum KernelOracleResponse {
       Admit { decision_digest_hex: String, normalized_code: String },
       Reject { error_class: KernelErrorClass },
   }
   ```

#### (b) Malicious or Buggy Code Interception: `elan`, `leanchecker`, 10k `proptest` DRT & Kani CBMC

1. **Deterministic Toolchain Bootstrap & `leanchecker` Replay (`CVE-2026-72844` Mitigation)**:
   `proofs/lean-toolchain` pins `leanprover/lean4:v4.20.0`. Local Windows (`$USERPROFILE/.elan/bin`) and Linux CI (`$HOME/.elan/bin`) bootstrap cleanly without global pollution:
   ```powershell
   Invoke-WebRequest -Uri https://raw.githubusercontent.com/leanprover/elan/master/elan-init.ps1 -OutFile $env:TEMP\elan-init.ps1
   & $env:TEMP\elan-init.ps1 -y --default-toolchain none
   $env:PATH = "$env:USERPROFILE\.elan\bin;$env:PATH"
   lake --dir proofs build
   python scripts/verify_zero_axioms.py           # Rejects sorryAx or custom axioms in #print axioms
   lake --dir proofs exe leanchecker              # Fresh kernel environment replay defeating .olean tampering
   ```
2. **Cedar-Style 10,000-Case Differential Random Testing (`tests/lean_differential_oracle.rs`, `<500 ms`)**:
   `cargo test --test lean_differential_oracle` spawns `webmcp-spec-oracle --batch-jsonl` once and streams **10,000+ `proptest`-generated adversarial vectors per domain** (boundary integers `0`, `1`, `9_999`, `10_000`, `u64::MAX`, exact `RT-28` `list=55000, d=0 vs d=1000` DoA boundary, `(1000, 2000, r=2) -> 800` concession decay, JSON `\u005f`/`\u200B` escapes, multi-hop `A2aTaskStore` latches, and 2..6-node wash graphs), asserting `prop_assert_eq!(rust_kernel_out, lean_oracle_out)`. `WEBMCP_REQUIRE_LEAN_ORACLE=1` makes missing binaries a hard CI failure.
3. **8 Bit-Precise Kani CBMC Harnesses (`src/verified_kernel.rs`, `#[cfg(kani)]`) & Charon/Aeneas Readiness**:
   Closes `RT-48` by committing and CI-gating 8 exhaustive SAT/SMT bit-vector harnesses (`cargo kani --tests`):
   - `kani_gaap_gross_margin_no_panic_no_undercut` (`RT-23`)
   - `kani_gross_doa_4tier_monotonicity_u64` (`RT-28`, `RT-41`)
   - `kani_concession_decay_1indexed_u16` (`RT-28`)
   - `kani_cart_checked_math_conservation_u64` (`RT-04`, `RT-41`)
   - `kani_hnp_cumulative_budget_no_overflow` (`RT-19`)
   - `kani_a2a_terminal_and_ucp_latch_irreversible` (`RT-17`)
   - `kani_reputation_bounded_armor_and_slash_zero` (`RT-29`)
   - `kani_principal_and_origin_canonical_idempotence` (`RT-06`, `RT-33`, `RT-34`)
   Because `src/verified_kernel.rs` uses zero `dyn Trait`, zero interior mutability, and zero `HashMap`, `charon cargo --preset=aeneas -- --lib` lowers its MIR cleanly to LLBC for mechanized Aeneas extraction.

---

## 4. Domain-by-Domain Technical Remediation Specifications (`RT-01` – `RT-49`)

### 4.1 Foundation Types, Canonical Identifiers, Key Custody & Bounded State (`src/types.rs`, `src/unicode_guard.rs`, `src/attestation.rs`, `src/main.rs`)

*Establishes shared type invariants closing `RT-03(keys/state)`, `RT-06`, `RT-07(currency)`, `RT-30`, `RT-33(origin)`, `RT-34(caller)`, `RT-35(lru)`, `RT-44(zeroize)`.*

1. **Strict Quotient Identifier Newtypes (`src/types.rs`)**:
   ```rust
   #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
   pub struct PrincipalId(String); // Also CompanyId(String), CanonicalCallerId(String), CanonicalHex64(String)

   #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
   pub struct CanonicalOrigin { scheme: &'static str, host: String, port: Option<u16>, serialized: String }

   #[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
   pub struct CurrencySpec { pub code: CurrencyCode, pub minor_decimals: u8 }
   ```
   - `PrincipalId::parse(raw: &str)` & `CompanyId::parse(raw: &str)`: **Reject fail-closed** (never silently `.trim()`!) if `raw.is_empty() || raw.len() > 128 || raw != raw.trim()`, if `unicode_guard::has_invisible_bidi_or_control(raw)`, or if any byte falls outside canonical lowercase ASCII `^[a-z0-9][a-z0-9._:-]{0,127}$`. Custom `Deserialize` delegates to `Self::parse` so poisoned snapshots cannot smuggle `"seller-1 "` or `"Seller-1"`.
   - `CanonicalCallerId::parse(raw: &str)`: Rejects empty, whitespace, `len > 128`, non-ASCII, control, and invisible chars (`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`), folding ASCII lowercase and `'-' | '.' | ':' -> '_'` uniformly across `forbidden_callers` and all 15 MCP tools (`RT-34`).
   - `CanonicalOrigin::parse_with_policy(raw: &str, policy: &WebMcpGatePolicy)`: Enforces RFC 6454 `scheme://host[:port]` with **zero** path (`/`), query (`?`), fragment (`#`), userinfo (`@`), or trailing slash (`RT-33`); lowercases scheme/ASCII host; strips default `:443` (`https`) / `:80` (`http` loopback); rejects `FORBIDDEN_STANDARD_PORTS` (`3000, 5432, 7474, 7687, 8080`) **and** `policy.cdp_port()` on both `https://` and loopback `http://`; requires explicit `host:port` in `allowed_https_domains` for non-443 HTTPS and loopback HTTP testing.
   - `CurrencySpec::from_registry(code: &str)`: Enforces authoritative ISO-4217 + permitted settlement asset decimals (`USD -> 2`, `EUR -> 2`, `GBP -> 2`, `JPY -> 0`, `KWD -> 3`, `USDC -> 6`), failing closed on unknown codes or decimal mismatches (`RT-07`, `RT-19`).

2. **Pre-Classifier Unicode UTS #39 + UAX #15 Security Guard (`src/unicode_guard.rs`, `SOTA-03`)**:
   - `canonicalize_for_security_scan(raw: &str) -> Result<CanonicalSecurityText, WebMcpGateError>`:
     1. Rejects C0/C1 control chars (`U+0000..=U+001F`, `U+007F..=U+009F` except `\n`, `\t`), closing NUL-byte splitting (`"8\0500"`).
     2. Strips `Default_Ignorable_Code_Point`, Plane-14 Tags (`U+E0000..=U+E007F`), Variation Selectors (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`), soft-hyphen `U+00AD`, `U+034F`, `U+061C`, `U+180E`, `U+2061..=U+2064`, and Bidi controls.
     3. Applies UAX #15 `nfkc()`, UTS #39 `unicode_security::confusable_detection::skeleton()` homoglyph folding, ASCII lowercasing, single-space HTML comment/entity folding, and whitespace run collapse.

3. **RFC 8725 §3.11 Explicit JOSE `typ` Registry & `Zeroizing` Key Custody (`src/attestation.rs`, `src/main.rs`)**:
   - Exhaustive `JwsArtifactTyp` enum (`RT-30`, `RT-45`): `Ap2IntentMandate` (`"ap2-intent-mandate+jws"`), `Ap2CartMerchantAuth` (`"ap2-cart-merchant+jws"`), `Ap2CartBuyerConfirm` (`"ap2-cart-buyer+jws"`), `Ap2PaymentMandate` (`"ap2-payment-mandate+jws"`), `Ap2HitlTicket` (`"ap2-hitl-ticket+jws"`), `A2aDoaHitlTicket` (`"a2a-doa-hitl-ticket+jws"`), `X402PaymentProof` (`"x402-payment+jws"`), `X402SettlementReceipt` (`"x402-receipt+jws"`), `A2aNegotiationProposal` (`"a2a-negotiation-proposal+jws"`), `A2aAgentCard` (`"a2a-agent-card+jws"`), `DpopProof` (`"dpop+jwt"`), `Erc8004ReputationAttestation` (`"erc8004-reputation+jws"`), `Erc8004EpochTransfer` (`"erc8004-epoch-transfer+jws"`), `WebMcpSecuritySlash` (`"webmcp-security-slash+jws"`), `WebMcpAuditReceipt` (`"webmcp-audit-receipt+jws"`), `WebMcpWormCheckpoint` (`"webmcp-worm-checkpoint+jws"`), `McpSkillManifest` (`"mcp-skill-manifest+jws"`), and sandbox-only `WebMcpSimulationReceipt` (`"webmcp-simulation-receipt+jws"`). `verify_detached_jws_with_typ` requires `expected_typ: JwsArtifactTyp` everywhere.
   - **Delete `MCP_NEGOTIATOR_SEED` (`src/main.rs:63`, `RT-03`)**; harden `Ed25519Identity::try_from_secret_bytes(kid, Zeroizing<[u8; 32]>)` (rejecting all-zero seeds and `vk.is_weak()`) and `Ed25519Identity::try_derive_scoped` (`master_seed.len() >= 32`, length-prefixed `Zeroizing<Vec<u8>>` KDF buffer + `Zeroizing<[u8; 32]>` output, `RT-44`). `IdentityCustodyProvider` loads seeds from `WEBMCP_GATE_KEY_FILE` / OS Keyring or mints a per-boot `getrandom` CSPRNG `Zeroizing<[u8; 32]>` identity.
   - **`BoundedLruMap<K, V>` (`src/types.rs`, `RT-35`)**: Deterministic `max_entries` + `ttl_secs` container bounding `McpSessionState::negotiation_sessions` (`1,024`), `PinnedToolRegistry` (`64/origin`, `256/session`), `A2aTaskStore` (`4,096` tasks, `64` history events/task, `8` HITL pauses/task), `IdempotencyLedger` (`16,384`), and `X402ReplayLedger` (`16,384`).

   ```rust
   // src/attestation.rs & src/types.rs — Core Key Custody, JWS Typing & Bounded State Contracts
   #[derive(Clone, Copy, Debug, PartialEq, Eq)]
   pub enum JwsArtifactTyp {
       Ap2IntentMandate,            // "ap2-intent-mandate+jws"
       Ap2CartMerchantAuth,         // "ap2-cart-merchant+jws"
       Ap2CartBuyerConfirm,         // "ap2-cart-buyer+jws"
       Ap2PaymentMandate,           // "ap2-payment-mandate+jws"
       Ap2HitlTicket,               // "ap2-hitl-ticket+jws"
       A2aDoaHitlTicket,            // "a2a-doa-hitl-ticket+jws"
       X402PaymentProof,            // "x402-payment+jws"
       X402SettlementReceipt,       // "x402-receipt+jws"
       A2aNegotiationProposal,      // "a2a-negotiation-proposal+jws"
       A2aAgentCard,                // "a2a-agent-card+jws"
       DpopProof,                   // "dpop+jwt"
       Erc8004ReputationAttestation,// "erc8004-reputation+jws"
       Erc8004EpochTransfer,        // "erc8004-epoch-transfer+jws"
       WebMcpSecuritySlash,         // "webmcp-security-slash+jws"
       WebMcpAuditReceipt,          // "webmcp-audit-receipt+jws" (Production ONLY)
       WebMcpWormCheckpoint,        // "webmcp-worm-checkpoint+jws"
       McpSkillManifest,            // "mcp-skill-manifest+jws"
       WebMcpSimulationReceipt,     // "webmcp-simulation-receipt+jws" (Rejected by ReputationLedger)
   }

   impl Ed25519Identity {
       pub fn try_from_secret_bytes(
           kid: impl Into<String>,
           secret_bytes: zeroize::Zeroizing<[u8; 32]>,
       ) -> Result<Self, WebMcpGateError>;

       pub fn try_derive_scoped(
           domain_context: &str,
           agent_id: &PrincipalId,
           master_seed: &[u8], // Rejects master_seed.len() < 32; zeroizes KDF material & output
       ) -> Result<Self, WebMcpGateError>;
   }

   pub struct BoundedLruMap<K: Ord + Clone, V> {
       max_entries: usize,
       ttl_secs: u64,
       entries: std::collections::BTreeMap<K, (u64 /* last_touch_seq */, u64 /* expires_unix */, V)>,
       order: std::collections::BTreeMap<u64, K>,
       clock_seq: u64,
   }
   ```

---

### 4.2 MCP Server, Chrome WebMCP, Isolated-World CDP & Descriptor-Pinned Launcher (`RT-08, 10, 12–15, 33–35, 43, 46, 47`)

1. **Eliminate Unpinned `tool` Bypass & Re-Verify Live Descriptors (`RT-08`, `src/main.rs`, `src/lib.rs`, `src/cdp.rs`)**:
   - Remove `"tool"` from `webmcp_invoke_readonly_tool` `inputSchema` and delete the legacy `else` branch in `dispatch_mcp_tool`; require `["caller_id", "origin", "tool_name", "expected_schema_jcs_blake3", "input"]` (plus optional `capability_token` from `SOTA-06`).
   - Refactor `invoke_live_readonly_cdp_tool` (`src/lib.rs`) and `LoopbackCdpClient::execute_webmcp_tool` (`src/cdp.rs`) to require `&AdmittedToolInvocation`: never trust cached/caller `frameId`/`toolId` across reconnects; always run `Page.getFrameTree` + live tool discovery on the active socket, recompute the full 8-field `schema_jcs_blake3`, assert equality against `witness.schema_jcs_blake3`, re-run `validate_tool_invocation_allowed`, and delete unpinned `build_chrome160_execute_tool_with_signal_js`.

2. **Loopback CDP Grammar, Host:Port Pinning & Full RFC 6455 Compliance (`RT-10`, `RT-46`, `src/policy.rs`, `src/cdp.rs`)**:
   - Restrict `endpoint.path` in `validate_cdp_endpoint` to `^/devtools/(browser|page/[A-Za-z0-9._-]{8,128})$` (zero CR/LF/space/control/`?`/`#`/`%`/`\`/`..`).
   - In `resolve_page_cdp_endpoint`, enforce `(validated_page.host, validated_page.port) == (base_ep.host, base_ep.port)` so a compromised `/json/list` target cannot pivot `webmcp-gate` onto Redis (`6379`) or other local daemons (`RT-10`).
   - Replace `TcpStream::connect` with `TcpStream::connect_timeout`; validate `HTTP/1.1 101`, `Upgrade: websocket`, `Connection: Upgrade`, zero unrequested `Sec-WebSocket-Extensions`, and constant-time `Sec-WebSocket-Accept` via an inline 55-line pure-Rust RFC 3174 `sha1_digest` helper; retain post-`\r\n\r\n` pipelined bytes; reject `rsv != 0` and server-masked frames; reassemble `FIN == 0` text frames across `0x0` continuation frames (servicing interleaved `Ping`/`Close`) up to `MAX_WS_MESSAGE_BYTES = 16 MiB` (`RT-46`).

3. **`Page.createIsolatedWorld`, Full 8-Field Rug-Pull Snapshot & Structural `<form>` Attestation (`RT-12`, `RT-13`, `RT-14`, `RT-33`, `src/cdp.rs`, `src/policy.rs`)**:
   - Include `annotations.autosubmit` and `sourceKind` in in-page JS snapshots for 100% parity with `CanonicalToolSchemaProjection` (`RT-12`).
   - Execute `location.origin` checks and declarative `<form[toolname][tooldescription]>` discovery inside `Page.createIsolatedWorld { frameId, worldName: "webmcp_gate_isolated_v1", grantUniveralAccess: false }` (+ `SOTA-06` `Page.addScriptToEvaluateOnNewDocument` primordial freeze); invoke `Element.prototype.getAttribute.call(el, attr)`, accumulate maps in `Object.create(null)` (rejecting `"__proto__"`), and pass arguments via `JSON.parse(<double_encoded_json>)` (`ECMA-262 §25.5.1`).
   - **`RT-13` Safety Tier Integrity**: `is_human_staged_form_without_autosubmit` returns `false` **unconditionally** for `WebMcpToolSourceKind::Imperative`. On native CDP, tag `DeclarativeForm` **only** when `backend_node_id` is verified via `DOM.describeNode` (`nodeName == "FORM"`, `toolname == name`, `autosubmit = attributes.contains("toolautosubmit")`); on JS fallback, require isolated-world DOM form match. Implement shared `tokenize_identifier_and_stems` splitting separators, `aB` camelCase (`completeCheckout`), `ABc` PascalCase (`ACHWireTransfer`), digit transitions, and inflection stems (`-ing`, `-ed`, `-s`, `-ion`) across `policy.rs`, `producer.rs`, `evals.rs`, and `a2a.rs`.
   - **`RT-14` & `RT-33` Frame & Tab Isolation**: Always invoke `Page.getFrameTree` (delete `all_have_inline_origin` skip); derive frame origins strictly from `frame.securityOrigin`, failing closed on `"null"`, `""`, `about:*`, `data:`, `blob:`, or `sandbox` opaque origins; enforce `!allow_cross_origin_iframes => frame_origin == root_origin`; pass `require_exact_origin = true` on all invocations (zero fallback tab) and verify direct `/devtools/page/<id>` endpoints via `Page.getFrameTree` before `WebMCP.enable`.

4. **Universal Caller Gate, Stdio/CDP Deadlines, Producer/Skills Hardening & Descriptor-Pinned Launcher (`RT-15`, `RT-34`, `RT-35`, `RT-43`, `RT-47`)**:
   - **`RT-34`**: Inspect `std::env::var_os("WEBMCP_GATE_FORBIDDEN_CALLERS")` and fail closed at boot on invalid UTF-8 or malformed tokens; enforce `policy.validate_caller` (+ `SOTA-07` `WEBMCP_GATE_AUTHENTICATED_CALLER` override check) at the single top choke-point of `dispatch_mcp_tool` across **all 15 MCP tools** and `skills::handle_prompts_get`.
   - **`RT-35`**: Replace `stdin.lock().lines()` with `read_bounded_jsonrpc_line(..., 4 * 1024 * 1024)` returning `-32600` on oversize lines (`1 MiB` chunk cap + non-object JSON guard in fallback `.mjs`); enforce `Instant` wall-clock deadlines across all CDP HTTP/WS read loops and `drain_incoming_events_briefly`, plus `MAX_BUFFERED_CDP_EVENT_BYTES = 8 MiB`.
   - **`RT-43`**: Reject `\`, whitespace, control chars, `//`, and `..` in `producer::validate_form_action_path` (blocking WHATWG `/\evil.com` authority normalization); emit `Element.prototype.getAttribute.call(form, 'action')` + same-origin `new URL(...)` guard, `Object.hasOwn`, and `<prefix>-<blake3_12hex>` DOM IDs; delegate producer Unicode/injection/schema scans to `sanitizer.rs`; validate `skills::handle_prompts_get` arguments (`<= 256` chars, zero quotes/newlines/controls, `CanonicalOrigin`, `CanonicalCallerId`, `CurrencyCode`, `u64` budget) + `SOTA-07` `mcp-skill-manifest+jws` `allowed_tools` enforcement.
   - **`RT-15` & `RT-47`**: In `plugin/scripts/webmcp-gate-launcher.mjs`, pin `resolve(PLUGIN_ROOT_DIR, "bin", BIN_NAME)` exclusively (deleting bare `BIN_NAME` Windows CWD/PATH planting, `..` traversal, user-writable dirs, and pre-verification `spawnSync("--help")`); check ancestor-to-leaf `fs.lstatSync` (`!isSymbolicLink()`, no POSIX group/world write); verify `webmcp-gate-manifest.json.sig` via native `node:crypto` Ed25519; open binary once with `O_RDONLY | O_NOFOLLOW`, verify `fstat` dev/ino/size and streamed SHA-256 (`crypto.timingSafeEqual`), execute `/proc/${process.pid}/fd/${fd}` on Linux or hold locked `fd` open with `cwd: PLUGIN_ROOT_DIR`, `NoDefaultCurrentDirectoryInExePath: "1"`, and `child.on("error", ...)` on Windows/macOS. In Rust (`RT-47`), length-prefix `WebMcpAuditReceipt::seal` (`"webmcp-gate.audit_receipt.v2"` + `Option` tag byte), parse `McpProtocolVersion` strictly as `YYYY-MM-DD`, and propagate `builtin_validated_skills` errors (`-32603`).

   ```rust
   // src/cdp.rs & src/policy.rs — Capability-Gated Browser Execution & Attested Form Source
   #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
   pub enum WebMcpToolSourceKind {
       Imperative, // is_human_staged_form_without_autosubmit() == false UNCONDITIONALLY
       DeclarativeForm {
           autosubmit: bool,
           backend_node_id: Option<u64>,
           browser_attested: bool, // True iff DOM.describeNode / isolated-world <form toolname> verified
       },
   }

   impl LoopbackCdpClient {
       pub fn create_isolated_world(&mut self, frame_id: &str) -> Result<u64, WebMcpGateError>;
       pub fn execute_webmcp_tool(
           &mut self,
           policy: &WebMcpGatePolicy,
           witness: &crate::verified_kernel::capabilities::AdmittedToolInvocation,
           arguments: &serde_json::Value,
           nonce: &crate::sanitizer::SpotlightingNonce,
       ) -> Result<crate::verified_kernel::capabilities::SanitizedOutputEnvelope, WebMcpGateError>;
   }
   ```

   ```javascript
   // plugin/scripts/webmcp-gate-launcher.mjs — Descriptor-Pinned Pre-Exec Ed25519 + SHA-256 Gate
   const PINNED_BIN = path.resolve(PLUGIN_ROOT_DIR, "bin", BIN_NAME);
   assertNoSymlinkOrWorldWritableAncestors(PLUGIN_ROOT_DIR, PINNED_BIN); // fs.lstatSync walk
   const targetMeta = verifySignedReleaseManifest(PLUGIN_ROOT_DIR, RELEASE_SIGNING_PUBKEY_PEM);
   const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
   const fd = fs.openSync(PINNED_BIN, openFlags);
   verifyFdInodeSizeAndSha256(fd, PINNED_BIN, targetMeta.size, targetMeta.sha256); // timingSafeEqual
   const execTarget = process.platform === "linux" ? `/proc/${process.pid}/fd/${fd}` : PINNED_BIN;
   const child = spawn(execTarget, process.argv.slice(2), {
     cwd: PLUGIN_ROOT_DIR,
     env: { ...sanitizedEnv, NoDefaultCurrentDirectoryInExePath: "1" },
     stdio: "inherit",
     windowsHide: true,
   });
   child.on("error", (err) => { process.stderr.write(`webmcp-gate spawn failed: ${err.message}\n`); process.exit(1); });
   child.on("exit", (code) => { try { fs.closeSync(fd); } catch {} process.exit(code ?? 1); });
   ```

---

### 4.3 Parse-First AST Sanitizer, 128-Bit Nonce Spotlighting, UTS #39 DLP & Strict Parsers (`RT-09, 11, 20, 22, 27, 32, 39, 42, 44, 48`)

1. **Parse-First Decoded-AST Sanitization & 128-Bit Nonce Spotlighting (`RT-09`, `RT-11`, `SOTA-02`, `src/sanitizer.rs`, `src/cdp.rs`)**:
   - **Pipeline Order (`sanitize_output_pipeline`)**:
     1. *Upfront Raw Byte Gate*: Cap/reject `raw_output.len() > max_raw_bytes` (`max_output_chars * 6`, clamped `8 KiB..=256 KiB`) prior to allocation (`RT-32`).
     2. *Depth-Bounded Parse-First*: Parse JSON via `StrictIJsonVisitor` (`MAX_OUTPUT_JSON_DEPTH = 32`); fail closed with `InvalidJson` if depth exceeds `32` or leading `{`/`[` is syntactically corrupt (`RT-09`).
     3. *Decoded AST Walk*: Transform every decoded `Value::Object` key and `Value::String` leaf (where `\u005f` is `_`, `\/` is `/`, `\u200B` and `\uDB40\uDC61` are decoded codepoints, and `\"` is unescaped): `strip_invisible_and_control_unicode` -> `scrub_secrets_linear` -> `neutralize_markdown_and_zero_html`.
     4. *Re-Serialize & Nonce-Spotlight*: Serialize via `serde_json::to_string`, enforce `max_output_chars` on UTF-8 char boundary, assert `!text.chars().any(is_invisible_or_bidi_char)`, and wrap in `<untrusted_webmcp_data_{nonce_32hex} origin="..." tool="..." sha256="...">...\n</untrusted_webmcp_data_{nonce_32hex}>` (escalating to Base64 when heuristic injection score falls in `3_500..7_000 bps`, `SOTA-02`), returning `capabilities::SanitizedOutputEnvelope`.
   - **Sanitized Error Channel (`RT-11`)**: Route all webpage JS exceptions, CDP `exceptionDetails`, and `WebMCP.toolResponded` `errorText` through `sanitize_untrusted_error_channel` (`2,048` byte cap + strip + scrub + Zero-HTML + `<untrusted_webmcp_error_{nonce}>`), and redact non-allowlisted tab URLs in `OriginNotAllowed` to normalized origin or `<non-allowlisted-target>` (stripping OAuth paths/queries).

2. **True $O(N)$ Memoized Scrubber, Zero-HTML CommonMark Guard & Exhaustive Schema Walker (`RT-32`, `src/sanitizer.rs`)**:
   - Memoize negative lookahead cursors (`no_more_closing_brackets_from`, `next_pem_end_idx`) bounding character visits to $\le 3N$ (`CRYP-04`).
   - Replace the 7-tag HTML denylist with **Zero-HTML** (`<` -> `&lt;`, `>` -> `&gt;`) after neutralizing CommonMark inline links, multi-line reference definitions (`[id]:\n <url>`), `<...>` angle destinations with unbalanced parens, and autolinks (decoding numeric/named HTML entities before scheme checks and removing unsafe/off-origin reference definition lines — defeating `CVE-2025-32711`, `CRYP-05`).
   - Match `Bearer`/`Basic`/`Digest`/URI schemes case-insensitively; redact unclosed `-----BEGIN ` blocks to enclosing string end/EOF; validate `[REDACTED:...]` and `sha256:`/`blake3:` 64-hex prefixes strictly before skipping; scrub 40-char `[A-Za-z0-9/+]{40}` high-entropy (`>= 4.1 bits/char`, `>= 3` char classes) AWS Base64 secrets (`CRYP-06`).
   - Thread `SchemaScanBudget { max_nodes: 512, max_string_bytes: 65_536 }` through `validate_schema_node` with a catch-all recursive walk over **every** JSON Schema key and string leaf (`examples`, `$comment`, `if`/`then`/`else`, `not`, `patternProperties`, `$defs`, `x-*`, `CRYP-07`).

3. **PCI-DSS v4.0.1 PAN/SAD Scanner & Two-Brain ASI07/DLP Firewall (`RT-20`, `RT-22`, `RT-27`, `src/sales.rs`, `src/negotiation.rs`)**:
   - **`RT-20`**: Enforce `^(tok|pm|x402|ach|inv|net|tap)[_:][A-Za-z0-9:_-]{8,96}$` on `payment_instrument_ref`. Run $O(N)$ `scan_pci_pan_and_sad_linear` across instrument refs, `extra_arguments`, and all `IntentMandate`/`CartMandate`/`PaymentMandate` text fields: strip all separators without letter exemptions, rejecting `>= 13` stripped digits in instrument refs, any `13..=19` digit window passing Luhn + IIN check in metadata, case-insensitive `cvv`/`cvc`/`cid`/`pin`, ISO 7813 Track-1 (`%B...^`) / Track-2 (`;...=`), and credential prefixes (`bearer `, `sk_live_`, `postgres://`).
   - **`RT-22` & `RT-27`**: Change `strip_html_comments` to emit `' '` and reject literal `<!--` in negotiation strings; run `CanonicalSecurityText` (`SOTA-03`) *before* and a second check *after* neutralization across `rationale`, `sku`, `item_name`, `category`, and `negotiation_id`. Make `SemanticRiskClassifier::assess_text(&self, canonical: &str) -> Result<SemanticRiskAssessment, WebMcpGateError>` mandatory (`Arc<dyn SemanticRiskClassifier>` on `NegotiationArbiter`), block inbound counterparty rationales when `injection_risk_prob_bps >= 7_000`, and wrap surviving rationales in `<untrusted_counterparty_rationale_{nonce}>`. Upgrade outbound DLP with control-char rejection, English number-word parsing (`"seventy-five"`, `"half a grand"`), `CurrencySpec`-aware minor/major/grouped/per-unit/margin candidate generation across BATNA + `unit_cost_basis_minor` + `min_margin_bps`, and `7,500 bps` single-hit paraphrase blocking (`"floor is"`, `"budget cap"`).

4. **Static Linter, Safe-YAML, Draft 2020-12 `outputSchema` & RFC 7493 I-JSON Hardening (`RT-39`, `RT-42`, `RT-44`, `RT-48`)**:
   - **`RT-39` (`src/evals.rs`)**: Collect all `WMCP-SEC-001` Unicode/poisoning errors across `title` and schemas without short-circuiting on budget warnings; recurse `WMCP-BUDGET-002/004`; require `idempotency_key` & `state_version` in `required` (`WMCP-SALES-002`); canonicalize origins and include `debugging: true` tools in `WMCP-OVERLAP-001`; cap Thompson matcher inputs at `16 KiB` with two reused `Vec<bool>` rows; fail closed on unacknowledged step failures in `evaluate_trajectory`.
   - **`RT-42` (`src/yaml_safe.rs`, `src/negotiation.rs`)**: Mark `policy_jcs_blake3` `#[serde(skip_deserializing, default)]` and recompute/verify the full `SalesGovernancePolicy` digest in `from_governance_yaml`, `validate()`, and `evaluate_proposal_governance`; cap `SKILL.md` at `64 KiB` and scan markdown bodies for invisible Unicode/prompt injection; track `was_quoted` in `SafeYamlValue::Scalar` (rejecting `"50000"` as `u64`), ban leading-zero octal polyglots (`01000`), validate single-quoted `''` escapes char-by-char, and reject any unquoted `|`/`>` prefix (`|2`).
   - **`RT-44` & `RT-48` (`src/sanitizer.rs`, `src/jcs.rs`, `proofs/README.md`)**: Enforce strict Draft 2020-12 keyword allowlist in `validate_output_schema_inner` (failing closed on unknown keywords), cycle-checked local `#/$defs/` `$ref` (`depth <= 16`), `items: false`, `prefixItems`, `not`, property/numeric bounds, and `MAX_OUTPUT_SCHEMA_EVAL_STEPS = 2_048`. In `src/jcs.rs` (`SOTA-05`), enforce `MAX_JCS_DEPTH = 32`, add duplicate-key-rejecting `StrictIJsonVisitor` (`canonicalize_jcs_str`), and enforce RFC 7493 safe integers ($|n| \le 2^{53}-1$) across cross-runtime JCS claims. Align `proofs/README.md` with exact verified theorems, DRT, and Kani harnesses.

   ```rust
   // src/sanitizer.rs & src/jcs.rs — Nonce Spotlighting, Schema Budgets & Strict I-JSON Contracts
   pub struct SpotlightingNonce([u8; 16]); // Minted once per McpSessionState via getrandom CSPRNG

   pub enum SpotlightingMode {
       NonceXmlDelimiter,              // <untrusted_webmcp_data_{nonce_32hex}> + Zero-HTML &lt;
       Datamarked { marker: char },    // Token-interleaved datamarking for prose summaries
       AdaptiveBase64Nonce,            // Auto-escalates to encoding="base64" at 3_500..7_000 bps risk
   }

   pub struct SchemaScanBudget {
       pub nodes_visited: usize,       // Hard ceiling: MAX_SCHEMA_SCAN_NODES = 512
       pub string_bytes_scanned: usize,// Hard ceiling: MAX_SCHEMA_SCAN_BYTES = 65_536
   }

   pub const MAX_JCS_DEPTH: usize = 32;
   pub const MAX_IJSON_SAFE_INT: i64 = 9_007_199_254_740_991; // +(2^53 - 1), RFC 7493 §2.2
   pub fn parse_strict_ijson(raw: &str, max_depth: usize) -> Result<serde_json::Value, WebMcpGateError>;
   pub fn canonicalize_jcs_str(raw: &str) -> Result<Vec<u8>, WebMcpGateError>; // Rejects duplicate keys
   ```

---

### 4.4 Unified `A2aExecutionContext`, Principal-Pinned AP2 Triplet, `x402` v2 & Merkle-WORM (`RT-01, 02, 16–21, 30, 31, 36–38, 45`)

1. **Unified `A2aExecutionContext` & Complete-Mediation A2A Wiring (`RT-01`, `RT-16`, `RT-17`, `SOTA-09`, `src/a2a.rs`, `src/main.rs`)**:
   - Replace unauthenticated `handle_a2a_jsonrpc` with `handle_a2a_jsonrpc_with_context(req, store, ctx: &mut A2aExecutionContext)` wired live into `webmcp_a2a_rpc`. Delete `has_non_null_field` and all `hitlApproved` / `hitl_approved` boolean shortcuts.
   - Separate untrusted `A2aPart::Data` structured `Ap2CheckoutBundle` payloads from control directives; classify actions via `projected_tools` + `classify_tool_safety_tier` (defaulting unknown actions to `ConsequentialMandateGated` fail-closed); require `verify_ap2_checkout_gate` (`AdmittedA2aCompletion`) or `X402PaymentProof::verify_against_challenge` before transitioning to `TaskState::Completed` (`PauseForHitl` -> `InputRequired`; error -> `Rejected`).
   - **`RT-16`**: Seal `A2aTask` fields behind private visibility with `(owner_company_id: CompanyId, owner_caller_id: PrincipalId)` verified via `AuthenticatedCaller` (including `SOTA-09` RFC 9449 DPoP `dpop+jwt` proof + `AgentCardSignature`) across `message/send` resume, `tasks/get`, and `tasks/cancel` (uniform `-32001` error); require non-empty matching `context_id` on resume; mint 128-bit CSPRNG `task-<32hex>` / `ctx-<32hex>` IDs.
   - **`RT-17`**: Persist `context_security_locks: BoundedLruMap<String, bool>` in `A2aTaskStore` and `security_locked: bool` on `A2aTask`; run `negotiate_a2a_extensions` + `verify_no_downgrade` (`UCP-E-000006`) on every RPC call (rejecting raw control chars in `X-A2A-Extensions` before `.trim()`, `RT-38`), and enforce `ap2_mandate_active => security_locked` on snapshot deserialization.

2. **Principal-Pinned AP2 Key Registries, HITL Binding, Rolling HNP Budgets & Failure Taint (`RT-02`, `RT-18`, `RT-19`, `RT-21`, `SOTA-10`, `src/sales.rs`)**:
   - **`RT-02`**: Replace flat `kid -> [u8; 32]` maps in `SalesGatePolicy` with `BuyerKeyRecord { kid, verifying_key, buyer_company_id, allowed_agent_ids }`, `MerchantKeyRecord { kid, verifying_key, merchant_id, allowed_origins: BTreeSet<CanonicalOrigin> }`, and `HitlSurfaceKeyRecord { kid, verifying_key, allowed_company_ids }`. Embed `merchant_kid` and `buyer_kid` inside `UnsignedCartClaims`, and enforce `(caller_company_id, caller_id) == (intent.buyer_company_id, intent.buyer_agent_id)` plus cross-layer `intent.signer_kid == cart.buyer_kid == payment.signer_kid` (with `SOTA-10` `SD-JWT-VC` `_sd` preimage verification for private `max_amount_minor`).
   - **`RT-18` & `RT-21`**: Check `cart.total_amount_minor > intent.max_amount_minor` *before* `PauseForHitl`; expand `UnsignedHitlTicketClaims` to sign `(buyer_company_id, buyer_agent_id, payment_rail, payment_instrument_ref, total_amount_minor, currency, acknowledged_failure_hashes)` (+ optional `SOTA-10` `WebAuthnHitlAssertion` with `UV == 1`); require `input.payment.hitl_ticket_hash.as_deref() == Some(ticket_hash.as_str())` whenever HITL is required; track spent `ticket_id`s; persist `MidChainFailureTaint` on `A2aTask` & `Ap2CheckoutGateInput` ("Pizza Coupon Guard") forcing HITL with matching `acknowledged_failure_hashes` after any staging/coupon failure.
   - **`RT-19`**: Replace scalar `hnp_spend_ceiling_minor` with `hnp_budgets_by_currency: BTreeMap<CurrencyCode, HnpCurrencyBudget { minor_decimals, max_per_tx_minor, max_rolling_window_minor, rolling_window_secs }>`; track rolling `(CompanyId, PrincipalId, CurrencyCode)` spend in `IdempotencyLedger`; fail closed on unconfigured currencies or `total_amount_minor == 0` without HITL.

3. **`x402` v2 Resource/Replay Hardening, Tenant Idempotency, SSRF Guard, WORM & Simulations (`RT-31`, `RT-36`–`RT-38`, `RT-45`, `SOTA-11`)**:
   - **`RT-36`**: Bind `resource_uri` inside `UnsignedX402ProofClaims` (`proof.version == challenge.version && proof.resource_uri == challenge.resource_uri`); enforce header-to-version parity (`PAYMENT-SIGNATURE`/`PAYMENT-RESPONSE` <-> `V2`; `X-PAYMENT*` <-> `V1`); enforce `issued_at_unix <= now_unix + MAX_CLOCK_SKEW_SECS`, `validate(now_unix)` inside `encode_header`, `CanonicalHex64` digests, and single-use `X402ReplayLedger`.
   - **`RT-37`**: Key `IdempotencyLedger` by `(CompanyId, PrincipalId /* merchant_id */, CanonicalToken)`, redact `existing_hash` from `IdempotencyConflict`, and commit `record_settlement` **only after** `SignedAuditReceipt::seal_json_and_sign` succeeds.
   - **`RT-38`**: Cap `reject_confused_deputy_metadata` recursion at `depth <= 16` and validate all metadata URLs + `AgentCard` URLs (`interfaces[*].url`, `documentation_url`, `provider.url`, `open_id_connect_url`, `A2aPart::File.uri`) via `validate_external_https_url` rejecting non-HTTPS, userinfo, `localhost`/`.local`/`.internal`, and private/loopback/link-local/CGNAT IPv4 & IPv6 literals (including `::ffff:` mapped, octal, and integer IP forms); require non-empty `protocol_version` and strict `A2aRole::{User, Agent}`.
   - **`RT-31` & `SOTA-11`**: Add `seq: u64` and `issued_at_unix: u64` to `SignedAuditReceipt`; require non-empty chains and `WormChainAnchor::{Genesis, Checkpoint}` in `verify_worm_receipt_chain` (`seq[i] == seq[i-1] + 1`, monotonic timestamps, `CanonicalHex64`), backed by `CheckpointedMerkleWormLog` (`0x00` leaf / `0x01` node BLAKE3 Merkle tree + `WormLogCheckpoint`).
   - **`RT-45`**: Isolate `simulations.rs` and `evals.rs` receipts under `JwsArtifactTyp::WebMcpSimulationReceipt` (`"webmcp-simulation-receipt+jws"`, rejected by production `ReputationLedger`), route `run_b2b_rfp_simulation` through `handle_a2a_jsonrpc_with_context` + `verify_ap2_checkout_gate`, and fix `DeterministicSalesSandbox` saturating math, single-use coupon taint preservation, and `.get(..8)` slicing.

   ```rust
   // src/a2a.rs, src/sales.rs & src/attestation.rs — Unified A2A/AP2 & Merkle-WORM Contracts
   pub struct AuthenticatedCaller {
       pub caller_id: PrincipalId,
       pub company_id: CompanyId,
       pub auth_proof: VerifiedA2aAuthProof, // DpopBoundJwt { sub, aud, jti, cnf_jkt } | VerifiedX402
   }

   pub struct A2aExecutionContext<'a> {
       pub agent_card: &'a AgentCard,
       pub raw_extension_header: Option<&'a str>,
       pub caller: Option<AuthenticatedCaller>,
       pub webmcp_policy: &'a WebMcpGatePolicy,
       pub sales_policy: &'a SalesGatePolicy,
       pub idempotency_ledger: &'a mut IdempotencyLedger,
       pub x402_replay_ledger: &'a mut X402ReplayLedger,
       pub reputation_ledger: &'a ReputationLedger,
       pub reputation_policy: &'a ReputationTrustPolicy,
       pub worm_log: &'a mut CheckpointedMerkleWormLog,
       pub gate_signer: &'a Ed25519Identity,
       pub projected_tools: &'a std::collections::BTreeMap<String, ProjectedWebMcpTool>,
       pub now_unix: u64,
   }

   pub struct BuyerKeyRecord {
       pub kid: String,
       pub verifying_key: [u8; 32],
       pub buyer_company_id: CompanyId,
       pub allowed_agent_ids: std::collections::BTreeSet<PrincipalId>,
   }

   pub struct MerchantKeyRecord {
       pub kid: String,
       pub verifying_key: [u8; 32],
       pub merchant_id: PrincipalId,
       pub allowed_origins: std::collections::BTreeSet<CanonicalOrigin>,
   }

   pub struct HnpCurrencyBudget {
       pub spec: CurrencySpec,
       pub max_per_tx_minor: u64,
       pub max_rolling_window_minor: u64,
       pub rolling_window_secs: u64,
   }

   pub enum WormChainAnchor<'a> {
       Genesis, // Enforces !receipts.is_empty() && receipts[0].seq == 0 && previous_receipt_hash.is_none()
       Checkpoint { expected_start_seq: u64, expected_prev_hash: &'a CanonicalHex64 },
   }
   ```

---

### 4.5 Zero-Oracle Stateful Two-Brain Negotiation, GAAP/Gross-Value Governance & Split-Key Bilateral Compilation (`RT-03, 04, 07, 23–26, 28, 41`)

1. **Server-Sealed Two-Brain MCP Custody & Type-Safe `BatnaEnvelope` (`RT-03`, `RT-07`, `RT-25`, `src/main.rs`, `src/negotiation.rs`)**:
   - Purge `buyer_max_total_minor`, `seller_min_unit_price_minor`, `unit_cost_basis_minor`, `confidential_markers`, `governance_yaml`, `min_utility_bps`, `current_round`, and `max_rounds` from `webmcp_negotiate_brief` and `webmcp_negotiate_validate_move`. System-1 passes only `(caller_id, negotiation_id, policy_profile_id, sku, advisor_move | counterparty_signed_proposal)`.
   - Load sealed `(SalesGovernancePolicy, BatnaEnvelope)` from server-side profiles in `McpSessionState` (persisting `BoundedLruMap<String, NegotiationSession>` and verifying counterparty `A2aNegotiationProposal` JWS signatures). Make `None` unrepresentable via private `ReservationLimit::{BuyerMaxTotalMinor(NonZeroU64), SellerMinUnitPriceMinor(NonZeroU64)}`.
   - Embed `currency: CurrencySpec` and `catalog_sku: PinnedSkuCatalogEntry` in `SalesGovernancePolicy` (included in `policy_jcs_blake3`) and `BatnaEnvelope`; source automated counter-offer `sku`/`item_name`/`category`/`currency` strictly from `catalog_sku` (`RT-07`).

2. **True GAAP Gross-Margin Math, Gross-List DoA Monotonicity & Anti-Oracle Shield (`RT-23`, `RT-26`, `RT-28`, `RT-41`, `SOTA-08`)**:
   - **True GAAP Margin (`RT-23`)**: Reject `min_margin_bps >= 10_000`; when `unit_cost_basis_minor == 0`, return `if min_margin_bps > 0 { 1 } else { 0 }`; when `cost > 0`, compute exact `u128` ceiling `(u128::from(cost) * 10_000 + (denom - 1)) / denom` where `denom = u128::from(10_000 - min_margin_bps)`, and assert `realized_margin_bps >= min_margin_bps`.
   - **Gross-List DoA Monotonicity (`RT-28`, `RT-41`)**: Classify `deal_tier` on **gross list deal value** `gross_deal_minor = list_unit_price_minor.checked_mul(quantity)?.checked_add(tax_minor)?` with explicit `director_approval_deal_minor: u64` (`autonomous <= manager <= director < cfo`), restoring Lean Theorem 7 monotonicity (`d1 <= d2 => tier(d1) <= tier(d2)`). Align Lean Theorem 4 to 1-indexed `(cap * (10_000 - decay_bps)) / 10_000` (`(1000, 2000, r=2) == 800`), compute anchor math in `u128` (`(u128::from(list) * 7) / 10`), replace `saturating_mul(4)` with `[min_tax_rate_bps, max_tax_rate_bps]`, enforce 4-attribute `min_concession_step_bps` + `seen_param_hashes` oscillation deadlock detection, and add signed `DoaHitlApprovalTicket` (`a2a-doa-hitl-ticket+jws`) `resume_hitl_escalated_move`.
   - **Zero-Oracle BATNA Non-Interference (`RT-26`, `SOTA-08`)**: Collapse all BATNA/margin/utility/round-cap errors into uniform `PolicyViolationCode::OutsideAdmissibleEnvelope` (zero echoed thresholds); cap intra-round retries in `&mut NegotiationSession` (`round_retry_count <= 3` -> `WalkawayTerminal`); remove round-1 Buyer BATNA clamp; strip `Serialize` and redact `fmt::Debug` on `GrossMarginFloor`/`GovernanceEvaluation`; apply `25 bps` tick quantization, safety-preserving `0..=75 bps` HMAC-SHA256 step jitter, and `min_price_utility_bps` floor (`SOTA-08`).

3. **Turn Automaton, Conjunctive Give-Get & Split-Key Bilateral `CartMandate` Compilation (`RT-04`, `RT-24`, `RT-25`)**:
   - Enforce `SessionLifecycle::Active`, `proposal.round == current_round.checked_add(1)?`, strict role alternation, and non-unilateral/non-expired/latest-hash `Accept` (`cp.parameters == proposed_parameters` + governance check on `Accept`, `RT-25`).
   - Add `GiveGetCombinator::{AllOf, AnyOf}` (`from_governance_yaml` defaults to `AllOf`), fix Seller `required_max_warranty_months` (`params.warranty_months <= max_w`), and bind `NegotiatedCommercialTerms` (`payment_net_days`, `delivery_sla_days`, `warranty_months`), `negotiation_id`, `accepted_proposal_hash_sha256`, and `governance_policy_hash` into `UnsignedCartClaims` (blocking `InvoiceNetTerms` if `payment_net_days == 0`, `RT-24`).
   - Delete dual-private-key `compile_accepted_proposal_to_cart_mandate`; replace with `VerifiedBilateralDeal::verify(parent_offer, accept_proposal, ...)` (`CompiledBilateralDeal` witness) -> Merchant `compile_merchant_cart_draft` (recording `(negotiation_id, accept_hash)` in `SpentDealLedger` and capping `cart.expires_at_unix <= min(offer.exp, accept.exp)`) -> Buyer `buyer_countersign_cart_draft` + single-spend check in `IdempotencyLedger::spent_accepted_proposals` (`RT-04`).

   ```rust
   // src/negotiation.rs — Sealed BATNA, GAAP Ceiling, Fallible Classifier & Split-Key Deal Compilation
   pub enum ReservationLimit {
       BuyerMaxTotalMinor(std::num::NonZeroU64),
       SellerMinUnitPriceMinor(std::num::NonZeroU64),
   }

   pub trait SemanticRiskClassifier: Send + Sync {
       fn assess_text(&self, canonical: &CanonicalSecurityText) -> Result<SemanticRiskAssessment, WebMcpGateError>;
   }

   impl GrossMarginFloor {
       pub fn min_allowed_net_unit_price_minor(&self) -> Result<u64, WebMcpGateError> {
           if self.min_margin_bps >= BPS_DENOMINATOR {
               return Err(WebMcpGateError::InvalidGovernancePolicy("min_margin_bps must be < 10000".into()));
           }
           if self.unit_cost_basis_minor == 0 {
               return Ok(u64::from(self.min_margin_bps > 0));
           }
           let denom = u128::from(BPS_DENOMINATOR - self.min_margin_bps);
           let num = u128::from(self.unit_cost_basis_minor) * u128::from(BPS_DENOMINATOR);
           u64::try_from((num + (denom - 1)) / denom)
               .map_err(|_| WebMcpGateError::ArithmeticOverflow("GAAP ceiling exceeds u64".into()))
       }
   }

   pub struct VerifiedBilateralDeal {
       parent_offer: NegotiationProposal,
       accept_proposal: NegotiationProposal,
       witness: crate::verified_kernel::capabilities::CompiledBilateralDeal,
   }

   pub fn compile_merchant_cart_draft(
       deal: &VerifiedBilateralDeal,
       intent_hash_sha256: &CanonicalHex64,
       merchant_id: &PrincipalId,
       merchant_origin: &CanonicalOrigin,
       buyer_kid: &str,
       cart_expires_at_unix: u64,
       merchant_signer: &Ed25519Identity,
       spent_deals: &mut SpentDealLedger,
   ) -> Result<MerchantSignedCartDraft, WebMcpGateError>;

   pub fn buyer_countersign_cart_draft(
       draft: MerchantSignedCartDraft,
       deal: &VerifiedBilateralDeal,
       merchant_vk: &[u8; 32],
       buyer_signer: &Ed25519Identity,
       now_unix: u64,
   ) -> Result<CartMandate, WebMcpGateError>;
   ```

---

### 4.6 Gate-Verified KYA/ERC-8004 Reputation, Slash Dominance, Max-Flow Anti-Sybil & Regression Lock-In (`RT-05, 06, 29, 40, 49`)

1. **Rule #1 Gate-Signed Receipt Verification & Canonical KYA Identities (`RT-05`, `RT-06`, `src/reputation.rs`, `src/sales.rs`)**:
   - Configure `trusted_gate_verifying_keys: BTreeMap<String, [u8; 32]>` on `ReputationLedger`; extract deterministic `SalesSettlementReceipt::canonical_audit_payload(&self)` in `src/sales.rs`.
   - In `record_receipt_backed_attestation`: verify `receipt.audit_receipt.verify_against_json_payload(&receipt.canonical_audit_payload(), gate_vk)` with `JwsArtifactTyp::WebMcpAuditReceipt` (`admitted == true`, `operation == "invoke_gated_sales_tool"`, `transaction_id == base64url(checkout_hash)`), require attestor to exist in `self.bindings` (deriving `attestor_vk` strictly from KYA registry and deleting caller-supplied `attestor_vk`), verify `Erc8004ReputationAttestation` signature, and enforce `PrincipalId`/`CompanyId`/`CurrencyCode` across every read/write API (`RT-06`).

2. **Slash Dominance, Anti-Armor Cap, Signed Transfers, `k <= 6` Flow Wash & Dinic Max-Flow Cap (`RT-29`, `RT-40`, `SOTA-12`)**:
   - **Ban Rival Quarantine DoS & Reputation Armor**: Change `tags` to `BTreeSet<ReputationTag>` and reject `tag.is_security_quarantine_tag()` on counterparty attestations (reserved solely for gate-signed `SignedSecuritySlash` with `JwsArtifactTyp::WebMcpSecuritySlash`). Cap `(i64::from(kya_tier.base_prior_score()) + positive_points).min(100)` **before** subtracting `negative_rating_points + penalty_points`.
   - **Key/Company Uniqueness & Dual-Signed Transfers**: Enforce global 1:1 `verifying_key_hex` uniqueness, multi-index `RevokedAgentRegistry` across `(PrincipalId, [u8; 32], CompanyId)`, cross-company attestation (`subject.company_id != attestor.company_id`), company-deduplicated `unique_counterparty_companies`, and dual-signed `OwnerEpochTransferProof` (`erc8004-epoch-transfer+jws`) resetting `kya_tier = Unverified` while retaining rolling dispute/wash debt.
   - **Time-Windowed `k <= 6` Flow Wash + Dinic Max-Flow Trust Cap (`SOTA-12`)**: Normalize pegged USD assets (`USD`/`USDC`) to micro-USD (`$10.00` minimum settlement floor, `attestation.issued_at >= receipt.issued_at`), aggregate split parallel edges within a `30d` window, flag simple cycles `2 <= k <= 6` with `min_flow * 10_000 >= max_flow * 7_500`, and bound positive score gain above `base_prior_score()` by Dinic max-flow $\Pi_{\text{flow}}(S \to \text{subject})$ rooted at `VerifiedEnterpriseKyb` / `NetworkTokenizedTap` anchors.
   - **Policy & Live Commerce Wiring (`RT-40`, `RT-29`)**: Decouple `min_buyer_score_for_allowed`, return `0` autonomous discount and `Err(ReputationInsufficient)` for wash-flagged/quarantined/revoked principals, and wire `ReputationLedger` evaluations live into `verify_ap2_checkout_gate`, `NegotiationArbiter`, and `handle_reputation_evaluate` (`RT-03`).

3. **Adversarial Negative-Path Test Suite Overhaul (`RT-49`, `tests/*.rs`)**:
   - Promote all 26 `v0.3.0-rt1` empirical PoC exploits plus 23 code-verified bypass vectors into `tests/security_regression_v040.rs` asserting deterministic fail-closed rejection across `RT-01`–`RT-48`.
   - Replace unsigned `{"ticketId": "hitl-1"}` mocks in `tests/a2a_commerce_integration.rs` and `tests/mcp_protocol_e2e.rs` with cryptographically signed AP2 mandates + `HitlApprovalTicket`s; move `evaluate_decision_one_way_ratchet` out of `tests/a2a_stress_simulation_matrix.rs` into `src/negotiation.rs::evaluate_system1_one_way_ratchet`; replace `"Sec-WebSocket-Accept: mock"` in `tests/webmcp_compliance_suite.rs` with real RFC 6455 SHA-1 handshakes.

   ```rust
   // src/reputation.rs — Gate-Verified Attestation, Dual-Signed Transfer & Dinic Max-Flow Cap
   impl ReputationLedger {
       pub fn record_receipt_backed_attestation(
           &mut self,
           attestation: ReputationAttestation, // tags: BTreeSet<ReputationTag> (zero SecurityViolation*)
           settlement_receipt: &SalesSettlementReceipt, // Verified against self.trusted_gate_verifying_keys
           now_unix: u64,
       ) -> Result<(), WebMcpGateError>;

       pub fn transfer_principal_owner(
           &mut self,
           agent_id: &PrincipalId,
           proof: &OwnerEpochTransferProof, // Dual detached JWS (old_vk + new_vk, Erc8004EpochTransfer)
           now_unix: u64,
       ) -> Result<(), WebMcpGateError>;

       pub fn compute_max_flow_trust_cap(
           &self,
           subject: &PrincipalId,
           now_unix: u64,
       ) -> u32; // Dinic max-flow Pi_flow(S -> subject) from KYB/TAP source anchors / FLOW_PER_POINT_USD_MICRO
   }
   ```

---

## 5. Parallel Execution Plan: Waves `0` through `4` (Zero-Collision File Ownership Shards)

To guarantee **zero git merge conflicts** across parallel `workspace: "share"` workers, every wave below enforces a strict mathematical file partition ($F(W_{i,a}) \cap F(W_{i,b}) = \emptyset$ for all $a \neq b$ within Wave $i$). Workers MUST NOT edit any file outside their assigned shard list.

```mermaid
flowchart TD
    W0["Wave 0: Foundation Types, Unicode/JWS/WORM Base & Kernel Skeleton (3 Parallel Shards)"]
    W1["Wave 1: P0 Critical Release Blockers RT-01..RT-09 (4 Parallel Shards)"]
    W2["Wave 2: P1 High Security Hardening RT-10..RT-32 & Core SOTA (5 Parallel Shards)"]
    W3["Wave 3: P2/P3 Bounds, Strict Parsers & Protocol Hygiene RT-33..RT-48 (5 Parallel Shards)"]
    W4["Wave 4: 112-Theorem Lean 4 Suite, DRT Oracle, Kani & RT-49 Gate (4 Parallel Shards)"]
    W0 --> W1
    W1 --> W2
    W2 --> W3
    W3 --> W4
```

### Wave 0 — Foundation Types, Crypto/Unicode Base & Verified Kernel Skeleton

| Worker Shard | Exclusive File Ownership List (Zero Overlap) | Scope, API/Schema Migration Impact & `RT-*` / `SOTA-*` Landed |
| :--- | :--- | :--- |
| **`W0-A` (`foundation-core`)** | `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `src/error.rs`, `src/types.rs` *(new)*, `src/verified_kernel.rs` *(new)*, `src/lean_cosigner.rs` *(new stub)* | Adds pure-Rust `unicode-normalization`, `unicode-security`, `zeroize`, `getrandom`, pure `blake3` (`RT-47`), dev `proptest`; defines `PrincipalId`, `CompanyId`, `CanonicalCallerId`, `CanonicalOrigin`, `CurrencySpec`, `CanonicalHex64`, `BoundedLruMap`, `ProvenanceRecord`; defines `verified_kernel::capabilities::*` witnesses (`SOTA-01`) and length-prefixed `WebMcpAuditReceipt::seal` v2 (`RT-47`). |
| **`W0-B` (`unicode-crypto-base`)** | `src/unicode_guard.rs` *(new)*, `src/attestation.rs` | Implements UTS #39 `skeleton()` + UAX #15 NFKC `CanonicalSecurityText` (`SOTA-03`); exhaustive 18-variant `JwsArtifactTyp` & `verify_detached_jws_with_typ` (`RT-30`, `RT-45`); `Zeroizing` `Ed25519Identity` (`RT-44`); `seq`/`issued_at_unix` `WormChainAnchor` (`RT-31`) + `CheckpointedMerkleWormLog` (`SOTA-11`) + RFC 9449 `verify_dpop_proof` (`SOTA-09`). |
| **`W0-C` (`lean-kernel-bootstrap`)** | `proofs/lean-toolchain` *(new)*, `proofs/lakefile.lean` *(new)*, `proofs/WebMcpKernel.lean` *(new)*, `proofs/WebMcpKernel/Types.lean` *(new)*, `scripts/verify_zero_axioms.py` *(new)* | Pins post-`CVE-2026-72844` `leanprover/lean4:v4.20.0` strictly inside `proofs/`; builds `BitVec 64`/`128` machine-integer & quotient foundation (8 theorems) and `#print axioms` auditor. |

- **Wave 0 Exit Verification**: `cargo check --all-targets`; `cargo clippy --all-targets -- -D warnings`; `cargo test --lib`; (if `elan` present) `lake --dir proofs build WebMcpKernel.Types`.

### Wave 1 — P0 Critical Release Blockers (`RT-01` – `RT-09`)

| Worker Shard | Exclusive File Ownership List (Zero Overlap) | Scope, API/Schema Migration Impact & `RT-*` / `SOTA-*` Landed |
| :--- | :--- | :--- |
| **`W1-A` (`p0-a2a-ap2-gate`)** | `src/a2a.rs`, `src/sales.rs` | **`RT-01`, `RT-02`**: Breaking replacement of unauthenticated `handle_a2a_jsonrpc` with `A2aExecutionContext` + `AdmittedA2aCompletion` witness; deletes `hitlApproved` shortcuts; replaces flat `SalesGatePolicy` key maps with `BuyerKeyRecord`/`MerchantKeyRecord`/`HitlSurfaceKeyRecord`; binds `merchant_kid`/`buyer_kid`/`accepted_proposal_hash_sha256` in `UnsignedCartClaims` + `spent_accepted_proposals`. |
| **`W1-B` (`p0-neg-rep-core`)** | `src/negotiation.rs`, `src/reputation.rs` | **`RT-04`, `RT-05`, `RT-06`, `RT-07`**: Deletes dual-private-key `CartMandate` compile in favor of `VerifiedBilateralDeal` + 2-step `SpentDealLedger` compile (`CompiledBilateralDeal`); requires `trusted_gate_verifying_keys` + JCS payload digest verification + registered KYA attestors in `ReputationLedger`; enforces `PrincipalId`/`CompanyId` across all R/W APIs; pins `CurrencySpec` + `PinnedSkuCatalogEntry` in governance/BATNA. |
| **`W1-C` (`p0-mcp-cdp-custody`)** | `src/main.rs`, `src/cdp.rs`, `src/policy.rs` | **`RT-03`, `RT-08`**: Deletes `MCP_NEGOTIATOR_SEED`; wires `IdentityCustodyProvider`, server-sealed governance/BATNA profiles (purging BATNA/YAML fields from MCP tool schemas), bounded `NegotiationSession` & `ReputationLedger` state, and `A2aExecutionContext` in `main.rs`; removes `"tool"` from `webmcp_invoke_readonly_tool` and enforces live CDP re-discovery + 8-field JCS verification (`AdmittedToolInvocation`). |
| **`W1-D` (`p0-ast-sanitizer`)** | `src/sanitizer.rs` | **`RT-09`, `SOTA-02`**: Replaces raw-JSON pre-scrubbing with upfront byte cap -> depth-32 parse-first AST walk -> decoded key/string strip/scrub/Zero-HTML -> re-serialize -> 128-bit `SpotlightingNonce` envelope (`SanitizedOutputEnvelope`). |

- **Wave 1 Exit Verification**: `cargo check --lib --bins`; `cargo clippy --lib --bins -- -D warnings`; `cargo test --lib` (unit suites green; integration tests migrating unsigned mocks updated in `W4-D` or shimmed behind test helpers without weakening production signatures).

### Wave 2 — P1 High Pre-Production Hardening (`RT-10` – `RT-32`) & Core SOTA Upgrades

| Worker Shard | Exclusive File Ownership List (Zero Overlap) | Scope, API/Schema Migration Impact & `RT-*` / `SOTA-*` Landed |
| :--- | :--- | :--- |
| **`W2-A` (`p1-cdp-browser-launcher`)** | `src/cdp.rs`, `src/policy.rs`, `src/producer.rs`, `plugin/scripts/webmcp-gate-launcher.mjs`, `plugin/bin/webmcp-gate-manifest.json` *(new)* | **`RT-10`, `RT-11(cdp)`, `RT-12`, `RT-13`, `RT-14`, `RT-15`, `SOTA-06`**: Strict `/devtools/` URI grammar & `/json/list` host:port pin; CDP error-channel sanitization & tab URL redaction; 8-field JS rug-pull snapshot, `Page.createIsolatedWorld` & `WebMcpCapabilityToken`; `Imperative => false` + `DOM.describeNode` `<form>` check + camelCase/acronym verb tokenizer; mandatory `Page.getFrameTree` opaque-origin rejection & exact-tab pin; Ed25519+SHA-256 `O_NOFOLLOW` descriptor-pinned launcher. |
| **`W2-B` (`p1-sanitizer-dlp`)** | `src/sanitizer.rs` | **`RT-11(fn)`, `RT-22(comment)`, `RT-32`**: `sanitize_untrusted_error_channel`; `' '`-emitting `strip_html_comments`; memoized $\le 3N$ lookahead cursors, Zero-HTML + multi-line CommonMark ref/angle/entity parser (`CVE-2025-32711`), AWS `/` Base64 + case-insensitive URI/auth + unclosed PEM scrubber, and `SchemaScanBudget` (`512` nodes / `64 KiB`) exhaustive JSON Schema AST scanner. |
| **`W2-C` (`p1-a2a-sales-mandates`)** | `src/a2a.rs`, `src/sales.rs` | **`RT-16`–`RT-21`, `SOTA-04`, `SOTA-09`, `SOTA-10`**: Tenant-bound `A2aTask` auth on `get`/`cancel`/`resume`, mandatory `contextId` & CSPRNG IDs; persisted `UCP-E-000006` `security_locked` latch; mandatory `payment.hitl_ticket_hash` + rail/company ticket binding + spent tickets; per-currency rolling `HnpCurrencyBudget` & `$0` HITL guard; positive instrument token grammar + $O(N)$ sliding-Luhn/PAN/SAD deep scan; `MidChainFailureTaint`; CaMeL quote handle check; `AgentCardSignature`/DPoP; `SD-JWT-VC` `_sd` & `WebAuthnHitlAssertion`. |
| **`W2-D` (`p1-negotiation-arbiter`)** | `src/negotiation.rs` | **`RT-22(neg)`, `RT-23`–`RT-28`, `SOTA-08`**: `<!--` hard ban & full parameter firewall; `u128` true GAAP gross-margin ceiling + `cost==0` guard; `GiveGetCombinator::AllOf` & Seller `required_max_warranty_months`; `NonZeroU64` `BatnaEnvelope`, turn alternation & unilateral-`Accept` ban; uniform opaque rejection codes, `round_retry_count <= 3`, redacted `GrossMarginFloor`, 25-bps tick quantization & HMAC-DRBG jitter; mandatory fallible `SemanticRiskClassifier`, inbound `7000 bps` gate & number-word/decimal DLP; gross-list-value DoA monotonicity. |
| **`W2-E` (`p1-reputation-sybil`)** | `src/reputation.rs` | **`RT-29`, `SOTA-12`**: Gate-only quarantine tags (`BTreeSet`), `min(100)` anti-Reputation-Armor cap, 1:1 `vk` & multi-index revocation, cross-company `unique_counterparty_companies`, dual-signed `OwnerEpochTransferProof`, time-windowed micro-USD `k <= 6` flow-conserving cycle wash detector, Dinic Max-Flow Min-Cut trust cap, and live commerce policy hooks. |

- **Wave 2 Exit Verification**: `cargo check --lib --bins`; `cargo clippy --lib --bins -- -D warnings`; `cargo test --lib`; `node --check plugin/scripts/webmcp-gate-launcher.mjs`.

### Wave 3 — P2/P3 Bounds, Strict Parsers, Protocol Hygiene & Simulations (`RT-33` – `RT-48`)

| Worker Shard | Exclusive File Ownership List (Zero Overlap) | Scope, API/Schema Migration Impact & `RT-*` / `SOTA-*` Landed |
| :--- | :--- | :--- |
| **`W3-A` (`p2-mcp-cdp-bounds`)** | `src/main.rs`, `src/policy.rs`, `src/cdp.rs`, `src/lib.rs` | **`RT-33`–`RT-35`, `RT-41(main)`, `RT-46`, `SOTA-07(mcp)`**: Strict `CanonicalOrigin` port/path rules & canonical `PinnedToolRegistry` keys; fail-closed `OsString` `WEBMCP_GATE_FORBIDDEN_CALLERS`, 15-tool `validate_caller` choke-point, `WEBMCP_GATE_AUTHENTICATED_CALLER` & `elicitation/create` HITL bridge; `4 MiB` stdio framing, registry/CDP memory caps & `Instant` deadlines; `u128` `* 7 / 10` anchor math; pure-Rust SHA-1 `Sec-WebSocket-Accept`, `connect_timeout` & RFC 6455 continuation reassembly. |
| **`W3-B` (`p2-parsers-producer-skills`)** | `src/jcs.rs`, `src/yaml_safe.rs`, `src/sanitizer.rs`, `src/producer.rs`, `src/skills.rs` | **`RT-42`–`RT-44`, `RT-47(skills)`, `RT-48`, `SOTA-05`, `SOTA-07(skills)`**: `64 KiB` `SKILL.md` body scan & strict `yaml_safe.rs` `was_quoted`/octal/quote/block grammar; WHATWG `action_path` `\`/control ban, DOM-clobbering safe producer JS, typed `prompts/get` validation & `mcp-skill-manifest+jws` `allowed_tools`; fail-closed Draft 2020-12 `outputSchema` validator + `2,048` step budget; strict `McpProtocolVersion` & skill error propagation; `MAX_JCS_DEPTH = 32`, `StrictIJsonVisitor` & RFC 7493 `<= 2^53-1` bounds. |
| **`W3-C` (`p2-sales-a2a-ssrf`)** | `src/sales.rs`, `src/a2a.rs` | **`RT-35(a2a/sales)`–`RT-38`**: Bounded `A2aTaskStore` tasks/history/pauses & `IdempotencyLedger` caps; `x402` signed `resource_uri`, header/version parity, `iat <= now + skew`, `validate(now)` on `encode_header` & `X402ReplayLedger`; `(CompanyId, MerchantId, Key)` idempotency scoping, hash-oracle removal & commit-after-seal; depth-16 `reject_confused_deputy_metadata`, strict IP/CIDR `validate_external_https_url` in `AgentCard::validate` & raw `X-A2A-Extensions` control-char check. |
| **`W3-D` (`p2-gov-rep-policy`)** | `src/negotiation.rs`, `src/reputation.rs` | **`RT-35(rep)`, `RT-40`, `RT-41(neg)`, `RT-42(digest)`**: Bounded `ReputationLedger` & $O(V+E)$ wash DFS; `min_buyer_score_for_allowed`, `0` wash discount & `PrincipalId` check in `require_minimum_reputation`; `[min_tax_rate_bps, max_tax_rate_bps]`, `director_approval_deal_minor`, 4-attribute `min_concession_step_bps`, `seen_param_hashes` deadlock detector & signed `resume_hitl_escalated_move`; `#[serde(skip_deserializing)]` recomputed `policy_jcs_blake3`. |
| **`W3-E` (`p3-evals-simulations`)** | `src/evals.rs`, `src/simulations.rs` | **`RT-39`, `RT-45`**: Non-masking `WMCP-SEC-001` collector, recursive `WMCP-BUDGET-002/004`, `WMCP-SALES-002` `required` check, canonical `WMCP-OVERLAP-001` shadow check, `16 KiB` zero-alloc Thompson matcher & fail-closed trajectory failures; `"webmcp-simulation-receipt+jws"`, unified `handle_a2a_jsonrpc_with_context` simulation wiring, checked sandbox math & `.get(..8)`. |

- **Wave 3 Exit Verification**: `cargo check --lib --bins`; `cargo clippy --lib --bins -- -D warnings`; `cargo test --lib`.

### Wave 4 — Lean 4 Interception Suite, Differential Oracle, Kani Harnesses & `RT-49` Regression Gate

| Worker Shard | Exclusive File Ownership List (Zero Overlap) | Scope, API/Schema Migration Impact & `RT-*` / `SOTA-*` Landed |
| :--- | :--- | :--- |
| **`W4-A` (`lean-browser-sanitizer`)** | `proofs/WebMcpKernel/ToolAndOriginGuard.lean` *(new)*, `proofs/WebMcpKernel/SanitizerOrdering.lean` *(new)* | Authors & proves 38 zero-`sorry` theorems (`20 + 18`) covering rug-pull 8-field digests, safety-tier lattice, CDP grammar, origin/caller quotients, parse-first AST scrubbing, comment-first ASI07/DLP, and 128-bit nonce spotlighting balance. |
| **`W4-B` (`lean-commerce-trust`)** | `proofs/WebMcpKernel/MandateAndA2aGate.lean` *(new)*, `proofs/WebMcpKernel/NegotiationNonInterference.lean` *(new)*, `proofs/WebMcpKernel/SybilAndSlashing.lean` *(new)*, `proofs/ArbiterInvariants.lean` | Authors & proves 66 zero-`sorry` theorems (`24 + 24 + 18`, bringing kernel total with `Types.lean` to **112 theorems**) covering A2A+AP2 monitor, HNP non-smurfing, WORM non-truncation, GAAP margin, 4-tier gross DoA monotonicity, 1-indexed concession decay, BATNA non-interference, single-spend compilation, slash dominance, and `k <= 6` wash rings; updates `ArbiterInvariants.lean` facade. |
| **`W4-C` (`lean-oracle-cosigner-kani`)** | `proofs/WebMcpKernel/OracleMain.lean` *(new)*, `proofs/README.md`, `src/verified_kernel.rs`, `src/lean_cosigner.rs`, `tests/lean_differential_oracle.rs` *(new)*, `.github/workflows/formal-assurance.yml` *(new)* | **`RT-48(formal)`, `SOTA-01`**: Implements `--batch-jsonl` `webmcp-spec-oracle`, optional SHA-256-pinned runtime `LeanSpecSidecar`, all 8 `#[cfg(kani)]` harnesses in `src/verified_kernel.rs`, 50,000-vector `<500 ms` `proptest` differential harness, truthful `proofs/README.md`, and CI formal-assurance gate. |
| **`W4-D` (`adversarial-regression-suite`)** | `tests/security_regression_v040.rs` *(new)*, `tests/a2a_commerce_integration.rs`, `tests/mcp_protocol_e2e.rs`, `tests/a2a_stress_simulation_matrix.rs`, `tests/negotiation_agent_stress_suite.rs`, `tests/negotiation_reputation_integration.rs`, `tests/webmcp_compliance_suite.rs` | **`RT-49`**: Locks all 49 canonical findings behind permanent negative-path regression tests; upgrades existing integration suites to real Ed25519-signed AP2 mandates/HITL tickets, crate-exported `evaluate_system1_one_way_ratchet`, and real RFC 6455 `Sec-WebSocket-Accept` handshakes. |

- **Wave 4 (Release v0.4.0) Exit Verification**:
  1. `cargo fmt --all -- --check`
  2. `cargo clippy --all-targets -- -D warnings`
  3. `cargo test --all-targets`
  4. `lake --dir proofs build` && `python scripts/verify_zero_axioms.py` && `lake --dir proofs exe leanchecker`
  5. `WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --test lean_differential_oracle --release`
  6. `cargo kani --tests`

---

## 6. Complete 49/49 Traceability Matrix (`RT-01` – `RT-49`)

| ID | Priority | Wave & Shard | Target File / Symbol | Lean 4 Kernel Theorem / SOTA ID | Negative-Path Regression Test |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`RT-01`** | **P0** | `W1-A` (`W1-C`) | `src/a2a.rs::handle_a2a_jsonrpc_with_context`, `A2aExecutionContext`; `src/main.rs::webmcp_a2a_rpc` | `MandateAndA2aGate.a2a_completed_requires_verified_auth_and_ap2`; `SOTA-01` | `security_regression_v040::rt01_a2a_rejects_self_asserted_hitl_and_unverified_auth` |
| **`RT-02`** | **P0** | `W1-A` | `src/sales.rs::SalesGatePolicy`, `BuyerKeyRecord`, `MerchantKeyRecord`, `UnsignedCartClaims` | `MandateAndA2aGate.principal_to_key_non_impersonation` | `security_regression_v040::rt02_ap2_rejects_cross_tenant_and_mismatched_layer_kid` |
| **`RT-03`** | **P0** | `W1-C` (`W0-B`) | `src/main.rs::McpSessionState`, `IdentityCustodyProvider` (delete `MCP_NEGOTIATOR_SEED`) | `NegotiationNonInterference.batna_none_fails_closed`, `stateful_round_strictly_advances` | `security_regression_v040::rt03_mcp_seals_keys_batna_stateful_rounds_and_receipts` |
| **`RT-04`** | **P0** | `W1-B` (`W1-A`) | `src/negotiation.rs::VerifiedBilateralDeal`, `compile_merchant_cart_draft`; `src/sales.rs::UnsignedCartClaims` | `NegotiationNonInterference.bilateral_countersigned_single_spend_no_replay` | `security_regression_v040::rt04_cart_compile_rejects_unsigned_expired_or_replayed_accept` |
| **`RT-05`** | **P0** | `W1-B` | `src/reputation.rs::ReputationLedger::record_receipt_backed_attestation` | `SybilAndSlashing.gate_verified_receipt_prerequisite` | `security_regression_v040::rt05_reputation_rejects_forged_receipt_and_unregistered_attestor` |
| **`RT-06`** | **P0** | `W0-A`, `W1-B` | `src/types.rs::PrincipalId`, `CompanyId`; `src/reputation.rs::ReputationLedger` | `SybilAndSlashing.canonical_principal_no_whitespace_slash_evasion`; `SOTA-03` | `security_regression_v040::rt06_reputation_rejects_whitespace_case_and_unicode_id_aliases` |
| **`RT-07`** | **P0** | `W0-A`, `W1-B` | `src/types.rs::CurrencySpec`; `src/negotiation.rs::SalesGovernancePolicy`, `BatnaEnvelope` | `NegotiationNonInterference.currency_and_sku_session_invariance` | `security_regression_v040::rt07_negotiation_blocks_usd_to_usdc_and_sku_arbitrage` |
| **`RT-08`** | **P0** | `W1-C` (`W0-A`) | `src/main.rs::dispatch_mcp_tool`; `src/lib.rs::invoke_pinned_readonly_cdp_tool`; `src/cdp.rs::execute_webmcp_tool` | `ToolAndOriginGuard.rug_pull_non_bypass`, `untrusted_hint_monotone`; `SOTA-01` | `security_regression_v040::rt08_mcp_rejects_legacy_unpinned_tool_and_forged_frame_id` |
| **`RT-09`** | **P0** | `W1-D` | `src/sanitizer.rs::sanitize_output_pipeline`, `sanitize_json_ast_recursively` | `SanitizerOrdering.decode_before_scrub_no_secret_or_unicode_resurrection`, `depth_cap_fail_closed`; `SOTA-02` | `security_regression_v040::rt09_sanitizer_blocks_json_escaped_secrets_unicode_and_depth33` |
| **`RT-10`** | **P1** | `W2-A` | `src/policy.rs::validate_cdp_endpoint`; `src/cdp.rs::resolve_page_cdp_endpoint` | `ToolAndOriginGuard.cdp_endpoint_no_crlf_and_port_pinned` | `security_regression_v040::rt10_cdp_rejects_crlf_path_smuggling_and_cross_port_json_list` |
| **`RT-11`** | **P1** | `W2-A`, `W2-B` | `src/sanitizer.rs::sanitize_untrusted_error_channel`; `src/cdp.rs::parse_cdp_tool_responded` | `SanitizerOrdering.error_channel_complete_mediation`; `SOTA-02` | `security_regression_v040::rt11_cdp_scrubs_spotlight_caps_js_throws_and_redacts_tab_urls` |
| **`RT-12`** | **P1** | `W2-A` | `src/cdp.rs::create_isolated_world`, `build_chrome160_pinned_execute_tool_with_signal_js` | `ToolAndOriginGuard.full_8field_projection_digest_soundness`; `SOTA-06` | `security_regression_v040::rt12_cdp_detects_autosubmit_rugpull_and_isolates_prototype_pollution` |
| **`RT-13`** | **P1** | `W2-A` | `src/policy.rs::tokenize_identifier_and_stems`, `is_human_staged_form_without_autosubmit`; `src/cdp.rs` | `ToolAndOriginGuard.imperative_autosubmit_no_tier_downgrade`, `safety_tier_monotone_lattice` | `security_regression_v040::rt13_policy_gates_camelcase_checkout_and_imperative_autosubmit_false` |
| **`RT-14`** | **P1** | `W2-A` | `src/cdp.rs::resolve_page_cdp_endpoint`, `Page.getFrameTree` enforcement | `ToolAndOriginGuard.cross_origin_iframe_and_exact_tab_soundness` | `security_regression_v040::rt14_cdp_rejects_opaque_cross_origin_iframes_and_wrong_tab_fallback` |
| **`RT-15`** | **P1** | `W2-A` | `plugin/scripts/webmcp-gate-launcher.mjs`; `plugin/bin/webmcp-gate-manifest.json` | Launcher Ed25519 + `O_NOFOLLOW` descriptor-pinned SHA-256 invariant | `security_regression_v040::rt15_launcher_blocks_cwd_planting_symlinks_and_unverified_help_exec` |
| **`RT-16`** | **P1** | `W2-C` | `src/a2a.rs::A2aTask`, `A2aTaskStore::allocate_ids`, `handle_a2a_jsonrpc_with_context` | `MandateAndA2aGate.a2a_tenant_ownership_and_context_isolation`; `SOTA-09` | `security_regression_v040::rt16_a2a_blocks_cross_tenant_idor_and_missing_resume_context_id` |
| **`RT-17`** | **P1** | `W2-C` | `src/a2a.rs::A2aTaskStore::context_security_locks`, `negotiate_a2a_extensions` | `MandateAndA2aGate.ucp_security_latch_store_irreversible` (`kani_a2a_terminal_and_ucp_latch_irreversible`) | `security_regression_v040::rt17_a2a_enforces_persisted_ucp_e_000006_monotonic_security_latch` |
| **`RT-18`** | **P1** | `W2-C` | `src/sales.rs::UnsignedHitlTicketClaims`, `HitlApprovalTicket`, `verify_ap2_checkout_gate` | `MandateAndA2aGate.hitl_ticket_cross_layer_rail_and_hash_soundness`; `SOTA-10` | `security_regression_v040::rt18_ap2_requires_pinned_hitl_hash_rail_binding_and_single_spend` |
| **`RT-19`** | **P1** | `W2-C` | `src/sales.rs::HnpCurrencyBudget`, `IdempotencyLedger`, `verify_ap2_checkout_gate` | `MandateAndA2aGate.hnp_cumulative_budget_non_smurfing` (`kani_hnp_cumulative_budget_no_overflow`) | `security_regression_v040::rt19_ap2_blocks_split_order_hnp_smurfing_currency_mix_and_zero_tx` |
| **`RT-20`** | **P1** | `W2-C` | `src/sales.rs::validate_tokenized_instrument_ref`, `scan_pci_pan_and_sad_linear` | `MandateAndA2aGate.instrument_token_grammar_zero_pan_soundness` | `security_regression_v040::rt20_ap2_blocks_20digit_concat_pan_luhn_cvv_and_uppercase_secrets` |
| **`RT-21`** | **P1** | `W2-C` | `src/a2a.rs::MidChainFailureTaint`; `src/sales.rs::Ap2CheckoutGateInput` | `MandateAndA2aGate.mid_chain_failure_taint_forces_hitl`; `SOTA-04` | `security_regression_v040::rt21_ap2_pizza_coupon_mid_chain_failure_taint_forces_hitl` |
| **`RT-22`** | **P1** | `W2-B`, `W2-D` | `src/sanitizer.rs::strip_html_comments`; `src/negotiation.rs::NegotiationParameterVector` | `SanitizerOrdering.html_comment_strip_prevents_asi07_and_dlp_reassembly` | `security_regression_v040::rt22_negotiation_blocks_html_comment_split_asi07_and_item_name_dlp` |
| **`RT-23`** | **P1** | `W2-D` | `src/negotiation.rs::GrossMarginFloor::min_allowed_net_unit_price_minor` | `NegotiationNonInterference.gaap_gross_margin_sound_and_minimal` (`kani_gaap_gross_margin_no_panic_no_undercut`) | `security_regression_v040::rt23_negotiation_enforces_true_gaap_gross_margin_and_zero_cost_guard` |
| **`RT-24`** | **P1** | `W2-D` (`W1-A`) | `src/negotiation.rs::GiveGetRule`, `GiveGetCombinator`; `src/sales.rs::UnsignedCartClaims` | `NegotiationNonInterference.give_get_combinator_and_cart_claims_binding` | `security_regression_v040::rt24_negotiation_enforces_conjunctive_give_get_warranty_and_cart_terms` |
| **`RT-25`** | **P1** | `W2-D` | `src/negotiation.rs::BatnaEnvelope`, `NegotiationSession::record_proposal`, `NegotiationArbiter` | `NegotiationNonInterference.no_unilateral_or_stale_accept`, `round_step_exact_increment` | `security_regression_v040::rt25_negotiation_rejects_unilateral_expired_accept_and_round_jump` |
| **`RT-26`** | **P1** | `W2-D` | `src/negotiation.rs::PolicyViolationCode`, `NegotiationSession::round_retry_count` | `NegotiationNonInterference.batna_zero_oracle_non_interference`; `SOTA-08` | `security_regression_v040::rt26_negotiation_opaque_errors_retry_cap_and_jitter_block_batna_oracle` |
| **`RT-27`** | **P1** | `W2-D` (`W0-B`) | `src/negotiation.rs::SemanticRiskClassifier`, `sanitize_inbound_counterparty_rationale`, `scan_outbound_for_reservation_leakage` | `SanitizerOrdering.html_comment_strip_prevents_asi07_and_dlp_reassembly`; `SOTA-02`, `SOTA-03` | `security_regression_v040::rt27_negotiation_enforces_inbound_classifier_and_word_homoglyph_dlp` |
| **`RT-28`** | **P1** | `W2-D`, `W4-B` | `src/negotiation.rs::evaluate_proposal_governance`; `proofs/WebMcpKernel/NegotiationNonInterference.lean` | `NegotiationNonInterference.gross_deal_doa_full_4tier_monotone`, `concession_decay_1indexed_matches_rust` | `lean_differential_oracle::rt28_gross_doa_monotone_and_1indexed_decay_match_lean_oracle` |
| **`RT-29`** | **P1** | `W2-E` (`W2-C`) | `src/reputation.rs::ReputationLedger`, `compute_score_breakdown`, `detect_wash_trading_for_agent` | `SybilAndSlashing.anti_reputation_armor_cap`, `gate_slash_unconditional_quarantine_dominance`, `counterparty_attestation_cannot_quarantine`, `khop_wash_ring_zero_trust_and_zero_discount`; `SOTA-12` | `security_regression_v040::rt29_reputation_blocks_rival_quarantine_armor_epoch_launder_and_6hop_wash` |
| **`RT-30`** | **P1** | `W0-B` (`W1`–`W2`) | `src/attestation.rs::JwsArtifactTyp`, `verify_detached_jws_with_typ` | `MandateAndA2aGate.explicit_jws_typ_domain_separation` | `security_regression_v040::rt30_jws_rejects_cross_artifact_typ_confusion_and_empty_typ` |
| **`RT-31`** | **P1** | `W0-B` | `src/attestation.rs::SignedAuditReceipt`, `WormChainAnchor`, `verify_worm_receipt_chain` | `MandateAndA2aGate.worm_chain_no_prefix_truncation`; `SOTA-11` | `security_regression_v040::rt31_worm_rejects_empty_chain_and_prefix_truncated_subchain` |
| **`RT-32`** | **P1** | `W2-B` | `src/sanitizer.rs::scrub_secrets_linear`, `neutralize_markdown_and_zero_html`, `validate_schema_node` | `SanitizerOrdering.raw_byte_cap_linear_bound`, `nonce_spotlighting_unforgeable_balance` | `security_regression_v040::rt32_sanitizer_linear_time_zero_html_ref_links_aws_slash_and_deep_schema` |
| **`RT-33`** | **P2** | `W0-A`, `W3-A` | `src/types.rs::CanonicalOrigin`; `src/policy.rs::PinnedToolRegistry`; `src/cdp.rs` | `ToolAndOriginGuard.origin_quotient_pin_uniqueness` (`kani_principal_and_origin_canonical_idempotence`) | `security_regression_v040::rt33_origin_rejects_paths_forbidden_ports_and_case_port443_aliasing` |
| **`RT-34`** | **P2** | `W0-A`, `W3-A` | `src/types.rs::CanonicalCallerId`; `src/main.rs::load_policy_from_env`, `dispatch_mcp_tool` | `ToolAndOriginGuard.canonical_caller_exclusion_total`; `SOTA-07` | `security_regression_v040::rt34_mcp_enforces_canonical_caller_gate_across_all_15_tools` |
| **`RT-35`** | **P2** | `W0-A`, `W3-A/C/D` | `src/types.rs::BoundedLruMap`; `src/main.rs::read_bounded_jsonrpc_line`; `src/cdp.rs`; `src/a2a.rs`; `src/reputation.rs` | Bounded state & deadline termination invariants | `security_regression_v040::rt35_stdio_4mib_cap_lru_bounds_and_cdp_wall_clock_deadlines` |
| **`RT-36`** | **P2** | `W3-C` | `src/sales.rs::X402Challenge`, `X402PaymentProof`, `X402ReplayLedger` | `MandateAndA2aGate` `x402` resource/version/nonce freshness lemmas | `security_regression_v040::rt36_x402_enforces_resource_uri_header_version_iat_and_replay_ledger` |
| **`RT-37`** | **P2** | `W3-C` | `src/sales.rs::IdempotencyLedger`, `verify_ap2_checkout_gate` | `MandateAndA2aGate` tenant-scoped commit-after-seal lemma | `security_regression_v040::rt37_idempotency_tenant_scoped_no_hash_oracle_and_commit_after_seal` |
| **`RT-38`** | **P2** | `W3-C` | `src/sales.rs::reject_confused_deputy_metadata`, `validate_external_https_url`; `src/a2a.rs::AgentCard::validate` | Depth-16 metadata & RFC-private-IP SSRF rejection | `security_regression_v040::rt38_blocks_private_ip_ssrf_deep_callback_metadata_and_ctrl_headers` |
| **`RT-39`** | **P2** | `W3-E` | `src/evals.rs::lint_webmcp_tool_surface`, `match_single_pattern_branch`, `evaluate_trajectory` | Non-masking static security linter & `16 KiB` Thompson bound | `security_regression_v040::rt39_linter_reports_masked_poisoning_shadow_tools_and_failed_steps` |
| **`RT-40`** | **P2** | `W3-D` | `src/reputation.rs::ReputationTrustPolicy::effective_max_autonomous_discount_bps`, `require_minimum_reputation` | `SybilAndSlashing.khop_wash_ring_zero_trust_and_zero_discount` | `security_regression_v040::rt40_reputation_policy_zeroes_wash_discount_and_decouples_buyer_floor` |
| **`RT-41`** | **P2** | `W3-A`, `W3-D` | `src/main.rs` (`u128` anchor); `src/negotiation.rs::SalesGovernancePolicy`, `resume_hitl_escalated_move` | `Types.u128_anchor_and_doa_no_overflow` (`kani_gross_doa_4tier_monotonicity_u64`) | `security_regression_v040::rt41_negotiation_u128_anchor_tax_corridor_deadlock_and_doa_hitl_resume` |
| **`RT-42`** | **P2** | `W3-B`, `W3-D` | `src/yaml_safe.rs::parse_safe_skill_markdown`; `src/negotiation.rs::compute_policy_jcs_blake3` | Recomputed policy JCS digest & strict YAML scalar grammar | `security_regression_v040::rt42_recomputes_policy_digest_scans_skill_body_and_rejects_yaml_octals` |
| **`RT-43`** | **P2** | `W3-B` | `src/producer.rs::validate_form_action_path`; `src/skills.rs::handle_prompts_get` | WHATWG backslash/DOM-clobbering & `SEP-2640` prompt arg guards (`SOTA-07`) | `security_regression_v040::rt43_producer_blocks_backslash_action_clobbering_and_prompt_injection` |
| **`RT-44`** | **P2** | `W0-B`, `W3-B` | `src/attestation.rs::Ed25519Identity` (`Zeroizing`); `src/sanitizer.rs::validate_output_schema_inner` | Fail-closed Draft 2020-12 `outputSchema` `2,048`-step evaluator | `security_regression_v040::rt44_zeroizes_short_seeds_and_fails_closed_on_ref_combinator_schemas` |
| **`RT-45`** | **P3** | `W0-B`, `W3-E` | `src/simulations.rs::run_b2b_rfp_simulation`; `src/evals.rs::DeterministicSalesSandbox` | `MandateAndA2aGate.explicit_jws_typ_domain_separation` (`webmcp-simulation-receipt+jws`) | `security_regression_v040::rt45_simulation_receipts_rejected_by_prod_ledger_and_sandbox_checked` |
| **`RT-46`** | **P3** | `W3-A` | `src/cdp.rs::LoopbackCdpClient::connect`, `read_server_ws_message`, `sha1_digest` | RFC 6455 SHA-1 handshake & `FIN=0` continuation reassembly | `security_regression_v040::rt46_cdp_verifies_sec_websocket_accept_and_reassembles_fragments` |
| **`RT-47`** | **P3** | `W0-A`, `W2-A`, `W3-B` | `src/lib.rs::WebMcpAuditReceipt::seal`; `src/skills.rs::McpProtocolVersion`; `Cargo.toml`; launcher `.mjs` | Length-prefixed v2 receipt domain & strict `YYYY-MM-DD` version order | `security_regression_v040::rt47_length_prefixed_audit_seal_strict_mcp_version_and_skill_err_prop` |
| **`RT-48`** | **P3** | `W3-B`, `W4-C` | `src/jcs.rs::StrictIJsonVisitor`; `src/verified_kernel.rs` (`#[cfg(kani)]`); `proofs/README.md` | `SOTA-05` RFC 7493 I-JSON + 8 Kani harnesses + 10k `proptest` DRT oracle | `lean_differential_oracle::rt48_jcs_rejects_dup_keys_depth33_unsafe_ints_and_passes_lean_drt` |
| **`RT-49`** | **P3** | `W4-D` | `tests/security_regression_v040.rs` + all 6 existing `tests/*.rs` integration suites | Full 49-finding negative-path & signed-fixture CI lock-in | `security_regression_v040::rt49_no_unsigned_hitl_or_mock_ws_accepted_in_integration_suites` |
