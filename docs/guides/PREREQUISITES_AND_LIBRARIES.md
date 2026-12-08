# Prerequisites & Required Libraries (`webmcp-gate v0.5.1`)

This reference documents every operating system requirement, toolchain, runtime, Rust crate, feature flag, and optional verification library needed to build, run, integrate, or formally verify **`webmcp-gate`**.

> **Minimal-Footprint Guarantee:** The default `webmcp-gate` build is **100% pure Rust** (`#![forbid(unsafe_code)]`) with **12 direct crates**, **zero async runtime (`tokio`)**, **zero C/ASM build scripts**, **zero OpenSSL/TLS libraries**, **zero `npm` packages**, and **zero external LLM API keys**.

---

## 1. Supported Platforms & Targets

| Platform / Target | Prebuilt Release Archive | Native Build | Antigravity Plugin | WASM Edge (`webmcp-gate-wasm`) |
| :--- | :---: | :---: | :---: | :---: |
| **Windows (`x86_64` / `win32-x64`)** | Yes | Yes | Yes | Cross-compile |
| **Linux (`x86_64` / `linux-x64`)** | Yes | Yes | Yes | Cross-compile |
| **macOS Apple Silicon (`darwin-arm64`)** | Yes | Yes | Yes | Cross-compile |
| **macOS Intel (`darwin-x64`)** | Yes | Yes | Yes | Cross-compile |
| **WASI (`wasm32-wasip1`)** | — | — | — | Native target |
| **Browser / Edge (`wasm32-unknown-unknown`)** | — | — | — | Native target |

---

## 2. Prerequisites by Use Case

Only install what matches your workflow:

| Workflow | Required Prerequisites | Optional Prerequisites |
| :--- | :--- | :--- |
| **Run Prebuilt CLI / MCP / `serve` Binary** | Supported OS (`win32-x64`, `linux-x64`, `darwin-arm64`, `darwin-x64`) | WebMCP browser (only for live CDP discovery) |
| **Build from Source / Embed Rust Crates** | Rust `>= 1.100` (Edition `2024`, Cargo `resolver = "3"`) | `rustfmt`, `clippy` |
| **Run as Google Antigravity Plugin** | `webmcp-gate` binary + **Node.js `>= 18`** (`22+` recommended, zero `npm` packages) | WebMCP browser |
| **Live Browser WebMCP (`document.modelContext`)** | Chromium browser with WebMCP support (Chrome `149+`, Edge `150+`, Brave `1.102.2+`, or `@w3c/webmcp-polyfill`) on loopback CDP (`127.0.0.1` / `[::1]`) | Chrome (`4163014905550602241`) or Edge (`0b76fe60-b266-458e-a285-04e375c0c31a`) Origin Trial token for public HTTPS sites |
| **Live `gemini-decision-1` API (`--features gemini-decisions`)** | Rust `>= 1.100`, OS native TLS (`libssl-dev` + `pkg-config` on Linux), `GEMINI_API_KEY` env var | — |
| **Build `webmcp-gate-wasm` Edge Verifier** | Rust `>= 1.100` + `wasm32-wasip1` and/or `wasm32-unknown-unknown` targets | — |
| **Lean 4 Formal Proofs & Differential Oracle** | `elan` + Lean `4.20.0` (`leanprover/lean4:v4.20.0`) + Python `>= 3.10` (stdlib only) | — |
| **Kani CBMC Bit-Precise Verification** | `kani-verifier` (`cargo kani setup`) on Linux/macOS, or **Docker Desktop** on Windows (`scripts/run_kani_docker.ps1`) | — |
| **Supply-Chain Audits (CI Parity)** | `cargo-audit` + `cargo-deny` | — |
| **Re-render Simulation Charts (`docs/assets/`)** | Python `>= 3.10` + `matplotlib` + `numpy` | — |

---

## 3. Core Toolchains & System Libraries

### 3.1 Rust Toolchain (Required for Source Builds)
- **Minimum Supported Rust Version (MSRV):** `1.100`
- **Rust Edition:** `2024`
- **Cargo Resolver:** `3`
- **Recommended Components:** `rustfmt`, `clippy`
- **Optional WASM Targets (for `webmcp-gate-wasm`):**
  ```bash
  rustup target add wasm32-wasip1 wasm32-unknown-unknown
  ```

### 3.2 Node.js Runtime (Required for Antigravity Plugin & Manifest Signing)
- **Version:** Node.js `>= 18` (`v22+` LTS recommended; CI runs Node `22`)
- **External `npm` Dependencies:** **None (`0` packages).** Both `plugin/scripts/webmcp-gate-launcher.mjs` (`O_NOFOLLOW` descriptor-pinned SHA-256 + Ed25519 binary launcher) and `scripts/sign_release_manifest.mjs` use strictly Node.js standard built-in modules (`node:fs`, `node:crypto`, `node:path`, `node:child_process`).

### 3.3 System C / TLS Libraries
- **Default Build (`--features full`):** **Zero system C or TLS libraries required.** Networking uses pure Rust `std::net::TcpStream` / `std::net::TcpListener` strictly on loopback (`127.0.0.1` / `[::1]`).
- **Opt-In Live Gemini Decisions Build (`--features gemini-decisions`):** Enables `ureq` with `native-tls`:
  - **Windows:** Built-in Windows Schannel (no extra install).
  - **macOS:** Built-in Apple Security.framework (no extra install).
  - **Linux (Debian/Ubuntu):** Requires `pkg-config` and `libssl-dev` (`sudo apt-get install -y pkg-config libssl-dev`).

### 3.4 W3C WebMCP Browser (Optional — Live Discovery Only)
- **Google Chrome `149+`** (Origin Trial ID `4163014905550602241`, or local `--enable-features=WebMCP`)
- **Microsoft Edge `150+`** (Origin Trial ID `0b76fe60-b266-458e-a285-04e375c0c31a`)
- **Brave `1.102.2+`**
- **Polyfill fallback:** `@w3c/webmcp-polyfill`
- **CDP Requirement:** Must bind DevTools strictly to loopback (`--remote-debugging-address=127.0.0.1 --remote-debugging-port=9222`).

---

## 4. Rust Crate & Library Inventory

### 4.1 Core `webmcp-gate` Direct Dependencies (`Cargo.toml`)

All 12 default dependencies are pure Rust and license-audited via [`deny.toml`](../../deny.toml):

| Crate | Version | Features | Role in `webmcp-gate` |
| :--- | :---: | :--- | :--- |
| `base64` | `0.22` | default | Base64url encoding/decoding for JWS, DPoP, AP2 mandates, and `AdaptiveBase64Nonce` spotlighting |
| `blake3` | `1.8` | `pure`, `std` *(no default C/ASM)* | RFC 8785 JCS 8-field tool pinning, `WebMcpAuditReceipt` v2 sealing, Merkle-WORM trees, keyed-BLAKE3 capability tokens & Behavioral-DP jitter |
| `ed25519-dalek` | `3.0` | `fast`, `zeroize` *(no default)* | Detached JWS signatures for `AgentCard`, AP2 mandates, `NegotiationProposal`, `SignedAuditReceipt`, and KYA attestations |
| `getrandom` | `0.2` | default | OS CSPRNG for 128-bit spotlighting nonces, ephemeral Ed25519 master seeds, and anti-replay nonces |
| `hex` | `0.4` | default | Canonical lowercase 64-char hex digest formatting (`CanonicalHex64`) |
| `serde` | `1.0` | `derive` | Strict schema serialization/deserialization (`#[serde(deny_unknown_fields)]`) |
| `serde_json` | `1.0` | `float_roundtrip` | JSON-RPC 2.0, RFC 8785 JCS canonicalization, and streaming RFC 7493 `StrictIJsonVisitor` |
| `sha2` | `0.10` | default | SHA-256 digests for `SEP-2640` skill pinning, RFC 9449 DPoP `ath` bindings, and SHA-1/SHA-256 protocol checks |
| `thiserror` | `2.0` | default | Structured 48-variant `WebMcpGateError` taxonomy (`http_status_code`, `jsonrpc_error_code`, `error_code_slug`) |
| `unicode-normalization` | `0.1` | default | UAX #15 NFKC normalization in `src/unicode_guard.rs` |
| `unicode-security` | `0.1` | default | UTS #39 `skeleton()` confusable/homoglyph detection for tool shadow-overlap and OWASP ASI07 DLP |
| `zeroize` | `1.8` | `derive` | Memory zeroization of Ed25519 private seeds (`IdentityCustodyProvider`) and sensitive key material |

### 4.2 Optional & Dev Dependencies

| Crate | Version | Scope | Role |
| :--- | :---: | :--- | :--- |
| `ureq` | `2.12` | Optional (`--features gemini-decisions`, `native-tls`) | Synchronous HTTPS client for opt-in Google `gemini-decision-1` (`v1beta/decisions`) calls |
| `proptest` | `1.6` | `[dev-dependencies]` | Property-based fuzzing (`parser_proptest_fuzz`, `negotiation_kernel_proptest_fuzz`) and 10,500+ Rust-vs-Lean differential oracle vectors |

### 4.3 Companion Workspace Crates

| Workspace Crate | Path | Dependencies | Purpose |
| :--- | :--- | :--- | :--- |
| **`webmcp-gate-middleware`** | `crates/webmcp-gate-middleware` | `webmcp-gate` (`core-verify, producer`), `serde`, `serde_json` | Framework-agnostic Seller HTTP middleware (Origin Trial headers, `Permissions-Policy`, `/.well-known/agent-card.json`, `/.well-known/ucp`) |
| **`webmcp-gate-wasm`** | `crates/webmcp-gate-wasm` | `webmcp-gate` (`core-verify, negotiation`), `serde`, `serde_json`, `getrandom` (`js` on `wasm32-unknown-unknown`) | Zero-I/O cryptographic edge verifier for `wasm32-wasip1` and `wasm32-unknown-unknown` |

### 4.4 Intentionally Excluded Libraries (Zero-Bloat Security Policy)

Per [`CONTRIBUTING.md`](../../CONTRIBUTING.md), `webmcp-gate` **forbids** adding the following to default builds:
- Async runtimes (`tokio`, `async-std`, `smol`)
- Heavy HTTP/web stacks (`hyper`, `axum`, `reqwest`)
- Full YAML 1.2 parsers (`serde_yaml`, `yaml-rust`) — replaced by bomb-proof `src/yaml_safe.rs`
- C/OpenSSL/FFI bindings in default features (`unsafe_code = "forbid"`)

---

## 5. Cargo Feature Flags (`webmcp-gate`)

Embed `webmcp-gate` with `--no-default-features` to compile only the modules you need:

| Feature Flag | Implies | What It Enables |
| :--- | :--- | :--- |
| `default` / `full` | All features except `gemini-decisions` | Full CLI binary (`src/main.rs`) + all 22 library modules |
| `core-verify` | `unicode-guard` | Verified Security Kernel, JCS/I-JSON, Ed25519 attestation, Merkle-WORM, A2A, AP2 sales, reputation, OWASP guards, Safe YAML |
| `unicode-guard` | — | UTS #39 homoglyph & NFKC canonicalization guards |
| `negotiation` | `core-verify` | Server-sealed Two-Brain Behavioral-DP negotiation arbiter & split-key bilateral deals |
| `producer` | `core-verify` | Seller WebMCP Origin Trial headers/meta, `Permissions-Policy`, declarative `<form toolname>`, imperative JS bundles |
| `cdp` | `core-verify` | Loopback RFC 6455 Chrome DevTools Protocol client & isolated-world discovery/invocation |
| `http-server` | `core-verify`, `producer` | Loopback `std::net::TcpListener` HTTP/A2A/SSE/MCP server (`webmcp-gate serve`) |
| `skills` | `core-verify` | `SEP-2640` MCP Skills (`skills/list`, `skills/get`, `resources/read`) & fallback prompts |
| `evals` | `core-verify` | Static WebMCP budget/security linter & zero-LLM `evals.json` runner |
| `simulations` | `core-verify`, `evals`, `negotiation`, `producer` | 4 deterministic Ed25519-sealed A2A commerce & negotiation simulations |
| `gemini-decision-core` | `core-verify`, `negotiation` | Offline `gemini-decision-1` batch builder, local classifier, and one-way safety ratchet |
| `gemini-decisions` | `gemini-decision-core`, `dep:ureq` | Opt-in live HTTPS transport to Google `v1beta/decisions` (`GEMINI_API_KEY`) |

---

## 6. Optional Formal Verification, Security Audit & Charting Tools

### 6.1 Lean 4 Formal Proof & Differential Oracle Pipeline
- **Lean Toolchain:** `leanprover/lean4:v4.20.0` (pinned in [`proofs/lean-toolchain`](../../proofs/lean-toolchain), managed via `elan`).
- **Lean Dependencies:** **Zero external libraries** (pure `Init` standard library — **no Mathlib**). Builds all 252 theorems and `webmcp-spec-oracle` in seconds.
- **Zero-Axiom Auditor:** Python `>= 3.10` (standard library only — zero `pip` packages) running [`scripts/verify_zero_axioms.py`](../../scripts/verify_zero_axioms.py).

### 6.2 Kani CBMC Bit-Precise Model Checking
- **Native (Linux / macOS):** `cargo install --locked kani-verifier && cargo kani setup`
- **Windows:** Docker Desktop running [`scripts/run_kani_docker.ps1`](../../scripts/run_kani_docker.ps1), which builds a cached `ubuntu:24.04` image containing `build-essential`, `pkg-config`, `libssl-dev`, Rust `stable`, and `kani-verifier`.

### 6.3 Supply-Chain Security Tools
```bash
cargo install cargo-audit cargo-deny
cargo audit
cargo deny check advisories licenses sources
```

### 6.4 Simulation Chart Generation (Optional Maintainer Script)
[`scripts/render_simulation_charts.py`](../../scripts/render_simulation_charts.py) regenerates PNG charts in `docs/assets/` from `target/a2a_simulation_matrix_results.json` and requires:
- Python `>= 3.10`
- `matplotlib`
- `numpy`

---

## 7. Quick Environment Verification Commands

Run these commands to confirm your local environment is ready:

```bash
# Required for source builds
rustc --version          # expect >= 1.100.0
cargo --version          # expect >= 1.100.0

# Required for Antigravity plugin launcher
node --version           # expect >= v18.0.0 (v22+ recommended)

# Optional: WASM edge verifier targets
rustup target list --installed | grep wasm32

# Optional: Lean 4 formal verification
lean --version           # expect Lean 4.20.0
lake --version
python3 --version        # expect >= 3.10
```
