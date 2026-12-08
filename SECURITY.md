# Security Policy

## Supported Versions

Security fixes and formal-verification updates are maintained on the latest minor release line:

| Version | Supported | Notes |
| :--- | :---: | :--- |
| **`0.5.x`** | Yes | Current release line (`webmcp-gate serve`, `webmcp-gate-middleware`, `webmcp-gate-wasm`, W3C WebMCP multi-browser parity, 16 universal-caller-gated MCP tools, 252-theorem Lean 4 Verified Security Kernel). |
| **`0.4.x`** | Security Fixes | Verified Security Kernel (`252` zero-`sorry` Lean 4 theorems, `49/49` red-team findings closed, `12/12` SOTA controls). |
| `< 0.4.0` | No | Upgrade to `v0.5.0` (or `v0.4.x`) for complete-mediation capability witnesses, isolated-world WebMCP isolation, server-sealed Behavioral-DP negotiation, and descriptor-pinned binary launching. |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, report vulnerabilities privately through **GitHub Private Vulnerability Reporting**:

- **Submit an Advisory:** https://github.com/AI-Strategy/webmcp-gate/security/advisories/new

### What to Include
To help us triage and reproduce quickly, please include:
1. Affected crate version, commit SHA, OS, and Rust / Node / Chrome versions.
2. Affected subsystem (e.g., loopback CDP client, isolated-world WebMCP consumer, AST sanitizer / spotlighting, A2A / DPoP / UCP / AP2 sales gate, Behavioral-DP negotiation arbiter, Dinic max-flow KYA reputation ledger, Safe YAML parser, Lean 4 Verified Security Kernel, or descriptor-pinned plugin launcher).
3. Minimal reproduction steps, proof-of-concept payload, or failing test case (please do **not** include real credentials, PANs, private keys, or PII).
4. Impact assessment (e.g., boundary bypass, schema rug-pull, secret exfiltration, signature malleability, arithmetic overflow, or Sybil bypass).

### Response Targets
- **Initial acknowledgment:** within **72 hours**.
- **Triage & severity assessment:** within **7 days**.
- **Fix & coordinated disclosure:** Critical and High issues are prioritized for immediate patch release alongside regression tests in `tests/security_regression_v040.rs` (or the current release regression suite) and Lean 4 kernel proofs where applicable.

---

## Architectural Security Guarantees (`v0.4.0`)

`webmcp-gate` is engineered as a fail-closed, pure-Rust zero-trust boundary:

- **Memory & Panic Safety:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, `Zeroizing` secret custody, and checked integer arithmetic (zero floats) in all financial, governance, and reputation code paths.
- **Complete Mediation:** Side-effecting transitions require unforgeable compile-time capability witnesses minted solely by `src/verified_kernel.rs`, backed by **252 zero-`sorry`, zero-axiom Lean 4.20 theorems**, **10,500+ differential oracle `proptest` vectors**, and **8 Kani CBMC harnesses**.
- **Loopback-Only Transport & Descriptor-Pinned Binary Launch:** Connects strictly to `127.0.0.1` / `[::1]` CDP endpoints, rejects reserved host ports (`3000`, `5432`, `7474`, `7687`, `8080`), and launches `${PLUGIN_ROOT}/bin/webmcp-gate[.exe]` via `O_NOFOLLOW` descriptor-streamed SHA-256 + Ed25519 manifest verification (`plugin/bin/webmcp-gate-manifest.json`).
- **Audit Documentation:** Full security audit findings, hardening logs, and architecture decisions are published under [`docs/security/`](./docs/security) and [`docs/architecture/ARCHITECTURE_v4.0.md`](./docs/architecture/ARCHITECTURE_v4.0.md).
