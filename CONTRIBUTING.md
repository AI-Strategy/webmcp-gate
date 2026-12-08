# Contributing to `webmcp-gate`

Thank you for contributing to **`webmcp-gate`**! Because this crate acts as a zero-trust browser, cryptographic commerce, and formal-assurance security gate, all pull requests are held to strict safety, determinism, and hygiene standards.

---

## License & Attribution

By submitting a contribution to this repository, you agree that your contribution is licensed under the **Apache License, Version 2.0** (see [LICENSE](./LICENSE), Section 5 — *Submission of Contributions*) and [NOTICE](./NOTICE).

---

## Non-Negotiable Engineering Invariants

1. **Zero `unsafe` & Zero Panics:**
   - `#![forbid(unsafe_code)]` is enforced crate-wide.
   - `clippy::unwrap_used = "deny"` and `clippy::expect_used = "deny"` are enforced across all targets (including tests). Use `Result` / `?` or explicit error handling everywhere.
2. **Checked Integer Arithmetic Only:**
   - Never use IEEE-754 floating-point numbers (`f32` / `f64`) in financial totals, margins, governance rules, or reputation scoring. Use `u64` / `u128` minor units and basis points with checked arithmetic.
3. **Complete Mediation & Fail-Closed Defaults:**
   - Never bypass `src/verified_kernel.rs` capability witnesses, `UCP-E-000006` `security_locked` latches, `PinnedToolRegistry` rug-pull checks, or universal 15-tool caller gating.
   - Every new policy flag or environment variable must default to the safest fail-closed posture.
4. **Lean Pure-Rust Dependency Footprint:**
   - Do not introduce async runtimes (`tokio`), TLS/OpenSSL C bindings, or full YAML 1.2 parsers. Keep the dependency tree minimal and pure Rust.
5. **Zero PII, Secrets, or Local Workstation Paths:**
   - Never commit personal emails, real API keys, real payment instruments, or machine-local workstation paths (such as absolute home or drive directories). Use RFC 2606 `.example` domains and synthetic test fixtures only.

---

## Local Verification Checklist

Before opening a pull request, run the full local quality gate:

```bash
# 1. Rust formatting & strict Clippy
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# 2. Full Rust test suite (unit, integration, E2E MCP, 55-case security regression)
cargo test --all-targets

# 3. Plugin launcher & manifest validation
node --check plugin/scripts/webmcp-gate-launcher.mjs

# 4. CLI smoke checks (deterministic, zero external API keys required)
cargo run -- doctor
cargo run -- lint
cargo run -- eval
cargo run -- simulate all
```

If you modify `src/verified_kernel.rs`, financial/negotiation/reputation invariants, or `proofs/*.lean`, also run the Lean 4 formal-assurance pipeline:

```bash
lake --dir proofs build
python3 scripts/verify_zero_axioms.py
WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --all-targets
```

---

## Pull Request Process

1. Fork the repository and create a descriptive topic branch (e.g., `fix/cdp-frame-limit` or `feat/ap2-receipt-field`).
2. Keep PRs focused and include targeted unit/regression tests covering both happy paths and adversarial edge cases.
3. Document *why* architectural or security trade-offs were made (update relevant docs in `docs/` or `proofs/README.md` when behavior changes).
4. Ensure all GitHub Actions checks (**Formal Assurance & Differential Verification** and **Cross-Platform CI**) pass with zero warnings.

---

## Security Issues

For suspected security vulnerabilities, **do not open a public issue or PR**. Follow [SECURITY.md](./SECURITY.md) to submit a private advisory.

---

## Tokens, Credentials & Publishing Guide (Zero-Secrets OSS Policy)

**No tokens, API keys, or private signing keys are ever committed to this repository.** All credentials live strictly outside Git (in local environment variables, local user credential files, or encrypted GitHub Actions Secrets).

### 1. End Users (Installing & Running `webmcp-gate`)
- **Core CLI, MCP Server, HTTP `serve`, Simulations & Evals:** **Zero tokens required.** Install via `cargo install webmcp-gate`, download a prebuilt archive from GitHub Releases, or build from source with `cargo build --release`.
- **Optional — Chrome WebMCP Origin Trial (`4163014905550602241`) for Public Storefronts:**
  - Not needed for local dev (launch Chrome with `--enable-features=WebMCP --remote-debugging-port=9222`).
  - For public HTTPS origins, register your own domain at `https://developer.chrome.com/origintrials/#/register_trial/4163014905550602241` and pass your token into `webmcp_gate::producer::OriginTrialDeliveryMode` (or `webmcp-gate-middleware`) via runtime config/env vars.
- **Optional — Live Gemini Decisions / Negotiator (`GEMINI_API_KEY`):**
  - Not needed for offline deterministic tests, `decide --dry-run`, or `cargo run --example gemini_a2a_negotiator_demo`.
  - To enable live Gemini API calls, create a key in Google AI Studio and export it in your shell (never commit it):
    - **Windows PowerShell:** `$env:GEMINI_API_KEY = "<your-key>"`
    - **macOS / Linux:** `export GEMINI_API_KEY="<your-key>"`

### 2. Maintainers (Publishing Releases to GitHub & `crates.io`)
- **GitHub Releases (`v*.*.*` tags):** Pushing a version tag triggers `.github/workflows/release.yml` to build all 4 platform binaries (`win32-x64`, `linux-x64`, `darwin-arm64`, `darwin-x64`). To enable Ed25519 manifest signing in CI, store your PKCS#8 private key in GitHub **Settings -> Secrets and variables -> Actions** as `WEBMCP_GATE_RELEASE_SIGNING_KEY_PEM`.
- **Publishing to `crates.io` (Local or CI):**
  1. Sign in at `https://crates.io/settings/tokens` and create an API token with `publish-new` and `publish-update` scopes.
  2. Either run `cargo login` locally (saves to `~/.cargo/credentials.toml`, outside this repo) **or** store the token in GitHub Actions Secrets as `CARGO_REGISTRY_TOKEN`.
  3. Publish in workspace dependency order (root crate first, then companions once indexed):
     ```bash
     cargo publish -p webmcp-gate
     cargo publish -p webmcp-gate-middleware
     cargo publish -p webmcp-gate-wasm
     ```
