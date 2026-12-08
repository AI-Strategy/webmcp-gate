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
