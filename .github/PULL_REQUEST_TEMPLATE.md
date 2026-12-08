## Summary

<!-- Briefly describe what this PR changes and why. -->

## Architectural & Security Rationale

<!-- Explain key trade-offs, invariants preserved, or any updates to docs/ or proofs/. -->

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`)
- [ ] `cargo test --all-targets` passes
- [ ] `node --check plugin/scripts/webmcp-gate-launcher.mjs` passes (if plugin files changed)
- [ ] `lake --dir proofs build` & `python3 scripts/verify_zero_axioms.py` pass (if kernel or proof files changed)
- [ ] Zero PII, real secrets, or machine-local workstation paths introduced
- [ ] Contribution complies with Apache License, Version 2.0 ([LICENSE](./LICENSE), Section 5)
