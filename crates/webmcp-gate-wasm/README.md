# `webmcp-gate-wasm`

WASM32-verified, zero-I/O pure-Rust cryptographic edge verifier for [`webmcp-gate`](../../README.md).

Designed for Cloudflare Workers, Fastly Compute, Deno Deploy, browser WebWorkers, and WASI sandboxes:
- `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`
- Zero `std::fs`, zero `std::net`, zero `std::process`, zero ambient wall-clock syscalls
- Compiles cleanly on native hosts, `wasm32-wasip1`, and `wasm32-unknown-unknown` (via `getrandom/js`)
- Strict RFC 7493 I-JSON ingress (rejects duplicate keys, NUL keys, trailing tokens, and depth > 32)

## Exported Verifiers

| Function | Purpose |
| --- | --- |
| `verify_jcs_canonical_digest(json_str, expected_blake3_hex)` | Parses strict I-JSON, canonicalizes via RFC 8785 JCS, and constant-time compares lowercase BLAKE3 hex. |
| `verify_signed_agent_card_json(agent_card_json, expected_pub_key_hex)` | Validates Google A2A v1.0 `AgentCard` invariants and verifies its Ed25519 detached JWS (`a2a-agent-card+jws`). |
| `verify_negotiation_proposal_jws(proposal_json, expected_pub_key_hex)` | Verifies checked minor-unit arithmetic and Ed25519 detached JWS (`a2a-negotiation-proposal+jws`). |
| `verify_signed_audit_receipt_json(receipt_json, expected_pub_key_hex)` | Verifies production `SignedAuditReceipt` Ed25519 signature (`webmcp-audit-receipt+jws`) and dual SHA-256 / BLAKE3 bindings. |
| `verify_cart_mandate_dual_signatures_json(cart_json, merchant_pub_key_hex, buyer_pub_key_hex)` | Verifies AP2 `CartMandate` checked minor-unit arithmetic and dual Merchant + Buyer Ed25519 signatures (plus `verify_cart_mandate_dual_signatures_at_json` for explicit edge clocks). |
| `verify_edge_request_json(request_json)` | Single JSON-in / JSON-out FFI & WASM boundary dispatcher returning serialized `EdgeVerificationReport`. |

## Verification Commands

```bash
cargo fmt --manifest-path crates/webmcp-gate-wasm/Cargo.toml -- --check
cargo clippy --manifest-path crates/webmcp-gate-wasm/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/webmcp-gate-wasm/Cargo.toml
cargo check --manifest-path crates/webmcp-gate-wasm/Cargo.toml --target wasm32-wasip1
cargo check --manifest-path crates/webmcp-gate-wasm/Cargo.toml --target wasm32-unknown-unknown
```
