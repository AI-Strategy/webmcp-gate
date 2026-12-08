# `webmcp-gate-wasm`

WASM32-verified, zero-I/O pure-Rust cryptographic edge verifier (`cdylib` + `rlib`) for [`webmcp-gate`](../../README.md).

Designed for Cloudflare Workers, Fastly Compute, Deno Deploy, browser WebWorkers, and WASI sandboxes:
- `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`
- Zero `std::fs`, zero `std::net`, zero `std::process`, zero ambient wall-clock syscalls
- Mandatory non-zero `now_unix` on all time-bounded verifiers (`RT2-03`)
- Explicit `receipt.admitted == true` enforcement on production `SignedAuditReceipt`s (`RT2-03`)
- Full AP2 Mandate Triplet kernel parity via `verified_kernel::decide_ap2_settlement` & `decide_ap2_settlement_three_tier` (`RT2-03`, `RT2-36`)
- Safe `cdylib` C-ABI buffered FFI exports (`RT2-44`)
- Strict RFC 7493 I-JSON ingress (rejects duplicate keys, NUL keys, trailing tokens, and depth > 32)

## Exported Verifiers

| Function | Purpose |
| --- | --- |
| `verify_jcs_canonical_digest(json_str, expected_blake3_hex)` | Parses strict I-JSON, canonicalizes via RFC 8785 JCS, and constant-time compares lowercase BLAKE3 hex. |
| `verify_signed_agent_card_json(agent_card_json, expected_pub_key_hex)` | Validates Google A2A v1.0 `AgentCard` invariants and verifies its Ed25519 detached JWS (`a2a-agent-card+jws`). |
| `verify_negotiation_proposal_jws(proposal_json, expected_pub_key_hex, now_unix)` | Enforces mandatory non-zero `now_unix` non-expiry, checked minor-unit arithmetic, and Ed25519 detached JWS (`a2a-negotiation-proposal+jws`), returning `proposal_hash_sha256`. |
| `verify_signed_audit_receipt_json(receipt_json, expected_pub_key_hex)` | Verifies production `SignedAuditReceipt` Ed25519 signature (`webmcp-audit-receipt+jws`), dual SHA-256 / BLAKE3 bindings, and enforces `admitted == true` (plus `verify_signed_audit_receipt_against_payload_json`). |
| `verify_cart_mandate_dual_signatures_at_json(cart_json, merchant_pub_key_hex, buyer_pub_key_hex, now_unix)` | Enforces mandatory non-zero `now_unix`, distinct keys, external HTTPS origin, PCI-DSS PAN/SAD scan, and dual Merchant + Buyer Ed25519 signatures, returning `checkout_hash_sha256`. |
| `verify_ap2_mandate_triplet_edge_json(req)` | Full Layer 1–3 AP2 triplet verifier invoking `verified_kernel::decide_ap2_settlement` / `decide_ap2_settlement_three_tier`. |
| `verify_edge_request_json(request_json)` | Single JSON-in / JSON-out FFI & WASM boundary dispatcher returning serialized `EdgeVerificationReport`. |
| `webmcp_edge_{abi_version,req_reset,req_push_byte,verify_buffered,resp_len,resp_read_byte}` | Panic-free, `#![forbid(unsafe_code)]` `cdylib` C-ABI exports over a bounded 1 MiB request buffer. |

## Verification Commands

```bash
cargo fmt --manifest-path crates/webmcp-gate-wasm/Cargo.toml -- --check
cargo clippy --manifest-path crates/webmcp-gate-wasm/Cargo.toml --all-targets --locked -- -D warnings
cargo test -p webmcp-gate-wasm --locked
```
