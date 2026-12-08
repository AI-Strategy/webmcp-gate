# `webmcp-gate-middleware`

Framework-agnostic pure-Rust HTTP middleware adapter for [`webmcp-gate`](../../README.md) — **zero `tokio`, `hyper`, `axum`, or `actix-web` dependencies**.

## What It Enforces

- **Kernel-Backed `CanonicalRoutePath` (`RT2-04`, `RT2-36`):** Routes every incoming path through `verified_kernel::canonicalize_and_classify_route_path`, percent-decoding RFC 3986 §2.3 unreserved bytes (`/%61dmin`, `/%73ecurity`, `/%61uth`) before locked-down prefix checks and rejecting encoded reserved delimiters (`%2f`, `%5c`), matrix parameters (`;`), backslashes, and `.`/`..` traversal segments fail-closed (`400 INVALID_PATH`).
- **Strict `Origin` Allowlisting & Bounded `POST` Bodies (`RT2-04`):** Validates `Origin` headers against `seller_origin` and `allowed_cors_origins` (`403 ORIGIN_NOT_ALLOWED`), and rejects body-bearing `POST`/`PUT`/`PATCH` requests omitting `Content-Length` with `411 LENGTH_REQUIRED`.
- **Chrome WebMCP Origin Trial `4163014905550602241` (1P vs. 3P Split) & CORP (`RT2-22`):** Emits `Origin-Trial` strictly for `FirstPartyOrigin`, serves `/webmcp-ot-loader.js` with `Cross-Origin-Resource-Policy: cross-origin`, and locks down `/admin`, `/security`, `/auth`, `/.well-known/*`, and `/a2a/v1/rpc` with `Permissions-Policy: tools=()`, `Cross-Origin-Resource-Policy: same-origin`, and `Content-Security-Policy: frame-ancestors 'none'`.
- **Stateful `SellerGateMiddleware` (`RT2-04`, `RT2-36`):** Serves Ed25519-signed `AgentCard`s, validates `POST /a2a/v1/rpc` bodies via RFC 7493 `parse_strict_ijson_slice`, verifies RFC 9449 DPoP proofs with `jti` anti-replay, and enforces `forbidden_callers` + `OwaspGuard` (`CallerRateLimiter`, `SecurityCircuitBreaker`, `RogueAgentWatchdog`, and `verified_kernel::decide_owasp_guard_admission`).

## Verification

```bash
cargo fmt --manifest-path crates/webmcp-gate-middleware/Cargo.toml -- --check
cargo clippy --manifest-path crates/webmcp-gate-middleware/Cargo.toml --all-targets --locked -- -D warnings
cargo test -p webmcp-gate-middleware --locked
```
