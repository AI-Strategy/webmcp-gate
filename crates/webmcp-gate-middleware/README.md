# `webmcp-gate-middleware`

Framework-agnostic pure-Rust HTTP middleware adapter for [`webmcp-gate`](../../README.md) — **zero `tokio`, `hyper`, `axum`, or `actix-web` dependencies**.

## What It Enforces

- **Chrome WebMCP Origin Trial `4163014905550602241` (1P vs. 3P Split):** Emits the `Origin-Trial` HTTP header strictly for `OriginTrialDeliveryMode::FirstPartyOrigin` and serves the compliant external `<script src>` programmatic `<meta>` loader on `third_party_loader_path` (`/webmcp-ot-loader.js`) for `OriginTrialDeliveryMode::ThirdPartyExternalScript`.
- **Zero-Trust `Permissions-Policy` Isolation:** Emits `Permissions-Policy: tools=(self ...)` on storefront routes with validated `https://` delegated iframe origins, and forces `Permissions-Policy: tools=()` (with `Origin-Trial` unconditionally stripped) on `locked_down_prefixes` (default: `/admin`, `/security`, `/auth`).
- **Well-Known Discovery Surfaces:** Directly serves Google A2A v1.0 `/.well-known/agent-card.json` and canonical `UCP-E-000006` `/.well-known/ucp` (`dev.ucp.common.payment.ap2_mandate`, `EXT_UCP_REFERENCE_2026`, `EXT_AP2_A2A_V1`, optional `EXT_X402_V2`) with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Fail-Closed A2A RPC Gate:** Enforces `POST`-only (`405`), `max_body_bytes` (`413`), and `X-A2A-Extensions` negotiation via `webmcp_gate::a2a::negotiate_a2a_extensions` on `/a2a/v1/rpc`.

## Quick Example

```rust
use webmcp_gate::producer::OriginTrialDeliveryMode;
use webmcp_gate_middleware::{
    SellerHttpRequestRef, SellerMiddlewareConfig, SellerRouteDecision, evaluate_seller_request,
};

let mut cfg = SellerMiddlewareConfig::new("Acme Sales", "https://shop.acme.example");
cfg.origin_trial = Some(OriginTrialDeliveryMode::FirstPartyOrigin {
    tokens: vec!["<base64-origin-trial-token>".to_string()],
});

let decision = evaluate_seller_request(
    &cfg,
    &SellerHttpRequestRef {
        method: "GET",
        path: "/.well-known/ucp",
        content_length: None,
        origin_header: None,
        a2a_extensions_header: None,
    },
)?;

if let SellerRouteDecision::ServeUcpDiscovery { status, headers, body_json } = decision {
    // Attach `headers.to_header_pairs()` and return `(status, body_json)` in any HTTP framework.
    assert_eq!(status, 200);
    assert!(body_json.contains("UCP-E-000006"));
}
# Ok::<(), webmcp_gate::error::WebMcpGateError>(())
```

## Verification

```bash
cargo fmt --manifest-path crates/webmcp-gate-middleware/Cargo.toml -- --check
cargo clippy --manifest-path crates/webmcp-gate-middleware/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/webmcp-gate-middleware/Cargo.toml
```
