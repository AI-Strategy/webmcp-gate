//! Framework-agnostic pure-Rust HTTP middleware adapter for `webmcp-gate`.
//!
//! # Architectural Rationale & Decision Record (`v0.5.0` -> `v0.5.1` Round-2 Hardening)
//! - **Zero Framework Bloat:** Instead of pulling `tokio`, `hyper`, `axum`, or `actix-web` into
//!   the dependency tree, this crate operates on borrowed HTTP request metadata
//!   ([`SellerHttpRequestRef`]) and returns a deterministic [`SellerRouteDecision`] carrying
//!   header pairs ([`SellerHttpResponseHeaders::to_header_pairs`]) and serialized response bodies.
//! - **Kernel-Verified `CanonicalRoutePath` (`RT2-04`, `RT2-36`):** Every incoming HTTP request
//!   path is normalized and classified via
//!   [`webmcp_gate::verified_kernel::canonicalize_and_classify_route_path`], decoding RFC 3986
//!   §2.3 unreserved `%XX` bytes (catching `/%61dmin`, `/%73ecurity`, `/%61uth`) while rejecting
//!   encoded reserved delimiters (`%2f`, `%5c`), matrix parameters (`;`), backslashes, and `.`/`..`
//!   traversal segments fail-closed (`400 INVALID_PATH`) prior to route matching.
//! - **Strict `Origin` Allowlisting & Bounded `POST` Bodies (`RT2-04`):** Any supplied `Origin`
//!   header is strictly validated against `seller_origin` and `allowed_cors_origins` (`403
//!   ORIGIN_NOT_ALLOWED` on mismatch or `"null"`), and `POST`/`PUT`/`PATCH` requests omitting
//!   `Content-Length` fail closed with `411 LENGTH_REQUIRED`.
//! - **CORP & Frame-Ancestors Isolation (`RT2-22`):** Locked-down, discovery, and A2A RPC routes
//!   emit `Cross-Origin-Resource-Policy: same-origin` and `Content-Security-Policy: frame-ancestors
//!   'none'`, while the 3P external loader (`/webmcp-ot-loader.js`) emits
//!   `Cross-Origin-Resource-Policy: cross-origin`.
//! - **Stateful [`SellerGateMiddleware`] (`RT2-04`, `RT2-36`):** Enforces Ed25519-signed
//!   `AgentCard` serving, RFC 7493 `parse_strict_ijson_slice` on JSON-RPC bodies, RFC 9449 DPoP
//!   sender-constrained proof verification with `jti` anti-replay, `forbidden_callers`, and
//!   `OwaspGuard` (`CallerRateLimiter`, `SecurityCircuitBreaker`, `RogueAgentWatchdog`, plus
//!   `verified_kernel::decide_owasp_guard_admission`).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use webmcp_gate::a2a::{
    A2A_PROTOCOL_VERSION_V1, AgentCard, EXT_AP2_A2A_V1, EXT_UCP_AP2_MANDATE,
    EXT_UCP_REFERENCE_2026, EXT_X402_V1, EXT_X402_V2, NegotiatedExtensions,
    UCP_CAPABILITY_AP2_MANDATE, UCP_CAPABILITY_SHOPPING_AP2_ALIAS, UCP_REGISTRY_ID_AP2,
    UCP_SCHEMA_AP2_MANDATE_2026, WELL_KNOWN_AGENT_CARD_PATH, build_seller_sales_agent_card,
    negotiate_a2a_extensions, validate_external_https_url,
};
use webmcp_gate::attestation::{Ed25519Identity, verify_dpop_proof};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::jcs::{MAX_JCS_DEPTH, parse_strict_ijson_slice};
use webmcp_gate::owasp_guard::{
    CallerRateLimiter, OwaspGuardSettings, RogueAgentWatchdog, SecurityCircuitBreaker,
    SecurityViolationKind,
};
use webmcp_gate::producer::{
    OriginTrialDeliveryMode, build_locked_down_permissions_policy_header,
    build_seller_webmcp_http_headers, render_third_party_origin_trial_loader_js,
};
use webmcp_gate::types::{BoundedLruMap, CanonicalCallerId, CanonicalOrigin};
use webmcp_gate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};
use webmcp_gate::verified_kernel::capabilities::CanonicalRoutePath;
use webmcp_gate::verified_kernel::{
    OwaspGuardDecisionInput, canonicalize_and_classify_route_path, decide_owasp_guard_admission,
};

/// Default HTTP path for Google A2A v1.0 JSON-RPC requests.
pub const DEFAULT_A2A_RPC_PATH: &str = "/a2a/v1/rpc";

/// Default well-known HTTP path for Universal Commerce Protocol (UCP) discovery.
pub const DEFAULT_UCP_DISCOVERY_PATH: &str = "/.well-known/ucp";

/// Default well-known HTTP path for Google A2A v1.0 `AgentCard` discovery.
pub const DEFAULT_AGENT_CARD_PATH: &str = WELL_KNOWN_AGENT_CARD_PATH;

/// Default HTTP path for the Chrome WebMCP Origin Trial 3P external JavaScript loader.
pub const DEFAULT_THIRD_PARTY_LOADER_PATH: &str = "/webmcp-ot-loader.js";

/// Default maximum HTTP request body size (4 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Default DPoP proof `iat` freshness window in seconds (`60`s).
pub const DEFAULT_DPOP_MAX_IAT_WINDOW_SECS: u64 = 60;

/// Default capacity for the stateful middleware DPoP `jti` anti-replay cache.
pub const DEFAULT_DPOP_JTI_CACHE_CAP: usize = 8_192;

/// Default locked-down route prefixes where WebMCP is unconditionally disabled (`tools=()`).
pub const DEFAULT_LOCKED_DOWN_PREFIXES: [&str; 3] = ["/admin", "/security", "/auth"];

const ANONYMOUS_MIDDLEWARE_CALLER: &str = "__session_anonymous__";

fn default_locked_down_prefixes() -> Vec<String> {
    DEFAULT_LOCKED_DOWN_PREFIXES
        .iter()
        .map(|prefix| (*prefix).to_string())
        .collect()
}

fn default_a2a_rpc_path() -> String {
    DEFAULT_A2A_RPC_PATH.to_string()
}

fn default_ucp_discovery_path() -> String {
    DEFAULT_UCP_DISCOVERY_PATH.to_string()
}

fn default_agent_card_path() -> String {
    DEFAULT_AGENT_CARD_PATH.to_string()
}

fn default_third_party_loader_path() -> String {
    DEFAULT_THIRD_PARTY_LOADER_PATH.to_string()
}

const fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

/// Configuration for the framework-agnostic Seller WebMCP + A2A/UCP HTTP middleware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SellerMiddlewareConfig {
    pub seller_name: String,
    pub seller_origin: String,
    pub a2a_endpoint_url: String,
    #[serde(default)]
    pub origin_trial: Option<OriginTrialDeliveryMode>,
    #[serde(default)]
    pub delegated_iframe_origins: Vec<String>,
    /// Optional explicit HTTPS origins allowed in incoming `Origin` headers in addition to
    /// `seller_origin` (`RT2-04`).
    #[serde(default)]
    pub allowed_cors_origins: Vec<String>,
    #[serde(default = "default_locked_down_prefixes")]
    pub locked_down_prefixes: Vec<String>,
    #[serde(default = "default_a2a_rpc_path")]
    pub a2a_rpc_path: String,
    #[serde(default = "default_ucp_discovery_path")]
    pub ucp_discovery_path: String,
    #[serde(default = "default_agent_card_path")]
    pub agent_card_path: String,
    #[serde(default = "default_third_party_loader_path")]
    pub third_party_loader_path: String,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub require_ap2: bool,
    #[serde(default)]
    pub enable_x402: bool,
}

impl SellerMiddlewareConfig {
    /// Creates a secure default middleware configuration for `seller_name` at `seller_origin`.
    ///
    /// Defaults:
    /// - `a2a_endpoint_url`: `"{seller_origin}/a2a/v1/rpc"`
    /// - `locked_down_prefixes`: `["/admin", "/security", "/auth"]`
    /// - `a2a_rpc_path`: `"/a2a/v1/rpc"`
    /// - `ucp_discovery_path`: `"/.well-known/ucp"`
    /// - `agent_card_path`: `"/.well-known/agent-card.json"`
    /// - `third_party_loader_path`: `"/webmcp-ot-loader.js"`
    /// - `max_body_bytes`: `4 * 1024 * 1024` (4 MiB)
    /// - `require_ap2`: `true`
    /// - `enable_x402`: `false`
    #[must_use]
    pub fn new(seller_name: impl Into<String>, seller_origin: impl Into<String>) -> Self {
        let seller_origin = seller_origin.into();
        let clean_origin = seller_origin.trim_end_matches('/');
        let a2a_endpoint_url = format!("{clean_origin}{DEFAULT_A2A_RPC_PATH}");
        Self {
            seller_name: seller_name.into(),
            seller_origin,
            a2a_endpoint_url,
            origin_trial: None,
            delegated_iframe_origins: Vec::new(),
            allowed_cors_origins: Vec::new(),
            locked_down_prefixes: default_locked_down_prefixes(),
            a2a_rpc_path: default_a2a_rpc_path(),
            ucp_discovery_path: default_ucp_discovery_path(),
            agent_card_path: default_agent_card_path(),
            third_party_loader_path: default_third_party_loader_path(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            require_ap2: true,
            enable_x402: false,
        }
    }

    /// Validates all configured origins, endpoint URL origin parity, route paths, and Origin Trial
    /// / iframe delegation settings fail-closed (`RT2-04`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.seller_name.trim().is_empty()
            || has_invisible_bidi_or_control(&self.seller_name)
            || self.seller_name.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "SellerMiddlewareConfig 'seller_name' must be non-empty without control characters"
                    .to_string(),
            ));
        }

        let canonical_seller_origin = canonicalize_strict_https_seller_origin(&self.seller_origin)?;
        validate_external_https_url(&self.a2a_endpoint_url)?;

        // RT2-04: `a2a_endpoint_url` must share the exact canonical origin of `seller_origin`.
        let endpoint_origin = extract_canonical_origin_from_https_url(&self.a2a_endpoint_url)?;
        if endpoint_origin != canonical_seller_origin {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "SellerMiddlewareConfig 'a2a_endpoint_url' origin '{endpoint_origin}' must match 'seller_origin' '{canonical_seller_origin}' (RT2-04)"
            )));
        }

        for cors_origin in &self.allowed_cors_origins {
            let _ = canonicalize_strict_https_seller_origin(cors_origin)?;
        }

        validate_config_route_path("a2a_rpc_path", &self.a2a_rpc_path)?;
        validate_config_route_path("ucp_discovery_path", &self.ucp_discovery_path)?;
        validate_config_route_path("agent_card_path", &self.agent_card_path)?;
        validate_config_route_path("third_party_loader_path", &self.third_party_loader_path)?;

        for prefix in &self.locked_down_prefixes {
            validate_config_route_path("locked_down_prefixes[]", prefix)?;
        }

        // Validate Origin Trial tokens and delegated iframe origins eagerly fail-closed.
        let _ = build_seller_webmcp_http_headers(
            self.origin_trial.as_ref(),
            &self.delegated_iframe_origins,
        )?;

        Ok(())
    }

    /// Builds and validates the Seller's Google A2A v1.0 [`AgentCard`] from this configuration.
    pub fn build_agent_card(&self) -> Result<AgentCard, WebMcpGateError> {
        let canonical_origin = canonicalize_strict_https_seller_origin(&self.seller_origin)?;
        let card = build_seller_sales_agent_card(
            self.seller_name.trim(),
            &canonical_origin,
            &self.a2a_endpoint_url,
            self.require_ap2,
            self.enable_x402,
            &[],
        );
        card.validate()?;
        Ok(card)
    }

    /// Builds, signs with `signer` (`typ = "a2a-agent-card+jws"`), and validates the Seller's
    /// Google A2A v1.0 [`AgentCard`] (`RT2-04`).
    pub fn build_signed_agent_card(
        &self,
        signer: &Ed25519Identity,
    ) -> Result<AgentCard, WebMcpGateError> {
        let mut card = self.build_agent_card()?;
        card.sign_with(signer)?;
        card.validate()?;
        Ok(card)
    }
}

/// Borrowed, framework-agnostic view of an incoming HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SellerHttpRequestRef<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub content_length: Option<usize>,
    pub origin_header: Option<&'a str>,
    pub a2a_extensions_header: Option<&'a str>,
}

/// Framework-agnostic collection of HTTP response `(name, value)` header pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SellerHttpResponseHeaders {
    pub headers: Vec<(String, String)>,
}

impl SellerHttpResponseHeaders {
    /// Wraps an explicit vector of `(header_name, header_value)` pairs.
    #[must_use]
    pub fn new(headers: Vec<(String, String)>) -> Self {
        Self { headers }
    }

    /// Returns owned `(name, value)` header pairs ready to attach to any HTTP framework response.
    #[must_use]
    pub fn to_header_pairs(&self) -> Vec<(String, String)> {
        self.headers.clone()
    }

    /// Looks up the first header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` if any header matches `name` (ASCII case-insensitive).
    #[must_use]
    pub fn contains_header(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.headers.push((name.into(), value.into()));
    }

    fn set_or_push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name_str = name.into();
        let value_str = value.into();
        if let Some((_, existing)) = self
            .headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(&name_str))
        {
            *existing = value_str;
        } else {
            self.headers.push((name_str, value_str));
        }
    }
}

/// Deterministic routing & security-header decision returned by [`evaluate_seller_request`] and
/// [`SellerGateMiddleware::evaluate_request_with_body`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SellerRouteDecision {
    /// Directly serve the Seller's Google A2A v1.0 `AgentCard` (`/.well-known/agent-card.json`).
    ServeAgentCard {
        status: u16,
        headers: SellerHttpResponseHeaders,
        body_json: String,
    },
    /// Directly serve the Seller's canonical `UCP-E-000006` discovery manifest (`/.well-known/ucp`).
    ServeUcpDiscovery {
        status: u16,
        headers: SellerHttpResponseHeaders,
        body_json: String,
    },
    /// Directly serve the Chrome Origin Trial `4163014905550602241` 3P external JS loader.
    ServeThirdPartyOriginTrialLoader {
        status: u16,
        headers: SellerHttpResponseHeaders,
        body_js: String,
    },
    /// Forward a validated `POST` request to the downstream A2A JSON-RPC handler with negotiated
    /// extensions and mandatory security response headers.
    ForwardA2aRpc {
        headers: SellerHttpResponseHeaders,
        negotiated_extensions: NegotiatedExtensions,
    },
    /// Pass the request through to the Seller's storefront or locked-down route handler, attaching
    /// the returned security/WebMCP headers to the HTTP response.
    PassThrough { headers: SellerHttpResponseHeaders },
    /// Fail-closed rejection (`400`, `401`, `403`, `404`, `405`, `411`, `413`, `429`, `503`) with
    /// structured machine-readable `code`.
    Reject {
        status: u16,
        code: &'static str,
        message: String,
        headers: SellerHttpResponseHeaders,
    },
}

fn canonicalize_strict_https_seller_origin(raw: &str) -> Result<String, WebMcpGateError> {
    let trimmed = raw.trim();
    validate_external_https_url(trimmed)?;
    let parsed = CanonicalOrigin::parse_strict(trimmed, false, None)?;
    Ok(parsed.as_str().to_string())
}

fn extract_canonical_origin_from_https_url(raw_url: &str) -> Result<String, WebMcpGateError> {
    let trimmed = raw_url.trim();
    let Some(after_scheme) = trimmed.strip_prefix("https://") else {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: trimmed.to_string(),
            reason: "URL must use strict https:// scheme".to_string(),
        });
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let origin_candidate = format!("https://{authority}");
    canonicalize_strict_https_seller_origin(&origin_candidate)
}

fn validate_config_route_path(field: &str, path: &str) -> Result<(), WebMcpGateError> {
    if path.is_empty()
        || !path.starts_with('/')
        || path != path.trim()
        || !path.is_ascii()
        || has_invisible_bidi_or_control(path)
        || path
            .chars()
            .any(|c| is_any_control_char(c) || c.is_ascii_whitespace())
        || path.contains('%')
    {
        return Err(WebMcpGateError::A2aProtocolError(format!(
            "SellerMiddlewareConfig '{field}' must be a clean unencoded absolute ASCII path starting with '/'"
        )));
    }
    canonicalize_and_classify_route_path(path, &[]).map_err(|_| {
        WebMcpGateError::A2aProtocolError(format!(
            "SellerMiddlewareConfig '{field}' rejected by verified_kernel::canonicalize_and_classify_route_path"
        ))
    })?;
    Ok(())
}

fn has_unsafe_header_or_token_chars(raw: &str) -> bool {
    !raw.is_ascii() || has_invisible_bidi_or_control(raw) || raw.chars().any(is_any_control_char)
}

fn canonicalize_request_path(
    raw_path: &str,
    locked_down_prefixes: &[String],
) -> Result<(CanonicalRoutePath, bool), &'static str> {
    if raw_path.is_empty()
        || !raw_path.starts_with('/')
        || has_unsafe_header_or_token_chars(raw_path)
        || raw_path.chars().any(|c| c.is_ascii_whitespace())
    {
        return Err("request path must be a non-empty ASCII path starting with '/'");
    }

    let path_only = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    let prefix_refs: Vec<&str> = locked_down_prefixes.iter().map(String::as_str).collect();
    let canonical = canonicalize_and_classify_route_path(path_only, &prefix_refs).map_err(|_| {
        "request path rejected by verified_kernel CanonicalRoutePath (encoded delimiter, matrix parameter, traversal, or invalid syntax)"
    })?;
    let root_locked = locked_down_prefixes.iter().any(|p| p == "/");
    let is_locked = canonical.is_locked_down() || root_locked;
    Ok((canonical, is_locked))
}

fn validate_incoming_origin_header(
    cfg: &SellerMiddlewareConfig,
    origin_hdr: &str,
) -> Result<(), SellerRouteDecision> {
    if has_unsafe_header_or_token_chars(origin_hdr) {
        return Err(SellerRouteDecision::Reject {
            status: 400,
            code: "INVALID_ORIGIN_HEADER",
            message: "Origin header contains forbidden control or non-ASCII characters".to_string(),
            headers: locked_down_security_headers(),
        });
    }

    let trimmed = origin_hdr.trim();
    let Ok(parsed_req_origin) = CanonicalOrigin::parse_strict(trimmed, false, None) else {
        return Err(SellerRouteDecision::Reject {
            status: 403,
            code: "ORIGIN_NOT_ALLOWED",
            message: format!(
                "Origin header '{trimmed}' is not a valid strict HTTPS origin (RT2-04)"
            ),
            headers: locked_down_security_headers(),
        });
    };

    let seller_origin = match canonicalize_strict_https_seller_origin(&cfg.seller_origin) {
        Ok(o) => o,
        Err(e) => {
            return Err(SellerRouteDecision::Reject {
                status: 403,
                code: "ORIGIN_NOT_ALLOWED",
                message: e.to_string(),
                headers: locked_down_security_headers(),
            });
        }
    };

    if parsed_req_origin.as_str() == seller_origin {
        return Ok(());
    }

    for allowed in &cfg.allowed_cors_origins {
        if let Ok(canonical_allowed) = canonicalize_strict_https_seller_origin(allowed)
            && parsed_req_origin.as_str() == canonical_allowed
        {
            return Ok(());
        }
    }

    Err(SellerRouteDecision::Reject {
        status: 403,
        code: "ORIGIN_NOT_ALLOWED",
        message: format!(
            "Origin '{}' is not permitted by seller_origin or allowed_cors_origins (RT2-04)",
            parsed_req_origin.as_str()
        ),
        headers: locked_down_security_headers(),
    })
}

fn locked_down_security_headers() -> SellerHttpResponseHeaders {
    let mut headers = SellerHttpResponseHeaders::default();
    let (pp_name, pp_val) = build_locked_down_permissions_policy_header();
    headers.push(pp_name, pp_val);
    headers.push("X-Content-Type-Options", "nosniff");
    headers.push("Cache-Control", "no-store");
    headers.push("Cross-Origin-Resource-Policy", "same-origin");
    headers.push("Content-Security-Policy", "frame-ancestors 'none'");
    headers
}

fn reject_method_not_allowed(method: &str, allowed: &str) -> SellerRouteDecision {
    let mut headers = locked_down_security_headers();
    headers.push("Allow", allowed);
    SellerRouteDecision::Reject {
        status: 405,
        code: "METHOD_NOT_ALLOWED",
        message: format!(
            "HTTP method '{method}' is not allowed on this route (allowed: {allowed})"
        ),
        headers,
    }
}

fn reject_length_required(headers: SellerHttpResponseHeaders) -> SellerRouteDecision {
    SellerRouteDecision::Reject {
        status: 411,
        code: "LENGTH_REQUIRED",
        message: "body-bearing HTTP requests must supply an explicit bounded Content-Length <= max_body_bytes (RT2-04)"
            .to_string(),
        headers,
    }
}

fn reject_payload_too_large(
    actual_bytes: usize,
    max_bytes: usize,
    headers: SellerHttpResponseHeaders,
) -> SellerRouteDecision {
    SellerRouteDecision::Reject {
        status: 413,
        code: "PAYLOAD_TOO_LARGE",
        message: format!(
            "request Content-Length {actual_bytes} exceeds configured max_body_bytes ({max_bytes})"
        ),
        headers,
    }
}

fn method_requires_explicit_content_length(method_upper: &str) -> bool {
    matches!(method_upper, "POST" | "PUT" | "PATCH")
}

fn enforce_body_bounds(
    method_upper: &str,
    content_length: Option<usize>,
    max_body_bytes: usize,
    headers: SellerHttpResponseHeaders,
) -> Result<(), SellerRouteDecision> {
    match content_length {
        Some(len) if len > max_body_bytes => {
            Err(reject_payload_too_large(len, max_body_bytes, headers))
        }
        None if method_requires_explicit_content_length(method_upper) => {
            Err(reject_length_required(headers))
        }
        _ => Ok(()),
    }
}

/// Builds the canonical `UCP-E-000006` discovery manifest (`/.well-known/ucp`) bound to the
/// Seller's canonical HTTPS origin and `agent_card_path`.
///
/// Emits `dev.ucp.common.payment.ap2_mandate`, `EXT_UCP_REFERENCE_2026`, `EXT_AP2_A2A_V1`, and
/// (when `cfg.enable_x402` is `true`) `EXT_X402_V2`.
pub fn build_ucp_discovery_manifest(
    cfg: &SellerMiddlewareConfig,
) -> Result<Value, WebMcpGateError> {
    cfg.validate()?;
    let canonical_origin = canonicalize_strict_https_seller_origin(&cfg.seller_origin)?;
    let agent_card_url = format!("{canonical_origin}{}", cfg.agent_card_path);

    let mut extensions = vec![
        json!({
            "uri": EXT_UCP_REFERENCE_2026,
            "required": false,
            "description": "Universal Commerce Protocol (UCP 2026-08-25) baseline"
        }),
        json!({
            "uri": EXT_UCP_AP2_MANDATE,
            "registryId": UCP_REGISTRY_ID_AP2,
            "capability": UCP_CAPABILITY_AP2_MANDATE,
            "alias": UCP_CAPABILITY_SHOPPING_AP2_ALIAS,
            "schema": UCP_SCHEMA_AP2_MANDATE_2026,
            "required": cfg.require_ap2,
            "securityLock": true
        }),
        json!({
            "uri": EXT_AP2_A2A_V1,
            "required": false,
            "mandateVcts": [
                "mandate.intent.1",
                "mandate.checkout.1",
                "mandate.payment.1"
            ]
        }),
    ];

    if cfg.enable_x402 {
        extensions.push(json!({
            "uri": EXT_X402_V2,
            "legacyAlias": EXT_X402_V1,
            "required": false,
            "description": "x402 v2 M2M payment header settlement with CAIP-2 network binding"
        }));
    }

    Ok(json!({
        "ucp": {
            "version": "2026-08-25",
            "specification": EXT_UCP_REFERENCE_2026,
            "registryId": UCP_REGISTRY_ID_AP2,
            "services": {
                "dev.ucp.shopping": {
                    "version": "2026-08-25",
                    "spec": EXT_UCP_REFERENCE_2026,
                    "a2a": {
                        "protocolVersion": A2A_PROTOCOL_VERSION_V1,
                        "endpoint": cfg.a2a_endpoint_url,
                        "agentCard": agent_card_url
                    }
                }
            },
            "capabilities": [
                {
                    "name": UCP_CAPABILITY_AP2_MANDATE,
                    "alias": UCP_CAPABILITY_SHOPPING_AP2_ALIAS,
                    "registryId": UCP_REGISTRY_ID_AP2,
                    "version": "2026-08-25",
                    "spec": EXT_UCP_AP2_MANDATE,
                    "schema": UCP_SCHEMA_AP2_MANDATE_2026,
                    "required": cfg.require_ap2,
                    "securityLock": true
                }
            ]
        },
        "seller": {
            "name": cfg.seller_name.trim(),
            "origin": canonical_origin
        },
        "discovery": {
            "agentCardUrl": agent_card_url,
            "agentCardPath": cfg.agent_card_path,
            "ucpDiscoveryPath": cfg.ucp_discovery_path,
            "a2aRpcPath": cfg.a2a_rpc_path,
            "a2aRpcEndpoint": cfg.a2a_endpoint_url,
            "protocolVersion": A2A_PROTOCOL_VERSION_V1
        },
        "extensions": extensions
    }))
}

/// Evaluates an incoming HTTP request against the Seller's WebMCP + A2A/UCP middleware policy.
///
/// Enforces (`RT2-04`, `RT2-22`, `RT2-36`):
/// 0. Kernel-verified [`CanonicalRoutePath`] percent-decoding & traversal/matrix-param rejection,
///    plus strict `Origin` header validation against `seller_origin` / `allowed_cors_origins`.
/// 1. Locked-down prefixes (`cfg.locked_down_prefixes`) -> `Permissions-Policy: tools=()`,
///    `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
///    `Cross-Origin-Resource-Policy: same-origin`, `Content-Security-Policy: frame-ancestors 'none'`,
///    and **never** `Origin-Trial`.
/// 2. `cfg.agent_card_path` (`GET`/`HEAD`) -> Google A2A v1.0 `AgentCard` JSON.
/// 3. `cfg.ucp_discovery_path` (`GET`/`HEAD`) -> canonical `UCP-E-000006` discovery JSON.
/// 4. `cfg.third_party_loader_path` (`GET`/`HEAD`) -> Chrome Origin Trial `4163014905550602241`
///    external 3P JS loader with `Cross-Origin-Resource-Policy: cross-origin` (or `404`).
/// 5. `cfg.a2a_rpc_path` (`POST`) -> explicit `411`/`413` body-size cap + fail-closed
///    `X-A2A-Extensions` negotiation via [`webmcp_gate::a2a::negotiate_a2a_extensions`].
/// 6. All other storefront routes -> explicit `411`/`413` body-size cap + 1P-only `Origin-Trial` &
///    `Permissions-Policy: tools=(self ...)`.
pub fn evaluate_seller_request(
    cfg: &SellerMiddlewareConfig,
    req: &SellerHttpRequestRef<'_>,
) -> Result<SellerRouteDecision, WebMcpGateError> {
    cfg.validate()?;

    if req.method.is_empty()
        || has_unsafe_header_or_token_chars(req.method)
        || !req
            .method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_lowercase())
    {
        return Ok(SellerRouteDecision::Reject {
            status: 400,
            code: "INVALID_METHOD",
            message: "HTTP request method must be an ASCII alphabetic token".to_string(),
            headers: locked_down_security_headers(),
        });
    }

    if let Some(origin_hdr) = req.origin_header
        && let Err(reject) = validate_incoming_origin_header(cfg, origin_hdr)
    {
        return Ok(reject);
    }

    let (canonical_route, is_locked_down) =
        match canonicalize_request_path(req.path, &cfg.locked_down_prefixes) {
            Ok(pair) => pair,
            Err(reason) => {
                return Ok(SellerRouteDecision::Reject {
                    status: 400,
                    code: "INVALID_PATH",
                    message: reason.to_string(),
                    headers: locked_down_security_headers(),
                });
            }
        };

    let path = canonical_route.as_str();
    let method_upper = req.method.to_ascii_uppercase();

    // 1. Locked-down prefixes always win: disable WebMCP (`tools=()`), never emit Origin-Trial.
    if is_locked_down {
        let headers = locked_down_security_headers();
        if let Err(reject) = enforce_body_bounds(
            &method_upper,
            req.content_length,
            cfg.max_body_bytes,
            headers.clone(),
        ) {
            return Ok(reject);
        }
        return Ok(SellerRouteDecision::PassThrough { headers });
    }

    // 2. Google A2A v1.0 AgentCard discovery (`/.well-known/agent-card.json`).
    if path == cfg.agent_card_path {
        if method_upper != "GET" && method_upper != "HEAD" {
            return Ok(reject_method_not_allowed(&method_upper, "GET, HEAD"));
        }
        let mut headers = locked_down_security_headers();
        if let Some(len) = req.content_length
            && len > cfg.max_body_bytes
        {
            return Ok(reject_payload_too_large(len, cfg.max_body_bytes, headers));
        }
        let card = cfg.build_agent_card()?;
        let body_json = serde_json::to_string(&card)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        headers.push("Content-Type", "application/json; charset=utf-8");
        return Ok(SellerRouteDecision::ServeAgentCard {
            status: 200,
            headers,
            body_json,
        });
    }

    // 3. Universal Commerce Protocol discovery (`/.well-known/ucp`).
    if path == cfg.ucp_discovery_path {
        if method_upper != "GET" && method_upper != "HEAD" {
            return Ok(reject_method_not_allowed(&method_upper, "GET, HEAD"));
        }
        let mut headers = locked_down_security_headers();
        if let Some(len) = req.content_length
            && len > cfg.max_body_bytes
        {
            return Ok(reject_payload_too_large(len, cfg.max_body_bytes, headers));
        }
        let manifest = build_ucp_discovery_manifest(cfg)?;
        let body_json = serde_json::to_string(&manifest)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        headers.push("Content-Type", "application/json; charset=utf-8");
        return Ok(SellerRouteDecision::ServeUcpDiscovery {
            status: 200,
            headers,
            body_json,
        });
    }

    // 4. Chrome Origin Trial 4163014905550602241 3P external JS loader (`/webmcp-ot-loader.js`).
    if path == cfg.third_party_loader_path {
        if method_upper != "GET" && method_upper != "HEAD" {
            return Ok(reject_method_not_allowed(&method_upper, "GET, HEAD"));
        }
        let mut headers = locked_down_security_headers();
        if let Some(len) = req.content_length
            && len > cfg.max_body_bytes
        {
            return Ok(reject_payload_too_large(len, cfg.max_body_bytes, headers));
        }
        return match &cfg.origin_trial {
            Some(OriginTrialDeliveryMode::ThirdPartyExternalScript { token }) => {
                let body_js = render_third_party_origin_trial_loader_js(token)?;
                headers.push("Content-Type", "application/javascript; charset=utf-8");
                // RT2-22: Third-party external loader script is explicitly loaded cross-origin.
                headers.set_or_push("Cross-Origin-Resource-Policy", "cross-origin");
                Ok(SellerRouteDecision::ServeThirdPartyOriginTrialLoader {
                    status: 200,
                    headers,
                    body_js,
                })
            }
            Some(OriginTrialDeliveryMode::FirstPartyOrigin { .. }) | None => {
                Ok(SellerRouteDecision::Reject {
                    status: 404,
                    code: "THIRD_PARTY_LOADER_NOT_CONFIGURED",
                    message: "Third-party Origin Trial external script loader is not enabled in SellerMiddlewareConfig"
                        .to_string(),
                    headers,
                })
            }
        };
    }

    // 5. Google A2A v1.0 JSON-RPC endpoint (`/a2a/v1/rpc`).
    if path == cfg.a2a_rpc_path {
        if method_upper != "POST" {
            return Ok(reject_method_not_allowed(&method_upper, "POST"));
        }
        let mut headers = locked_down_security_headers();
        if let Err(reject) = enforce_body_bounds(
            &method_upper,
            req.content_length,
            cfg.max_body_bytes,
            headers.clone(),
        ) {
            return Ok(reject);
        }
        let card = cfg.build_agent_card()?;
        let negotiated = match negotiate_a2a_extensions(&card, req.a2a_extensions_header) {
            Ok(n) => n,
            Err(err) => {
                return Ok(SellerRouteDecision::Reject {
                    status: 400,
                    code: "A2A_EXTENSION_NEGOTIATION_FAILED",
                    message: err.to_string(),
                    headers,
                });
            }
        };
        if !negotiated.active_extensions.is_empty() {
            headers.push("X-A2A-Extensions", negotiated.format_response_header());
        }
        return Ok(SellerRouteDecision::ForwardA2aRpc {
            headers,
            negotiated_extensions: negotiated,
        });
    }

    // 6. Storefront pass-through: enforce body-size cap and attach 1P-only OT + Permissions-Policy.
    if let Err(reject) = enforce_body_bounds(
        &method_upper,
        req.content_length,
        cfg.max_body_bytes,
        locked_down_security_headers(),
    ) {
        return Ok(reject);
    }

    let mut pairs =
        build_seller_webmcp_http_headers(cfg.origin_trial.as_ref(), &cfg.delegated_iframe_origins)?;
    pairs.push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));
    Ok(SellerRouteDecision::PassThrough {
        headers: SellerHttpResponseHeaders::new(pairs),
    })
}

/// Stateful Seller HTTP middleware enforcing Ed25519-signed `AgentCard` delivery, RFC 7493
/// `StrictIJson` body parsing, RFC 9449 DPoP sender-constrained proofs with `jti` anti-replay,
/// `forbidden_callers`, and `OwaspGuard` (`CallerRateLimiter`, `SecurityCircuitBreaker`,
/// `RogueAgentWatchdog`, plus `verified_kernel::decide_owasp_guard_admission`) (`RT2-04`, `RT2-36`).
pub struct SellerGateMiddleware {
    config: SellerMiddlewareConfig,
    agent_card_signer: Option<Ed25519Identity>,
    forbidden_callers: BTreeSet<CanonicalCallerId>,
    rate_limiter: CallerRateLimiter,
    circuit_breaker: SecurityCircuitBreaker,
    rogue_watchdog: RogueAgentWatchdog,
    owasp_settings: OwaspGuardSettings,
    dpop_jti_cache: BoundedLruMap<String, u64>,
    require_dpop: bool,
    dpop_max_iat_window_secs: u64,
}

impl SellerGateMiddleware {
    /// Creates a new stateful [`SellerGateMiddleware`] after validating `config` and `owasp_settings`.
    pub fn new(
        config: SellerMiddlewareConfig,
        owasp_settings: OwaspGuardSettings,
    ) -> Result<Self, WebMcpGateError> {
        config.validate()?;
        owasp_settings.validate()?;
        let rate_limiter = CallerRateLimiter::from_settings(&owasp_settings);
        let circuit_breaker = SecurityCircuitBreaker::from_settings(&owasp_settings);
        let rogue_watchdog = RogueAgentWatchdog::from_settings(&owasp_settings);
        Ok(Self {
            config,
            agent_card_signer: None,
            forbidden_callers: BTreeSet::new(),
            rate_limiter,
            circuit_breaker,
            rogue_watchdog,
            owasp_settings,
            dpop_jti_cache: BoundedLruMap::new(
                DEFAULT_DPOP_JTI_CACHE_CAP,
                DEFAULT_DPOP_MAX_IAT_WINDOW_SECS.saturating_mul(2),
            ),
            require_dpop: false,
            dpop_max_iat_window_secs: DEFAULT_DPOP_MAX_IAT_WINDOW_SECS,
        })
    }

    /// Configures an Ed25519 signing identity so `/.well-known/agent-card.json` serves a
    /// cryptographically signed [`AgentCard`] (`RT2-04`).
    #[must_use]
    pub fn with_agent_card_signer(mut self, signer: Ed25519Identity) -> Self {
        self.agent_card_signer = Some(signer);
        self
    }

    /// Configures the denylist of forbidden callers rejected at A2A RPC ingress (`RT2-04`).
    #[must_use]
    pub fn with_forbidden_callers(mut self, callers: BTreeSet<CanonicalCallerId>) -> Self {
        self.forbidden_callers = callers;
        self
    }

    /// Requires RFC 9449 DPoP sender-constrained proofs on `POST /a2a/v1/rpc` (`RT2-04`).
    #[must_use]
    pub const fn with_require_dpop(mut self, require: bool) -> Self {
        self.require_dpop = require;
        self
    }

    /// Latches the OWASP emergency kill switch fail-closed across all A2A RPC calls.
    pub fn trigger_emergency_halt(&mut self, reason: impl Into<String>) {
        self.circuit_breaker.trigger_emergency_halt(reason);
    }

    /// Returns an immutable reference to the validated [`SellerMiddlewareConfig`].
    #[must_use]
    pub const fn config(&self) -> &SellerMiddlewareConfig {
        &self.config
    }

    /// Evaluates an incoming HTTP request together with its bounded body slice, caller identity,
    /// optional RFC 9449 `DPoP` header, optional pinned `cnf.jkt` thumbprint, and explicit
    /// non-zero `now_unix` clock (`RT2-04`, `RT2-36`).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_request_with_body(
        &mut self,
        req: &SellerHttpRequestRef<'_>,
        body: Option<&[u8]>,
        caller_id: Option<&str>,
        dpop_header: Option<&str>,
        expected_dpop_jkt: Option<&str>,
        now_unix: u64,
    ) -> Result<SellerRouteDecision, WebMcpGateError> {
        let mut effective_req = *req;
        if let Some(body_bytes) = body {
            if body_bytes.len() > self.config.max_body_bytes {
                return Ok(reject_payload_too_large(
                    body_bytes.len(),
                    self.config.max_body_bytes,
                    locked_down_security_headers(),
                ));
            }
            if let Some(declared_len) = req.content_length
                && declared_len != body_bytes.len()
            {
                return Ok(SellerRouteDecision::Reject {
                    status: 400,
                    code: "CONTENT_LENGTH_MISMATCH",
                    message: format!(
                        "declared Content-Length ({declared_len}) does not match actual body byte length ({})",
                        body_bytes.len()
                    ),
                    headers: locked_down_security_headers(),
                });
            }
            effective_req.content_length = Some(body_bytes.len());
        }

        let decision = evaluate_seller_request(&self.config, &effective_req)?;

        match decision {
            SellerRouteDecision::ServeAgentCard {
                status,
                headers,
                body_json,
            } => {
                if let Some(ref signer) = self.agent_card_signer {
                    let signed_card = self.config.build_signed_agent_card(signer)?;
                    let signed_body_json = serde_json::to_string(&signed_card)
                        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                    return Ok(SellerRouteDecision::ServeAgentCard {
                        status,
                        headers,
                        body_json: signed_body_json,
                    });
                }
                Ok(SellerRouteDecision::ServeAgentCard {
                    status,
                    headers,
                    body_json,
                })
            }
            SellerRouteDecision::ForwardA2aRpc {
                headers,
                negotiated_extensions,
            } => {
                if now_unix == 0 {
                    return Ok(SellerRouteDecision::Reject {
                        status: 400,
                        code: "INVALID_CLOCK",
                        message: "SellerGateMiddleware requires non-zero now_unix for A2A RPC enforcement"
                            .to_string(),
                        headers: locked_down_security_headers(),
                    });
                }

                let canonical_caller = match caller_id {
                    Some(raw) => match CanonicalCallerId::parse(raw) {
                        Ok(c) => c,
                        Err(e) => {
                            return Ok(SellerRouteDecision::Reject {
                                status: 400,
                                code: "INVALID_CALLER_ID",
                                message: e.to_string(),
                                headers: locked_down_security_headers(),
                            });
                        }
                    },
                    None => CanonicalCallerId::parse(ANONYMOUS_MIDDLEWARE_CALLER)?,
                };

                let scope_key = self.config.seller_origin.clone();

                // 1. Forbidden callers, emergency halt, circuit breaker, rogue watchdog, and
                //    verified_kernel::decide_owasp_guard_admission check.
                let circuit_open = self.circuit_breaker.check_admitted(&scope_key).is_err();
                let caller_quarantined =
                    self.rogue_watchdog.check_caller(&canonical_caller).is_err();
                let rate_check =
                    self.rate_limiter
                        .check_and_record(&canonical_caller, &scope_key, now_unix);
                let (rate_count, table_saturated) = match &rate_check {
                    Ok(remaining) => (
                        self.owasp_settings
                            .rate_limit_max_calls_per_window
                            .saturating_sub(remaining.saturating_add(1)),
                        false,
                    ),
                    Err(WebMcpGateError::CapacityExceeded { .. }) => {
                        (self.owasp_settings.rate_limit_max_calls_per_window, true)
                    }
                    Err(_) => (self.owasp_settings.rate_limit_max_calls_per_window, false),
                };

                if let Err(kernel_err) = decide_owasp_guard_admission(OwaspGuardDecisionInput {
                    caller_id: &canonical_caller,
                    forbidden_callers: &self.forbidden_callers,
                    circuit_key: scope_key.clone(),
                    emergency_halted: self.circuit_breaker.is_emergency_halted(),
                    caller_quarantined,
                    table_saturated,
                    circuit_open,
                    rate_count,
                    rate_limit: self.owasp_settings.rate_limit_max_calls_per_window,
                    consecutive_failures: 0,
                    max_consecutive_failures: self
                        .owasp_settings
                        .circuit_breaker_consecutive_failures,
                }) {
                    let (status, code) = match kernel_err {
                        webmcp_gate::verified_kernel::KernelErrorClass::CallerForbidden
                        | webmcp_gate::verified_kernel::KernelErrorClass::QuarantinedPrincipal => {
                            (403, "CALLER_FORBIDDEN_OR_QUARANTINED")
                        }
                        _ if rate_check.is_err()
                            && !circuit_open
                            && !self.circuit_breaker.is_emergency_halted() =>
                        {
                            let _ = self.rogue_watchdog.record_violation(
                                &canonical_caller,
                                "a2a_rpc",
                                SecurityViolationKind::RateLimitAbuse,
                                now_unix,
                            );
                            (429, "RATE_LIMIT_EXCEEDED")
                        }
                        _ => (503, "OWASP_GUARD_BLOCKED"),
                    };
                    return Ok(SellerRouteDecision::Reject {
                        status,
                        code,
                        message: format!(
                            "A2A RPC blocked by OWASP security monitor ({kernel_err:?})"
                        ),
                        headers: locked_down_security_headers(),
                    });
                }

                // 2. Enforce RFC 9449 DPoP proof when required or provided.
                if self.require_dpop || dpop_header.is_some() {
                    let Some(dpop_jws) = dpop_header else {
                        let _ = self.rogue_watchdog.record_violation(
                            &canonical_caller,
                            "a2a_rpc",
                            SecurityViolationKind::DpopFailure,
                            now_unix,
                        );
                        let _ = self.circuit_breaker.record_security_failure(
                            &scope_key,
                            now_unix,
                            "missing required DPoP proof",
                        );
                        return Ok(SellerRouteDecision::Reject {
                            status: 401,
                            code: "DPOP_REQUIRED",
                            message: "RFC 9449 DPoP header is required for A2A RPC".to_string(),
                            headers: locked_down_security_headers(),
                        });
                    };

                    if let Err(err) = verify_dpop_proof(
                        dpop_jws,
                        "POST",
                        &self.config.a2a_endpoint_url,
                        None,
                        expected_dpop_jkt,
                        now_unix,
                        self.dpop_max_iat_window_secs,
                        &mut self.dpop_jti_cache,
                    ) {
                        let _ = self.rogue_watchdog.record_violation(
                            &canonical_caller,
                            "a2a_rpc",
                            SecurityViolationKind::DpopFailure,
                            now_unix,
                        );
                        let _ = self.circuit_breaker.record_security_failure(
                            &scope_key,
                            now_unix,
                            format!("DPoP verification failed: {err}"),
                        );
                        return Ok(SellerRouteDecision::Reject {
                            status: 401,
                            code: "DPOP_VERIFICATION_FAILED",
                            message: err.to_string(),
                            headers: locked_down_security_headers(),
                        });
                    }
                }

                // 3. Enforce RFC 7493 Strict I-JSON on the bounded JSON-RPC request body.
                let Some(body_bytes) = body else {
                    return Ok(SellerRouteDecision::Reject {
                        status: 400,
                        code: "MISSING_JSON_BODY",
                        message: "POST /a2a/v1/rpc requires a strict I-JSON request body (RT2-04)"
                            .to_string(),
                        headers: locked_down_security_headers(),
                    });
                };
                if let Err(err) = parse_strict_ijson_slice(body_bytes, MAX_JCS_DEPTH) {
                    let _ = self.rogue_watchdog.record_violation(
                        &canonical_caller,
                        "a2a_rpc",
                        SecurityViolationKind::ToolPoisoning,
                        now_unix,
                    );
                    let _ = self.circuit_breaker.record_security_failure(
                        &scope_key,
                        now_unix,
                        format!("invalid strict I-JSON RPC body: {err}"),
                    );
                    return Ok(SellerRouteDecision::Reject {
                        status: 400,
                        code: "INVALID_JSON_BODY",
                        message: format!("strict I-JSON body validation failed: {err}"),
                        headers: locked_down_security_headers(),
                    });
                }

                Ok(SellerRouteDecision::ForwardA2aRpc {
                    headers,
                    negotiated_extensions,
                })
            }
            other => Ok(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webmcp_gate::a2a::verify_agent_card_signature;
    use webmcp_gate::attestation::{DpopProofClaims, sign_dpop_proof};
    use webmcp_gate::producer::WEBMCP_CHROME_ORIGIN_TRIAL_ID;

    const TEST_NOW_UNIX: u64 = 1_800_000_000;

    fn sample_config() -> SellerMiddlewareConfig {
        let mut cfg = SellerMiddlewareConfig::new("Acme Cloud Sales", "https://shop.acme.example");
        cfg.origin_trial = Some(OriginTrialDeliveryMode::FirstPartyOrigin {
            tokens: vec!["A1B2C3D4E5F6G7H8I9J0+/==".to_string()],
        });
        cfg.delegated_iframe_origins = vec!["https://checkout.acme.example".to_string()];
        cfg.allowed_cors_origins = vec!["https://buyer.example.com".to_string()];
        cfg.enable_x402 = true;
        cfg
    }

    fn req<'a>(method: &'a str, path: &'a str) -> SellerHttpRequestRef<'a> {
        SellerHttpRequestRef {
            method,
            path,
            content_length: None,
            origin_header: None,
            a2a_extensions_header: None,
        }
    }

    #[test]
    fn first_party_storefront_emits_origin_trial_and_delegated_permissions_policy()
    -> Result<(), WebMcpGateError> {
        let cfg = sample_config();
        let decision = evaluate_seller_request(&cfg, &req("GET", "/catalog/enterprise"))?;
        match decision {
            SellerRouteDecision::PassThrough { headers } => {
                assert_eq!(
                    headers.get("Origin-Trial"),
                    Some("A1B2C3D4E5F6G7H8I9J0+/==")
                );
                assert_eq!(
                    headers.get("Permissions-Policy"),
                    Some("tools=(self \"https://checkout.acme.example\")")
                );
                assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
                assert_eq!(headers.to_header_pairs().len(), 3);
            }
            other => panic!("expected PassThrough, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn third_party_origin_trial_omits_http_header_and_serves_external_loader_js_with_corp()
    -> Result<(), WebMcpGateError> {
        let mut cfg = sample_config();
        cfg.origin_trial = Some(OriginTrialDeliveryMode::ThirdPartyExternalScript {
            token: "ThirdPartyTokenXYZ123==".to_string(),
        });

        let storefront = evaluate_seller_request(&cfg, &req("GET", "/widget-host"))?;
        match storefront {
            SellerRouteDecision::PassThrough { headers } => {
                assert!(!headers.contains_header("Origin-Trial"));
                assert_eq!(
                    headers.get("Permissions-Policy"),
                    Some("tools=(self \"https://checkout.acme.example\")")
                );
            }
            other => panic!("expected PassThrough, got {other:?}"),
        }

        let loader = evaluate_seller_request(&cfg, &req("GET", DEFAULT_THIRD_PARTY_LOADER_PATH))?;
        match loader {
            SellerRouteDecision::ServeThirdPartyOriginTrialLoader {
                status,
                headers,
                body_js,
            } => {
                assert_eq!(status, 200);
                assert!(!headers.contains_header("Origin-Trial"));
                assert_eq!(
                    headers.get("Content-Type"),
                    Some("application/javascript; charset=utf-8")
                );
                assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
                assert_eq!(headers.get("Cache-Control"), Some("no-store"));
                assert_eq!(
                    headers.get("Cross-Origin-Resource-Policy"),
                    Some("cross-origin")
                );
                assert!(body_js.contains(WEBMCP_CHROME_ORIGIN_TRIAL_ID));
                assert!(body_js.contains("ThirdPartyTokenXYZ123=="));
                assert!(body_js.contains("document.createElement('meta')"));
            }
            other => panic!("expected ServeThirdPartyOriginTrialLoader, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn third_party_loader_returns_404_when_first_party_mode_configured()
    -> Result<(), WebMcpGateError> {
        let cfg = sample_config();
        let decision = evaluate_seller_request(&cfg, &req("GET", DEFAULT_THIRD_PARTY_LOADER_PATH))?;
        match decision {
            SellerRouteDecision::Reject {
                status,
                code,
                headers,
                ..
            } => {
                assert_eq!(status, 404);
                assert_eq!(code, "THIRD_PARTY_LOADER_NOT_CONFIGURED");
                assert!(!headers.contains_header("Origin-Trial"));
            }
            other => panic!("expected 404 Reject, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn locked_down_prefixes_catch_unreserved_percent_encoding_rt2_04() -> Result<(), WebMcpGateError>
    {
        let cfg = sample_config();
        for path in [
            "/admin",
            "/admin/users",
            "/ADMIN/audit",
            "/%61dmin/users",
            "/%41dmin/users",
            "/%73ecurity/keys",
            "/%61uth/login?next=/dashboard",
            "/security/keys",
            "/auth/callback?code=123",
        ] {
            let decision = evaluate_seller_request(&cfg, &req("GET", path))?;
            match decision {
                SellerRouteDecision::PassThrough { headers } => {
                    assert_eq!(headers.get("Permissions-Policy"), Some("tools=()"));
                    assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
                    assert_eq!(headers.get("Cache-Control"), Some("no-store"));
                    assert_eq!(
                        headers.get("Cross-Origin-Resource-Policy"),
                        Some("same-origin")
                    );
                    assert_eq!(
                        headers.get("Content-Security-Policy"),
                        Some("frame-ancestors 'none'")
                    );
                    assert!(
                        !headers.contains_header("Origin-Trial"),
                        "Origin-Trial leaked on locked-down path {path}"
                    );
                }
                other => panic!("expected locked-down PassThrough for {path}, got {other:?}"),
            }
        }

        // Segment boundary check: `/administrator` must NOT match `/admin`.
        let non_admin = evaluate_seller_request(&cfg, &req("GET", "/administrator"))?;
        match non_admin {
            SellerRouteDecision::PassThrough { headers } => {
                assert!(headers.contains_header("Origin-Trial"));
            }
            other => panic!("expected storefront PassThrough, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn rejects_matrix_params_encoded_delimiters_and_traversal_rt2_04() -> Result<(), WebMcpGateError>
    {
        let cfg = sample_config();
        for bad_path in [
            "/admin;v=1/users",
            "/admin/../catalog",
            "/%2e%2e/admin",
            "//admin",
            "/admin%2fusers",
            "/admin%5cusers",
            "/admin%00users",
            "/catalog\r\nX-Injected: 1",
            "relative/path",
        ] {
            let decision = evaluate_seller_request(&cfg, &req("GET", bad_path))?;
            match decision {
                SellerRouteDecision::Reject { status, code, .. } => {
                    assert_eq!(status, 400);
                    assert_eq!(code, "INVALID_PATH");
                }
                other => panic!("expected 400 INVALID_PATH for {bad_path:?}, got {other:?}"),
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_unlisted_origin_and_chunked_post_without_content_length_rt2_04()
    -> Result<(), WebMcpGateError> {
        let cfg = sample_config();

        for evil_origin in [
            "https://evil.attacker.example",
            "null",
            "http://shop.acme.example",
        ] {
            let decision = evaluate_seller_request(
                &cfg,
                &SellerHttpRequestRef {
                    method: "GET",
                    path: "/admin/users",
                    content_length: None,
                    origin_header: Some(evil_origin),
                    a2a_extensions_header: None,
                },
            )?;
            match decision {
                SellerRouteDecision::Reject { status, code, .. } => {
                    assert_eq!(status, 403);
                    assert_eq!(code, "ORIGIN_NOT_ALLOWED");
                }
                other => panic!("expected 403 ORIGIN_NOT_ALLOWED for {evil_origin}, got {other:?}"),
            }
        }

        // POST without Content-Length (chunked streaming) must fail closed with 411.
        let chunked_rpc = evaluate_seller_request(
            &cfg,
            &SellerHttpRequestRef {
                method: "POST",
                path: DEFAULT_A2A_RPC_PATH,
                content_length: None,
                origin_header: Some("https://shop.acme.example"),
                a2a_extensions_header: Some(EXT_UCP_AP2_MANDATE),
            },
        )?;
        match chunked_rpc {
            SellerRouteDecision::Reject { status, code, .. } => {
                assert_eq!(status, 411);
                assert_eq!(code, "LENGTH_REQUIRED");
            }
            other => panic!("expected 411 LENGTH_REQUIRED, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn config_enforces_deny_unknown_fields_and_a2a_endpoint_origin_parity_rt2_04() {
        let unknown_field_json = r#"{
            "seller_name": "Acme",
            "seller_origin": "https://shop.acme.example",
            "a2a_endpoint_url": "https://shop.acme.example/a2a/v1/rpc",
            "unexpected_key": true
        }"#;
        assert!(serde_json::from_str::<SellerMiddlewareConfig>(unknown_field_json).is_err());

        let mut mismatch_cfg = SellerMiddlewareConfig::new("Acme", "https://shop.acme.example");
        mismatch_cfg.a2a_endpoint_url = "https://evil.example.com/a2a/v1/rpc".to_string();
        assert!(mismatch_cfg.validate().is_err());
    }

    #[test]
    fn stateful_middleware_signs_agent_card_and_enforces_strict_ijson_dpop_and_owasp_rt2_04()
    -> Result<(), WebMcpGateError> {
        let cfg = sample_config();
        let seller_signer = Ed25519Identity::from_secret_bytes("vk:ed25519:seller-mw", [0x17; 32]);
        let buyer_signer = Ed25519Identity::from_secret_bytes("vk:ed25519:buyer-mw", [0x27; 32]);

        let mut forbidden = BTreeSet::new();
        forbidden.insert(CanonicalCallerId::parse("banned-bot")?);

        let settings = OwaspGuardSettings {
            rate_limit_max_calls_per_window: 5,
            ..OwaspGuardSettings::default()
        };

        let mut mw = SellerGateMiddleware::new(cfg, settings)?
            .with_agent_card_signer(seller_signer.clone())
            .with_forbidden_callers(forbidden)
            .with_require_dpop(true);

        // 1. AgentCard served by stateful middleware is Ed25519-signed.
        let card_dec = mw.evaluate_request_with_body(
            &req("GET", DEFAULT_AGENT_CARD_PATH),
            None,
            None,
            None,
            None,
            TEST_NOW_UNIX,
        )?;
        match card_dec {
            SellerRouteDecision::ServeAgentCard { body_json, .. } => {
                let card: AgentCard = serde_json::from_str(&body_json)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                verify_agent_card_signature(&card, &seller_signer.verifying_key_bytes())?;
            }
            other => panic!("expected signed ServeAgentCard, got {other:?}"),
        }

        let rpc_body = br#"{"jsonrpc":"2.0","id":1,"method":"tasks/send"}"#;
        let rpc_req = SellerHttpRequestRef {
            method: "POST",
            path: DEFAULT_A2A_RPC_PATH,
            content_length: Some(rpc_body.len()),
            origin_header: Some("https://buyer.example.com"),
            a2a_extensions_header: Some(EXT_UCP_AP2_MANDATE),
        };

        // 2. Forbidden caller blocked with 403.
        let banned_dec = mw.evaluate_request_with_body(
            &rpc_req,
            Some(rpc_body),
            Some("banned-bot"),
            None,
            None,
            TEST_NOW_UNIX,
        )?;
        assert!(matches!(
            banned_dec,
            SellerRouteDecision::Reject { status: 403, .. }
        ));

        // 3. Valid DPoP + strict I-JSON passes.
        let dpop = sign_dpop_proof(
            &buyer_signer,
            &DpopProofClaims {
                jti: "jti-mw-001".to_string(),
                htm: "POST".to_string(),
                htu: "https://shop.acme.example/a2a/v1/rpc".to_string(),
                iat: TEST_NOW_UNIX,
                ath: None,
                nonce: None,
            },
        )?;
        let ok_dec = mw.evaluate_request_with_body(
            &rpc_req,
            Some(rpc_body),
            Some("buyer-agent-1"),
            Some(&dpop),
            None,
            TEST_NOW_UNIX,
        )?;
        assert!(matches!(ok_dec, SellerRouteDecision::ForwardA2aRpc { .. }));

        // 4. Replaying the same DPoP jti fails closed with 401.
        let replay_dec = mw.evaluate_request_with_body(
            &rpc_req,
            Some(rpc_body),
            Some("buyer-agent-1"),
            Some(&dpop),
            None,
            TEST_NOW_UNIX,
        )?;
        assert!(matches!(
            replay_dec,
            SellerRouteDecision::Reject {
                status: 401,
                code: "DPOP_VERIFICATION_FAILED",
                ..
            }
        ));

        // 5. Duplicate-key JSON body fails Strict I-JSON with 400.
        let dup_body = br#"{"jsonrpc":"2.0","jsonrpc":"2.0","id":2}"#;
        let dpop2 = sign_dpop_proof(
            &buyer_signer,
            &DpopProofClaims {
                jti: "jti-mw-002".to_string(),
                htm: "POST".to_string(),
                htu: "https://shop.acme.example/a2a/v1/rpc".to_string(),
                iat: TEST_NOW_UNIX,
                ath: None,
                nonce: None,
            },
        )?;
        let dup_req = SellerHttpRequestRef {
            content_length: Some(dup_body.len()),
            ..rpc_req
        };
        let dup_dec = mw.evaluate_request_with_body(
            &dup_req,
            Some(dup_body),
            Some("buyer-agent-1"),
            Some(&dpop2),
            None,
            TEST_NOW_UNIX,
        )?;
        assert!(matches!(
            dup_dec,
            SellerRouteDecision::Reject {
                status: 400,
                code: "INVALID_JSON_BODY",
                ..
            }
        ));

        // 6. Emergency halt latches fail-closed with 503.
        mw.trigger_emergency_halt("operator_halt");
        let dpop3 = sign_dpop_proof(
            &buyer_signer,
            &DpopProofClaims {
                jti: "jti-mw-003".to_string(),
                htm: "POST".to_string(),
                htu: "https://shop.acme.example/a2a/v1/rpc".to_string(),
                iat: TEST_NOW_UNIX,
                ath: None,
                nonce: None,
            },
        )?;
        let halted_dec = mw.evaluate_request_with_body(
            &rpc_req,
            Some(rpc_body),
            Some("buyer-agent-1"),
            Some(&dpop3),
            None,
            TEST_NOW_UNIX,
        )?;
        assert!(matches!(
            halted_dec,
            SellerRouteDecision::Reject { status: 503, .. }
        ));
        Ok(())
    }

    #[test]
    fn negotiates_a2a_extensions_fail_closed_on_rpc_route() -> Result<(), WebMcpGateError> {
        let cfg = sample_config();

        let missing_ap2 = evaluate_seller_request(
            &cfg,
            &SellerHttpRequestRef {
                method: "POST",
                path: DEFAULT_A2A_RPC_PATH,
                content_length: Some(128),
                origin_header: None,
                a2a_extensions_header: Some(EXT_UCP_REFERENCE_2026),
            },
        )?;
        match missing_ap2 {
            SellerRouteDecision::Reject { status, code, .. } => {
                assert_eq!(status, 400);
                assert_eq!(code, "A2A_EXTENSION_NEGOTIATION_FAILED");
            }
            other => panic!("expected 400 Reject, got {other:?}"),
        }

        let header_val = format!("{EXT_UCP_AP2_MANDATE}, {EXT_X402_V2}");
        let valid_rpc = evaluate_seller_request(
            &cfg,
            &SellerHttpRequestRef {
                method: "POST",
                path: DEFAULT_A2A_RPC_PATH,
                content_length: Some(256),
                origin_header: Some("https://buyer.example.com"),
                a2a_extensions_header: Some(&header_val),
            },
        )?;
        match valid_rpc {
            SellerRouteDecision::ForwardA2aRpc {
                headers,
                negotiated_extensions,
            } => {
                assert!(negotiated_extensions.ap2_mandate_active);
                assert!(negotiated_extensions.x402_active);
                assert!(negotiated_extensions.security_locked);
                assert_eq!(
                    negotiated_extensions.ucp_registry_id.as_deref(),
                    Some(UCP_REGISTRY_ID_AP2)
                );
                assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
                assert_eq!(headers.get("Cache-Control"), Some("no-store"));
                assert_eq!(headers.get("Permissions-Policy"), Some("tools=()"));
                assert!(
                    headers
                        .get("X-A2A-Extensions")
                        .is_some_and(|v| v.contains(EXT_UCP_AP2_MANDATE))
                );
            }
            other => panic!("expected ForwardA2aRpc, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn build_ucp_discovery_manifest_rejects_insecure_origin() {
        let cfg = SellerMiddlewareConfig::new("Bad Seller", "http://shop.acme.example");
        assert!(build_ucp_discovery_manifest(&cfg).is_err());
    }
}
