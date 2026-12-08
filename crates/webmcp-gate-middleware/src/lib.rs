//! Framework-agnostic pure-Rust HTTP middleware adapter for `webmcp-gate`.
//!
//! # Architectural Rationale & Decision Record (`v0.5.0`)
//! - **Zero Framework Bloat:** Instead of pulling `tokio`, `hyper`, `axum`, or `actix-web` into
//!   the dependency tree, this crate operates on borrowed HTTP request metadata
//!   ([`SellerHttpRequestRef`]) and returns a deterministic [`SellerRouteDecision`] carrying
//!   header pairs ([`SellerHttpResponseHeaders::to_header_pairs`]) and serialized response bodies.
//!   Callers can adapt it in ~15 lines to any Rust web stack (`axum`, `actix-web`, `rocket`,
//!   `tower`, `tiny_http`, or `std::net::TcpListener`).
//! - **Chrome WebMCP Origin Trial `4163014905550602241` 1P vs. 3P Enforcement:** Delegates header
//!   construction to [`webmcp_gate::producer::build_seller_webmcp_http_headers`], which emits
//!   `Origin-Trial` strictly for [`OriginTrialDeliveryMode::FirstPartyOrigin`] and never for
//!   [`OriginTrialDeliveryMode::ThirdPartyExternalScript`]. Third-party embedded widgets are served
//!   the compliant programmatic `<meta>` injector via
//!   [`webmcp_gate::producer::render_third_party_origin_trial_loader_js`] on
//!   `cfg.third_party_loader_path`.
//! - **Locked-Down Admin/Security Isolation:** Requests matching `cfg.locked_down_prefixes`
//!   (default `["/admin", "/security", "/auth"]`) are evaluated with highest priority, emitting
//!   `Permissions-Policy: tools=()`, `X-Content-Type-Options: nosniff`, and
//!   `Cache-Control: no-store`, and **never** emitting `Origin-Trial`.
//! - **Fail-Closed A2A & UCP-E-000006 Negotiation:** `/.well-known/agent-card.json` and
//!   `/.well-known/ucp` are served directly with `no-store` and `nosniff`, while `POST /a2a/v1/rpc`
//!   enforces `X-A2A-Extensions` negotiation via [`webmcp_gate::a2a::negotiate_a2a_extensions`],
//!   rejecting missing required AP2 mandate extensions before any RPC handler runs.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use webmcp_gate::a2a::{
    A2A_PROTOCOL_VERSION_V1, AgentCard, EXT_AP2_A2A_V1, EXT_UCP_AP2_MANDATE,
    EXT_UCP_REFERENCE_2026, EXT_X402_V1, EXT_X402_V2, NegotiatedExtensions,
    UCP_CAPABILITY_AP2_MANDATE, UCP_CAPABILITY_SHOPPING_AP2_ALIAS, UCP_REGISTRY_ID_AP2,
    UCP_SCHEMA_AP2_MANDATE_2026, WELL_KNOWN_AGENT_CARD_PATH, build_seller_sales_agent_card,
    negotiate_a2a_extensions, validate_external_https_url,
};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::producer::{
    OriginTrialDeliveryMode, build_locked_down_permissions_policy_header,
    build_seller_webmcp_http_headers, render_third_party_origin_trial_loader_js,
};
use webmcp_gate::types::CanonicalOrigin;
use webmcp_gate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};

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

/// Default locked-down route prefixes where WebMCP is unconditionally disabled (`tools=()`).
pub const DEFAULT_LOCKED_DOWN_PREFIXES: [&str; 3] = ["/admin", "/security", "/auth"];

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
pub struct SellerMiddlewareConfig {
    pub seller_name: String,
    pub seller_origin: String,
    pub a2a_endpoint_url: String,
    #[serde(default)]
    pub origin_trial: Option<OriginTrialDeliveryMode>,
    #[serde(default)]
    pub delegated_iframe_origins: Vec<String>,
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

    /// Validates all configured origins, endpoint URLs, route paths, and Origin Trial / iframe
    /// delegation settings fail-closed.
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

        let _ = canonicalize_strict_https_seller_origin(&self.seller_origin)?;
        validate_external_https_url(&self.a2a_endpoint_url)?;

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
}

/// Deterministic routing & security-header decision returned by [`evaluate_seller_request`].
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
    /// Fail-closed rejection (`400`, `404`, `405`, `413`) with structured machine-readable `code`.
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

fn validate_config_route_path(field: &str, path: &str) -> Result<(), WebMcpGateError> {
    if path.is_empty()
        || !path.starts_with('/')
        || path != path.trim()
        || !path.is_ascii()
        || has_invisible_bidi_or_control(path)
        || path
            .chars()
            .any(|c| is_any_control_char(c) || c.is_ascii_whitespace())
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains("//")
    {
        return Err(WebMcpGateError::A2aProtocolError(format!(
            "SellerMiddlewareConfig '{field}' must be a clean absolute ASCII path starting with '/'"
        )));
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "SellerMiddlewareConfig '{field}' must not contain dot path segments"
            )));
        }
    }
    Ok(())
}

fn has_unsafe_header_or_token_chars(raw: &str) -> bool {
    !raw.is_ascii() || has_invisible_bidi_or_control(raw) || raw.chars().any(is_any_control_char)
}

fn validate_request_path(raw_path: &str) -> Result<&str, &'static str> {
    if raw_path.is_empty()
        || !raw_path.starts_with('/')
        || has_unsafe_header_or_token_chars(raw_path)
        || raw_path.chars().any(|c| c.is_ascii_whitespace())
    {
        return Err("request path must be a non-empty ASCII path starting with '/'");
    }

    let path_only = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    let lower = path_only.to_ascii_lowercase();
    if path_only.contains('\\')
        || path_only.contains("//")
        || lower.contains("%5c")
        || lower.contains("%2f")
    {
        return Err("request path contains forbidden backslash, double-slash, or encoded slash");
    }

    for seg in path_only.split('/') {
        if seg == "."
            || seg == ".."
            || seg.eq_ignore_ascii_case("%2e")
            || seg.eq_ignore_ascii_case("%2e%2e")
        {
            return Err("request path contains forbidden dot traversal segment");
        }
    }

    Ok(path_only)
}

fn matches_locked_down_prefix(path: &str, prefixes: &[String]) -> bool {
    for prefix in prefixes {
        let normalized_prefix = if prefix.len() > 1 {
            prefix.trim_end_matches('/')
        } else {
            prefix.as_str()
        };
        if normalized_prefix == "/" {
            return true;
        }
        if path.eq_ignore_ascii_case(normalized_prefix) {
            return true;
        }
        if path.len() > normalized_prefix.len()
            && path.is_char_boundary(normalized_prefix.len())
            && path[..normalized_prefix.len()].eq_ignore_ascii_case(normalized_prefix)
            && path.as_bytes()[normalized_prefix.len()] == b'/'
        {
            return true;
        }
    }
    false
}

fn locked_down_security_headers() -> SellerHttpResponseHeaders {
    let mut headers = SellerHttpResponseHeaders::default();
    let (pp_name, pp_val) = build_locked_down_permissions_policy_header();
    headers.push(pp_name, pp_val);
    headers.push("X-Content-Type-Options", "nosniff");
    headers.push("Cache-Control", "no-store");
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
/// Enforces:
/// 1. Locked-down prefixes (`cfg.locked_down_prefixes`) -> `Permissions-Policy: tools=()`,
///    `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and **never** `Origin-Trial`.
/// 2. `cfg.agent_card_path` (`GET`/`HEAD`) -> Google A2A v1.0 `AgentCard` JSON.
/// 3. `cfg.ucp_discovery_path` (`GET`/`HEAD`) -> canonical `UCP-E-000006` discovery JSON.
/// 4. `cfg.third_party_loader_path` (`GET`/`HEAD`) -> Chrome Origin Trial `4163014905550602241`
///    external 3P JS loader (when `ThirdPartyExternalScript` is configured, else `404`).
/// 5. `cfg.a2a_rpc_path` (`POST`) -> `413` body-size cap + fail-closed `X-A2A-Extensions`
///    negotiation via [`webmcp_gate::a2a::negotiate_a2a_extensions`].
/// 6. All other storefront routes -> `413` body-size cap + 1P-only `Origin-Trial` &
///    `Permissions-Policy: tools=(self ...)` via
///    [`webmcp_gate::producer::build_seller_webmcp_http_headers`].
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
        && has_unsafe_header_or_token_chars(origin_hdr)
    {
        return Ok(SellerRouteDecision::Reject {
            status: 400,
            code: "INVALID_ORIGIN_HEADER",
            message: "Origin header contains forbidden control or non-ASCII characters".to_string(),
            headers: locked_down_security_headers(),
        });
    }

    let path = match validate_request_path(req.path) {
        Ok(p) => p,
        Err(reason) => {
            return Ok(SellerRouteDecision::Reject {
                status: 400,
                code: "INVALID_PATH",
                message: reason.to_string(),
                headers: locked_down_security_headers(),
            });
        }
    };

    let method_upper = req.method.to_ascii_uppercase();

    // 1. Locked-down prefixes always win: disable WebMCP (`tools=()`), never emit Origin-Trial.
    if matches_locked_down_prefix(path, &cfg.locked_down_prefixes) {
        let headers = locked_down_security_headers();
        if let Some(len) = req.content_length
            && len > cfg.max_body_bytes
        {
            return Ok(reject_payload_too_large(len, cfg.max_body_bytes, headers));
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
        if let Some(len) = req.content_length
            && len > cfg.max_body_bytes
        {
            return Ok(reject_payload_too_large(len, cfg.max_body_bytes, headers));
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
    if let Some(len) = req.content_length
        && len > cfg.max_body_bytes
    {
        return Ok(reject_payload_too_large(
            len,
            cfg.max_body_bytes,
            locked_down_security_headers(),
        ));
    }

    let mut pairs =
        build_seller_webmcp_http_headers(cfg.origin_trial.as_ref(), &cfg.delegated_iframe_origins)?;
    pairs.push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));
    Ok(SellerRouteDecision::PassThrough {
        headers: SellerHttpResponseHeaders::new(pairs),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use webmcp_gate::producer::WEBMCP_CHROME_ORIGIN_TRIAL_ID;

    fn sample_config() -> SellerMiddlewareConfig {
        let mut cfg = SellerMiddlewareConfig::new("Acme Cloud Sales", "https://shop.acme.example");
        cfg.origin_trial = Some(OriginTrialDeliveryMode::FirstPartyOrigin {
            tokens: vec!["A1B2C3D4E5F6G7H8I9J0+/==".to_string()],
        });
        cfg.delegated_iframe_origins = vec!["https://checkout.acme.example".to_string()];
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
    fn third_party_origin_trial_omits_http_header_and_serves_external_loader_js()
    -> Result<(), WebMcpGateError> {
        let mut cfg = sample_config();
        cfg.origin_trial = Some(OriginTrialDeliveryMode::ThirdPartyExternalScript {
            token: "ThirdPartyTokenXYZ123==".to_string(),
        });

        // Host storefront page MUST NOT emit Origin-Trial HTTP header in 3P mode.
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

        // External 3P JS loader route serves the programmatic <meta> injector without Origin-Trial header.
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
    fn locked_down_prefixes_enforce_tools_empty_and_suppress_origin_trial()
    -> Result<(), WebMcpGateError> {
        let cfg = sample_config();
        for path in [
            "/admin",
            "/admin/users",
            "/ADMIN/audit",
            "/security/keys",
            "/auth/callback?code=123",
        ] {
            let decision = evaluate_seller_request(&cfg, &req("GET", path))?;
            match decision {
                SellerRouteDecision::PassThrough { headers } => {
                    assert_eq!(headers.get("Permissions-Policy"), Some("tools=()"));
                    assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
                    assert_eq!(headers.get("Cache-Control"), Some("no-store"));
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
    fn serves_agent_card_and_ucp_discovery_manifests() -> Result<(), WebMcpGateError> {
        let cfg = sample_config();

        let card_decision = evaluate_seller_request(&cfg, &req("GET", DEFAULT_AGENT_CARD_PATH))?;
        match card_decision {
            SellerRouteDecision::ServeAgentCard {
                status,
                headers,
                body_json,
            } => {
                assert_eq!(status, 200);
                assert_eq!(
                    headers.get("Content-Type"),
                    Some("application/json; charset=utf-8")
                );
                assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
                assert_eq!(headers.get("Cache-Control"), Some("no-store"));
                assert_eq!(headers.get("Permissions-Policy"), Some("tools=()"));
                assert!(!headers.contains_header("Origin-Trial"));
                let parsed: AgentCard = serde_json::from_str(&body_json)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                parsed.validate()?;
                assert_eq!(parsed.name, "Acme Cloud Sales");
            }
            other => panic!("expected ServeAgentCard, got {other:?}"),
        }

        let ucp_decision = evaluate_seller_request(&cfg, &req("GET", DEFAULT_UCP_DISCOVERY_PATH))?;
        match ucp_decision {
            SellerRouteDecision::ServeUcpDiscovery {
                status,
                headers,
                body_json,
            } => {
                assert_eq!(status, 200);
                assert_eq!(
                    headers.get("Content-Type"),
                    Some("application/json; charset=utf-8")
                );
                assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
                assert_eq!(headers.get("Cache-Control"), Some("no-store"));
                let val: Value = serde_json::from_str(&body_json)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                assert_eq!(val["ucp"]["registryId"], UCP_REGISTRY_ID_AP2);
                assert_eq!(
                    val["ucp"]["capabilities"][0]["name"],
                    UCP_CAPABILITY_AP2_MANDATE
                );
                assert_eq!(
                    val["discovery"]["agentCardUrl"],
                    "https://shop.acme.example/.well-known/agent-card.json"
                );
            }
            other => panic!("expected ServeUcpDiscovery, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn enforces_405_method_not_allowed_and_413_payload_too_large() -> Result<(), WebMcpGateError> {
        let mut cfg = sample_config();
        cfg.max_body_bytes = 1024;

        let wrong_method_card =
            evaluate_seller_request(&cfg, &req("POST", DEFAULT_AGENT_CARD_PATH))?;
        match wrong_method_card {
            SellerRouteDecision::Reject {
                status,
                code,
                headers,
                ..
            } => {
                assert_eq!(status, 405);
                assert_eq!(code, "METHOD_NOT_ALLOWED");
                assert_eq!(headers.get("Allow"), Some("GET, HEAD"));
            }
            other => panic!("expected 405 Reject, got {other:?}"),
        }

        let wrong_method_rpc = evaluate_seller_request(&cfg, &req("GET", DEFAULT_A2A_RPC_PATH))?;
        match wrong_method_rpc {
            SellerRouteDecision::Reject {
                status,
                code,
                headers,
                ..
            } => {
                assert_eq!(status, 405);
                assert_eq!(code, "METHOD_NOT_ALLOWED");
                assert_eq!(headers.get("Allow"), Some("POST"));
            }
            other => panic!("expected 405 Reject, got {other:?}"),
        }

        let oversized_rpc = evaluate_seller_request(
            &cfg,
            &SellerHttpRequestRef {
                method: "POST",
                path: DEFAULT_A2A_RPC_PATH,
                content_length: Some(2048),
                origin_header: None,
                a2a_extensions_header: Some(EXT_UCP_AP2_MANDATE),
            },
        )?;
        match oversized_rpc {
            SellerRouteDecision::Reject { status, code, .. } => {
                assert_eq!(status, 413);
                assert_eq!(code, "PAYLOAD_TOO_LARGE");
            }
            other => panic!("expected 413 Reject, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn negotiates_a2a_extensions_fail_closed_on_rpc_route() -> Result<(), WebMcpGateError> {
        let cfg = sample_config();

        // Missing required AP2 mandate extension -> 400 reject.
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

        // Valid AP2 + x402 negotiation -> ForwardA2aRpc with security_locked=true.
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
    fn rejects_path_traversal_and_control_char_smuggling() -> Result<(), WebMcpGateError> {
        let cfg = sample_config();
        for bad_path in [
            "/admin/../catalog",
            "//admin",
            "/admin%2fusers",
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
    fn build_ucp_discovery_manifest_rejects_insecure_origin() {
        let cfg = SellerMiddlewareConfig::new("Bad Seller", "http://shop.acme.example");
        assert!(build_ucp_discovery_manifest(&cfg).is_err());
    }
}
