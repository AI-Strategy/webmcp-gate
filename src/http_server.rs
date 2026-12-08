#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
//! Pure-Rust loopback-only HTTP/1.1 server for `webmcp-gate serve` (`v0.5.0`).
//!
//! # Architectural Rationale & Decision Record (`v0.5.0`)
//! - **Zero New Dependencies & `#![forbid(unsafe_code)]`:** Implemented strictly on
//!   `std::net::{TcpListener, TcpStream}` to keep the trusted computing base minimal and auditable.
//! - **5 Security-Mediation Invariants (Zero Bypass):**
//!   1. **Loopback-Only Bind & Port Guard:** Binds strictly to `127.0.0.1` or `::1`
//!      (`SocketAddr::ip().is_loopback()`), rejecting `0.0.0.0`, `::`, LAN IPs, or hostnames with
//!      [`WebMcpGateError::HttpBindForbidden`], and rejecting `FORBIDDEN_STANDARD_PORTS`
//!      (`3000, 5432, 7474, 7687, 8080`) and the active CDP port with
//!      [`WebMcpGateError::ForbiddenStandardPort`].
//!   2. **Bounded Ingress & Wall-Clock Timeouts:** Caps request-line + headers at `16 KiB`, JSON
//!      request bodies at `4 MiB` (`413 PayloadTooLarge` without allocating oversize bodies),
//!      enforces read/write timeouts (`408 HttpRequestTimeout`), rejects `Content-Length` +
//!      `Transfer-Encoding` smuggling (`400 HttpProtocolError`), and closes each connection
//!      (`Connection: close`) to eliminate keep-alive desynchronization.
//!   3. **Strict RFC 7493 I-JSON Ingress:** Parses all JSON-RPC bodies via
//!      [`crate::jcs::parse_strict_ijson_slice`] with `MAX_JCS_DEPTH`.
//!   4. **Zero-Trust Response Headers & DNS-Rebinding Defense:** Emits
//!      `Permissions-Policy: tools=()`, `X-Content-Type-Options: nosniff`, and
//!      `Cache-Control: no-store` on every endpoint, and validates any supplied `Origin` header via
//!      [`CanonicalOrigin::parse_with_policy`] (rejecting cross-origin DNS rebinding with `403`).
//!   5. **Exact Cryptographic Entrypoints:** Routes `POST /a2a` and `POST /a2a/v1/rpc` exclusively
//!      through [`handle_a2a_jsonrpc_with_context`] (forwarding `X-A2A-Extensions` and `DPoP`),
//!      gates `GET /a2a/v1/tasks/{id}/events` and `POST /a2a/stream` through
//!      [`A2aTaskStore::verify_task_access`] + monotonic `verify_no_downgrade` (`404` oracle
//!      protection), serves validated `AgentCard` and UCP `2026-08-25` manifests, and routes
//!      `POST /mcp` through the caller-supplied [`LoopbackHttpBackend::handle_mcp_rpc`] choke-point.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::a2a::{
    A2A_PROTOCOL_VERSION_V1, A2aExecutionContext, A2aTask, A2aTaskStore, AgentCard,
    EXT_UCP_AP2_MANDATE, EXT_UCP_REFERENCE_2026, UCP_CAPABILITY_AP2_MANDATE, UCP_REGISTRY_ID_AP2,
    UCP_SCHEMA_AP2_MANDATE_2026, WELL_KNOWN_AGENT_CARD_PATH, build_seller_sales_agent_card,
    handle_a2a_jsonrpc_with_context, negotiate_a2a_extensions,
};
use crate::attestation::{CheckpointedMerkleWormLog, Ed25519Identity};
use crate::error::WebMcpGateError;
use crate::jcs::{MAX_JCS_DEPTH, parse_strict_ijson_slice};
use crate::owasp_guard::{
    CircuitState, OwaspGuardSettings, OwaspSecurityMonitor, SecurityViolationKind,
};
use crate::policy::{FORBIDDEN_STANDARD_PORTS, ProjectedWebMcpTool, WebMcpGatePolicy};
use crate::producer::build_locked_down_permissions_policy_header;
use crate::reputation::{ReputationLedger, ReputationTrustPolicy};
use crate::sales::{IdempotencyLedger, SalesGatePolicy, X402ReplayLedger};
use crate::types::CanonicalCallerId;
use crate::verified_kernel::canonicalize_and_classify_route_path;
use crate::verified_kernel::capabilities::CanonicalRoutePath;

/// Default loopback bind address for `webmcp-gate serve`.
pub const DEFAULT_HTTP_BIND_ADDR: &str = "127.0.0.1:9440";

/// Maximum permitted HTTP request-line + headers byte budget (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum permitted HTTP JSON request body size (`4 MiB`), matching `MAX_MCP_STDIN_LINE_BYTES`.
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Default socket read timeout in milliseconds.
pub const DEFAULT_HTTP_READ_TIMEOUT_MS: u64 = 5_000;

/// Default socket write timeout in milliseconds.
pub const DEFAULT_HTTP_WRITE_TIMEOUT_MS: u64 = 5_000;

/// Default maximum HTTP header entries accepted on a single request.
pub const MAX_HTTP_HEADER_COUNT: usize = 64;

/// Default bounded worker pool size for concurrent loopback HTTP connections (`RT2-18`).
pub const DEFAULT_HTTP_MAX_CONCURRENT_CONNECTIONS: usize = 16;

/// Hard upper bound on HTTP worker pool threads (`RT2-18`).
pub const MAX_HTTP_WORKER_POOL_SIZE: usize = 64;

/// Default bounded queue capacity for accepted loopback HTTP sockets (`RT2-18`).
pub const DEFAULT_HTTP_WORKER_QUEUE_CAPACITY: usize = 64;

/// Sensitive path prefixes locked down via kernel [`CanonicalRoutePath`] (`RT2-18`, `RT2-36`).
const HTTP_LOCKED_DOWN_PREFIXES: &[&str] = &["/admin", "/security", "/auth"];

/// Configuration for [`LoopbackHttpServer`].
#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    pub bind_addr: String,
    pub seller_name: String,
    pub seller_origin: String,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub read_timeout_ms: u64,
    pub write_timeout_ms: u64,
    /// Total wall-clock deadline across all reads/writes for a single HTTP request (`M-2`, Slowloris defense).
    pub total_request_timeout_ms: u64,
    /// Bounded worker pool concurrency limit (`RT2-18`, clamped to `1..=64`).
    pub max_concurrent_connections: usize,
    /// Bounded accepted-socket queue capacity (`RT2-18`, clamped to `1..=256`).
    pub worker_queue_capacity: usize,
    pub max_requests: Option<usize>,
    pub require_ap2: bool,
    pub enable_x402: bool,
    pub now_unix_override: Option<u64>,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_HTTP_BIND_ADDR.to_string(),
            seller_name: "WebMCP Gate Seller Agent".to_string(),
            seller_origin: "https://seller.webmcp-gate.example".to_string(),
            max_header_bytes: MAX_HTTP_HEADER_BYTES,
            max_body_bytes: MAX_HTTP_BODY_BYTES,
            read_timeout_ms: DEFAULT_HTTP_READ_TIMEOUT_MS,
            write_timeout_ms: DEFAULT_HTTP_WRITE_TIMEOUT_MS,
            total_request_timeout_ms: 10_000,
            max_concurrent_connections: DEFAULT_HTTP_MAX_CONCURRENT_CONNECTIONS,
            worker_queue_capacity: DEFAULT_HTTP_WORKER_QUEUE_CAPACITY,
            max_requests: None,
            require_ap2: true,
            enable_x402: true,
            now_unix_override: None,
        }
    }
}

/// Optional RFC 9449 DPoP header bundle extracted from an incoming HTTP request.
#[derive(Debug, Clone, Copy)]
pub struct DpopHeaderBundle<'a> {
    pub dpop_jws: &'a str,
    pub caller_id: &'a str,
    pub company_id: &'a str,
    pub signer_kid: &'a str,
    pub access_token: Option<&'a str>,
    pub http_method: &'a str,
}

/// Callback trait for routing `POST /mcp` JSON-RPC 2.0 payloads through the exact same
/// `handle_mcp_request` + `enforce_universal_mcp_caller_gate` choke-point as stdio MCP.
pub trait McpHttpDispatcher {
    fn handle_mcp_jsonrpc(&mut self, request: &Value, policy: &WebMcpGatePolicy) -> Option<Value>;
}

impl<F> McpHttpDispatcher for F
where
    F: FnMut(&Value, &WebMcpGatePolicy) -> Option<Value>,
{
    fn handle_mcp_jsonrpc(&mut self, request: &Value, policy: &WebMcpGatePolicy) -> Option<Value> {
        (self)(request, policy)
    }
}

/// Unified security-mediation backend trait implemented by [`HttpGateRuntime`] and by the CLI's
/// `McpSessionState` adapter so HTTP A2A/SSE/MCP routes share one live state store and one
/// unified [`OwaspSecurityMonitor`] (`RT2-01`, `RT2-02`, `RT2-17`).
pub trait LoopbackHttpBackend {
    fn policy(&self) -> &WebMcpGatePolicy;

    #[allow(clippy::too_many_arguments)]
    fn handle_a2a_rpc(
        &mut self,
        req: &Value,
        raw_extension_header: Option<&str>,
        dpop: Option<&DpopHeaderBundle<'_>>,
        request_target_uri: &str,
        agent_card: &AgentCard,
        now_unix: u64,
    ) -> Result<Value, WebMcpGateError>;

    #[allow(clippy::too_many_arguments)]
    fn authorize_and_snapshot_task(
        &mut self,
        task_id: &str,
        raw_extension_header: Option<&str>,
        dpop: Option<&DpopHeaderBundle<'_>>,
        request_target_uri: &str,
        agent_card: &AgentCard,
        now_unix: u64,
    ) -> Result<A2aTask, WebMcpGateError>;

    fn handle_mcp_rpc(&mut self, req: &Value) -> Option<Value>;

    /// Records a pre-route HTTP security violation (e.g. `OriginNotAllowed`, `Sec-Fetch-Site: cross-site`)
    /// into the shared [`OwaspSecurityMonitor`] and WORM log (`RT2-01`).
    fn record_http_security_violation(
        &mut self,
        _raw_scope: &str,
        _err: &WebMcpGateError,
        _now_unix: u64,
    ) {
    }

    /// Returns `true` when the shared [`OwaspSecurityMonitor`] emergency kill switch is latched.
    fn is_emergency_halted(&self) -> bool {
        false
    }
}

/// Self-contained library runtime implementing [`LoopbackHttpBackend`] with full A2A/AP2/DPoP
/// cryptographic enforcement, unified [`OwaspSecurityMonitor`], and a pluggable [`McpHttpDispatcher`].
pub struct HttpGateRuntime<D: McpHttpDispatcher> {
    pub policy: WebMcpGatePolicy,
    pub sales_policy: SalesGatePolicy,
    pub a2a_store: A2aTaskStore,
    pub idempotency_ledger: IdempotencyLedger,
    pub x402_replay_ledger: X402ReplayLedger,
    pub reputation_ledger: ReputationLedger,
    pub reputation_policy: ReputationTrustPolicy,
    pub worm_log: CheckpointedMerkleWormLog,
    pub gate_signer: Ed25519Identity,
    pub projected_tools: BTreeMap<String, ProjectedWebMcpTool>,
    pub owasp_monitor: Option<OwaspSecurityMonitor>,
    pub authenticated_caller: Option<CanonicalCallerId>,
    pub mcp_dispatcher: D,
}

impl<D: McpHttpDispatcher> HttpGateRuntime<D> {
    #[must_use]
    pub fn new(policy: WebMcpGatePolicy, gate_signer: Ed25519Identity, mcp_dispatcher: D) -> Self {
        Self {
            policy,
            sales_policy: SalesGatePolicy::default(),
            a2a_store: A2aTaskStore::new(),
            idempotency_ledger: IdempotencyLedger::new(),
            x402_replay_ledger: X402ReplayLedger::new(),
            reputation_ledger: ReputationLedger::new(),
            reputation_policy: ReputationTrustPolicy::default(),
            worm_log: CheckpointedMerkleWormLog::new("webmcp-gate.http.v0.5"),
            gate_signer,
            projected_tools: BTreeMap::new(),
            owasp_monitor: OwaspSecurityMonitor::new(OwaspGuardSettings::default()).ok(),
            authenticated_caller: None,
            mcp_dispatcher,
        }
    }

    /// Configures custom validated [`OwaspGuardSettings`] on this HTTP runtime (`RT2-01`).
    pub fn with_owasp_settings(
        mut self,
        settings: OwaspGuardSettings,
    ) -> Result<Self, WebMcpGateError> {
        self.owasp_monitor = Some(OwaspSecurityMonitor::new(settings)?);
        Ok(self)
    }

    /// Pins a host-authenticated caller principal on this HTTP runtime (`RT2-01`).
    #[must_use]
    pub fn with_authenticated_caller(mut self, caller: CanonicalCallerId) -> Self {
        self.authenticated_caller = Some(caller);
        self
    }
}

impl<D: McpHttpDispatcher> LoopbackHttpBackend for HttpGateRuntime<D> {
    fn policy(&self) -> &WebMcpGatePolicy {
        &self.policy
    }

    fn handle_a2a_rpc(
        &mut self,
        req: &Value,
        raw_extension_header: Option<&str>,
        dpop: Option<&DpopHeaderBundle<'_>>,
        request_target_uri: &str,
        agent_card: &AgentCard,
        now_unix: u64,
    ) -> Result<Value, WebMcpGateError> {
        let Some(monitor) = self.owasp_monitor.as_mut() else {
            return Err(WebMcpGateError::AttestationError(
                "OwaspSecurityMonitor uninitialized on HttpGateRuntime (fail-closed)".to_string(),
            ));
        };
        let mut ctx = A2aExecutionContext {
            agent_card,
            raw_extension_header,
            caller: None,
            webmcp_policy: &self.policy,
            sales_policy: &self.sales_policy,
            idempotency_ledger: &mut self.idempotency_ledger,
            x402_replay_ledger: &mut self.x402_replay_ledger,
            reputation_ledger: &self.reputation_ledger,
            reputation_policy: &self.reputation_policy,
            worm_log: &mut self.worm_log,
            gate_signer: &self.gate_signer,
            projected_tools: &self.projected_tools,
            now_unix,
        };
        dispatch_a2a_http_rpc(
            req,
            &mut self.a2a_store,
            &mut ctx,
            dpop,
            request_target_uri,
            monitor,
            self.authenticated_caller.as_ref(),
        )
    }

    fn authorize_and_snapshot_task(
        &mut self,
        task_id: &str,
        raw_extension_header: Option<&str>,
        dpop: Option<&DpopHeaderBundle<'_>>,
        request_target_uri: &str,
        agent_card: &AgentCard,
        now_unix: u64,
    ) -> Result<A2aTask, WebMcpGateError> {
        let Some(monitor) = self.owasp_monitor.as_mut() else {
            return Err(WebMcpGateError::AttestationError(
                "OwaspSecurityMonitor uninitialized on HttpGateRuntime (fail-closed)".to_string(),
            ));
        };
        let mut ctx = A2aExecutionContext {
            agent_card,
            raw_extension_header,
            caller: None,
            webmcp_policy: &self.policy,
            sales_policy: &self.sales_policy,
            idempotency_ledger: &mut self.idempotency_ledger,
            x402_replay_ledger: &mut self.x402_replay_ledger,
            reputation_ledger: &self.reputation_ledger,
            reputation_policy: &self.reputation_policy,
            worm_log: &mut self.worm_log,
            gate_signer: &self.gate_signer,
            projected_tools: &self.projected_tools,
            now_unix,
        };
        authorize_and_snapshot_a2a_task_sse(
            task_id,
            &mut self.a2a_store,
            &mut ctx,
            dpop,
            request_target_uri,
            monitor,
            self.authenticated_caller.as_ref(),
        )
    }

    fn handle_mcp_rpc(&mut self, req: &Value) -> Option<Value> {
        self.mcp_dispatcher.handle_mcp_jsonrpc(req, &self.policy)
    }

    fn record_http_security_violation(
        &mut self,
        raw_scope: &str,
        err: &WebMcpGateError,
        now_unix: u64,
    ) {
        if let Some(monitor) = self.owasp_monitor.as_mut()
            && let Ok(caller) =
                OwaspSecurityMonitor::resolve_effective_caller(self.authenticated_caller.as_ref())
        {
            let _ = record_http_owasp_gate_error(
                monitor,
                &mut self.worm_log,
                &self.gate_signer,
                &caller,
                raw_scope,
                Some(&self.policy.allowed_https_domains),
                "http_ingress",
                self.policy.read_only_only_mvp,
                err,
                now_unix,
            );
        }
    }

    fn is_emergency_halted(&self) -> bool {
        self.owasp_monitor
            .as_ref()
            .is_some_and(OwaspSecurityMonitor::is_emergency_halted)
    }
}

/// Appends a signed WORM audit leaf using a monotonically clamped timestamp (`RT2-01`, `RT2-02`).
#[allow(clippy::too_many_arguments)]
fn append_monotonic_worm_leaf(
    worm_log: &mut CheckpointedMerkleWormLog,
    gate_signer: &Ed25519Identity,
    operation: &str,
    caller_id: &str,
    scope: &str,
    tool_name: Option<&str>,
    read_only_only_mvp: bool,
    payload: &Value,
    now_unix: u64,
) -> Result<(), WebMcpGateError> {
    let last_ts = worm_log.receipts().last().map_or(0, |r| r.issued_at_unix);
    let monotonic_ts = now_unix.max(last_ts);
    let _ = worm_log.append_json_and_sign(
        operation,
        caller_id,
        scope,
        tool_name,
        read_only_only_mvp,
        false,
        payload,
        monotonic_ts,
        gate_signer,
    )?;
    Ok(())
}

/// Records an HTTP security violation in [`OwaspSecurityMonitor`] and appends signed WORM leaves
/// whenever the circuit breaker opens or the rogue-agent watchdog auto-quarantines a caller
/// (`RT2-01`, `RT2-02`).
#[allow(clippy::too_many_arguments)]
fn record_http_owasp_gate_error(
    owasp_monitor: &mut OwaspSecurityMonitor,
    worm_log: &mut CheckpointedMerkleWormLog,
    gate_signer: &Ed25519Identity,
    caller: &CanonicalCallerId,
    raw_scope: &str,
    allowed_origins: Option<&std::collections::BTreeSet<String>>,
    tool_name: &str,
    read_only_only_mvp: bool,
    err: &WebMcpGateError,
    now_unix: u64,
) -> Result<(), WebMcpGateError> {
    if let Some((circuit_state, quarantine_opt)) = owasp_monitor.record_gate_error(
        caller,
        raw_scope,
        allowed_origins,
        tool_name,
        err,
        now_unix,
    )? {
        if let CircuitState::Open {
            opened_at_unix,
            reason,
        } = circuit_state
        {
            append_monotonic_worm_leaf(
                worm_log,
                gate_signer,
                "owasp.circuit_breaker.opened",
                caller.as_str(),
                raw_scope,
                Some(tool_name),
                read_only_only_mvp,
                &json!({
                    "scope": raw_scope,
                    "opened_at_unix": opened_at_unix,
                    "reason": reason,
                }),
                now_unix,
            )?;
        }
        if let Some(quarantine_ev) = quarantine_opt {
            let q_val = serde_json::to_value(&quarantine_ev)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            append_monotonic_worm_leaf(
                worm_log,
                gate_signer,
                "owasp.rogue_watchdog.quarantined",
                caller.as_str(),
                raw_scope,
                Some(tool_name),
                read_only_only_mvp,
                &q_val,
                now_unix,
            )?;
        }
    }
    Ok(())
}

fn resolve_http_a2a_caller(
    policy: &WebMcpGatePolicy,
    dpop: Option<&DpopHeaderBundle<'_>>,
    authenticated_caller: Option<&CanonicalCallerId>,
) -> Result<CanonicalCallerId, WebMcpGateError> {
    if let Some(bundle) = dpop {
        policy.validate_caller(bundle.caller_id)?;
        let dpop_caller = CanonicalCallerId::parse(bundle.caller_id)?;
        if let Some(host_caller) = authenticated_caller
            && host_caller != &dpop_caller
        {
            return Err(WebMcpGateError::ForbiddenCaller {
                caller_id: format!(
                    "{} (mismatched host-attested authenticated caller '{}')",
                    bundle.caller_id,
                    host_caller.as_str()
                ),
            });
        }
        return Ok(dpop_caller);
    }
    OwaspSecurityMonitor::resolve_effective_caller(authenticated_caller)
}

/// Shared cryptographic A2A HTTP RPC entrypoint (`RT2-01`, `RT2-02`, `RT2-17`, `RT2-36`):
/// 1. Enforces unified [`OwaspSecurityMonitor::admit_request`] via `decide_owasp_guard_admission`
///    (minting [`AdmittedOwaspGuard`]),
/// 2. Authenticates optional `DPoP` header against the exact canonical `request_target_uri` via
///    [`A2aExecutionContext::authenticate_dpop_caller_for_uri`],
/// 3. Invokes [`handle_a2a_jsonrpc_with_context`] and records security violations + WORM leaves.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_a2a_http_rpc(
    req: &Value,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    dpop: Option<&DpopHeaderBundle<'_>>,
    request_target_uri: &str,
    owasp_monitor: &mut OwaspSecurityMonitor,
    authenticated_caller: Option<&CanonicalCallerId>,
) -> Result<Value, WebMcpGateError> {
    let forbidden_set = ctx.webmcp_policy.try_canonical_forbidden_callers()?;
    let effective_caller =
        match resolve_http_a2a_caller(ctx.webmcp_policy, dpop, authenticated_caller) {
            Ok(c) => c,
            Err(err) => {
                if let Ok(fallback) =
                    OwaspSecurityMonitor::resolve_effective_caller(authenticated_caller)
                {
                    let _ = record_http_owasp_gate_error(
                        owasp_monitor,
                        ctx.worm_log,
                        ctx.gate_signer,
                        &fallback,
                        request_target_uri,
                        Some(&ctx.webmcp_policy.allowed_https_domains),
                        "http_a2a_rpc",
                        ctx.webmcp_policy.read_only_only_mvp,
                        &err,
                        ctx.now_unix,
                    );
                }
                return Err(err);
            }
        };

    let _owasp_witness = owasp_monitor.admit_request(
        &effective_caller,
        &forbidden_set,
        request_target_uri,
        Some(&ctx.webmcp_policy.allowed_https_domains),
        ctx.now_unix,
    )?;

    if let Some(bundle) = dpop
        && let Err(err) = ctx.authenticate_dpop_caller_for_uri(
            store,
            bundle.caller_id,
            bundle.company_id,
            bundle.signer_kid,
            bundle.dpop_jws,
            bundle.access_token,
            bundle.http_method,
            request_target_uri,
        )
    {
        record_http_owasp_gate_error(
            owasp_monitor,
            ctx.worm_log,
            ctx.gate_signer,
            &effective_caller,
            request_target_uri,
            Some(&ctx.webmcp_policy.allowed_https_domains),
            "http_a2a_rpc",
            ctx.webmcp_policy.read_only_only_mvp,
            &err,
            ctx.now_unix,
        )?;
        return Err(err);
    }

    let response = handle_a2a_jsonrpc_with_context(req, store, ctx);
    if let Some(err_obj) = response.get("error") {
        let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(0);
        // Do not reset consecutive failures on inner JSON-RPC error responses; record security
        // errors (anything other than benign -32001 NotFound / -32601 MethodNotFound).
        if code != -32001 && code != -32601 {
            let reason = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("A2A JSON-RPC security rejection");
            let _ = owasp_monitor.record_security_violation(
                &effective_caller,
                request_target_uri,
                Some(&ctx.webmcp_policy.allowed_https_domains),
                "http_a2a_rpc",
                SecurityViolationKind::MandateViolation,
                reason,
                ctx.now_unix,
            )?;
        }
    } else {
        owasp_monitor.record_verified_execution(
            request_target_uri,
            Some(&ctx.webmcp_policy.allowed_https_domains),
            true,
        );
    }
    Ok(response)
}

/// Shared cryptographic A2A SSE subscription gate (`RT2-01`, `RT2-02`, `RT2-17`, `RT2-36`):
/// enforces [`OwaspSecurityMonitor::admit_request`], validates `X-A2A-Extensions`, authenticates
/// optional `DPoP` proof against exact canonical `request_target_uri`, enforces
/// [`A2aTaskStore::verify_task_access`] (returning `404` [`WebMcpGateError::ResourceNotFound`]
/// on unknown or unauthorized tasks to prevent existence oracle leakage), and enforces monotonic
/// `security_locked` anti-downgrade.
#[allow(clippy::too_many_arguments)]
pub fn authorize_and_snapshot_a2a_task_sse(
    task_id: &str,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    dpop: Option<&DpopHeaderBundle<'_>>,
    request_target_uri: &str,
    owasp_monitor: &mut OwaspSecurityMonitor,
    authenticated_caller: Option<&CanonicalCallerId>,
) -> Result<A2aTask, WebMcpGateError> {
    let forbidden_set = ctx.webmcp_policy.try_canonical_forbidden_callers()?;
    let effective_caller =
        match resolve_http_a2a_caller(ctx.webmcp_policy, dpop, authenticated_caller) {
            Ok(c) => c,
            Err(err) => {
                if let Ok(fallback) =
                    OwaspSecurityMonitor::resolve_effective_caller(authenticated_caller)
                {
                    let _ = record_http_owasp_gate_error(
                        owasp_monitor,
                        ctx.worm_log,
                        ctx.gate_signer,
                        &fallback,
                        request_target_uri,
                        Some(&ctx.webmcp_policy.allowed_https_domains),
                        "http_a2a_sse",
                        ctx.webmcp_policy.read_only_only_mvp,
                        &err,
                        ctx.now_unix,
                    );
                }
                return Err(err);
            }
        };

    let _owasp_witness = owasp_monitor.admit_request(
        &effective_caller,
        &forbidden_set,
        request_target_uri,
        Some(&ctx.webmcp_policy.allowed_https_domains),
        ctx.now_unix,
    )?;

    let negotiated = negotiate_a2a_extensions(ctx.agent_card, ctx.raw_extension_header)?;
    if let Some(bundle) = dpop
        && let Err(err) = ctx.authenticate_dpop_caller_for_uri(
            store,
            bundle.caller_id,
            bundle.company_id,
            bundle.signer_kid,
            bundle.dpop_jws,
            bundle.access_token,
            bundle.http_method,
            request_target_uri,
        )
    {
        record_http_owasp_gate_error(
            owasp_monitor,
            ctx.worm_log,
            ctx.gate_signer,
            &effective_caller,
            request_target_uri,
            Some(&ctx.webmcp_policy.allowed_https_domains),
            "http_a2a_sse",
            ctx.webmcp_policy.read_only_only_mvp,
            &err,
            ctx.now_unix,
        )?;
        return Err(err);
    }
    if !store.verify_task_access(task_id, ctx.caller.as_ref(), false) {
        return Err(WebMcpGateError::ResourceNotFound {
            resource: format!("/a2a/v1/tasks/{task_id}/events"),
        });
    }
    let Some(task_snapshot) = store.get_task(task_id).cloned() else {
        return Err(WebMcpGateError::ResourceNotFound {
            resource: format!("/a2a/v1/tasks/{task_id}/events"),
        });
    };
    let previously_locked =
        store.is_security_locked(&task_snapshot.context_id, Some(task_id), ctx.now_unix);
    negotiated.verify_no_downgrade(previously_locked)?;
    Ok(task_snapshot)
}

/// Validates that `addr_str` is strictly a loopback `SocketAddr` (`127.0.0.1:<port>` or
/// `[::1]:<port>`) and does not target any `FORBIDDEN_STANDARD_PORTS` or the active CDP port.
pub fn validate_http_bind_addr(
    addr_str: &str,
    policy: &WebMcpGatePolicy,
) -> Result<SocketAddr, WebMcpGateError> {
    let trimmed = addr_str.trim();
    let addr: SocketAddr = trimmed.parse().map_err(|_| WebMcpGateError::HttpBindForbidden {
        addr: addr_str.to_string(),
        reason: "bind address must be an explicit loopback IP:port (127.0.0.1:<port> or [::1]:<port>)"
            .to_string(),
    })?;
    if !addr.ip().is_loopback() {
        return Err(WebMcpGateError::HttpBindForbidden {
            addr: addr_str.to_string(),
            reason: format!(
                "non-loopback bind IP '{}' is strictly forbidden; use 127.0.0.1 or ::1",
                addr.ip()
            ),
        });
    }
    let port = addr.port();
    if FORBIDDEN_STANDARD_PORTS.contains(&port) {
        return Err(WebMcpGateError::ForbiddenStandardPort {
            endpoint: addr_str.to_string(),
            port,
        });
    }
    if let Ok(cdp_ep) = policy.validate_cdp_endpoint()
        && port != 0
        && port == cdp_ep.port
    {
        return Err(WebMcpGateError::ForbiddenStandardPort {
            endpoint: addr_str.to_string(),
            port,
        });
    }
    Ok(addr)
}

/// Builds the normative UCP `2026-08-25` discovery manifest served at `GET /.well-known/ucp`.
#[must_use]
pub fn build_ucp_discovery_manifest(
    seller_origin: &str,
    a2a_endpoint_url: &str,
    agent_card_url: &str,
) -> Value {
    json!({
        "ucp": {
            "version": "2026-08-25",
            "sellerOrigin": seller_origin,
            "services": {
                "dev.ucp.shopping": {
                    "version": "2026-08-25",
                    "transport": "a2a-jsonrpc",
                    "endpoint": a2a_endpoint_url,
                    "agentCard": agent_card_url
                }
            },
            "capabilities": [
                {
                    "name": UCP_CAPABILITY_AP2_MANDATE,
                    "registryId": UCP_REGISTRY_ID_AP2,
                    "version": "2026-08-25",
                    "schema": UCP_SCHEMA_AP2_MANDATE_2026,
                    "extensionUri": EXT_UCP_AP2_MANDATE
                }
            ],
            "extensions": [
                EXT_UCP_REFERENCE_2026,
                EXT_UCP_AP2_MANDATE
            ]
        }
    })
}

/// Encodes an [`A2aTask`] snapshot into Server-Sent Events (`text/event-stream`) frames:
/// one `event: task_status` frame followed by one `event: task_artifact` frame per artifact.
pub fn format_a2a_task_sse_frames(task: &A2aTask) -> Result<String, WebMcpGateError> {
    let status_payload = json!({
        "taskId": task.id,
        "contextId": task.context_id,
        "status": task.status,
        "securityLocked": task.security_locked,
        "ap2MandateActive": task.ap2_mandate_active,
    });
    let status_json = serde_json::to_string(&status_payload)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let mut out = String::with_capacity(status_json.len() + 32 + task.artifacts.len() * 128);
    let _ = write!(out, "event: task_status\ndata: {status_json}\n\n");
    for artifact in &task.artifacts {
        let art_payload = json!({
            "taskId": task.id,
            "contextId": task.context_id,
            "artifact": artifact,
        });
        let art_json = serde_json::to_string(&art_payload)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let _ = write!(out, "event: task_artifact\ndata: {art_json}\n\n");
    }
    Ok(out)
}

/// Pure-Rust loopback-only HTTP/1.1 server for `webmcp-gate serve`.
pub struct LoopbackHttpServer {
    listener: TcpListener,
    bound_addr: SocketAddr,
    config: HttpServerConfig,
}

impl LoopbackHttpServer {
    /// Validates loopback bind + port invariants and binds the underlying [`TcpListener`].
    pub fn bind(
        config: HttpServerConfig,
        policy: &WebMcpGatePolicy,
    ) -> Result<Self, WebMcpGateError> {
        let validated_addr = validate_http_bind_addr(&config.bind_addr, policy)?;
        let listener =
            TcpListener::bind(validated_addr).map_err(|_| WebMcpGateError::HttpBindForbidden {
                addr: config.bind_addr.clone(),
                reason: "failed to bind loopback TCP listener".to_string(),
            })?;
        let bound_addr = listener
            .local_addr()
            .map_err(|_| WebMcpGateError::HttpBindForbidden {
                addr: config.bind_addr.clone(),
                reason: "failed to inspect bound loopback socket address".to_string(),
            })?;
        if !bound_addr.ip().is_loopback() {
            return Err(WebMcpGateError::HttpBindForbidden {
                addr: bound_addr.to_string(),
                reason: "resolved listener address is not loopback".to_string(),
            });
        }
        Ok(Self {
            listener,
            bound_addr,
            config,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    #[must_use]
    pub fn endpoint_base_url(&self) -> String {
        match self.bound_addr {
            SocketAddr::V4(v4) => format!("http://{}:{}", v4.ip(), v4.port()),
            SocketAddr::V6(v6) => format!("http://[{}]:{}", v6.ip(), v6.port()),
        }
    }

    /// Runs the loopback HTTP accept loop with a bounded worker pool and bounded connection queue
    /// (`RT2-18`) until `config.max_requests` requests have been accepted (or indefinitely if
    /// `max_requests` is `None`).
    pub fn serve<B: LoopbackHttpBackend + Send>(
        self,
        backend: &mut B,
    ) -> Result<usize, WebMcpGateError> {
        let clean_origin = self.config.seller_origin.trim_end_matches('/').to_string();
        let a2a_endpoint_url = format!("{clean_origin}/a2a/v1/rpc");
        let agent_card_url = format!("{clean_origin}{WELL_KNOWN_AGENT_CARD_PATH}");
        let bound_port = self.bound_addr.port();
        let max_requests = self.config.max_requests;
        let worker_count = self
            .config
            .max_concurrent_connections
            .clamp(1, MAX_HTTP_WORKER_POOL_SIZE)
            .min(max_requests.unwrap_or(MAX_HTTP_WORKER_POOL_SIZE).max(1));
        let queue_capacity = self.config.worker_queue_capacity.clamp(1, 256);

        let backend_mutex = Mutex::new(backend);
        let (tx, rx) = std::sync::mpsc::sync_channel::<TcpStream>(queue_capacity);
        let rx_mutex = Mutex::new(rx);
        let served_count = AtomicUsize::new(0);

        let config = &self.config;
        let a2a_endpoint_ref = a2a_endpoint_url.as_str();
        let agent_card_ref = agent_card_url.as_str();
        let clean_origin_ref = clean_origin.as_str();

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    loop {
                        let next_stream = {
                            let Ok(guard) = rx_mutex.lock() else {
                                break;
                            };
                            guard.recv().ok()
                        };
                        let Some(mut stream) = next_stream else {
                            break;
                        };
                        handle_accepted_http_stream(
                            &mut stream,
                            config,
                            bound_port,
                            clean_origin_ref,
                            a2a_endpoint_ref,
                            agent_card_ref,
                            &backend_mutex,
                        );
                        served_count.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }

            let mut accepted: usize = 0;
            for incoming in self.listener.incoming() {
                if let Some(limit) = max_requests
                    && accepted >= limit
                {
                    break;
                }
                let stream = match incoming {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("webmcp-gate loopback HTTP accept error: {err}");
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                };
                match tx.try_send(stream) {
                    Ok(()) => {
                        accepted = accepted.saturating_add(1);
                    }
                    Err(std::sync::mpsc::TrySendError::Full(mut rejected_stream)) => {
                        let _ = rejected_stream.set_write_timeout(Some(Duration::from_millis(500)));
                        let busy_resp = http_json_response(
                            503,
                            &json!({
                                "error": {
                                    "status": 503,
                                    "code": -32029,
                                    "slug": "server_busy",
                                    "message": "bounded HTTP worker pool saturated; retry later (RT2-18)"
                                }
                            }),
                        );
                        let _ = write_http_response(&mut rejected_stream, &busy_resp);
                        let _ = rejected_stream.flush();
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                        break;
                    }
                }
                if let Some(limit) = max_requests
                    && accepted >= limit
                {
                    break;
                }
            }
            drop(tx);
        });

        Ok(served_count.load(Ordering::SeqCst))
    }
}

fn handle_accepted_http_stream<B: LoopbackHttpBackend>(
    stream: &mut TcpStream,
    config: &HttpServerConfig,
    bound_port: u16,
    clean_origin: &str,
    a2a_endpoint_url: &str,
    agent_card_url: &str,
    backend_mutex: &Mutex<&mut B>,
) {
    if let Err(err) = stream.set_read_timeout(Some(Duration::from_millis(config.read_timeout_ms))) {
        eprintln!("webmcp-gate loopback HTTP set_read_timeout error: {err}");
    }
    if let Err(err) = stream.set_write_timeout(Some(Duration::from_millis(config.write_timeout_ms)))
    {
        eprintln!("webmcp-gate loopback HTTP set_write_timeout error: {err}");
    }

    let total_timeout_ms = config.total_request_timeout_ms.max(1);
    let deadline = std::time::Instant::now() + Duration::from_millis(total_timeout_ms);
    let per_read = Duration::from_millis(config.read_timeout_ms.max(1));

    // Read & parse the HTTP request outside the backend mutex so a Slowloris client cannot block
    // concurrent workers from serving legitimate requests (RT2-18).
    let response = match read_bounded_http_request_with_deadline(
        stream,
        config.max_header_bytes,
        config.max_body_bytes,
        total_timeout_ms,
        Some((deadline, per_read)),
    ) {
        Ok(req) => match backend_mutex.lock() {
            Ok(mut backend_guard) => route_http_request(
                &req,
                config,
                bound_port,
                clean_origin,
                a2a_endpoint_url,
                agent_card_url,
                *backend_guard,
            ),
            Err(_) => http_error_response(
                &WebMcpGateError::HttpProtocolError(
                    "HTTP backend state lock poisoned (fail-closed)".to_string(),
                ),
                None,
            ),
        },
        Err(err) => http_error_response(&err, None),
    };

    if let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) {
        let write_cap = remaining.min(Duration::from_millis(config.write_timeout_ms.max(1)));
        let _ = stream.set_write_timeout(Some(write_cap));
    }
    if let Err(err) = write_http_response(stream, &response) {
        eprintln!("webmcp-gate loopback HTTP write response error: {err}");
    } else if let Err(err) = stream.flush() {
        eprintln!("webmcp-gate loopback HTTP flush error: {err}");
    }
}

#[derive(Debug)]
struct ParsedHttpRequest {
    method: String,
    canonical_route: CanonicalRoutePath,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl ParsedHttpRequest {
    fn header(&self, lower_name: &str) -> Option<&str> {
        self.headers.get(lower_name).map(String::as_str)
    }

    fn path(&self) -> &str {
        self.canonical_route.as_str()
    }
}

#[derive(Debug)]
struct HttpResponse {
    status_code: u16,
    reason_phrase: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn reason_phrase_for_status(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn http_json_response(status_code: u16, payload: &Value) -> HttpResponse {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| {
        br#"{"error":{"status":500,"code":-32603,"slug":"invalid_json","message":"response serialization error"}}"#.to_vec()
    });
    HttpResponse {
        status_code,
        reason_phrase: reason_phrase_for_status(status_code),
        content_type: "application/json; charset=utf-8",
        extra_headers: Vec::new(),
        body,
    }
}

fn http_sse_response(frames: String) -> HttpResponse {
    HttpResponse {
        status_code: 200,
        reason_phrase: "OK",
        content_type: "text/event-stream; charset=utf-8",
        extra_headers: Vec::new(),
        body: frames.into_bytes(),
    }
}

fn http_error_response(err: &WebMcpGateError, allow_header: Option<&str>) -> HttpResponse {
    let status = err.http_status_code();
    let payload = json!({
        "error": {
            "status": status,
            "code": err.jsonrpc_error_code(),
            "slug": err.error_code_slug(),
            "message": err.to_string(),
        }
    });
    let mut resp = http_json_response(status, &payload);
    if let Some(allowed) = allow_header {
        resp.extra_headers
            .push(("Allow".to_string(), allowed.to_string()));
    }
    resp
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> io::Result<()> {
    let (pp_name, pp_val) = build_locked_down_permissions_policy_header();
    let mut head = String::with_capacity(256 + resp.extra_headers.len() * 48);
    let _ = write!(
        head,
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         {}: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        resp.status_code,
        resp.reason_phrase,
        resp.content_type,
        resp.body.len(),
        pp_name,
        pp_val,
    );
    for (k, v) in &resp.extra_headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !resp.body.is_empty() {
        stream.write_all(&resp.body)?;
    }
    Ok(())
}

fn find_header_end_from(buf: &[u8], start: usize) -> Option<usize> {
    buf.get(start..)?
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|rel| start + rel)
}

trait DeadlineConfigurableReader: Read {
    fn set_deadline_read_timeout(&mut self, timeout: Duration);
}

impl DeadlineConfigurableReader for TcpStream {
    fn set_deadline_read_timeout(&mut self, timeout: Duration) {
        let _ = self.set_read_timeout(Some(timeout));
    }
}

struct PlainDeadlineReader<'a, R: Read>(&'a mut R);

impl<R: Read> Read for PlainDeadlineReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl<R: Read> DeadlineConfigurableReader for PlainDeadlineReader<'_, R> {
    fn set_deadline_read_timeout(&mut self, _timeout: Duration) {}
}

#[cfg(test)]
fn read_bounded_http_request<R: Read>(
    reader: &mut R,
    max_header_bytes: usize,
    max_body_bytes: usize,
    timeout_ms: u64,
) -> Result<ParsedHttpRequest, WebMcpGateError> {
    let mut wrapped = PlainDeadlineReader(reader);
    read_bounded_http_request_with_deadline(
        &mut wrapped,
        max_header_bytes,
        max_body_bytes,
        timeout_ms,
        None,
    )
}

/// Fuzz/proptest entrypoint for the bounded HTTP/1.1 parser (`V-2`).
#[doc(hidden)]
pub fn fuzz_read_bounded_http_request(
    mut bytes: &[u8],
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> Result<String, WebMcpGateError> {
    let mut wrapped = PlainDeadlineReader(&mut bytes);
    let req = read_bounded_http_request_with_deadline(
        &mut wrapped,
        max_header_bytes,
        max_body_bytes,
        1_000,
        None,
    )?;
    Ok(format!("{} {}", req.method, req.path()))
}

fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn has_bare_cr_or_lf(head_bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < head_bytes.len() {
        let Some(&b) = head_bytes.get(i) else {
            break;
        };
        if b == b'\r' {
            if head_bytes.get(i + 1) != Some(&b'\n') {
                return true;
            }
            i += 2;
            continue;
        }
        if b == b'\n' {
            return true;
        }
        i += 1;
    }
    false
}

fn is_singleton_security_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host"
            | "content-length"
            | "transfer-encoding"
            | "origin"
            | "dpop"
            | "authorization"
            | "x-a2a-caller-id"
            | "x-a2a-company-id"
            | "x-a2a-signer-kid"
            | "content-type"
            | "sec-fetch-site"
    )
}

fn read_bounded_http_request_with_deadline<R: DeadlineConfigurableReader>(
    reader: &mut R,
    max_header_bytes: usize,
    max_body_bytes: usize,
    timeout_ms: u64,
    deadline_cfg: Option<(std::time::Instant, Duration)>,
) -> Result<ParsedHttpRequest, WebMcpGateError> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    let mut scan_from: usize = 0;
    let header_end = loop {
        if let Some((deadline, per_read)) = deadline_cfg {
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return Err(WebMcpGateError::HttpRequestTimeout {
                    phase: "read_headers".to_string(),
                    timeout_ms,
                });
            };
            if remaining.is_zero() {
                return Err(WebMcpGateError::HttpRequestTimeout {
                    phase: "read_headers".to_string(),
                    timeout_ms,
                });
            }
            reader.set_deadline_read_timeout(remaining.min(per_read));
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                return Err(WebMcpGateError::HttpProtocolError(
                    "connection closed before complete HTTP headers".to_string(),
                ));
            }
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    raw.extend_from_slice(slice);
                }
                if let Some(pos) = find_header_end_from(&raw, scan_from) {
                    break pos;
                }
                scan_from = raw.len().saturating_sub(3);
                if raw.len() > max_header_bytes {
                    return Err(WebMcpGateError::PayloadTooLarge {
                        observed_bytes: raw.len(),
                        max_bytes: max_header_bytes,
                    });
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(WebMcpGateError::HttpRequestTimeout {
                    phase: "read_headers".to_string(),
                    timeout_ms,
                });
            }
            Err(_) => {
                return Err(WebMcpGateError::HttpProtocolError(
                    "I/O failure while reading HTTP headers".to_string(),
                ));
            }
        }
    };

    if header_end > max_header_bytes {
        return Err(WebMcpGateError::PayloadTooLarge {
            observed_bytes: header_end,
            max_bytes: max_header_bytes,
        });
    }

    let head_bytes = raw.get(..header_end).ok_or_else(|| {
        WebMcpGateError::HttpProtocolError("HTTP header boundary out of range".to_string())
    })?;
    if has_bare_cr_or_lf(head_bytes) {
        return Err(WebMcpGateError::HttpProtocolError(
            "bare CR or LF in HTTP request headers rejected (RFC 9112 §2.2)".to_string(),
        ));
    }
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| {
        WebMcpGateError::HttpProtocolError("HTTP request headers must be valid UTF-8".to_string())
    })?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().ok_or_else(|| {
        WebMcpGateError::HttpProtocolError("missing HTTP request-line".to_string())
    })?;
    // RFC 9112 §3: strictly `method SP request-target SP HTTP-version` with single 0x20 SP delimiters.
    let mut parts = request_line.split(' ');
    let method_str = parts
        .next()
        .filter(|s| !s.is_empty() && s.bytes().all(is_rfc9110_tchar))
        .ok_or_else(|| {
            WebMcpGateError::HttpProtocolError(
                "missing or invalid HTTP method token (RFC 9112 §3)".to_string(),
            )
        })?;
    let raw_target = parts
        .next()
        .filter(|s| {
            !s.is_empty() && s.starts_with('/') && !s.bytes().any(|b| b < 0x21 || b == 0x7F)
        })
        .ok_or_else(|| {
            WebMcpGateError::HttpProtocolError(
                "missing or invalid HTTP origin-form request-target (RFC 9112 §3.2)".to_string(),
            )
        })?;
    let version = parts
        .next()
        .ok_or_else(|| WebMcpGateError::HttpProtocolError("missing HTTP version".to_string()))?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err(WebMcpGateError::HttpProtocolError(
            "malformed HTTP request-line or unsupported HTTP version (RFC 9112 §3)".to_string(),
        ));
    }
    let method = method_str.to_string();

    let raw_path = raw_target.split('?').next().unwrap_or(raw_target);
    let canonical_route = canonicalize_and_classify_route_path(raw_path, HTTP_LOCKED_DOWN_PREFIXES)
        .map_err(|err| err.into_gate_error("http_request_target"))?;

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut header_count: usize = 0;

    for line in lines {
        if line.is_empty() {
            return Err(WebMcpGateError::HttpProtocolError(
                "unexpected empty line inside HTTP header block (RFC 9112)".to_string(),
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(WebMcpGateError::HttpProtocolError(
                "obs-fold header line continuation rejected (RFC 9112 §5.2)".to_string(),
            ));
        }
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HTTP_HEADER_COUNT {
            return Err(WebMcpGateError::HttpProtocolError(
                "HTTP header count exceeds safety limit".to_string(),
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(WebMcpGateError::HttpProtocolError(
                "malformed HTTP header line".to_string(),
            ));
        };
        // RFC 9112 §5.1: no whitespace is allowed between the field name and colon.
        if name.is_empty() || !name.bytes().all(is_rfc9110_tchar) {
            return Err(WebMcpGateError::HttpProtocolError(
                "invalid HTTP header field-name or pre-colon whitespace rejected (RFC 9112 §5.1)"
                    .to_string(),
            ));
        }
        // RFC 9110 §5.5: reject CTL bytes (except HTAB) in field values.
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
            return Err(WebMcpGateError::HttpProtocolError(
                "control character in HTTP header field-value rejected (RFC 9110 §5.5)".to_string(),
            ));
        }
        let lower = name.to_ascii_lowercase();
        let trimmed_val = val.trim_matches(|c| c == ' ' || c == '\t').to_string();
        if lower == "transfer-encoding" {
            has_transfer_encoding = true;
        }
        if lower == "content-length" {
            if content_length.is_some() {
                return Err(WebMcpGateError::HttpProtocolError(
                    "duplicate Content-Length header rejected".to_string(),
                ));
            }
            if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(WebMcpGateError::HttpProtocolError(
                    "invalid Content-Length header (must be unsigned decimal digits)".to_string(),
                ));
            }
            let parsed_len = trimmed_val.parse::<usize>().map_err(|_| {
                WebMcpGateError::HttpProtocolError("invalid Content-Length header".to_string())
            })?;
            content_length = Some(parsed_len);
        }
        if headers.contains_key(&lower) {
            if is_singleton_security_header(&lower) {
                return Err(WebMcpGateError::HttpProtocolError(format!(
                    "duplicate security-critical HTTP header '{lower}' rejected (RFC 9112 / RT2-18)"
                )));
            }
            if lower == "x-a2a-extensions" {
                if let Some(existing) = headers.get_mut(&lower) {
                    if existing.len().saturating_add(trimmed_val.len()) > 2_048 {
                        return Err(WebMcpGateError::HttpProtocolError(
                            "combined X-A2A-Extensions header exceeds safety limit".to_string(),
                        ));
                    }
                    existing.push_str(", ");
                    existing.push_str(&trimmed_val);
                }
                continue;
            }
        }
        headers.insert(lower, trimmed_val);
    }

    if has_transfer_encoding && content_length.is_some() {
        return Err(WebMcpGateError::HttpProtocolError(
            "Transfer-Encoding and Content-Length smuggling conflict rejected".to_string(),
        ));
    }
    if has_transfer_encoding {
        return Err(WebMcpGateError::HttpProtocolError(
            "Transfer-Encoding is not supported on loopback JSON-RPC endpoints".to_string(),
        ));
    }

    let expected_body_len = content_length.unwrap_or(0);
    if expected_body_len > max_body_bytes {
        return Err(WebMcpGateError::PayloadTooLarge {
            observed_bytes: expected_body_len,
            max_bytes: max_body_bytes,
        });
    }

    let body_start = header_end.saturating_add(4);
    let already_read = raw.get(body_start..).unwrap_or(&[]);
    if already_read.len() > max_body_bytes {
        return Err(WebMcpGateError::PayloadTooLarge {
            observed_bytes: already_read.len(),
            max_bytes: max_body_bytes,
        });
    }

    let mut body = Vec::with_capacity(expected_body_len);
    let initial_take = already_read.len().min(expected_body_len);
    if let Some(initial_slice) = already_read.get(..initial_take) {
        body.extend_from_slice(initial_slice);
    }

    while body.len() < expected_body_len {
        if let Some((deadline, per_read)) = deadline_cfg {
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return Err(WebMcpGateError::HttpRequestTimeout {
                    phase: "read_body".to_string(),
                    timeout_ms,
                });
            };
            if remaining.is_zero() {
                return Err(WebMcpGateError::HttpRequestTimeout {
                    phase: "read_body".to_string(),
                    timeout_ms,
                });
            }
            reader.set_deadline_read_timeout(remaining.min(per_read));
        }
        let remaining = expected_body_len - body.len();
        let mut buf = [0_u8; 4096];
        let to_read = remaining.min(buf.len());
        let Some(read_buf) = buf.get_mut(..to_read) else {
            break;
        };
        match reader.read(read_buf) {
            Ok(0) => {
                return Err(WebMcpGateError::HttpProtocolError(
                    "unexpected EOF while reading HTTP body".to_string(),
                ));
            }
            Ok(n) => {
                if let Some(filled) = buf.get(..n) {
                    body.extend_from_slice(filled);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(WebMcpGateError::HttpRequestTimeout {
                    phase: "read_body".to_string(),
                    timeout_ms,
                });
            }
            Err(_) => {
                return Err(WebMcpGateError::HttpProtocolError(
                    "I/O failure while reading HTTP body".to_string(),
                ));
            }
        }
    }

    Ok(ParsedHttpRequest {
        method,
        canonical_route,
        headers,
        body,
    })
}

fn extract_dpop_bundle<'a>(
    req: &'a ParsedHttpRequest,
) -> Result<Option<DpopHeaderBundle<'a>>, WebMcpGateError> {
    let Some(dpop_jws) = req.header("dpop") else {
        return Ok(None);
    };
    let caller_id = req.header("x-a2a-caller-id").ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "DPoP header requires X-A2A-Caller-Id header".to_string(),
        )
    })?;
    let company_id = req.header("x-a2a-company-id").ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "DPoP header requires X-A2A-Company-Id header".to_string(),
        )
    })?;
    let signer_kid = req.header("x-a2a-signer-kid").ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "DPoP header requires X-A2A-Signer-Kid header".to_string(),
        )
    })?;
    let access_token = req
        .header("authorization")
        .and_then(|v| v.strip_prefix("DPoP ").or_else(|| v.strip_prefix("dpop ")))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    Ok(Some(DpopHeaderBundle {
        dpop_jws,
        caller_id,
        company_id,
        signer_kid,
        access_token,
        http_method: &req.method,
    }))
}

fn current_unix_seconds(override_val: Option<u64>) -> u64 {
    if let Some(ts) = override_val {
        return ts;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_790_000_000)
}

fn is_loopback_host_str(host_no_port: &str) -> bool {
    let lower = host_no_port.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

fn parse_strict_http_port(port_str: &str) -> Result<u16, WebMcpGateError> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: port_str.to_string(),
            reason: "invalid or leading-zero port in HTTP Host/Origin header".to_string(),
        });
    }
    port_str
        .parse::<u16>()
        .map_err(|_| WebMcpGateError::OriginNotAllowed {
            origin: port_str.to_string(),
            reason: "port out of range in HTTP Host/Origin header".to_string(),
        })
}

fn validate_loopback_host_header(
    raw_host: &str,
    expected_bound_port: Option<u16>,
) -> Result<(), WebMcpGateError> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: "<empty Host>".to_string(),
            reason: "HTTP Host header must be a loopback address".to_string(),
        });
    }
    let (host_part, explicit_port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: trimmed.to_string(),
                reason: "malformed IPv6 Host header".to_string(),
            });
        };
        let port_opt = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            Some(parse_strict_http_port(p_str)?)
        } else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: trimmed.to_string(),
                reason: "invalid port in IPv6 Host header".to_string(),
            });
        };
        (format!("[{ipv6}]"), port_opt)
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        let port = parse_strict_http_port(port_str)?;
        (h.to_string(), Some(port))
    } else {
        (trimmed.to_string(), None)
    };
    if !is_loopback_host_str(&host_part) {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: trimmed.to_string(),
            reason: "non-loopback HTTP Host header rejected (DNS-rebinding defense)".to_string(),
        });
    }
    if let (Some(bound_port), Some(host_port)) = (expected_bound_port, explicit_port)
        && bound_port != 0
        && host_port != bound_port
    {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: trimmed.to_string(),
            reason: format!(
                "HTTP Host port {host_port} does not match bound loopback listener port {bound_port} (RT2-18)"
            ),
        });
    }
    Ok(())
}

fn validate_loopback_origin_header(raw_origin: &str) -> Result<(), WebMcpGateError> {
    let trimmed = raw_origin.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| WebMcpGateError::OriginNotAllowed {
            origin: raw_origin.to_string(),
            reason: "Origin header must use http:// or https:// loopback scheme".to_string(),
        })?;
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: raw_origin.to_string(),
            reason: "Origin header must not contain path, query, fragment, or userinfo".to_string(),
        });
    }
    validate_loopback_host_header(rest, None).map_err(|_| WebMcpGateError::OriginNotAllowed {
        origin: raw_origin.to_string(),
        reason: "non-loopback Origin header rejected on local daemon".to_string(),
    })
}

fn validate_sec_fetch_site_header(raw_sfs: &str) -> Result<(), WebMcpGateError> {
    let lower = raw_sfs.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "same-origin" | "same-site" | "none") {
        Ok(())
    } else {
        Err(WebMcpGateError::OriginNotAllowed {
            origin: raw_sfs.to_string(),
            reason: format!(
                "browser Sec-Fetch-Site '{lower}' rejected on loopback daemon (RT2-18)"
            ),
        })
    }
}

fn require_json_content_type(req: &ParsedHttpRequest) -> Result<(), WebMcpGateError> {
    let Some(raw_ct) = req.header("content-type") else {
        return Err(WebMcpGateError::HttpProtocolError(
            "POST JSON-RPC endpoint requires 'Content-Type: application/json' header".to_string(),
        ));
    };
    let media_type = raw_ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err(WebMcpGateError::HttpProtocolError(format!(
            "unsupported Content-Type '{media_type}'; expected 'application/json'"
        )));
    }
    Ok(())
}

fn route_http_request<B: LoopbackHttpBackend>(
    req: &ParsedHttpRequest,
    config: &HttpServerConfig,
    bound_port: u16,
    clean_origin: &str,
    a2a_endpoint_url: &str,
    agent_card_url: &str,
    backend: &mut B,
) -> HttpResponse {
    let now_unix = current_unix_seconds(config.now_unix_override);

    // Invariant 4a: DNS-rebinding defense — strictly pin the HTTP/1.1 `Host` header to loopback
    // and match the bound listener port when a port is explicitly supplied (`RT2-18`).
    match req.header("host") {
        Some(host) => {
            if let Err(err) = validate_loopback_host_header(host, Some(bound_port)) {
                backend.record_http_security_violation(host, &err, now_unix);
                return http_error_response(&err, None);
            }
        }
        None => {
            return http_error_response(
                &WebMcpGateError::HttpProtocolError(
                    "missing required HTTP/1.1 Host header".to_string(),
                ),
                None,
            );
        }
    }

    // Invariant 4b: Cross-origin CSRF defense — whenever an `Origin` header is present, require a
    // strictly loopback origin, and reject `Sec-Fetch-Site: cross-site` (`RT2-18`).
    if let Some(origin) = req.header("origin")
        && let Err(err) = validate_loopback_origin_header(origin)
    {
        backend.record_http_security_violation(origin, &err, now_unix);
        return http_error_response(&err, None);
    }
    if let Some(sfs) = req.header("sec-fetch-site")
        && let Err(err) = validate_sec_fetch_site_header(sfs)
    {
        backend.record_http_security_violation(req.path(), &err, now_unix);
        return http_error_response(&err, None);
    }

    // Invariant 4c: Kernel `CanonicalRoutePath` lockdown guard (`/admin`, `/security`, `/auth`,
    // including percent-encoded `/%61dmin` variants, `RT2-18`, `RT2-36`).
    if req.canonical_route.is_locked_down() {
        let err = WebMcpGateError::OriginNotAllowed {
            origin: req.path().to_string(),
            reason: "locked-down administrative route rejected by CanonicalRoutePath (RT2-18)"
                .to_string(),
        };
        backend.record_http_security_violation(req.path(), &err, now_unix);
        return http_error_response(&err, None);
    }

    let agent_card = build_seller_sales_agent_card(
        &config.seller_name,
        &config.seller_origin,
        a2a_endpoint_url,
        config.require_ap2,
        config.enable_x402,
        &[],
    );
    let exact_request_target_uri = format!("{clean_origin}{}", req.path());

    match req.path() {
        "/healthz" => {
            if req.method != "GET" {
                return http_error_response(
                    &WebMcpGateError::HttpMethodNotAllowed {
                        method: req.method.clone(),
                        allowed: "GET".to_string(),
                    },
                    Some("GET"),
                );
            }
            let emergency_halted = backend.is_emergency_halted();
            let policy = backend.policy();
            let payload = json!({
                "status": if emergency_halted { "halted" } else { "ok" },
                "version": env!("CARGO_PKG_VERSION"),
                "cdp_endpoint_valid": policy.validate_cdp_endpoint().is_ok(),
                "forbidden_callers_enforced": !policy.forbidden_callers.is_empty(),
                "emergency_halted": emergency_halted,
                "read_only_only_mvp": policy.read_only_only_mvp,
                "a2a_protocol_version": A2A_PROTOCOL_VERSION_V1,
            });
            http_json_response(200, &payload)
        }

        WELL_KNOWN_AGENT_CARD_PATH | "/.well-known/agent.json" => {
            if req.method != "GET" {
                return http_error_response(
                    &WebMcpGateError::HttpMethodNotAllowed {
                        method: req.method.clone(),
                        allowed: "GET".to_string(),
                    },
                    Some("GET"),
                );
            }
            if let Err(err) = agent_card.validate() {
                return http_error_response(&err, None);
            }
            match serde_json::to_value(&agent_card) {
                Ok(val) => http_json_response(200, &val),
                Err(e) => http_error_response(&WebMcpGateError::InvalidJson(e.to_string()), None),
            }
        }

        "/.well-known/ucp" => {
            if req.method != "GET" {
                return http_error_response(
                    &WebMcpGateError::HttpMethodNotAllowed {
                        method: req.method.clone(),
                        allowed: "GET".to_string(),
                    },
                    Some("GET"),
                );
            }
            let manifest = build_ucp_discovery_manifest(
                &config.seller_origin,
                a2a_endpoint_url,
                agent_card_url,
            );
            http_json_response(200, &manifest)
        }

        "/a2a" | "/a2a/v1/rpc" => {
            if req.method != "POST" {
                return http_error_response(
                    &WebMcpGateError::HttpMethodNotAllowed {
                        method: req.method.clone(),
                        allowed: "POST".to_string(),
                    },
                    Some("POST"),
                );
            }
            let dpop = match extract_dpop_bundle(req) {
                Ok(d) => d,
                Err(err) => return http_error_response(&err, None),
            };
            if let Err(err) = require_json_content_type(req) {
                return http_error_response(&err, None);
            }
            let parsed_body = match parse_strict_ijson_slice(&req.body, MAX_JCS_DEPTH) {
                Ok(v) => v,
                Err(err) => return http_error_response(&err, None),
            };
            match backend.handle_a2a_rpc(
                &parsed_body,
                req.header("x-a2a-extensions"),
                dpop.as_ref(),
                &exact_request_target_uri,
                &agent_card,
                now_unix,
            ) {
                Ok(resp_val) => http_json_response(200, &resp_val),
                Err(err) => http_error_response(&err, None),
            }
        }

        "/a2a/stream" => {
            if req.method != "POST" {
                return http_error_response(
                    &WebMcpGateError::HttpMethodNotAllowed {
                        method: req.method.clone(),
                        allowed: "POST".to_string(),
                    },
                    Some("POST"),
                );
            }
            let dpop = match extract_dpop_bundle(req) {
                Ok(d) => d,
                Err(err) => return http_error_response(&err, None),
            };
            if let Err(err) = require_json_content_type(req) {
                return http_error_response(&err, None);
            }
            let parsed_body = match parse_strict_ijson_slice(&req.body, MAX_JCS_DEPTH) {
                Ok(v) => v,
                Err(err) => return http_error_response(&err, None),
            };
            let rpc_resp = match backend.handle_a2a_rpc(
                &parsed_body,
                req.header("x-a2a-extensions"),
                dpop.as_ref(),
                &exact_request_target_uri,
                &agent_card,
                now_unix,
            ) {
                Ok(v) => v,
                Err(err) => return http_error_response(&err, None),
            };
            if let Some(err_obj) = rpc_resp.get("error") {
                if err_obj.get("code").and_then(Value::as_i64) == Some(-32001) {
                    return http_error_response(
                        &WebMcpGateError::ResourceNotFound {
                            resource: "/a2a/stream".to_string(),
                        },
                        None,
                    );
                }
                let encoded = serde_json::to_string(err_obj).unwrap_or_else(|_| "{}".to_string());
                return http_sse_response(format!("event: error\ndata: {encoded}\n\n"));
            }
            let Some(result_val) = rpc_resp.get("result") else {
                return http_error_response(
                    &WebMcpGateError::A2aProtocolError("missing A2A task result".to_string()),
                    None,
                );
            };
            match serde_json::from_value::<A2aTask>(result_val.clone()) {
                Ok(task) => match format_a2a_task_sse_frames(&task) {
                    Ok(frames) => http_sse_response(frames),
                    Err(err) => http_error_response(&err, None),
                },
                Err(e) => http_error_response(&WebMcpGateError::InvalidJson(e.to_string()), None),
            }
        }

        "/mcp" => {
            if req.method != "POST" {
                return http_error_response(
                    &WebMcpGateError::HttpMethodNotAllowed {
                        method: req.method.clone(),
                        allowed: "POST".to_string(),
                    },
                    Some("POST"),
                );
            }
            if let Err(err) = require_json_content_type(req) {
                return http_error_response(&err, None);
            }
            let parsed_body = match parse_strict_ijson_slice(&req.body, MAX_JCS_DEPTH) {
                Ok(v) => v,
                Err(err) => return http_error_response(&err, None),
            };
            if !parsed_body.is_object() {
                return http_error_response(
                    &WebMcpGateError::HttpProtocolError(
                        "MCP JSON-RPC request must be a JSON object".to_string(),
                    ),
                    None,
                );
            }
            match backend.handle_mcp_rpc(&parsed_body) {
                Some(resp_val) => http_json_response(200, &resp_val),
                None => HttpResponse {
                    status_code: 202,
                    reason_phrase: "Accepted",
                    content_type: "application/json; charset=utf-8",
                    extra_headers: Vec::new(),
                    body: Vec::new(),
                },
            }
        }

        other => {
            if let Some(rest) = other.strip_prefix("/a2a/v1/tasks/")
                && let Some(task_id) = rest.strip_suffix("/events")
                && !task_id.is_empty()
                && !task_id.contains('/')
            {
                if req.method != "GET" {
                    return http_error_response(
                        &WebMcpGateError::HttpMethodNotAllowed {
                            method: req.method.clone(),
                            allowed: "GET".to_string(),
                        },
                        Some("GET"),
                    );
                }
                let dpop = match extract_dpop_bundle(req) {
                    Ok(d) => d,
                    Err(err) => return http_error_response(&err, None),
                };
                match backend.authorize_and_snapshot_task(
                    task_id,
                    req.header("x-a2a-extensions"),
                    dpop.as_ref(),
                    &exact_request_target_uri,
                    &agent_card,
                    now_unix,
                ) {
                    Ok(task) => match format_a2a_task_sse_frames(&task) {
                        Ok(frames) => http_sse_response(frames),
                        Err(err) => http_error_response(&err, None),
                    },
                    Err(err) => http_error_response(&err, None),
                }
            } else {
                http_error_response(
                    &WebMcpGateError::ResourceNotFound {
                        resource: other.to_string(),
                    },
                    None,
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn validate_http_bind_addr_enforces_loopback_and_forbidden_ports() -> Result<(), WebMcpGateError>
    {
        let policy = WebMcpGatePolicy::default();

        // Valid IPv4 and IPv6 loopback binds pass.
        let v4 = validate_http_bind_addr("127.0.0.1:9440", &policy)?;
        assert_eq!(v4.port(), 9440);
        let v6 = validate_http_bind_addr("[::1]:9441", &policy)?;
        assert_eq!(v6.port(), 9441);

        // Non-loopback and hostname binds fail closed with HttpBindForbidden.
        assert!(matches!(
            validate_http_bind_addr("0.0.0.0:9440", &policy),
            Err(WebMcpGateError::HttpBindForbidden { .. })
        ));
        assert!(matches!(
            validate_http_bind_addr("[::]:9440", &policy),
            Err(WebMcpGateError::HttpBindForbidden { .. })
        ));
        assert!(matches!(
            validate_http_bind_addr("192.168.1.10:9440", &policy),
            Err(WebMcpGateError::HttpBindForbidden { .. })
        ));
        assert!(matches!(
            validate_http_bind_addr("localhost:9440", &policy),
            Err(WebMcpGateError::HttpBindForbidden { .. })
        ));

        // Forbidden standard ports and active CDP port (9222) fail closed with ForbiddenStandardPort.
        for port in [3000_u16, 5432, 7474, 7687, 8080, 9222] {
            let addr = format!("127.0.0.1:{port}");
            assert!(matches!(
                validate_http_bind_addr(&addr, &policy),
                Err(WebMcpGateError::ForbiddenStandardPort { port: p, .. }) if p == port
            ));
        }
        Ok(())
    }

    #[test]
    fn bounded_http_parser_rejects_smuggling_oversize_and_duplicate_content_length() {
        let te_cl = b"POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(te_cl), 16384, 1024, 1000),
            Err(WebMcpGateError::HttpProtocolError(_))
        ));

        let dup_cl =
            b"POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(dup_cl), 16384, 1024, 1000),
            Err(WebMcpGateError::HttpProtocolError(_))
        ));

        let oversize =
            b"POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5000000\r\n\r\n{}";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(oversize), 16384, 1024, 1000),
            Err(WebMcpGateError::PayloadTooLarge {
                observed_bytes: 5_000_000,
                max_bytes: 1024
            })
        ));
    }

    #[test]
    fn ucp_manifest_advertises_ap2_mandate_capability_ucp_e_000006() {
        let manifest = build_ucp_discovery_manifest(
            "https://seller.example.com",
            "http://127.0.0.1:9440/a2a/v1/rpc",
            "http://127.0.0.1:9440/.well-known/agent-card.json",
        );
        assert_eq!(manifest["ucp"]["version"], "2026-08-25");
        assert_eq!(
            manifest["ucp"]["capabilities"][0]["name"],
            UCP_CAPABILITY_AP2_MANDATE
        );
        assert_eq!(
            manifest["ucp"]["capabilities"][0]["registryId"],
            UCP_REGISTRY_ID_AP2
        );
    }

    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_size: usize,
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos)
                .min(self.chunk_size)
                .min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn incremental_header_scan_handles_split_crlf_boundaries_and_combined_header_body()
    -> Result<(), WebMcpGateError> {
        let req_bytes =
            b"POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 13\r\n\r\n{\"ok\":true  }";
        for chunk_size in [1_usize, 2, 3, 4, 5, 7] {
            let mut reader = ChunkedReader {
                data: req_bytes,
                pos: 0,
                chunk_size,
            };
            let parsed = read_bounded_http_request(&mut reader, 1024, 1024, 1000)?;
            assert_eq!(parsed.method, "POST");
            assert_eq!(parsed.path(), "/a2a");
            assert_eq!(parsed.body, b"{\"ok\":true  }");
        }

        // Single read containing header + body where total > max_header_bytes but header_end <= max_header_bytes.
        let body = "x".repeat(200);
        let combined = format!(
            "POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let parsed =
            read_bounded_http_request(&mut Cursor::new(combined.as_bytes()), 100, 512, 1000)?;
        assert_eq!(parsed.body.len(), 200);

        // Header exceeding max_header_bytes must still be rejected fail-closed.
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(combined.as_bytes()), 32, 512, 1000),
            Err(WebMcpGateError::PayloadTooLarge { .. })
        ));
        Ok(())
    }

    #[test]
    fn rt2_18_rfc9112_rejects_obs_fold_bare_lf_pre_colon_ws_duplicate_headers_and_percent_admin() {
        // 1. Bare LF (RFC 9112 §2.2)
        let bare_lf = b"GET /healthz HTTP/1.1\nHost: 127.0.0.1\r\n\r\n";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(bare_lf), 16384, 1024, 1000),
            Err(WebMcpGateError::HttpProtocolError(_))
        ));

        // 2. obs-fold header continuation (RFC 9112 §5.2)
        let obs_fold = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n folded: value\r\n\r\n";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(obs_fold), 16384, 1024, 1000),
            Err(WebMcpGateError::HttpProtocolError(_))
        ));

        // 3. Pre-colon whitespace in field-name (RFC 9112 §5.1)
        let pre_colon_ws = b"GET /healthz HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(pre_colon_ws), 16384, 1024, 1000),
            Err(WebMcpGateError::HttpProtocolError(_))
        ));

        // 4. Duplicate singleton security headers (Host, Origin, DPoP)
        let dup_host = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.example\r\n\r\n";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(dup_host), 16384, 1024, 1000),
            Err(WebMcpGateError::HttpProtocolError(_))
        ));
        let dup_origin = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(dup_origin), 16384, 1024, 1000),
            Err(WebMcpGateError::HttpProtocolError(_))
        ));

        // 5. Signed/non-digit Content-Length
        let plus_cl = b"POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +2\r\n\r\n{}";
        assert!(matches!(
            read_bounded_http_request(&mut Cursor::new(plus_cl), 16384, 1024, 1000),
            Err(WebMcpGateError::HttpProtocolError(_))
        ));

        // 6. CanonicalRoutePath classification catches percent-encoded `/%61dmin` and rejects matrix `;`
        let pct_admin = b"GET /%61dmin/keys HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let parsed = read_bounded_http_request(&mut Cursor::new(pct_admin), 16384, 1024, 1000);
        assert!(parsed.is_ok());
        if let Ok(req) = parsed {
            assert_eq!(req.path(), "/admin/keys");
            assert!(req.canonical_route.is_locked_down());
        }
        let matrix_admin = b"GET /admin;v=1/keys HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        assert!(
            read_bounded_http_request(&mut Cursor::new(matrix_admin), 16384, 1024, 1000).is_err()
        );
    }

    #[test]
    fn rt2_18_bounded_worker_pool_resists_slowloris_and_enforces_sec_fetch_site_and_corp()
    -> Result<(), WebMcpGateError> {
        let policy = WebMcpGatePolicy::default();
        let signer = Ed25519Identity::from_secret_bytes("rt2-18-signer", [0x18_u8; 32]);
        let mut runtime = HttpGateRuntime::new(
            policy.clone(),
            signer,
            |_req: &Value, _p: &WebMcpGatePolicy| None,
        );

        let config = HttpServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            max_concurrent_connections: 4,
            worker_queue_capacity: 8,
            read_timeout_ms: 400,
            total_request_timeout_ms: 500,
            max_requests: Some(4),
            now_unix_override: Some(1_790_000_000),
            ..HttpServerConfig::default()
        };
        let server = LoopbackHttpServer::bind(config, &policy)?;
        let addr = server.local_addr();
        let handle = std::thread::spawn(move || server.serve(&mut runtime));

        // Connection 1: Slowloris client sends incomplete header and stalls.
        let mut slow_stream = TcpStream::connect(addr)
            .map_err(|e| WebMcpGateError::HttpProtocolError(e.to_string()))?;
        let _ = slow_stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1");

        // Connection 2: Legitimate client MUST complete immediately despite Connection 1 stalling!
        let mut fast_stream = TcpStream::connect(addr)
            .map_err(|e| WebMcpGateError::HttpProtocolError(e.to_string()))?;
        let _ = fast_stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = fast_stream.write_all(
            format!(
                "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        );
        let mut resp2 = String::new();
        let _ = fast_stream.read_to_string(&mut resp2);
        assert!(
            resp2.starts_with("HTTP/1.1 200 OK\r\n"),
            "fast request blocked by slowloris: {resp2}"
        );
        assert!(
            resp2.contains("Cross-Origin-Resource-Policy: same-origin\r\n"),
            "missing CORP header: {resp2}"
        );

        // Connection 3: `Sec-Fetch-Site: cross-site` MUST be rejected with 403.
        let mut sfs_stream = TcpStream::connect(addr)
            .map_err(|e| WebMcpGateError::HttpProtocolError(e.to_string()))?;
        let _ = sfs_stream.write_all(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: cross-site\r\n\r\n",
        );
        let mut resp3 = String::new();
        let _ = sfs_stream.read_to_string(&mut resp3);
        assert!(
            resp3.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for cross-site: {resp3}"
        );

        // Connection 4: Mismatched explicit Host port MUST be rejected with 403.
        let wrong_port = if addr.port() == 65000 { 65001 } else { 65000 };
        let mut port_stream = TcpStream::connect(addr)
            .map_err(|e| WebMcpGateError::HttpProtocolError(e.to_string()))?;
        let _ = port_stream.write_all(
            format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{wrong_port}\r\n\r\n").as_bytes(),
        );
        let mut resp4 = String::new();
        let _ = port_stream.read_to_string(&mut resp4);
        assert!(
            resp4.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for wrong Host port: {resp4}"
        );

        drop(slow_stream);
        let served = handle.join().map_err(|_| {
            WebMcpGateError::HttpProtocolError("server thread panicked".to_string())
        })??;
        assert_eq!(served, 4);
        Ok(())
    }

    #[test]
    fn rt2_01_rt2_17_http_a2a_enforces_owasp_emergency_halt_and_exact_uri_dpop_htu()
    -> Result<(), WebMcpGateError> {
        use std::collections::BTreeSet;

        use crate::attestation::{DpopProofClaims, sign_dpop_proof};
        use crate::owasp_guard::{OperatorEmergencyCommand, OperatorEmergencyCommandKind};
        use crate::sales::BuyerKeyRecord;
        use crate::types::{CompanyId, PrincipalId};

        let mut policy = WebMcpGatePolicy::default();
        policy
            .allowed_https_domains
            .insert("seller.webmcp-gate.example".to_string());
        let gate_signer = Ed25519Identity::from_secret_bytes("rt2-01-gate", [0x21_u8; 32]);
        let operator_signer = Ed25519Identity::from_secret_bytes("rt2-01-op", [0x22_u8; 32]);
        let buyer_signer = Ed25519Identity::from_secret_bytes("rt2-01-buyer-k1", [0x23_u8; 32]);

        let mut runtime = HttpGateRuntime::new(
            policy.clone(),
            gate_signer,
            |_req: &Value, _p: &WebMcpGatePolicy| None,
        );
        runtime
            .sales_policy
            .register_buyer_key_record(BuyerKeyRecord {
                kid: "rt2-01-buyer-k1".to_string(),
                buyer_company_id: CompanyId::parse("acme-buyer")?,
                allowed_agent_ids: BTreeSet::from([PrincipalId::parse("buyer-agent-1")?]),
                verifying_key: buyer_signer.verifying_key_bytes(),
            });

        let now_unix = 1_790_000_000_u64;
        let card = build_seller_sales_agent_card(
            "Seller",
            "https://seller.webmcp-gate.example",
            "https://seller.webmcp-gate.example/a2a/v1/rpc",
            true,
            true,
            &[],
        );

        // 1. RT2-17: DPoP proof bound to `/a2a/v1/rpc` MUST be rejected when replayed against `/a2a/stream`!
        let rpc_uri = "https://seller.webmcp-gate.example/a2a/v1/rpc";
        let stream_uri = "https://seller.webmcp-gate.example/a2a/stream";
        let dpop_for_rpc = sign_dpop_proof(
            &buyer_signer,
            &DpopProofClaims {
                htm: "POST".to_string(),
                htu: rpc_uri.to_string(),
                iat: now_unix,
                jti: "dpop-jti-rt2-17-exact-uri-001".to_string(),
                ath: None,
                nonce: None,
            },
        )?;
        let bundle = DpopHeaderBundle {
            dpop_jws: &dpop_for_rpc,
            caller_id: "buyer-agent-1",
            company_id: "acme-buyer",
            signer_kid: "rt2-01-buyer-k1",
            access_token: None,
            http_method: "POST",
        };
        let ping_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": { "message": { "role": "user", "parts": [{ "kind": "text", "text": "hi" }] } }
        });

        // Cross-route replay to `/a2a/stream` fails with DpopVerificationFailed!
        let replay_err = runtime.handle_a2a_rpc(
            &ping_req,
            Some(EXT_UCP_AP2_MANDATE),
            Some(&bundle),
            stream_uri,
            &card,
            now_unix,
        );
        assert!(
            matches!(replay_err, Err(WebMcpGateError::DpopVerificationFailed(_))),
            "expected DPoP htu mismatch on /a2a/stream, got {replay_err:?}"
        );

        // Exact matching URI `/a2a/v1/rpc` succeeds!
        let ok_resp = runtime.handle_a2a_rpc(
            &ping_req,
            Some(EXT_UCP_AP2_MANDATE),
            Some(&bundle),
            rpc_uri,
            &card,
            now_unix,
        )?;
        assert!(ok_resp.get("result").is_some());

        // 2. RT2-01: Signed OperatorEmergencyCommand::Halt latches global emergency halt across HTTP `/a2a*`.
        let halt_cmd = OperatorEmergencyCommand {
            command: OperatorEmergencyCommandKind::Halt,
            operator_id: "sec-ops-1".to_string(),
            reason: "incident containment".to_string(),
            scope_key: None,
            nonce: "op-nonce-http-halt-0001".to_string(),
            issued_at_unix: now_unix,
            expires_at_unix: now_unix + 300,
        }
        .sign(&operator_signer)?;
        if let Some(monitor) = runtime.owasp_monitor.as_mut() {
            monitor.apply_signed_operator_command(
                &halt_cmd,
                &[operator_signer.verifying_key_bytes()],
                now_unix,
            )?;
        }
        assert!(runtime.is_emergency_halted());
        let halted_err = runtime.handle_a2a_rpc(
            &ping_req,
            Some(EXT_UCP_AP2_MANDATE),
            None,
            rpc_uri,
            &card,
            now_unix,
        );
        assert!(
            halted_err.is_err(),
            "HTTP /a2a/v1/rpc must fail closed while emergency halt is active"
        );
        Ok(())
    }
}
