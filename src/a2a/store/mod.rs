mod directives;
mod rpc_dispatch;
mod working_step;

#[cfg(test)]
pub(super) use self::directives::{append_bounded_history, issue_and_store_x402_challenge};
pub use self::rpc_dispatch::{
    handle_a2a_jsonrpc, handle_a2a_jsonrpc_str, handle_a2a_jsonrpc_str_with_context,
    handle_a2a_jsonrpc_with_context,
};

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::attestation::{CheckpointedMerkleWormLog, Ed25519Identity, verify_dpop_proof};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::policy::{ProjectedWebMcpTool, WebMcpGatePolicy};
use crate::reputation::{ReputationLedger, ReputationTrustPolicy};
use crate::sales::{
    IdempotencyLedger, SalesGatePolicy, X402Challenge, X402ProtocolVersion, X402ReplayLedger,
    validate_caip19_matches_caip2,
};
use crate::types::{BoundedLruMap, CanonicalHex64, CompanyId, PrincipalId};

use super::*;

pub(super) const MAX_A2A_CONTEXT_LOCKS: usize = 4_096;
pub(super) const MAX_A2A_X402_CHALLENGES: usize = 4_096;
pub(super) const MAX_A2A_DPOP_PARTITIONS: usize = 1_024;
pub(super) const MAX_A2A_DPOP_JTIS_PER_PARTITION: usize = 1_024;
pub(super) const MAX_A2A_UNOWNED_RESUME_TOKENS: usize = 1_024;
pub(super) const MAX_A2A_UNOWNED_NON_TERMINAL_TASKS: usize = 256;
pub(super) const UNOWNED_NON_TERMINAL_TASK_TTL_SECS: u64 = 900;
pub(super) const A2A_STATE_TTL_SECS: u64 = 86_400;
pub(super) const DEFAULT_X402_CHALLENGE_TTL_SECS: u64 = 900;

const fn default_x402_challenge_ttl_secs() -> u64 {
    DEFAULT_X402_CHALLENGE_TTL_SECS
}

/// Constant-time byte-slice comparison for capability tokens (`resume_token`) and digests.
#[must_use]
pub(super) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Tenant- and principal-namespaced scope key for A2A `context_id` security latches and
/// `RT-21` mid-chain failure taints (`RT2-29`).
///
/// Isolates `(CompanyId, PrincipalId, context_id)` across tenants, across distinct principals in
/// the same company, and from unauthenticated contexts so cross-tenant `context_id` collisions can
/// never poison or clear another principal's `security_locked` latch or failure taints.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum A2aContextScope {
    /// Authenticated tenant + principal scope: `(CompanyId, PrincipalId, context_id)`.
    Authenticated {
        company_id: CompanyId,
        caller_id: PrincipalId,
        context_id: String,
    },
    /// Unauthenticated/legacy scope (strictly isolated from all authenticated scopes).
    Unauthenticated { context_id: String },
}

impl A2aContextScope {
    /// Constructs a scope for an optional authenticated `(CompanyId, PrincipalId)` pair.
    #[must_use]
    pub fn for_caller(
        context_id: impl Into<String>,
        caller: Option<(&CompanyId, &PrincipalId)>,
    ) -> Self {
        let ctx = context_id.into();
        match caller {
            Some((company_id, caller_id)) => Self::Authenticated {
                company_id: company_id.clone(),
                caller_id: caller_id.clone(),
                context_id: ctx,
            },
            None => Self::Unauthenticated { context_id: ctx },
        }
    }

    /// Constructs the canonical scope bound to an [`A2aTask`]'s owner (if any) and `context_id`.
    #[must_use]
    pub fn for_task(task: &A2aTask) -> Self {
        match (&task.owner_company_id, &task.owner_caller_id) {
            (Some(company_id), Some(caller_id)) => Self::Authenticated {
                company_id: company_id.clone(),
                caller_id: caller_id.clone(),
                context_id: task.context_id.clone(),
            },
            _ => Self::Unauthenticated {
                context_id: task.context_id.clone(),
            },
        }
    }
}

/// Server-sealed `x402` challenge tariff/policy pinning the authorized merchant payout address,
/// exact settlement amount, CAIP-2 network, CAIP-19 token contract, and optional checkout hash
/// (`RT2-11`).
///
/// Caller directives (`A2aPart::Data` or message metadata) can NEVER supply or override these
/// fields when minting `x402` challenges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct A2aServerX402Tariff {
    #[serde(alias = "payee_address")]
    pub payee_address: String,
    #[serde(alias = "amount_minor")]
    pub amount_minor: u64,
    #[serde(alias = "asset_symbol")]
    pub asset_symbol: String,
    #[serde(alias = "caip2_network")]
    pub caip2_network: String,
    #[serde(alias = "caip19_asset_id")]
    pub caip19_asset_id: String,
    #[serde(
        default,
        alias = "checkout_hash_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub checkout_hash_sha256: Option<String>,
    #[serde(
        default = "default_x402_challenge_ttl_secs",
        alias = "challenge_ttl_secs"
    )]
    pub challenge_ttl_secs: u64,
}

impl A2aServerX402Tariff {
    /// Validates payout destination, positive amount, CAIP-19/CAIP-2 consistency, optional
    /// canonical 64-hex checkout hash, and bounded TTL (`RT2-11`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.payee_address.trim().is_empty()
            || self.payee_address != self.payee_address.trim()
            || self.payee_address.len() > 128
            || self.payee_address.chars().any(char::is_control)
        {
            return Err(WebMcpGateError::SalesMandateError(
                "A2aServerX402Tariff requires a valid trimmed payee_address (RT2-11)".to_string(),
            ));
        }
        if self.amount_minor == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "A2aServerX402Tariff requires amount_minor > 0 (RT2-11)".to_string(),
            ));
        }
        if self.asset_symbol.trim().is_empty()
            || self.asset_symbol != self.asset_symbol.trim()
            || self.asset_symbol.len() > 32
        {
            return Err(WebMcpGateError::SalesMandateError(
                "A2aServerX402Tariff requires a valid trimmed asset_symbol (RT2-11)".to_string(),
            ));
        }
        validate_caip19_matches_caip2(&self.caip19_asset_id, &self.caip2_network)?;
        if let Some(ref ch) = self.checkout_hash_sha256 {
            let _ = CanonicalHex64::parse(ch)?;
        }
        if self.challenge_ttl_secs == 0 || self.challenge_ttl_secs > A2A_STATE_TTL_SECS {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "A2aServerX402Tariff challenge_ttl_secs must be in 1..={A2A_STATE_TTL_SECS} (RT2-11)"
            )));
        }
        Ok(())
    }
}

/// Cryptographically sealed server-side `x402` challenge ledger entry (`RT2-11`).
///
/// Binds the issued [`X402Challenge`] to its server-pinned payout destination, expected amount,
/// CAIP-19 asset contract, and canonical checkout hash under a per-store CSPRNG keyed-BLAKE3 seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSealedX402Challenge {
    pub challenge: X402Challenge,
    pub expected_amount_minor: u64,
    pub allowed_payee_address: String,
    pub expected_caip19_asset_id: String,
    pub expected_checkout_hash_sha256: String,
    pub server_seal_blake3: [u8; 32],
}

pub(super) fn compute_x402_challenge_seal(
    seal_key: &[u8; 32],
    task_id: &str,
    challenge: &X402Challenge,
    expected_caip19_asset_id: &str,
    expected_checkout_hash_sha256: &str,
) -> Result<[u8; 32], WebMcpGateError> {
    let payload = json!({
        "domain": "webmcp-gate:a2a:x402-challenge-seal:v1",
        "taskId": task_id,
        "challengeId": challenge.challenge_id,
        "resourceUri": challenge.resource_uri,
        "payeeAddress": challenge.payee_address,
        "amountMinor": challenge.amount_minor,
        "assetSymbol": challenge.asset_symbol,
        "caip2Network": challenge.caip2_network,
        "caip19AssetId": expected_caip19_asset_id,
        "checkoutHashSha256": expected_checkout_hash_sha256,
        "expiresAtUnix": challenge.expires_at_unix,
        "nonce": challenge.nonce,
    });
    let canonical = crate::jcs::canonicalize_jcs(&payload)?;
    Ok(*blake3::keyed_hash(seal_key, &canonical).as_bytes())
}

impl ServerSealedX402Challenge {
    /// Verifies the server's keyed-BLAKE3 seal, exact `(payee, amount, checkout_hash)` parity,
    /// and strict non-expiry (`now_unix < challenge.expires_at_unix`) (`RT2-11`).
    pub fn verify_seal(
        &self,
        seal_key: &[u8; 32],
        task_id: &str,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if seal_key == &[0_u8; 32] {
            return Err(WebMcpGateError::SalesMandateError(
                "server x402 challenge seal key is uninitialized (RT2-11)".to_string(),
            ));
        }
        if now_unix >= self.challenge.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "server-sealed X402Challenge '{}' expired at {} (now={now_unix}) (RT2-11)",
                self.challenge.challenge_id, self.challenge.expires_at_unix
            )));
        }
        if self.challenge.payee_address != self.allowed_payee_address
            || self.challenge.amount_minor != self.expected_amount_minor
            || self.challenge.checkout_hash_sha256.as_deref()
                != Some(self.expected_checkout_hash_sha256.as_str())
        {
            return Err(WebMcpGateError::SalesMandateError(
                "server-sealed X402Challenge terms diverged from sealed ledger invariants (RT2-11)"
                    .to_string(),
            ));
        }
        let recomputed = compute_x402_challenge_seal(
            seal_key,
            task_id,
            &self.challenge,
            &self.expected_caip19_asset_id,
            &self.expected_checkout_hash_sha256,
        )?;
        if blake3::Hash::from(recomputed) != blake3::Hash::from(self.server_seal_blake3) {
            return Err(WebMcpGateError::SalesMandateError(
                "server-sealed X402Challenge cryptographic seal verification failed (RT2-11)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Cryptographically verified caller authentication witness for Google A2A v1.0 execution (`RT-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum VerifiedA2aAuthProof {
    /// Verified RFC 9449 Ed25519 DPoP proof (`typ = "dpop+jwt"`) bound to `(htm, htu, jti)`.
    DpopBoundJwt {
        sub: String,
        aud: String,
        jti: String,
        cnf_jkt: String,
    },
    /// Verified `x402` v1/v2 Ed25519 payment proof bound to a live server-sealed challenge nonce.
    VerifiedX402 {
        challenge_id: String,
        proof_hash_sha256: String,
    },
    /// Out-of-band gateway / transport identity verified against a registered key record.
    VerifiedTransportIdentity { signer_kid: String },
}

/// Authenticated East-West caller identity bound to a verified [`CompanyId`] and [`PrincipalId`] (`RT-01`, `RT-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedCaller {
    pub caller_id: PrincipalId,
    pub company_id: CompanyId,
    pub auth_proof: VerifiedA2aAuthProof,
}

/// Extracts a normalized `scheme://authority` origin prefix (default ports `:443`/`:80` stripped)
/// from an HTTP/HTTPS URL for same-origin DPoP `htu` validation (`RT2-17`).
pub(super) fn extract_normalized_http_origin(raw_uri: &str) -> Result<String, WebMcpGateError> {
    if raw_uri.is_empty()
        || raw_uri != raw_uri.trim()
        || !raw_uri.is_ascii()
        || raw_uri
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'?' | b'#' | b'\\' | b';'))
    {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP target URI must be single-line ASCII without query, fragment, matrix params, or backslashes (RT2-17)"
                .to_string(),
        ));
    }
    let Some((scheme, rest)) = raw_uri.split_once("://") else {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP target URI must include 'scheme://authority' (RT2-17)".to_string(),
        ));
    };
    let scheme_low = scheme.to_ascii_lowercase();
    if scheme_low != "https" && scheme_low != "http" {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "unsupported DPoP target URI scheme '{scheme}' (RT2-17)"
        )));
    }
    let authority = rest.split_once('/').map_or(rest, |(auth, _)| auth);
    if authority.is_empty() || authority.contains('@') {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP target URI authority must be non-empty without userinfo (RT2-17)".to_string(),
        ));
    }
    if let Some((_, port_str)) = authority.rsplit_once(':')
        && !authority.ends_with(']')
        && (port_str.is_empty()
            || port_str.starts_with('0')
            || port_str.parse::<u16>().is_err())
    {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "invalid or leading-zero port in DPoP target URI authority '{authority}' (RT2-17)"
        )));
    }
    let mut auth_low = authority.to_ascii_lowercase();
    if scheme_low == "https"
        && let Some(stripped) = auth_low.strip_suffix(":443")
    {
        auth_low = stripped.to_string();
    } else if scheme_low == "http"
        && let Some(stripped) = auth_low.strip_suffix(":80")
    {
        auth_low = stripped.to_string();
    }
    Ok(format!("{scheme_low}://{auth_low}"))
}

/// Cryptographic execution context wired into [`handle_a2a_jsonrpc_with_context`] (`RT-01`).
pub struct A2aExecutionContext<'a> {
    pub agent_card: &'a AgentCard,
    pub raw_extension_header: Option<&'a str>,
    pub caller: Option<AuthenticatedCaller>,
    pub webmcp_policy: &'a WebMcpGatePolicy,
    pub sales_policy: &'a SalesGatePolicy,
    pub idempotency_ledger: &'a mut IdempotencyLedger,
    pub x402_replay_ledger: &'a mut X402ReplayLedger,
    pub reputation_ledger: &'a ReputationLedger,
    pub reputation_policy: &'a ReputationTrustPolicy,
    pub worm_log: &'a mut CheckpointedMerkleWormLog,
    pub gate_signer: &'a Ed25519Identity,
    pub projected_tools: &'a BTreeMap<String, ProjectedWebMcpTool>,
    pub now_unix: u64,
}

impl A2aExecutionContext<'_> {
    /// Verifies an RFC 9449 Ed25519 DPoP proof (`typ = "dpop+jwt"`) against the registered
    /// `(company_id, caller_id, signer_kid)` Buyer key record and this context's [`AgentCard`]
    /// primary endpoint URL (`htu`), enforcing `webmcp_policy.validate_caller`, per-`(company_id, jkt)`
    /// `jti` anti-replay in `store`, and binding `self.caller` to [`VerifiedA2aAuthProof::DpopBoundJwt`]
    /// (`SOTA-09`, `RT2-01`, `RT2-17`, `RT2-29`).
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_dpop_caller(
        &mut self,
        store: &mut A2aTaskStore,
        caller_id_str: &str,
        company_id_str: &str,
        signer_kid: &str,
        dpop_jws: &str,
        access_token: Option<&str>,
        http_method: &str,
    ) -> Result<AuthenticatedCaller, WebMcpGateError> {
        let endpoint_url = self
            .agent_card
            .effective_interfaces()
            .first()
            .map(|i| i.url.clone())
            .unwrap_or_else(|| "https://seller.example.com/a2a/v1/rpc".to_string());
        self.authenticate_dpop_caller_for_uri(
            store,
            caller_id_str,
            company_id_str,
            signer_kid,
            dpop_jws,
            access_token,
            http_method,
            &endpoint_url,
        )
    }

    /// Verifies an RFC 9449 Ed25519 DPoP proof against an exact canonical HTTP request target URI
    /// (`request_target_uri`, e.g. `https://seller.example.com/a2a/v1/tasks/{id}/events`),
    /// enforcing:
    /// 1. `webmcp_policy.validate_caller(caller_id_str)` (`RT2-01`),
    /// 2. Same-origin parity between `request_target_uri` and this context's [`AgentCard`]
    ///    endpoint origin (`RT2-17`),
    /// 3. Exact canonical `htu` validation via `verify_dpop_proof` / `canonicalize_dpop_htu`
    ///    (`RT2-17`, `RT2-48`), and
    /// 4. Per-`(CompanyId, jkt)` partitioned non-evicting `jti` anti-replay (`RT2-29`).
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_dpop_caller_for_uri(
        &mut self,
        store: &mut A2aTaskStore,
        caller_id_str: &str,
        company_id_str: &str,
        signer_kid: &str,
        dpop_jws: &str,
        access_token: Option<&str>,
        http_method: &str,
        request_target_uri: &str,
    ) -> Result<AuthenticatedCaller, WebMcpGateError> {
        self.webmcp_policy.validate_caller(caller_id_str)?;
        let caller_id = PrincipalId::parse(caller_id_str)?;
        let company_id = CompanyId::parse(company_id_str)?;

        // Verify `request_target_uri` shares the exact normalized origin of at least one
        // advertised `AgentCard` interface (when interfaces are present) (`RT2-17`).
        let req_origin = extract_normalized_http_origin(request_target_uri)?;
        let card_interfaces = self.agent_card.effective_interfaces();
        if !card_interfaces.is_empty() {
            let mut origin_matched = false;
            for iface in &card_interfaces {
                if let Ok(card_origin) = extract_normalized_http_origin(&iface.url)
                    && card_origin == req_origin
                {
                    origin_matched = true;
                    break;
                }
            }
            if !origin_matched {
                return Err(WebMcpGateError::DpopVerificationFailed(format!(
                    "DPoP request target URI origin '{req_origin}' does not match AgentCard interface origin (RT2-17)"
                )));
            }
        }

        let key_rec =
            self.sales_policy
                .resolve_bound_buyer_key(signer_kid, &company_id, &caller_id)?;
        let expected_jkt =
            crate::attestation::compute_ed25519_jwk_thumbprint_rfc7638(&key_rec.verifying_key)?;
        let jti_cache = store.dpop_jti_cache_for(&company_id, &expected_jkt)?;
        let verified_dpop = verify_dpop_proof(
            dpop_jws,
            http_method,
            request_target_uri,
            access_token,
            Some(&expected_jkt),
            self.now_unix,
            300,
            jti_cache,
        )?;
        let auth_caller = AuthenticatedCaller {
            caller_id,
            company_id,
            auth_proof: VerifiedA2aAuthProof::DpopBoundJwt {
                sub: caller_id_str.to_string(),
                aud: verified_dpop.claims.htu,
                jti: verified_dpop.claims.jti,
                cnf_jkt: verified_dpop.jkt,
            },
        };
        self.caller = Some(auth_caller.clone());
        Ok(auth_caller)
    }
}

pub(super) fn mint_csprng_hex128(prefix: &str) -> Result<String, WebMcpGateError> {
    let mut buf = [0_u8; 16];
    getrandom::getrandom(&mut buf).map_err(|e| {
        WebMcpGateError::A2aProtocolError(format!(
            "OS CSPRNG unavailable while minting '{prefix}' identifier (fail-closed): {e}"
        ))
    })?;
    let mut out = String::with_capacity(prefix.len() + 33);
    out.push_str(prefix);
    out.push('-');
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Deterministic bounded in-memory task store backing [`handle_a2a_jsonrpc_with_context`] and
/// [`handle_a2a_jsonrpc`] (`RT-01`, `RT-16`, `RT-17`, `RT-21`, `RT-35`, `RT2-11`, `RT2-17`, `RT2-29`).
#[derive(Debug, Clone)]
pub struct A2aTaskStore {
    pub(super) tasks: BTreeMap<String, A2aTask>,
    pub(super) task_touch_seq: BTreeMap<String, u64>,
    pub(super) task_created_at: BTreeMap<String, u64>,
    pub(super) touch_clock: u64,
    pub(super) max_tasks: usize,
    pub(super) task_owners: BTreeMap<String, (CompanyId, PrincipalId)>,
    pub(super) task_security_locks: BTreeMap<String, bool>,
    pub(super) context_security_locks: BoundedLruMap<A2aContextScope, bool>,
    pub(super) context_failure_taints: BoundedLruMap<A2aContextScope, Vec<MidChainFailureTaint>>,
    pub(super) issued_x402_challenges: BoundedLruMap<String, ServerSealedX402Challenge>,
    pub(super) dpop_jti_caches: BTreeMap<(CompanyId, String), BoundedLruMap<String, u64>>,
    pub(super) unowned_auth_resume_tokens: BoundedLruMap<String, String>,
    pub(super) server_x402_tariff: Option<A2aServerX402Tariff>,
    pub(super) x402_seal_key: [u8; 32],
    pub(super) next_seq: u64,
    pub(super) require_bearer_or_x402_auth: bool,
}

impl Default for A2aTaskStore {
    fn default() -> Self {
        Self::new()
    }
}

impl A2aTaskStore {
    /// Creates an empty [`A2aTaskStore`] bounded to [`MAX_A2A_TASKS`] (`4_096`).
    #[must_use]
    pub fn new() -> Self {
        let mut x402_seal_key = [0_u8; 32];
        let _ = getrandom::getrandom(&mut x402_seal_key);
        Self {
            tasks: BTreeMap::new(),
            task_touch_seq: BTreeMap::new(),
            task_created_at: BTreeMap::new(),
            touch_clock: 0,
            max_tasks: MAX_A2A_TASKS,
            task_owners: BTreeMap::new(),
            task_security_locks: BTreeMap::new(),
            context_security_locks: BoundedLruMap::new(MAX_A2A_CONTEXT_LOCKS, A2A_STATE_TTL_SECS),
            context_failure_taints: BoundedLruMap::new(MAX_A2A_CONTEXT_LOCKS, A2A_STATE_TTL_SECS),
            issued_x402_challenges: BoundedLruMap::new(MAX_A2A_X402_CHALLENGES, A2A_STATE_TTL_SECS),
            dpop_jti_caches: BTreeMap::new(),
            unowned_auth_resume_tokens: BoundedLruMap::new(
                MAX_A2A_UNOWNED_RESUME_TOKENS,
                A2A_STATE_TTL_SECS,
            ),
            server_x402_tariff: None,
            x402_seal_key,
            next_seq: 0,
            require_bearer_or_x402_auth: false,
        }
    }

    /// Ensures the per-store CSPRNG `x402` challenge seal key is initialized, failing closed if OS
    /// randomness is unavailable (`RT2-11`).
    pub(super) fn ensure_x402_seal_key(&mut self) -> Result<[u8; 32], WebMcpGateError> {
        if self.x402_seal_key == [0_u8; 32] {
            let mut key = [0_u8; 32];
            getrandom::getrandom(&mut key).map_err(|e| {
                WebMcpGateError::A2aProtocolError(format!(
                    "OS CSPRNG unavailable while initializing x402 seal key (fail-closed): {e}"
                ))
            })?;
            if key == [0_u8; 32] {
                return Err(WebMcpGateError::A2aProtocolError(
                    "OS CSPRNG produced all-zero x402 seal key (fail-closed)".to_string(),
                ));
            }
            self.x402_seal_key = key;
        }
        Ok(self.x402_seal_key)
    }

    /// Configures a validated server-sealed [`A2aServerX402Tariff`] on this store (`RT2-11`).
    pub fn with_server_x402_tariff(
        mut self,
        tariff: A2aServerX402Tariff,
    ) -> Result<Self, WebMcpGateError> {
        tariff.validate()?;
        self.server_x402_tariff = Some(tariff);
        Ok(self)
    }

    /// Sets or replaces the server-sealed [`A2aServerX402Tariff`] on this store (`RT2-11`).
    pub fn set_server_x402_tariff(
        &mut self,
        tariff: A2aServerX402Tariff,
    ) -> Result<(), WebMcpGateError> {
        tariff.validate()?;
        self.server_x402_tariff = Some(tariff);
        Ok(())
    }

    /// Returns the configured server-sealed [`A2aServerX402Tariff`], if any (`RT2-11`).
    #[must_use]
    pub const fn server_x402_tariff(&self) -> Option<&A2aServerX402Tariff> {
        self.server_x402_tariff.as_ref()
    }

    /// Returns a mutable reference to the per-`(company_id, jkt)` partitioned DPoP `jti` replay
    /// cache, failing closed if the partition table exceeds [`MAX_A2A_DPOP_PARTITIONS`] (`RT2-29`).
    pub(super) fn dpop_jti_cache_for(
        &mut self,
        company_id: &CompanyId,
        jkt: &str,
    ) -> Result<&mut BoundedLruMap<String, u64>, WebMcpGateError> {
        let key = (company_id.clone(), jkt.to_string());
        if !self.dpop_jti_caches.contains_key(&key) {
            if self.dpop_jti_caches.len() >= MAX_A2A_DPOP_PARTITIONS {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "A2aTaskStore::dpop_jti_caches".to_string(),
                    limit: MAX_A2A_DPOP_PARTITIONS,
                });
            }
            self.dpop_jti_caches.insert(
                key.clone(),
                BoundedLruMap::new(MAX_A2A_DPOP_JTIS_PER_PARTITION, A2A_STATE_TTL_SECS),
            );
        }
        self.dpop_jti_caches.get_mut(&key).ok_or_else(|| {
            WebMcpGateError::A2aProtocolError("dpop_jti_caches partition missing".to_string())
        })
    }

    /// Configures an explicit maximum task capacity (`1..=MAX_A2A_TASKS`) with terminal-task LRU
    /// eviction (`RT-35`).
    #[must_use]
    pub fn with_max_tasks(mut self, max_tasks: usize) -> Self {
        self.max_tasks = max_tasks.clamp(1, MAX_A2A_TASKS);
        self
    }

    /// Configured maximum task capacity for this store (`RT-35`).
    #[must_use]
    pub const fn max_tasks(&self) -> usize {
        self.max_tasks
    }

    pub(super) fn touch_task(&mut self, task_id: &str) {
        if self.tasks.contains_key(task_id) {
            self.touch_clock = self.touch_clock.saturating_add(1);
            self.task_touch_seq
                .insert(task_id.to_string(), self.touch_clock);
        }
    }

    /// Configures whether all incoming `message/send` requests must present a verified auth proof
    /// (otherwise pausing in [`TaskState::AuthRequired`]) and blocks unauthenticated `tasks/get`
    /// and `tasks/cancel` calls fail-closed (`RT-16`).
    #[must_use]
    pub fn with_require_auth(mut self, require_auth: bool) -> Self {
        self.require_bearer_or_x402_auth = require_auth;
        self
    }

    /// Number of stored tasks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    /// Returns `true` when no tasks are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Looks up a task by `task_id`.
    #[must_use]
    pub fn get_task(&self, task_id: &str) -> Option<&A2aTask> {
        self.tasks.get(task_id)
    }

    /// Looks up a mutable task reference by `task_id` and updates its LRU touch sequence.
    pub fn get_task_mut(&mut self, task_id: &str) -> Option<&mut A2aTask> {
        self.touch_task(task_id);
        self.tasks.get_mut(task_id)
    }

    /// Returns `true` when `scope` has been monotonically latched into `UCP-E-000006`
    /// `security_locked` mode (`RT-17`, `RT2-29`).
    #[must_use]
    pub fn is_context_security_locked_for_scope(
        &self,
        scope: &A2aContextScope,
        now_unix: u64,
    ) -> bool {
        if self.context_security_locks.contains_key_at(scope, now_unix) {
            return true;
        }
        self.tasks.values().any(|t| {
            A2aContextScope::for_task(t) == *scope && (t.security_locked || t.ap2_mandate_active)
        })
    }

    /// Returns `true` when the unauthenticated `context_id` scope has been monotonically latched
    /// into `UCP-E-000006` `security_locked` mode (`RT-17`).
    ///
    /// For tenant-scoped lookups, prefer [`Self::is_context_security_locked_for_scope`] or
    /// [`Self::is_security_locked_for_caller`] (`RT2-29`).
    #[must_use]
    pub fn is_context_security_locked(&self, context_id: &str, now_unix: u64) -> bool {
        let scope = A2aContextScope::Unauthenticated {
            context_id: context_id.to_string(),
        };
        self.is_context_security_locked_for_scope(&scope, now_unix)
    }

    /// Records a validated [`MidChainFailureTaint`] against an explicit [`A2aContextScope`]
    /// (and optional `task_id`), using non-evicting storage (`RT-21`, `RT2-29`).
    pub fn record_context_mid_chain_failure_for_scope(
        &mut self,
        scope: A2aContextScope,
        task_id: Option<&str>,
        taint: MidChainFailureTaint,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        taint.validate()?;
        let mut taints = self
            .context_failure_taints
            .get_at(&scope, now_unix)
            .cloned()
            .unwrap_or_default();
        if !taints
            .iter()
            .any(|t| t.failure_hash_sha256 == taint.failure_hash_sha256)
        {
            taints.push(taint.clone());
        }
        self.context_failure_taints.try_insert_no_live_eviction(
            scope,
            taints,
            now_unix,
            "A2aTaskStore::context_failure_taints",
        )?;
        if let Some(tid) = task_id
            && let Some(task) = self.tasks.get_mut(tid)
        {
            task.record_mid_chain_failure(taint)?;
        }
        Ok(())
    }

    /// Records a validated [`MidChainFailureTaint`] scoped to `(company_id, caller_id, context_id)`
    /// (`RT-21`, `RT2-29`).
    pub fn record_context_mid_chain_failure_for_caller(
        &mut self,
        company_id: &CompanyId,
        caller_id: &PrincipalId,
        context_id: &str,
        task_id: Option<&str>,
        taint: MidChainFailureTaint,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let scope = A2aContextScope::Authenticated {
            company_id: company_id.clone(),
            caller_id: caller_id.clone(),
            context_id: context_id.to_string(),
        };
        self.record_context_mid_chain_failure_for_scope(scope, task_id, taint, now_unix)
    }

    /// Records a validated [`MidChainFailureTaint`] against `context_id` (and optional `task_id`),
    /// resolving the task's `(CompanyId, PrincipalId)` owner scope when `task_id` is owned, or
    /// the unauthenticated scope otherwise (`RT-21`, `RT2-29`).
    pub fn record_context_mid_chain_failure(
        &mut self,
        context_id: &str,
        task_id: Option<&str>,
        taint: MidChainFailureTaint,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let owner = task_id.and_then(|tid| self.resolve_task_owner_cloned(tid));
        let scope = match owner {
            Some((company_id, caller_id)) => A2aContextScope::Authenticated {
                company_id,
                caller_id,
                context_id: context_id.to_string(),
            },
            None => A2aContextScope::Unauthenticated {
                context_id: context_id.to_string(),
            },
        };
        self.record_context_mid_chain_failure_for_scope(scope, task_id, taint, now_unix)
    }

    /// Collects all deduplicated unacknowledged mid-chain failure SHA-256 digests strictly within
    /// `scope` (and optional `task_id` if belonging to `scope`) (`RT-21`, `RT2-29`).
    #[must_use]
    pub fn context_unacknowledged_failure_hashes_for_scope(
        &mut self,
        scope: &A2aContextScope,
        task_id: Option<&str>,
        now_unix: u64,
    ) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        if let Some(list) = self.context_failure_taints.get_at(scope, now_unix) {
            for t in list {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        if let Some(tid) = task_id
            && let Some(task) = self.tasks.get(tid)
            && A2aContextScope::for_task(task) == *scope
        {
            for t in &task.mid_chain_failure_taints {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        for task in self
            .tasks
            .values()
            .filter(|t| A2aContextScope::for_task(t) == *scope)
        {
            for t in &task.mid_chain_failure_taints {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        out
    }

    /// Collects all deduplicated unacknowledged mid-chain failure SHA-256 digests strictly within
    /// `(company_id, caller_id, context_id)` (`RT-21`, `RT2-29`).
    #[must_use]
    pub fn context_unacknowledged_failure_hashes_for_caller(
        &mut self,
        company_id: &CompanyId,
        caller_id: &PrincipalId,
        context_id: &str,
        task_id: Option<&str>,
        now_unix: u64,
    ) -> Vec<String> {
        let scope = A2aContextScope::Authenticated {
            company_id: company_id.clone(),
            caller_id: caller_id.clone(),
            context_id: context_id.to_string(),
        };
        self.context_unacknowledged_failure_hashes_for_scope(&scope, task_id, now_unix)
    }

    /// Collects all deduplicated unacknowledged mid-chain failure SHA-256 digests across
    /// `context_id` and optional `task_id` (resolving the task's owner scope when `task_id` is
    /// owned, or the unauthenticated scope otherwise) (`RT-21`, `RT2-29`).
    #[must_use]
    pub fn context_unacknowledged_failure_hashes(
        &mut self,
        context_id: &str,
        task_id: Option<&str>,
        now_unix: u64,
    ) -> Vec<String> {
        let owner = task_id.and_then(|tid| self.resolve_task_owner_cloned(tid));
        let scope = match owner {
            Some((company_id, caller_id)) => A2aContextScope::Authenticated {
                company_id,
                caller_id,
                context_id: context_id.to_string(),
            },
            None => A2aContextScope::Unauthenticated {
                context_id: context_id.to_string(),
            },
        };
        self.context_unacknowledged_failure_hashes_for_scope(&scope, task_id, now_unix)
    }

    pub(super) fn clear_acknowledged_context_failures_for_scope(
        &mut self,
        scope: &A2aContextScope,
        acknowledged_hashes: &[String],
        now_unix: u64,
    ) {
        if acknowledged_hashes.is_empty() {
            return;
        }
        let ack_set: BTreeSet<&str> = acknowledged_hashes.iter().map(String::as_str).collect();
        if let Some(existing) = self.context_failure_taints.get_at(scope, now_unix).cloned() {
            let remaining: Vec<MidChainFailureTaint> = existing
                .into_iter()
                .filter(|t| !ack_set.contains(t.failure_hash_sha256.as_str()))
                .collect();
            if remaining.is_empty() {
                self.context_failure_taints.remove(scope);
            } else {
                let _ = self.context_failure_taints.try_insert_no_live_eviction(
                    scope.clone(),
                    remaining,
                    now_unix,
                    "A2aTaskStore::context_failure_taints",
                );
            }
        }
    }

    /// Issues and cryptographically seals an [`X402Challenge`] from an authoritative server-side
    /// [`A2aServerX402Tariff`] (never from caller directives) and records it in the non-evicting
    /// server challenge ledger (`RT2-11`).
    pub fn issue_server_sealed_x402_challenge(
        &mut self,
        task_id: &str,
        tariff: &A2aServerX402Tariff,
        resource_uri: &str,
        now_unix: u64,
    ) -> Result<X402Challenge, WebMcpGateError> {
        tariff.validate()?;
        let seal_key = self.ensure_x402_seal_key()?;
        let challenge_id = mint_csprng_hex128("x402")?;
        let nonce = mint_csprng_hex128("nonce")?;
        let checkout_hash_sha256 = match tariff.checkout_hash_sha256 {
            Some(ref h) => CanonicalHex64::parse(h)?.as_str().to_string(),
            None => jcs_sha256_hex(&json!({
                "domain": "webmcp-gate:a2a:x402-checkout:v1",
                "taskId": task_id,
                "challengeId": challenge_id,
                "resourceUri": resource_uri,
                "payeeAddress": tariff.payee_address,
                "amountMinor": tariff.amount_minor,
                "assetSymbol": tariff.asset_symbol,
                "caip2Network": tariff.caip2_network,
                "caip19AssetId": tariff.caip19_asset_id,
            }))?,
        };
        let challenge = X402Challenge {
            version: X402ProtocolVersion::V2,
            challenge_id,
            resource_uri: resource_uri.to_string(),
            payee_address: tariff.payee_address.clone(),
            amount_minor: tariff.amount_minor,
            asset_symbol: tariff.asset_symbol.clone(),
            caip2_network: tariff.caip2_network.clone(),
            checkout_hash_sha256: Some(checkout_hash_sha256.clone()),
            expires_at_unix: now_unix.saturating_add(tariff.challenge_ttl_secs),
            nonce,
        };
        challenge.validate(now_unix)?;
        let seal = compute_x402_challenge_seal(
            &seal_key,
            task_id,
            &challenge,
            &tariff.caip19_asset_id,
            &checkout_hash_sha256,
        )?;
        let sealed = ServerSealedX402Challenge {
            challenge: challenge.clone(),
            expected_amount_minor: tariff.amount_minor,
            allowed_payee_address: tariff.payee_address.clone(),
            expected_caip19_asset_id: tariff.caip19_asset_id.clone(),
            expected_checkout_hash_sha256: checkout_hash_sha256,
            server_seal_blake3: seal,
        };
        self.issued_x402_challenges.try_insert_no_live_eviction(
            task_id.to_string(),
            sealed,
            now_unix,
            "A2aTaskStore::issued_x402_challenges",
        )?;
        Ok(challenge)
    }

    /// Returns the most recently issued `x402` challenge for `task_id`, when active.
    #[must_use]
    pub fn get_issued_x402_challenge(
        &mut self,
        task_id: &str,
        now_unix: u64,
    ) -> Option<X402Challenge> {
        let key = task_id.to_string();
        self.issued_x402_challenges
            .get_at(&key, now_unix)
            .map(|s| s.challenge.clone())
    }

    /// Returns the full [`ServerSealedX402Challenge`] ledger entry for `task_id`, when active (`RT2-11`).
    #[must_use]
    pub fn get_sealed_x402_challenge(
        &mut self,
        task_id: &str,
        now_unix: u64,
    ) -> Option<ServerSealedX402Challenge> {
        let key = task_id.to_string();
        self.issued_x402_challenges.get_at(&key, now_unix).cloned()
    }

    /// Mints and records a CSPRNG 128-bit `resume_token` capability for an unowned `AuthRequired`
    /// task (`RT2-29`).
    pub(super) fn mint_unowned_auth_resume_token(
        &mut self,
        task_id: &str,
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        let token = mint_csprng_hex128("rtok")?;
        self.unowned_auth_resume_tokens.try_insert_no_live_eviction(
            task_id.to_string(),
            token.clone(),
            now_unix,
            "A2aTaskStore::unowned_auth_resume_tokens",
        )?;
        Ok(token)
    }

    /// Returns the active CSPRNG `resume_token` for an unowned `AuthRequired` task, if present (`RT2-29`).
    #[must_use]
    pub fn get_unowned_auth_resume_token(
        &mut self,
        task_id: &str,
        now_unix: u64,
    ) -> Option<String> {
        let key = task_id.to_string();
        self.unowned_auth_resume_tokens
            .get_at(&key, now_unix)
            .cloned()
    }

    fn resolve_task_owner_cloned(&self, task_id: &str) -> Option<(CompanyId, PrincipalId)> {
        if let Some(task) = self.tasks.get(task_id)
            && let (Some(co), Some(id)) = (&task.owner_company_id, &task.owner_caller_id)
        {
            return Some((co.clone(), id.clone()));
        }
        self.task_owners.get(task_id).cloned()
    }

    /// Prunes expired unowned non-terminal tasks (`RT2-17`) so unauthenticated callers cannot
    /// permanently brick the store.
    fn prune_expired_unowned_tasks(&mut self, now_unix: u64) {
        if now_unix == 0 {
            return;
        }
        let expired_ids: Vec<String> = self
            .tasks
            .iter()
            .filter(|(id, t)| {
                !t.status.state.is_terminal()
                    && t.owner_company_id.is_none()
                    && !self.task_owners.contains_key(*id)
                    && self
                        .task_created_at
                        .get(*id)
                        .is_some_and(|&created| {
                            created > 0
                                && now_unix.saturating_sub(created)
                                    >= UNOWNED_NON_TERMINAL_TASK_TTL_SECS
                        })
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_ids {
            self.tasks.remove(&id);
            self.task_touch_seq.remove(&id);
            self.task_created_at.remove(&id);
            self.task_security_locks.remove(&id);
            self.issued_x402_challenges.remove(&id);
            self.unowned_auth_resume_tokens.remove(&id);
        }
    }

    /// Inserts a pre-constructed [`A2aTask`], enforcing bounded capacity, snapshot security-lock
    /// invariants (`RT-17`), owner pairing (`RT-16`), and rejecting duplicate IDs.
    pub fn insert_task(&mut self, task: A2aTask) -> Result<(), WebMcpGateError> {
        self.insert_task_at(task, 0)
    }

    pub(super) fn insert_task_at(
        &mut self,
        task: A2aTask,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if self.tasks.contains_key(&task.id) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "duplicate A2A task id '{}'",
                task.id
            )));
        }
        task.validate_snapshot_invariants()?;
        self.prune_expired_unowned_tasks(now_unix);

        let is_unowned_non_terminal =
            !task.status.state.is_terminal() && task.owner_company_id.is_none();
        if is_unowned_non_terminal {
            let unowned_cap = self.max_tasks.min(MAX_A2A_UNOWNED_NON_TERMINAL_TASKS);
            let current_unowned = self
                .tasks
                .values()
                .filter(|t| !t.status.state.is_terminal() && t.owner_company_id.is_none())
                .count();
            if current_unowned >= unowned_cap {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "A2aTaskStore::unowned_non_terminal_tasks".to_string(),
                    limit: unowned_cap,
                });
            }
        }

        if self.tasks.len() >= self.max_tasks {
            // Evict least-recently-used terminal task if possible; otherwise reject fail-closed (`RT-35`).
            if let Some(evict_id) = self
                .tasks
                .iter()
                .filter(|(_, t)| t.status.state.is_terminal())
                .min_by_key(|(k, _)| {
                    (
                        self.task_touch_seq.get(*k).copied().unwrap_or(0),
                        (*k).clone(),
                    )
                })
                .map(|(k, _)| k.clone())
            {
                self.tasks.remove(&evict_id);
                self.task_touch_seq.remove(&evict_id);
                self.task_created_at.remove(&evict_id);
                self.task_owners.remove(&evict_id);
                self.task_security_locks.remove(&evict_id);
                self.issued_x402_challenges.remove(&evict_id);
                self.unowned_auth_resume_tokens.remove(&evict_id);
            } else {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "A2aTaskStore".to_string(),
                    limit: self.max_tasks,
                });
            }
        }
        let scope = A2aContextScope::for_task(&task);
        if let (Some(co), Some(caller)) = (&task.owner_company_id, &task.owner_caller_id) {
            self.task_owners
                .insert(task.id.clone(), (co.clone(), caller.clone()));
        }
        if task.security_locked {
            self.task_security_locks.insert(task.id.clone(), true);
            if now_unix > 0 || !self.context_security_locks.contains_key_at(&scope, 0) {
                self.context_security_locks.try_insert_no_live_eviction(
                    scope.clone(),
                    true,
                    now_unix,
                    "A2aTaskStore::context_security_locks",
                )?;
            }
        }
        if !task.mid_chain_failure_taints.is_empty() {
            // Preserve "Pizza Coupon Guard" taints even when `insert_task` is called without an
            // explicit `now_unix` (`now_unix == 0`), scoped to the task's owner (`RT2-29`).
            for t in &task.mid_chain_failure_taints {
                self.record_context_mid_chain_failure_for_scope(
                    scope.clone(),
                    None,
                    t.clone(),
                    now_unix,
                )?;
            }
        }
        let task_id = task.id.clone();
        self.tasks.insert(task_id.clone(), task);
        self.task_created_at.insert(task_id.clone(), now_unix);
        self.touch_task(&task_id);
        Ok(())
    }

    /// Cancels an active non-terminal task, rejecting unknown or already-terminal tasks.
    pub fn cancel_task(&mut self, task_id: &str) -> Result<&A2aTask, WebMcpGateError> {
        if !self.tasks.contains_key(task_id) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "task '{task_id}' not found"
            )));
        }
        self.touch_task(task_id);
        let Some(task) = self.tasks.get_mut(task_id) else {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "task '{task_id}' not found"
            )));
        };
        task.transition_to(
            TaskState::Canceled,
            None,
            Some("canceled via tasks/cancel".to_string()),
        )?;
        self.issued_x402_challenges.remove(&task_id.to_string());
        self.unowned_auth_resume_tokens.remove(&task_id.to_string());
        Ok(task)
    }

    /// Verifies whether `caller` is authorized to inspect or subscribe to `task_id` (`RT-36`,
    /// `RT2-29`).
    ///
    /// When `allow_unowned_auth_resume` is `true` on an unowned [`TaskState::AuthRequired`] task
    /// that has a CSPRNG `resume_token` recorded, callers MUST use
    /// [`Self::verify_task_access_with_resume_token`] and present the matching capability token
    /// (`RT2-29`).
    #[must_use]
    pub fn verify_task_access(
        &self,
        task_id: &str,
        caller: Option<&AuthenticatedCaller>,
        allow_unowned_auth_resume: bool,
    ) -> bool {
        let Some(task) = self.tasks.get(task_id) else {
            return false;
        };
        let resolved_owner: Option<(&CompanyId, &PrincipalId)> =
            match (&task.owner_company_id, &task.owner_caller_id) {
                (Some(co), Some(id)) => Some((co, id)),
                _ => self.task_owners.get(task_id).map(|(co, id)| (co, id)),
            };
        if let Some((owner_co, owner_id)) = resolved_owner {
            let Some(auth) = caller else {
                return false;
            };
            return &auth.company_id == owner_co && &auth.caller_id == owner_id;
        }
        if allow_unowned_auth_resume && task.status.state == TaskState::AuthRequired {
            // If a CSPRNG `resume_token` is registered for this unowned `AuthRequired` task,
            // deny tokenless access (`RT2-29`).
            return !self
                .unowned_auth_resume_tokens
                .contains_key_at(&task_id.to_string(), 0);
        }
        if caller.is_some() {
            // An authenticated tenant caller must never read, mutate, or claim unowned tasks (`RT-16`).
            return false;
        }
        !self.require_bearer_or_x402_auth
    }

    /// Verifies task access when resuming an unowned [`TaskState::AuthRequired`] task, requiring
    /// a constant-time match against the server-minted CSPRNG `resume_token` (`RT2-29`).
    #[must_use]
    pub fn verify_task_access_with_resume_token(
        &mut self,
        task_id: &str,
        caller: Option<&AuthenticatedCaller>,
        resume_token: Option<&str>,
        now_unix: u64,
    ) -> bool {
        let Some(task) = self.tasks.get(task_id) else {
            return false;
        };
        let resolved_owner: Option<(&CompanyId, &PrincipalId)> =
            match (&task.owner_company_id, &task.owner_caller_id) {
                (Some(co), Some(id)) => Some((co, id)),
                _ => self.task_owners.get(task_id).map(|(co, id)| (co, id)),
            };
        if let Some((owner_co, owner_id)) = resolved_owner {
            let Some(auth) = caller else {
                return false;
            };
            return &auth.company_id == owner_co && &auth.caller_id == owner_id;
        }
        if task.status.state == TaskState::AuthRequired {
            let key = task_id.to_string();
            if let Some(expected_tok) = self.unowned_auth_resume_tokens.get_at(&key, now_unix) {
                return resume_token
                    .is_some_and(|supplied| ct_eq_bytes(supplied.as_bytes(), expected_tok.as_bytes()));
            }
            // Fail closed if an unowned `AuthRequired` task has no active resume token and the
            // caller did not present a valid token unless the store explicitly permits legacy
            // unauthenticated tasks with no token minted.
            return false;
        }
        if caller.is_some() {
            return false;
        }
        !self.require_bearer_or_x402_auth
    }

    /// Returns `true` if `context_id` or `task_id` has an active monotonic security latch within
    /// the caller's `(CompanyId, PrincipalId, context_id)` namespace (`RT-17`, `RT2-29`).
    #[must_use]
    pub fn is_security_locked_for_caller(
        &self,
        context_id: &str,
        task_id: Option<&str>,
        caller: Option<(&CompanyId, &PrincipalId)>,
        now_unix: u64,
    ) -> bool {
        let resolved_owner = caller
            .map(|(co, id)| (co.clone(), id.clone()))
            .or_else(|| task_id.and_then(|tid| self.resolve_task_owner_cloned(tid)));
        let scope = match resolved_owner {
            Some((company_id, caller_id)) => A2aContextScope::Authenticated {
                company_id,
                caller_id,
                context_id: context_id.to_string(),
            },
            None => A2aContextScope::Unauthenticated {
                context_id: context_id.to_string(),
            },
        };
        let ctx_locked = self.is_context_security_locked_for_scope(&scope, now_unix);
        let task_map_locked = task_id
            .and_then(|id| self.task_security_locks.get(id).copied())
            .unwrap_or(false);
        let task_field_locked = task_id
            .and_then(|id| self.tasks.get(id))
            .is_some_and(|t| t.security_locked || t.ap2_mandate_active);
        ctx_locked || task_map_locked || task_field_locked
    }

    /// Returns `true` if `context_id` or `task_id` has an active monotonic security latch (`RT-17`).
    ///
    /// Automatically resolves `(CompanyId, PrincipalId)` from `task_id` when owned (`RT2-29`).
    #[must_use]
    pub fn is_security_locked(
        &self,
        context_id: &str,
        task_id: Option<&str>,
        now_unix: u64,
    ) -> bool {
        self.is_security_locked_for_caller(context_id, task_id, None, now_unix)
    }

    pub(super) fn latch_security_lock_for_scope(
        &mut self,
        scope: A2aContextScope,
        task_id: &str,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.context_security_locks.try_insert_no_live_eviction(
            scope,
            true,
            now_unix,
            "A2aTaskStore::context_security_locks",
        )?;
        self.task_security_locks.insert(task_id.to_string(), true);
        if let Some(task) = self.tasks.get_mut(task_id) {
            task.security_locked = true;
        }
        Ok(())
    }

    pub(super) fn allocate_ids(
        &mut self,
        preferred_context_id: Option<&str>,
    ) -> Result<(String, String), WebMcpGateError> {
        self.next_seq = self.next_seq.saturating_add(1);
        let task_id = mint_csprng_hex128("task")?;
        let ctx_id = match preferred_context_id {
            Some(c) if !c.trim().is_empty() && !c.chars().any(char::is_control) => {
                c.trim().to_string()
            }
            _ => mint_csprng_hex128("ctx")?,
        };
        Ok((task_id, ctx_id))
    }
}

pub(super) const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub(super) const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub(super) const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub(super) const A2A_ERR_TASK_NOT_FOUND: i64 = -32001;
pub(super) const A2A_ERR_ILLEGAL_STATE: i64 = -32002;

pub(super) const CONTROL_SECURITY_KEYS: &[&str] = &[
    "action",
    "toolName",
    "tool_name",
    "skillId",
    "decision",
    "reject",
    "rejectTask",
    "reject_task",
    "fail",
    "failTask",
    "fail_task",
    "requireAuth",
    "require_auth",
    "authRequired",
    "requireX402",
    "require_x402",
    "x402Required",
    "requireHitl",
    "require_hitl",
    "consequential",
    "humanPresent",
    "human_present",
    "expectedStateVersion",
    "expected_state_version",
    "stateVersion",
    "state_version",
    // RT2-11: Server-sealed x402 challenge issuance fields cannot be controlled by A2aPart::Data.
    "payeeAddress",
    "payee_address",
    "amountMinor",
    "amount_minor",
    "caip2Network",
    "caip2_network",
    "caip19AssetId",
    "caip19_asset_id",
    "checkoutHashSha256",
    "checkout_hash_sha256",
    "currency",
    "asset",
];

/// Caller-supplied `x402` challenge minting keys that are unconditionally forbidden in untrusted
/// message directives when requesting `x402` settlement (`RT2-11`).
pub(super) const CALLER_FORBIDDEN_X402_MINT_KEYS: &[&str] = &[
    "payeeAddress",
    "payee_address",
    "amountMinor",
    "amount_minor",
    "caip2Network",
    "caip2_network",
    "caip19AssetId",
    "caip19_asset_id",
];
