use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::attestation::{CheckpointedMerkleWormLog, Ed25519Identity, verify_dpop_proof};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::policy::{ProjectedWebMcpTool, SalesToolSafetyTier, WebMcpGatePolicy};
use crate::reputation::{ReputationLedger, ReputationTrustPolicy};
use crate::sales::{
    Ap2CheckoutGateInput, Ap2CheckoutSecurityContext, CartMandate, HitlApprovalTicket,
    IdempotencyLedger, IntentMandate, PaymentMandate, SalesGateOutcome, SalesGatePolicy,
    SdJwtDisclosure, X402Challenge, X402PaymentProof, X402ProtocolVersion, X402ReplayLedger,
    reject_confused_deputy_metadata, verify_ap2_checkout_gate_extended,
};
use crate::types::{BoundedLruMap, CompanyId, PrincipalId, ProvenanceRecord};
use crate::verified_kernel::{KernelA2aTaskLifecycle, KernelSafetyTier, decide_a2a_completion};

use super::*;

const MAX_A2A_CONTEXT_LOCKS: usize = 4_096;
const MAX_A2A_X402_CHALLENGES: usize = 4_096;
const MAX_A2A_DPOP_JTIS: usize = 8_192;
const A2A_STATE_TTL_SECS: u64 = 86_400;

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
    /// Verified `x402` v1/v2 Ed25519 payment proof bound to a live challenge nonce.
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
    /// endpoint URL (`htu`), enforcing bounded `jti` anti-replay in `store` and binding `self.caller`
    /// to [`VerifiedA2aAuthProof::DpopBoundJwt`] (`SOTA-09`).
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
        let caller_id = PrincipalId::parse(caller_id_str)?;
        let company_id = CompanyId::parse(company_id_str)?;
        let key_rec =
            self.sales_policy
                .resolve_bound_buyer_key(signer_kid, &company_id, &caller_id)?;
        let expected_jkt =
            crate::attestation::compute_ed25519_jwk_thumbprint_rfc7638(&key_rec.verifying_key)?;
        let verified_dpop = verify_dpop_proof(
            dpop_jws,
            http_method,
            &endpoint_url,
            access_token,
            Some(&expected_jkt),
            self.now_unix,
            300,
            &mut store.dpop_jti_cache,
        )?;
        let auth_caller = AuthenticatedCaller {
            caller_id,
            company_id,
            auth_proof: VerifiedA2aAuthProof::DpopBoundJwt {
                sub: caller_id_str.to_string(),
                aud: endpoint_url,
                jti: verified_dpop.claims.jti,
                cnf_jkt: verified_dpop.jkt,
            },
        };
        self.caller = Some(auth_caller.clone());
        Ok(auth_caller)
    }
}

fn mint_csprng_hex128(prefix: &str) -> Result<String, WebMcpGateError> {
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
/// [`handle_a2a_jsonrpc`] (`RT-01`, `RT-16`, `RT-17`, `RT-21`, `RT-35`).
#[derive(Debug, Clone)]
pub struct A2aTaskStore {
    tasks: BTreeMap<String, A2aTask>,
    task_touch_seq: BTreeMap<String, u64>,
    touch_clock: u64,
    max_tasks: usize,
    task_owners: BTreeMap<String, (CompanyId, PrincipalId)>,
    task_security_locks: BTreeMap<String, bool>,
    context_security_locks: BoundedLruMap<String, bool>,
    context_failure_taints: BoundedLruMap<String, Vec<MidChainFailureTaint>>,
    pub(super) issued_x402_challenges: BoundedLruMap<String, X402Challenge>,
    dpop_jti_cache: BoundedLruMap<String, u64>,
    next_seq: u64,
    require_bearer_or_x402_auth: bool,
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
        Self {
            tasks: BTreeMap::new(),
            task_touch_seq: BTreeMap::new(),
            touch_clock: 0,
            max_tasks: MAX_A2A_TASKS,
            task_owners: BTreeMap::new(),
            task_security_locks: BTreeMap::new(),
            context_security_locks: BoundedLruMap::new(MAX_A2A_CONTEXT_LOCKS, A2A_STATE_TTL_SECS),
            context_failure_taints: BoundedLruMap::new(MAX_A2A_CONTEXT_LOCKS, A2A_STATE_TTL_SECS),
            issued_x402_challenges: BoundedLruMap::new(MAX_A2A_X402_CHALLENGES, A2A_STATE_TTL_SECS),
            dpop_jti_cache: BoundedLruMap::new(MAX_A2A_DPOP_JTIS, A2A_STATE_TTL_SECS),
            next_seq: 0,
            require_bearer_or_x402_auth: false,
        }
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

    fn touch_task(&mut self, task_id: &str) {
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

    /// Returns `true` when `context_id` has been monotonically latched into `UCP-E-000006`
    /// `security_locked` mode (`RT-17`).
    #[must_use]
    pub fn is_context_security_locked(&self, context_id: &str, now_unix: u64) -> bool {
        let key = context_id.to_string();
        self.context_security_locks.contains_key_at(&key, now_unix)
            || self
                .tasks
                .values()
                .any(|t| t.context_id == context_id && (t.security_locked || t.ap2_mandate_active))
    }

    /// Records a validated [`MidChainFailureTaint`] against `context_id` (and optional `task_id`),
    /// forbidding autonomous HNP checkout until acknowledged by a human HITL ticket (`RT-21`).
    pub fn record_context_mid_chain_failure(
        &mut self,
        context_id: &str,
        task_id: Option<&str>,
        taint: MidChainFailureTaint,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        taint.validate()?;
        let ctx_key = context_id.to_string();
        let mut taints = self
            .context_failure_taints
            .get_at(&ctx_key, now_unix)
            .cloned()
            .unwrap_or_default();
        if !taints
            .iter()
            .any(|t| t.failure_hash_sha256 == taint.failure_hash_sha256)
        {
            taints.push(taint.clone());
        }
        self.context_failure_taints
            .insert(ctx_key, taints, now_unix);
        if let Some(tid) = task_id
            && let Some(task) = self.tasks.get_mut(tid)
        {
            task.record_mid_chain_failure(taint)?;
        }
        Ok(())
    }

    /// Collects all deduplicated unacknowledged mid-chain failure SHA-256 digests across
    /// `context_id` and `task_id` (`RT-21`).
    #[must_use]
    pub fn context_unacknowledged_failure_hashes(
        &mut self,
        context_id: &str,
        task_id: Option<&str>,
        now_unix: u64,
    ) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let ctx_key = context_id.to_string();
        if let Some(list) = self.context_failure_taints.get_at(&ctx_key, now_unix) {
            for t in list {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        if let Some(tid) = task_id
            && let Some(task) = self.tasks.get(tid)
        {
            for t in &task.mid_chain_failure_taints {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        for task in self.tasks.values().filter(|t| t.context_id == context_id) {
            for t in &task.mid_chain_failure_taints {
                if seen.insert(t.failure_hash_sha256.clone()) {
                    out.push(t.failure_hash_sha256.clone());
                }
            }
        }
        out
    }

    fn clear_acknowledged_context_failures(
        &mut self,
        context_id: &str,
        acknowledged_hashes: &[String],
        now_unix: u64,
    ) {
        if acknowledged_hashes.is_empty() {
            return;
        }
        let ack_set: BTreeSet<&str> = acknowledged_hashes.iter().map(String::as_str).collect();
        let ctx_key = context_id.to_string();
        if let Some(existing) = self
            .context_failure_taints
            .get_at(&ctx_key, now_unix)
            .cloned()
        {
            let remaining: Vec<MidChainFailureTaint> = existing
                .into_iter()
                .filter(|t| !ack_set.contains(t.failure_hash_sha256.as_str()))
                .collect();
            if remaining.is_empty() {
                self.context_failure_taints.remove(&ctx_key);
            } else {
                self.context_failure_taints
                    .insert(ctx_key, remaining, now_unix);
            }
        }
    }

    /// Returns the most recently issued `x402` challenge for `task_id`, when active.
    #[must_use]
    pub fn get_issued_x402_challenge(
        &mut self,
        task_id: &str,
        now_unix: u64,
    ) -> Option<X402Challenge> {
        let key = task_id.to_string();
        self.issued_x402_challenges.get_at(&key, now_unix).cloned()
    }

    /// Inserts a pre-constructed [`A2aTask`], enforcing bounded capacity, snapshot security-lock
    /// invariants (`RT-17`), owner pairing (`RT-16`), and rejecting duplicate IDs.
    pub fn insert_task(&mut self, task: A2aTask) -> Result<(), WebMcpGateError> {
        self.insert_task_at(task, 0)
    }

    fn insert_task_at(&mut self, task: A2aTask, now_unix: u64) -> Result<(), WebMcpGateError> {
        if self.tasks.contains_key(&task.id) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "duplicate A2A task id '{}'",
                task.id
            )));
        }
        task.validate_snapshot_invariants()?;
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
                self.task_owners.remove(&evict_id);
                self.task_security_locks.remove(&evict_id);
                self.issued_x402_challenges.remove(&evict_id);
            } else {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "A2aTaskStore".to_string(),
                    limit: self.max_tasks,
                });
            }
        }
        if let (Some(co), Some(caller)) = (&task.owner_company_id, &task.owner_caller_id) {
            self.task_owners
                .insert(task.id.clone(), (co.clone(), caller.clone()));
        }
        if task.security_locked {
            self.task_security_locks.insert(task.id.clone(), true);
            if now_unix > 0
                || !self
                    .context_security_locks
                    .contains_key_at(&task.context_id, 0)
            {
                self.context_security_locks
                    .insert(task.context_id.clone(), true, now_unix);
            }
        }
        if !task.mid_chain_failure_taints.is_empty() {
            // Preserve "Pizza Coupon Guard" taints even when `insert_task` is called without an
            // explicit `now_unix` (`now_unix == 0`).
            for t in &task.mid_chain_failure_taints {
                self.record_context_mid_chain_failure(&task.context_id, None, t.clone(), now_unix)?;
            }
        }
        let task_id = task.id.clone();
        self.tasks.insert(task_id.clone(), task);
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
        Ok(task)
    }

    /// Verifies whether `caller` is authorized to inspect or subscribe to `task_id` (`RT-36`).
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
            return true;
        }
        if caller.is_some() {
            // An authenticated tenant caller must never read, mutate, or claim unowned tasks (`RT-16`).
            return false;
        }
        !self.require_bearer_or_x402_auth
    }

    /// Returns `true` if `context_id` or `task_id` has an active monotonic security latch (`RT-17`).
    #[must_use]
    pub fn is_security_locked(
        &self,
        context_id: &str,
        task_id: Option<&str>,
        now_unix: u64,
    ) -> bool {
        let ctx_locked = self.is_context_security_locked(context_id, now_unix);
        let task_map_locked = task_id
            .and_then(|id| self.task_security_locks.get(id).copied())
            .unwrap_or(false);
        let task_field_locked = task_id
            .and_then(|id| self.tasks.get(id))
            .is_some_and(|t| t.security_locked || t.ap2_mandate_active);
        ctx_locked || task_map_locked || task_field_locked
    }

    fn latch_security_lock(&mut self, context_id: &str, task_id: &str, now_unix: u64) {
        self.context_security_locks
            .insert(context_id.to_string(), true, now_unix);
        self.task_security_locks.insert(task_id.to_string(), true);
        if let Some(task) = self.tasks.get_mut(task_id) {
            task.security_locked = true;
        }
    }

    fn allocate_ids(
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

const CONTROL_SECURITY_KEYS: &[&str] = &[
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
];

fn jsonrpc_ok(id: Value, result: &impl Serialize) -> Value {
    match serde_json::to_value(result) {
        Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": val,
        }),
        Err(e) => jsonrpc_err(id, -32603, &format!("internal serialization error: {e}")),
    }
}

fn jsonrpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

struct SeparatedMessagePayload {
    /// Control-plane metadata merged strictly from `message.metadata` + `params.metadata`
    /// (`params.metadata` wins over `message.metadata`; untrusted `A2aPart::Data` can NEVER overwrite!).
    control_meta: serde_json::Map<String, Value>,
    /// Combined view where `control_meta` unconditionally overrides `data_fields` on every control/security key.
    effective: Value,
    /// Set to `true` when `A2aPart::Data` attempts to override an explicit control-plane action/security directive.
    control_override_conflict: bool,
}

fn separate_message_directives(
    message: &A2aMessage,
    params_metadata: Option<&Value>,
) -> SeparatedMessagePayload {
    let mut control_meta = serde_json::Map::new();
    if let Some(meta) = message.metadata.as_ref().and_then(Value::as_object) {
        for (k, v) in meta {
            control_meta.insert(k.clone(), v.clone());
        }
    }
    if let Some(meta) = params_metadata.and_then(Value::as_object) {
        for (k, v) in meta {
            control_meta.insert(k.clone(), v.clone());
        }
    }

    let mut data_fields = serde_json::Map::new();
    let mut control_override_conflict = false;
    for part in &message.parts {
        if let A2aPart::Data { data, .. } = part
            && let Some(obj) = data.as_object()
        {
            for (k, v) in obj {
                if CONTROL_SECURITY_KEYS.contains(&k.as_str())
                    && let Some(ctrl_val) = control_meta.get(k)
                    && ctrl_val != v
                {
                    control_override_conflict = true;
                }
                if data_fields.contains_key(k)
                    && CONTROL_SECURITY_KEYS.contains(&k.as_str())
                    && data_fields.get(k) != Some(v)
                {
                    control_override_conflict = true;
                }
                data_fields.insert(k.clone(), v.clone());
            }
        }
    }

    // Check cross-alias action conflicts (`params.metadata.action` vs `A2aPart::Data.toolName`)
    let ctrl_val = Value::Object(control_meta.clone());
    let data_val = Value::Object(data_fields.clone());
    if let (Some(ca), Some(da)) = (
        str_field(&ctrl_val, &["toolName", "tool_name", "action", "skillId"]),
        str_field(&data_val, &["toolName", "tool_name", "action", "skillId"]),
    ) && ca != da
    {
        control_override_conflict = true;
    }

    let mut combined = data_fields;
    for (k, v) in &control_meta {
        combined.insert(k.clone(), v.clone());
    }

    SeparatedMessagePayload {
        control_meta,
        effective: Value::Object(combined),
        control_override_conflict,
    }
}

fn bool_field(obj: &Value, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
}

fn str_field<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
}

fn has_any_present_key(obj: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| !matches!(obj.get(*k), None | Some(Value::Null)))
}

pub(super) fn append_bounded_history(
    task: &mut A2aTask,
    message: A2aMessage,
) -> Result<(), WebMcpGateError> {
    message.validate()?;
    if task.history.len() >= MAX_A2A_TASK_HISTORY {
        return Err(WebMcpGateError::CapacityExceeded {
            container: "A2aTask.history".to_string(),
            limit: MAX_A2A_TASK_HISTORY,
        });
    }
    task.history.push(message);
    Ok(())
}

const fn to_kernel_lifecycle(state: TaskState) -> KernelA2aTaskLifecycle {
    match state {
        TaskState::Submitted => KernelA2aTaskLifecycle::Submitted,
        TaskState::Working | TaskState::AuthRequired => KernelA2aTaskLifecycle::Working,
        TaskState::InputRequired => KernelA2aTaskLifecycle::InputRequired,
        TaskState::Completed => KernelA2aTaskLifecycle::Completed,
        TaskState::Failed => KernelA2aTaskLifecycle::Failed,
        TaskState::Canceled => KernelA2aTaskLifecycle::Canceled,
        TaskState::Rejected => KernelA2aTaskLifecycle::Rejected,
    }
}

const fn to_kernel_safety_tier(tier: SalesToolSafetyTier) -> KernelSafetyTier {
    match tier {
        SalesToolSafetyTier::ReadOnlyDiscovery => KernelSafetyTier::ReadOnlyDiscovery,
        SalesToolSafetyTier::HumanStagedFormOrCartDraft => {
            KernelSafetyTier::HumanStagedFormOrCartDraft
        }
        SalesToolSafetyTier::ConsequentialMandateGated => {
            KernelSafetyTier::ConsequentialMandateGated
        }
    }
}

pub(super) fn issue_and_store_x402_challenge(
    store: &mut A2aTaskStore,
    task: &A2aTask,
    directives: &Value,
    endpoint_url: &str,
    now_unix: u64,
) -> Result<X402Challenge, WebMcpGateError> {
    let payee_address = str_field(directives, &["payeeAddress", "payee_address"])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            WebMcpGateError::A2aProtocolError(
                "x402 challenge requires explicit non-empty 'payeeAddress'".to_string(),
            )
        })?
        .to_string();
    let amount_minor = directives
        .get("amountMinor")
        .or_else(|| directives.get("amount_minor"))
        .and_then(Value::as_u64)
        .filter(|&amt| amt > 0)
        .ok_or_else(|| {
            WebMcpGateError::A2aProtocolError(
                "x402 challenge requires explicit positive integer 'amountMinor'".to_string(),
            )
        })?;
    let asset_symbol = str_field(directives, &["currency", "asset"])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            WebMcpGateError::A2aProtocolError(
                "x402 challenge requires explicit non-empty 'currency' or 'asset'".to_string(),
            )
        })?
        .to_string();
    let caip2_network = str_field(directives, &["caip2Network", "caip2_network"])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            WebMcpGateError::A2aProtocolError(
                "x402 challenge requires explicit non-empty 'caip2Network'".to_string(),
            )
        })?
        .to_string();
    let challenge = X402Challenge {
        version: X402ProtocolVersion::V2,
        challenge_id: mint_csprng_hex128("x402")?,
        resource_uri: endpoint_url.to_string(),
        payee_address,
        amount_minor,
        asset_symbol,
        caip2_network,
        checkout_hash_sha256: str_field(
            directives,
            &["checkoutHashSha256", "checkout_hash_sha256"],
        )
        .map(str::to_string),
        expires_at_unix: now_unix.saturating_add(900),
        nonce: mint_csprng_hex128("nonce")?,
    };
    challenge.validate(now_unix)?;
    store
        .issued_x402_challenges
        .insert(task.id.clone(), challenge.clone(), now_unix);
    Ok(challenge)
}

fn try_resolve_inline_dpop_caller(
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    directives: &Value,
) -> Result<Option<AuthenticatedCaller>, WebMcpGateError> {
    let Some(dpop_jws) = str_field(directives, &["dpopProof", "dpop_proof"]) else {
        return Ok(None);
    };
    let caller_id_str = str_field(directives, &["callerId", "caller_id"]).ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "inline DPoP authentication requires 'callerId'".to_string(),
        )
    })?;
    let company_id_str = str_field(
        directives,
        &[
            "companyId",
            "company_id",
            "callerCompanyId",
            "caller_company_id",
        ],
    )
    .ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "inline DPoP authentication requires 'companyId'".to_string(),
        )
    })?;
    let signer_kid = str_field(directives, &["callerKid", "caller_kid"]).ok_or_else(|| {
        WebMcpGateError::DpopVerificationFailed(
            "inline DPoP authentication requires 'callerKid'".to_string(),
        )
    })?;
    let endpoint_url = ctx
        .agent_card
        .effective_interfaces()
        .first()
        .map(|i| i.url.clone())
        .unwrap_or_else(|| "https://seller.example.com/a2a/v1/rpc".to_string());
    let caller_id = PrincipalId::parse(caller_id_str)?;
    let company_id = CompanyId::parse(company_id_str)?;
    let key_rec = ctx
        .sales_policy
        .resolve_bound_buyer_key(signer_kid, &company_id, &caller_id)?;
    let expected_jkt =
        crate::attestation::compute_ed25519_jwk_thumbprint_rfc7638(&key_rec.verifying_key)?;
    let access_tok = str_field(
        directives,
        &["authToken", "auth_token", "bearerToken", "bearer_token"],
    );
    let verified_dpop = verify_dpop_proof(
        dpop_jws,
        "POST",
        &endpoint_url,
        access_tok,
        Some(&expected_jkt),
        ctx.now_unix,
        300,
        &mut store.dpop_jti_cache,
    )?;
    Ok(Some(AuthenticatedCaller {
        caller_id,
        company_id,
        auth_proof: VerifiedA2aAuthProof::DpopBoundJwt {
            sub: caller_id_str.to_string(),
            aud: endpoint_url,
            jti: verified_dpop.claims.jti,
            cnf_jkt: verified_dpop.jkt,
        },
    }))
}

fn verify_inline_or_context_caller_auth(
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    task: &A2aTask,
    directives: &Value,
    needs_x402: bool,
    pre_verified_dpop: Option<Result<Option<AuthenticatedCaller>, WebMcpGateError>>,
) -> Result<Option<AuthenticatedCaller>, WebMcpGateError> {
    if needs_x402 {
        if let Some(ref existing_caller) = ctx.caller
            && matches!(
                existing_caller.auth_proof,
                VerifiedA2aAuthProof::VerifiedX402 { .. }
            )
        {
            return Ok(Some(existing_caller.clone()));
        }

        let has_v2_hdr_key =
            !matches!(directives.get("paymentSignature"), None | Some(Value::Null));
        let has_v1_hdr_key = !matches!(directives.get("xPayment"), None | Some(Value::Null));
        if has_v2_hdr_key && has_v1_hdr_key {
            return Err(WebMcpGateError::SalesMandateError(
                "conflicting x402 fields: cannot supply both 'paymentSignature' (v2) and 'xPayment' (v1) simultaneously (RT-36)"
                    .to_string(),
            ));
        }

        let raw_proof_val = directives
            .get("x402PaymentProof")
            .or_else(|| directives.get("x402_payment_proof"))
            .or_else(|| directives.get("paymentSignature"))
            .or_else(|| directives.get("xPayment"))
            .filter(|v| !v.is_null());

        let Some(proof_val) = raw_proof_val else {
            if has_any_present_key(
                directives,
                &["authToken", "auth_token", "bearerToken", "bearer_token"],
            ) {
                return Err(WebMcpGateError::SalesMandateError(
                    "unverified raw bearer/authToken string cannot satisfy x402 payment requirement"
                        .to_string(),
                ));
            }
            return Ok(None);
        };

        let required_field_version = if has_v2_hdr_key {
            Some(X402ProtocolVersion::V2)
        } else if has_v1_hdr_key {
            Some(X402ProtocolVersion::V1)
        } else {
            None
        };

        let proof: X402PaymentProof = if let Some(b64_hdr) = proof_val.as_str() {
            let hdr_name = match required_field_version {
                Some(X402ProtocolVersion::V1) => "X-PAYMENT",
                _ => "PAYMENT-SIGNATURE",
            };
            X402PaymentProof::decode_header(hdr_name, b64_hdr)?
        } else {
            let parsed: X402PaymentProof =
                serde_json::from_value(proof_val.clone()).map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid X402PaymentProof payload: {e}"
                    ))
                })?;
            if let Some(expected_ver) = required_field_version
                && parsed.version != expected_ver
            {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "x402 field/version mismatch: field requires {:?}, proof declared {:?} (RT-36)",
                    expected_ver, parsed.version
                )));
            }
            parsed
        };

        let challenge = store
            .issued_x402_challenges
            .get_at(&task.id, ctx.now_unix)
            .cloned()
            .ok_or_else(|| {
                WebMcpGateError::SalesMandateError(format!(
                    "no active server-issued X402Challenge for task '{}'",
                    task.id
                ))
            })?;

        let payer_principal = PrincipalId::parse(&proof.payer_agent_id)?;
        if let Some(ref c) = ctx.caller
            && c.caller_id != payer_principal
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof payer_agent_id does not match AuthenticatedCaller".to_string(),
            ));
        }
        let key_rec = ctx
            .sales_policy
            .resolve_buyer_key_for_agent(&proof.signer_kid, &payer_principal)?;
        if let Some(ref c) = ctx.caller
            && c.company_id != key_rec.buyer_company_id
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof signer key company_id does not match AuthenticatedCaller"
                    .to_string(),
            ));
        }
        let proof_hash = proof.verify_against_challenge_with_ledger(
            &challenge,
            &key_rec.verifying_key,
            ctx.now_unix,
            ctx.x402_replay_ledger,
        )?;
        store.issued_x402_challenges.remove(&task.id);

        return Ok(Some(AuthenticatedCaller {
            caller_id: payer_principal,
            company_id: key_rec.buyer_company_id.clone(),
            auth_proof: VerifiedA2aAuthProof::VerifiedX402 {
                challenge_id: challenge.challenge_id,
                proof_hash_sha256: proof_hash,
            },
        }));
    }

    if let Some(ref existing_caller) = ctx.caller {
        return Ok(Some(existing_caller.clone()));
    }

    match pre_verified_dpop {
        Some(res) => {
            if let Some(caller) = res? {
                return Ok(Some(caller));
            }
        }
        None => {
            if let Some(caller) = try_resolve_inline_dpop_caller(store, ctx, directives)? {
                return Ok(Some(caller));
            }
        }
    }

    if has_any_present_key(
        directives,
        &[
            "authToken",
            "auth_token",
            "bearerToken",
            "bearer_token",
            "x402PaymentProof",
            "x402_payment_proof",
            "paymentSignature",
            "xPayment",
        ],
    ) {
        return Err(WebMcpGateError::A2aProtocolError(
            "unverified bearer/auth token string rejected (RT-01: cryptographic DPoP, x402, or AuthenticatedCaller required)".to_string(),
        ));
    }

    Ok(None)
}

fn ingest_directive_mid_chain_failures(
    store: &mut A2aTaskStore,
    task: &mut A2aTask,
    directives: &Value,
    now_unix: u64,
) -> Result<(), WebMcpGateError> {
    if let Some(single_val) = directives
        .get("midChainFailureTaint")
        .or_else(|| directives.get("mid_chain_failure_taint"))
        .filter(|v| !v.is_null())
    {
        let taint: MidChainFailureTaint =
            serde_json::from_value(single_val.clone()).map_err(|e| {
                WebMcpGateError::A2aProtocolError(format!("invalid midChainFailureTaint: {e}"))
            })?;
        task.record_mid_chain_failure(taint.clone())?;
        store.record_context_mid_chain_failure(&task.context_id, None, taint, now_unix)?;
    }

    if let Some(list_val) = directives
        .get("midChainFailureTaints")
        .or_else(|| directives.get("mid_chain_failure_taints"))
        .filter(|v| !v.is_null())
    {
        let list: Vec<MidChainFailureTaint> =
            serde_json::from_value(list_val.clone()).map_err(|e| {
                WebMcpGateError::A2aProtocolError(format!("invalid midChainFailureTaints: {e}"))
            })?;
        for taint in list {
            task.record_mid_chain_failure(taint.clone())?;
            store.record_context_mid_chain_failure(&task.context_id, None, taint, now_unix)?;
        }
    }

    if let Some(raw_hashes_val) = directives
        .get("unacknowledgedFailureHashes")
        .or_else(|| directives.get("unacknowledged_failure_hashes"))
        .filter(|v| !v.is_null())
    {
        let raw_hashes: Vec<String> =
            serde_json::from_value(raw_hashes_val.clone()).map_err(|e| {
                WebMcpGateError::A2aProtocolError(format!(
                    "invalid unacknowledgedFailureHashes: {e}"
                ))
            })?;
        for h in raw_hashes {
            let taint = MidChainFailureTaint::new("mid_chain_workflow_step", h)?;
            task.record_mid_chain_failure(taint.clone())?;
            store.record_context_mid_chain_failure(&task.context_id, None, taint, now_unix)?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_working_step_with_context(
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
    negotiated: &NegotiatedExtensions,
    task: &mut A2aTask,
    separated: &SeparatedMessagePayload,
    was_resuming_input_required: bool,
    was_resuming_auth_required: bool,
    pre_verified_dpop: Option<Result<Option<AuthenticatedCaller>, WebMcpGateError>>,
) -> Result<(), WebMcpGateError> {
    if separated.control_override_conflict {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some(
                "rejected conflicting control-plane metadata vs A2aPart::Data directive (RT-01)"
                    .to_string(),
            ),
        );
    }

    let directives = &separated.effective;
    let ctrl_val = Value::Object(separated.control_meta.clone());

    // 1. Explicit policy rejection / failure signals
    if bool_field(directives, &["reject", "rejectTask", "reject_task"]) == Some(true)
        || str_field(directives, &["decision"]) == Some("reject")
    {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some("request rejected by policy or HITL reviewer".to_string()),
        );
    }
    if bool_field(directives, &["fail", "failTask", "fail_task"]) == Some(true) {
        return task.transition_to(
            TaskState::Failed,
            None,
            Some("task execution failed".to_string()),
        );
    }

    // Reject self-asserted boolean approval shortcuts immediately (`RT-01`).
    if has_any_present_key(
        directives,
        &[
            "hitlApproved",
            "hitl_approved",
            "hitlVerified",
            "authVerified",
        ],
    ) {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some(
                "self-asserted hitlApproved/authVerified boolean flags are forbidden (RT-01)"
                    .to_string(),
            ),
        );
    }

    let action_name = str_field(&ctrl_val, &["toolName", "tool_name", "action", "skillId"])
        .or_else(|| str_field(directives, &["toolName", "tool_name", "action", "skillId"]))
        .unwrap_or("sales.checkout.complete");
    let tier = classify_a2a_action_safety_tier(action_name, Some(ctx.projected_tools));

    let explicit_hitl_req = bool_field(
        directives,
        &[
            "requireHitl",
            "require_hitl",
            "consequential",
            "humanPresent",
            "human_present",
        ],
    ) == Some(true);
    let consequential = was_resuming_input_required
        || explicit_hitl_req
        || tier == SalesToolSafetyTier::ConsequentialMandateGated;

    // 2. Cryptographic Auth / x402 challenge gate (`RT-01`)
    let needs_x402 =
        bool_field(directives, &["requireX402", "require_x402", "x402Required"]) == Some(true);
    let needs_auth = store.require_bearer_or_x402_auth
        || needs_x402
        || was_resuming_auth_required
        || bool_field(directives, &["requireAuth", "require_auth", "authRequired"]) == Some(true);

    let verified_caller = match verify_inline_or_context_caller_auth(
        store,
        ctx,
        task,
        directives,
        needs_x402,
        pre_verified_dpop,
    ) {
        Ok(c) => c,
        Err(err) => {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some(format!("authentication proof verification failed: {err}")),
            );
        }
    };

    if let Some(ref c) = verified_caller {
        if let Err(owner_err) = task.bind_owner(c.company_id.clone(), c.caller_id.clone()) {
            return task.transition_to(TaskState::Rejected, None, Some(owner_err.to_string()));
        }
        store
            .task_owners
            .insert(task.id.clone(), (c.company_id.clone(), c.caller_id.clone()));
    }

    if let Err(taint_err) =
        ingest_directive_mid_chain_failures(store, task, directives, ctx.now_unix)
    {
        return task.transition_to(TaskState::Rejected, None, Some(taint_err.to_string()));
    }

    if needs_auth && verified_caller.is_none() {
        if was_resuming_auth_required {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("resumed auth-required task without verified cryptographic proof".to_string()),
            );
        }
        if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        let endpoint_url = ctx
            .agent_card
            .effective_interfaces()
            .first()
            .map(|i| i.url.clone())
            .unwrap_or_else(|| "https://seller.example.com/a2a/v1/rpc".to_string());
        let (scheme, challenge_payload) = if needs_x402 {
            let chal = issue_and_store_x402_challenge(
                store,
                task,
                directives,
                &endpoint_url,
                ctx.now_unix,
            )?;
            let serialized_chal = serde_json::to_value(&chal)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            ("x402", serialized_chal)
        } else {
            (
                "dpop",
                json!({
                    "header": "DPoP",
                    "typ": "dpop+jwt",
                    "alg": "EdDSA",
                    "htu": endpoint_url,
                    "htm": "POST",
                }),
            )
        };
        let art_id = format!("{}-auth-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_auth_challenge_artifact(
            &art_id,
            scheme,
            challenge_payload,
            "Verified cryptographic DPoP or x402 payment signature required before proceeding",
        );
        task.push_artifact(challenge_art)?;
        return task.transition_to(
            TaskState::AuthRequired,
            None,
            Some(format!("paused awaiting verified '{scheme}' proof")),
        );
    }

    // 3. Consequential AP2 Mandate + HITL Approval Gate (`RT-01`, `RT-02`, `RT-17`)
    let prior_locked = store.is_security_locked(&task.context_id, Some(&task.id), ctx.now_unix)
        || task.security_locked
        || task.ap2_mandate_active;
    let effective_security_locked = prior_locked || negotiated.security_locked;
    if effective_security_locked {
        task.latch_security_lock(negotiated.ap2_mandate_active || task.ap2_mandate_active);
        store.latch_security_lock(&task.context_id, &task.id, ctx.now_unix);
    }

    if consequential {
        let raw_intent = directives
            .get("intentMandate")
            .or_else(|| directives.get("intent_mandate"));
        let raw_cart = directives
            .get("cartMandate")
            .or_else(|| directives.get("cart_mandate"));
        let raw_payment = directives
            .get("paymentMandate")
            .or_else(|| directives.get("payment_mandate"));
        let raw_ticket = directives
            .get("hitlApprovalTicket")
            .or_else(|| directives.get("hitl_approval_ticket"))
            .filter(|v| !v.is_null());

        if raw_intent.is_none() && raw_cart.is_none() && raw_payment.is_none() {
            if raw_ticket.is_some() || was_resuming_input_required {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some("consequential A2A resume requires signed IntentMandate, CartMandate, and PaymentMandate (RT-01)".to_string()),
                );
            }
            let state_version = directives
                .get("stateVersion")
                .or_else(|| directives.get("state_version"))
                .and_then(Value::as_u64)
                .unwrap_or(1);
            let merchant_origin = str_field(directives, &["merchantOrigin", "merchant_origin"])
                .unwrap_or("https://seller.example.com");
            let computed_hash = jcs_sha256_hex(directives)?;
            let checkout_hash =
                str_field(directives, &["checkoutHashSha256", "checkout_hash_sha256"])
                    .unwrap_or(&computed_hash);
            let art_id = format!("{}-hitl-{}", task.id, task.artifacts.len() + 1);
            let challenge_art = build_hitl_challenge_artifact(
                &art_id,
                checkout_hash,
                state_version,
                merchant_origin,
                action_name,
                "Signed AP2 Intent/Cart/Payment mandates and Trusted-Surface HitlApprovalTicket required",
            );
            if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "A2aTask.pause_cycles".to_string(),
                    limit: MAX_A2A_PAUSE_CYCLES,
                });
            }
            task.latch_security_lock(true);
            store.latch_security_lock(&task.context_id, &task.id, ctx.now_unix);
            task.push_artifact(challenge_art)?;
            return task.transition_to(
                TaskState::InputRequired,
                None,
                Some("paused awaiting signed AP2 mandates and HITL approval ticket".to_string()),
            );
        }

        let (Some(i_val), Some(c_val), Some(p_val)) = (raw_intent, raw_cart, raw_payment) else {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("incomplete AP2 mandate triplet: IntentMandate, CartMandate, and PaymentMandate are all required".to_string()),
            );
        };

        let intent: IntentMandate = match serde_json::from_value(i_val.clone()) {
            Ok(v) => v,
            Err(e) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("invalid IntentMandate: {e}")),
                );
            }
        };
        let cart: CartMandate = match serde_json::from_value(c_val.clone()) {
            Ok(v) => v,
            Err(e) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("invalid CartMandate: {e}")),
                );
            }
        };
        let payment: PaymentMandate = match serde_json::from_value(p_val.clone()) {
            Ok(v) => v,
            Err(e) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("invalid PaymentMandate: {e}")),
                );
            }
        };
        let parsed_ticket: Option<HitlApprovalTicket> = match raw_ticket {
            Some(t_val) => match serde_json::from_value(t_val.clone()) {
                Ok(t) => Some(t),
                Err(e) => {
                    return task.transition_to(
                        TaskState::Rejected,
                        None,
                        Some(format!("invalid HitlApprovalTicket: {e}")),
                    );
                }
            },
            None => None,
        };

        let Some(ref caller) = verified_caller else {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some(
                    "consequential AP2 checkout completion requires an AuthenticatedCaller (RT-01)"
                        .to_string(),
                ),
            );
        };

        let expected_state_version = directives
            .get("expectedStateVersion")
            .or_else(|| directives.get("expected_state_version"))
            .or_else(|| directives.get("stateVersion"))
            .or_else(|| directives.get("state_version"))
            .and_then(Value::as_u64)
            .unwrap_or(cart.state_version);
        let extra_args = directives
            .get("extraArguments")
            .or_else(|| directives.get("extra_arguments"));
        let prev_worm = ctx.worm_log.head_worm_chain_hash();

        let required_quote_provenance: Option<ProvenanceRecord> = match directives
            .get("requiredQuoteProvenance")
            .or_else(|| directives.get("required_quote_provenance"))
            .or_else(|| directives.get("provenanceQuote"))
            .or_else(|| directives.get("provenance_quote"))
            .filter(|v| !v.is_null())
        {
            Some(pv) => match serde_json::from_value(pv.clone()) {
                Ok(p) => Some(p),
                Err(e) => {
                    return task.transition_to(
                        TaskState::Rejected,
                        None,
                        Some(format!("invalid requiredQuoteProvenance: {e}")),
                    );
                }
            },
            None => None,
        };

        let sd_disclosures: Vec<SdJwtDisclosure> = match directives
            .get("sdDisclosures")
            .or_else(|| directives.get("sd_disclosures"))
            .filter(|v| !v.is_null())
        {
            Some(sv) => match serde_json::from_value(sv.clone()) {
                Ok(d) => d,
                Err(e) => {
                    return task.transition_to(
                        TaskState::Rejected,
                        None,
                        Some(format!("invalid sdDisclosures: {e}")),
                    );
                }
            },
            None => Vec::new(),
        };

        let mut active_failure_hashes =
            store.context_unacknowledged_failure_hashes(&task.context_id, None, ctx.now_unix);
        for th in task.unacknowledged_failure_hashes() {
            if !active_failure_hashes.contains(&th) {
                active_failure_hashes.push(th);
            }
        }

        let sec_ctx = Ap2CheckoutSecurityContext {
            unacknowledged_failure_hashes: &active_failure_hashes,
            required_quote_provenance: required_quote_provenance.as_ref(),
            sd_disclosures: &sd_disclosures,
            reputation_ledger: Some(ctx.reputation_ledger),
            reputation_policy: Some(ctx.reputation_policy),
            prior_ucp_security_locked: Some(prior_locked),
            request_enables_security_extension: Some(negotiated.security_locked),
        };

        let gate_res = verify_ap2_checkout_gate_extended(
            &Ap2CheckoutGateInput {
                caller_id: caller.caller_id.as_str(),
                caller_company_id: caller.company_id.as_str(),
                tool_name: action_name,
                expected_state_version,
                ucp_security_locked: effective_security_locked,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: parsed_ticket.as_ref(),
                extra_arguments: extra_args,
                now_unix: ctx.now_unix,
                previous_receipt_hash: prev_worm,
            },
            &sec_ctx,
            ctx.webmcp_policy,
            ctx.sales_policy,
            ctx.idempotency_ledger,
            Some(ctx.worm_log),
            ctx.gate_signer,
        );

        match gate_res {
            Ok((
                SalesGateOutcome::PauseForHitl {
                    challenge_artifact, ..
                },
                _,
            )) => {
                if was_resuming_input_required {
                    return task.transition_to(
                        TaskState::Rejected,
                        None,
                        Some(
                            "resumed input-required task still missing valid HitlApprovalTicket"
                                .to_string(),
                        ),
                    );
                }
                if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: "A2aTask.pause_cycles".to_string(),
                        limit: MAX_A2A_PAUSE_CYCLES,
                    });
                }
                task.latch_security_lock(true);
                store.latch_security_lock(&task.context_id, &task.id, ctx.now_unix);
                task.push_artifact(challenge_artifact)?;
                return task.transition_to(
                    TaskState::InputRequired,
                    None,
                    Some("paused awaiting Trusted-Surface HitlApprovalTicket".to_string()),
                );
            }
            Ok((SalesGateOutcome::Authorized { settlement_receipt }, Some(ap2_witness))) => {
                let has_x402 =
                    matches!(caller.auth_proof, VerifiedA2aAuthProof::VerifiedX402 { .. });
                let completion_witness = match decide_a2a_completion(
                    task.id.clone(),
                    to_kernel_lifecycle(task.status.state),
                    prior_locked,
                    negotiated.security_locked,
                    needs_auth,
                    true,
                    KernelSafetyTier::ConsequentialMandateGated,
                    Some(&ap2_witness),
                    has_x402,
                ) {
                    Ok(w) => w,
                    Err(kerr) => {
                        return task.transition_to(
                            TaskState::Rejected,
                            None,
                            Some(format!("verified kernel rejected A2A completion: {kerr:?}")),
                        );
                    }
                };

                if !active_failure_hashes.is_empty() {
                    store.clear_acknowledged_context_failures(
                        &task.context_id,
                        &active_failure_hashes,
                        ctx.now_unix,
                    );
                    let ack_set: BTreeSet<&str> =
                        active_failure_hashes.iter().map(String::as_str).collect();
                    task.mid_chain_failure_taints
                        .retain(|t| !ack_set.contains(t.failure_hash_sha256.as_str()));
                }
                task.latch_security_lock(true);
                store.latch_security_lock(&task.context_id, &task.id, ctx.now_unix);

                let art_id = format!("{}-result-{}", task.id, task.artifacts.len() + 1);
                let hitl_verified = settlement_receipt.hitl_ticket_hash_sha256.is_some();
                task.push_artifact(A2aArtifact {
                    artifact_id: art_id,
                    name: Some("a2a.task_result".to_string()),
                    description: Some(
                        "Completed cryptographically verified AP2/A2A sales task".to_string(),
                    ),
                    parts: vec![A2aPart::Data {
                        data: json!({
                            "status": "completed",
                            "action": action_name,
                            "hitlVerified": hitl_verified,
                            "authVerified": true,
                            "ap2Verified": true,
                            "verifiedTaskId": completion_witness.task_id(),
                            "settlementReceipt": settlement_receipt,
                        }),
                        mime_type: Some("application/json".to_string()),
                    }],
                    metadata: None,
                    extensions: negotiated.active_extensions.clone(),
                })?;
                return task.transition_to(
                    TaskState::Completed,
                    None,
                    Some("AP2 mandates verified and settlement receipt sealed".to_string()),
                );
            }
            Ok((SalesGateOutcome::Authorized { .. }, None)) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some("missing AdmittedAp2Settlement kernel witness".to_string()),
                );
            }
            Err(gate_err) => {
                return task.transition_to(
                    TaskState::Rejected,
                    None,
                    Some(format!("AP2 checkout gate rejected request: {gate_err}")),
                );
            }
        }
    }

    // 4. Non-consequential discovery / quote-draft completion verified through kernel witness
    let has_auth = verified_caller.is_some();
    let has_x402 = verified_caller
        .as_ref()
        .is_some_and(|c| matches!(c.auth_proof, VerifiedA2aAuthProof::VerifiedX402 { .. }));
    let completion_witness = match decide_a2a_completion(
        task.id.clone(),
        to_kernel_lifecycle(task.status.state),
        prior_locked,
        negotiated.security_locked,
        needs_auth,
        has_auth,
        to_kernel_safety_tier(tier),
        None,
        has_x402,
    ) {
        Ok(w) => w,
        Err(kerr) => {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some(format!("verified kernel rejected A2A completion: {kerr:?}")),
            );
        }
    };

    let art_id = format!("{}-result-{}", task.id, task.artifacts.len() + 1);
    task.push_artifact(A2aArtifact {
        artifact_id: art_id,
        name: Some("a2a.task_result".to_string()),
        description: Some("Completed non-consequential A2A sales task execution".to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "status": "completed",
                "action": action_name,
                "hitlVerified": false,
                "authVerified": has_auth,
                "verifiedTaskId": completion_witness.task_id(),
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: negotiated.active_extensions.clone(),
    })?;
    task.transition_to(
        TaskState::Completed,
        None,
        Some("non-consequential task completed cleanly".to_string()),
    )
}

/// Fail-closed evaluation step for legacy context-free [`handle_a2a_jsonrpc`] (`RT-01`):
/// - Never accepts self-asserted `hitlApproved`, unverified `hitlApprovalTicket`, or unverified
///   `authToken` strings.
/// - Pauses initial unverified auth/consequential requests in [`TaskState::AuthRequired`] /
///   [`TaskState::InputRequired`], and transitions any unverified resume or forged approval attempt
///   strictly to [`TaskState::Rejected`].
fn apply_working_step_without_context(
    task: &mut A2aTask,
    separated: &SeparatedMessagePayload,
    store_requires_auth: bool,
    was_resuming_input_required: bool,
    was_resuming_auth_required: bool,
) -> Result<(), WebMcpGateError> {
    if separated.control_override_conflict {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some(
                "rejected conflicting control-plane metadata vs A2aPart::Data directive (RT-01)"
                    .to_string(),
            ),
        );
    }
    let directives = &separated.effective;
    let ctrl_val = Value::Object(separated.control_meta.clone());

    if bool_field(directives, &["reject", "rejectTask", "reject_task"]) == Some(true)
        || str_field(directives, &["decision"]) == Some("reject")
    {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some("request rejected by policy or HITL reviewer".to_string()),
        );
    }

    if bool_field(directives, &["fail", "failTask", "fail_task"]) == Some(true) {
        return task.transition_to(
            TaskState::Failed,
            None,
            Some("task execution failed".to_string()),
        );
    }

    if has_any_present_key(
        directives,
        &[
            "hitlApproved",
            "hitl_approved",
            "hitlVerified",
            "authVerified",
        ],
    ) {
        return task.transition_to(
            TaskState::Rejected,
            None,
            Some(
                "self-asserted hitlApproved/authVerified flags rejected fail-closed (RT-01)"
                    .to_string(),
            ),
        );
    }

    let needs_x402 =
        bool_field(directives, &["requireX402", "require_x402", "x402Required"]) == Some(true);
    let needs_auth = store_requires_auth
        || needs_x402
        || was_resuming_auth_required
        || bool_field(directives, &["requireAuth", "require_auth", "authRequired"]) == Some(true);
    let submitted_any_auth_field = has_any_present_key(
        directives,
        &[
            "authToken",
            "auth_token",
            "bearerToken",
            "bearer_token",
            "dpopProof",
            "dpop_proof",
            "x402PaymentProof",
            "x402_payment_proof",
            "paymentSignature",
            "xPayment",
        ],
    );

    if needs_auth {
        if submitted_any_auth_field || was_resuming_auth_required {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("cryptographic A2aExecutionContext required to verify auth or x402 proof (RT-01)".to_string()),
            );
        }
        let scheme = if needs_x402 { "x402" } else { "dpop" };
        let challenge_payload = if needs_x402 {
            let caip2_network = str_field(directives, &["caip2Network", "caip2_network"])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::A2aProtocolError(
                        "x402 challenge requires explicit non-empty 'caip2Network'".to_string(),
                    )
                })?;
            let asset = str_field(directives, &["currency", "asset"])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::A2aProtocolError(
                        "x402 challenge requires explicit non-empty 'currency' or 'asset'"
                            .to_string(),
                    )
                })?;
            let amount_minor = directives
                .get("amountMinor")
                .or_else(|| directives.get("amount_minor"))
                .and_then(Value::as_u64)
                .filter(|&amt| amt > 0)
                .ok_or_else(|| {
                    WebMcpGateError::A2aProtocolError(
                        "x402 challenge requires explicit positive integer 'amountMinor'"
                            .to_string(),
                    )
                })?;
            json!({
                "header": "PAYMENT-REQUIRED",
                "caip2Network": caip2_network,
                "asset": asset,
                "amountMinor": amount_minor,
            })
        } else {
            json!({
                "header": "DPoP",
                "typ": "dpop+jwt",
                "alg": "EdDSA",
            })
        };
        if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        let art_id = format!("{}-auth-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_auth_challenge_artifact(
            &art_id,
            scheme,
            challenge_payload,
            "Authentication or x402 payment signature required before proceeding",
        );
        task.push_artifact(challenge_art)?;
        return task.transition_to(
            TaskState::AuthRequired,
            None,
            Some(format!("paused awaiting '{scheme}' authentication proof")),
        );
    }

    let action_name = str_field(&ctrl_val, &["toolName", "tool_name", "action", "skillId"])
        .or_else(|| str_field(directives, &["toolName", "tool_name", "action", "skillId"]))
        .unwrap_or("sales.checkout.complete");
    let tier = classify_a2a_action_safety_tier(action_name, None);
    let explicit_hitl_req = bool_field(
        directives,
        &[
            "requireHitl",
            "require_hitl",
            "consequential",
            "humanPresent",
            "human_present",
        ],
    ) == Some(true);
    let consequential = was_resuming_input_required
        || explicit_hitl_req
        || tier == SalesToolSafetyTier::ConsequentialMandateGated;

    let submitted_any_mandate_or_ticket = has_any_present_key(
        directives,
        &[
            "intentMandate",
            "intent_mandate",
            "cartMandate",
            "cart_mandate",
            "paymentMandate",
            "payment_mandate",
            "hitlApprovalTicket",
            "hitl_approval_ticket",
        ],
    );

    if consequential {
        if submitted_any_mandate_or_ticket || was_resuming_input_required {
            return task.transition_to(
                TaskState::Rejected,
                None,
                Some("cryptographic A2aExecutionContext required to verify AP2 mandates and HITL ticket (RT-01)".to_string()),
            );
        }
        let state_version = directives
            .get("stateVersion")
            .or_else(|| directives.get("state_version"))
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let merchant_origin = str_field(directives, &["merchantOrigin", "merchant_origin"])
            .unwrap_or("https://seller.example.com");
        let computed_hash = jcs_sha256_hex(directives)?;
        let checkout_hash = str_field(directives, &["checkoutHashSha256", "checkout_hash_sha256"])
            .unwrap_or(&computed_hash);

        if task.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        let art_id = format!("{}-hitl-{}", task.id, task.artifacts.len() + 1);
        let challenge_art = build_hitl_challenge_artifact(
            &art_id,
            checkout_hash,
            state_version,
            merchant_origin,
            action_name,
            "Explicit HITL approval ticket and AP2 PaymentMandate required for consequential sales action",
        );
        task.latch_security_lock(true);
        task.push_artifact(challenge_art)?;
        return task.transition_to(
            TaskState::InputRequired,
            None,
            Some("paused awaiting HITL approval ticket".to_string()),
        );
    }

    let art_id = format!("{}-result-{}", task.id, task.artifacts.len() + 1);
    task.push_artifact(A2aArtifact {
        artifact_id: art_id,
        name: Some("a2a.task_result".to_string()),
        description: Some("Completed non-consequential A2A discovery task".to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "status": "completed",
                "action": action_name,
                "hitlVerified": false,
                "authVerified": false,
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions: Vec::new(),
    })?;
    task.transition_to(
        TaskState::Completed,
        None,
        Some("non-consequential task completed cleanly".to_string()),
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct A2aTaskView<'a> {
    id: &'a str,
    context_id: &'a str,
    status: &'a TaskStatus,
    #[serde(skip_serializing_if = "<[A2aArtifact]>::is_empty")]
    artifacts: &'a [A2aArtifact],
    #[serde(skip_serializing_if = "<[A2aMessage]>::is_empty")]
    history: &'a [A2aMessage],
    #[serde(skip_serializing_if = "<[TaskStateTransition]>::is_empty")]
    state_transitions: &'a [TaskStateTransition],
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: &'a Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_company_id: &'a Option<CompanyId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_caller_id: &'a Option<PrincipalId>,
    security_locked: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    ap2_mandate_active: bool,
    #[serde(skip_serializing_if = "<[MidChainFailureTaint]>::is_empty")]
    mid_chain_failure_taints: &'a [MidChainFailureTaint],
}

fn serialize_task_view_jsonrpc(id: Value, found: &A2aTask, params: &Value) -> Value {
    let history_slice: &[A2aMessage] = if let Some(history_len_u64) = params
        .get("historyLength")
        .or_else(|| params.get("history_length"))
        .and_then(Value::as_u64)
    {
        let keep = usize::try_from(history_len_u64).unwrap_or(found.history.len());
        if keep < found.history.len() {
            &found.history[found.history.len() - keep..]
        } else {
            &found.history
        }
    } else {
        &found.history
    };
    let view = A2aTaskView {
        id: &found.id,
        context_id: &found.context_id,
        status: &found.status,
        artifacts: &found.artifacts,
        history: history_slice,
        state_transitions: &found.state_transitions,
        metadata: &found.metadata,
        owner_company_id: &found.owner_company_id,
        owner_caller_id: &found.owner_caller_id,
        security_locked: found.security_locked,
        ap2_mandate_active: found.ap2_mandate_active,
        mid_chain_failure_taints: &found.mid_chain_failure_taints,
    };
    jsonrpc_ok(id, &view)
}

/// Parses and validates a raw JSON string strictly via RFC 7493 [`crate::jcs::parse_strict_ijson`]
/// (`depth <= 32`, zero duplicate keys, zero NUL keys, `±(2^53 - 1)` safe integers, `SOTA-05`)
/// before dispatching to [`handle_a2a_jsonrpc_with_context`].
pub fn handle_a2a_jsonrpc_str_with_context(
    raw_json: &str,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
) -> Value {
    let req = match crate::jcs::parse_strict_ijson(raw_json, crate::jcs::MAX_JCS_DEPTH) {
        Ok(v) => v,
        Err(e) => {
            return jsonrpc_err(
                Value::Null,
                -32700,
                &format!("RFC 7493 strict I-JSON parse error: {e}"),
            );
        }
    };
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    handle_a2a_jsonrpc_with_context(&req, store, ctx)
}

/// Parses and validates a raw JSON string strictly via RFC 7493 [`crate::jcs::parse_strict_ijson`]
/// (`depth <= 32`, zero duplicate keys, zero NUL keys, `±(2^53 - 1)` safe integers, `SOTA-05`)
/// before dispatching to [`handle_a2a_jsonrpc`].
pub fn handle_a2a_jsonrpc_str(raw_json: &str, store: &mut A2aTaskStore) -> Value {
    let req = match crate::jcs::parse_strict_ijson(raw_json, crate::jcs::MAX_JCS_DEPTH) {
        Ok(v) => v,
        Err(e) => {
            return jsonrpc_err(
                Value::Null,
                -32700,
                &format!("RFC 7493 strict I-JSON parse error: {e}"),
            );
        }
    };
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    handle_a2a_jsonrpc(&req, store)
}

/// Processes a Google A2A v1.0 JSON-RPC 2.0 request against `store` with full cryptographic
/// [`A2aExecutionContext`] verification (`RT-01`, `RT-02`, `RT-16`, `RT-17`, `RT-35`..`RT-38`, `SOTA-05`).
pub fn handle_a2a_jsonrpc_with_context(
    req: &Value,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
) -> Value {
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if let Err(e) = crate::jcs::validate_strict_ijson_value(req, crate::jcs::MAX_JCS_DEPTH) {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            &format!("RFC 7493 I-JSON ingress violation: {e}"),
        );
    }
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid JSON-RPC version: expected '2.0'",
        );
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, "Missing string 'method'");
    };
    let params = req.get("params").unwrap_or(&Value::Null);

    let negotiated = match negotiate_a2a_extensions(ctx.agent_card, ctx.raw_extension_header) {
        Ok(neg) => neg,
        Err(e) => return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, &e.to_string()),
    };

    match method {
        "message/send" | "SendMessage" => {
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some(msg_val) = params.get("message") else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "message/send requires 'params.message'",
                );
            };
            let mut message: A2aMessage = match serde_json::from_value(msg_val.clone()) {
                Ok(m) => m,
                Err(e) => {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("invalid A2aMessage payload: {e}"),
                    );
                }
            };

            let target_task_id = message
                .task_id
                .clone()
                .or_else(|| {
                    params
                        .get("taskId")
                        .or_else(|| params.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .filter(|s| !s.trim().is_empty());

            let separated = separate_message_directives(&message, params.get("metadata"));

            if let Some(existing_id) = target_task_id {
                let needs_x402_resume = bool_field(
                    &separated.effective,
                    &["requireX402", "require_x402", "x402Required"],
                ) == Some(true);
                let pre_dpop = if ctx.caller.is_none() && !needs_x402_resume {
                    Some(try_resolve_inline_dpop_caller(
                        store,
                        ctx,
                        &separated.effective,
                    ))
                } else {
                    None
                };
                let inline_caller_opt = match &pre_dpop {
                    Some(Ok(Some(c))) => Some(c),
                    _ => None,
                };
                let effective_caller = ctx.caller.as_ref().or(inline_caller_opt);

                if !store.verify_task_access(&existing_id, effective_caller, true) {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                }
                let Some(expected_ctx_id) =
                    store.get_task(&existing_id).map(|t| t.context_id.clone())
                else {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                };

                let previously_locked =
                    store.is_security_locked(&expected_ctx_id, Some(&existing_id), ctx.now_unix);
                if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }

                let supplied_ctx = message
                    .context_id
                    .as_deref()
                    .or_else(|| params.get("contextId").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if supplied_ctx != Some(expected_ctx_id.as_str()) {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!(
                            "non-empty matching contextId required when resuming task '{existing_id}'"
                        ),
                    );
                }

                let (was_input_required, was_auth_required, task_id_cl, task_ctx_cl) = {
                    let Some(task) = store.get_task_mut(&existing_id) else {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{existing_id}' not found"),
                        );
                    };
                    if task.status.state.is_terminal() {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_ILLEGAL_STATE,
                            &format!(
                                "A2A task '{}' is in immutable terminal state '{}'",
                                task.id,
                                task.status.state.as_kebab_str()
                            ),
                        );
                    }
                    let was_ir = task.status.state == TaskState::InputRequired;
                    let was_ar = task.status.state == TaskState::AuthRequired;
                    message.task_id = Some(task.id.clone());
                    message.context_id = Some(task.context_id.clone());
                    if let Err(e) = append_bounded_history(task, message) {
                        let msg = e.to_string();
                        task.force_reject_terminal(msg.clone());
                        return jsonrpc_err(id, e.jsonrpc_error_code(), &msg);
                    }
                    if task.status.state != TaskState::Working
                        && let Err(e) = task.transition_to(
                            TaskState::Working,
                            None,
                            Some("resumed task via message/send".to_string()),
                        )
                    {
                        let msg = e.to_string();
                        task.force_reject_terminal(msg.clone());
                        return jsonrpc_err(id, e.jsonrpc_error_code(), &msg);
                    }
                    (was_ir, was_ar, task.id.clone(), task.context_id.clone())
                };

                let mut task_owned = match store.tasks.remove(&task_id_cl) {
                    Some(t) => t,
                    None => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{existing_id}' not found"),
                        );
                    }
                };
                if negotiated.security_locked || previously_locked {
                    task_owned.latch_security_lock(
                        negotiated.ap2_mandate_active || task_owned.ap2_mandate_active,
                    );
                    store.latch_security_lock(&task_ctx_cl, &task_id_cl, ctx.now_unix);
                }
                let step_res = apply_working_step_with_context(
                    store,
                    ctx,
                    &negotiated,
                    &mut task_owned,
                    &separated,
                    was_input_required,
                    was_auth_required,
                    pre_dpop,
                );
                if let Err(ref e) = step_res {
                    task_owned.force_reject_terminal(e.to_string());
                }
                let snapshot = task_owned.clone();
                store.tasks.insert(task_id_cl.clone(), task_owned);
                store.touch_task(&task_id_cl);
                if let Err(e) = step_res {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            } else {
                let (task_id, context_id) = match store.allocate_ids(message.context_id.as_deref())
                {
                    Ok(ids) => ids,
                    Err(e) => return jsonrpc_err(id, -32603, &e.to_string()),
                };
                let previously_locked = store.is_security_locked(&context_id, None, ctx.now_unix);
                if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }

                message.task_id = Some(task_id.clone());
                message.context_id = Some(context_id.clone());

                let mut task = if let Some(ref caller) = ctx.caller {
                    A2aTask::new_submitted_for_owner(
                        task_id,
                        context_id,
                        caller.company_id.clone(),
                        caller.caller_id.clone(),
                    )
                } else {
                    A2aTask::new_submitted(task_id, context_id)
                };
                if negotiated.security_locked || previously_locked {
                    task.latch_security_lock(negotiated.ap2_mandate_active);
                }
                if let Err(e) = append_bounded_history(&mut task, message) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                if let Err(e) = task.transition_to(
                    TaskState::Working,
                    None,
                    Some("started task via message/send".to_string()),
                ) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                if let Err(e) = apply_working_step_with_context(
                    store,
                    ctx,
                    &negotiated,
                    &mut task,
                    &separated,
                    false,
                    false,
                    None,
                ) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                let snapshot = task.clone();
                if let Err(e) = store.insert_task_at(task, ctx.now_unix) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            }
        }
        "tasks/get" | "GetTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/get requires string 'params.id' (or 'params.taskId')",
                );
            };
            let inline_caller = if ctx.caller.is_none() {
                match params
                    .get("metadata")
                    .map(|m| try_resolve_inline_dpop_caller(store, ctx, m))
                {
                    Some(Ok(c)) => c,
                    Some(Err(_)) => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{task_id}' not found"),
                        );
                    }
                    None => None,
                }
            } else {
                None
            };
            let effective_caller = ctx.caller.as_ref().or(inline_caller.as_ref());
            if !store.verify_task_access(task_id, effective_caller, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some(found_ctx_id) = store.get_task(task_id).map(|t| t.context_id.clone()) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            let previously_locked =
                store.is_security_locked(&found_ctx_id, Some(task_id), ctx.now_unix);
            if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
            }
            if negotiated.security_locked {
                store.latch_security_lock(&found_ctx_id, task_id, ctx.now_unix);
            }
            store.touch_task(task_id);
            let Some(found) = store.get_task(task_id) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            serialize_task_view_jsonrpc(id, found, params)
        }
        "tasks/cancel" | "CancelTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/cancel requires string 'params.id' (or 'params.taskId')",
                );
            };
            let inline_caller = if ctx.caller.is_none() {
                match params
                    .get("metadata")
                    .map(|m| try_resolve_inline_dpop_caller(store, ctx, m))
                {
                    Some(Ok(c)) => c,
                    Some(Err(_)) => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{task_id}' not found"),
                        );
                    }
                    None => None,
                }
            } else {
                None
            };
            let effective_caller = ctx.caller.as_ref().or(inline_caller.as_ref());
            if !store.verify_task_access(task_id, effective_caller, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some(found_ctx_id) = store.get_task(task_id).map(|t| t.context_id.clone()) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            let previously_locked =
                store.is_security_locked(&found_ctx_id, Some(task_id), ctx.now_unix);
            if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
            }
            if negotiated.security_locked {
                store.latch_security_lock(&found_ctx_id, task_id, ctx.now_unix);
            }
            match store.cancel_task(task_id) {
                Ok(canceled) => {
                    let snapshot = canceled.clone();
                    jsonrpc_ok(id, &snapshot)
                }
                Err(e) => jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string()),
            }
        }
        other => jsonrpc_err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Unsupported Google A2A JSON-RPC method '{other}'"),
        ),
    }
}

/// Legacy context-free JSON-RPC 2.0 handler (`message/send` / `SendMessage`,
/// `tasks/get` / `GetTask`, `tasks/cancel` / `CancelTask`).
///
/// **Fail-Closed Contract (`RT-01`):** Without [`A2aExecutionContext`], any consequential or
/// auth-gated task pauses at [`TaskState::InputRequired`] / [`TaskState::AuthRequired`] on initial
/// submission and transitions strictly to [`TaskState::Rejected`] if resumed or presented with
/// unverified mandates, tickets, or tokens. Use [`handle_a2a_jsonrpc_with_context`] for verified
/// AP2/HITL/DPoP/x402 settlement.
pub fn handle_a2a_jsonrpc(req: &Value, store: &mut A2aTaskStore) -> Value {
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if let Err(e) = crate::jcs::validate_strict_ijson_value(req, crate::jcs::MAX_JCS_DEPTH) {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            &format!("RFC 7493 I-JSON ingress violation: {e}"),
        );
    }
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid JSON-RPC version: expected '2.0'",
        );
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, "Missing string 'method'");
    };
    let params = req.get("params").unwrap_or(&Value::Null);

    match method {
        "message/send" | "SendMessage" => {
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some(msg_val) = params.get("message") else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "message/send requires 'params.message'",
                );
            };
            let mut message: A2aMessage = match serde_json::from_value(msg_val.clone()) {
                Ok(m) => m,
                Err(e) => {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("invalid A2aMessage payload: {e}"),
                    );
                }
            };

            let target_task_id = message
                .task_id
                .clone()
                .or_else(|| {
                    params
                        .get("taskId")
                        .or_else(|| params.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .filter(|s| !s.trim().is_empty());

            let separated = separate_message_directives(&message, params.get("metadata"));
            let store_requires_auth = store.require_bearer_or_x402_auth;

            if let Some(existing_id) = target_task_id {
                if !store.verify_task_access(&existing_id, None, true) {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                }
                let Some(task) = store.get_task_mut(&existing_id) else {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                };
                if task.status.state.is_terminal() {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_ILLEGAL_STATE,
                        &format!(
                            "A2A task '{}' is in immutable terminal state '{}'",
                            task.id,
                            task.status.state.as_kebab_str()
                        ),
                    );
                }
                let supplied_ctx = message
                    .context_id
                    .as_deref()
                    .or_else(|| params.get("contextId").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if supplied_ctx != Some(task.context_id.as_str()) {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!(
                            "non-empty matching contextId required when resuming task '{}'",
                            task.id
                        ),
                    );
                }

                let was_input_required = task.status.state == TaskState::InputRequired;
                let was_auth_required = task.status.state == TaskState::AuthRequired;
                message.task_id = Some(task.id.clone());
                message.context_id = Some(task.context_id.clone());
                if let Err(e) = append_bounded_history(task, message) {
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
                }

                if task.status.state != TaskState::Working
                    && let Err(e) = task.transition_to(
                        TaskState::Working,
                        None,
                        Some("resumed task via message/send".to_string()),
                    )
                {
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
                }

                if let Err(e) = apply_working_step_without_context(
                    task,
                    &separated,
                    store_requires_auth,
                    was_input_required,
                    was_auth_required,
                ) {
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
                }
                let snapshot = task.clone();
                jsonrpc_ok(id, &snapshot)
            } else {
                let (task_id, context_id) = match store.allocate_ids(message.context_id.as_deref())
                {
                    Ok(ids) => ids,
                    Err(e) => return jsonrpc_err(id, -32603, &e.to_string()),
                };
                message.task_id = Some(task_id.clone());
                message.context_id = Some(context_id.clone());

                let mut task = A2aTask::new_submitted(task_id, context_id);
                if let Err(e) = append_bounded_history(&mut task, message) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = task.transition_to(
                    TaskState::Working,
                    None,
                    Some("started task via message/send".to_string()),
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = apply_working_step_without_context(
                    &mut task,
                    &separated,
                    store_requires_auth,
                    false,
                    false,
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                let snapshot = task.clone();
                if let Err(e) = store.insert_task(task) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            }
        }
        "tasks/get" | "GetTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/get requires string 'params.id' (or 'params.taskId')",
                );
            };
            if !store.verify_task_access(task_id, None, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            store.touch_task(task_id);
            let Some(found) = store.get_task(task_id) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            serialize_task_view_jsonrpc(id, found, params)
        }
        "tasks/cancel" | "CancelTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/cancel requires string 'params.id' (or 'params.taskId')",
                );
            };

            if !store.verify_task_access(task_id, None, false) || store.get_task(task_id).is_none()
            {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }

            match store.cancel_task(task_id) {
                Ok(canceled) => {
                    let snapshot = canceled.clone();
                    jsonrpc_ok(id, &snapshot)
                }
                Err(e) => jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string()),
            }
        }
        other => jsonrpc_err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Unsupported Google A2A JSON-RPC method '{other}'"),
        ),
    }
}
