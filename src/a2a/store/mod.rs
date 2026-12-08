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

use crate::attestation::{CheckpointedMerkleWormLog, Ed25519Identity, verify_dpop_proof};
use crate::error::WebMcpGateError;
use crate::policy::{ProjectedWebMcpTool, WebMcpGatePolicy};
use crate::reputation::{ReputationLedger, ReputationTrustPolicy};
use crate::sales::{IdempotencyLedger, SalesGatePolicy, X402Challenge, X402ReplayLedger};
use crate::types::{BoundedLruMap, CompanyId, PrincipalId};

use super::*;

pub(super) const MAX_A2A_CONTEXT_LOCKS: usize = 4_096;
pub(super) const MAX_A2A_X402_CHALLENGES: usize = 4_096;
pub(super) const MAX_A2A_DPOP_JTIS: usize = 8_192;
pub(super) const A2A_STATE_TTL_SECS: u64 = 86_400;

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
/// [`handle_a2a_jsonrpc`] (`RT-01`, `RT-16`, `RT-17`, `RT-21`, `RT-35`).
#[derive(Debug, Clone)]
pub struct A2aTaskStore {
    pub(super) tasks: BTreeMap<String, A2aTask>,
    pub(super) task_touch_seq: BTreeMap<String, u64>,
    pub(super) touch_clock: u64,
    pub(super) max_tasks: usize,
    pub(super) task_owners: BTreeMap<String, (CompanyId, PrincipalId)>,
    pub(super) task_security_locks: BTreeMap<String, bool>,
    pub(super) context_security_locks: BoundedLruMap<String, bool>,
    pub(super) context_failure_taints: BoundedLruMap<String, Vec<MidChainFailureTaint>>,
    pub(super) issued_x402_challenges: BoundedLruMap<String, X402Challenge>,
    pub(super) dpop_jti_cache: BoundedLruMap<String, u64>,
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

    pub(super) fn clear_acknowledged_context_failures(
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

    pub(super) fn insert_task_at(&mut self, task: A2aTask, now_unix: u64) -> Result<(), WebMcpGateError> {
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

    pub(super) fn latch_security_lock(&mut self, context_id: &str, task_id: &str, now_unix: u64) {
        self.context_security_locks
            .insert(context_id.to_string(), true, now_unix);
        self.task_security_locks.insert(task_id.to_string(), true);
        if let Some(task) = self.tasks.get_mut(task_id) {
            task.security_locked = true;
        }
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
];
