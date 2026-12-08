use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::attestation::{Ed25519Identity, JwsArtifactTyp, base64url_encode};
use crate::error::WebMcpGateError;
use crate::sales::SalesSettlementReceipt;
use crate::types::{CanonicalHex64, CanonicalOrigin, CompanyId, CurrencyCode, PrincipalId};
use crate::verified_kernel::{
    KernelErrorClass, capabilities::VerifiedReputationMutation, compute_bounded_reputation_score,
    decide_reputation_mutation,
};

use super::attestations::SettlementEdge;
use super::kya::validate_revocation_reason;
use super::*;

// ============================================================================
// 3. Anti-Sybil Pairwise Dampening, Wash-Trading Detector & `ReputationLedger`
// ============================================================================

/// Complete deterministic reputation score breakdown for an agent, exposing anti-Sybil dampening,
/// circular wash-trading diagnostics, owner-epoch isolation, and quarantine/revocation flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReputationScoreBreakdown {
    #[serde(alias = "agent_id")]
    pub agent_id: String,
    #[serde(alias = "owner_epoch")]
    pub owner_epoch: u64,
    pub score: u8,
    #[serde(alias = "kya_tier")]
    pub kya_tier: KyaVerificationTier,
    #[serde(alias = "verified_receipt_count")]
    pub verified_receipt_count: u64,
    #[serde(alias = "unique_counterparties")]
    pub unique_counterparties: u64,
    #[serde(alias = "pairwise_damped_count")]
    pub pairwise_damped_count: u64,
    #[serde(alias = "wash_trading_flagged")]
    pub wash_trading_flagged: bool,
    #[serde(alias = "wash_trading_cycles")]
    pub wash_trading_cycles: Vec<Vec<String>>,
    #[serde(alias = "security_incidents")]
    pub security_incidents: u64,
    pub quarantined: bool,
    pub revoked: bool,
}

/// Residual edge in the deterministic `BTreeMap`-indexed Dinic Max-Flow Min-Cut network (`SOTA-12`).
#[derive(Debug, Clone)]
struct DinicFlowEdge {
    to: usize,
    rev: usize,
    cap: u128,
}

/// Pure, deterministic Dinic Max-Flow Min-Cut solver ($O(E \sqrt{V})$ / $O(V^2 E)$) bounding
/// positive reputation gain by verified KYA anchor trust flow (`arXiv:2611.05586`, `SOTA-12`).
#[derive(Debug, Clone)]
struct DinicMaxFlow {
    adj: Vec<Vec<DinicFlowEdge>>,
}

impl DinicMaxFlow {
    #[must_use]
    fn with_nodes(node_count: usize) -> Self {
        Self {
            adj: vec![Vec::new(); node_count],
        }
    }

    fn add_directed_edge(&mut self, from: usize, to: usize, cap: u128) {
        if cap == 0 || from == to {
            return;
        }
        let Some(fwd_rev) = self.adj.get(to).map(Vec::len) else {
            return;
        };
        let Some(bwd_rev) = self.adj.get(from).map(Vec::len) else {
            return;
        };
        if let Some(from_edges) = self.adj.get_mut(from) {
            from_edges.push(DinicFlowEdge {
                to,
                rev: fwd_rev,
                cap,
            });
        }
        if let Some(to_edges) = self.adj.get_mut(to) {
            to_edges.push(DinicFlowEdge {
                to: from,
                rev: bwd_rev,
                cap: 0,
            });
        }
    }

    fn bfs_level_graph(&self, source: usize, sink: usize, level: &mut [i32]) -> bool {
        level.fill(-1);
        if let Some(src_lvl) = level.get_mut(source) {
            *src_lvl = 0;
        } else {
            return false;
        }
        let mut queue = VecDeque::new();
        queue.push_back(source);
        while let Some(u) = queue.pop_front() {
            let u_lvl = level.get(u).copied().unwrap_or(-1);
            let Some(edges) = self.adj.get(u) else {
                continue;
            };
            for edge in edges {
                if edge.cap > 0 && level.get(edge.to).copied().unwrap_or(0) < 0 {
                    if let Some(to_lvl) = level.get_mut(edge.to) {
                        *to_lvl = u_lvl.saturating_add(1);
                    }
                    queue.push_back(edge.to);
                }
            }
        }
        level.get(sink).copied().unwrap_or(-1) >= 0
    }

    fn dfs_blocking_flow(
        &mut self,
        u: usize,
        sink: usize,
        pushed: u128,
        level: &[i32],
        next_edge: &mut [usize],
    ) -> u128 {
        if pushed == 0 || u == sink {
            return pushed;
        }
        let u_level = level.get(u).copied().unwrap_or(-1);
        let edge_len = self.adj.get(u).map_or(0, Vec::len);
        while next_edge.get(u).copied().unwrap_or(edge_len) < edge_len {
            let cid = next_edge.get(u).copied().unwrap_or(edge_len);
            let Some((to, rev, cap)) = self
                .adj
                .get(u)
                .and_then(|edges| edges.get(cid))
                .map(|e| (e.to, e.rev, e.cap))
            else {
                break;
            };
            let to_level = level.get(to).copied().unwrap_or(-1);
            if u_level >= 0 && to_level == u_level.saturating_add(1) && cap > 0 {
                let tr = self.dfs_blocking_flow(to, sink, pushed.min(cap), level, next_edge);
                if tr > 0 {
                    if let Some(fwd) = self.adj.get_mut(u).and_then(|edges| edges.get_mut(cid)) {
                        fwd.cap = fwd.cap.saturating_sub(tr);
                    }
                    if let Some(bwd) = self.adj.get_mut(to).and_then(|edges| edges.get_mut(rev)) {
                        bwd.cap = bwd.cap.saturating_add(tr);
                    }
                    return tr;
                }
            }
            if let Some(slot) = next_edge.get_mut(u) {
                *slot = slot.saturating_add(1);
            } else {
                break;
            }
        }
        0
    }

    fn max_flow(&mut self, source: usize, sink: usize) -> u128 {
        if source == sink || source >= self.adj.len() || sink >= self.adj.len() {
            return 0;
        }
        let n = self.adj.len();
        let mut level = vec![-1_i32; n];
        let mut next_edge = vec![0_usize; n];
        let mut total_flow: u128 = 0;

        while self.bfs_level_graph(source, sink, &mut level) {
            next_edge.fill(0);
            loop {
                let pushed =
                    self.dfs_blocking_flow(source, sink, u128::MAX, &level, &mut next_edge);
                if pushed == 0 {
                    break;
                }
                total_flow = total_flow.saturating_add(pushed);
            }
        }
        total_flow
    }
}

/// Receipt-backed bilateral reputation ledger combining pinned gate verifying keys, KYA principal
/// bindings, 1:1 Ed25519 verifying-key uniqueness, multi-index kill-switch revocations, dual-signed
/// ERC-8004 anti-transfer epochs, Ed25519-verified attestations, gate-signed security quarantine
/// slashes, rolling-window `2 <= k <= 6` flow-conserving wash-trading cycle detection, and
/// `SOTA-12` Dinic Max-Flow Min-Cut Sybil trust bounding (`RT-05`, `RT-06`, `RT-29`, `SOTA-01`, `SOTA-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LedgerCapacityLimits {
    max_principals: usize,
    max_attestations_total: usize,
    max_attestations_per_subject: usize,
    max_security_slashes: usize,
}

impl Default for LedgerCapacityLimits {
    fn default() -> Self {
        Self {
            max_principals: MAX_REGISTERED_PRINCIPALS,
            max_attestations_total: MAX_ATTESTATIONS_TOTAL,
            max_attestations_per_subject: MAX_ATTESTATIONS_PER_SUBJECT,
            max_security_slashes: MAX_SECURITY_SLASHES,
        }
    }
}

/// Iteratively peels all vertices with `in_degree == 0 || out_degree == 0` in $O(V + E)$ time,
/// returning the exact directed 2-core `(core_outgoing, core_reverse_adj)` (`RT-35`).
///
/// No vertex outside the directed 2-core can participate in any simple directed cycle of any length.
#[allow(clippy::type_complexity)]
fn prune_directed_2_core<'a>(
    outgoing: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
) -> (
    BTreeMap<&'a str, Vec<(&'a str, u128)>>,
    BTreeMap<&'a str, Vec<&'a str>>,
) {
    let mut in_deg: BTreeMap<&'a str, usize> = BTreeMap::new();
    let mut out_deg: BTreeMap<&'a str, usize> = BTreeMap::new();
    let mut raw_rev: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();

    for (&u, nbrs) in outgoing {
        in_deg.entry(u).or_insert(0);
        out_deg.entry(u).or_insert(0);
        for &(v, flow) in nbrs {
            if u == v || flow == 0 {
                continue;
            }
            *out_deg.entry(u).or_insert(0) += 1;
            *in_deg.entry(v).or_insert(0) += 1;
            out_deg.entry(v).or_insert(0);
            raw_rev.entry(v).or_default().push(u);
        }
    }

    let mut removed: BTreeSet<&'a str> = BTreeSet::new();
    let mut queue: VecDeque<&'a str> = VecDeque::new();
    for (&node, &i_d) in &in_deg {
        let o_d = out_deg.get(node).copied().unwrap_or(0);
        if i_d == 0 || o_d == 0 {
            removed.insert(node);
            queue.push_back(node);
        }
    }

    while let Some(dead) = queue.pop_front() {
        if let Some(nbrs) = outgoing.get(dead) {
            for &(v, flow) in nbrs {
                if dead == v || flow == 0 || removed.contains(v) {
                    continue;
                }
                if let Some(slot) = in_deg.get_mut(v) {
                    *slot = slot.saturating_sub(1);
                    if *slot == 0 {
                        removed.insert(v);
                        queue.push_back(v);
                    }
                }
            }
        }
        if let Some(preds) = raw_rev.get(dead) {
            for &u in preds {
                if dead == u || removed.contains(u) {
                    continue;
                }
                if let Some(slot) = out_deg.get_mut(u) {
                    *slot = slot.saturating_sub(1);
                    if *slot == 0 {
                        removed.insert(u);
                        queue.push_back(u);
                    }
                }
            }
        }
    }

    let mut core_out: BTreeMap<&'a str, Vec<(&'a str, u128)>> = BTreeMap::new();
    let mut core_rev: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();
    for (&u, nbrs) in outgoing {
        if removed.contains(u) {
            continue;
        }
        for &(v, flow) in nbrs {
            if u != v && flow > 0 && !removed.contains(v) {
                core_out.entry(u).or_default().push((v, flow));
                core_rev.entry(v).or_default().push(u);
            }
        }
    }
    (core_out, core_rev)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReputationLedger {
    #[serde(default)]
    trusted_gate_verifying_keys: BTreeMap<String, [u8; 32]>,
    bindings: BTreeMap<String, AgentPrincipalBinding>,
    #[serde(skip)]
    active_verifying_keys: BTreeMap<[u8; 32], String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    historical_verifying_keys: BTreeMap<String, BTreeSet<String>>,
    revoked_registry: RevokedAgentRegistry,
    attestations: Vec<ReputationAttestation>,
    #[serde(skip)]
    attestations_per_subject: BTreeMap<String, usize>,
    seen_attestation_ids: BTreeSet<String>,
    seen_tx_subject_attestor: BTreeSet<(String, String, String)>,
    pub(super) settlement_edges: BTreeMap<String, SettlementEdge>,
    security_slashes: Vec<SecurityIncidentSlash>,
    seen_slash_keys: BTreeSet<(String, ReputationTag, String)>,
    #[serde(skip)]
    capacity_limits: LedgerCapacityLimits,
}

impl ReputationLedger {
    /// Creates an empty [`ReputationLedger`] with zero trusted gate keys (fail-closed on receipt
    /// or slash ingestion until [`Self::register_trusted_gate_key`] is called).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures stricter in-memory capacity limits clamped at or below the hard architectural
    /// ceilings ([`MAX_REGISTERED_PRINCIPALS`], [`MAX_ATTESTATIONS_TOTAL`],
    /// [`MAX_ATTESTATIONS_PER_SUBJECT`], [`MAX_SECURITY_SLASHES`], `RT-35`).
    #[must_use]
    pub fn with_capacity_limits(
        mut self,
        max_principals: usize,
        max_attestations_total: usize,
        max_attestations_per_subject: usize,
        max_security_slashes: usize,
    ) -> Self {
        self.capacity_limits = LedgerCapacityLimits {
            max_principals: max_principals.min(MAX_REGISTERED_PRINCIPALS),
            max_attestations_total: max_attestations_total.min(MAX_ATTESTATIONS_TOTAL),
            max_attestations_per_subject: max_attestations_per_subject
                .min(MAX_ATTESTATIONS_PER_SUBJECT),
            max_security_slashes: max_security_slashes.min(MAX_SECURITY_SLASHES),
        };
        self
    }

    /// Pins a trusted gate `SignedAuditReceipt` / `SignedSecuritySlash` Ed25519 verifying key by
    /// JOSE `kid`, rejecting empty/whitespace `kid`s, invalid/weak Ed25519 keys, and conflicting
    /// key re-registrations (`RT-05`).
    pub fn register_trusted_gate_key(
        &mut self,
        kid: impl Into<String>,
        vk: [u8; 32],
    ) -> Result<(), WebMcpGateError> {
        let kid_str = kid.into();
        validate_trusted_gate_key(&kid_str, &vk)?;
        if let Some(existing) = self.trusted_gate_verifying_keys.get(&kid_str) {
            if existing != &vk {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "trusted gate kid '{kid_str}' is already registered with a different Ed25519 verifying key"
                    ),
                });
            }
            return Ok(());
        }
        if self.trusted_gate_verifying_keys.len() >= MAX_TRUSTED_GATE_KEYS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::trusted_gate_verifying_keys".to_string(),
                limit: MAX_TRUSTED_GATE_KEYS,
            });
        }
        self.trusted_gate_verifying_keys.insert(kid_str, vk);
        Ok(())
    }

    /// Builder variant of [`Self::register_trusted_gate_key`] returning `Result<Self, WebMcpGateError>`.
    pub fn with_trusted_gate_key(
        mut self,
        kid: impl Into<String>,
        vk: [u8; 32],
    ) -> Result<Self, WebMcpGateError> {
        self.register_trusted_gate_key(kid, vk)?;
        Ok(self)
    }

    /// Convenience helper pinning `gate_identity.kid()` -> `gate_identity.verifying_key_bytes()`.
    pub fn register_trusted_gate_identity(
        &mut self,
        gate_identity: &Ed25519Identity,
    ) -> Result<(), WebMcpGateError> {
        self.register_trusted_gate_key(gate_identity.kid(), gate_identity.verifying_key_bytes())
    }

    /// Builder convenience helper pinning `gate_identity`.
    pub fn with_trusted_gate_identity(
        self,
        gate_identity: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        self.with_trusted_gate_key(gate_identity.kid(), gate_identity.verifying_key_bytes())
    }

    /// Returns a read-only view of pinned gate Ed25519 verifying keys indexed by JOSE `kid`.
    #[must_use]
    pub fn trusted_gate_verifying_keys(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.trusted_gate_verifying_keys
    }

    /// Registers a new KYA [`AgentPrincipalBinding`] after validating strict canonical
    /// [`PrincipalId`] / [`CompanyId`] identifiers, non-weak 32-byte Ed25519 verifying key,
    /// multi-index `(PrincipalId, [u8; 32], Option<CompanyId>)` revocation status, and global 1:1
    /// public-key uniqueness across active bindings (`RT-06`, `RT-29`).
    pub fn register_agent(
        &mut self,
        mut binding: AgentPrincipalBinding,
    ) -> Result<(), WebMcpGateError> {
        let (vk_bytes, normalized_vk_hex) =
            decode_ed25519_verifying_key_hex(&binding.verifying_key_hex)?;
        binding.validate()?;
        binding.verifying_key_hex = normalized_vk_hex;

        let agent_pid = PrincipalId::parse(&binding.agent_id)?;
        let company_id = CompanyId::parse(&binding.principal_company_id)?;
        self.ensure_principal_not_revoked(&agent_pid)?;
        if let Some(reason) = self.revoked_registry.tuple_revocation_reason(
            &agent_pid,
            Some(&vk_bytes),
            Some(&company_id),
        ) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: binding.agent_id,
                reason,
            });
        }

        if self.bindings.contains_key(agent_pid.as_str()) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "agent '{}' is already registered; use transfer_principal_owner_signed for key or owner rotation",
                    binding.agent_id
                ),
            });
        }
        if let Some(existing_owner) = self
            .active_verifying_keys
            .get(&vk_bytes)
            .or_else(|| {
                self.bindings.values().find_map(|b| {
                    (b.verifying_key_hex == binding.verifying_key_hex).then_some(&b.agent_id)
                })
            })
            .or_else(|| {
                self.historical_verifying_keys
                    .iter()
                    .find_map(|(owner, hist)| {
                        hist.contains(&binding.verifying_key_hex).then_some(owner)
                    })
            })
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "verifying_key_hex for '{}' is already bound (active or historical) to registered principal '{existing_owner}' (1:1 key uniqueness required)",
                    binding.agent_id
                ),
            });
        }
        if self.bindings.len() >= self.capacity_limits.max_principals {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::bindings".to_string(),
                limit: self.capacity_limits.max_principals,
            });
        }

        if binding.revoked {
            let reason = binding
                .revocation_reason
                .clone()
                .unwrap_or_else(|| "registered in revoked state".to_string());
            self.revoked_registry
                .revoke_tuple(&agent_pid, &vk_bytes, None, reason)?;
        }

        let key_str = agent_pid.into_inner();
        self.active_verifying_keys.insert(vk_bytes, key_str.clone());
        self.bindings.insert(key_str, binding);
        Ok(())
    }

    /// Canonical alias for [`Self::register_agent`] (`RT-06`).
    pub fn register_principal_binding(
        &mut self,
        binding: AgentPrincipalBinding,
    ) -> Result<(), WebMcpGateError> {
        self.register_agent(binding)
    }

    /// Fallible canonical lookup validating `agent_id` via [`PrincipalId::parse`] fail-closed (`RT-06`).
    pub fn try_get_binding(
        &self,
        agent_id: &str,
    ) -> Result<Option<&AgentPrincipalBinding>, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.bindings.get(pid.as_str()))
    }

    /// Looks up the registered [`AgentPrincipalBinding`] for canonical `agent_id`, returning `None`
    /// if unregistered or non-canonical (never silently trimming, `RT-06`).
    #[must_use]
    pub fn get_binding(&self, agent_id: &str) -> Option<&AgentPrincipalBinding> {
        self.try_get_binding(agent_id).ok().flatten()
    }

    /// Returns a read-only reference to the embedded [`RevokedAgentRegistry`].
    #[must_use]
    pub fn revoked_registry(&self) -> &RevokedAgentRegistry {
        &self.revoked_registry
    }

    /// Immediately revokes canonical `agent_id` (`PrincipalId::parse`) via the kill switch (even
    /// if not yet registered) and revokes any bound Ed25519 verifying key (`RT-06`, `RT-29`).
    pub fn revoke_agent(&mut self, agent_id: &str, reason: &str) -> Result<(), WebMcpGateError> {
        self.revoke_agent_with_company_option(agent_id, false, reason)
    }

    /// Multi-index revocation helper revoking `(PrincipalId, [u8; 32], Option<CompanyId>)` (`RT-29`).
    /// When `revoke_company` is `true`, the principal's entire [`CompanyId`] is also permanently
    /// revoked so no fresh alias under that company can re-register.
    pub fn revoke_agent_with_company_option(
        &mut self,
        agent_id: &str,
        revoke_company: bool,
        reason: &str,
    ) -> Result<(), WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        self.revoked_registry.revoke_agent(pid.as_str(), reason)?;
        let trimmed_reason = validate_revocation_reason("revoke_agent", reason)?;
        let maybe_company_to_revoke = if let Some(binding) = self.bindings.get_mut(pid.as_str()) {
            binding.revoked = true;
            binding.revocation_reason = Some(trimmed_reason.clone());
            self.revoked_registry
                .revoke_verifying_key_hex(&binding.verifying_key_hex, trimmed_reason.clone())?;
            revoke_company.then(|| binding.principal_company_id.clone())
        } else {
            None
        };
        if let Some(co_str) = maybe_company_to_revoke {
            self.revoke_company(&co_str, &trimmed_reason)?;
        }
        Ok(())
    }

    /// Permanently revokes a raw 32-byte Ed25519 verifying key across the ledger (`RT-29`).
    pub fn revoke_verifying_key(
        &mut self,
        verifying_key: &[u8; 32],
        reason: &str,
    ) -> Result<(), WebMcpGateError> {
        let trimmed_reason = validate_revocation_reason("revoke_verifying_key", reason)?;
        self.revoked_registry
            .revoke_verifying_key(verifying_key, trimmed_reason.clone())?;
        if let Some(owner_id) = self.active_verifying_keys.get(verifying_key).cloned() {
            self.revoked_registry
                .revoke_agent(&owner_id, trimmed_reason.clone())?;
            if let Some(binding) = self.bindings.get_mut(&owner_id) {
                binding.revoked = true;
                binding.revocation_reason = Some(trimmed_reason);
            }
        }
        Ok(())
    }

    /// Permanently revokes an entire [`CompanyId`] organization and all registered principals and
    /// verifying keys currently bound to that company (`RT-29`).
    pub fn revoke_company(
        &mut self,
        company_id: &str,
        reason: &str,
    ) -> Result<(), WebMcpGateError> {
        let co = CompanyId::parse(company_id)?;
        let trimmed_reason = validate_revocation_reason("revoke_company", reason)?;
        self.revoked_registry
            .revoke_company(co.as_str(), trimmed_reason.clone())?;
        let matching_agents: Vec<(String, String)> = self
            .bindings
            .values()
            .filter(|b| b.principal_company_id == co.as_str())
            .map(|b| (b.agent_id.clone(), b.verifying_key_hex.clone()))
            .collect();
        for (aid, vk_hex) in matching_agents {
            self.revoked_registry
                .revoke_agent(&aid, trimmed_reason.clone())?;
            self.revoked_registry
                .revoke_verifying_key_hex(&vk_hex, trimmed_reason.clone())?;
            if let Some(b) = self.bindings.get_mut(&aid) {
                b.revoked = true;
                b.revocation_reason = Some(trimmed_reason.clone());
            }
        }
        Ok(())
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns `Ok(true)` if
    /// revoked via the kill switch (`PrincipalId`, bound `[u8; 32]` key, or `CompanyId`, `RT-06`, `RT-29`).
    pub fn is_revoked(&self, agent_id: &str) -> Result<bool, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.is_principal_revoked(&pid))
    }

    #[must_use]
    pub fn is_principal_revoked(&self, agent_id: &PrincipalId) -> bool {
        self.principal_revocation_reason(agent_id).is_some()
            || self
                .bindings
                .get(agent_id.as_str())
                .is_some_and(|b| b.revoked)
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns the recorded
    /// revocation reason, if revoked (`RT-06`, `RT-29`).
    pub fn revocation_reason(&self, agent_id: &str) -> Result<Option<&str>, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.principal_revocation_reason(&pid))
    }

    #[must_use]
    pub fn principal_revocation_reason(&self, agent_id: &PrincipalId) -> Option<&str> {
        if let Some(r) = self.revoked_registry.principal_revocation_reason(agent_id) {
            return Some(r);
        }
        let binding = self.bindings.get(agent_id.as_str())?;
        if let Some(r) = self
            .revoked_registry
            .verifying_key_revocation_reason(&binding.verifying_key_hex)
        {
            return Some(r);
        }
        if let Ok(co) = CompanyId::parse(&binding.principal_company_id)
            && let Some(r) = self.revoked_registry.company_revocation_reason(&co)
        {
            return Some(r);
        }
        if binding.revoked {
            return binding
                .revocation_reason
                .as_deref()
                .or(Some("agent key revoked"));
        }
        None
    }

    /// Returns `true` if `agent_id` has an active gate security quarantine slash across any epoch.
    #[must_use]
    pub fn is_principal_quarantined(&self, agent_id: &PrincipalId) -> bool {
        self.security_slashes
            .iter()
            .any(|s| s.subject_agent_id == agent_id.as_str() && s.tag.is_security_quarantine_tag())
    }

    fn apply_validated_epoch_transfer(
        &mut self,
        pid: &PrincipalId,
        company: CompanyId,
        new_vk_bytes: [u8; 32],
        normalized_vk_hex: String,
        expected_old_epoch: Option<u64>,
    ) -> Result<u64, WebMcpGateError> {
        self.ensure_principal_not_revoked(pid)?;
        if self.is_principal_quarantined(pid) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: pid.as_str().to_string(),
                reason: "quarantined principal is permanently barred from transferring ownership or incrementing principal_owner_epoch".to_string(),
            });
        }
        if let Some(reason) =
            self.revoked_registry
                .tuple_revocation_reason(pid, Some(&new_vk_bytes), Some(&company))
        {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: pid.as_str().to_string(),
                reason,
            });
        }
        if let Some(existing_owner) = self.active_verifying_keys.get(&new_vk_bytes).or_else(|| {
            self.bindings
                .values()
                .find_map(|b| (b.verifying_key_hex == normalized_vk_hex).then_some(&b.agent_id))
        }) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "new_vk_hex for '{pid}' is already bound to principal '{existing_owner}' (1:1 key uniqueness required)"
                ),
            });
        }

        if let Some(hist_set) = self.historical_verifying_keys.get(pid.as_str())
            && hist_set.len() >= MAX_HISTORICAL_KEYS_PER_PRINCIPAL
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::historical_verifying_keys".to_string(),
                limit: MAX_HISTORICAL_KEYS_PER_PRINCIPAL,
            });
        }

        let binding = self.bindings.get_mut(pid.as_str()).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("cannot transfer unregistered agent '{pid}'"),
            }
        })?;
        if let Some(expected_epoch) = expected_old_epoch
            && binding.principal_owner_epoch != expected_epoch
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "OwnerEpochTransferProof old_epoch ({expected_epoch}) != active principal_owner_epoch ({}) for '{pid}'",
                    binding.principal_owner_epoch
                ),
            });
        }
        let old_vk_bytes = binding.verifying_key_bytes()?;
        let old_vk_hex = binding.verifying_key_hex.clone();

        let next_epoch = binding
            .principal_owner_epoch
            .checked_add(1)
            .ok_or_else(|| WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("principal_owner_epoch overflow for agent '{pid}'"),
            })?;

        binding.principal_owner_epoch = next_epoch;
        binding.principal_company_id = company.into_inner();
        binding.verifying_key_hex = normalized_vk_hex;
        // RT-29: Reset KYA assurance tier to Unverified and clear prior owner's endpoints so an
        // unverified acquirer key can NEVER inherit VerifiedEnterpriseKyb / NetworkTokenizedTap!
        binding.kya_tier = KyaVerificationTier::Unverified;
        binding.a2a_card_url = None;
        binding.mcp_endpoint = None;
        binding.x402_address = None;

        self.active_verifying_keys.remove(&old_vk_bytes);
        self.active_verifying_keys
            .insert(new_vk_bytes, pid.as_str().to_string());
        self.historical_verifying_keys
            .entry(pid.as_str().to_string())
            .or_default()
            .insert(old_vk_hex);

        Ok(next_epoch)
    }

    /// Dual-signed `v0.4.0` ERC-8004 principal ownership transfer verifying [`OwnerEpochTransferProof`]
    /// (`JwsArtifactTyp::Erc8004EpochTransfer`) against **BOTH** the currently pinned `old_vk` and
    /// incoming `new_vk` (`RT-29`, `RT-30`).
    ///
    /// Rejects revoked or quarantined principals, resets `kya_tier` to
    /// [`KyaVerificationTier::Unverified`], isolates prior positive score boosts, and carries
    /// forward all negative ratings, `DisputeLost`/`SlaBreach` penalties, and wash-trading flags.
    pub fn transfer_principal_owner_signed(
        &mut self,
        proof: &OwnerEpochTransferProof,
        now_unix: u64,
    ) -> Result<u64, WebMcpGateError> {
        let pid = PrincipalId::parse(&proof.agent_id)?;
        let company = CompanyId::parse(&proof.new_company_id)?;
        self.ensure_principal_not_revoked(&pid)?;
        if self.is_principal_quarantined(&pid) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: pid.into_inner(),
                reason: "quarantined principal cannot execute OwnerEpochTransferProof".to_string(),
            });
        }
        let pinned_old_vk = self
            .bindings
            .get(pid.as_str())
            .ok_or_else(|| WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("cannot transfer unregistered agent '{pid}'"),
            })?
            .verifying_key_bytes()?;
        let (new_vk_bytes, normalized_vk_hex) =
            proof.verify_signatures(&pinned_old_vk, now_unix)?;
        self.apply_validated_epoch_transfer(
            &pid,
            company,
            new_vk_bytes,
            normalized_vk_hex,
            Some(proof.old_epoch),
        )
    }

    /// Atomically transfers principal ownership of canonical `agent_id` (`PrincipalId::parse`) to
    /// `(new_company_id, new_vk_hex)` (`CompanyId::parse`), incrementing `principal_owner_epoch`,
    /// rejecting quarantined/revoked principals, resetting `kya_tier` to
    /// [`KyaVerificationTier::Unverified`], isolating prior positive score boosts, and carrying
    /// forward all negative/dispute/wash-trading debt (`RT-06`, `RT-29`).
    ///
    /// Prefer [`Self::transfer_principal_owner_signed`] in `v0.4.0` production paths to enforce
    /// cryptographic dual-key consent (`JwsArtifactTyp::Erc8004EpochTransfer`).
    pub fn transfer_principal_owner(
        &mut self,
        agent_id: &str,
        new_company_id: &str,
        new_vk_hex: &str,
    ) -> Result<u64, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        let company = CompanyId::parse(new_company_id)?;
        let (new_vk_bytes, normalized_vk_hex) = decode_ed25519_verifying_key_hex(new_vk_hex)?;
        self.apply_validated_epoch_transfer(&pid, company, new_vk_bytes, normalized_vk_hex, None)
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns
    /// [`WebMcpGateError::AgentKeyRevoked`] if `agent_id` is revoked (`RT-06`).
    pub fn ensure_not_revoked(&self, agent_id: &str) -> Result<(), WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        self.ensure_principal_not_revoked(&pid)
    }

    pub(super) fn ensure_principal_not_revoked(
        &self,
        agent_id: &PrincipalId,
    ) -> Result<(), WebMcpGateError> {
        if let Some(reason) = self.principal_revocation_reason(agent_id) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: agent_id.to_string(),
                reason: reason.to_string(),
            });
        }
        if self.is_principal_revoked(agent_id) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: agent_id.to_string(),
                reason: "agent key revoked".to_string(),
            });
        }
        Ok(())
    }

    fn commit_verified_attestation(
        &mut self,
        _witness: VerifiedReputationMutation,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        dedup_key: (String, String, String),
    ) {
        self.seen_attestation_ids
            .insert(attestation.attestation_id.clone());
        self.seen_tx_subject_attestor.insert(dedup_key);

        let buyer_owner_epoch = self
            .bindings
            .get(&receipt.buyer_agent_id)
            .map(|b| b.principal_owner_epoch);
        let seller_owner_epoch = self
            .bindings
            .get(&receipt.merchant_id)
            .map(|b| b.principal_owner_epoch);
        let settled_at_unix = if receipt.audit_receipt.issued_at_unix > 0 {
            receipt.audit_receipt.issued_at_unix
        } else {
            attestation.issued_at_unix
        };
        self.settlement_edges
            .entry(receipt.transaction_id.clone())
            .and_modify(|existing| {
                if existing.settled_at_unix == 0
                    || (settled_at_unix > 0 && settled_at_unix < existing.settled_at_unix)
                {
                    existing.settled_at_unix = settled_at_unix;
                }
            })
            .or_insert_with(|| SettlementEdge {
                transaction_id: receipt.transaction_id.clone(),
                buyer_agent_id: receipt.buyer_agent_id.clone(),
                seller_agent_id: receipt.merchant_id.clone(),
                buyer_owner_epoch,
                seller_owner_epoch,
                amount_minor: receipt.total_amount_minor,
                currency: receipt.currency.clone(),
                settled_at_unix,
            });

        let subj_slot = self
            .attestations_per_subject
            .entry(attestation.subject_agent_id.clone())
            .or_insert(0);
        *subj_slot = subj_slot.saturating_add(1);
        self.attestations.push(attestation);
    }

    fn commit_verified_security_slash(
        &mut self,
        _witness: VerifiedReputationMutation,
        record: SecurityIncidentSlash,
        dedup_key: (String, ReputationTag, String),
    ) {
        self.seen_slash_keys.insert(dedup_key);
        self.security_slashes.push(record);
    }

    /// Convenience wrapper over [`Self::record_receipt_backed_attestation`] deriving the attestor's
    /// Ed25519 verifying key strictly from its registered KYA [`AgentPrincipalBinding`] (`RT-05`).
    pub fn record_verified_attestation(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
    ) -> Result<(), WebMcpGateError> {
        let attestor_id = PrincipalId::parse(&attestation.attestor_agent_id)?;
        let pinned_vk = self
            .bindings
            .get(attestor_id.as_str())
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "unregistered attestor '{attestor_id}' rejected (registered KYA binding required)"
                ))
            })?
            .verifying_key_bytes()?;
        self.record_receipt_backed_attestation(attestation, receipt, &pinned_vk)
    }

    /// **Rule #1: No Gate-Verified Production Settlement Receipt, No Reputation (`RT-05`, `RT-06`, `RT-29`).**
    ///
    /// Verifies and records a receipt-backed [`ReputationAttestation`] against a gate-signed
    /// AP2/UCP [`SalesSettlementReceipt`], enforcing:
    /// 1. Strict canonical [`PrincipalId`], [`CompanyId`], [`CurrencyCode`], [`CanonicalOrigin`],
    ///    and [`CanonicalHex64`] validation across every attestation and receipt field (`RT-06`).
    /// 2. Non-empty `trusted_gate_verifying_keys` lookup for `receipt.audit_receipt.signer_kid`,
    ///    Ed25519 verification with [`JwsArtifactTyp::WebMcpAuditReceipt`], `admitted == true`,
    ///    `operation == "invoke_gated_sales_tool"`, dual-digest verification against the recomputed
    ///    14-field canonical `audit_payload` JSON, and
    ///    `receipt.transaction_id == BASE64URL_NO_PAD(hex_decode(receipt.checkout_hash_sha256))` (`RT-05`).
    /// 3. Both subject and attestor exist in `self.bindings`, are neither revoked nor quarantined,
    ///    belong to distinct companies (`subject_company != attestor_company`), and
    ///    `attestor_vk == pinned_attestor_vk` (`RT-05`).
    /// 4. Zero `SecurityViolation*` quarantine tags inside counterparty attestations (`RT-29`).
    /// 5. Valid Ed25519 signature on `attestation` with
    ///    [`JwsArtifactTyp::Erc8004ReputationAttestation`] (`RT-30`), zero duplicate
    ///    `(transaction_id, subject_agent_id, attestor_agent_id)` or `attestation_id`, and complete
    ///    mediation via [`crate::verified_kernel::decide_reputation_mutation`] (`SOTA-01`).
    pub fn record_receipt_backed_attestation(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        attestor_vk: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        // 1. Canonical quotient identifier, currency, origin, and digest validation (RT-06).
        if attestation.tags.len() > MAX_ATTESTATION_TAGS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationAttestation::tags".to_string(),
                limit: MAX_ATTESTATION_TAGS,
            });
        }
        if attestation.rating_bps > MAX_RATING_BPS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "ReputationAttestation rating_bps ({}) exceeds maximum {MAX_RATING_BPS}",
                    attestation.rating_bps
                ),
            });
        }
        validate_strict_ascii_token("AttestationId", &attestation.attestation_id)?;
        let subject_id = PrincipalId::parse(&attestation.subject_agent_id)?;
        let attestor_id = PrincipalId::parse(&attestation.attestor_agent_id)?;
        validate_strict_ascii_token("TransactionId", &attestation.transaction_id)?;
        let _att_checkout_hex = CanonicalHex64::parse(&attestation.receipt_checkout_hash_sha256)?;
        let att_currency = CurrencyCode::from_str(&attestation.currency)?;

        validate_strict_ascii_token("TransactionId", &receipt.transaction_id)?;
        let receipt_checkout_hex = CanonicalHex64::parse(&receipt.checkout_hash_sha256)?;
        let _ = CanonicalHex64::parse(&receipt.intent_hash_sha256)?;
        let _ = CanonicalHex64::parse(&receipt.payment_hash_sha256)?;
        if let Some(hitl_hex) = receipt.hitl_ticket_hash_sha256.as_deref() {
            let _ = CanonicalHex64::parse(hitl_hex)?;
        }
        let receipt_merchant_id = PrincipalId::parse(&receipt.merchant_id)?;
        let receipt_buyer_id = PrincipalId::parse(&receipt.buyer_agent_id)?;
        let _receipt_buyer_company = CompanyId::parse(&receipt.buyer_company_id)?;
        let receipt_currency = CurrencyCode::from_str(&receipt.currency)?;
        let receipt_origin = CanonicalOrigin::parse(&receipt.merchant_origin)?;
        validate_strict_ascii_token("IdempotencyKey", &receipt.idempotency_key)?;

        if attestation.settlement_amount_minor == 0 || receipt.total_amount_minor == 0 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "zero-value settlement cannot mint reputation".to_string(),
            });
        }

        // 2. Kill-switch revocation check on both subject and attestor.
        self.ensure_principal_not_revoked(&subject_id)?;
        self.ensure_principal_not_revoked(&attestor_id)?;

        // 3. Zero self-rating invariant (fast-fail prior to crypto).
        if subject_id == attestor_id {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "self-rating rejected: subject_agent_id '{subject_id}' == attestor_agent_id"
                ),
            });
        }

        // 4. Fail-closed gate-signed production SalesSettlementReceipt verification (RT-05, RT-30).
        if self.trusted_gate_verifying_keys.is_empty() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "ReputationLedger has zero trusted_gate_verifying_keys configured (fail-closed)"
                    .to_string(),
            ));
        }
        let gate_vk = self
            .trusted_gate_verifying_keys
            .get(&receipt.audit_receipt.signer_kid)
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "untrusted SalesSettlementReceipt gate signer_kid '{}'",
                    receipt.audit_receipt.signer_kid
                ))
            })?;

        // Cryptographically verify SignedAuditReceipt JWS + WebMcpAuditReceipt typ first (rejecting
        // WebMcpSimulationReceipt and forged/unsigned JWS), then check admission, operation,
        // canonical 14-field payload digests, origin parity, and base64url(checkout_hash) tx_id.
        receipt
            .audit_receipt
            .verify_with_typ(gate_vk, JwsArtifactTyp::WebMcpAuditReceipt)?;

        if !receipt.audit_receipt.admitted {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "cannot record reputation against a non-admitted SalesSettlementReceipt"
                    .to_string(),
            ));
        }
        if receipt.audit_receipt.operation != "invoke_gated_sales_tool" {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt operation '{}' != required 'invoke_gated_sales_tool'",
                receipt.audit_receipt.operation
            )));
        }
        let audit_origin = CanonicalOrigin::parse(&receipt.audit_receipt.origin)?;
        if audit_origin != receipt_origin {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt origin mismatch: receipt '{}' != audit_receipt '{}'",
                receipt_origin, audit_origin
            )));
        }
        if receipt.audit_receipt.caller_id != receipt_buyer_id.as_str() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt audit_receipt caller_id '{}' != buyer_agent_id '{}'",
                receipt.audit_receipt.caller_id, receipt_buyer_id
            )));
        }

        let expected_tx_id = base64url_encode(&receipt_checkout_hex.to_bytes());
        if receipt.transaction_id != expected_tx_id {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt transaction_id '{}' != canonical BASE64URL(checkout_hash) '{}'",
                receipt.transaction_id, expected_tx_id
            )));
        }

        let expected_audit_payload = canonical_settlement_audit_payload(receipt);
        receipt
            .audit_receipt
            .verify_against_json_payload(&expected_audit_payload, gate_vk)?;

        // 5. Subject & Attestor mandatory KYA registration, epoch check, quarantine check,
        //    cross-company anti-self-dealing, and pinned verifying-key parity (RT-05, RT-29).
        let subject_binding = self.bindings.get(subject_id.as_str()).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "subject agent '{subject_id}' is not registered in ReputationLedger"
                ),
            }
        })?;
        if attestation.subject_owner_epoch != subject_binding.principal_owner_epoch {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "stale or mismatched subject_owner_epoch for '{subject_id}': attestation epoch {}, active epoch {}",
                    attestation.subject_owner_epoch, subject_binding.principal_owner_epoch
                ),
            });
        }
        let subject_company = subject_binding.company_id()?;

        let attestor_binding = self
            .bindings
            .get(attestor_id.as_str())
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "unregistered attestor '{attestor_id}' rejected (registered KYA principal binding required)"
                ))
            })?;
        let attestor_company = attestor_binding.company_id()?;
        let pinned_attestor_vk = attestor_binding.verifying_key_bytes()?;
        if &pinned_attestor_vk != attestor_vk {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestor '{attestor_id}' verifying key does not match registered KYA binding"
                ),
            });
        }

        if self.is_principal_quarantined(&attestor_id) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: attestor_id.into_inner(),
                reason: "quarantined attestor is barred from submitting reputation attestations"
                    .to_string(),
            });
        }
        let subject_already_quarantined = self.is_principal_quarantined(&subject_id);
        let has_security_quarantine_tag = attestation
            .tags
            .iter()
            .any(|t| t.is_security_quarantine_tag());

        // 6. Strict attestation-to-receipt field & party-role alignment.
        if attestation.transaction_id != receipt.transaction_id {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation transaction_id '{}' != receipt transaction_id '{}'",
                    attestation.transaction_id, receipt.transaction_id
                ),
            });
        }
        if attestation.receipt_checkout_hash_sha256 != receipt.checkout_hash_sha256 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation receipt_checkout_hash_sha256 '{}' != receipt checkout_hash_sha256 '{}'",
                    attestation.receipt_checkout_hash_sha256, receipt.checkout_hash_sha256
                ),
            });
        }
        if attestation.settlement_amount_minor != receipt.total_amount_minor {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation settlement_amount_minor ({}) != receipt total_amount_minor ({})",
                    attestation.settlement_amount_minor, receipt.total_amount_minor
                ),
            });
        }
        if att_currency != receipt_currency {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation currency '{}' != receipt currency '{}'",
                    att_currency, receipt_currency
                ),
            });
        }
        // Bound attestation timestamp both below (at gate-attested receipt issuance) and above
        // so a malicious attestor cannot submit `issued_at_unix = u64::MAX` to poison time-window
        // calculations. When the receipt carries a non-zero `issued_at_unix`, cap attestation
        // issuance to +90 days; always reject timestamps beyond year 2100 (`4_102_444_800`).
        const MAX_ATTESTATION_POST_RECEIPT_WINDOW_SECS: u64 = 90 * 24 * 60 * 60;
        const MAX_VALID_ATTESTATION_UNIX_TS: u64 = 4_102_444_800; // 2100-01-01T00:00:00Z
        let max_allowed_att_ts = if receipt.audit_receipt.issued_at_unix > 0 {
            receipt
                .audit_receipt
                .issued_at_unix
                .saturating_add(MAX_ATTESTATION_POST_RECEIPT_WINDOW_SECS)
                .min(MAX_VALID_ATTESTATION_UNIX_TS)
        } else {
            MAX_VALID_ATTESTATION_UNIX_TS
        };
        if attestation.issued_at_unix == 0
            || attestation.issued_at_unix < receipt.audit_receipt.issued_at_unix
            || attestation.issued_at_unix > max_allowed_att_ts
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation issued_at_unix ({}) must be within [{}, {}] relative to receipt.audit_receipt.issued_at_unix",
                    attestation.issued_at_unix,
                    receipt.audit_receipt.issued_at_unix,
                    max_allowed_att_ts
                ),
            });
        }

        match attestation.subject_role {
            ReputationRole::Seller => {
                if subject_id != receipt_merchant_id || attestor_id != receipt_buyer_id {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "Seller attestation party mismatch: expected subject='{}' attestor='{}', got subject='{}' attestor='{}'",
                            receipt_merchant_id, receipt_buyer_id, subject_id, attestor_id
                        ),
                    });
                }
            }
            ReputationRole::Buyer => {
                if subject_id != receipt_buyer_id || attestor_id != receipt_merchant_id {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "Buyer attestation party mismatch: expected subject='{}' attestor='{}', got subject='{}' attestor='{}'",
                            receipt_buyer_id, receipt_merchant_id, subject_id, attestor_id
                        ),
                    });
                }
            }
        }

        // 7. Zero duplicate `(transaction_id, subject_agent_id, attestor_agent_id)` and unique `attestation_id`.
        if self
            .seen_attestation_ids
            .contains(&attestation.attestation_id)
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate attestation_id '{}' rejected",
                    attestation.attestation_id
                ),
            });
        }
        let dedup_key = (
            attestation.transaction_id.clone(),
            subject_id.as_str().to_string(),
            attestor_id.as_str().to_string(),
        );
        if self.seen_tx_subject_attestor.contains(&dedup_key) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate reputation attestation for transaction '{}' (subject='{}', attestor='{}')",
                    attestation.transaction_id, subject_id, attestor_id
                ),
            });
        }

        // 7b. Hard memory & per-subject cardinality caps (`RT-35`).
        if self.attestations.len() >= self.capacity_limits.max_attestations_total
            || self.seen_attestation_ids.len() >= self.capacity_limits.max_attestations_total
            || self.seen_tx_subject_attestor.len() >= self.capacity_limits.max_attestations_total
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::attestations".to_string(),
                limit: self.capacity_limits.max_attestations_total,
            });
        }
        if !self.settlement_edges.contains_key(&receipt.transaction_id)
            && self.settlement_edges.len() >= self.capacity_limits.max_attestations_total
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::settlement_edges".to_string(),
                limit: self.capacity_limits.max_attestations_total,
            });
        }
        let subject_att_count = self
            .attestations_per_subject
            .get(subject_id.as_str())
            .copied()
            .unwrap_or(0);
        if subject_att_count >= self.capacity_limits.max_attestations_per_subject {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::attestations_per_subject".to_string(),
                limit: self.capacity_limits.max_attestations_per_subject,
            });
        }

        // 8. Verify attestation Ed25519 signature against pinned KYA key with Erc8004ReputationAttestation typ.
        attestation.verify_signature(&pinned_attestor_vk)?;

        // 9. Mint complete-mediation capability witness via Stage 2 Verified Kernel (SOTA-01, RT-29).
        let witness = decide_reputation_mutation(
            subject_id.clone(),
            &subject_company,
            Some((attestor_id.clone(), &attestor_company)),
            true,
            has_security_quarantine_tag,
            false,
            subject_already_quarantined,
        )
        .map_err(|err_class| match err_class {
            KernelErrorClass::InvalidPolicy => WebMcpGateError::ReputationIntegrityViolation {
                reason: if has_security_quarantine_tag {
                    "counterparty ReputationAttestation must not carry SecurityViolation* quarantine tags (reserved strictly for gate-signed SignedSecuritySlash)".to_string()
                } else {
                    format!(
                        "same-company self-dealing rejected: subject '{subject_id}' and attestor '{attestor_id}' share company_id '{subject_company}'"
                    )
                },
            },
            other => other.into_gate_error(subject_id.as_str()),
        })?;

        self.commit_verified_attestation(witness, attestation, receipt, dedup_key);
        Ok(())
    }

    /// Verifies and records a gate-signed [`SignedSecuritySlash`] (`JwsArtifactTyp::WebMcpSecuritySlash`)
    /// against `self.trusted_gate_verifying_keys`, permanently quarantining `subject_agent_id`
    /// (`score = 0, quarantined = true`) across all ownership epochs (`RT-05`, `RT-06`, `RT-29`, `SOTA-01`).
    pub fn record_security_slash(
        &mut self,
        slash: impl Borrow<SignedSecuritySlash>,
    ) -> Result<(), WebMcpGateError> {
        self.record_signed_security_slash(slash.borrow())
    }

    /// Explicit reference-taking entrypoint for recording a gate-verified [`SignedSecuritySlash`] (`RT-29`).
    pub fn record_signed_security_slash(
        &mut self,
        slash: &SignedSecuritySlash,
    ) -> Result<(), WebMcpGateError> {
        let subject_id = PrincipalId::parse(&slash.subject_agent_id)?;
        validate_strict_ascii_token("SlashId", &slash.slash_id)?;
        validate_strict_ascii_token("EvidenceHash", &slash.evidence_hash)?;
        validate_strict_ascii_token("GateSignerKid", &slash.gate_signer_kid)?;

        if self.trusted_gate_verifying_keys.is_empty() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "ReputationLedger has zero trusted_gate_verifying_keys configured for SignedSecuritySlash"
                    .to_string(),
            ));
        }
        let gate_vk = self
            .trusted_gate_verifying_keys
            .get(&slash.gate_signer_kid)
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "untrusted SignedSecuritySlash gate_signer_kid '{}'",
                    slash.gate_signer_kid
                ))
            })?;

        slash.verify_signature(gate_vk)?;

        let dedup_key = (
            subject_id.as_str().to_string(),
            slash.tag,
            slash.evidence_hash.clone(),
        );
        if self.seen_slash_keys.contains(&dedup_key) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate security slash for '{}' ({:?}, evidence='{}')",
                    subject_id, slash.tag, slash.evidence_hash
                ),
            });
        }
        if self.security_slashes.len() >= self.capacity_limits.max_security_slashes
            || self.seen_slash_keys.len() >= self.capacity_limits.max_security_slashes
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::security_slashes".to_string(),
                limit: self.capacity_limits.max_security_slashes,
            });
        }

        let fallback_company = CompanyId::parse("unregistered-slashed-principal")?;
        let subject_company = match self.bindings.get(subject_id.as_str()) {
            Some(binding) => {
                if slash.subject_owner_epoch != binding.principal_owner_epoch {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "SignedSecuritySlash subject_owner_epoch ({}) != active principal_owner_epoch ({}) for '{}'",
                            slash.subject_owner_epoch, binding.principal_owner_epoch, subject_id
                        ),
                    });
                }
                binding.company_id()?
            }
            None => fallback_company,
        };

        let witness = decide_reputation_mutation(
            subject_id.clone(),
            &subject_company,
            None,
            true,
            slash.tag.is_security_quarantine_tag(),
            false,
            self.is_principal_quarantined(&subject_id),
        )
        .map_err(|err_class| match err_class {
            KernelErrorClass::InvalidPolicy => WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "gate security slash requires a security quarantine tag, got {:?}",
                    slash.tag
                ),
            },
            other => other.into_gate_error(subject_id.as_str()),
        })?;

        let record = SecurityIncidentSlash {
            subject_agent_id: subject_id.into_inner(),
            subject_owner_epoch: slash.subject_owner_epoch,
            tag: slash.tag,
            evidence_hash: slash.evidence_hash.clone(),
            occurred_at_unix: slash.occurred_at_unix,
            slash_id: Some(slash.slash_id.clone()),
            gate_signer_kid: Some(slash.gate_signer_kid.clone()),
            gate_detached_jws: Some(slash.gate_detached_jws.clone()),
        };
        self.commit_verified_security_slash(witness, record, dedup_key);
        Ok(())
    }

    /// Seals a [`SignedSecuritySlash`] with `gate_signer` (`JwsArtifactTyp::WebMcpSecuritySlash`)
    /// using the subject's active `principal_owner_epoch` (or `0` if unregistered) and records it
    /// via [`Self::record_signed_security_slash`].
    pub fn record_gate_signed_security_slash(
        &mut self,
        slash_id: impl Into<String>,
        subject_agent_id: &str,
        tag: ReputationTag,
        evidence_hash: &str,
        occurred_at_unix: u64,
        gate_signer: &Ed25519Identity,
    ) -> Result<SignedSecuritySlash, WebMcpGateError> {
        let subject_pid = PrincipalId::parse(subject_agent_id)?;
        let active_epoch = self
            .bindings
            .get(subject_pid.as_str())
            .map_or(0, |b| b.principal_owner_epoch);
        let signed = SignedSecuritySlash::seal_and_sign(
            slash_id,
            subject_pid.into_inner(),
            active_epoch,
            tag,
            evidence_hash,
            occurred_at_unix,
            gate_signer,
        )?;
        self.record_signed_security_slash(&signed)?;
        Ok(signed)
    }

    /// Legacy unsigned `v0.3.0` slash entrypoint: validates canonical identifiers (`RT-06`) and
    /// unconditionally fails closed via [`crate::verified_kernel::decide_reputation_mutation`]
    /// (`Err(WebMcpGateError::UnverifiedReceiptRejected(...))`) because all `v0.4.0` security
    /// quarantine slashes MUST carry a gate Ed25519 signature (`RT-05`, `RT-29`).
    pub fn record_security_incident_slash(
        &mut self,
        subject_agent_id: &str,
        tag: ReputationTag,
        evidence_hash: &str,
        _occurred_at_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let subject_id = PrincipalId::parse(subject_agent_id)?;
        validate_strict_ascii_token("EvidenceHash", evidence_hash)?;
        if !tag.is_security_quarantine_tag() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "security slash requires a security quarantine tag (SecurityViolationRugPull or SecurityViolationInjection), got {tag:?}"
                ),
            });
        }
        let fallback_company = CompanyId::parse("unregistered-slashed-principal")?;
        let witness_res = decide_reputation_mutation(
            subject_id.clone(),
            &fallback_company,
            None,
            false,
            tag.is_security_quarantine_tag(),
            false,
            self.is_principal_quarantined(&subject_id),
        );
        match witness_res {
            Ok(_) => Err(WebMcpGateError::UnverifiedReceiptRejected(
                "unsigned record_security_incident_slash is disabled in v0.4.0; submit SignedSecuritySlash via record_security_slash"
                    .to_string(),
            )),
            Err(err_class) => Err(err_class.into_gate_error(
                "unsigned record_security_incident_slash rejected; submit gate-signed SignedSecuritySlash via record_security_slash",
            )),
        }
    }

    /// Returns all recorded verified attestations in insertion order.
    #[must_use]
    pub fn attestations(&self) -> &[ReputationAttestation] {
        &self.attestations
    }

    /// Returns all recorded gate-verified security slashes.
    #[must_use]
    pub fn security_slashes(&self) -> &[SecurityIncidentSlash] {
        &self.security_slashes
    }

    /// Runs bounded depth-limited simple-cycle DFS (`2 <= k <= 6`) from `subject_node` over a
    /// `30d`-window-aggregated directed graph (`outgoing`), enforcing $O(V + E)$ iterative
    /// directed 2-core peeling, `25%` flow conservation (`min_edge_flow * 10_000 >= max_edge_flow * 7_500`),
    /// reverse-BFS reachability pruning, direct binary-search cycle closure, per-vertex branching
    /// caps, and a shared total DFS step budget (`RT-29`, `RT-35`).
    fn search_window_flow_conserving_cycles<'a>(
        subject_node: &'a str,
        outgoing: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
        pair_txs: &BTreeMap<(&'a str, &'a str), Vec<&'a str>>,
        cycles: &mut BTreeSet<Vec<String>>,
        circular_tx_ids: &mut BTreeSet<String>,
        total_dfs_steps: &mut usize,
    ) {
        if *total_dfs_steps >= MAX_WASH_TOTAL_DFS_STEPS
            || cycles.len() >= MAX_REPORTED_WASH_CYCLES
            || !outgoing.contains_key(subject_node)
        {
            return;
        }

        // 0. O(V + E) iterative directed 2-core pruning eliminates all trees/DAG leaves & roots.
        let (core_out, core_rev) = prune_directed_2_core(outgoing);
        if !core_out.contains_key(subject_node) || !core_rev.contains_key(subject_node) {
            return;
        }

        // 1. O(V + E) reverse BFS from `subject_node` up to depth `MAX_WASH_CYCLE_LEN - 1` (5).
        let max_rev_depth = MAX_WASH_CYCLE_LEN.saturating_sub(1);
        let mut dist_to_subject: BTreeMap<&'a str, usize> = BTreeMap::new();
        let mut queue: VecDeque<(&'a str, usize)> = VecDeque::new();
        if let Some(preds) = core_rev.get(subject_node) {
            for &pred in preds {
                if pred != subject_node && !dist_to_subject.contains_key(pred) {
                    dist_to_subject.insert(pred, 1);
                    queue.push_back((pred, 1));
                }
            }
        }
        while let Some((curr, dist)) = queue.pop_front() {
            if dist >= max_rev_depth {
                continue;
            }
            if let Some(preds) = core_rev.get(curr) {
                let next_dist = dist.saturating_add(1);
                for &pred in preds {
                    if pred != subject_node && !dist_to_subject.contains_key(pred) {
                        dist_to_subject.insert(pred, next_dist);
                        queue.push_back((pred, next_dist));
                    }
                }
            }
        }
        if dist_to_subject.is_empty() {
            return;
        }

        // 2. Flow-band-pruned, branch-capped depth-limited forward DFS (`2 <= k <= 6`).
        struct DfsCtx<'b, 'a> {
            subject_node: &'a str,
            outgoing: &'b BTreeMap<&'a str, Vec<(&'a str, u128)>>,
            dist_to_subject: &'b BTreeMap<&'a str, usize>,
            pair_txs: &'b BTreeMap<(&'a str, &'a str), Vec<&'a str>>,
            cycles: &'b mut BTreeSet<Vec<String>>,
            circular_tx_ids: &'b mut BTreeSet<String>,
            window_steps: usize,
            total_steps: &'b mut usize,
        }

        fn record_cycle<'a>(ctx: &mut DfsCtx<'_, 'a>, path: &[&'a str]) {
            ctx.cycles.insert(canonicalize_cycle(path));
            let len = path.len();
            for idx in 0..len {
                if let (Some(&u), Some(&v)) = (path.get(idx), path.get((idx + 1) % len))
                    && let Some(tx_list) = ctx.pair_txs.get(&(u, v))
                {
                    for &tx_id in tx_list {
                        ctx.circular_tx_ids.insert(tx_id.to_string());
                    }
                }
            }
        }

        fn dfs_visit<'a>(
            ctx: &mut DfsCtx<'_, 'a>,
            curr: &'a str,
            path: &mut Vec<&'a str>,
            visited: &mut BTreeSet<&'a str>,
            min_flow: u128,
            max_flow: u128,
        ) {
            if ctx.window_steps >= MAX_WASH_DFS_STEPS_PER_WINDOW
                || *ctx.total_steps >= MAX_WASH_TOTAL_DFS_STEPS
                || ctx.cycles.len() >= MAX_REPORTED_WASH_CYCLES
            {
                return;
            }
            let depth = path.len(); // 1..=MAX_WASH_CYCLE_LEN
            let Some(neighbors) = ctx.outgoing.get(curr) else {
                return;
            };

            // Direct O(log deg+(curr)) closing-edge lookup so high out-degree decoys never hide a closing arc.
            if depth >= 2
                && let Ok(pos) = neighbors.binary_search_by_key(&ctx.subject_node, |&(n, _)| n)
                && let Some(&(_, close_flow)) = neighbors.get(pos)
            {
                ctx.window_steps = ctx.window_steps.saturating_add(1);
                *ctx.total_steps = ctx.total_steps.saturating_add(1);
                if close_flow > 0 {
                    let close_min = min_flow.min(close_flow);
                    let close_max = max_flow.max(close_flow);
                    if flows_within_conservation_tolerance(close_min, close_max) {
                        record_cycle(ctx, path);
                    }
                }
            }

            if depth >= MAX_WASH_CYCLE_LEN || ctx.cycles.len() >= MAX_REPORTED_WASH_CYCLES {
                return;
            }

            let remaining_hops = MAX_WASH_CYCLE_LEN.saturating_sub(depth);
            let mut viable_children: Vec<(&'a str, u128, u128, u128)> = Vec::new();

            for &(next, edge_flow) in neighbors {
                if ctx.window_steps >= MAX_WASH_DFS_STEPS_PER_WINDOW
                    || *ctx.total_steps >= MAX_WASH_TOTAL_DFS_STEPS
                {
                    break;
                }
                ctx.window_steps = ctx.window_steps.saturating_add(1);
                *ctx.total_steps = ctx.total_steps.saturating_add(1);

                if next == curr
                    || next == ctx.subject_node
                    || edge_flow == 0
                    || visited.contains(next)
                {
                    continue;
                }
                let reachable = ctx
                    .dist_to_subject
                    .get(next)
                    .is_some_and(|&d| d <= remaining_hops);
                if !reachable {
                    continue;
                }
                let new_min = if depth == 1 {
                    edge_flow
                } else {
                    min_flow.min(edge_flow)
                };
                let new_max = if depth == 1 {
                    edge_flow
                } else {
                    max_flow.max(edge_flow)
                };
                if !flows_within_conservation_tolerance(new_min, new_max) {
                    continue;
                }
                viable_children.push((next, edge_flow, new_min, new_max));
            }

            // Sort deterministically by descending flow magnitude then canonical ID so $10.01 decoys
            // cannot crowd out high-value wash edges when `viable_children.len() > MAX_WASH_DFS_BRANCH_FACTOR`.
            viable_children.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

            for (next, _edge_flow, new_min, new_max) in
                viable_children.into_iter().take(MAX_WASH_DFS_BRANCH_FACTOR)
            {
                if ctx.window_steps >= MAX_WASH_DFS_STEPS_PER_WINDOW
                    || *ctx.total_steps >= MAX_WASH_TOTAL_DFS_STEPS
                    || ctx.cycles.len() >= MAX_REPORTED_WASH_CYCLES
                {
                    break;
                }
                visited.insert(next);
                path.push(next);
                dfs_visit(ctx, next, path, visited, new_min, new_max);
                path.pop();
                visited.remove(next);
            }
        }

        let mut path = Vec::with_capacity(MAX_WASH_CYCLE_LEN);
        path.push(subject_node);
        let mut visited = BTreeSet::new();
        visited.insert(subject_node);
        let mut ctx = DfsCtx {
            subject_node,
            outgoing: &core_out,
            dist_to_subject: &dist_to_subject,
            pair_txs,
            cycles,
            circular_tx_ids,
            window_steps: 0,
            total_steps: total_dfs_steps,
        };
        dfs_visit(&mut ctx, subject_node, &mut path, &mut visited, 0, 0);
    }

    /// Detects simple flow-conserving wash-trading cycles of length `2 <= k <= 6` involving
    /// `subject_agent_id` across all epochs `<= subject_owner_epoch` (preventing epoch-bump debt
    /// laundering), aggregating split parallel edges `(A -> B)` over rolling `30d` (`2_592_000s`)
    /// windows in normalized micro-USD (catching cross-currency `USD <-> USDC` rings, `RT-29`).
    ///
    /// Returns `(canonical_cycles, circular_transaction_ids)`.
    fn detect_wash_trading_for_agent(
        &self,
        subject_agent_id: &PrincipalId,
        subject_owner_epoch: u64,
    ) -> (Vec<Vec<String>>, BTreeSet<String>) {
        let subject_str = subject_agent_id.as_str();
        let subject_company = self
            .bindings
            .get(subject_str)
            .map(|b| b.principal_company_id.as_str());

        let active_edges: Vec<(&SettlementEdge, WashCurrencyBucket, u128)> = self
            .settlement_edges
            .values()
            .filter_map(|edge| {
                let buyer_ok = edge.buyer_agent_id != subject_str
                    || edge.buyer_owner_epoch.unwrap_or(0) <= subject_owner_epoch;
                let seller_ok = edge.seller_agent_id != subject_str
                    || edge.seller_owner_epoch.unwrap_or(0) <= subject_owner_epoch;
                if !buyer_ok || !seller_ok {
                    return None;
                }
                let code = CurrencyCode::from_str(&edge.currency).ok()?;
                let micro = settlement_to_micro_usd(edge.amount_minor, code);
                if micro == 0 {
                    return None;
                }
                Some((edge, WashCurrencyBucket::from_currency(code), micro))
            })
            .collect();

        let mut cycles: BTreeSet<Vec<String>> = BTreeSet::new();
        let mut circular_tx_ids: BTreeSet<String> = BTreeSet::new();
        let mut total_dfs_steps: usize = 0;

        let mut by_bucket: BTreeMap<WashCurrencyBucket, Vec<(&SettlementEdge, u128)>> =
            BTreeMap::new();
        for (edge, bucket, micro) in active_edges {
            by_bucket.entry(bucket).or_default().push((edge, micro));
        }

        let has_multi_agent_companies = {
            let mut seen_cos: BTreeSet<&str> = BTreeSet::new();
            self.bindings
                .values()
                .any(|b| !seen_cos.insert(b.principal_company_id.as_str()))
        };

        for bucket_edges in by_bucket.values() {
            let mut min_t = u64::MAX;
            let mut max_t = 0_u64;
            let mut incident_times: BTreeSet<u64> = BTreeSet::new();
            let mut all_times: BTreeSet<u64> = BTreeSet::new();

            for &(edge, _) in bucket_edges {
                min_t = min_t.min(edge.settled_at_unix);
                max_t = max_t.max(edge.settled_at_unix);
                all_times.insert(edge.settled_at_unix);
                let is_incident = edge.buyer_agent_id == subject_str
                    || edge.seller_agent_id == subject_str
                    || subject_company.is_some_and(|co| {
                        let b_co = self
                            .bindings
                            .get(edge.buyer_agent_id.as_str())
                            .map(|b| b.principal_company_id.as_str());
                        let s_co = self
                            .bindings
                            .get(edge.seller_agent_id.as_str())
                            .map(|b| b.principal_company_id.as_str());
                        b_co == Some(co) || s_co == Some(co)
                    });
                if is_incident {
                    incident_times.insert(edge.settled_at_unix);
                }
            }
            if incident_times.is_empty() {
                continue;
            }

            // M-4: Greedy full-span interval coverage across ALL `incident_times` so flooding
            // 25+ distinct-timestamp dust settlements can never push an earlier wash-trading ring
            // out of a fixed tail window.
            let window_ends: Vec<u64> = if max_t.saturating_sub(min_t) <= WASH_ROLLING_WINDOW_SECS {
                vec![max_t]
            } else {
                let all_vec: Vec<u64> = all_times.into_iter().collect();
                let mut selected = Vec::new();
                let mut covered_until: Option<u64> = None;
                for &t in &incident_times {
                    if let Some(cu) = covered_until
                        && t <= cu
                    {
                        continue;
                    }
                    let target_end = t.saturating_add(WASH_ROLLING_WINDOW_SECS);
                    let anchor = all_vec
                        .iter()
                        .copied()
                        .rev()
                        .find(|&candidate| candidate <= target_end && candidate >= t)
                        .unwrap_or(t);
                    selected.push(anchor);
                    covered_until = Some(anchor);
                }
                // Always include the latest incident timestamp's window as well.
                if let Some(&last_inc) = incident_times.iter().next_back()
                    && selected.last().copied() != Some(last_inc)
                {
                    selected.push(last_inc);
                }
                selected
            };

            for win_end in window_ends {
                let win_start = win_end.saturating_sub(WASH_ROLLING_WINDOW_SECS);
                let mut agg_flow: BTreeMap<(&str, &str), u128> = BTreeMap::new();
                let mut pair_txs: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();

                for &(edge, micro) in bucket_edges {
                    if edge.settled_at_unix < win_start || edge.settled_at_unix > win_end {
                        continue;
                    }
                    let u = edge.buyer_agent_id.as_str();
                    let v = edge.seller_agent_id.as_str();
                    if u == v {
                        continue;
                    }
                    let flow_slot = agg_flow.entry((u, v)).or_insert(0);
                    *flow_slot = flow_slot.saturating_add(micro);
                    pair_txs
                        .entry((u, v))
                        .or_default()
                        .push(edge.transaction_id.as_str());
                }

                let mut outgoing: BTreeMap<&str, Vec<(&str, u128)>> = BTreeMap::new();
                for (&(u, v), &flow) in &agg_flow {
                    outgoing.entry(u).or_default().push((v, flow));
                }

                Self::search_window_flow_conserving_cycles(
                    subject_str,
                    &outgoing,
                    &pair_txs,
                    &mut cycles,
                    &mut circular_tx_ids,
                    &mut total_dfs_steps,
                );

                // Defense-in-depth: also detect multi-principal same-company wash rings
                // (`co_a(a1) -> co_b(b1) -> co_a(a2)`).
                if has_multi_agent_companies && let Some(subj_co) = subject_company {
                    let mut co_agg_flow: BTreeMap<(&str, &str), u128> = BTreeMap::new();
                    let mut co_pair_txs: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
                    for &(edge, micro) in bucket_edges {
                        if edge.settled_at_unix < win_start || edge.settled_at_unix > win_end {
                            continue;
                        }
                        let u_co = self
                            .bindings
                            .get(edge.buyer_agent_id.as_str())
                            .map_or(edge.buyer_agent_id.as_str(), |b| {
                                b.principal_company_id.as_str()
                            });
                        let v_co = self
                            .bindings
                            .get(edge.seller_agent_id.as_str())
                            .map_or(edge.seller_agent_id.as_str(), |b| {
                                b.principal_company_id.as_str()
                            });
                        if u_co == v_co {
                            continue;
                        }
                        let flow_slot = co_agg_flow.entry((u_co, v_co)).or_insert(0);
                        *flow_slot = flow_slot.saturating_add(micro);
                        co_pair_txs
                            .entry((u_co, v_co))
                            .or_default()
                            .push(edge.transaction_id.as_str());
                    }
                    let mut co_out: BTreeMap<&str, Vec<(&str, u128)>> = BTreeMap::new();
                    for (&(u_co, v_co), &flow) in &co_agg_flow {
                        co_out.entry(u_co).or_default().push((v_co, flow));
                    }
                    Self::search_window_flow_conserving_cycles(
                        subj_co,
                        &co_out,
                        &co_pair_txs,
                        &mut cycles,
                        &mut circular_tx_ids,
                        &mut total_dfs_steps,
                    );
                }
            }
        }

        (cycles.into_iter().collect(), circular_tx_ids)
    }

    /// Computes the **`SOTA-12` Anduin / TraceRank Dinic Max-Flow Min-Cut** Sybil trust cap
    /// (`0..=100` positive score points above `base_prior_score()`) for `subject` as of `now_unix`
    /// (`arXiv:2611.05586`, `RT-29`).
    ///
    /// - Connects super-source `S` (`node 0`) to verified, non-revoked, non-quarantined, non-wash
    ///   anchor companies (`C != subject_company`) with capacity proportional to their KYA tier
    ///   ([`KyaVerificationTier::anchor_flow_capacity_micro_usd`]; `0` for `Unverified`).
    /// - Sizes directed company-level settlement edges by verified, non-wash, non-disputed
    ///   settlement volume (`>= $10.00` / [`MIN_TRUST_SETTLEMENT_MICRO_USD`]) within the rolling
    ///   `30d` window `[now_unix - 2_592_000, now_unix]`, capped per company-pair at
    ///   [`MAX_COMPANY_PAIR_FLOW_MICRO_USD`].
    /// - Ensures isolated sockpuppet clusters with zero flow from verified anchors earn **`0`**
    ///   positive reputation gain above their base prior.
    #[must_use]
    pub fn compute_max_flow_trust_cap(&self, subject: &PrincipalId, now_unix: u64) -> u32 {
        if self.settlement_edges.is_empty()
            || self.is_principal_revoked(subject)
            || self.is_principal_quarantined(subject)
        {
            return 0;
        }
        let Some(subject_binding) = self.bindings.get(subject.as_str()) else {
            return 0;
        };
        let sink_company = subject_binding.principal_company_id.as_str();

        // 1. Identify all wash-flagged principals and circular transaction IDs across the ledger.
        //    Pre-prune via O(V + E) directed 2-core over agent & company settlement graphs (`RT-35`)
        //    so idle registered principals or pure DAG buyers/sellers never invoke wash DFS!
        let mut global_agent_adj: BTreeMap<&str, Vec<(&str, u128)>> = BTreeMap::new();
        let mut global_company_adj: BTreeMap<&str, Vec<(&str, u128)>> = BTreeMap::new();
        for edge in self.settlement_edges.values() {
            if edge.amount_minor == 0 || edge.buyer_agent_id == edge.seller_agent_id {
                continue;
            }
            global_agent_adj
                .entry(edge.buyer_agent_id.as_str())
                .or_default()
                .push((edge.seller_agent_id.as_str(), 1));
            let u_co = self
                .bindings
                .get(edge.buyer_agent_id.as_str())
                .map_or(edge.buyer_agent_id.as_str(), |b| {
                    b.principal_company_id.as_str()
                });
            let v_co = self
                .bindings
                .get(edge.seller_agent_id.as_str())
                .map_or(edge.seller_agent_id.as_str(), |b| {
                    b.principal_company_id.as_str()
                });
            if u_co != v_co {
                global_company_adj.entry(u_co).or_default().push((v_co, 1));
            }
        }
        let (agent_2core, _) = prune_directed_2_core(&global_agent_adj);
        let (company_2core, _) = prune_directed_2_core(&global_company_adj);

        let mut wash_flagged_principals: BTreeSet<&str> = BTreeSet::new();
        let mut all_circular_tx_ids: BTreeSet<String> = BTreeSet::new();
        for (aid, binding) in &self.bindings {
            let in_2core = agent_2core.contains_key(aid.as_str())
                || company_2core.contains_key(binding.principal_company_id.as_str());
            if !in_2core {
                continue;
            }
            if let Ok(pid) = PrincipalId::parse(aid) {
                let (cyc, txs) =
                    self.detect_wash_trading_for_agent(&pid, binding.principal_owner_epoch);
                if !cyc.is_empty() {
                    wash_flagged_principals.insert(aid.as_str());
                    all_circular_tx_ids.extend(txs);
                }
            }
        }
        if wash_flagged_principals.contains(subject.as_str()) {
            return 0;
        }

        // Exclude transactions carrying negative tags (`SlaBreach`, `DisputeLost`) or negative
        // ratings (`< 5000 bps`) from transmitting positive trust flow downstream.
        let mut negative_tainted_txs: BTreeSet<&str> = BTreeSet::new();
        for att in &self.attestations {
            if att.rating_bps < NEUTRAL_RATING_BPS || att.tags.iter().any(|t| t.is_negative()) {
                negative_tainted_txs.insert(att.transaction_id.as_str());
            }
        }

        // 2. Collect anchor capacities per company (`C != sink_company`) and all company vertices.
        //    M-5: Exclude any company that contains a wash-flagged principal from anchor flow.
        let wash_flagged_companies: BTreeSet<&str> = self
            .bindings
            .iter()
            .filter_map(|(aid, b)| {
                wash_flagged_principals
                    .contains(aid.as_str())
                    .then_some(b.principal_company_id.as_str())
            })
            .collect();
        if wash_flagged_companies.contains(sink_company) {
            return 0;
        }
        let mut company_set: BTreeSet<&str> = BTreeSet::new();
        company_set.insert(sink_company);
        let mut company_anchor_cap: BTreeMap<&str, u128> = BTreeMap::new();

        for (aid, binding) in &self.bindings {
            let co = binding.principal_company_id.as_str();
            company_set.insert(co);
            if co == sink_company
                || wash_flagged_principals.contains(aid.as_str())
                || wash_flagged_companies.contains(co)
            {
                continue;
            }
            let Ok(pid) = PrincipalId::parse(aid) else {
                continue;
            };
            if self.is_principal_revoked(&pid) || self.is_principal_quarantined(&pid) {
                continue;
            }
            let tier_cap = binding.kya_tier.anchor_flow_capacity_micro_usd();
            if tier_cap > 0 {
                let slot = company_anchor_cap.entry(co).or_insert(0);
                if tier_cap > *slot {
                    *slot = tier_cap;
                }
            }
        }
        if company_anchor_cap.is_empty() {
            return 0;
        }

        // 3. Aggregate verified, non-wash, non-disputed directed trust-flow capacities >= $10.00
        //    within the active 30d rolling window, capped per `(from_company, to_company)` pair.
        let win_start = now_unix.saturating_sub(WASH_ROLLING_WINDOW_SECS);
        let mut pair_caps: BTreeMap<(&str, &str), u128> = BTreeMap::new();

        for edge in self.settlement_edges.values() {
            if all_circular_tx_ids.contains(&edge.transaction_id)
                || negative_tainted_txs.contains(edge.transaction_id.as_str())
            {
                continue;
            }
            if now_unix > 0
                && edge.settled_at_unix > 0
                && (edge.settled_at_unix > now_unix || edge.settled_at_unix < win_start)
            {
                continue;
            }
            let (Some(buyer_b), Some(seller_b)) = (
                self.bindings.get(edge.buyer_agent_id.as_str()),
                self.bindings.get(edge.seller_agent_id.as_str()),
            ) else {
                continue;
            };
            if edge.buyer_owner_epoch != Some(buyer_b.principal_owner_epoch)
                || edge.seller_owner_epoch != Some(seller_b.principal_owner_epoch)
            {
                continue;
            }
            let (Ok(buyer_pid), Ok(seller_pid)) = (
                PrincipalId::parse(&edge.buyer_agent_id),
                PrincipalId::parse(&edge.seller_agent_id),
            ) else {
                continue;
            };
            if self.is_principal_revoked(&buyer_pid)
                || self.is_principal_quarantined(&buyer_pid)
                || self.is_principal_revoked(&seller_pid)
                || self.is_principal_quarantined(&seller_pid)
            {
                continue;
            }
            let buyer_co = buyer_b.principal_company_id.as_str();
            let seller_co = seller_b.principal_company_id.as_str();
            if buyer_co == seller_co {
                continue;
            }
            let Ok(code) = CurrencyCode::from_str(&edge.currency) else {
                continue;
            };
            let micro_usd = settlement_to_micro_usd(edge.amount_minor, code);
            if micro_usd < MIN_TRUST_SETTLEMENT_MICRO_USD {
                continue;
            }
            company_set.insert(buyer_co);
            company_set.insert(seller_co);
            let slot = pair_caps.entry((buyer_co, seller_co)).or_insert(0);
            *slot = slot
                .saturating_add(micro_usd)
                .min(MAX_COMPANY_PAIR_FLOW_MICRO_USD);
        }

        // Bilateral Buyer-role trust flow: when a verified non-wash Seller explicitly signs a
        // positive `ReputationRole::Buyer` attestation (`rating_bps > 5000`, zero negative tags)
        // on a `>= $10.00` settlement, trust flows `seller_company -> buyer_company`.
        for att in &self.attestations {
            if att.subject_role != ReputationRole::Buyer
                || att.rating_bps <= NEUTRAL_RATING_BPS
                || att.tags.iter().any(|t| t.is_negative())
                || all_circular_tx_ids.contains(&att.transaction_id)
                || negative_tainted_txs.contains(att.transaction_id.as_str())
            {
                continue;
            }
            // M-5: Require a matching gate-attested `settlement_edges` record and verify both
            // `buyer_owner_epoch` and `seller_owner_epoch` parity (never fall back to untrusted
            // `att.issued_at_unix`).
            let Some(edge) = self.settlement_edges.get(att.transaction_id.as_str()) else {
                continue;
            };
            if now_unix > 0
                && edge.settled_at_unix > 0
                && (edge.settled_at_unix > now_unix || edge.settled_at_unix < win_start)
            {
                continue;
            }
            let (Some(buyer_b), Some(seller_b)) = (
                self.bindings.get(att.subject_agent_id.as_str()),
                self.bindings.get(att.attestor_agent_id.as_str()),
            ) else {
                continue;
            };
            if att.subject_owner_epoch != buyer_b.principal_owner_epoch
                || edge.buyer_owner_epoch != Some(buyer_b.principal_owner_epoch)
                || edge.seller_owner_epoch != Some(seller_b.principal_owner_epoch)
            {
                continue;
            }
            let (Ok(buyer_pid), Ok(seller_pid)) = (
                PrincipalId::parse(&att.subject_agent_id),
                PrincipalId::parse(&att.attestor_agent_id),
            ) else {
                continue;
            };
            if self.is_principal_revoked(&buyer_pid)
                || self.is_principal_quarantined(&buyer_pid)
                || self.is_principal_revoked(&seller_pid)
                || self.is_principal_quarantined(&seller_pid)
            {
                continue;
            }
            let buyer_co = buyer_b.principal_company_id.as_str();
            let seller_co = seller_b.principal_company_id.as_str();
            if buyer_co == seller_co {
                continue;
            }
            let Ok(code) = CurrencyCode::from_str(&att.currency) else {
                continue;
            };
            let micro_usd = settlement_to_micro_usd(att.settlement_amount_minor, code);
            if micro_usd < MIN_TRUST_SETTLEMENT_MICRO_USD {
                continue;
            }
            company_set.insert(buyer_co);
            company_set.insert(seller_co);
            let slot = pair_caps.entry((seller_co, buyer_co)).or_insert(0);
            *slot = slot
                .saturating_add(micro_usd)
                .min(MAX_COMPANY_PAIR_FLOW_MICRO_USD);
        }

        if pair_caps.is_empty() {
            return 0;
        }

        // 4. Deterministic BTreeMap node indexing (`0 = SuperSource S`, `1..=N` sorted companies).
        let mut company_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
        for (offset, &co) in company_set.iter().enumerate() {
            company_to_idx.insert(co, offset + 1);
        }
        let Some(&sink_idx) = company_to_idx.get(sink_company) else {
            return 0;
        };

        let mut dinic = DinicMaxFlow::with_nodes(company_set.len() + 1);
        for (&co, &cap) in &company_anchor_cap {
            if let Some(&co_idx) = company_to_idx.get(co) {
                dinic.add_directed_edge(0, co_idx, cap);
            }
        }
        for (&(u_co, v_co), &cap) in &pair_caps {
            if let (Some(&u_idx), Some(&v_idx)) =
                (company_to_idx.get(u_co), company_to_idx.get(v_co))
            {
                dinic.add_directed_edge(u_idx, v_idx, cap);
            }
        }

        let max_flow_micro_usd = dinic.max_flow(0, sink_idx);
        let flow_points = (max_flow_micro_usd / FLOW_PER_POINT_USD_MICRO).min(100);
        u32::try_from(flow_points).unwrap_or(100)
    }

    fn latest_observed_unix(&self) -> u64 {
        // Anchor the global reference clock strictly to gate-attested settlement edges whenever
        // present so untrusted attestor-supplied `issued_at_unix` timestamps can never advance
        // the Dinic max-flow window past real settlements and collapse global reputation scores.
        let max_edge = self
            .settlement_edges
            .values()
            .map(|e| e.settled_at_unix)
            .max()
            .unwrap_or(0);
        if max_edge > 0 {
            return max_edge;
        }
        self.attestations
            .iter()
            .map(|a| a.issued_at_unix)
            .max()
            .unwrap_or(0)
    }

    /// Fallible canonical reputation evaluation validating `agent_id` via [`PrincipalId::parse`]
    /// fail-closed (`Err(WebMcpGateError::CanonicalIdentifierInvalid)`) before computing the
    /// deterministic [`ReputationScoreBreakdown`] (`RT-06`, `RT-29`).
    pub fn evaluate_agent_reputation(
        &self,
        agent_id: &str,
    ) -> Result<ReputationScoreBreakdown, WebMcpGateError> {
        let principal = PrincipalId::parse(agent_id)?;
        Ok(self.compute_principal_score_breakdown(&principal))
    }

    /// Alias for [`Self::evaluate_agent_reputation`] returning `Err(CanonicalIdentifierInvalid)` on
    /// non-canonical `agent_id` inputs (`RT-06`).
    pub fn try_compute_score_breakdown(
        &self,
        agent_id: &str,
    ) -> Result<ReputationScoreBreakdown, WebMcpGateError> {
        self.evaluate_agent_reputation(agent_id)
    }

    /// Computes the deterministic [`ReputationScoreBreakdown`] for an already-validated
    /// [`PrincipalId`] using [`crate::verified_kernel::compute_bounded_reputation_score`] (`RT-29`).
    #[must_use]
    pub fn compute_principal_score_breakdown(
        &self,
        principal: &PrincipalId,
    ) -> ReputationScoreBreakdown {
        let agent_str = principal.as_str();
        let binding = self.bindings.get(agent_str);
        let owner_epoch = binding.map_or(0, |b| b.principal_owner_epoch);
        let kya_tier = binding.map_or(KyaVerificationTier::Unverified, |b| b.kya_tier);
        let revoked = self.is_principal_revoked(principal);

        let (wash_trading_cycles, circular_tx_ids) =
            self.detect_wash_trading_for_agent(principal, owner_epoch);
        let wash_trading_flagged = !wash_trading_cycles.is_empty();

        let mut subject_attestations: Vec<&ReputationAttestation> = self
            .attestations
            .iter()
            .filter(|att| att.subject_agent_id == agent_str)
            .collect();
        subject_attestations.sort_by(|a, b| {
            a.issued_at_unix
                .cmp(&b.issued_at_unix)
                .then_with(|| a.attestation_id.cmp(&b.attestation_id))
        });

        let mut verified_receipt_txs: BTreeSet<&str> = BTreeSet::new();
        let mut unique_counterparties_set: BTreeSet<&str> = BTreeSet::new();
        let mut pair_counts: BTreeMap<&str, u64> = BTreeMap::new();
        let mut pairwise_damped_count: u64 = 0;

        let mut positive_scaled: i64 = 0;
        let mut negative_rating_scaled: i64 = 0;
        let mut penalty_points: i64 = 0;
        let mut security_incidents: u64 = 0;
        let mut has_gate_security_slash = false;

        for att in subject_attestations {
            let in_current_epoch = att.subject_owner_epoch == owner_epoch;
            let in_active_or_prior_epoch = att.subject_owner_epoch <= owner_epoch;
            // Deduplicate tags into a BTreeSet so repeated tags in a Vec cannot multiply penalties (RT-29).
            let unique_tags: BTreeSet<ReputationTag> = att.tags.iter().copied().collect();

            for &tag in &unique_tags {
                // RT-29: DisputeLost and SlaBreach penalties persist across ALL epochs <= owner_epoch
                // so bad debt can NEVER be laundered via principal ownership transfer!
                if in_active_or_prior_epoch
                    && tag.is_negative()
                    && !tag.is_security_quarantine_tag()
                {
                    penalty_points = penalty_points.saturating_add(tag.penalty_points());
                }
            }

            if in_active_or_prior_epoch && att.rating_bps < NEUTRAL_RATING_BPS {
                // Negative ratings always apply at full weight across all epochs <= owner_epoch.
                let deficit = i64::from(NEUTRAL_RATING_BPS) - i64::from(att.rating_bps);
                negative_rating_scaled =
                    negative_rating_scaled.saturating_add(deficit.saturating_mul(200));
            }

            if !in_current_epoch {
                continue;
            }

            verified_receipt_txs.insert(att.transaction_id.as_str());

            let is_circular = circular_tx_ids.contains(&att.transaction_id);
            let has_negative_tag = unique_tags.iter().any(|t| t.is_negative());

            if att.rating_bps > NEUTRAL_RATING_BPS && !is_circular && !has_negative_tag {
                // RT-29: Enforce >= $10.00 (`10_000_000` micro-USD) settlement floor so $0.01 dust
                // trades cannot farm `unique_counterparties`, HNP multipliers, or positive score!
                let micro_usd = CurrencyCode::from_str(&att.currency).map_or(0, |code| {
                    settlement_to_micro_usd(att.settlement_amount_minor, code)
                });
                if micro_usd < MIN_TRUST_SETTLEMENT_MICRO_USD {
                    continue;
                }

                // Deduplicate counterparty diversity & pairwise Sybil weights by registered company_id.
                let counterparty_bucket = self
                    .bindings
                    .get(att.attestor_agent_id.as_str())
                    .map_or(att.attestor_agent_id.as_str(), |b| {
                        b.principal_company_id.as_str()
                    });
                unique_counterparties_set.insert(counterparty_bucket);
                let count_entry = pair_counts.entry(counterparty_bucket).or_insert(0);
                *count_entry = count_entry.saturating_add(1);
                let occurrence = *count_entry;
                if occurrence >= 2 {
                    pairwise_damped_count = pairwise_damped_count.saturating_add(1);
                }

                let surplus = i64::from(att.rating_bps) - i64::from(NEUTRAL_RATING_BPS);
                let weight_pct = pairwise_sybil_weight_pct(occurrence);
                let contrib = surplus.saturating_mul(weight_pct).saturating_mul(2);
                positive_scaled = positive_scaled.saturating_add(contrib);
            }
        }

        // Apply gate-verified security quarantine slashes across ALL owner_epochs (RT-29).
        for slash in &self.security_slashes {
            if slash.subject_agent_id != agent_str {
                continue;
            }
            if slash.tag.is_security_quarantine_tag() {
                has_gate_security_slash = true;
                security_incidents = security_incidents.saturating_add(1);
                penalty_points = penalty_points.saturating_add(slash.tag.penalty_points());
            }
        }

        if wash_trading_flagged {
            penalty_points = penalty_points.saturating_add(PENALTY_WASH_TRADING);
        }

        let positive_points =
            u32::try_from((positive_scaled / SCORE_UNIT_SCALE).max(0)).unwrap_or(u32::MAX);
        let negative_rating_points =
            u32::try_from((negative_rating_scaled / SCORE_UNIT_SCALE).max(0)).unwrap_or(u32::MAX);
        let penalty_points_u32 = u32::try_from(penalty_points.max(0)).unwrap_or(u32::MAX);

        // SOTA-12: Bound positive reputation gain by Dinic Max-Flow Min-Cut from verified anchors.
        let flow_cap = if positive_points == 0 || has_gate_security_slash || revoked {
            0
        } else {
            self.compute_max_flow_trust_cap(principal, self.latest_observed_unix())
        };

        let kernel_score = compute_bounded_reputation_score(
            kya_tier.base_prior_score(),
            positive_points,
            negative_rating_points,
            penalty_points_u32,
            has_gate_security_slash,
            Some(flow_cap),
        );

        let score = if revoked { 0 } else { kernel_score.score };

        ReputationScoreBreakdown {
            agent_id: agent_str.to_string(),
            owner_epoch,
            score,
            kya_tier,
            verified_receipt_count: u64::try_from(verified_receipt_txs.len()).unwrap_or(u64::MAX),
            unique_counterparties: u64::try_from(unique_counterparties_set.len())
                .unwrap_or(u64::MAX),
            pairwise_damped_count,
            wash_trading_flagged,
            wash_trading_cycles,
            security_incidents,
            quarantined: kernel_score.quarantined,
            revoked,
        }
    }

    /// Computes the deterministic [`ReputationScoreBreakdown`] for `agent_id`.
    ///
    /// Prefer [`Self::evaluate_agent_reputation`] in `v0.4.0` callers to propagate
    /// [`WebMcpGateError::CanonicalIdentifierInvalid`]. If `agent_id` fails [`PrincipalId::parse`]
    /// (e.g. trailing whitespace `"bad-seller "`), this method fails closed by returning a
    /// zero-score (`score = 0, quarantined = true, revoked = true`) hard-blocked breakdown (`RT-06`).
    #[must_use]
    pub fn compute_score_breakdown(&self, agent_id: &str) -> ReputationScoreBreakdown {
        let Ok(principal) = PrincipalId::parse(agent_id) else {
            return ReputationScoreBreakdown {
                agent_id: agent_id.to_string(),
                owner_epoch: 0,
                score: 0,
                kya_tier: KyaVerificationTier::Unverified,
                verified_receipt_count: 0,
                unique_counterparties: 0,
                pairwise_damped_count: 0,
                wash_trading_flagged: false,
                wash_trading_cycles: Vec::new(),
                security_incidents: 0,
                quarantined: true,
                revoked: true,
            };
        };
        self.compute_principal_score_breakdown(&principal)
    }
}

impl<'de> Deserialize<'de> for ReputationLedger {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawReputationLedger {
            #[serde(default, alias = "trusted_gate_verifying_keys")]
            trusted_gate_verifying_keys: BTreeMap<String, [u8; 32]>,
            bindings: BTreeMap<String, AgentPrincipalBinding>,
            #[serde(default, alias = "historical_verifying_keys")]
            historical_verifying_keys: BTreeMap<String, BTreeSet<String>>,
            #[serde(alias = "revoked_registry")]
            revoked_registry: RevokedAgentRegistry,
            attestations: Vec<ReputationAttestation>,
            #[serde(alias = "seen_attestation_ids")]
            seen_attestation_ids: BTreeSet<String>,
            #[serde(alias = "seen_tx_subject_attestor")]
            seen_tx_subject_attestor: BTreeSet<(String, String, String)>,
            #[serde(alias = "settlement_edges")]
            pub(super) settlement_edges: BTreeMap<String, SettlementEdge>,
            #[serde(alias = "security_slashes")]
            security_slashes: Vec<SecurityIncidentSlash>,
            #[serde(alias = "seen_slash_keys")]
            seen_slash_keys: BTreeSet<(String, ReputationTag, String)>,
        }

        let raw = RawReputationLedger::deserialize(deserializer)?;

        // Upfront O(1) snapshot capacity enforcement BEFORE any signature verification loops (`RT-35`).
        if raw.trusted_gate_verifying_keys.len() > MAX_TRUSTED_GATE_KEYS {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::trusted_gate_verifying_keys".to_string(),
                    limit: MAX_TRUSTED_GATE_KEYS,
                },
            ));
        }
        if raw.bindings.len() > MAX_REGISTERED_PRINCIPALS {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::bindings".to_string(),
                    limit: MAX_REGISTERED_PRINCIPALS,
                },
            ));
        }
        if raw.historical_verifying_keys.len() > MAX_REGISTERED_PRINCIPALS {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::historical_verifying_keys".to_string(),
                    limit: MAX_REGISTERED_PRINCIPALS,
                },
            ));
        }
        if raw.attestations.len() > MAX_ATTESTATIONS_TOTAL
            || raw.seen_attestation_ids.len() > MAX_ATTESTATIONS_TOTAL
            || raw.seen_tx_subject_attestor.len() > MAX_ATTESTATIONS_TOTAL
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::attestations".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if raw.settlement_edges.len() > MAX_ATTESTATIONS_TOTAL {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::settlement_edges".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if raw.security_slashes.len() > MAX_SECURITY_SLASHES
            || raw.seen_slash_keys.len() > MAX_SECURITY_SLASHES
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::security_slashes".to_string(),
                    limit: MAX_SECURITY_SLASHES,
                },
            ));
        }

        let mut per_subject_counts: BTreeMap<String, usize> = BTreeMap::new();
        for att in &raw.attestations {
            let count = per_subject_counts
                .entry(att.subject_agent_id.clone())
                .or_insert(0);
            *count = count.saturating_add(1);
            if *count > MAX_ATTESTATIONS_PER_SUBJECT {
                return Err(serde::de::Error::custom(
                    WebMcpGateError::CapacityExceeded {
                        container: "ReputationLedger::attestations_per_subject".to_string(),
                        limit: MAX_ATTESTATIONS_PER_SUBJECT,
                    },
                ));
            }
        }

        let mut ledger = Self::new();

        for (kid, vk) in raw.trusted_gate_verifying_keys {
            ledger
                .register_trusted_gate_key(kid, vk)
                .map_err(serde::de::Error::custom)?;
        }

        ledger.revoked_registry = raw.revoked_registry;

        for (hist_pid, hist_vks) in raw.historical_verifying_keys {
            if hist_vks.len() > MAX_HISTORICAL_KEYS_PER_PRINCIPAL {
                return Err(serde::de::Error::custom(
                    WebMcpGateError::CapacityExceeded {
                        container: "ReputationLedger::historical_verifying_keys".to_string(),
                        limit: MAX_HISTORICAL_KEYS_PER_PRINCIPAL,
                    },
                ));
            }
            let pid = PrincipalId::parse(&hist_pid).map_err(serde::de::Error::custom)?;
            let mut normalized_set = BTreeSet::new();
            for vk_hex in hist_vks {
                let (_, norm) =
                    decode_ed25519_verifying_key_hex(&vk_hex).map_err(serde::de::Error::custom)?;
                normalized_set.insert(norm);
            }
            if !normalized_set.is_empty() {
                ledger
                    .historical_verifying_keys
                    .insert(pid.into_inner(), normalized_set);
            }
        }

        let mut seen_vks: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (key, binding) in raw.bindings {
            let key_pid = PrincipalId::parse(&key).map_err(serde::de::Error::custom)?;
            if key_pid.as_str() != binding.agent_id {
                return Err(serde::de::Error::custom(format!(
                    "bindings map key '{key}' != binding.agent_id '{}'",
                    binding.agent_id
                )));
            }
            let vk_bytes = binding.validate().map_err(serde::de::Error::custom)?;
            if !seen_vks.insert(vk_bytes) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate verifying_key_hex in ReputationLedger snapshot for '{}'",
                    binding.agent_id
                )));
            }
            if binding.revoked {
                let reason = binding
                    .revocation_reason
                    .clone()
                    .unwrap_or_else(|| "revoked in snapshot".to_string());
                ledger
                    .revoked_registry
                    .revoke_tuple(&key_pid, &vk_bytes, None, reason)
                    .map_err(serde::de::Error::custom)?;
            }
            ledger.active_verifying_keys.insert(vk_bytes, key.clone());
            ledger.bindings.insert(key, binding);
        }

        for id in &raw.seen_attestation_ids {
            validate_strict_ascii_token("AttestationId", id).map_err(serde::de::Error::custom)?;
        }
        for (tx, subj, att_id) in &raw.seen_tx_subject_attestor {
            validate_strict_ascii_token("TransactionId", tx).map_err(serde::de::Error::custom)?;
            PrincipalId::parse(subj).map_err(serde::de::Error::custom)?;
            PrincipalId::parse(att_id).map_err(serde::de::Error::custom)?;
        }
        for (tx_key, edge) in &raw.settlement_edges {
            validate_strict_ascii_token("TransactionId", tx_key)
                .map_err(serde::de::Error::custom)?;
            if tx_key != &edge.transaction_id {
                return Err(serde::de::Error::custom(format!(
                    "settlement_edges key '{tx_key}' != edge.transaction_id '{}'",
                    edge.transaction_id
                )));
            }
            edge.validate_canonical_fields()
                .map_err(serde::de::Error::custom)?;
        }

        let mut verified_seen_att_ids = raw.seen_attestation_ids;
        let mut verified_seen_tx_triples = raw.seen_tx_subject_attestor;
        let mut seen_in_vec_ids: BTreeSet<&str> = BTreeSet::new();
        let mut seen_in_vec_triples: BTreeSet<(&str, &str, &str)> = BTreeSet::new();

        for att in &raw.attestations {
            if !seen_in_vec_ids.insert(att.attestation_id.as_str()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate attestation_id '{}' in ReputationLedger snapshot",
                    att.attestation_id
                )));
            }
            if !seen_in_vec_triples.insert((
                att.transaction_id.as_str(),
                att.subject_agent_id.as_str(),
                att.attestor_agent_id.as_str(),
            )) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate (transaction_id, subject, attestor) tuple in ReputationLedger snapshot for '{}'",
                    att.transaction_id
                )));
            }
            verified_seen_att_ids.insert(att.attestation_id.clone());
            verified_seen_tx_triples.insert((
                att.transaction_id.clone(),
                att.subject_agent_id.clone(),
                att.attestor_agent_id.clone(),
            ));
            let subj =
                PrincipalId::parse(&att.subject_agent_id).map_err(serde::de::Error::custom)?;
            let attestor =
                PrincipalId::parse(&att.attestor_agent_id).map_err(serde::de::Error::custom)?;
            if subj == attestor {
                return Err(serde::de::Error::custom(
                    "self-rating attestation rejected in snapshot",
                ));
            }
            if att.tags.len() > MAX_ATTESTATION_TAGS {
                return Err(serde::de::Error::custom(format!(
                    "attestation '{}' exceeds MAX_ATTESTATION_TAGS ({MAX_ATTESTATION_TAGS})",
                    att.attestation_id
                )));
            }
            if att.rating_bps > MAX_RATING_BPS {
                return Err(serde::de::Error::custom(format!(
                    "attestation '{}' rating_bps ({}) exceeds MAX_RATING_BPS ({MAX_RATING_BPS})",
                    att.attestation_id, att.rating_bps
                )));
            }
            let subject_binding = ledger.bindings.get(subj.as_str()).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "unregistered subject '{subj}' in ReputationLedger snapshot"
                ))
            })?;
            let attestor_binding = ledger.bindings.get(attestor.as_str()).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "unregistered attestor '{attestor}' in ReputationLedger snapshot"
                ))
            })?;
            if subject_binding.principal_company_id == attestor_binding.principal_company_id {
                return Err(serde::de::Error::custom(
                    "same-company self-attestation rejected in ReputationLedger snapshot",
                ));
            }
            let attestor_vk = attestor_binding
                .verifying_key_bytes()
                .map_err(serde::de::Error::custom)?;
            if let Err(primary_err) = att.verify_signature(&attestor_vk) {
                let verified_historical = ledger
                    .historical_verifying_keys
                    .get(attestor.as_str())
                    .is_some_and(|hist_set| {
                        hist_set.iter().any(|vk_hex| {
                            decode_ed25519_verifying_key_hex(vk_hex)
                                .is_ok_and(|(hist_vk, _)| att.verify_signature(&hist_vk).is_ok())
                        })
                    });
                if !verified_historical {
                    return Err(serde::de::Error::custom(primary_err));
                }
            }
        }

        for (subj, tag, ev) in &raw.seen_slash_keys {
            PrincipalId::parse(subj).map_err(serde::de::Error::custom)?;
            if !tag.is_security_quarantine_tag() {
                return Err(serde::de::Error::custom(
                    "non-quarantine tag in seen_slash_keys snapshot",
                ));
            }
            validate_strict_ascii_token("EvidenceHash", ev).map_err(serde::de::Error::custom)?;
        }

        let mut verified_seen_slashes = raw.seen_slash_keys;
        let mut seen_in_vec_slashes: BTreeSet<(&str, ReputationTag, &str)> = BTreeSet::new();

        for slash in &raw.security_slashes {
            slash
                .validate_canonical_fields()
                .map_err(serde::de::Error::custom)?;
            if !seen_in_vec_slashes.insert((
                slash.subject_agent_id.as_str(),
                slash.tag,
                slash.evidence_hash.as_str(),
            )) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate security slash in ReputationLedger snapshot for '{}'",
                    slash.subject_agent_id
                )));
            }
            verified_seen_slashes.insert((
                slash.subject_agent_id.clone(),
                slash.tag,
                slash.evidence_hash.clone(),
            ));
            let (Some(slash_id), Some(kid), Some(jws)) = (
                slash.slash_id.as_ref(),
                slash.gate_signer_kid.as_ref(),
                slash.gate_detached_jws.as_ref(),
            ) else {
                return Err(serde::de::Error::custom(
                    "unsigned SecurityIncidentSlash rejected in ReputationLedger snapshot",
                ));
            };
            let gate_vk = ledger.trusted_gate_verifying_keys.get(kid).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "SecurityIncidentSlash in snapshot references untrusted gate_signer_kid '{kid}'"
                ))
            })?;
            let signed = SignedSecuritySlash {
                slash_id: slash_id.clone(),
                subject_agent_id: slash.subject_agent_id.clone(),
                subject_owner_epoch: slash.subject_owner_epoch,
                tag: slash.tag,
                evidence_hash: slash.evidence_hash.clone(),
                occurred_at_unix: slash.occurred_at_unix,
                gate_signer_kid: kid.clone(),
                gate_detached_jws: jws.clone(),
            };
            signed
                .verify_signature(gate_vk)
                .map_err(serde::de::Error::custom)?;
        }

        if verified_seen_att_ids.len() > MAX_ATTESTATIONS_TOTAL
            || verified_seen_tx_triples.len() > MAX_ATTESTATIONS_TOTAL
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::attestations".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if verified_seen_slashes.len() > MAX_SECURITY_SLASHES {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::security_slashes".to_string(),
                    limit: MAX_SECURITY_SLASHES,
                },
            ));
        }

        ledger.attestations = raw.attestations;
        ledger.attestations_per_subject = per_subject_counts;
        ledger.seen_attestation_ids = verified_seen_att_ids;
        ledger.seen_tx_subject_attestor = verified_seen_tx_triples;
        ledger.settlement_edges = raw.settlement_edges;
        ledger.security_slashes = raw.security_slashes;
        ledger.seen_slash_keys = verified_seen_slashes;
        Ok(ledger)
    }
}
