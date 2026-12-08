mod ingestion;
mod maxflow;
mod scoring;
mod serde_hardened;
mod wash_detection;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::attestation::Ed25519Identity;
use crate::error::WebMcpGateError;
use crate::types::{CompanyId, PrincipalId};
use crate::verified_kernel::capabilities::VerifiedReputationMutation;

use super::attestations::{SettlementEdge, SettlementEpochBinding};
use super::fx::FxRateTable;
use super::kya::validate_revocation_reason;
use super::*;

/// Historical ownership epoch record tracking when a principal transitioned to `(epoch, company_id)`
/// so held-back pre-transfer receipts cannot be laundered as post-transfer positive boosts (`RT2-31`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct OwnerEpochRecord {
    pub(super) epoch: u64,
    #[serde(alias = "company_id")]
    pub(super) company_id: String,
    #[serde(default, alias = "started_at_unix")]
    pub(super) started_at_unix: u64,
}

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


/// slashes, rolling-window `2 <= k <= 6` flow-conserving wash-trading cycle detection, and
/// `SOTA-12` Dinic Max-Flow Min-Cut Sybil trust bounding (`RT-05`, `RT-06`, `RT-29`, `SOTA-01`, `SOTA-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LedgerCapacityLimits {
    pub(super) max_principals: usize,
    pub(super) max_attestations_total: usize,
    pub(super) max_attestations_per_subject: usize,
    pub(super) max_security_slashes: usize,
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
pub(super) fn prune_directed_2_core<'a>(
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
    pub(super) trusted_gate_verifying_keys: BTreeMap<String, [u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fx_rate_table: Option<FxRateTable>,
    pub(super) bindings: BTreeMap<String, AgentPrincipalBinding>,
    #[serde(skip)]
    pub(super) active_verifying_keys: BTreeMap<[u8; 32], String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) historical_verifying_keys: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) owner_epoch_history: BTreeMap<String, Vec<OwnerEpochRecord>>,
    pub(super) revoked_registry: RevokedAgentRegistry,
    pub(super) attestations: Vec<ReputationAttestation>,
    #[serde(skip)]
    pub(super) attestations_per_subject: BTreeMap<String, usize>,
    pub(super) seen_attestation_ids: BTreeSet<String>,
    pub(super) seen_tx_subject_attestor: BTreeSet<(String, String, String)>,
    pub(super) settlement_edges: BTreeMap<String, SettlementEdge>,
    pub(super) security_slashes: Vec<SecurityIncidentSlash>,
    pub(super) seen_slash_keys: BTreeSet<(String, ReputationTag, String)>,
    #[serde(skip)]
    pub(super) capacity_limits: LedgerCapacityLimits,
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

    /// Verifies and installs a gate-signed, TTL-bounded [`FxRateTable`] against
    /// `self.trusted_gate_verifying_keys` as of `now_unix` (`RT2-49`).
    ///
    /// Fails closed if `trusted_gate_verifying_keys` is empty, `gate_signer_kid` is untrusted,
    /// the Ed25519 JWS signature or `typ` (`webmcp-fx-rate-table+jws`) is invalid, or the table
    /// is future-dated / expired (`now_unix >= expires_at_unix`).
    pub fn install_signed_fx_rate_table(
        &mut self,
        table: FxRateTable,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if self.trusted_gate_verifying_keys.is_empty() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "ReputationLedger has zero trusted_gate_verifying_keys configured for FxRateTable"
                    .to_string(),
            ));
        }
        let gate_vk = self
            .trusted_gate_verifying_keys
            .get(&table.gate_signer_kid)
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "untrusted FxRateTable gate_signer_kid '{}'",
                    table.gate_signer_kid
                ))
            })?;
        table.verify_signature_at(gate_vk, now_unix)?;
        self.fx_rate_table = Some(table);
        Ok(())
    }

    /// Returns the currently installed gate-signed [`FxRateTable`], if any (`RT2-49`).
    #[must_use]
    pub fn fx_rate_table(&self) -> Option<&FxRateTable> {
        self.fx_rate_table.as_ref()
    }

    /// Strictly converts `amount_minor` in `currency` to micro-USD (`10^-6 USD`) as of `now_unix`,
    /// requiring a fresh, gate-signed [`FxRateTable`] for all non-USD currencies (`RT2-49`).
    pub fn strict_settlement_to_micro_usd(
        &self,
        amount_minor: u64,
        currency: CurrencyCode,
        now_unix: u64,
    ) -> Result<u128, WebMcpGateError> {
        match currency {
            CurrencyCode::USD => Ok(u128::from(amount_minor).saturating_mul(10_000)),
            CurrencyCode::USDC => Ok(u128::from(amount_minor)),
            non_usd => {
                let table = self.fx_rate_table.as_ref().ok_or_else(|| {
                    WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "no signed FxRateTable installed on ReputationLedger for non-USD currency {non_usd}"
                        ),
                    }
                })?;
                table.convert_to_micro_usd(amount_minor, non_usd, now_unix)
            }
        }
    }

    /// Converts a settlement edge amount to micro-USD using the installed verified [`FxRateTable`]
    /// when present (falling back to [`settlement_to_micro_usd`] when no table is installed).
    #[must_use]
    pub(super) fn convert_edge_micro_usd(&self, amount_minor: u64, currency: CurrencyCode) -> u128 {
        if let Some(table) = self.fx_rate_table.as_ref() {
            table
                .convert_unchecked_expiry(amount_minor, currency)
                .unwrap_or_else(|| settlement_to_micro_usd(amount_minor, currency))
        } else {
            settlement_to_micro_usd(amount_minor, currency)
        }
    }

    /// Resolves the settlement-time buyer company ID for `edge`, falling back to `bindings` (`RT2-31`).
    #[must_use]
    pub(super) fn resolve_edge_buyer_company<'a>(&'a self, edge: &'a SettlementEdge) -> &'a str {
        if let Some(co) = edge.buyer_company_id.as_deref() {
            return co;
        }
        self.bindings
            .get(edge.buyer_agent_id.as_str())
            .map_or(edge.buyer_agent_id.as_str(), |b| {
                b.principal_company_id.as_str()
            })
    }

    /// Resolves the settlement-time seller company ID for `edge`, falling back to `bindings` (`RT2-31`).
    #[must_use]
    pub(super) fn resolve_edge_seller_company<'a>(&'a self, edge: &'a SettlementEdge) -> &'a str {
        if let Some(co) = edge.seller_company_id.as_deref() {
            return co;
        }
        self.bindings
            .get(edge.seller_agent_id.as_str())
            .map_or(edge.seller_agent_id.as_str(), |b| {
                b.principal_company_id.as_str()
            })
    }

    /// Returns the timestamp when `agent_id` entered its current `principal_owner_epoch` (`RT2-31`),
    /// or `0` if no epoch transition timestamp has been recorded.
    #[must_use]
    pub(super) fn current_epoch_started_at_unix(&self, agent_id: &str, active_epoch: u64) -> u64 {
        self.owner_epoch_history
            .get(agent_id)
            .and_then(|hist| {
                hist.iter()
                    .rev()
                    .find(|rec| rec.epoch == active_epoch)
                    .map(|rec| rec.started_at_unix)
            })
            .unwrap_or(0)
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

        let initial_epoch = binding.principal_owner_epoch;
        let initial_company = binding.principal_company_id.clone();
        let key_str = agent_pid.into_inner();
        self.active_verifying_keys.insert(vk_bytes, key_str.clone());
        self.bindings.insert(key_str.clone(), binding);
        self.owner_epoch_history
            .entry(key_str)
            .or_default()
            .push(OwnerEpochRecord {
                epoch: initial_epoch,
                company_id: initial_company,
                started_at_unix: 0,
            });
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

    pub(super) fn apply_validated_epoch_transfer(
        &mut self,
        pid: &PrincipalId,
        company: CompanyId,
        new_vk_bytes: [u8; 32],
        normalized_vk_hex: String,
        expected_old_epoch: Option<u64>,
        transfer_at_unix: u64,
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
        // RT2-31: Enforce 1:1 key uniqueness across BOTH active bindings AND historical rotated keys
        // so an attacker can never roll back or cross-bind a previously rotated Ed25519 key!
        if let Some(existing_owner) = self
            .active_verifying_keys
            .get(&new_vk_bytes)
            .or_else(|| {
                self.bindings
                    .values()
                    .find_map(|b| (b.verifying_key_hex == normalized_vk_hex).then_some(&b.agent_id))
            })
            .or_else(|| {
                self.historical_verifying_keys
                    .iter()
                    .find_map(|(owner, hist)| hist.contains(&normalized_vk_hex).then_some(owner))
            })
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "new_vk_hex for '{pid}' is already bound (active or historical) to principal '{existing_owner}' (1:1 key uniqueness required)"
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

        let new_company_str = company.into_inner();
        binding.principal_owner_epoch = next_epoch;
        binding.principal_company_id = new_company_str.clone();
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
        let effective_transfer_ts = if transfer_at_unix > 0 {
            transfer_at_unix
        } else {
            self.latest_observed_unix()
        };
        let hist_slot = self
            .owner_epoch_history
            .entry(pid.as_str().to_string())
            .or_default();
        if hist_slot.len() < MAX_HISTORICAL_KEYS_PER_PRINCIPAL.saturating_add(1) {
            hist_slot.push(OwnerEpochRecord {
                epoch: next_epoch,
                company_id: new_company_str,
                started_at_unix: effective_transfer_ts,
            });
        }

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
            now_unix,
        )
    }

    /// Atomically transfers principal ownership of canonical `agent_id` (`PrincipalId::parse`) to
    /// `(new_company_id, new_vk_hex)` (`CompanyId::parse`), incrementing `principal_owner_epoch`,
    /// rejecting quarantined/revoked principals, resetting `kya_tier` to
    /// [`KyaVerificationTier::Unverified`], isolating prior positive score boosts, and carrying
    /// forward all negative/dispute/wash-trading debt (`RT-06`, `RT-29`).
    ///
    /// Prefer [`Self::transfer_principal_owner_signed`] in production paths to enforce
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
        self.apply_validated_epoch_transfer(&pid, company, new_vk_bytes, normalized_vk_hex, None, 0)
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

    pub(super) fn commit_verified_attestation(
        &mut self,
        _witness: VerifiedReputationMutation,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        dedup_key: (String, String, String),
        settlement_binding: Option<&SettlementEpochBinding>,
    ) {
        self.seen_attestation_ids
            .insert(attestation.attestation_id.clone());
        self.seen_tx_subject_attestor.insert(dedup_key);

        let buyer_owner_epoch = settlement_binding
            .map(|b| b.buyer_owner_epoch)
            .or_else(|| {
                self.bindings
                    .get(&receipt.buyer_agent_id)
                    .map(|b| b.principal_owner_epoch)
            });
        let seller_owner_epoch = settlement_binding
            .map(|b| b.seller_owner_epoch)
            .or_else(|| {
                self.bindings
                    .get(&receipt.merchant_id)
                    .map(|b| b.principal_owner_epoch)
            });
        let buyer_company_id = Some(
            settlement_binding
                .map_or_else(
                    || receipt.buyer_company_id.clone(),
                    |b| b.buyer_company_id.clone(),
                ),
        );
        let seller_company_id = settlement_binding
            .map(|b| b.merchant_company_id.clone())
            .or_else(|| {
                self.bindings
                    .get(&receipt.merchant_id)
                    .map(|b| b.principal_company_id.clone())
            });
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
                if existing.buyer_company_id.is_none() {
                    existing.buyer_company_id = buyer_company_id.clone();
                }
                if existing.seller_company_id.is_none() {
                    existing.seller_company_id = seller_company_id.clone();
                }
            })
            .or_insert_with(|| SettlementEdge {
                transaction_id: receipt.transaction_id.clone(),
                buyer_agent_id: receipt.buyer_agent_id.clone(),
                seller_agent_id: receipt.merchant_id.clone(),
                buyer_company_id,
                seller_company_id,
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

    pub(super) fn commit_verified_security_slash(
        &mut self,
        _witness: VerifiedReputationMutation,
        record: SecurityIncidentSlash,
        dedup_key: (String, ReputationTag, String),
    ) {
        self.seen_slash_keys.insert(dedup_key);
        self.security_slashes.push(record);
    }
}
