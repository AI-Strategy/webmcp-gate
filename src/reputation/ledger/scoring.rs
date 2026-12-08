use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use crate::error::WebMcpGateError;
use crate::types::{CurrencyCode, PrincipalId};
use crate::verified_kernel::compute_bounded_reputation_score;

use crate::reputation::*;
use super::maxflow::DinicMaxFlow;

impl ReputationLedger {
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

    pub(super) fn latest_observed_unix(&self) -> u64 {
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
