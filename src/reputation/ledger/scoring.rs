use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;

use crate::error::WebMcpGateError;
use crate::types::{CurrencyCode, PrincipalId};
use crate::verified_kernel::compute_bounded_reputation_score;

use super::maxflow::DinicMaxFlow;
use crate::reputation::*;

impl ReputationLedger {
    /// Computes the **`SOTA-12` / `RT2-30` Hop-Decayed Split-Node Dinic Max-Flow Min-Cut** Sybil
    /// trust cap (`0..=100` positive score points above `base_prior_score()`) for `subject` as of
    /// `now_unix` (`arXiv:2611.05586`, `RT-29`, `RT2-30`).
    ///
    /// Hardening guarantees (`RT2-30`):
    /// - Uses split-node vertices (`u_in -> u_out`) with bounded vertex capacities and out-degree
    ///   capacity splitting (`node_budget / out_deg(u)`) so a single anchor or relay cannot clone
    ///   full trust across multiple Sybil sinks.
    /// - Applies deterministic per-hop decay (`100%` at hop 1, `50%` at hop 2, `25%` at hop 3,
    ///   `0%` beyond hop 3) for strong KYA anchors (`VerifiedEnterpriseKyb`, `NetworkTokenizedTap`).
    /// - Strictly caps `DomainVerifiedDidWeb` anchors at `1` hop (direct counterparties only).
    /// - Restricts reversed seller-to-buyer KYB flow (`ReputationRole::Buyer` attestations) to
    ///   direct counterparties (`buyer_co == sink_company`) so Sybil buyers cannot launder a small
    ///   purchase from an honest KYB seller into transitive downstream trust.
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
            let u_co = self.resolve_edge_buyer_company(edge);
            let v_co = self.resolve_edge_seller_company(edge);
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
                let res =
                    self.detect_wash_trading_for_agent_detailed(&pid, binding.principal_owner_epoch);
                if res.flagged {
                    wash_flagged_principals.insert(aid.as_str());
                    all_circular_tx_ids.extend(res.circular_tx_ids);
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

        // 2. Collect strong KYA anchors (`VerifiedEnterpriseKyb` / `NetworkTokenizedTap`) and
        //    1-hop-capped `DomainVerifiedDidWeb` anchors (`C != sink_company`).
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
        let mut strong_anchor_cap: BTreeMap<&str, u128> = BTreeMap::new();
        let mut did_web_anchor_cap: BTreeMap<&str, u128> = BTreeMap::new();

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
            if tier_cap == 0 {
                continue;
            }
            match binding.kya_tier {
                KyaVerificationTier::VerifiedEnterpriseKyb
                | KyaVerificationTier::NetworkTokenizedTap => {
                    let slot = strong_anchor_cap.entry(co).or_insert(0);
                    if tier_cap > *slot {
                        *slot = tier_cap;
                    }
                }
                KyaVerificationTier::DomainVerifiedDidWeb => {
                    let slot = did_web_anchor_cap.entry(co).or_insert(0);
                    if tier_cap > *slot {
                        *slot = tier_cap;
                    }
                }
                KyaVerificationTier::Unverified => {}
            }
        }
        // Remove any company that also holds a strong anchor from the 1-hop-only did:web map.
        did_web_anchor_cap.retain(|co, _| !strong_anchor_cap.contains_key(co));
        if strong_anchor_cap.is_empty() && did_web_anchor_cap.is_empty() {
            return 0;
        }

        // 3. Aggregate verified, non-wash, non-disputed directed trust-flow capacities >= $10.00
        //    within the active 30d rolling window, capped per `(from_company, to_company)` pair.
        //    Also track global outgoing counterparties per company for out-degree splitting (`RT2-30`).
        let win_start = now_unix.saturating_sub(WASH_ROLLING_WINDOW_SECS);
        let mut pair_caps: BTreeMap<(&str, &str), u128> = BTreeMap::new();
        let mut out_targets: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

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
            if buyer_co == seller_co
                || wash_flagged_companies.contains(buyer_co)
                || wash_flagged_companies.contains(seller_co)
            {
                continue;
            }
            let Ok(code) = CurrencyCode::from_str(&edge.currency) else {
                continue;
            };
            let micro_usd = self.convert_edge_micro_usd(edge.amount_minor, code);
            if micro_usd < MIN_TRUST_SETTLEMENT_MICRO_USD {
                continue;
            }
            company_set.insert(buyer_co);
            company_set.insert(seller_co);
            out_targets.entry(buyer_co).or_default().insert(seller_co);
            let slot = pair_caps.entry((buyer_co, seller_co)).or_insert(0);
            *slot = slot
                .saturating_add(micro_usd)
                .min(MAX_COMPANY_PAIR_FLOW_MICRO_USD);
        }

        // Bilateral Buyer-role trust flow (`RT2-30` hardened):
        // Record ALL positive buyer targets into `out_targets[seller_co]` for accurate out-degree
        // capacity splitting, but ONLY emit reversed `seller_co -> buyer_co` flow capacity when
        // `buyer_co == sink_company` (direct counterparty only — prevents Sybil buyers from
        // laundering a purchase from an honest KYB seller into transitive downstream trust!).
        let mut direct_reversed_caps: BTreeMap<&str, u128> = BTreeMap::new();
        for att in &self.attestations {
            if att.subject_role != ReputationRole::Buyer
                || att.rating_bps <= NEUTRAL_RATING_BPS
                || att.tags.iter().any(|t| t.is_negative())
                || all_circular_tx_ids.contains(&att.transaction_id)
                || negative_tainted_txs.contains(att.transaction_id.as_str())
            {
                continue;
            }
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
            if buyer_co == seller_co
                || wash_flagged_companies.contains(buyer_co)
                || wash_flagged_companies.contains(seller_co)
            {
                continue;
            }
            let Ok(code) = CurrencyCode::from_str(&att.currency) else {
                continue;
            };
            let micro_usd = self.convert_edge_micro_usd(att.settlement_amount_minor, code);
            if micro_usd < MIN_TRUST_SETTLEMENT_MICRO_USD {
                continue;
            }
            out_targets.entry(seller_co).or_default().insert(buyer_co);
            if buyer_co == sink_company {
                company_set.insert(buyer_co);
                company_set.insert(seller_co);
                let slot = direct_reversed_caps.entry(seller_co).or_insert(0);
                *slot = slot
                    .saturating_add(micro_usd)
                    .min(MAX_COMPANY_PAIR_FLOW_MICRO_USD);
            }
        }

        // Merge direct-to-sink reversed caps into `pair_caps` so only direct counterparties receive
        // reversed buyer trust, never transitive hops.
        for (&seller_co, &rev_cap) in &direct_reversed_caps {
            let slot = pair_caps.entry((seller_co, sink_company)).or_insert(0);
            *slot = slot
                .saturating_add(rev_cap)
                .min(MAX_COMPANY_PAIR_FLOW_MICRO_USD);
        }

        if pair_caps.is_empty() {
            return 0;
        }

        // 4. Compute 1-hop direct flow from `DomainVerifiedDidWeb` anchors (`RT2-30`: capped at 1 hop).
        let mut did_web_direct_flow: u128 = 0;
        for (&did_co, &did_cap) in &did_web_anchor_cap {
            if let Some(&raw_direct_cap) = pair_caps.get(&(did_co, sink_company)) {
                let out_deg = out_targets
                    .get(did_co)
                    .map_or(1, BTreeSet::len)
                    .max(1) as u128;
                let split_cap = raw_direct_cap.min(did_cap / out_deg);
                did_web_direct_flow = did_web_direct_flow.saturating_add(split_cap);
            }
        }

        // 5. Compute BFS shortest hop distances from strong KYA anchors (`VerifiedEnterpriseKyb`,
        //    `NetworkTokenizedTap`) up to `DINIC_MAX_TRUST_HOPS` (`3`).
        let mut strong_hop_dist: BTreeMap<&str, usize> = BTreeMap::new();
        let mut bfs_q: VecDeque<&str> = VecDeque::new();
        let mut forward_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for &(u_co, v_co) in pair_caps.keys() {
            forward_adj.entry(u_co).or_default().push(v_co);
        }
        for &anchor_co in strong_anchor_cap.keys() {
            strong_hop_dist.insert(anchor_co, 0);
            bfs_q.push_back(anchor_co);
        }
        while let Some(u_co) = bfs_q.pop_front() {
            let u_d = strong_hop_dist.get(u_co).copied().unwrap_or(usize::MAX);
            if u_d >= DINIC_MAX_TRUST_HOPS {
                continue;
            }
            if let Some(nbrs) = forward_adj.get(u_co) {
                let next_d = u_d.saturating_add(1);
                for &v_co in nbrs {
                    if !strong_hop_dist.contains_key(v_co) {
                        strong_hop_dist.insert(v_co, next_d);
                        bfs_q.push_back(v_co);
                    }
                }
            }
        }

        // 6. Solve Split-Node Hop-Decayed Dinic Max-Flow from strong anchors to `sink_in`.
        let strong_flow_micro_usd = if let Some(&sink_hop) = strong_hop_dist.get(sink_company)
            && sink_hop <= DINIC_MAX_TRUST_HOPS
        {
            let mut company_to_ord: BTreeMap<&str, usize> = BTreeMap::new();
            for (offset, &co) in company_set.iter().enumerate() {
                company_to_ord.insert(co, offset);
            }
            let in_node = |ord: usize| -> usize { 1 + ord.saturating_mul(2) };
            let out_node = |ord: usize| -> usize { 2 + ord.saturating_mul(2) };

            let mut dinic = DinicMaxFlow::with_nodes(1 + company_set.len().saturating_mul(2));

            // Split-node vertex capacity edges `u_in -> u_out` (`RT2-30`).
            for (&co, &ord) in &company_to_ord {
                let v_cap = if co == sink_company {
                    u128::MAX
                } else if let Some(&a_cap) = strong_anchor_cap.get(co) {
                    a_cap
                } else if let Some(&hop) = strong_hop_dist.get(co) {
                    let decay = dinic_hop_decay_bps(hop);
                    MAX_COMPANY_PAIR_FLOW_MICRO_USD.saturating_mul(decay) / DINIC_BPS_DENOM
                } else {
                    0
                };
                if v_cap > 0 {
                    dinic.add_directed_edge(in_node(ord), out_node(ord), v_cap);
                }
            }

            // SuperSource `0 -> anchor_in`.
            for (&co, &a_cap) in &strong_anchor_cap {
                if let Some(&ord) = company_to_ord.get(co) {
                    dinic.add_directed_edge(0, in_node(ord), a_cap);
                }
            }

            // Directed inter-company edges `u_out -> v_in` with out-degree splitting & per-hop decay.
            for (&(u_co, v_co), &raw_cap) in &pair_caps {
                let Some(&u_hop) = strong_hop_dist.get(u_co) else {
                    continue;
                };
                if u_hop >= DINIC_MAX_TRUST_HOPS {
                    continue;
                }
                let Some(&u_ord) = company_to_ord.get(u_co) else {
                    continue;
                };
                let Some(&v_ord) = company_to_ord.get(v_co) else {
                    continue;
                };
                let out_deg = out_targets
                    .get(u_co)
                    .map_or(1, BTreeSet::len)
                    .max(1) as u128;
                let node_budget = strong_anchor_cap
                    .get(u_co)
                    .copied()
                    .unwrap_or(MAX_COMPANY_PAIR_FLOW_MICRO_USD);
                let split_cap = raw_cap.min(node_budget / out_deg);
                let edge_decay = dinic_hop_decay_bps(u_hop.saturating_add(1));
                let decayed_cap = split_cap.saturating_mul(edge_decay) / DINIC_BPS_DENOM;
                if decayed_cap > 0 {
                    dinic.add_directed_edge(out_node(u_ord), in_node(v_ord), decayed_cap);
                }
            }

            if let Some(&sink_ord) = company_to_ord.get(sink_company) {
                let raw_strong_flow = dinic.max_flow(0, in_node(sink_ord));
                // Enforce sink hop decay even when the min-cut bottleneck sits at hop 0->1.
                let sink_decay = dinic_hop_decay_bps(sink_hop);
                raw_strong_flow.saturating_mul(sink_decay) / DINIC_BPS_DENOM
            } else {
                0
            }
        } else {
            0
        };

        let max_flow_micro_usd = strong_flow_micro_usd.saturating_add(did_web_direct_flow);
        let flow_points = (max_flow_micro_usd / FLOW_PER_POINT_USD_MICRO).min(100);
        u32::try_from(flow_points).unwrap_or(100)
    }

    /// Computes total verified, non-wash, non-disputed, non-revoked settled volume (in micro-USD)
    /// paid by `buyer` (in their active `principal_owner_epoch`) over `[now_unix - window_secs, now_unix]`
    /// for `RT2-14` `InvoiceNetTerms` credit-exposure bounding.
    #[must_use]
    pub fn trailing_paid_upfront_micro_usd(
        &self,
        buyer: &PrincipalId,
        now_unix: u64,
        window_secs: u64,
    ) -> u128 {
        let (total, _) = self.trailing_buyer_paid_stats(buyer, now_unix, window_secs);
        total
    }

    /// Computes the trailing average settled order size (in micro-USD) for `buyer` over
    /// `[now_unix - window_secs, now_unix]` for `RT2-14` `> 2x` bust-out velocity HITL checks.
    #[must_use]
    pub fn trailing_average_order_micro_usd(
        &self,
        buyer: &PrincipalId,
        now_unix: u64,
        window_secs: u64,
    ) -> u128 {
        let (total, count) = self.trailing_buyer_paid_stats(buyer, now_unix, window_secs);
        total.checked_div(count).unwrap_or(0)
    }

    fn trailing_buyer_paid_stats(
        &self,
        buyer: &PrincipalId,
        now_unix: u64,
        window_secs: u64,
    ) -> (u128, u128) {
        if self.is_principal_revoked(buyer) || self.is_principal_quarantined(buyer) {
            return (0, 0);
        }
        let Some(buyer_binding) = self.bindings.get(buyer.as_str()) else {
            return (0, 0);
        };
        let wash =
            self.detect_wash_trading_for_agent_detailed(buyer, buyer_binding.principal_owner_epoch);
        if wash.flagged {
            return (0, 0);
        }
        let mut negative_txs: BTreeSet<&str> = BTreeSet::new();
        for att in &self.attestations {
            if att.rating_bps < NEUTRAL_RATING_BPS || att.tags.iter().any(|t| t.is_negative()) {
                negative_txs.insert(att.transaction_id.as_str());
            }
        }
        let win_start = now_unix.saturating_sub(window_secs);
        let mut total_micro: u128 = 0;
        let mut count: u128 = 0;
        for edge in self.settlement_edges.values() {
            if edge.buyer_agent_id != buyer.as_str()
                || edge.buyer_owner_epoch != Some(buyer_binding.principal_owner_epoch)
                || wash.circular_tx_ids.contains(&edge.transaction_id)
                || negative_txs.contains(edge.transaction_id.as_str())
            {
                continue;
            }
            if now_unix > 0
                && edge.settled_at_unix > 0
                && (edge.settled_at_unix > now_unix || edge.settled_at_unix < win_start)
            {
                continue;
            }
            let Ok(code) = CurrencyCode::from_str(&edge.currency) else {
                continue;
            };
            let micro = self.convert_edge_micro_usd(edge.amount_minor, code);
            if micro < MIN_TRUST_SETTLEMENT_MICRO_USD {
                continue;
            }
            total_micro = total_micro.saturating_add(micro);
            count = count.saturating_add(1);
        }
        (total_micro, count)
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

        let wash_res = self.detect_wash_trading_for_agent_detailed(principal, owner_epoch);
        let wash_trading_cycles = wash_res.cycles;
        let circular_tx_ids = wash_res.circular_tx_ids;
        let wash_trading_flagged = wash_res.flagged;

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
                    self.convert_edge_micro_usd(att.settlement_amount_minor, code)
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
