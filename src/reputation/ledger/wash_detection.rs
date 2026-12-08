use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;

use crate::types::{CurrencyCode, PrincipalId};

use crate::reputation::*;

impl ReputationLedger {
    /// Runs bounded depth-limited simple-cycle DFS (`2 <= k <= 6`) from `subject_node` over a
    /// `30d`-window-aggregated directed graph (`outgoing`), enforcing $O(V + E)$ iterative
    /// directed 2-core peeling, `25%` flow conservation (`min_edge_flow * 10_000 >= max_edge_flow * 7_500`),
    /// reverse-BFS reachability pruning, direct binary-search cycle closure, per-vertex branching
    /// caps, and a shared total DFS step budget (`RT-29`, `RT-35`).
    pub(super) fn search_window_flow_conserving_cycles<'a>(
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
    pub(super) fn detect_wash_trading_for_agent(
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
}
