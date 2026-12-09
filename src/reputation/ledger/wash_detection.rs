use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;

use crate::types::{CurrencyCode, PrincipalId};

use crate::reputation::*;

/// Result of unified micro-USD wash-trading screening (`RT2-30`).
#[derive(Debug, Clone, Default)]
pub(in crate::reputation) struct WashDetectionResult {
    pub(in crate::reputation) cycles: Vec<Vec<String>>,
    pub(in crate::reputation) circular_tx_ids: BTreeSet<String>,
    pub(in crate::reputation) flagged: bool,
    #[cfg(test)]
    pub(in crate::reputation) scc_flagged: bool,
}

/// Iterative Tarjan Strongly Connected Components ($O(V + E)$) over a deterministic `BTreeMap`
/// directed graph (`RT2-30`). Returns all SCCs containing at least `2` vertices.
pub(super) fn tarjan_nontrivial_sccs<'a>(
    outgoing: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
) -> Vec<BTreeSet<&'a str>> {
    let mut nodes: Vec<&'a str> = Vec::new();
    let mut node_to_idx: BTreeMap<&'a str, usize> = BTreeMap::new();
    for (&u, nbrs) in outgoing {
        if !node_to_idx.contains_key(u) {
            let idx = nodes.len();
            nodes.push(u);
            node_to_idx.insert(u, idx);
        }
        for &(v, flow) in nbrs {
            if flow > 0 && !node_to_idx.contains_key(v) {
                let idx = nodes.len();
                nodes.push(v);
                node_to_idx.insert(v, idx);
            }
        }
    }

    let n = nodes.len();
    if n < 2 {
        return Vec::new();
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (&u, nbrs) in outgoing {
        let Some(&u_idx) = node_to_idx.get(u) else {
            continue;
        };
        if let Some(slot) = adj.get_mut(u_idx) {
            for &(v, flow) in nbrs {
                if u != v
                    && flow > 0
                    && let Some(&v_idx) = node_to_idx.get(v)
                {
                    slot.push(v_idx);
                }
            }
        }
    }

    let mut index_counter: usize = 0;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut sccs: Vec<BTreeSet<&'a str>> = Vec::new();

    for start in 0..n {
        if indices.get(start).copied().flatten().is_some() {
            continue;
        }
        if let Some(slot) = indices.get_mut(start) {
            *slot = Some(index_counter);
        }
        if let Some(slot) = lowlink.get_mut(start) {
            *slot = index_counter;
        }
        index_counter = index_counter.saturating_add(1);
        tarjan_stack.push(start);
        if let Some(slot) = on_stack.get_mut(start) {
            *slot = true;
        }
        call_stack.push((start, 0));

        while let Some((v, next_pos)) = call_stack.pop() {
            let nbr_len = adj.get(v).map_or(0, Vec::len);
            if next_pos < nbr_len {
                call_stack.push((v, next_pos.saturating_add(1)));
                let Some(&w) = adj.get(v).and_then(|list| list.get(next_pos)) else {
                    continue;
                };
                if indices.get(w).copied().flatten().is_none() {
                    if let Some(slot) = indices.get_mut(w) {
                        *slot = Some(index_counter);
                    }
                    if let Some(slot) = lowlink.get_mut(w) {
                        *slot = index_counter;
                    }
                    index_counter = index_counter.saturating_add(1);
                    tarjan_stack.push(w);
                    if let Some(slot) = on_stack.get_mut(w) {
                        *slot = true;
                    }
                    call_stack.push((w, 0));
                } else if on_stack.get(w).copied().unwrap_or(false)
                    && let Some(w_idx) = indices.get(w).copied().flatten()
                    && let Some(v_low) = lowlink.get_mut(v)
                {
                    *v_low = (*v_low).min(w_idx);
                }
            } else {
                // Finished exploring all outgoing edges of `v`.
                let v_low = lowlink.get(v).copied().unwrap_or(0);
                if let Some(&(parent, _)) = call_stack.last()
                    && let Some(p_low) = lowlink.get_mut(parent)
                {
                    *p_low = (*p_low).min(v_low);
                }
                if indices.get(v).copied().flatten() == Some(v_low) {
                    let mut comp = BTreeSet::new();
                    while let Some(w) = tarjan_stack.pop() {
                        if let Some(slot) = on_stack.get_mut(w) {
                            *slot = false;
                        }
                        if let Some(&label) = nodes.get(w) {
                            comp.insert(label);
                        }
                        if w == v {
                            break;
                        }
                    }
                    if comp.len() >= 2 {
                        sccs.push(comp);
                    }
                }
            }
        }
    }

    sccs
}

/// Reconstructs a shortest directed cycle passing through `subject_node` restricted to `scc_nodes`
/// using BFS ($O(V + E)$), returning a canonicalized cycle vector (`RT2-30`).
fn shortest_cycle_in_scc<'a>(
    subject_node: &'a str,
    scc_nodes: &BTreeSet<&'a str>,
    outgoing: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
) -> Option<Vec<String>> {
    let mut parent: BTreeMap<&'a str, &'a str> = BTreeMap::new();
    let mut queue: VecDeque<&'a str> = VecDeque::new();

    if let Some(nbrs) = outgoing.get(subject_node) {
        for &(next, flow) in nbrs {
            if flow > 0
                && next != subject_node
                && scc_nodes.contains(next)
                && !parent.contains_key(next)
            {
                parent.insert(next, subject_node);
                queue.push_back(next);
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        let Some(nbrs) = outgoing.get(curr) else {
            continue;
        };
        for &(next, flow) in nbrs {
            if flow == 0 || !scc_nodes.contains(next) {
                continue;
            }
            if next == subject_node {
                let mut rev_path: Vec<&'a str> = vec![curr];
                let mut walk = curr;
                while let Some(&prev) = parent.get(walk) {
                    rev_path.push(prev);
                    if prev == subject_node {
                        break;
                    }
                    walk = prev;
                }
                rev_path.reverse();
                return Some(canonicalize_cycle(&rev_path));
            }
            if !parent.contains_key(next) {
                parent.insert(next, curr);
                queue.push_back(next);
            }
        }
    }
    None
}

impl ReputationLedger {
    /// Selects deterministic rolling windows of span `window_secs` covering all `incident_times`
    /// and returns them in **newest-first** order (`RT2-30`).
    fn build_newest_first_windows(
        all_times: &BTreeSet<u64>,
        incident_times: &BTreeSet<u64>,
        min_t: u64,
        max_t: u64,
        window_secs: u64,
    ) -> Vec<u64> {
        if incident_times.is_empty() {
            return Vec::new();
        }
        let mut selected = if max_t.saturating_sub(min_t) <= window_secs {
            vec![max_t]
        } else {
            let all_vec: Vec<u64> = all_times.iter().copied().collect();
            let mut windows = Vec::new();
            let mut covered_until: Option<u64> = None;
            for &t in incident_times {
                if let Some(cu) = covered_until
                    && t <= cu
                {
                    continue;
                }
                let target_end = t.saturating_add(window_secs);
                let anchor = all_vec
                    .iter()
                    .copied()
                    .rev()
                    .find(|&candidate| candidate <= target_end && candidate >= t)
                    .unwrap_or(t);
                windows.push(anchor);
                covered_until = Some(anchor);
            }
            if let Some(&last_inc) = incident_times.iter().next_back()
                && windows.last().copied() != Some(last_inc)
            {
                windows.push(last_inc);
            }
            windows
        };
        // RT2-30: Scan newest windows first so older decoy traffic cannot starve recent ring checks.
        selected.reverse();
        selected
    }

    /// Screens the directed 2-core of `outgoing` using $O(V + E)$ Tarjan SCC + vertex flow-balance
    /// conservation + internal-to-total SCC volume ratio (`RT2-30`).
    ///
    /// Catches long cycles (`k > 6`), diamond/smurfed split-flow rings, up-to-50% kickback rings,
    /// and 31–90d slow-burn rings that evade fixed-length `k <= 6` simple-cycle DFS.
    pub(super) fn screen_tarjan_scc_flow_conservation<'a>(
        subject_node: &'a str,
        outgoing: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
        pair_txs: &BTreeMap<(&'a str, &'a str), Vec<&'a str>>,
        cycles: &mut BTreeSet<Vec<String>>,
        circular_tx_ids: &mut BTreeSet<String>,
    ) -> bool {
        let (core_out, core_rev) = prune_directed_2_core(outgoing);
        if !core_out.contains_key(subject_node) || !core_rev.contains_key(subject_node) {
            return false;
        }

        let sccs = tarjan_nontrivial_sccs(&core_out);
        let Some(subject_scc) = sccs.into_iter().find(|comp| comp.contains(subject_node)) else {
            return false;
        };

        let mut in_scc_flow: BTreeMap<&'a str, u128> = BTreeMap::new();
        let mut out_scc_flow: BTreeMap<&'a str, u128> = BTreeMap::new();
        let mut internal_flow: u128 = 0;
        let mut external_flow: u128 = 0;

        for (&u, nbrs) in outgoing {
            let u_in = subject_scc.contains(u);
            for &(v, flow) in nbrs {
                if u == v || flow == 0 {
                    continue;
                }
                let v_in = subject_scc.contains(v);
                if u_in && v_in {
                    internal_flow = internal_flow.saturating_add(flow);
                    let out_slot = out_scc_flow.entry(u).or_insert(0);
                    *out_slot = out_slot.saturating_add(flow);
                    let in_slot = in_scc_flow.entry(v).or_insert(0);
                    *in_slot = in_slot.saturating_add(flow);
                } else if u_in || v_in {
                    external_flow = external_flow.saturating_add(flow);
                }
            }
        }

        let total_incident = internal_flow.saturating_add(external_flow);
        if total_incident == 0
            || internal_flow.saturating_mul(DINIC_BPS_DENOM)
                < total_incident.saturating_mul(SCC_INTERNAL_VOLUME_RATIO_MIN_BPS)
        {
            return false;
        }

        let is_vertex_conserved = |node: &str| -> bool {
            let in_f = in_scc_flow.get(node).copied().unwrap_or(0);
            let out_f = out_scc_flow.get(node).copied().unwrap_or(0);
            let min_f = in_f.min(out_f);
            let max_f = in_f.max(out_f);
            max_f > 0
                && min_f.saturating_mul(DINIC_BPS_DENOM)
                    >= max_f.saturating_mul(SCC_VERTEX_FLOW_CONSERVATION_MIN_BPS)
        };

        if !is_vertex_conserved(subject_node) {
            return false;
        }

        let conserved_count = subject_scc
            .iter()
            .filter(|&&node| is_vertex_conserved(node))
            .count();
        if conserved_count < 2 {
            return false;
        }

        if cycles.len() < MAX_REPORTED_WASH_CYCLES {
            if let Some(rep_cycle) = shortest_cycle_in_scc(subject_node, &subject_scc, &core_out) {
                cycles.insert(rep_cycle);
            } else {
                let mut fallback: Vec<String> =
                    subject_scc.iter().map(|s| (*s).to_string()).collect();
                if let Some(first) = fallback.first().cloned() {
                    fallback.push(first);
                }
                cycles.insert(fallback);
            }
        }

        for (&u, nbrs) in outgoing {
            if !subject_scc.contains(u) {
                continue;
            }
            for &(v, flow) in nbrs {
                if u != v
                    && flow > 0
                    && subject_scc.contains(v)
                    && let Some(tx_list) = pair_txs.get(&(u, v))
                {
                    for &tx_id in tx_list {
                        circular_tx_ids.insert(tx_id.to_string());
                    }
                }
            }
        }
        true
    }

    /// Runs fail-closed bounded depth-limited simple-cycle DFS (`2 <= k <= 6`) from `subject_node`
    /// over a `30d`-window-aggregated directed graph (`outgoing`), enforcing $O(V + E)$ iterative
    /// directed 2-core peeling, `25%` flow conservation, reverse-BFS reachability pruning, direct
    /// binary-search cycle closure, per-vertex branching caps, and fail-closed step ceilings
    /// (`RT-29`, `RT-35`, `RT2-30`).
    ///
    /// Returns `true` if the DFS step budget was exhausted before completing the search (fail-closed).
    pub(in crate::reputation) fn search_window_flow_conserving_cycles<'a>(
        subject_node: &'a str,
        outgoing: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
        pair_txs: &BTreeMap<(&'a str, &'a str), Vec<&'a str>>,
        cycles: &mut BTreeSet<Vec<String>>,
        circular_tx_ids: &mut BTreeSet<String>,
        total_dfs_steps: &mut usize,
    ) -> bool {
        if cycles.len() >= MAX_REPORTED_WASH_CYCLES || !outgoing.contains_key(subject_node) {
            return false;
        }

        // 0. O(V + E) iterative directed 2-core pruning eliminates all trees/DAG leaves & roots.
        let (core_out, core_rev) = prune_directed_2_core(outgoing);
        if !core_out.contains_key(subject_node) || !core_rev.contains_key(subject_node) {
            return false;
        }

        // RT2-30: If total DFS budget is already exhausted on a live 2-core vertex, fail closed!
        if *total_dfs_steps >= MAX_WASH_TOTAL_DFS_STEPS {
            Self::taint_subject_core_edges(
                subject_node,
                &core_out,
                &core_rev,
                pair_txs,
                circular_tx_ids,
            );
            return true;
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
            return false;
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
            budget_exhausted: bool,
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
            if ctx.cycles.len() >= MAX_REPORTED_WASH_CYCLES {
                return;
            }
            if ctx.window_steps >= MAX_WASH_DFS_STEPS_PER_WINDOW
                || *ctx.total_steps >= MAX_WASH_TOTAL_DFS_STEPS
            {
                ctx.budget_exhausted = true;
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
                    ctx.budget_exhausted = true;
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
                if ctx.cycles.len() >= MAX_REPORTED_WASH_CYCLES {
                    break;
                }
                if ctx.window_steps >= MAX_WASH_DFS_STEPS_PER_WINDOW
                    || *ctx.total_steps >= MAX_WASH_TOTAL_DFS_STEPS
                {
                    ctx.budget_exhausted = true;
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
            budget_exhausted: false,
        };
        dfs_visit(&mut ctx, subject_node, &mut path, &mut visited, 0, 0);

        if ctx.budget_exhausted {
            Self::taint_subject_core_edges(
                subject_node,
                &core_out,
                &core_rev,
                pair_txs,
                ctx.circular_tx_ids,
            );
        }
        ctx.budget_exhausted
    }

    fn taint_subject_core_edges<'a>(
        subject_node: &'a str,
        core_out: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
        core_rev: &BTreeMap<&'a str, Vec<&'a str>>,
        pair_txs: &BTreeMap<(&'a str, &'a str), Vec<&'a str>>,
        circular_tx_ids: &mut BTreeSet<String>,
    ) {
        if let Some(nbrs) = core_out.get(subject_node) {
            for &(v, _) in nbrs {
                if let Some(txs) = pair_txs.get(&(subject_node, v)) {
                    for &tx in txs {
                        circular_tx_ids.insert(tx.to_string());
                    }
                }
            }
        }
        if let Some(preds) = core_rev.get(subject_node) {
            for &u in preds {
                if let Some(txs) = pair_txs.get(&(u, subject_node)) {
                    for &tx in txs {
                        circular_tx_ids.insert(tx.to_string());
                    }
                }
            }
        }
    }

    /// Unified micro-USD wash-trading detector (`RT-29`, `RT2-30`):
    /// 1. Aggregates ALL currencies (`USD`, `USDC`, `EUR`, `GBP`, `JPY`, `KWD`) into a single
    ///    FX-normalized micro-USD graph so cross-currency `USD -> EUR -> A` rings are detected.
    /// 2. Scans rolling `30d` windows newest-first with separate fail-closed DFS budgets for
    ///    agent-level and company-level graphs.
    /// 3. Runs $O(V + E)$ Tarjan SCC + vertex flow-conservation + internal-to-external volume
    ///    ratio screening across both `30d` rolling windows and `90d` macro windows to detect
    ///    long cycles (`k > 6`), diamond split-flow rings, kickback rings, and slow-burn rings.
    pub(in crate::reputation) fn detect_wash_trading_for_agent_detailed(
        &self,
        subject_agent_id: &PrincipalId,
        subject_owner_epoch: u64,
    ) -> WashDetectionResult {
        let subject_str = subject_agent_id.as_str();
        let subject_company = self
            .bindings
            .get(subject_str)
            .map(|b| b.principal_company_id.as_str());

        let active_edges: Vec<(&SettlementEdge, u128)> = self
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
                let micro = self.convert_edge_micro_usd(edge.amount_minor, code);
                if micro == 0 {
                    return None;
                }
                Some((edge, micro))
            })
            .collect();

        if active_edges.is_empty() {
            return WashDetectionResult::default();
        }

        let mut min_t = u64::MAX;
        let mut max_t = 0_u64;
        let mut incident_times: BTreeSet<u64> = BTreeSet::new();
        let mut all_times: BTreeSet<u64> = BTreeSet::new();

        for &(edge, _) in &active_edges {
            min_t = min_t.min(edge.settled_at_unix);
            max_t = max_t.max(edge.settled_at_unix);
            all_times.insert(edge.settled_at_unix);
            let is_incident = edge.buyer_agent_id == subject_str
                || edge.seller_agent_id == subject_str
                || subject_company.is_some_and(|co| {
                    let b_co = self.resolve_edge_buyer_company(edge);
                    let s_co = self.resolve_edge_seller_company(edge);
                    b_co == co || s_co == co
                });
            if is_incident {
                incident_times.insert(edge.settled_at_unix);
            }
        }
        if incident_times.is_empty() {
            return WashDetectionResult::default();
        }

        let has_multi_agent_companies = {
            let mut seen_cos: BTreeSet<&str> = BTreeSet::new();
            self.bindings
                .values()
                .any(|b| !seen_cos.insert(b.principal_company_id.as_str()))
        };

        let mut cycles: BTreeSet<Vec<String>> = BTreeSet::new();
        let mut circular_tx_ids: BTreeSet<String> = BTreeSet::new();
        let mut agent_dfs_steps: usize = 0;
        let mut company_dfs_steps: usize = 0;
        let mut dfs_budget_exhausted = false;
        let mut scc_flagged = false;

        // Helper closure to build agent and company graphs for a `[win_start, win_end]` slice.
        let build_agent_graph = |win_start: u64, win_end: u64| {
            let mut agg_flow: BTreeMap<(&str, &str), u128> = BTreeMap::new();
            let mut pair_txs: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
            for &(edge, micro) in &active_edges {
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
            (outgoing, pair_txs)
        };

        let build_company_graph = |win_start: u64, win_end: u64| {
            let mut co_agg_flow: BTreeMap<(&str, &str), u128> = BTreeMap::new();
            let mut co_pair_txs: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
            for &(edge, micro) in &active_edges {
                if edge.settled_at_unix < win_start || edge.settled_at_unix > win_end {
                    continue;
                }
                let u_co = self.resolve_edge_buyer_company(edge);
                let v_co = self.resolve_edge_seller_company(edge);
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
            (co_out, co_pair_txs)
        };

        // Pass 1: 30-day rolling windows (newest-first) — bounded DFS (`2 <= k <= 6`) + Tarjan SCC.
        let windows_30d = Self::build_newest_first_windows(
            &all_times,
            &incident_times,
            min_t,
            max_t,
            WASH_ROLLING_WINDOW_SECS,
        );
        for win_end in windows_30d {
            let win_start = win_end.saturating_sub(WASH_ROLLING_WINDOW_SECS);
            let (outgoing, pair_txs) = build_agent_graph(win_start, win_end);

            let agent_exhausted = Self::search_window_flow_conserving_cycles(
                subject_str,
                &outgoing,
                &pair_txs,
                &mut cycles,
                &mut circular_tx_ids,
                &mut agent_dfs_steps,
            );
            dfs_budget_exhausted |= agent_exhausted;

            if Self::screen_tarjan_scc_flow_conservation(
                subject_str,
                &outgoing,
                &pair_txs,
                &mut cycles,
                &mut circular_tx_ids,
            ) {
                scc_flagged = true;
            }

            if has_multi_agent_companies && let Some(subj_co) = subject_company {
                let (co_out, co_pair_txs) = build_company_graph(win_start, win_end);
                let co_exhausted = Self::search_window_flow_conserving_cycles(
                    subj_co,
                    &co_out,
                    &co_pair_txs,
                    &mut cycles,
                    &mut circular_tx_ids,
                    &mut company_dfs_steps,
                );
                dfs_budget_exhausted |= co_exhausted;

                if Self::screen_tarjan_scc_flow_conservation(
                    subj_co,
                    &co_out,
                    &co_pair_txs,
                    &mut cycles,
                    &mut circular_tx_ids,
                ) {
                    scc_flagged = true;
                }
            }
        }

        // Pass 2: 90-day macro windows (newest-first) — Tarjan SCC + flow conservation for slow-burn
        // `31-90d` rings and multi-month smurfed/diamond rings (`RT2-30`).
        if max_t.saturating_sub(min_t) > WASH_ROLLING_WINDOW_SECS {
            let windows_90d = Self::build_newest_first_windows(
                &all_times,
                &incident_times,
                min_t,
                max_t,
                WASH_MACRO_WINDOW_SECS,
            );
            for win_end in windows_90d {
                let win_start = win_end.saturating_sub(WASH_MACRO_WINDOW_SECS);
                let (outgoing, pair_txs) = build_agent_graph(win_start, win_end);
                if Self::screen_tarjan_scc_flow_conservation(
                    subject_str,
                    &outgoing,
                    &pair_txs,
                    &mut cycles,
                    &mut circular_tx_ids,
                ) {
                    scc_flagged = true;
                }
                if has_multi_agent_companies && let Some(subj_co) = subject_company {
                    let (co_out, co_pair_txs) = build_company_graph(win_start, win_end);
                    if Self::screen_tarjan_scc_flow_conservation(
                        subj_co,
                        &co_out,
                        &co_pair_txs,
                        &mut cycles,
                        &mut circular_tx_ids,
                    ) {
                        scc_flagged = true;
                    }
                }
            }
        }

        if dfs_budget_exhausted && cycles.is_empty() {
            cycles.insert(vec![
                "__dfs_budget_exhausted__".to_string(),
                subject_str.to_string(),
            ]);
        }

        let flagged = !cycles.is_empty() || dfs_budget_exhausted || scc_flagged;
        WashDetectionResult {
            cycles: cycles.into_iter().collect(),
            circular_tx_ids,
            flagged,
            #[cfg(test)]
            scc_flagged,
        }
    }
}
