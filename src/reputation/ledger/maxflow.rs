use std::collections::VecDeque;

/// Residual edge in the deterministic `BTreeMap`-indexed Dinic Max-Flow Min-Cut network (`SOTA-12`).
#[derive(Debug, Clone)]
pub(super) struct DinicFlowEdge {
    to: usize,
    rev: usize,
    cap: u128,
}

/// Pure, deterministic Dinic Max-Flow Min-Cut solver ($O(E \sqrt{V})$ / $O(V^2 E)$) bounding
/// positive reputation gain by verified KYA anchor trust flow (`arXiv:2611.05586`, `SOTA-12`).
#[derive(Debug, Clone)]
pub(super) struct DinicMaxFlow {
    adj: Vec<Vec<DinicFlowEdge>>,
}

impl DinicMaxFlow {
    #[must_use]
    pub(super) fn with_nodes(node_count: usize) -> Self {
        Self {
            adj: vec![Vec::new(); node_count],
        }
    }

    pub(super) fn add_directed_edge(&mut self, from: usize, to: usize, cap: u128) {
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

    pub(super) fn bfs_level_graph(&self, source: usize, sink: usize, level: &mut [i32]) -> bool {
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

    pub(super) fn dfs_blocking_flow(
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

    pub(super) fn max_flow(&mut self, source: usize, sink: usize) -> u128 {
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
