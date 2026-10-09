//! Builder initialization and derived graph facts.
use super::*;

impl<'a> Builder<'a> {
    pub(super) fn new(
        high: &'a HighFunc,
        overlay: Overlay,
        loops: Vec<Loop>,
        budget: Budget,
        ssa: Option<&'a SsaFunc>,
        code: Option<&'a dyn vect_analysis::CodeSource>,
    ) -> Self {
        let by_id = high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        let mut innermost = FxHashMap::default();
        for (i, lp) in loops.iter().enumerate() {
            for &n in &lp.nodes {
                match innermost.get(&n).copied() {
                    None => {
                        innermost.insert(n, i);
                    }
                    Some(j) if lp.nodes.len() < loops[j].nodes.len() => {
                        innermost.insert(n, i);
                    }
                    _ => {}
                }
            }
        }
        let small = small_tails(high, &overlay);
        let private = private_regions(high, &overlay);
        // Рёбра выхода из цикла ранним выходом не бывают: без такого ребра
        // из латча у цикла пропадал естественный выход, и постдоминатором
        // первой развилки тела становилась другая её рука (lua x64-O2
        // `str_format`: `if (c == '%')` сходился на разборе формата).
        let mut loop_exits: FxHashSet<(BlockId, BlockId)> = FxHashSet::default();
        for lp in &loops {
            for &n in &lp.nodes {
                for &s in overlay.succs(n) {
                    if !lp.nodes.contains(&s) {
                        loop_exits.insert((n, s));
                    }
                }
            }
        }
        let early = Early { small: &small, private: &private, loop_exits: &loop_exits };
        let (ipdom, doomed) = postdoms(high, &overlay, &early);
        let next_label = high.blocks.iter().map(|b| b.id.index() as u32 + 1).max().unwrap_or(0);
        Builder {
            high,
            overlay,
            loops,
            innermost,
            ipdom,
            doomed,
            meter: Meter::new(budget),
            st: Structured::empty(),
            exit_proofs: Vec::new(),
            by_id,
            leaves: FxHashMap::default(),
            seen: FxHashSet::default(),
            in_progress: FxHashSet::default(),
            diagnostics: Vec::new(),
            noted: ImageHashSet::default(),
            ssa,
            code,
            depth: 0,
            depth_capped: false,
            dup_left: dup_budget(high),
            loop_regions: FxHashMap::default(),
            loop_labels: FxHashMap::default(),
            next_label,
            joins: FxHashMap::default(),
            switch_bodies: FxHashMap::default(),
            early_depth: 0,
            side: 0,
            building_loops: FxHashSet::default(),
            loop_conts: FxHashMap::default(),
            switch_loops: Vec::new(),
            small,
            private,
            loop_exits,
            var_defs: std::cell::OnceCell::new(),
            dispatch_memo: FxHashMap::default(),
            ssa_view: std::cell::OnceCell::new(),
            ktrue: std::cell::OnceCell::new(),
            phi_at: std::cell::OnceCell::new(),
        }
    }
}
