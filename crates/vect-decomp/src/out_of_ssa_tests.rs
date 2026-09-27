//! Внутренние тесты выхода из SSA: подъём копий рёбер ([`Cx::place`])
//! против прежнего обхода по всем путям.

use super::*;
use crate::high::HighBlock;

/// Прежний [`Cx::place`] (до RV-E): обход по всем путям, без `lifted`.
/// Экспоненциален на лестнице ромбов — только малые входы.
fn place_all_paths(
    cx: &Cx<'_>,
    p: usize,
    a: VarId,
    by_phi: &ByPhi,
    plan: &mut Vec<(usize, VarId)>,
    path: &mut Vec<usize>,
) -> Option<()> {
    let blk = &cx.high.blocks[p];
    let empty = blk.stmts.iter().all(|s| matches!(s, Stmt::Branch { .. } | Stmt::Return { .. }));
    let printed = cx.leaves.contains(&p) || cx.opaque.contains(&p);
    if printed || !empty || cx.pred[p].is_empty() || path.contains(&p) || path.len() >= 64 {
        plan.push((p, a));
        return Some(());
    }
    let own_phi = cx.high.phi_blocks.iter().any(|&(x, bb)| x == a && bb == blk.id);
    path.push(p);
    for &pp in &cx.pred[p] {
        let a2 = if !own_phi {
            a
        } else if pp == cx.nb {
            return None;
        } else {
            let ppid = cx.high.blocks[pp].id;
            *by_phi.get(&a)?.get(&ppid)?
        };
        if pp == cx.nb {
            plan.push((cx.nb, a2));
        } else {
            place_all_paths(cx, pp, a2, by_phi, plan, path)?;
        }
    }
    path.pop();
    Some(())
}

/// Прежний [`Cx::edge_plan`] поверх [`place_all_paths`].
fn edge_plan_all_paths(
    cx: &Cx<'_>,
    v: VarId,
    b: usize,
    by_phi: &ByPhi,
) -> Option<Vec<(usize, VarId)>> {
    let args = by_phi.get(&v)?;
    let mut plan = Vec::new();
    for &p in &cx.pred[b] {
        if p == cx.nb {
            return None;
        }
        let &a = args.get(&cx.high.blocks[p].id)?;
        if !cx.value_var(a) && cx.machine_input(a).is_none() {
            return None;
        }
        place_all_paths(cx, p, a, by_phi, &mut plan, &mut Vec::new())?;
    }
    plan.sort_unstable_by_key(|&(s, a)| (s, a.0));
    plan.dedup();
    if plan.iter().any(|&(_, a)| !cx.value_var(a) && cx.machine_input(a).is_none()) {
        return None;
    }
    if plan.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    Some(plan)
}

/// Детерминированный генератор (LCG) — без зависимости `rand`.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

/// Заготовка функции: блоки по номерам, рёбра, пустые/непустые, листья.
struct Shape {
    n: usize,
    succs: Vec<Vec<usize>>,
    /// Блок с оператором (не пустой).
    full: Vec<bool>,
    /// Блок — лист дерева регионов.
    leaf: Vec<bool>,
}

/// Собранная функция: High, дерево, φ `p` в последнем блоке, её аргументы.
struct Built {
    high: HighFunc,
    st: Structured,
    phi: VarId,
    /// Аргументы-значения (присвоены в блоке 0).
    vals: [VarId; 2],
}

fn slot() -> u64 {
    Abi::for_bits(64).int_args[0].offset
}

fn ids(n: usize) -> Vec<BlockId> {
    let mut out = Vec::with_capacity(n);
    let mut id = BlockId::after([]);
    for _ in 0..n {
        out.push(id);
        id = id.next();
    }
    out
}

/// Функция по заготовке: блок 0 — вход (`a0 = 1; a1 = 2`), последний —
/// блок φ `p` (`return p`). `inner` — φ `q` в пустом блоке и её аргументы
/// по предшественникам; `args` — аргумент `p` по номеру предшественника
/// (`None` — у ребра аргумента нет). Аргументы: 0, 1 — `a0`, `a1`; 2 — `q`.
fn build_fn(
    shape: &Shape,
    inner: Option<(usize, Vec<(usize, usize)>)>,
    args: &[(usize, Option<usize>)],
) -> Built {
    let n = shape.n;
    let bid = ids(n);
    let s = slot();
    let hint = TypeHint::Unknown { size: 8 };
    let mut h = HighFunc::empty();
    let a0 = h.intern_var("a0".into(), hint, VarOrigin::LiveOut { slot: s });
    let a1 = h.intern_var("a1".into(), hint, VarOrigin::LiveOut { slot: s });
    let q = h.intern_var("q".into(), hint, VarOrigin::LiveOut { slot: s });
    let p = h.intern_var("p".into(), hint, VarOrigin::LiveOut { slot: s });
    let tmp = h.intern_var("t".into(), hint, VarOrigin::Scratch);
    h.phi[p.index()] = true;
    let pick = |k: usize| [a0, a1, q][k];
    let one = h.intern(ExprKind::Const { value: 1, size: 8 });
    let two = h.intern(ExprKind::Const { value: 2, size: 8 });
    let pv = h.intern(ExprKind::Var(p));
    let mut preds = vec![Vec::new(); n];
    for (i, ss) in shape.succs.iter().enumerate() {
        for &j in ss {
            preds[j].push(bid[i]);
        }
    }
    for i in 0..n {
        let start = 0x1000 + 0x10 * i as u64;
        let mut stmts = Vec::new();
        if i == 0 {
            stmts.push(Stmt::Assign { dst: a0, src: one, addr: start });
            stmts.push(Stmt::Assign { dst: a1, src: two, addr: start + 1 });
        } else if shape.full[i] {
            stmts.push(Stmt::Assign { dst: tmp, src: one, addr: start });
        }
        let ss = &shape.succs[i];
        match ss.len() {
            0 => stmts.push(Stmt::Return { val: Some(pv), addr: start + 8 }),
            1 => stmts.push(Stmt::Branch {
                cond: None,
                taken: bid[ss[0]],
                fall: None,
                leave: None,
                addr: start + 8,
            }),
            _ => stmts.push(Stmt::Branch {
                cond: Some(one),
                taken: bid[ss[0]],
                fall: Some(bid[ss[1]]),
                leave: None,
                addr: start + 8,
            }),
        }
        h.blocks.push(HighBlock {
            id: bid[i],
            start,
            end: start + 0x10,
            succs: ss.iter().map(|&j| bid[j]).collect(),
            preds: preds[i].clone(),
            stmts,
        });
    }
    h.entry = Some(bid[0]);
    h.phi_blocks.push((p, bid[n - 1]));
    if let Some((x, qargs)) = inner {
        h.phi[q.index()] = true;
        h.phi_blocks.push((q, bid[x]));
        for (pred, k) in qargs {
            h.phi_args.push((q, bid[pred], pick(k)));
        }
    }
    for &(pred, k) in args {
        if let Some(k) = k {
            h.phi_args.push((p, bid[pred], pick(k)));
        }
    }
    let mut st = Structured::empty();
    let leaves: Vec<RegionId> =
        (0..n).filter(|&i| shape.leaf[i]).map(|i| st.intern(Region::Leaf(bid[i]))).collect();
    let root = st.intern(Region::Seq(leaves));
    st.root = Some(root);
    Built { high: h, st, phi: p, vals: [a0, a1] }
}

type Plan = Option<Vec<(usize, VarId)>>;

fn plans(b: &Built) -> (Plan, Plan) {
    let abi = Abi::for_bits(64);
    let cx = Cx::new(&b.high, &b.st, &abi, 0x1000);
    let bp = by_phi(&b.high);
    let last = b.high.blocks.len() - 1;
    (cx.edge_plan(b.phi, last, &bp), edge_plan_all_paths(&cx, b.phi, last, &bp))
}

/// Лестница из `k` ромбов пустых блоков вне дерева: `0 → H_0`, `H_i →
/// L_i, R_i → H_{i+1}`, `H_k` — блок φ. Блоки: 0, затем `H_i, L_i, R_i`
/// по порядку, последний — `H_k`.
fn ladder(k: usize) -> Shape {
    let n = 1 + 3 * k + 1;
    let h = |i: usize| 1 + 3 * i;
    let mut succs = vec![Vec::new(); n];
    succs[0] = vec![h(0)];
    for i in 0..k {
        succs[h(i)] = vec![h(i) + 1, h(i) + 2];
        succs[h(i) + 1] = vec![h(i + 1)];
        succs[h(i) + 2] = vec![h(i + 1)];
    }
    let mut leaf = vec![false; n];
    leaf[0] = true;
    leaf[n - 1] = true;
    Shape { n, succs, full: vec![false; n], leaf }
}

fn ladder_fn(k: usize) -> Built {
    let shape = ladder(k);
    let n = shape.n;
    // Предшественники блока φ — `L_{k-1}`, `R_{k-1}`; аргумент у обоих `a0`.
    build_fn(&shape, None, &[(n - 3, Some(0)), (n - 2, Some(0))])
}

/// Малая лестница — тот же план, что у прежнего обхода по всем путям, и он
/// поднят до блока входа.
#[test]
fn a_small_diamond_ladder_places_like_the_all_paths_walk() {
    let b = ladder_fn(6);
    let (new, old) = plans(&b);
    assert_eq!(new, old);
    assert_eq!(new, Some(vec![(0, b.vals[0])]));
}

/// Лестница из 40 ромбов (свёрнутые непрозрачные предикаты): раньше 2^40
/// путей — зависание. Теперь — мгновенно; план тот же, что дал бы прежний
/// обход: 40 ромбов — 80 пустых блоков, глубже [`PLACE_DEPTH`], копии встают
/// в оба блока ромба на глубине 64 (`L_j`, `R_j`, `j = 40 − 33`).
#[test]
fn a_ladder_of_forty_diamonds_places_fast() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let b = ladder_fn(40);
        let abi = Abi::for_bits(64);
        let cx = Cx::new(&b.high, &b.st, &abi, 0x1000);
        let bp = by_phi(&b.high);
        let plan = cx.edge_plan(b.phi, b.high.blocks.len() - 1, &bp);
        let _ = tx.send((plan, b.vals[0]));
    });
    let (plan, a0) = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("edge_plan on a 40-diamond ladder must finish");
    let j = 40 - 33;
    let l = 1 + 3 * j + 1;
    assert_eq!(plan, Some(vec![(l, a0), (l + 1, a0)]));

    // Лестница по глубине до предела (31 ромб = 62 пустых блока) — копия
    // поднята до входа; прежний обход здесь — 2^31 путей.
    let b = ladder_fn(31);
    let abi = Abi::for_bits(64);
    let cx = Cx::new(&b.high, &b.st, &abi, 0x1000);
    let bp = by_phi(&b.high);
    assert_eq!(cx.edge_plan(b.phi, b.high.blocks.len() - 1, &bp), Some(vec![(0, b.vals[0])]));
}

/// Случайные малые DAG с пустыми блоками вне дерева, φ внутри пустого блока
/// и рёбрами без аргумента: план совпадает с прежним обходом по всем путям.
#[test]
fn random_small_graphs_place_like_the_all_paths_walk() {
    let mut rng = Lcg(0x5eed_0e0e);
    let mut lowered = 0usize;
    let mut refused = 0usize;
    for _ in 0..3000 {
        let n = 4 + rng.below(10) as usize;
        let mut succs = vec![Vec::new(); n];
        // Каждому блоку 1..n-1 — предшественник ниже; плюс случайные рёбра
        // вперёд (не больше двух преемников: `Branch` c `fall`).
        for j in 1..n {
            let i = rng.below(j as u64) as usize;
            if succs[i].len() < 2 && !succs[i].contains(&j) {
                succs[i].push(j);
            } else if let Some(i) = (0..j).find(|&i| succs[i].len() < 2 && !succs[i].contains(&j)) {
                succs[i].push(j);
            }
        }
        for i in 0..n - 1 {
            if succs[i].len() < 2 && rng.chance(40) {
                let j = i + 1 + rng.below((n - 1 - i) as u64) as usize;
                if !succs[i].contains(&j) {
                    succs[i].push(j);
                }
            }
        }
        // У последнего блока преемников нет (`return`).
        succs[n - 1].clear();
        let mut full = vec![false; n];
        let mut leaf = vec![false; n];
        leaf[0] = true;
        leaf[n - 1] = true;
        for i in 1..n - 1 {
            full[i] = rng.chance(30);
            leaf[i] = rng.chance(30);
        }
        let shape = Shape { n, succs, full, leaf };
        let mut preds = vec![Vec::new(); n];
        for (i, ss) in shape.succs.iter().enumerate() {
            for &j in ss {
                preds[j].push(i);
            }
        }
        let inner =
            (1..n - 1).find(|&x| !shape.full[x] && !shape.leaf[x] && rng.chance(50)).map(|x| {
                let mut qa: Vec<(usize, usize)> = Vec::new();
                for &pp in &preds[x] {
                    if rng.chance(95) {
                        qa.push((pp, rng.below(2) as usize));
                    }
                }
                (x, qa)
            });
        let has_q = inner.is_some();
        let args: Vec<(usize, Option<usize>)> = preds[n - 1]
            .iter()
            .map(|&pp| {
                let k = if rng.chance(3) {
                    None
                } else {
                    Some(rng.below(if has_q { 3 } else { 2 }) as usize)
                };
                (pp, k)
            })
            .collect();
        let b = build_fn(&shape, inner, &args);
        let (new, old) = plans(&b);
        assert_eq!(new, old, "succs {:?}", shape.succs);
        if new.is_some() {
            lowered += 1;
        } else {
            refused += 1;
        }
    }
    // Выборка покрывает оба исхода.
    assert!(lowered > 300 && refused > 100, "lowered {lowered}, refused {refused}");
}

/// Прежний `same_value_twins` (до RV-F3): список двойников на каждую
/// копию — клоном списка держателей источника.
fn twins_by_lists(defs: &[(usize, VarId, Option<VarId>)]) -> FxHashMap<usize, Vec<VarId>> {
    let mut out: FxHashMap<usize, Vec<VarId>> = FxHashMap::default();
    let mut holders: FxHashMap<VarId, Vec<VarId>> = FxHashMap::default();
    let mut src_of: FxHashMap<VarId, VarId> = FxHashMap::default();
    for &(k, d, src) in defs {
        if let Some(s) = src_of.remove(&d)
            && let Some(list) = holders.get_mut(&s)
        {
            list.retain(|&x| x != d);
        }
        if let Some(list) = holders.remove(&d) {
            for x in list {
                src_of.remove(&x);
            }
        }
        if let Some(s) = src.filter(|&s| s != d) {
            let list = holders.entry(s).or_default();
            if !list.is_empty() {
                out.insert(k, list.clone());
            }
            list.push(d);
            src_of.insert(d, s);
        }
    }
    out
}

#[test]
fn twins_answer_like_the_per_copy_lists() {
    let mut rng = Lcg(0x0771_75f3);
    for round in 0..4000 {
        let vars = 2 + rng.below(8) as u32;
        let len = rng.below(40) as usize;
        let mut defs = Vec::new();
        for k in 0..len {
            // Не каждая инструкция пишет переменную.
            if rng.chance(15) {
                continue;
            }
            let d = VarId(rng.below(u64::from(vars)) as u32);
            let src = rng.chance(70).then(|| VarId(rng.below(u64::from(vars)) as u32));
            defs.push((k, d, src));
        }
        let lists = twins_by_lists(&defs);
        let twins = Twins::build(defs.iter().copied());
        for &(k, _, _) in &defs {
            for y in 0..vars {
                let y = VarId(y);
                let want = lists.get(&k).is_some_and(|l| l.contains(&y));
                assert_eq!(twins.is_twin(k, y), want, "round {round}, k {k}, y {y:?}: {defs:?}");
            }
        }
    }
}

#[test]
fn many_copies_of_one_source_build_in_linear_time() {
    // 200 000 копий из одного источника в одном блоке: списками это 2·10^10
    // клонированных элементов.
    let n = 200_000usize;
    let src = VarId(0);
    let defs = (0..n).map(|k| (k, VarId(k as u32 + 1), Some(src)));
    let started = std::time::Instant::now();
    let twins = Twins::build(defs);
    assert!(twins.is_twin(n - 1, VarId(1)));
    assert!(twins.is_twin(n - 1, VarId(n as u32 - 1)));
    assert!(!twins.is_twin(n - 1, VarId(n as u32)), "назначение не двойник самому себе");
    assert!(!twins.is_twin(0, VarId(1)));
    // Страховка от зависания, не замер: линейный проход — миллисекунды.
    assert!(started.elapsed().as_secs() < 60);
}
