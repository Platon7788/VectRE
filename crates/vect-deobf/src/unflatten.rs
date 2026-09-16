//! Unflatten CFF (спек G §7): сшить руки `state = const` в прямой поток.
//! Диспетчер `BranchInd` (в High — `Return`) выпадает из графа.
//!
//! Реальный `trap_flatten`: `0 → 3 → 2 → 5 → 1 → 4(return)`. Не доказали —
//! диспетчер остаётся, без `recovered`. VM-диспетчер без слота состояния
//! не трогаем.

use rustc_hash::{FxHashMap, FxHashSet};
use vect_analysis::CodeSource;
use vect_decomp::high::{
    AliasClass, ExprId, ExprKind, HighBlock, HighFunc, Stmt, VarId, VarOrigin,
};
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, Meter};
use vect_ir::{BlockId, OpCode, SsaFunc};

/// Малое состояние CFF: шесть `case` плюс запас.
const MAX_STATE: u64 = 32;

/// Сшить диспетчер flattening. [`Meter::tick`] — один проход;
/// [`Meter::spend_ops`] — число блоков.
pub(crate) fn apply(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    meter: &mut Meter,
) -> Result<Vec<Diagnostic>, Exhausted> {
    meter.tick()?;
    let Some(plan) = detect(high, ssa, code) else {
        spend_blocks(high, meter)?;
        return Ok(Vec::new());
    };
    let addr = plan.addr;
    rewrite(high, plan);
    spend_blocks(high, meter)?;
    Ok(vec![Diagnostic {
        kind: DiagnosticKind::Flattening,
        addr,
        message: "flattening recovered".to_owned(),
    }])
}

struct Plan {
    gotos: Vec<(BlockId, BlockId)>,
    addr: u64,
}

fn spend_blocks(high: &HighFunc, meter: &mut Meter) -> Result<(), Exhausted> {
    let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
    meter.spend_ops(n)
}

fn detect(high: &HighFunc, ssa: &SsaFunc, code: Option<&dyn CodeSource>) -> Option<Plan> {
    let disp_i = dispatcher_index(high, ssa)?;
    let disp_id = high.blocks[disp_i].id;
    let addr = high.blocks[disp_i].start;
    let mut cases = high.blocks[disp_i].succs.clone();
    cases.sort_by_key(|&id| start_of(high, id).unwrap_or(u64::MAX));
    cases.dedup();
    if cases.len() < 3 {
        return None;
    }
    let state_off = state_slot(high, &cases)?;
    let init = entry_state(high, disp_id, &cases, state_off)?;
    let by_state = state_map(high, &cases, disp_i, code);
    if by_state.len() < 3 {
        return None;
    }
    let mut next: FxHashMap<BlockId, u64> = FxHashMap::default();
    let mut exits: FxHashSet<BlockId> = FxHashSet::default();
    for &id in &cases {
        if let Some(n) = last_state_store(high, id, state_off) {
            if !by_state.contains_key(&n) {
                return None;
            }
            next.insert(id, n);
        } else if is_exit(high, id) {
            exits.insert(id);
        } else {
            return None;
        }
    }
    if exits.is_empty() {
        return None;
    }
    let chain = walk_chain(init, &by_state, &next, &exits)?;
    if chain.len() < 2 {
        return None;
    }
    let mut gotos: Vec<(BlockId, BlockId)> = chain.windows(2).map(|w| (w[0], w[1])).collect();
    let first = chain[0];
    let header = header_of(high, disp_id);
    let from = redirect_from(high, disp_id, header, first)?;
    if from != first {
        gotos.push((from, first));
    }
    if dispatcher_still_live(high, disp_id, &gotos) {
        return None;
    }
    Some(Plan { gotos, addr })
}

fn header_of(high: &HighFunc, disp: BlockId) -> Option<BlockId> {
    let preds = &block(high, disp)?.preds;
    if let [p] = preds.as_slice() {
        return Some(*p);
    }
    preds.iter().copied().find(|&p| {
        matches!(
            block(high, p).and_then(|b| b.stmts.last()),
            Some(Stmt::Branch { cond: Some(_), .. })
        )
    })
}

fn dispatcher_index(high: &HighFunc, ssa: &SsaFunc) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (i, b) in high.blocks.iter().enumerate() {
        if b.succs.len() < 3 {
            continue;
        }
        if !matches!(b.stmts.last(), Some(Stmt::Return { .. })) {
            continue;
        }
        if let Some(sb) = ssa.blocks.iter().find(|s| s.start == b.start)
            && sb.ops.last().is_none_or(|o| o.code != OpCode::BranchInd)
        {
            continue;
        }
        let n = b.succs.len();
        if best.is_none_or(|(_, m)| n > m) {
            best = Some((i, n));
        }
    }
    Some(best?.0)
}

fn state_slot(high: &HighFunc, cases: &[BlockId]) -> Option<i64> {
    let mut const_only: FxHashMap<i64, FxHashSet<u64>> = FxHashMap::default();
    let mut mixed: FxHashSet<i64> = FxHashSet::default();
    for &id in cases {
        let Some(b) = block(high, id) else { continue };
        let mut last: FxHashMap<i64, Option<u64>> = FxHashMap::default();
        for s in &b.stmts {
            let Some((off, val)) = frame_store(high, s) else { continue };
            match last.get_mut(&off) {
                Some(slot) => {
                    if let (Some(_), None) = (*slot, val) {
                        *slot = None;
                    } else if let Some(c) = val {
                        *slot = Some(c);
                    }
                }
                None => {
                    last.insert(off, val);
                }
            }
        }
        for (off, val) in last {
            match val {
                Some(c) if c <= MAX_STATE => {
                    const_only.entry(off).or_default().insert(c);
                }
                _ => {
                    mixed.insert(off);
                }
            }
        }
    }
    let mut best: Option<(i64, usize)> = None;
    for (off, vals) in const_only {
        if mixed.contains(&off) || vals.len() < 3 {
            continue;
        }
        if best.is_none_or(|(_, n)| vals.len() > n) {
            best = Some((off, vals.len()));
        }
    }
    Some(best?.0)
}

fn frame_store(high: &HighFunc, s: &Stmt) -> Option<(i64, Option<u64>)> {
    match s {
        Stmt::Store { class: AliasClass::Frame { offset }, val, size, .. }
            if *size == 4 || *size == 8 =>
        {
            Some((*offset, const_u64(high, *val)))
        }
        Stmt::Assign { dst, src, .. } => match high.vars.get(dst.index()).map(|v| v.origin) {
            Some(VarOrigin::Frame { offset }) => Some((offset, const_u64(high, *src))),
            _ => None,
        },
        _ => None,
    }
}

fn last_state_store(high: &HighFunc, id: BlockId, off: i64) -> Option<u64> {
    let b = block(high, id)?;
    let mut last = None;
    for s in &b.stmts {
        if let Some((o, Some(c))) = frame_store(high, s)
            && o == off
            && c <= MAX_STATE
        {
            last = Some(c);
        }
    }
    last
}

fn entry_state(high: &HighFunc, disp: BlockId, cases: &[BlockId], off: i64) -> Option<u64> {
    let mut skip: FxHashSet<BlockId> = cases.iter().copied().collect();
    skip.insert(disp);
    let mut cur = high.entry?;
    let mut seen = FxHashSet::default();
    let mut last = None;
    while seen.insert(cur) && !skip.contains(&cur) {
        if let Some(c) = last_state_store(high, cur, off) {
            last = Some(c);
        }
        let succs = block(high, cur).map(|b| b.succs.as_slice()).unwrap_or(&[]);
        if succs.iter().any(|s| skip.contains(s)) {
            break;
        }
        match succs {
            [s] => cur = *s,
            _ => break,
        }
    }
    last
}

fn state_map(
    high: &HighFunc,
    cases: &[BlockId],
    disp_i: usize,
    code: Option<&dyn CodeSource>,
) -> FxHashMap<u64, BlockId> {
    if let Some(m) = table_map(high, cases, disp_i, code) {
        return m;
    }
    cases.iter().enumerate().map(|(i, &id)| (i as u64, id)).collect()
}

fn table_map(
    high: &HighFunc,
    cases: &[BlockId],
    disp_i: usize,
    code: Option<&dyn CodeSource>,
) -> Option<FxHashMap<u64, BlockId>> {
    let code = code?;
    let assigns = unique_assigns(high);
    let disp = &high.blocks[disp_i];
    let Stmt::Return { val: Some(v), .. } = disp.stmts.last()? else {
        return None;
    };
    let (load_addr, rva_base) = jump_load(high, *v, &assigns)?;
    let (table, terms) = linear(high, load_addr, &assigns);
    if table == 0 {
        return None;
    }
    let scale_ok = match terms.as_slice() {
        [(_, s)] if *s == 4 => true,
        [] => false,
        _ => false,
    };
    if !scale_ok {
        return None;
    }
    let by_start: FxHashMap<u64, BlockId> = high.blocks.iter().map(|b| (b.start, b.id)).collect();
    let case_set: FxHashSet<BlockId> = cases.iter().copied().collect();
    let mut map = FxHashMap::default();
    for i in 0..cases.len() {
        let slot = table.checked_add((i as u64).saturating_mul(4))?;
        let raw = read_u32(code, slot)?;
        let dest = match rva_base {
            Some(base) => base.wrapping_add(u64::from(raw)),
            None => u64::from(raw),
        };
        let id = *by_start.get(&dest)?;
        if !case_set.contains(&id) {
            return None;
        }
        map.insert(i as u64, id);
    }
    (map.len() == cases.len()).then_some(map)
}

fn jump_load(
    high: &HighFunc,
    val: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<(ExprId, Option<u64>)> {
    let v = peel(high, val, assigns);
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(v) {
        return Some((*addr, None));
    }
    let ExprKind::Op { code: OpCode::IntAdd, args, .. } = high.expr(v) else {
        return None;
    };
    if args.len() != 2 {
        return None;
    }
    let a = peel(high, args[0], assigns);
    let b = peel(high, args[1], assigns);
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(a) {
        return Some((*addr, const_u64(high, b)));
    }
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(b) {
        return Some((*addr, const_u64(high, a)));
    }
    None
}

fn walk_chain(
    init: u64,
    by_state: &FxHashMap<u64, BlockId>,
    next: &FxHashMap<BlockId, u64>,
    exits: &FxHashSet<BlockId>,
) -> Option<Vec<BlockId>> {
    let mut chain = Vec::new();
    let mut seen = FxHashSet::default();
    let mut cur = init;
    loop {
        if !seen.insert(cur) {
            return None;
        }
        let id = *by_state.get(&cur)?;
        chain.push(id);
        if exits.contains(&id) {
            return Some(chain);
        }
        cur = *next.get(&id)?;
        if chain.len() > by_state.len() + 1 {
            return None;
        }
    }
}

fn is_exit(high: &HighFunc, id: BlockId) -> bool {
    let Some(b) = block(high, id) else {
        return false;
    };
    if matches!(b.stmts.last(), Some(Stmt::Return { .. })) {
        return true;
    }
    match b.succs.as_slice() {
        [] => true,
        [s] => block(high, *s).is_some_and(|n| matches!(n.stmts.last(), Some(Stmt::Return { .. }))),
        _ => false,
    }
}

fn redirect_from(
    high: &HighFunc,
    disp: BlockId,
    header: Option<BlockId>,
    first: BlockId,
) -> Option<BlockId> {
    let entry = high.entry?;
    if entry == first {
        return Some(entry);
    }
    let mut skip: FxHashSet<BlockId> = FxHashSet::default();
    skip.insert(disp);
    skip.insert(first);
    if let Some(h) = header {
        skip.insert(h);
    }
    let mut cur = entry;
    let mut seen = FxHashSet::default();
    while seen.insert(cur) {
        let succs = block(high, cur).map(|b| b.succs.as_slice()).unwrap_or(&[]);
        if succs.iter().any(|s| skip.contains(s)) {
            return Some(cur);
        }
        match succs {
            [s] => cur = *s,
            _ => break,
        }
    }
    Some(entry)
}

fn dispatcher_still_live(high: &HighFunc, disp: BlockId, gotos: &[(BlockId, BlockId)]) -> bool {
    let over: FxHashMap<BlockId, BlockId> = gotos.iter().copied().collect();
    let Some(entry) = high.entry else {
        return true;
    };
    let mut q = vec![entry];
    let mut seen = FxHashSet::default();
    while let Some(id) = q.pop() {
        if !seen.insert(id) {
            continue;
        }
        if id == disp {
            return true;
        }
        if let Some(&d) = over.get(&id) {
            q.push(d);
            continue;
        }
        if let Some(b) = block(high, id) {
            q.extend_from_slice(&b.succs);
        }
    }
    false
}

fn rewrite(high: &mut HighFunc, plan: Plan) {
    for (from, to) in &plan.gotos {
        if let Some(i) = index_of(high, *from) {
            let addr = high.blocks[i].stmts.last().map(stmt_addr).unwrap_or(high.blocks[i].start);
            set_goto(&mut high.blocks[i], *to, addr);
        }
    }
    let live = reachable(high);
    for b in &mut high.blocks {
        if !live.contains(&b.id) {
            b.stmts.clear();
            b.succs.clear();
        }
    }
    rebuild_preds(high);
    high.keep_reachable_vars();
}

fn reachable(high: &HighFunc) -> FxHashSet<BlockId> {
    let mut seen = FxHashSet::default();
    let Some(entry) = high.entry else {
        return seen;
    };
    let mut q = vec![entry];
    while let Some(id) = q.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(b) = block(high, id) {
            q.extend_from_slice(&b.succs);
        }
    }
    seen
}

fn set_goto(block: &mut HighBlock, dest: BlockId, addr: u64) {
    let stmt = Stmt::Branch { cond: None, taken: dest, fall: None, leave: None, addr };
    match block.stmts.iter().rposition(|s| matches!(s, Stmt::Branch { .. } | Stmt::Return { .. })) {
        Some(i) => block.stmts[i] = stmt,
        None => block.stmts.push(stmt),
    }
    block.succs = vec![dest];
}

fn rebuild_preds(high: &mut HighFunc) {
    for b in &mut high.blocks {
        b.preds.clear();
    }
    let edges: Vec<(BlockId, BlockId)> =
        high.blocks.iter().flat_map(|b| b.succs.iter().map(|&s| (b.id, s))).collect();
    let ix: FxHashMap<BlockId, usize> =
        high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    for (from, to) in edges {
        if let Some(&i) = ix.get(&to) {
            high.blocks[i].preds.push(from);
        }
    }
}

fn block(high: &HighFunc, id: BlockId) -> Option<&HighBlock> {
    high.blocks.iter().find(|b| b.id == id)
}

fn index_of(high: &HighFunc, id: BlockId) -> Option<usize> {
    high.blocks.iter().position(|b| b.id == id)
}

fn start_of(high: &HighFunc, id: BlockId) -> Option<u64> {
    block(high, id).map(|b| b.start)
}

fn stmt_addr(s: &Stmt) -> u64 {
    match s {
        Stmt::Assign { addr, .. }
        | Stmt::Call { addr, .. }
        | Stmt::Branch { addr, .. }
        | Stmt::Return { addr, .. } => *addr,
        Stmt::Store { addr_insn, .. } => *addr_insn,
    }
}

fn unique_assigns(high: &HighFunc) -> FxHashMap<VarId, ExprId> {
    let mut map = FxHashMap::default();
    let mut dup = FxHashSet::default();
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Assign { dst, src, .. } = s {
                if high.phi.get(dst.index()) == Some(&true) {
                    continue;
                }
                if map.insert(*dst, *src).is_some() {
                    dup.insert(*dst);
                }
            }
        }
    }
    for d in dup {
        map.remove(&d);
    }
    map
}

fn peel(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> ExprId {
    let mut cur = id;
    let mut seen = FxHashSet::default();
    loop {
        if !seen.insert(cur.index()) {
            return cur;
        }
        match high.expr(cur) {
            ExprKind::Var(v) if high.phi.get(v.index()) != Some(&true) => match assigns.get(v) {
                Some(&src) => cur = src,
                None => return cur,
            },
            ExprKind::Op {
                code: OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy, args, ..
            } if args.len() == 1 => cur = args[0],
            ExprKind::Op { code: OpCode::SubPiece, args, .. }
                if args.len() == 2 && const_u64(high, args[1]) == Some(0) =>
            {
                cur = args[0];
            }
            _ => return cur,
        }
    }
}

fn const_u64(high: &HighFunc, id: ExprId) -> Option<u64> {
    match high.expr(id) {
        ExprKind::Const { value, size } => {
            let m = match *size {
                0 => 0,
                1..=7 => (1u64 << (8 * size)) - 1,
                _ => u64::MAX,
            };
            Some(value & m)
        }
        ExprKind::Op {
            code: OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy,
            args,
            ..
        } if !args.is_empty() => const_u64(high, args[0]),
        _ => None,
    }
}

fn linear(
    high: &HighFunc,
    id: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
) -> (u64, Vec<(ExprId, i64)>) {
    let id = peel(high, id, assigns);
    match high.expr(id) {
        ExprKind::Const { value, .. } => (*value, Vec::new()),
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            let (c1, mut t1) = linear(high, args[0], assigns);
            let (c2, t2) = linear(high, args[1], assigns);
            t1.extend(t2);
            (c1.wrapping_add(c2), t1)
        }
        ExprKind::Op { code: OpCode::IntLeft, args, .. } if args.len() == 2 => {
            if let Some(sh) = const_u64(high, args[1])
                && sh < 8
            {
                let (c, t) = linear(high, args[0], assigns);
                let s = 1i64 << sh;
                return (
                    c.wrapping_mul(s as u64),
                    t.into_iter().map(|(e, k)| (e, k.wrapping_mul(s))).collect(),
                );
            }
            (0, vec![(id, 1)])
        }
        ExprKind::Op { code: OpCode::IntMult, args, .. } if args.len() == 2 => {
            let (k, other) = match (const_u64(high, args[0]), const_u64(high, args[1])) {
                (Some(k), _) => (k, args[1]),
                (_, Some(k)) => (k, args[0]),
                _ => return (0, vec![(id, 1)]),
            };
            let (c, t) = linear(high, other, assigns);
            (c.wrapping_mul(k), t.into_iter().map(|(e, s)| (e, s.wrapping_mul(k as i64))).collect())
        }
        _ => (0, vec![(id, 1)]),
    }
}

fn read_u32(code: &dyn CodeSource, addr: u64) -> Option<u32> {
    let b = code.bytes_at(addr, 4)?;
    if b.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
