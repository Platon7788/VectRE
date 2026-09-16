//! Косвенный вызов по таблице указателей (спек G §9) и видимость рук
//! jump-table, которые CFG уже положил в `succs` (спек G §6).
//!
//! `CallInd` с базой в образе и селектором-индексом (`x & 3`) → каскад
//! `If`/`Switch` с прямыми `Call` на слоты. Unflatten / VM — не здесь.

use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::smallvec;
use vect_analysis::CodeSource;
use vect_decomp::high::{
    AliasClass, CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, VarId,
};
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, Meter};
use vect_ir::{BlockId, OpCode};

/// Максимум слотов функции-таблицы: `trap_indirect` — 4; больше — не G.
const MAX_FPTR_SLOTS: usize = 16;

/// Разрешить `CallInd` по таблице в образе. [`Meter::tick`] — один проход;
/// [`Meter::spend_ops`] — число новых блоков.
pub(crate) fn apply(
    high: &mut HighFunc,
    code: Option<&dyn CodeSource>,
    meter: &mut Meter,
) -> Result<Vec<Diagnostic>, Exhausted> {
    meter.tick()?;
    let Some(code) = code else {
        return Ok(Vec::new());
    };
    let assigns = unique_assigns(high);
    let frames = unique_frame_consts(high, &assigns);
    let nblocks = high.blocks.len();
    let mut jobs: Vec<(usize, TableCall)> = Vec::new();
    for i in 0..nblocks {
        if let Some(job) = find_table_call(high, i, &assigns, &frames, code) {
            jobs.push((i, job));
        }
    }
    if jobs.is_empty() {
        let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
        meter.spend_ops(n)?;
        return Ok(Vec::new());
    }
    let mut diags = Vec::new();
    for (i, job) in jobs {
        let addr = job.addr;
        let n = job.targets.len();
        rewrite(high, i, job);
        diags.push(Diagnostic {
            kind: DiagnosticKind::IndirectUnresolved,
            addr,
            message: format!("indirect call table recovered ({n} targets)"),
        });
    }
    rebuild_preds(high);
    let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
    meter.spend_ops(n)?;
    Ok(diags)
}

struct TableCall {
    index: ExprId,
    targets: Vec<u64>,
    stmt: usize,
    addr: u64,
}

fn find_table_call(
    high: &HighFunc,
    bi: usize,
    assigns: &FxHashMap<VarId, ExprId>,
    frames: &FxHashMap<i64, u64>,
    code: &dyn CodeSource,
) -> Option<TableCall> {
    let block = &high.blocks[bi];
    let (stmt, target, addr) = block.stmts.iter().enumerate().find_map(|(i, s)| match s {
        Stmt::Call { target: CallTarget::Indirect(e), addr, .. } => Some((i, *e, *addr)),
        _ => None,
    })?;
    let load = peel(high, target, assigns);
    let ExprKind::Load { addr: ea, size, .. } = high.expr(load) else {
        return None;
    };
    if *size != 4 && *size != 8 {
        return None;
    }
    let width = u64::from(*size);
    let size = *size;
    let (terms, table) = flatten_addr(high, *ea, assigns, frames, 1);
    if table == 0 {
        return None;
    }
    let index = match terms.as_slice() {
        [(ix, scale)] if *scale == width as i64 => *ix,
        [] => return None,
        _ => return None,
    };
    let nslots = masked_slots(high, index, assigns).unwrap_or(4);
    if !(2..=MAX_FPTR_SLOTS).contains(&nslots) {
        return None;
    }
    let mut targets = Vec::with_capacity(nslots);
    for i in 0..nslots {
        let slot = table.checked_add((i as u64).saturating_mul(width))?;
        let dest = read_ptr(code, slot, size)?;
        if dest == 0 || code.bytes_at(dest, 1).is_none() {
            return None;
        }
        targets.push(dest);
    }
    if targets.len() < 2 {
        return None;
    }
    let mut uniq = targets.clone();
    uniq.sort_unstable();
    uniq.dedup();
    if uniq.len() < 2 {
        return None;
    }
    Some(TableCall { index, targets, stmt, addr })
}

fn masked_slots(
    high: &HighFunc,
    index: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<usize> {
    let (a, b) = as_binop(high, index, OpCode::IntAnd, assigns)?;
    let mask = const_u64(high, a, assigns).or_else(|| const_u64(high, b, assigns))?;
    if mask == 0 || mask > 15 || (mask & (mask.wrapping_add(1))) != 0 {
        return None;
    }
    usize::try_from(mask.wrapping_add(1)).ok()
}

fn rewrite(high: &mut HighFunc, bi: usize, job: TableCall) {
    let n = job.targets.len();
    let orig = high.blocks[bi].clone();
    let Stmt::Call { args, ret, addr, .. } = orig.stmts[job.stmt].clone() else {
        return;
    };
    let prefix: Vec<Stmt> = orig.stmts[..job.stmt].to_vec();
    let mut suffix: Vec<Stmt> = orig.stmts[job.stmt + 1..].to_vec();
    if let (Some(r), Some(Stmt::Assign { dst, src, .. })) = (ret, suffix.first())
        && *dst == r
        && matches!(high.expr(*src), ExprKind::Var(v) if *v == r)
    {
        suffix.remove(0);
    }

    let mut next_id = BlockId::after(high.blocks.iter().map(|b| b.id));
    let mut cmp_ids = Vec::new();
    for _ in 1..n.saturating_sub(1) {
        cmp_ids.push(next_id);
        next_id = next_id.next();
    }
    let mut arm_ids = Vec::with_capacity(n);
    for _ in 0..n {
        arm_ids.push(next_id);
        next_id = next_id.next();
    }
    let join_id = next_id;

    let eqs: Vec<ExprId> = (0..n)
        .map(|i| {
            let c = high.intern(ExprKind::Const { value: i as u64, size: 4 });
            high.intern(ExprKind::Op {
                code: OpCode::IntEqual,
                args: smallvec![job.index, c],
                size: 1,
            })
        })
        .collect();

    let fall0 = if n == 2 {
        arm_ids[1]
    } else if n > 2 {
        cmp_ids[0]
    } else {
        arm_ids[0]
    };
    high.blocks[bi].stmts = prefix;
    high.blocks[bi].stmts.push(Stmt::Branch {
        cond: Some(eqs[0]),
        taken: arm_ids[0],
        fall: Some(fall0),
        leave: None,
        addr,
    });
    high.blocks[bi].succs = vec![arm_ids[0], fall0];
    high.blocks[bi].end = addr.saturating_add(1).max(high.blocks[bi].start.saturating_add(1));

    let base = orig.end.max(orig.start.saturating_add(1)).saturating_add(0x10);

    for (ci, &cmp_id) in cmp_ids.iter().enumerate() {
        let i = ci + 1;
        let last = i + 1 == n - 1;
        let fall = if last { arm_ids[n - 1] } else { cmp_ids[ci + 1] };
        high.blocks.push(HighBlock {
            id: cmp_id,
            start: base.saturating_add(ci as u64),
            end: base.saturating_add(ci as u64),
            succs: vec![arm_ids[i], fall],
            preds: Vec::new(),
            stmts: vec![Stmt::Branch {
                cond: Some(eqs[i]),
                taken: arm_ids[i],
                fall: Some(fall),
                leave: None,
                addr,
            }],
        });
    }

    for (i, &arm_id) in arm_ids.iter().enumerate() {
        let mut stmts = vec![Stmt::Call {
            target: CallTarget::Direct(job.targets[i]),
            args: args.clone(),
            ret,
            addr,
        }];
        if let Some(r) = ret {
            let src = high.intern(ExprKind::Var(r));
            stmts.push(Stmt::Assign { dst: r, src, addr });
        }
        stmts.push(Stmt::Branch { cond: None, taken: join_id, fall: None, leave: None, addr });
        high.blocks.push(HighBlock {
            id: arm_id,
            start: base.saturating_add(0x20 + i as u64),
            end: base.saturating_add(0x20 + i as u64),
            succs: vec![join_id],
            preds: Vec::new(),
            stmts,
        });
    }

    let mut join_stmts = suffix;
    let mut join_succs = orig.succs.clone();
    if join_stmts.iter().all(|s| !matches!(s, Stmt::Branch { .. } | Stmt::Return { .. }))
        && let Some(&s) = orig.succs.first()
    {
        join_stmts.push(Stmt::Branch { cond: None, taken: s, fall: None, leave: None, addr });
        join_succs = vec![s];
    }
    high.blocks.push(HighBlock {
        id: join_id,
        start: base.saturating_add(0x40),
        end: orig.end.max(base.saturating_add(0x41)),
        succs: join_succs,
        preds: Vec::new(),
        stmts: join_stmts,
    });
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

fn unique_frame_consts(high: &HighFunc, assigns: &FxHashMap<VarId, ExprId>) -> FxHashMap<i64, u64> {
    let mut map = FxHashMap::default();
    let mut dup = FxHashSet::default();
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Store { class: AliasClass::Frame { offset }, val, size, .. } = s
                && (*size == 4 || *size == 8)
                && let Some(c) = const_u64(high, *val, assigns)
                && map.insert(*offset, c).is_some()
            {
                dup.insert(*offset);
            }
        }
    }
    for d in dup {
        map.remove(&d);
    }
    map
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

fn peek(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> ExprId {
    let mut cur = id;
    let mut seen = FxHashSet::default();
    loop {
        match high.expr(cur) {
            ExprKind::Var(v) if high.phi.get(v.index()) != Some(&true) => {
                if !seen.insert(*v) {
                    return cur;
                }
                match assigns.get(v) {
                    Some(&src) => cur = src,
                    None => return cur,
                }
            }
            _ => return cur,
        }
    }
}

fn peel(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> ExprId {
    let mut cur = peek(high, id, assigns);
    let mut seen = FxHashSet::default();
    loop {
        if !seen.insert(cur.index()) {
            return cur;
        }
        match high.expr(cur) {
            ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, .. }
                if args.len() == 1 =>
            {
                cur = peek(high, args[0], assigns);
            }
            ExprKind::Op { code: OpCode::SubPiece, args, .. }
                if args.len() == 2 && const_u64(high, args[1], assigns) == Some(0) =>
            {
                cur = peek(high, args[0], assigns);
            }
            ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
                cur = peek(high, args[1], assigns);
            }
            _ => return cur,
        }
    }
}

fn flatten_addr(
    high: &HighFunc,
    id: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
    frames: &FxHashMap<i64, u64>,
    scale: i64,
) -> (Vec<(ExprId, i64)>, u64) {
    let id = peel(high, id, assigns);
    match high.expr(id) {
        ExprKind::Const { value, .. } => {
            let k = (*value as i64).wrapping_mul(scale);
            (Vec::new(), k as u64)
        }
        ExprKind::Load { class: AliasClass::Frame { offset }, .. } => {
            if let Some(&c) = frames.get(offset) {
                let k = (c as i64).wrapping_mul(scale);
                return (Vec::new(), k as u64);
            }
            (vec![(id, scale)], 0)
        }
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            let (mut t1, k1) = flatten_addr(high, args[0], assigns, frames, scale);
            let (t2, k2) = flatten_addr(high, args[1], assigns, frames, scale);
            t1.extend(t2);
            (t1, k1.wrapping_add(k2))
        }
        ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
            let (mut t1, k1) = flatten_addr(high, args[0], assigns, frames, scale);
            let (t2, k2) = flatten_addr(high, args[1], assigns, frames, scale.wrapping_neg());
            t1.extend(t2);
            (t1, k1.wrapping_add(k2))
        }
        ExprKind::Op { code: OpCode::IntLeft, args, .. } if args.len() == 2 => {
            if let Some(n) = const_u64(high, args[1], assigns)
                && n < 8
            {
                return flatten_addr(high, args[0], assigns, frames, scale.wrapping_mul(1i64 << n));
            }
            (vec![(id, scale)], 0)
        }
        ExprKind::Op { code: OpCode::IntMult, args, .. } if args.len() == 2 => {
            if let Some(n) = const_u64(high, args[0], assigns) {
                return flatten_addr(high, args[1], assigns, frames, scale.wrapping_mul(n as i64));
            }
            if let Some(n) = const_u64(high, args[1], assigns) {
                return flatten_addr(high, args[0], assigns, frames, scale.wrapping_mul(n as i64));
            }
            (vec![(id, scale)], 0)
        }
        _ => (vec![(id, scale)], 0),
    }
}

fn as_binop(
    high: &HighFunc,
    id: ExprId,
    code: OpCode,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<(ExprId, ExprId)> {
    match high.expr(peel(high, id, assigns)) {
        ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 2 => {
            Some((args[0], args[1]))
        }
        _ => None,
    }
}

fn const_u64(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<u64> {
    match high.expr(peel(high, id, assigns)) {
        ExprKind::Const { value, .. } => Some(*value),
        _ => None,
    }
}

fn read_ptr(code: &dyn CodeSource, slot: u64, size: u16) -> Option<u64> {
    match *code.bytes_at(slot, usize::from(size))? {
        [a, b, c, d] => Some(u64::from(u32::from_le_bytes([a, b, c, d]))),
        [a, b, c, d, e, f, g, h] => Some(u64::from_le_bytes([a, b, c, d, e, f, g, h])),
        _ => None,
    }
}
