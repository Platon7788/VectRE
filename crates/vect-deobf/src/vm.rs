//! VM корпуса (спек G §8): конкретная интерпретация байткода `trap_vm`.
//!
//! Диспетчер `switch (code[pc++])` с шестью хендлерами. Байткод в образе:
//! `PUSH 2, ADD, PUSH 3, MUL, RET` над стеком `[x]`. Нет байткода в
//! страницах — диспетчер остаётся, без `recovered`. Не копировать remu
//! `Engine`. Не коммерческий VMProtect.

use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::smallvec;
use vect_analysis::CodeSource;
use vect_decomp::high::{
    CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin,
};
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, Meter};
use vect_ir::{BlockId, OpCode, SsaFunc};

/// Шесть `case` корпуса; больше — не цель G.
const MAX_OPS: usize = 6;
const MAX_STEPS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Push,
    Add,
    Mul,
    Sub,
    Dup,
    Ret,
}

/// Пробить диспетчер VM. [`Meter::tick`] — один проход; [`Meter::spend_ops`]
/// — шаги интерпретатора и блоки.
pub(crate) fn apply(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    meter: &mut Meter,
) -> Result<Vec<Diagnostic>, Exhausted> {
    meter.tick()?;
    let Some(code) = code else {
        spend_blocks(high, meter)?;
        return Ok(Vec::new());
    };
    let Some(plan) = detect(high, ssa, code) else {
        spend_blocks(high, meter)?;
        return Ok(Vec::new());
    };
    let Some(expr) = interpret(high, code, &plan, meter)? else {
        spend_blocks(high, meter)?;
        return Ok(Vec::new());
    };
    // Jump table that is not a VM (lua `getunopr`): interpret may yield
    // widened a0. Rewriting that to `return a0` lies to C and 2′.
    if is_identity_param0(high, expr) {
        spend_blocks(high, meter)?;
        return Ok(Vec::new());
    }
    let addr = plan.addr;
    rewrite(high, expr);
    spend_blocks(high, meter)?;
    Ok(vec![Diagnostic {
        kind: DiagnosticKind::VmDispatcher,
        addr,
        message: "vm dispatcher recovered".to_owned(),
    }])
}

struct Plan {
    addr: u64,
    base: u64,
    ops: FxHashMap<u64, Kind>,
}

fn spend_blocks(high: &HighFunc, meter: &mut Meter) -> Result<(), Exhausted> {
    let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
    meter.spend_ops(n)
}

fn detect(high: &HighFunc, ssa: &SsaFunc, code: &dyn CodeSource) -> Option<Plan> {
    let disp_i = dispatcher_index(high, ssa)?;
    let addr = high.blocks[disp_i].start;
    let mut cases = high.blocks[disp_i].succs.clone();
    cases.sort_by_key(|&id| start_of(high, id).unwrap_or(u64::MAX));
    cases.dedup();
    if cases.len() < 3 || cases.len() > MAX_OPS {
        return None;
    }
    let assigns = unique_assigns(high);
    let base = find_bytecode_base(high, &assigns)?;
    code.bytes_at(base, 1)?;
    let by_op = opcode_map(high, &cases, disp_i, code)
        .unwrap_or_else(|| cases.iter().enumerate().map(|(i, &id)| (i as u64, id)).collect());
    if by_op.len() < 3 {
        return None;
    }
    let mut ops = FxHashMap::default();
    for (op, id) in by_op {
        let Some(kind) = classify(high, id, &assigns) else {
            continue;
        };
        ops.insert(op, kind);
    }
    if !ops.values().any(|k| *k == Kind::Push) || !ops.values().any(|k| *k == Kind::Ret) {
        return None;
    }
    Some(Plan { addr, base, ops })
}

fn interpret(
    high: &mut HighFunc,
    code: &dyn CodeSource,
    plan: &Plan,
    meter: &mut Meter,
) -> Result<Option<ExprId>, Exhausted> {
    let param = param0(high).unwrap_or_else(|| {
        high.intern_var(
            "a0".to_owned(),
            TypeHint::Unknown { size: 4 },
            VarOrigin::Param { index: 0 },
        )
    });
    let mut x = high.intern(ExprKind::Var(param));
    if expr_size(high, x) > 4 {
        let z = high.intern(ExprKind::Const { value: 0, size: 1 });
        x = high.intern(ExprKind::Op { code: OpCode::SubPiece, args: smallvec![x, z], size: 4 });
    } else if expr_size(high, x) < 4 {
        x = high.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![x], size: 4 });
    }
    let mut stack = vec![x];
    let mut pc = 0u64;
    for _ in 0..MAX_STEPS {
        meter.spend_ops(1)?;
        let Some(op) = read_u8(code, plan.base.saturating_add(pc)) else {
            return Ok(None);
        };
        pc = pc.saturating_add(1);
        let Some(kind) = plan.ops.get(&(op as u64)).copied() else {
            return Ok(None);
        };
        match kind {
            Kind::Push => {
                let Some(imm) = read_u8(code, plan.base.saturating_add(pc)) else {
                    return Ok(None);
                };
                pc = pc.saturating_add(1);
                let c = high.intern(ExprKind::Const { value: u64::from(imm), size: 4 });
                stack.push(c);
            }
            Kind::Add | Kind::Mul | Kind::Sub => {
                let Some(b) = stack.pop() else {
                    return Ok(None);
                };
                let Some(a) = stack.pop() else {
                    return Ok(None);
                };
                let code = match kind {
                    Kind::Add => OpCode::IntAdd,
                    Kind::Mul => OpCode::IntMult,
                    _ => OpCode::IntSub,
                };
                stack.push(high.intern(ExprKind::Op { code, args: smallvec![a, b], size: 4 }));
            }
            Kind::Dup => {
                let Some(&top) = stack.last() else {
                    return Ok(None);
                };
                stack.push(top);
            }
            Kind::Ret => return Ok(stack.last().copied()),
        }
    }
    Ok(None)
}

fn rewrite(high: &mut HighFunc, expr: ExprId) {
    let Some(entry) = high.entry else {
        return;
    };
    let Some(i) = index_of(high, entry) else {
        return;
    };
    let addr = high.blocks[i].start;
    let size = expr_size(high, expr);
    let ret = live_out0(high).unwrap_or_else(|| {
        high.intern_var(
            "ret".to_owned(),
            TypeHint::Unknown { size },
            VarOrigin::LiveOut { slot: 0 },
        )
    });
    let src = widen_to(high, expr, var_size(high, ret));
    high.blocks[i].stmts =
        vec![Stmt::Assign { dst: ret, src, addr }, Stmt::Return { val: Some(src), addr }];
    high.blocks[i].succs.clear();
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

fn classify(high: &HighFunc, id: BlockId, assigns: &FxHashMap<VarId, ExprId>) -> Option<Kind> {
    let b = block(high, id)?;
    let mut byte_load = false;
    let mut add = false;
    let mut mul = false;
    let mut sub = false;
    let mut stack_copy = false;
    for s in &b.stmts {
        match s {
            Stmt::Store { addr, val, size, .. } if *size == 4 || *size == 8 => {
                if has_byte_load(high, *val, assigns) {
                    byte_load = true;
                }
                if has_scaled(high, *addr, assigns) && is_stack_value(high, *val, assigns) {
                    stack_copy = true;
                }
                match stack_binop(high, *val, assigns) {
                    Some(OpCode::IntAdd) => add = true,
                    Some(OpCode::IntMult) => mul = true,
                    Some(OpCode::IntSub) => sub = true,
                    _ => {}
                }
            }
            Stmt::Assign { src, .. } => {
                if has_byte_load(high, *src, assigns) {
                    byte_load = true;
                }
                match stack_binop(high, *src, assigns) {
                    Some(OpCode::IntAdd) => add = true,
                    Some(OpCode::IntMult) => mul = true,
                    Some(OpCode::IntSub) => sub = true,
                    _ => {}
                }
            }
            Stmt::Return { val: Some(v), .. } if has_byte_load(high, *v, assigns) => {
                byte_load = true;
            }
            _ => {}
        }
    }
    if byte_load {
        return Some(Kind::Push);
    }
    if mul {
        return Some(Kind::Mul);
    }
    if add {
        return Some(Kind::Add);
    }
    if sub {
        return Some(Kind::Sub);
    }
    if goes_to_ret(high, id) {
        return Some(Kind::Ret);
    }
    if stack_copy {
        return Some(Kind::Dup);
    }
    None
}

fn goes_to_ret(high: &HighFunc, id: BlockId) -> bool {
    let Some(b) = block(high, id) else {
        return false;
    };
    match b.stmts.last() {
        Some(Stmt::Return { .. }) => true,
        Some(Stmt::Branch { cond: None, taken, leave: None, .. }) => {
            matches!(block(high, *taken).and_then(|n| n.stmts.last()), Some(Stmt::Return { .. }))
        }
        _ => false,
    }
}

fn find_bytecode_base(high: &HighFunc, assigns: &FxHashMap<VarId, ExprId>) -> Option<u64> {
    let mut roots = Vec::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { src, .. } => roots.push(*src),
                Stmt::Store { addr, val, .. } => {
                    roots.push(*addr);
                    roots.push(*val);
                }
                Stmt::Call { args, target, .. } => {
                    roots.extend(args.iter().copied());
                    if let CallTarget::Indirect(e) = target {
                        roots.push(*e);
                    }
                }
                Stmt::Branch { cond: Some(c), .. } => roots.push(*c),
                Stmt::Return { val: Some(v), .. } => roots.push(*v),
                _ => {}
            }
        }
    }
    let mut found = None;
    let mut stack = roots;
    let mut seen = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e.index()) {
            continue;
        }
        if let Some(c) = byte_base(high, e, assigns) {
            match found {
                None => found = Some(c),
                Some(old) if old != c => return None,
                _ => {}
            }
        }
        match high.expr(e) {
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            _ => {}
        }
    }
    found
}

fn byte_base(high: &HighFunc, e: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<u64> {
    let e = peel(high, e, assigns);
    let ExprKind::Load { addr, size: 1, .. } = high.expr(e) else {
        return None;
    };
    let (c, terms) = linear(high, *addr, assigns);
    (c >= 0x10000 && terms.iter().any(|(_, s)| *s == 1 || *s == -1)).then_some(c)
}

fn has_byte_load(high: &HighFunc, e: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> bool {
    let mut stack = vec![e];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur.index()) {
            continue;
        }
        if byte_base(high, cur, assigns).is_some() {
            return true;
        }
        match high.expr(peel(high, cur, assigns)) {
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            _ => {}
        }
    }
    false
}

fn stack_binop(high: &HighFunc, e: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> Option<OpCode> {
    let mut stack = vec![e];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur.index()) {
            continue;
        }
        let cur = peel(high, cur, assigns);
        match high.expr(cur) {
            ExprKind::Op {
                code: code @ (OpCode::IntAdd | OpCode::IntMult | OpCode::IntSub),
                args,
                ..
            } if args.len() == 2
                && is_stack_value(high, args[0], assigns)
                && is_stack_value(high, args[1], assigns) =>
            {
                return Some(*code);
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            _ => {}
        }
    }
    None
}

fn is_stack_value(high: &HighFunc, e: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> bool {
    let e = peel(high, e, assigns);
    match high.expr(e) {
        ExprKind::Load { size, addr, .. } if *size == 4 || *size == 8 => {
            has_scaled(high, *addr, assigns)
        }
        ExprKind::Op {
            code: OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy,
            args,
            ..
        } if !args.is_empty() => is_stack_value(high, args[0], assigns),
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            is_stack_value(high, args[1], assigns)
        }
        _ => false,
    }
}

fn has_scaled(high: &HighFunc, addr: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> bool {
    let (_, terms) = linear(high, addr, assigns);
    terms.iter().any(|(_, s)| s.abs() == 4)
}

fn opcode_map(
    high: &HighFunc,
    cases: &[BlockId],
    disp_i: usize,
    code: &dyn CodeSource,
) -> Option<FxHashMap<u64, BlockId>> {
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
    if !matches!(terms.as_slice(), [(_, 4)]) {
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

fn param0(high: &HighFunc) -> Option<VarId> {
    high.vars.iter().find(|v| matches!(v.origin, VarOrigin::Param { index: 0 })).map(|v| v.id)
}

fn is_identity_param0(high: &HighFunc, expr: ExprId) -> bool {
    let assigns = unique_assigns(high);
    matches!(
        high.expr(peel(high, expr, &assigns)),
        ExprKind::Var(v) if matches!(high.vars[v.index()].origin, VarOrigin::Param { index: 0 })
    )
}

fn live_out0(high: &HighFunc) -> Option<VarId> {
    high.vars.iter().find(|v| matches!(v.origin, VarOrigin::LiveOut { slot: 0 })).map(|v| v.id)
}

fn var_size(high: &HighFunc, id: VarId) -> u16 {
    match high.vars.get(id.index()).map(|v| v.hint) {
        Some(
            TypeHint::Unsigned { size }
            | TypeHint::Signed { size }
            | TypeHint::Pointer { size }
            | TypeHint::Unknown { size },
        ) => size,
        None => 4,
    }
}

fn expr_size(high: &HighFunc, id: ExprId) -> u16 {
    match high.expr(id) {
        ExprKind::Const { size, .. } | ExprKind::Op { size, .. } | ExprKind::Load { size, .. } => {
            *size
        }
        ExprKind::Var(v) => var_size(high, *v),
    }
}

fn widen_to(high: &mut HighFunc, e: ExprId, size: u16) -> ExprId {
    let have = expr_size(high, e);
    if have == size {
        return e;
    }
    if have < size {
        high.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![e], size })
    } else {
        let z = high.intern(ExprKind::Const { value: 0, size: 1 });
        high.intern(ExprKind::Op { code: OpCode::SubPiece, args: smallvec![e, z], size })
    }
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
            ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => cur = args[1],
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

fn read_u8(code: &dyn CodeSource, addr: u64) -> Option<u8> {
    code.bytes_at(addr, 1)?.first().copied()
}

fn read_u32(code: &dyn CodeSource, addr: u64) -> Option<u32> {
    let b = code.bytes_at(addr, 4)?;
    if b.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
