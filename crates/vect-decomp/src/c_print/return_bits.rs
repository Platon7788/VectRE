//! Prove a scalar projection of a zero-extended XMM value at a float return.
use super::*;
mod native_environment;
mod nested_slices;
pub(super) mod store_slice;
mod upper_snapshot;

/// Print a proven zero upper part of a PE32 partial-register word. The
/// initial unsigned narrow cast matters when the low operand is signed.
pub(super) fn emit_zero_msb(p: &mut Printer, high: &HighFunc, args: &[ExprId], size: u16) -> bool {
    let &[hi, lo] = args else { return false };
    let width = expr_size(high, lo);
    if p.abi.bits != 32
        || !matches!(size, 4 | 8)
        || !matches!(width, 1 | 2)
        || !matches!(high.expr(hi), ExprKind::Const { value: 0, .. })
    {
        return false;
    }
    p.write(&format!("({})({})", int_name(false, size), int_name(false, width)));
    emit_wrapped(p, high, lo);
    p.set_out(CTy::U(size), Shape::Other);
    true
}

/// The low 32 bits of a 64-bit product of extended 32-bit values equal
/// their unsigned 32-bit product, for both sign and zero extension. Print
/// each original operand once; do not evaluate an overflowing signed C MUL.
pub(super) fn emit_low_product_gp32(
    p: &mut Printer,
    high: &HighFunc,
    args: &[ExprId],
    size: u16,
) -> bool {
    if p.abi.bits != 32 || size != 4 {
        return false;
    }
    let Some(&product) = args.first() else { return false };
    let ExprKind::Op { code: OpCode::IntMult, args: factors, size: 8 } = high.expr(product) else {
        return false;
    };
    if factors.len() != 2 {
        return false;
    }
    let mut operands = Vec::with_capacity(2);
    for &factor in factors {
        let ExprKind::Op { code: OpCode::IntSExt | OpCode::IntZExt, args, size: 8 } =
            high.expr(factor)
        else {
            return false;
        };
        if args.len() != 1 || expr_size(high, args[0]) != 4 {
            return false;
        }
        operands.push(args[0]);
    }
    p.write("(uint32_t)((uint32_t)(");
    emit_expr(p, high, operands[0]);
    p.write(") * (uint32_t)(");
    emit_expr(p, high, operands[1]);
    p.write("))");
    true
}

/// Only this exact unsigned 32x32 product has a proven high-word helper.
/// A Var/last-source lookup is not evidence that a definition dominates use.
pub(super) fn upper_product_factors(
    high: &HighFunc,
    args: &[ExprId],
    size: u16,
) -> Option<[ExprId; 2]> {
    if size != 4 || args.len() != 2 || semantic::subpiece_offset(high, args) != Some(4) {
        return None;
    }
    let ExprKind::Op { code: OpCode::IntMult, args: factors, size: 8 } = high.expr(args[0]) else {
        return None;
    };
    if factors.len() != 2 {
        return None;
    }
    let mut inputs = [args[0]; 2];
    for (index, &factor) in factors.iter().enumerate() {
        let ExprKind::Op { code: OpCode::IntZExt, args: source, size: 8 } = high.expr(factor)
        else {
            return None;
        };
        if source.len() != 1
            || expr_size(high, source[0]) != 4
            || semantic::needs_boundary(high, OpCode::IntZExt, source, 8)
        {
            return None;
        }
        inputs[index] = source[0];
    }
    Some(inputs)
}

pub(super) enum UpperWord {
    Product([ExprId; 2]),
    Sign(ExprId),
}

/// Shared proof used by emission, provider declarations and operand liveness.
pub(super) fn upper_word(high: &HighFunc, args: &[ExprId], size: u16) -> Option<UpperWord> {
    if size != 4
        || args.len() != 2
        || semantic::subpiece_offset(high, args) != Some(4)
        || semantic::needs_boundary(high, OpCode::SubPiece, args, size)
    {
        return None;
    }
    if let Some(inputs) = upper_product_factors(high, args, size) {
        return Some(UpperWord::Product(inputs));
    }
    let ExprKind::Op { code: OpCode::IntSExt, args: source, size: 8 } = high.expr(args[0]) else {
        return None;
    };
    if source.len() != 1
        || expr_size(high, source[0]) != 4
        || semantic::needs_boundary(high, OpCode::IntSExt, source, 8)
    {
        return None;
    }
    Some(UpperWord::Sign(source[0]))
}

pub(super) fn emit_upper_word_gp32(
    p: &mut Printer,
    high: &HighFunc,
    args: &[ExprId],
    size: u16,
) -> bool {
    let Some(proof) = upper_word(high, args, size) else { return false };
    match proof {
        UpperWord::Product([left, right]) => {
            p.write("(uint32_t)__vect_umulh(");
            emit_expr(p, high, left);
            p.write(", ");
            emit_expr(p, high, right);
            p.write(")");
        }
        UpperWord::Sign(source) => {
            p.write("(uint32_t)(0U - ((uint32_t)(");
            emit_expr(p, high, source);
            p.write(") >> 31))");
        }
    }
    true
}

/// The lifter stores x86 GPRs in eight-byte slots, but only their low four
/// bytes exist architecturally. Narrow their storage, never a wide temporary
/// used by DIV/MUL. A Piece half may be discarded only when pure, or when
/// its division traps are raised anyway ([`traps::droppable`]).
pub(super) fn project_gp32(high: &mut HighFunc, st: &Structured, abi: &Abi) {
    if abi.bits != 32 {
        return;
    }
    // Every assignment is narrowed, or the upper halves stay all over the text:
    // the bound grows with the function.
    let mut budget = (high.exprs.len() as u32).saturating_mul(32).max(1 << 16);
    native_environment::project(high, st, &mut budget);
    // Upper snapshots are proven on the original slices and again on the
    // operands nested canonicalization cleans. Both local proof passes share
    // the same total bound.
    upper_snapshot::project(high, &mut budget);
    nested_slices::project(high, &mut budget);
    upper_snapshot::project(high, &mut budget);
    let mut roots = Vec::new();
    let mut stores = Vec::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            // A Store consumes exactly its declared low bytes. Its address
            // retains the original pointer expression and width.
            if let Stmt::Store { val, size, .. } = s
                && (1..=4).contains(size)
                && expr_size(high, *val) >= *size
            {
                stores.push((*val, *size, (bi, si)));
            }
            let Stmt::Assign { dst, src, .. } = s else { continue };
            let Some(Var { origin: VarOrigin::LiveOut { slot }, .. }) = high.vars.get(dst.index())
            else {
                continue;
            };
            if *slot >= 128 || slot % 8 != 0 {
                continue;
            }
            roots.push((*src, 4, (bi, si)));
        }
    }
    // Keyed by statement: what may drop depends on the statements before.
    // Roots and stores are each in statement order: one cursor apiece.
    let mut replacements = HashMap::new();
    for list in [roots, stores] {
        let mut earlier = traps::Earlier::new(abi);
        for (src, size, at) in list {
            let seen = earlier.before(high, at.0, at.1);
            if let Some(low) = slice_after(high, src, 0, size, seen, &mut budget) {
                replacements.insert(at, low);
            }
        }
    }
    for var in &mut high.vars {
        // Param hints describe the lifter's storage slot, which is eight
        // bytes even for ECX on x86. Only a proven physical GPR location
        // permits this normalization; a real eight-byte ABI parameter is
        // still refused separately by the signature contract.
        if let VarOrigin::Param { index } = var.origin
            && high.params.iter().any(|&(i, loc)| {
                i == index
                    && matches!(loc, crate::signature::ParamLoc::Reg(r)
                    if r.space == vect_ir::Space::Register && r.offset < 128 && r.offset % 8 == 0)
            })
        {
            var.hint = TypeHint::Unknown { size: 4 };
        }
        if let VarOrigin::LiveOut { slot } = var.origin
            && slot < 128
            && slot % 8 == 0
        {
            var.hint = TypeHint::Unknown { size: 4 };
        }
    }
    for (bi, b) in high.blocks.iter_mut().enumerate() {
        for (si, s) in b.stmts.iter_mut().enumerate() {
            let Some(&low) = replacements.get(&(bi, si)) else { continue };
            match s {
                Stmt::Store { val, .. } => *val = low,
                Stmt::Assign { src, .. } => *src = low,
                _ => {}
            }
        }
    }
}

/// A bounded structural slice; no general wide arithmetic is narrowed.
/// Splitting a Piece preserves evaluation of both retained operands. Dropping
/// an entire operand requires purity, including supported/nontrapping ops,
/// or division traps raised anyway ([`traps::droppable`]).
fn byte_slice(
    high: &mut HighFunc,
    source: ExprId,
    offset: u16,
    size: u16,
    depth: u16,
    budget: &mut u32,
) -> Option<ExprId> {
    slice_in(high, source, offset, size, depth, &[], budget)
}

/// [`byte_slice`] of a statement's value after the statements evaluating
/// the divisions `earlier` ([`traps::Earlier`]).
fn slice_after(
    high: &mut HighFunc,
    source: ExprId,
    offset: u16,
    size: u16,
    earlier: &[ExprId],
    budget: &mut u32,
) -> Option<ExprId> {
    slice_in(high, source, offset, size, 0, earlier, budget)
}

fn slice_in(
    high: &mut HighFunc,
    source: ExprId,
    offset: u16,
    size: u16,
    depth: u16,
    earlier: &[ExprId],
    budget: &mut u32,
) -> Option<ExprId> {
    if depth >= 128 || *budget == 0 || size == 0 {
        return None;
    }
    *budget -= 1;
    let width = expr_size(high, source);
    let end = offset.checked_add(size)?;
    if end > width || width > 8 {
        return None;
    }
    let identity = offset == 0 && size == width;
    let child = high.expr(source).clone();
    if let ExprKind::Op { code, args, size } = &child
        && semantic::needs_boundary(high, *code, args, *size)
    {
        return None;
    }
    match child {
        ExprKind::Const { value, .. } => {
            Some(high.intern(ExprKind::Const {
                value: const_in_width(value >> (offset * 8), size),
                size,
            }))
        }
        ExprKind::Var(v) if high.vars.get(v.index()).is_none() => None,
        ExprKind::Var(v)
            if high.vars.get(v.index()).is_some_and(|var| {
                matches!(var.origin,
            VarOrigin::LiveOut { slot } if slot < 128 && slot % 8 == 0)
            }) && end <= 4 =>
        {
            if offset == 0 && size == 4 {
                Some(source)
            } else {
                Some(slice_expr(high, source, offset, size))
            }
        }
        ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => {
            slice_in(high, args[0], offset, size, depth + 1, earlier, budget)
        }
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, .. }
            if args.len() == 1
                && expr_size(high, args[0]) <= width
                && end <= expr_size(high, args[0]) =>
        {
            // Only extension-generated high bits disappear. The original
            // source, including an effectful load, is retained exactly once.
            slice_in(high, args[0], offset, size, depth + 1, earlier, budget)
        }
        ExprKind::Op { code: OpCode::SubPiece, args, .. } if args.len() == 2 => {
            let inner = u16::try_from(semantic::subpiece_offset(high, &args)?).ok()?;
            if inner.checked_add(width)? > expr_size(high, args[0]) {
                return None;
            }
            slice_in(high, args[0], inner.checked_add(offset)?, size, depth + 1, earlier, budget)
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            let low_width = expr_size(high, args[1]);
            if low_width == 0 || low_width.checked_add(expr_size(high, args[0]))? != width {
                return None;
            }
            if end <= low_width {
                let kept = slice_in(high, args[1], offset, size, depth + 1, earlier, budget)?;
                traps::droppable(high, args[0], kept, earlier).then_some(kept)
            } else if offset >= low_width {
                let kept =
                    slice_in(high, args[0], offset - low_width, size, depth + 1, earlier, budget)?;
                traps::droppable(high, args[1], kept, earlier).then_some(kept)
            } else {
                let low = slice_in(
                    high,
                    args[1],
                    offset,
                    low_width - offset,
                    depth + 1,
                    earlier,
                    budget,
                )?;
                let upper =
                    slice_in(high, args[0], 0, end - low_width, depth + 1, earlier, budget)?;
                Some(high.intern(ExprKind::Op {
                    code: OpCode::Piece,
                    args: [upper, low].into_iter().collect(),
                    size,
                }))
            }
        }
        // Low bytes of these results depend only on the low bytes of their
        // operands (modular arithmetic, bitwise logic, a left shift whose
        // count stays as is: a count of at least the narrow width yields
        // zero in both widths). Every operand is retained, so nothing with
        // an effect disappears; only the never-observed upper half does.
        ExprKind::Op {
            code:
                code @ (OpCode::IntAdd
                | OpCode::IntSub
                | OpCode::IntMult
                | OpCode::IntAnd
                | OpCode::IntOr
                | OpCode::IntXor),
            args,
            ..
        } if offset == 0
            && !identity
            && args.len() == 2
            && args.iter().all(|&a| expr_size(high, a) == width) =>
        {
            let left = slice_in(high, args[0], 0, size, depth + 1, earlier, budget)?;
            let right = slice_in(high, args[1], 0, size, depth + 1, earlier, budget)?;
            Some(fold_bitwise(high, code, left, right, size))
        }
        ExprKind::Op { code: code @ (OpCode::IntNegate | OpCode::IntNot), args, .. }
            if offset == 0 && !identity && args.len() == 1 && expr_size(high, args[0]) == width =>
        {
            let operand = slice_in(high, args[0], 0, size, depth + 1, earlier, budget)?;
            Some(narrow_op(high, code, [operand], size))
        }
        ExprKind::Op { code: OpCode::IntLeft, args, .. }
            if offset == 0 && !identity && args.len() == 2 && expr_size(high, args[0]) == width =>
        {
            let value = slice_in(high, args[0], 0, size, depth + 1, earlier, budget)?;
            Some(narrow_op(high, OpCode::IntLeft, [value, args[1]], size))
        }
        // An extension wider than the requested slice: the slice is the same
        // extension to the narrower width (the source fits below it).
        ExprKind::Op { code: code @ (OpCode::IntZExt | OpCode::IntSExt), args, .. }
            if offset == 0
                && !identity
                && args.len() == 1
                && expr_size(high, args[0]) > 0
                && expr_size(high, args[0]) < size =>
        {
            Some(narrow_op(high, code, [args[0]], size))
        }
        _ if identity => Some(source),
        _ => Some(slice_expr(high, source, offset, size)),
    }
}

/// A narrowed bitwise operation with a constant operand that decides it:
/// `x & 0` (the slice of `v & 0xFFFFFF00`) is `0`, `x | 0`, `x ^ 0` and
/// `x & ~0` are `x`, `x | ~0` is `~0`. A dropped operand must be pure.
fn fold_bitwise(
    high: &mut HighFunc,
    code: OpCode,
    left: ExprId,
    right: ExprId,
    size: u16,
) -> ExprId {
    let ones = const_in_width(u64::MAX, size);
    let value = |high: &HighFunc, e: ExprId| match high.expr(e) {
        ExprKind::Const { value, .. } => Some(const_in_width(*value, size)),
        _ => None,
    };
    for (c, other) in [(left, right), (right, left)] {
        let Some(k) = value(high, c) else { continue };
        let keep = match (code, k) {
            (OpCode::IntOr | OpCode::IntXor, 0) => Some(other),
            (OpCode::IntAnd, k) if k == ones => Some(other),
            (OpCode::IntAnd, 0) if identities::pure(high, other) => Some(c),
            (OpCode::IntOr, k) if k == ones && identities::pure(high, other) => Some(c),
            _ => None,
        };
        if let Some(e) = keep {
            return e;
        }
    }
    narrow_op(high, code, [left, right], size)
}

fn narrow_op<const N: usize>(
    high: &mut HighFunc,
    code: OpCode,
    args: [ExprId; N],
    size: u16,
) -> ExprId {
    high.intern(ExprKind::Op { code, args: args.into_iter().collect(), size })
}

fn slice_expr(high: &mut HighFunc, source: ExprId, offset: u16, size: u16) -> ExprId {
    let offset = high.intern(ExprKind::Const { value: u64::from(offset), size: 1 });
    high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: [source, offset].into_iter().collect(),
        size,
    })
}

/// A 128-bit zero extension returned only through its low float lane does not
/// require a 128-bit C temporary. Do not narrow values used anywhere else.
pub(super) fn project(
    high: &mut HighFunc,
    returns: &rustc_hash::FxHashMap<BlockId, VarId>,
    sig: &Signature,
    st: &Structured,
) {
    let Some(ret) = sig.ret.filter(|r| r.kind == ValueKind::Float && matches!(r.size, 4 | 8))
    else {
        return;
    };
    let mut reads = HashSet::new();
    let mut seen = HashSet::new();
    let mut stack = Vec::new();
    let mut defs: HashMap<VarId, Option<ExprId>> = HashMap::new();
    for r in &st.regions {
        match r {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                stack.push(*cond);
            }
            Region::For { init, cond, step, .. } => {
                stack.extend(*init);
                stack.push(*cond);
                stack.extend(*step);
            }
            Region::Switch { val, .. } => stack.push(*val),
            Region::JumpInd { target } => stack.push(*target),
            // A scalar float return consumes only the proven low lane.
            _ => {}
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    defs.entry(*dst).and_modify(|d| *d = None).or_insert(Some(*src));
                    stack.push(*src);
                }
                Stmt::Store { addr, val, .. } => stack.extend([*addr, *val]),
                Stmt::Call { target, args, ret, .. } => {
                    if let Some(v) = ret {
                        defs.insert(*v, None);
                    }
                    if let CallTarget::Indirect(e) = target {
                        stack.push(*e);
                    }
                    stack.extend(args.iter().copied());
                }
                Stmt::Branch { cond, .. } => stack.extend(*cond),
                Stmt::Return { val, .. } => stack.extend(*val),
                Stmt::JumpInd { target, .. } => stack.push(*target),
            }
        }
    }
    while let Some(e) = stack.pop() {
        if seen.len() >= 1 << 16 {
            return;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(v) => {
                reads.insert(*v);
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Const { .. } => {}
        }
    }
    let mut targets: Vec<_> = returns.values().copied().collect();
    targets.sort_unstable_by_key(|v| v.index());
    targets.dedup();
    for v in targets {
        if reads.contains(&v) {
            continue;
        }
        let Some(Some(src)) = defs.get(&v).copied() else { continue };
        let ExprKind::Op { code: OpCode::IntZExt, args, size } = high.expr(src) else { continue };
        if *size <= 8 || args.len() != 1 || expr_size(high, args[0]) > 8 {
            continue;
        }
        let args = args.clone();
        let narrowed = high.intern(ExprKind::Op { code: OpCode::IntZExt, args, size: 8 });
        high.vars[v.index()].hint = TypeHint::Unknown { size: ret.size.max(8) };
        for b in &mut high.blocks {
            for s in &mut b.stmts {
                if let Stmt::Assign { dst, src, .. } = s
                    && *dst == v
                {
                    *src = narrowed;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::high::HighBlock;

    /// The last assignment of a large function is narrowed as the first is.
    #[test]
    fn the_bound_grows_with_the_function() {
        let mut h = HighFunc::empty();
        let id = vect_ir::CfgBuilder::new(0x1000).add_block(0x1000, 0x1010);
        let abi = Abi::for_bits(32);
        let upper = h.intern(ExprKind::Const { value: 0, size: 4 });
        let assigned = |n: u32| {
            let origin = VarOrigin::LiveOut { slot: abi.ret_int.offset };
            let dst = h.intern_var(format!("v{n}"), TypeHint::Unknown { size: 8 }, origin);
            let low = h.intern(ExprKind::Const { value: n.into(), size: 4 });
            let args = [upper, low].into();
            let src = h.intern(ExprKind::Op { code: OpCode::Piece, args, size: 8 });
            Stmt::Assign { dst, src, addr: 0x1000 }
        };
        let stmts: Vec<Stmt> = (0..40_000).map(assigned).collect();
        let (start, end) = (0x1000, 0x1010);
        h.blocks.push(HighBlock { id, start, end, succs: vec![], preds: vec![], stmts });
        h.entry = Some(id);
        project_gp32(&mut h, &Structured::empty(), &abi);
        let wide = |s: &&Stmt| matches!(s, Stmt::Assign { src, .. } if expr_size(&h, *src) != 4);
        assert_eq!(h.blocks[0].stmts.iter().filter(wide).count(), 0);
    }
}
