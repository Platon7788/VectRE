//! Explicit boundaries for operations whose machine semantics C cannot express yet.
use super::*;
use vect_lift::x86::X86Lifter;

fn unknown_name(p: &Printer, high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) -> String {
    if let OpCode::Intrinsic(id) = code
        && let Some(name) = X86Lifter::intrinsic_name(id)
    {
        // The widths make one name one prototype in every function.
        let widths = args.iter().map(|&a| format!("_{}", expr_size(high, a))).collect::<String>();
        return format!("__vect_unknown_{}_{size}{widths}", name.to_lowercase());
    }
    let code = format!("{code:?}").replace(['(', ')', ' '], "_");
    let widths = args.iter().map(|&a| format!("_{}", expr_size(high, a))).collect::<String>();
    format!("__vect_unknown_{:X}_{code}_{size}{widths}", p.func_addr)
}

pub(super) fn supported(code: OpCode) -> bool {
    bin_op(code).is_some()
        || matches!(
            code,
            OpCode::Copy
                | OpCode::IntZExt
                | OpCode::IntSExt
                | OpCode::SubPiece
                | OpCode::Piece
                | OpCode::BoolNot
                | OpCode::IntNegate
                | OpCode::IntNot
                | OpCode::IntCarry
                | OpCode::IntSCarry
                | OpCode::IntSBorrow
        )
}

fn helper_name(code: OpCode, width: u16) -> Option<String> {
    let name = match code {
        OpCode::IntCarry => "carry",
        OpCode::IntSCarry => "scarry",
        OpCode::IntSBorrow => "sborrow",
        OpCode::IntLeft => "shl",
        OpCode::IntRight => "shr",
        OpCode::IntSRight => "sar",
        _ => return None,
    };
    Some(format!("__vect_{name}_{width}"))
}

pub(super) fn emit_helper(p: &mut Printer, high: &HighFunc, code: OpCode, args: &[ExprId]) -> bool {
    let Some(&first) = args.first() else { return false };
    if emit_shift(p, high, code, args) {
        return true;
    }
    let Some(name) = helper_name(code, expr_size(high, first)) else { return false };
    p.write(&format!("{name}_{:X}", p.func_addr));
    p.write("(");
    for (i, &a) in args.iter().enumerate() {
        if i > 0 {
            p.write(", ");
        }
        emit_expr(p, high, a);
    }
    p.write(")");
    true
}

/// The value of a constant or of a mask over one (`1 & 31` in a shift).
fn constant(high: &HighFunc, id: ExprId) -> Option<u64> {
    let plain = |id: ExprId| {
        let mut id = id;
        for _ in 0..8 {
            id = match high.expr(id) {
                ExprKind::Const { value, size } => return Some(const_in_width(*value, *size)),
                ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt, args, .. } => args[0],
                _ => return None,
            };
        }
        None
    };
    match high.expr(id) {
        ExprKind::Op { code: OpCode::IntAnd, args, .. } => Some(plain(args[0])? & plain(args[1])?),
        _ => plain(id),
    }
}

/// A shift by a number of bits the value has is C's own.
fn emit_shift(p: &mut Printer, high: &HighFunc, code: OpCode, args: &[ExprId]) -> bool {
    let sign = match code {
        OpCode::IntLeft => "<<",
        OpCode::IntRight | OpCode::IntSRight => ">>",
        _ => return false,
    };
    let &[x, count] = args else { return false };
    let (width, count) = (expr_size(high, x), constant(high, count));
    let Some(count) = count.filter(|k| matches!(width, 4 | 8) && *k < u64::from(width) * 8) else {
        return false;
    };
    let signed = code == OpCode::IntSRight;
    let target = if signed { CTy::I(width) } else { CTy::U(width) };
    let bare = std::mem::take(&mut p.top_bare);
    if !bare {
        p.write("(");
    }
    let m = p.mark();
    let ctx = Operand { arith: false, signed, wraps: false };
    if emit_operand(p, high, Some(x), width, ctx, None) != target {
        p.insert_at(m, &format!("({})(", int_name(signed, width)));
        p.write(")");
    }
    p.write(&format!(" {sign} {count}"));
    if !bare {
        p.write(")");
    }
    p.set_out(target, if bare { Shape::Other } else { Shape::Paren });
    true
}

fn declare_helper(p: &mut Printer, code: OpCode, width: u16, name: &str) {
    let bits = width * 8;
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let sign = 1u64 << (bits - 1);
    // A narrow machine operation needs no 64-bit arithmetic runtime on x86.
    // The shift count remains wide: reject overshifts before narrowing it.
    let narrow = width <= 4;
    let suffix = if narrow { "U" } else { "ULL" };
    let value_type = if narrow { "uint32_t" } else { "uint64_t" };
    let count = if narrow { "(uint32_t)y" } else { "y" };
    let body = match code {
        OpCode::IntCarry => format!("return x > {mask}{suffix} - y;"),
        OpCode::IntSCarry => format!("return ((~(x ^ y) & (x ^ (x + y))) & {sign}{suffix}) != 0;"),
        OpCode::IntSBorrow => format!("return (((x ^ y) & (x ^ (x - y))) & {sign}{suffix}) != 0;"),
        OpCode::IntLeft => format!("return y >= {bits} ? 0 : (x << {count}) & {mask}{suffix};"),
        OpCode::IntRight => format!("return y >= {bits} ? 0 : x >> {count};"),
        OpCode::IntSRight => format!(
            "if (y >= {bits}) return (x & {sign}{suffix}) ? {mask}{suffix} : 0; if (!y) return x; return (x >> {count}) | ((x & {sign}{suffix}) ? ({mask}{suffix} ^ ({mask}{suffix} >> {count})) : 0);"
        ),
        _ => unreachable!(),
    };
    let ty = if code.is_predicate() { "uint8_t" } else { value_type };
    // Shift count has its own width; never mask it to the value's width.
    let mask_y = if code.is_predicate() { format!(" y &= {mask}{suffix};") } else { String::new() };
    let rhs_type = if code.is_predicate() { value_type } else { "uint64_t" };
    p.write(&format!(
        "static {ty} {name}({value_type} x, {rhs_type} y) {{ x &= {mask}{suffix};{mask_y} {body} }}\n"
    ));
}

pub(super) fn needs_boundary(high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) -> bool {
    if fp::op_of(high, code, args, size).is_some() {
        return false;
    }
    let structural = matches!(code, OpCode::Piece | OpCode::SubPiece);
    let width_supported = |width| {
        if structural { (1..=8).contains(&width) } else { matches!(width, 1 | 2 | 4 | 8) }
    };
    let arity = if matches!(code, OpCode::Intrinsic(_)) {
        args.len()
    } else if matches!(
        code,
        OpCode::Copy
            | OpCode::IntZExt
            | OpCode::IntSExt
            | OpCode::BoolNot
            | OpCode::IntNegate
            | OpCode::IntNot
    ) {
        1
    } else {
        2
    };
    !supported(code)
        || args.len() != arity
        || !width_supported(size)
        || args.iter().any(|&a| !width_supported(expr_size(high, a)))
        || (code == OpCode::SubPiece
            && subpiece_offset(high, args).is_none_or(|offset| {
                args.first().is_none_or(|&a| {
                    offset.saturating_add(u64::from(size)) > u64::from(expr_size(high, a))
                })
            }))
        || (helper_name(code, 1).is_some()
            && args.first().is_some_and(|&a| !matches!(expr_size(high, a), 1 | 2 | 4 | 8)))
        || (code == OpCode::Piece
            && (args.len() != 2
                || !(2..=8).contains(&size)
                || args
                    .get(1)
                    .is_some_and(|&a| expr_size(high, a) == 0 || expr_size(high, a) >= size)
                || (args.len() == 2
                    && expr_size(high, args[0]).saturating_add(expr_size(high, args[1])) != size)))
}

/// Only a literal offset has proven byte-offset semantics here. The frame
/// address recognizer's `as_const` deliberately looks through other operations.
pub(super) fn subpiece_offset(high: &HighFunc, args: &[ExprId]) -> Option<u64> {
    match high.expr(*args.get(1)?) {
        ExprKind::Const { value, size } => Some(const_in_width(*value, *size)),
        _ => None,
    }
}

/// Use a real unsigned C container without widening a proven 32-bit shift.
pub(super) fn structural_carrier(size: u16) -> &'static str {
    if size <= 4 { "uint32_t" } else { "uint64_t" }
}

pub(super) fn structural_mask(size: u16) -> String {
    let suffix = if size <= 4 { "U" } else { "ULL" };
    format!("{:#X}{suffix}", const_in_width(u64::MAX, size)).replacen("0X", "0x", 1)
}

/// Refuse representations for which `tname` would silently select another width.
pub(super) fn representation_width(p: &mut Printer, size: u16) {
    let message = if !matches!(size, 1 | 2 | 4 | 8) {
        format!("C emission: integer representation width {size} is not modelled")
    } else {
        return;
    };
    let diagnostic = Diagnostic { kind: DiagnosticKind::Refusal, addr: p.func_addr, message };
    if !p.diagnostics.contains(&diagnostic) {
        p.diagnostics.push(diagnostic);
    }
}

/// A refusal of the whole function, once per message.
pub(super) fn refuse(p: &mut Printer, message: &str) {
    let diagnostic =
        Diagnostic { kind: DiagnosticKind::Refusal, addr: p.func_addr, message: message.into() };
    if !p.diagnostics.contains(&diagnostic) {
        p.diagnostics.push(diagnostic);
    }
}

/// x86: a register variable still wider than a word is the lifter's
/// eight-byte slot, not a value (a GPR is narrowed to its word before
/// printing; FS/GS bases and other slots below the vector file are 32-bit
/// architecturally). Its upper half does not exist — refuse rather than print
/// a `uint64_t`. Vector registers (`xmm`, from slot 256) do carry eight-byte
/// lanes, and an x87 stack slot (`st0..st7`) holds a whole double.
pub(super) fn register_slot_width(p: &mut Printer, high: &HighFunc, v: VarId) {
    if p.abi.bits != 32 {
        return;
    }
    let Some(var) = high.vars.get(v.index()) else { return };
    let slot = match var.origin {
        VarOrigin::LiveOut { slot } => slot,
        _ => return,
    };
    let size = match var.hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    };
    if slot >= 256 || crate::abi::is_x87_slot(slot) || size <= p.abi.ptr {
        return;
    }
    let diagnostic = Diagnostic {
        kind: DiagnosticKind::Refusal,
        addr: p.func_addr,
        message: "C emission: an x86 register slot is wider than its register".into(),
    };
    if !p.diagnostics.contains(&diagnostic) {
        p.diagnostics.push(diagnostic);
    }
}

pub(super) fn declare(p: &mut Printer, high: &HighFunc, st: &Structured, sig: &Signature) {
    for param in sig.params.iter().filter(|param| param.kind == ValueKind::Int) {
        representation_width(p, param.size);
        // x86: a register holds a word; an eight-byte register parameter is
        // the lifter's slot width, not an ABI contract.
        if p.abi.bits == 32
            && param.size > p.abi.ptr
            && matches!(param.loc, crate::signature::ParamLoc::Reg(_))
        {
            let diagnostic = Diagnostic {
                kind: DiagnosticKind::Refusal,
                addr: p.func_addr,
                message: "C emission: an x86 register parameter is wider than its register".into(),
            };
            if !p.diagnostics.contains(&diagnostic) {
                p.diagnostics.push(diagnostic);
            }
        }
    }
    if let Some(ret) = sig.ret.filter(|ret| ret.kind == ValueKind::Int) {
        representation_width(p, ret.size);
    }
    let mut names = BTreeSet::new();
    let mut helpers = BTreeSet::new();
    let mut roots = Vec::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                // Not printed ([`FrameUse::elides_assign`]).
                Stmt::Assign { dst, src, .. }
                    if p.frame.dead.contains(dst) && identities::pure(high, *src) => {}
                Stmt::Assign { src, .. } => roots.push(*src),
                Stmt::Store { addr, val, .. } => roots.extend([*addr, *val]),
                Stmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(e) = target {
                        roots.push(*e);
                    }
                    roots.extend(args.iter().copied());
                }
                Stmt::Branch { cond, .. } => roots.extend(*cond),
                Stmt::Return { val, .. } => roots.extend(*val),
                Stmt::JumpInd { target, .. } => roots.push(*target),
            }
        }
    }
    for r in &st.regions {
        match r {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                roots.push(*cond)
            }
            Region::For { init, cond, step, .. } => {
                roots.extend(*init);
                roots.push(*cond);
                roots.extend(*step);
            }
            Region::Switch { val, .. } => roots.push(*val),
            Region::Return { val, .. } => roots.extend(*val),
            Region::JumpInd { target } => roots.push(*target),
            _ => {}
        }
    }
    let mut reachable = HashSet::new();
    while let Some(e) = roots.pop() {
        if !reachable.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Op { args, .. } => roots.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => roots.push(*addr),
            _ => {}
        }
    }
    for (index, e) in high.exprs.iter().enumerate() {
        if !reachable.contains(&ExprId(index as u32)) {
            continue;
        }
        let (code, args, size) = match e {
            ExprKind::Op { code, args, size } => (*code, args.to_vec(), *size),
            ExprKind::Load { addr, size, .. } if !matches!(size, 1 | 2 | 4 | 8) => {
                (OpCode::Load, vec![*addr], *size)
            }
            _ => continue,
        };
        if fp::op_of(high, code, &args, size).is_some() {
            continue;
        }
        if !needs_boundary(high, code, &args, size)
            && let Some(&first) = args.first()
            && let Some(name) = helper_name(code, expr_size(high, first))
            && helpers.insert(name.clone())
        {
            declare_helper(p, code, expr_size(high, first), &format!("{name}_{:X}", p.func_addr));
        }
        if !needs_boundary(high, code, &args, size) {
            continue;
        }
        // Also declare malformed/too-wide supported operations' boundaries.
        let name = unknown_name(p, high, code, &args, size);
        if !names.insert(name.clone()) {
            continue;
        }
        let result = if size == 0 { "void" } else { int_name(false, size) };
        p.write(&format!("{result} {name}("));
        if args.is_empty() {
            p.write("void");
        }
        for (i, &a) in args.iter().enumerate() {
            if i > 0 {
                p.write(", ");
            }
            p.write(int_name(false, expr_size(high, a)));
        }
        p.write(");\n");
    }
    for b in &high.blocks {
        for stmt in &b.stmts {
            let Stmt::Store { addr, val, size, .. } = stmt else { continue };
            if matches!(size, 1 | 2 | 4 | 8) {
                continue;
            }
            let name = unknown_name(p, high, OpCode::Store, &[*addr, *val], *size);
            if names.insert(name.clone()) {
                p.write(&format!("void {name}(uint64_t, uint64_t);\n"));
            }
        }
    }
    if sig.params.iter().any(|q| q.kind == ValueKind::Float && !fp::float_param(p, q)) {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: p.func_addr,
            message: "C emission: floating parameter ABI/bit representation is not modelled yet"
                .into(),
        });
    }
    if let Some(r) = sig.ret
        && r.kind == ValueKind::Float
        && !matches!(r.size, 4 | 8)
    {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: p.func_addr,
            message: format!("C emission: floating return width {} is not modelled", r.size),
        });
    }
}

pub(super) fn emit_unknown(
    p: &mut Printer,
    high: &HighFunc,
    code: OpCode,
    args: &[ExprId],
    size: u16,
) {
    p.write(&unknown_name(p, high, code, args, size));
    p.write("(");
    for (i, &a) in args.iter().enumerate() {
        if i > 0 {
            p.write(", ");
        }
        emit_expr(p, high, a);
    }
    p.write(")");
    let diagnostic = Diagnostic {
        kind: DiagnosticKind::Refusal,
        addr: p.cur_leaf.and_then(|b| high.block(b)).map_or(p.func_addr, |b| b.start),
        message: match code {
            OpCode::Intrinsic(id) => format!(
                "C emission: the instruction {} is a call of an unknown function",
                X86Lifter::intrinsic_name(id).unwrap_or_else(|| format!("{}", id.0))
            ),
            _ => format!(
                "C emission: unresolved {code:?} ({size} bytes); explicit provider boundary, not a recovered value"
            ),
        },
    };
    if !p.diagnostics.contains(&diagnostic) {
        p.diagnostics.push(diagnostic);
    }
}
