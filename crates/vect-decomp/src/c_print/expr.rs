//! Expression printing: operators, casts, constants and C integer type names.
use super::*;

/// Предел вложенности печати выражения: печать рекурсивна по дереву, а
/// глубину дерева задаёт вход. Построитель High сам держит свёртку в
/// `MAX_FOLD_DEPTH` (`high/facts.rs`); этот предел — страховка от деревьев,
/// собранных после него (деобфускатор, ручной High).
pub(super) const MAX_PRINT_DEPTH: u32 = 256;

/// Предел узлов одного выражения: DAG после деобфускации (общие поддеревья)
/// печатается деревом, и `dup; mul` по кругу раздувает текст экспоненциально.
pub(super) const MAX_PRINT_NODES: u32 = 1 << 16;

pub(super) fn emit_expr(p: &mut Printer, high: &HighFunc, id: ExprId) {
    if p.expr_depth == 0 {
        p.expr_nodes = 0;
    }
    p.expr_nodes = p.expr_nodes.saturating_add(1);
    if p.expr_depth >= MAX_PRINT_DEPTH || p.expr_nodes > MAX_PRINT_NODES {
        p.elide_expr();
        return;
    }
    p.expr_depth += 1;
    emit_expr_inner(p, high, id);
    p.expr_depth -= 1;
}

pub(super) fn emit_expr_inner(p: &mut Printer, high: &HighFunc, id: ExprId) {
    if matches!(high.expr(id), ExprKind::Var(_) | ExprKind::Load { .. }) {
        semantic::representation_width(p, expr_size(high, id));
    }
    // Адрес стека, смещение которого доказал кадр, — адрес слота (CS-0).
    if let Some(k) = stack_address(high, id, &p.abi) {
        p.write("(");
        p.write(tname(&p.abi, false, p.abi.ptr));
        p.write(")");
        if !memory::emit_address(p, k) {
            p.write("&");
            p.write(&slot_c_name(k));
        }
        return;
    }
    match high.expr(id) {
        ExprKind::Var(vid) => p.write(&var_c_name(&high.vars[vid.index()])),
        ExprKind::Const { value, size } => p.write(&const_in_width(*value, *size).to_string()),
        ExprKind::Load { addr, size, class } => {
            if !matches!(size, 1 | 2 | 4 | 8) {
                semantic::emit_unknown(p, high, OpCode::Load, &[*addr], *size);
                return;
            }
            if let Some(offset) = frame_slot(high, *addr, *class, &p.abi)
                && memory::emit_load(p, offset, *size)
            {
                return;
            }
            if !try_emit_typed_mem(p, high, *addr, *size, true) {
                if let Some(offset) = frame_slot(high, *addr, *class, &p.abi) {
                    p.write(&slot_c_name(offset));
                } else {
                    p.write("*(");
                    p.write(tname(&p.abi, false, *size));
                    p.write(" *)(");
                    emit_expr(p, high, *addr);
                    p.write(")");
                }
            }
        }
        ExprKind::Op { code, args, size } => emit_op(p, high, *code, args, *size),
    }
}

pub(super) fn emit_op(p: &mut Printer, high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) {
    if matches!(code, OpCode::Piece | OpCode::SubPiece) && (1..=8).contains(&size) {
        if p.abi.bits == 32 && size > p.abi.ptr {
            semantic::representation_width(p, size);
        }
    } else {
        semantic::representation_width(p, size);
    }
    if semantic::needs_boundary(high, code, args, size) {
        semantic::emit_unknown(p, high, code, args, size);
        return;
    }
    if let Some(v) = identities::absorbed(high, code, args, size) {
        p.write(&v.to_string());
        return;
    }
    if semantic::emit_helper(p, high, code, args) {
        return;
    }
    match code {
        OpCode::Copy => match args.first() {
            Some(&a) => emit_expr(p, high, a),
            None => semantic::emit_unknown(p, high, code, args, size),
        },
        OpCode::IntZExt => {
            p.write("(");
            p.write(tname(&p.abi, false, size));
            p.write(")(");
            match args.first() {
                Some(&a) => emit_expr(p, high, a),
                None => p.write("0"),
            }
            p.write(")");
        }
        OpCode::IntSExt => {
            let src = args.first().copied();
            let src_size = src.map(|a| expr_size(high, a)).unwrap_or(size);
            p.write("(");
            p.write(tname(&p.abi, true, size));
            p.write(")(");
            p.write("(");
            p.write(tname(&p.abi, true, src_size));
            p.write(")(");
            match src {
                Some(a) => emit_expr(p, high, a),
                None => p.write("0"),
            }
            p.write("))");
        }
        OpCode::SubPiece => emit_subpiece(p, high, args, size),
        OpCode::Piece => emit_piece(p, high, args, size),
        OpCode::BoolNot => {
            p.write("!");
            emit_operand(p, high, args.first().copied(), size, false, false);
        }
        OpCode::IntNegate => emit_unary(p, high, "-", args, size, true),
        OpCode::IntNot => emit_unary(p, high, "~", args, size, true),
        _ => match bin_op(code) {
            Some(op) => emit_bin(p, high, op, args, size, is_arith(code), is_signed_code(code)),
            None => semantic::emit_unknown(p, high, code, args, size),
        },
    }
}

pub(super) fn emit_subpiece(p: &mut Printer, high: &HighFunc, args: &[ExprId], size: u16) {
    let shift = semantic::subpiece_offset(high, args).expect("validated SubPiece offset") * 8;
    if shift == 0 && return_bits::emit_low_product_gp32(p, high, args, size) {
        return;
    }
    if p.abi.bits == 32 && shift >= 32 {
        if !return_bits::emit_upper_word_gp32(p, high, args, size) {
            semantic::emit_unknown(p, high, OpCode::SubPiece, args, size);
        }
        return;
    }
    p.write("(");
    p.write(int_name(false, size.next_power_of_two()));
    p.write(")(");
    match args.first() {
        Some(&a) if shift == 0 => emit_expr(p, high, a),
        Some(&a) => {
            p.write(&format!("(({})(", semantic::structural_carrier(expr_size(high, a))));
            emit_expr(p, high, a);
            p.write(") >> ");
            p.write(&shift.to_string());
            p.write(")");
        }
        None => p.write("0"),
    }
    if !matches!(size, 1 | 2 | 4 | 8) {
        p.write(&format!(" & {}", semantic::structural_mask(size)));
    }
    p.write(")");
}

pub(super) fn emit_piece(p: &mut Printer, high: &HighFunc, args: &[ExprId], size: u16) {
    let [hi, lo] = args else {
        semantic::emit_unknown(p, high, OpCode::Piece, args, size);
        return;
    };
    let lo_size = expr_size(high, *lo);
    if !(2..=8).contains(&size)
        || lo_size == 0
        || lo_size >= size
        || expr_size(high, *hi).saturating_add(lo_size) != size
    {
        semantic::emit_unknown(p, high, OpCode::Piece, args, size);
        return;
    }
    let carrier = semantic::structural_carrier(size);
    p.write(&format!("({})(((({carrier})(", int_name(false, size.next_power_of_two())));
    emit_expr(p, high, *hi);
    p.write(&format!(") << {}) | (({carrier})(", lo_size * 8));
    emit_expr(p, high, *lo);
    p.write(&format!(
        ") & {})) & {})",
        semantic::structural_mask(lo_size),
        semantic::structural_mask(size)
    ));
}

pub(super) fn emit_unary(
    p: &mut Printer,
    high: &HighFunc,
    op: &str,
    args: &[ExprId],
    size: u16,
    arith: bool,
) {
    p.write("(");
    p.write(tname(&p.abi, false, size));
    p.write(")(");
    p.write(op);
    emit_operand(p, high, args.first().copied(), size, arith, false);
    p.write(")");
}

pub(super) fn emit_bin(
    p: &mut Printer,
    high: &HighFunc,
    op: &str,
    args: &[ExprId],
    size: u16,
    arith: bool,
    signed: bool,
) {
    let cmp = is_cmp_op(op);
    p.write("(");
    p.write(tname(&p.abi, signed && !cmp, size));
    p.write(")(");
    let lsz = args.first().map(|&a| expr_size(high, a)).unwrap_or(size);
    let rsz = args.get(1).map(|&a| expr_size(high, a)).unwrap_or(size);
    emit_operand(p, high, args.first().copied(), lsz, arith, signed);
    p.write(" ");
    p.write(op);
    p.write(" ");
    emit_operand(p, high, args.get(1).copied(), rsz, arith, signed);
    p.write(")");
}

pub(super) fn emit_operand(
    p: &mut Printer,
    high: &HighFunc,
    id: Option<ExprId>,
    size: u16,
    arith: bool,
    signed: bool,
) {
    let Some(id) = id else {
        p.write("0");
        return;
    };
    if signed {
        p.write("(");
        p.write(tname(&p.abi, true, size));
        p.write(")");
        match high.expr(id) {
            ExprKind::Const { value, .. } => p.write(&signed_const(*value, size)),
            _ => {
                p.write("(");
                emit_expr(p, high, id);
                p.write(")");
            }
        }
        return;
    }
    if arith && size < 4 {
        p.write("(uint32_t)(");
        p.write(int_name(false, size));
        p.write(")(");
        emit_expr(p, high, id);
        p.write(")");
        return;
    }
    if arith && let ExprKind::Const { value, size: own } = high.expr(id) {
        p.write("(");
        p.write(tname(&p.abi, false, size));
        p.write(")");
        p.write(&const_in_width(*value, *own).to_string());
        return;
    }
    // A signed hint or signed-producing expression must not change the
    // interpretation of an unsigned opcode, including comparisons.
    let signed_representation = match high.expr(id) {
        ExprKind::Var(v) => matches!(high.vars[v.index()].hint, TypeHint::Signed { .. }),
        ExprKind::Op { code, .. } => {
            matches!(code, OpCode::IntSExt | OpCode::IntSDiv | OpCode::IntSRem | OpCode::IntSRight)
        }
        _ => false,
    };
    if signed_representation {
        p.write("(");
        p.write(int_name(false, size));
        p.write(")(");
        emit_expr(p, high, id);
        p.write(")");
        return;
    }
    emit_expr(p, high, id);
}

/// Значение константы в её ширине: лифтер может оставить биты выше неё
/// (`cmp eax, -1` — `u64::MAX` шириной 4), а C сравнил бы `uint32_t` с
/// 64-битным числом и не совпал бы никогда.
pub(super) fn const_in_width(value: u64, size: u16) -> u64 {
    match size {
        1..=7 => value & ((1u64 << (8 * u32::from(size))) - 1),
        _ => value,
    }
}

pub(super) fn is_arith(code: OpCode) -> bool {
    matches!(
        code,
        OpCode::IntAdd
            | OpCode::IntSub
            | OpCode::IntMult
            | OpCode::IntDiv
            | OpCode::IntSDiv
            | OpCode::IntRem
            | OpCode::IntSRem
            | OpCode::IntAnd
            | OpCode::IntOr
            | OpCode::IntXor
            | OpCode::IntLeft
            | OpCode::IntRight
            | OpCode::IntSRight
    )
}

pub(super) fn is_signed_code(code: OpCode) -> bool {
    matches!(
        code,
        OpCode::IntSLess
            | OpCode::IntSLessEqual
            | OpCode::IntSDiv
            | OpCode::IntSRem
            | OpCode::IntSRight
    )
}

pub(super) fn is_cmp_op(op: &str) -> bool {
    matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=")
}

pub(super) fn bin_op(code: OpCode) -> Option<&'static str> {
    Some(match code {
        OpCode::IntAdd => "+",
        OpCode::IntSub => "-",
        OpCode::IntMult => "*",
        OpCode::IntDiv | OpCode::IntSDiv => "/",
        OpCode::IntRem | OpCode::IntSRem => "%",
        OpCode::IntAnd => "&",
        OpCode::IntOr => "|",
        OpCode::IntXor => "^",
        OpCode::IntLeft => "<<",
        OpCode::IntRight | OpCode::IntSRight => ">>",
        OpCode::IntEqual => "==",
        OpCode::IntNotEqual => "!=",
        OpCode::IntLess | OpCode::IntSLess => "<",
        OpCode::IntLessEqual | OpCode::IntSLessEqual => "<=",
        OpCode::BoolAnd => "&&",
        OpCode::BoolOr => "||",
        _ => return None,
    })
}

pub(super) fn expr_size(high: &HighFunc, id: ExprId) -> u16 {
    match high.expr(id) {
        ExprKind::Const { size, .. } | ExprKind::Load { size, .. } | ExprKind::Op { size, .. } => {
            *size
        }
        ExprKind::Var(v) => match high.vars.get(v.index()).map(|x| x.hint) {
            Some(
                TypeHint::Unsigned { size }
                | TypeHint::Signed { size }
                | TypeHint::Pointer { size }
                | TypeHint::Unknown { size },
            ) => size,
            None => 8,
        },
    }
}

pub(super) fn signed_const(value: u64, size: u16) -> String {
    let s = match size {
        1 => value as i8 as i64,
        2 => value as i16 as i64,
        4 => value as i32 as i64,
        _ => value as i64,
    };
    if s < 0 { format!("({s})") } else { s.to_string() }
}

pub(super) fn c_type(hint: TypeHint, abi: &Abi) -> String {
    match hint {
        TypeHint::Pointer { .. } => "void *".to_owned(),
        TypeHint::Signed { size } => tname(abi, true, size).to_owned(),
        TypeHint::Unsigned { size } | TypeHint::Unknown { size } => {
            tname(abi, false, size).to_owned()
        }
    }
}

pub(super) fn tname(abi: &Abi, signed: bool, size: u16) -> &'static str {
    int_name(signed, if abi.bits == 32 { size.min(abi.ptr) } else { size })
}

pub(super) fn int_name(signed: bool, size: u16) -> &'static str {
    match (signed, size) {
        (false, 1) => "uint8_t",
        (false, 2) => "uint16_t",
        (false, 4) => "uint32_t",
        (false, 8) => "uint64_t",
        (true, 1) => "int8_t",
        (true, 2) => "int16_t",
        (true, 4) => "int32_t",
        (true, 8) => "int64_t",
        (false, _) => "uint64_t",
        (true, _) => "int64_t",
    }
}
