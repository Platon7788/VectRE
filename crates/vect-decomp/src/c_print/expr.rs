//! Expression printing: operators, casts, constants and C integer type names.
//! Каждый уровень записывает тип C и форму своего текста ([`ctype`]):
//! двуместная операция ставит внешнее приведение, только если C без него
//! дал бы другой тип.
use super::ctype::{literal, literal_beside, promote, tw, usual};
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
        p.last_out = UNKNOWN;
        return;
    }
    p.expr_depth += 1;
    let depth = p.expr_depth;
    p.top_bare = std::mem::take(&mut p.bare_next);
    // Уровень, не записавший тип своего текста, — неизвестный тип (а не
    // тип последнего напечатанного ребёнка).
    p.last_depth = 0;
    emit_expr_inner(p, high, id);
    if p.last_depth != depth {
        p.last_out = UNKNOWN;
    }
    p.expr_depth -= 1;
}

/// `(uintN_t)&слот` of the frame offset `k` (CS-0).
pub(super) fn emit_stack_address(p: &mut Printer, k: i64) {
    p.write("(");
    p.write(tname(&p.abi, false, p.abi.ptr));
    p.write(")");
    if !memory::emit_address(p, k) {
        p.write("&");
        p.write(&slot_c_name(k));
    }
    p.set_out(CTy::U(tw(&p.abi, p.abi.ptr)), Shape::Other);
}

pub(super) fn emit_expr_inner(p: &mut Printer, high: &HighFunc, id: ExprId) {
    if matches!(high.expr(id), ExprKind::Var(_) | ExprKind::Load { .. }) {
        semantic::representation_width(p, expr_size(high, id));
    }
    if let ExprKind::Var(v) = high.expr(id) {
        semantic::register_slot_width(p, high, *v);
    }
    // Адрес стека, смещение которого доказал кадр, — адрес слота (CS-0).
    if let Some(k) = stack_address(high, id, &p.abi) {
        emit_stack_address(p, k);
        return;
    }
    frame_slots::refuse_leaving_region(p, high, id);
    match high.expr(id) {
        ExprKind::Var(vid) => emit_var(p, high, *vid),
        ExprKind::Const { value, size } => {
            let v = const_in_width(*value, *size);
            let ty = if data_names::emit_string(p, v) {
                literal(v, true).1
            } else {
                write_literal(p, v, false)
            };
            p.set_out(ty, Shape::Atom);
        }
        ExprKind::Load { addr, size, class } => {
            if !matches!(size, 1 | 2 | 4 | 8) {
                semantic::emit_unknown(p, high, OpCode::Load, &[*addr], *size);
                return;
            }
            if let Some(offset) = frame_slot(high, *addr, *class, &p.abi)
                && memory::emit_load(p, offset, *size)
            {
                p.set_out(CTy::U(*size), Shape::Atom);
                return;
            }
            if !try_emit_typed_mem(p, high, *addr, *size, true) {
                if let Some(offset) = frame_slot(high, *addr, *class, &p.abi) {
                    let name = p.frame.slot_name(offset);
                    p.write(&name);
                } else if data_names::emit_cell(p, high, *addr, *size) {
                    p.set_out(CTy::U(tw(&p.abi, *size)), Shape::Atom);
                } else {
                    p.write("*(");
                    p.write(tname(&p.abi, false, *size));
                    p.write(" *)");
                    emit_wrapped(p, high, *addr);
                    p.set_out(CTy::U(tw(&p.abi, *size)), Shape::Other);
                }
            }
        }
        ExprKind::Op { .. } if fp::emit_flag(p, high, id) => {}
        ExprKind::Op { code, args, size } => emit_op(p, high, *code, args, *size),
    }
}

/// A variable. Out of line: [`emit_expr_inner`] recurses per tree level, and
/// its frame must stay small (DEC-1, deep trees on a small stack).
#[inline(never)]
fn emit_var(p: &mut Printer, high: &HighFunc, vid: VarId) {
    let name = var_c_name(&high.vars[vid.index()]);
    // A parameter declared a struct pointer (or a local printed under its
    // name, `param_copies`) outside a typed field access is its address as
    // an integer: `a0 + 12` is bytes, never scaled by the struct's size.
    // A whole call argument is handed over as is — no arithmetic to scale,
    // and the callee's parameter is the same pointer-wide value
    // (`luaL_error(a0, ..)` from `lstop`, not `(uint32_t)a0`).
    let whole_arg = p.call_arg && p.top_bare;
    let declared = match high.vars[vid.index()].origin {
        VarOrigin::Param { index } => Some(index),
        _ if p.elided_vars.contains(&vid) => p.param_alias.of(high, vid),
        _ => None,
    };
    if !whole_arg && declared.is_some_and(|k| p.param_ty.contains_key(&k)) {
        let ty = tname(&p.abi, false, p.abi.ptr);
        p.write(&format!("({ty}){name}"));
        p.set_out(CTy::U(tw(&p.abi, p.abi.ptr)), Shape::Other);
        return;
    }
    p.write(&name);
    let ty = p.var_ty(high, vid);
    p.set_out(ty, Shape::Atom);
}

/// Значение оператора целиком (правая часть присваивания, записи, `return`,
/// аргумент вызова, значение `switch`): двуместная операция без приведения
/// — без внешних скобок, `v = a + 16;`.
pub(super) fn emit_top(p: &mut Printer, high: &HighFunc, id: ExprId) {
    p.bare_next = true;
    emit_expr(p, high, id);
    p.bare_next = false;
}

/// Операнд приведения или разыменования: имя, литерал и текст в скобках —
/// как есть, прочее — в скобках.
pub(super) fn emit_wrapped(p: &mut Printer, high: &HighFunc, id: ExprId) {
    let m = p.mark();
    emit_expr(p, high, id);
    if p.last_out.1 == Shape::Other {
        p.insert_at(m, "(");
        p.write(")");
    }
}

pub(super) fn emit_op(p: &mut Printer, high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) {
    if !(matches!(code, OpCode::Piece | OpCode::SubPiece) && (1..=8).contains(&size)) {
        semantic::representation_width(p, size);
    }
    // x86 DIV/IDIV divide EDX:EAX and trap (#DE) when the quotient does not
    // fit a word; a 64-bit C division would silently truncate instead. Only
    // the proven word-sized forms ([`return_bits`] low division) print.
    if p.abi.bits == 32
        && size > p.abi.ptr
        && matches!(code, OpCode::IntDiv | OpCode::IntSDiv | OpCode::IntRem | OpCode::IntSRem)
    {
        semantic::refuse(
            p,
            "C emission: an x86 64-bit division (DIV/IDIV traps on quotient overflow) is not modelled",
        );
    }
    if semantic::needs_boundary(high, code, args, size) {
        semantic::emit_unknown(p, high, code, args, size);
        return;
    }
    if let Some(v) = identities::absorbed(high, code, args, size) {
        let ty = write_literal(p, v, false);
        p.set_out(ty, Shape::Atom);
        return;
    }
    if semantic::emit_helper(p, high, code, args) || fp::emit(p, high, code, args, size) {
        return;
    }
    match code {
        OpCode::Copy => match args.first() {
            Some(&a) => {
                // Копия — тот же текст: значение оператора целиком остаётся им.
                p.bare_next = std::mem::take(&mut p.top_bare);
                emit_expr(p, high, a);
                let (ty, shape) = p.last_out;
                p.set_out(ty, shape);
            }
            None => semantic::emit_unknown(p, high, code, args, size),
        },
        OpCode::IntZExt => {
            let target = CTy::U(tw(&p.abi, size));
            let m = p.mark();
            match args.first() {
                Some(&a) => emit_expr(p, high, a),
                None => {
                    p.write("0");
                    p.last_out = (CTy::I(4), Shape::Atom);
                }
            }
            // Расширение значения, уже напечатанного типом цели, — не текст.
            if p.last_out.0 == target {
                let shape = p.last_out.1;
                p.set_out(target, shape);
            } else {
                insert_cast(p, m, tname(&p.abi, false, size), true);
                p.write(")");
                p.set_out(target, Shape::Other);
            }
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
            p.set_out(CTy::I(tw(&p.abi, size)), Shape::Other);
        }
        OpCode::SubPiece => {
            emit_subpiece(p, high, args, size);
            p.set_out(CTy::U(norm_pow2(size)), Shape::Other);
        }
        OpCode::Piece => emit_piece(p, high, args, size),
        OpCode::BoolNot => {
            p.write("!");
            let m = p.mark();
            let ctx = Operand { arith: false, signed: false, wraps: false };
            emit_operand(p, high, args.first().copied(), size, ctx, None);
            if p.last_out.1 == Shape::Other {
                p.insert_at(m, "(");
                p.write(")");
            }
            p.set_out(CTy::I(4), Shape::Other);
        }
        OpCode::IntNegate => emit_unary(p, high, "-", args, size, true),
        OpCode::IntNot => emit_unary(p, high, "~", args, size, true),
        _ => match bin_op(code) {
            Some(op) => emit_bin(p, high, op, args, size, is_arith(code), is_signed_code(code)),
            None => semantic::emit_unknown(p, high, code, args, size),
        },
    }
}

#[inline(never)]
pub(super) fn emit_subpiece(p: &mut Printer, high: &HighFunc, args: &[ExprId], size: u16) {
    let shift = semantic::subpiece_offset(high, args).expect("validated SubPiece offset") * 8;
    if shift == 0 && return_bits::emit_low_product_gp32(p, high, args, size) {
        return;
    }
    // x86: the high word of a proven product / sign extension has a 32-bit
    // form; any other high word of a real 64-bit value is a 64-bit shift
    // (the source is at least `shift + size` wide, or `needs_boundary` would
    // have stopped it before).
    if p.abi.bits == 32 && shift >= 32 && return_bits::emit_upper_word_gp32(p, high, args, size) {
        return;
    }
    if shift == 0
        && matches!(size, 1 | 2 | 4 | 8)
        && let Some(&a) = args.first()
    {
        p.write("(");
        p.write(int_name(false, size));
        p.write(")");
        emit_wrapped(p, high, a);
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

#[inline(never)]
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
    if emit_byte_merge(p, high, args, size) {
        return;
    }
    let carrier = semantic::structural_carrier(size);
    p.write(&format!("({})(((({carrier})(", int_name(false, size.next_power_of_two())));
    emit_expr(p, high, *hi);
    p.write(&format!(") << {}) | (({carrier})(", lo_size * 8));
    emit_expr(p, high, *lo);
    p.write(&format!(") & {}))", semantic::structural_mask(lo_size)));
    // Маска всей ширины у носителя той же ширины — не текст.
    if !matches!(size, 4 | 8) {
        p.write(&format!(" & {}", semantic::structural_mask(size)));
    }
    p.write(")");
    p.set_out(CTy::U(norm_pow2(size)), Shape::Other);
}

/// Часть значения: байты `off..off + len` выражения `src`, лежащие в
/// итоге с байта `at`.
#[derive(Clone, Copy, Debug)]
struct Seg {
    src: ExprId,
    off: u16,
    len: u16,
    at: u16,
}

/// Предел частей одного слияния: больше — старая печать сдвигами.
const MAX_SEGS: usize = 8;

/// Байты `piece`/`subpiece`-дерева `e` (ширина `size`) с байта `at`
/// итога, младшие первыми; `false` — частей больше [`MAX_SEGS`].
fn flatten(high: &HighFunc, e: ExprId, size: u16, at: u16, out: &mut Vec<Seg>) -> bool {
    if out.len() >= MAX_SEGS {
        return false;
    }
    match high.expr(e) {
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            let lo_size = expr_size(high, args[1]);
            lo_size < size
                && flatten(high, args[1], lo_size, at, out)
                && flatten(high, args[0], size - lo_size, at + lo_size, out)
        }
        ExprKind::Op { code: OpCode::SubPiece, args, .. } if args.len() == 2 => {
            match as_const(high, args[1]).and_then(|k| u16::try_from(k).ok()) {
                Some(off) if off.saturating_add(size) <= expr_size(high, args[0]) => {
                    out.push(Seg { src: args[0], off, len: size, at });
                    true
                }
                _ => {
                    out.push(Seg { src: e, off: 0, len: size, at });
                    true
                }
            }
        }
        _ => {
            out.push(Seg { src: e, off: 0, len: size, at });
            true
        }
    }
}

/// Запись части регистра (`mov al, [m]`, `mov ah, 5`, `mov ax, cx`):
/// `piece`/`subpiece`-дерево, где большая часть байт — байты того же `x` на
/// своих местах, — это `(x & KEEP) | часть << место | …`. Печать
/// `((v7 & 0xFFFF00FFU) | 0x5500)` вместо сдвигов туда и обратно. Каждое
/// выражение печатается один раз (чтение памяти не удваивается и не
/// теряется); иначе — `false`, и печать прежняя.
#[inline(never)]
fn emit_byte_merge(p: &mut Printer, high: &HighFunc, args: &[ExprId], size: u16) -> bool {
    if !matches!(size, 2 | 4 | 8) {
        return false;
    }
    let mut segs = Vec::new();
    let lo_size = expr_size(high, args[1]);
    if !(flatten(high, args[1], lo_size, 0, &mut segs)
        && flatten(high, args[0], size - lo_size, lo_size, &mut segs))
    {
        return false;
    }
    // Основа — выражение ширины итога, чьи байты стоят на своих местах.
    let identity = |s: &Seg, x: ExprId| s.src == x && s.off == s.at;
    let Some(base) = segs
        .iter()
        .filter(|s| s.off == s.at && expr_size(high, s.src) == size)
        .map(|s| s.src)
        .max_by_key(|&x| segs.iter().filter(|s| identity(s, x)).map(|s| s.len).sum::<u16>())
    else {
        return false;
    };
    let parts: Vec<Seg> = segs.iter().copied().filter(|s| !identity(s, base)).collect();
    if parts.is_empty() {
        return false;
    }
    // Каждое выражение — один раз: основа не участвует в частях, части —
    // разные выражения.
    let mut seen = vec![base];
    for s in &parts {
        if seen.contains(&s.src) {
            return false;
        }
        seen.push(s.src);
    }
    let cw: u16 = if size <= 4 { 4 } else { 8 };
    let carrier = semantic::structural_carrier(size);
    let suffix = if cw == 4 { "U" } else { "ULL" };
    let full = const_in_width(u64::MAX, size);
    let bytes = |len: u16, at: u16| const_in_width(u64::MAX, len) << (8 * u32::from(at));
    let keep = segs.iter().filter(|s| identity(s, base)).fold(0, |m, s| m | bytes(s.len, s.at));
    let start = p.mark();
    p.write("((");
    let m = p.mark();
    emit_expr(p, high, base);
    cast_unless(p, m, CTy::U(cw), carrier);
    p.write(&format!(" & 0x{:X}{suffix})", keep & full));
    for s in &parts {
        p.write(" | ");
        let shift = 8 * u32::from(s.at);
        let len_mask = const_in_width(u64::MAX, s.len);
        // Константа — уже сдвинутым литералом.
        if s.off == 0
            && let Some(k) = as_const(high, s.src)
        {
            let v = (const_in_width(k, s.len) & len_mask) << shift;
            p.write(&format!("0x{v:X}{suffix}"));
            continue;
        }
        let m = p.mark();
        emit_expr(p, high, s.src);
        let (ty, shape) = p.last_out;
        let exact = s.off == 0 && matches!(ty, CTy::U(w) if w <= s.len);
        if exact && shift == 0 {
            continue;
        }
        // Скобки — снаружи внутрь: `((cast(src) >> off & mask) << at)`.
        let (cast_open, cast_close) = match (ty == CTy::U(cw), shape) {
            (true, _) => (String::new(), ""),
            (false, Shape::Other) => (format!("({carrier})("), ")"),
            (false, _) => (format!("({carrier})"), ""),
        };
        let mut suffix_text = cast_close.to_owned();
        let mut opens = 0;
        if s.off > 0 {
            suffix_text.push_str(&format!(" >> {})", 8 * s.off));
            opens += 1;
        }
        if !exact {
            suffix_text.push_str(&format!(" & 0x{len_mask:X}{suffix})"));
            opens += 1;
        }
        if shift > 0 {
            suffix_text.push_str(&format!(" << {shift})"));
            opens += 1;
        }
        p.insert_at(m, &format!("{}{cast_open}", "(".repeat(opens)));
        p.write(&suffix_text);
    }
    p.write(")");
    if size == cw {
        p.set_out(CTy::U(cw), Shape::Paren);
    } else {
        p.insert_at(start, &format!("({})", int_name(false, size)));
        p.set_out(CTy::U(size), Shape::Other);
    }
    true
}

/// Привести напечатанное с метки `m` к `name` (тип `want`), если его тип
/// другой.
fn cast_unless(p: &mut Printer, m: super::ctype::Mark, want: CTy, name: &str) {
    let (have, shape) = p.last_out;
    if have == want {
        return;
    }
    if shape == Shape::Other {
        p.insert_at(m, &format!("({name})("));
        p.write(")");
    } else {
        p.insert_at(m, &format!("({name})"));
    }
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
    let ctx = Operand { arith, signed: false, wraps: arith };
    emit_operand(p, high, args.first().copied(), size, ctx, None);
    p.write(")");
    p.set_out(CTy::U(tw(&p.abi, size)), Shape::Other);
}

/// Узкий (1–2 байта) операнд арифметики — `uint32_t`: C считает узкое в
/// `int`, а беззнаковая арифметика нужна для переносов (`uint16 * uint16`
/// переполнил бы `int`). Операнд уже беззнаковый не шире `size` — только
/// `(uint32_t)`; `uint32_t` — как есть. Итог усекается коммутирующей
/// операцией (`wraps`) — младшая часть `subpiece(x, 0)` читается из `x`
/// целиком. Константа рядом с таким операндом (`beside_known`) — голым
/// литералом.
#[inline(never)]
fn emit_narrow_operand(
    p: &mut Printer,
    high: &HighFunc,
    id: ExprId,
    size: u16,
    wraps: bool,
    beside_known: bool,
) -> (CTy, Shape) {
    if let ExprKind::Const { value, size: own } = high.expr(id) {
        let v = const_in_width(*value, *own) & const_in_width(u64::MAX, size);
        if beside_known {
            let ty = write_literal(p, v, false);
            return (ty, Shape::Atom);
        }
        p.write("(uint32_t)");
        p.write(&literal(v, false).0);
        return (CTy::U(4), Shape::Other);
    }
    let src = match high.expr(id) {
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if wraps && args.len() == 2 && as_const(high, args[1]) == Some(0) =>
        {
            args[0]
        }
        _ => id,
    };
    let m = p.mark();
    emit_expr(p, high, src);
    let (ty, shape) = p.last_out;
    let widened = src != id;
    if ty == CTy::U(4) {
        return (CTy::U(4), shape);
    }
    let prefix = match ty {
        CTy::U(w) if w <= size || (widened && w == 8) => "(uint32_t)".to_owned(),
        _ => format!("(uint32_t)({})", int_name(false, size)),
    };
    if shape == Shape::Other {
        p.insert_at(m, &format!("{prefix}("));
        p.write(")");
    } else {
        p.insert_at(m, &prefix);
    }
    (CTy::U(4), Shape::Other)
}

/// Знаковая константа рядом со знаковым операндом той же ширины (`int` и
/// шире) — голым литералом: обычные преобразования дадут тип операнда.
#[inline(never)]
fn emit_signed_const_beside(
    p: &mut Printer,
    value: u64,
    size: u16,
    beside: Option<(CTy, bool)>,
) -> Option<(CTy, Shape)> {
    let (CTy::I(w), _) = beside? else { return None };
    if w != tw(&p.abi, size) || w < 4 {
        return None;
    }
    let text = signed_const(value, size);
    let fits_int = text
        .trim_matches(|c| c == '(' || c == ')')
        .parse::<i64>()
        .is_ok_and(|v| i32::try_from(v).is_ok());
    let ty = if fits_int { CTy::I(4) } else { CTy::I(8) };
    if usual(CTy::I(w), ty) != CTy::I(w) {
        return None;
    }
    p.write(&text);
    Some((ty, Shape::Atom))
}

/// Литерал `v` ([`literal`]); итог — его тип. Отдельно от рекурсии печати:
/// строка-временная не ложится в кадр каждого уровня (малый стек,
/// `hardening_test`).
#[inline(never)]
fn write_literal(p: &mut Printer, v: u64, hex: bool) -> CTy {
    let (text, ty) = literal(v, hex);
    p.write(&text);
    ty
}

/// Вставить приведение `(name)` (или `(name)(` — `open`) в метку `m`.
#[inline(never)]
fn insert_cast(p: &mut Printer, m: super::ctype::Mark, name: &str, open: bool) {
    let text = if open { format!("({name})(") } else { format!("({name})") };
    p.insert_at(m, &text);
}

/// Константа-операнд арифметики: рядом с беззнаковым операндом той же
/// ширины — без приведения ([`literal_beside`]), иначе `(T)c`.
#[inline(never)]
fn emit_const_operand(
    p: &mut Printer,
    v: u64,
    size: u16,
    beside: Option<(CTy, bool)>,
) -> (CTy, Shape) {
    let w = tw(&p.abi, size);
    if let Some((other, hex)) = beside
        && let Some((text, ty)) = literal_beside(v, other, w, hex)
    {
        p.write(&text);
        return (ty, Shape::Atom);
    }
    p.write("(");
    p.write(tname(&p.abi, false, size));
    p.write(")");
    p.write(&literal(v, beside.is_some_and(|(_, hex)| hex)).0);
    (CTy::U(w), Shape::Other)
}

/// Ширина [`int_name`] для `size.next_power_of_two()`.
fn norm_pow2(size: u16) -> u16 {
    super::ctype::norm(size.next_power_of_two())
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
    // Значение 0/1 (сравнение, `&&`, `||`): `int` C и `uint8_t` High
    // неотличимы — `uint8_t` в любом выражении повышается до `int`.
    let boolean = cmp || matches!(op, "&&" | "||");
    let target = if signed && !cmp { CTy::I(tw(&p.abi, size)) } else { CTy::U(tw(&p.abi, size)) };
    // Значение оператора целиком — без внешних скобок (если приведение не
    // понадобится).
    let bare = std::mem::take(&mut p.top_bare);
    let m = p.mark();
    if !bare {
        p.write("(");
    }
    let lsz = args.first().map(|&a| expr_size(high, a)).unwrap_or(size);
    let rsz = args.get(1).map(|&a| expr_size(high, a)).unwrap_or(size);
    let hex = matches!(op, "&" | "|" | "^");
    // Усечение итога коммутирует с `+ - * & | ^`: узкий операнд можно
    // читать из широкого источника.
    let wraps = matches!(op, "+" | "-" | "*" | "&" | "|" | "^");
    let ctx = Operand { arith, signed, wraps };
    let lt = emit_operand(p, high, args.first().copied(), lsz, ctx, None);
    p.write(" ");
    p.write(op);
    p.write(" ");
    let rt = emit_operand(p, high, args.get(1).copied(), rsz, ctx, Some((lt, hex)));
    if !bare {
        p.write(")");
    }
    let res = if boolean {
        CTy::I(4)
    } else if matches!(op, "<<" | ">>") {
        promote(lt)
    } else {
        usual(lt, rt)
    };
    if boolean || res == target {
        p.set_out(res, if bare { Shape::Other } else { Shape::Paren });
    } else {
        insert_cast(p, m, tname(&p.abi, signed && !cmp, size), bare);
        if bare {
            p.write(")");
        }
        p.set_out(target, Shape::Other);
    }
}

/// Операнд двуместной операции; итог — тип C напечатанного (его же
/// пишет `p.last_out`). `beside` — тип уже напечатанного левого операнда и
/// «константы шестнадцатеричными» (битовая операция): константа рядом с
/// беззнаковым операндом той же ширины печатается без приведения.
/// Как печатать операнд двуместной операции: арифметика (узкие —
/// расширением до `uint32_t`), знаковая операция, итог усекается
/// коммутирующей операцией (`+ - * & | ^`).
#[derive(Clone, Copy)]
pub(super) struct Operand {
    pub arith: bool,
    pub signed: bool,
    pub wraps: bool,
}

pub(super) fn emit_operand(
    p: &mut Printer,
    high: &HighFunc,
    id: Option<ExprId>,
    size: u16,
    ctx: Operand,
    beside: Option<(CTy, bool)>,
) -> CTy {
    let out = emit_operand_inner(p, high, id, size, ctx, beside);
    p.last_out = out;
    out.0
}

fn emit_operand_inner(
    p: &mut Printer,
    high: &HighFunc,
    id: Option<ExprId>,
    size: u16,
    ctx: Operand,
    beside: Option<(CTy, bool)>,
) -> (CTy, Shape) {
    let Operand { arith, signed, wraps } = ctx;
    let Some(id) = id else {
        p.write("0");
        return (CTy::I(4), Shape::Atom);
    };
    if signed {
        if let ExprKind::Const { value, .. } = high.expr(id)
            && let Some(out) = emit_signed_const_beside(p, *value, size, beside)
        {
            return out;
        }
        p.write("(");
        p.write(tname(&p.abi, true, size));
        p.write(")");
        match high.expr(id) {
            ExprKind::Const { value, .. } => p.write(&signed_const(*value, size)),
            _ => emit_wrapped(p, high, id),
        }
        return (CTy::I(tw(&p.abi, size)), Shape::Other);
    }
    if arith && size < 4 {
        return emit_narrow_operand(p, high, id, size, wraps, beside.is_some());
    }
    if arith && let ExprKind::Const { value, size: own } = high.expr(id) {
        return emit_const_operand(p, const_in_width(*value, *own), size, beside);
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
        p.write(")");
        emit_wrapped(p, high, id);
        return (CTy::U(super::ctype::norm(size)), Shape::Other);
    }
    emit_expr(p, high, id);
    p.last_out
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

/// C type of an integer of `size` bytes. On x86 too an eight-byte value is
/// `uint64_t`: the lifter's eight-byte GPR slots are narrowed to their word
/// before printing ([`return_bits::project_gp32`]), so what stays eight bytes
/// wide is a real 64-bit value (EDX:EAX product, `lua_Integer`, a qword).
pub(super) fn tname(_abi: &Abi, signed: bool, size: u16) -> &'static str {
    int_name(signed, size)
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
