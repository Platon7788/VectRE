//! Statements and regions of the printed C: the header, the locals, the
//! region tree, its leaves and labels.
use super::convention::Convention;
use super::*;

pub(super) fn emit_header(p: &mut Printer, high: &HighFunc, sig: &Signature, addr: u64) {
    p.name_comment(Symbol::Function(addr));
    emit_prototype(p, high, sig, addr);
    p.write(" {\n");
    convention::entry_params(p, high, sig);
    fp::float_param_bits(p, sig);
}

/// `T name(params)`, as the function is defined.
pub(super) fn emit_prototype(p: &mut Printer, high: &HighFunc, sig: &Signature, addr: u64) {
    let ret_ty = control::return_type(sig, &p.abi);
    p.ret_ty = sig.ret.map(|_| ret_ty.clone());
    p.write(&format!("{ret_ty} {}", p.own_convention.keyword()));
    let name = p.func_name(addr);
    p.write_symbol(&name, Symbol::Function(addr));
    p.write("(");
    let mut first = true;
    let own = p.own_convention;
    for param in sig.params.iter().filter(|q| !convention::is_entry(own, q)) {
        if !std::mem::take(&mut first) {
            p.write(", ");
            if param.index == 1 && own == Convention::Thiscall {
                p.write("uint32_t edx, ");
            }
        }
        if fp::float_param(p, param) {
            let (ty, bytes) = if param.size == 4 { ("float", 4) } else { ("double", 8) };
            p.observe(param.into(), DeclType::Float { bytes });
            p.write(&format!("{ty} {}", fp::header_name(p, param)));
            continue;
        }
        let ty = param_type(p, high, param);
        if p.observations.is_some() {
            let evidence = if p.param_ty.contains_key(&param.index) {
                DeclType::Pointer
            } else {
                from_hint(param_hint(high, param))
            };
            p.observe(param.into(), evidence);
        }
        p.write(&format!("{ty} a{}", param.index));
    }
    p.write(")");
}

pub(super) fn param_type(p: &Printer, high: &HighFunc, param: &crate::signature::Param) -> String {
    if let Some(&sid) = p.param_ty.get(&param.index) {
        return struct_ptr_ty(p, sid);
    }
    c_type(param_hint(high, param), &p.abi)
}

fn param_hint(high: &HighFunc, param: &crate::signature::Param) -> TypeHint {
    let own = VarOrigin::Param { index: param.index };
    high.vars
        .iter()
        .find(|v| v.origin == own)
        .map_or(TypeHint::Unknown { size: param.size }, |v| v.hint)
}

pub(super) fn emit_locals(p: &mut Printer, high: &HighFunc) {
    let mut names = HashSet::new();
    for v in &high.vars {
        if matches!(v.origin, VarOrigin::Param { .. }) {
            continue;
        }
        if !p.used_vars.contains(&v.id) {
            continue;
        }
        // SP/FP assigns skipped; still declare — they appear in exprs (cl C2065).
        let name = var_c_name(v);
        if !names.insert(name.clone()) {
            continue;
        }
        if p.observations.is_some()
            && let VarOrigin::Frame { offset } = v.origin
            && high.aligned_end.is_none()
            && !p.frame.memory.backed(offset)
        {
            let loc = DeclPlace::Frame { offset, storage_bytes: hint_width(v.hint) };
            let ty = match p.floats.get(&name) {
                Some(&width) => DeclType::Float { bytes: if width == 4 { 4 } else { 8 } },
                None => from_hint(v.hint),
            };
            p.observe(loc, ty);
        }
        p.write("    ");
        match fp::type_of(p, &name) {
            Some(ty) => p.write(ty),
            None => p.write(&c_type(v.hint, &p.abi)),
        }
        p.write(" ");
        p.write(&name);
        environment::initialize(p, v);
        p.write(";\n");
    }
}

pub(super) fn emit_region(
    p: &mut Printer,
    high: &HighFunc,
    st: &Structured,
    id: RegionId,
    indent: u32,
) {
    // За пределом байт дерево дальше не обходится.
    if p.truncated {
        return;
    }
    // Цепочка блоков — это `Seq[leaf, Seq[leaf, …]]`: последний ребёнок `Seq`
    // печатается в этом же кадре, иначе глубина рекурсии печати равна длине
    // цепочки (DEC-3). Текст тот же: метки `Seq` — перед его детьми.
    let mut id = id;
    while let Region::Seq(ref ids) = *st.region(id) {
        emit_labels(p, st, id, indent);
        let Some((&last, init)) = ids.split_last() else {
            return;
        };
        for &child in init {
            emit_region(p, high, st, child, indent);
        }
        id = last;
    }
    emit_labels(p, st, id, indent);
    match *st.region(id) {
        Region::Seq(_) => {}
        Region::If { cond, then, els } => {
            let (then, els, invert) = crate::c_regions::if_arms(st, then, els);
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write("if ");
            emit_condition(p, high, cond, invert);
            p.push_span(line, col_start, Vec::new(), Some(cond));
            p.write(" {\n");
            emit_region(p, high, st, then, indent + 1);
            p.indent(indent);
            if let Some(els) = els {
                p.write("} else {\n");
                emit_region(p, high, st, els, indent + 1);
                p.indent(indent);
            }
            p.write("}\n");
        }
        Region::While { cond, body } | Region::DoWhile { cond, body }
            if loops::emit(p, high, st, cond, body, indent) => {}
        Region::While { cond, body } => {
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write("while ");
            emit_loop_cond(p, high, cond);
            p.push_span(line, col_start, Vec::new(), Some(cond));
            p.write(" {\n");
            emit_region(p, high, st, body, indent + 1);
            p.indent(indent);
            p.write("}\n");
        }
        Region::DoWhile { cond, body } => {
            p.indent(indent);
            p.write("do {\n");
            emit_region(p, high, st, body, indent + 1);
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write("} while ");
            emit_loop_cond(p, high, cond);
            p.push_span(line, col_start, Vec::new(), Some(cond));
            p.write(";\n");
        }
        Region::For { init, cond, step, body } => {
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write("for (");
            if let Some(e) = init {
                emit_expr(p, high, e);
            }
            p.write("; ");
            emit_expr(p, high, cond);
            p.write("; ");
            if let Some(e) = step {
                emit_expr(p, high, e);
            }
            p.write(")");
            p.push_span(line, col_start, Vec::new(), Some(cond));
            p.write(" {\n");
            emit_region(p, high, st, body, indent + 1);
            p.indent(indent);
            p.write("}\n");
        }
        Region::Switch { val, ref cases, default, dispatch } => {
            if let Some(d) = dispatch {
                dispatch::emit(p, high, d, val, indent);
            }
            emit_switch(p, high, st, val, cases, default, indent);
        }
        Region::Break => emit_simple(p, indent, "break;", None),
        Region::Continue => emit_simple(p, indent, "continue;", None),
        Region::Return { val } => control::emit_return(p, high, id, indent, val),
        Region::JumpInd { target } => control::emit_jump(p, high, indent, target),
        Region::Goto(label) => {
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write(&format!("goto L_{};", label.0));
            p.push_span(line, col_start, Vec::new(), None);
            p.write("\n");
        }
        Region::Leaf(bid) => emit_leaf(p, high, bid, indent),
        Region::Opaque { ref blocks, .. } => {
            let name = opaque_name(opaque_addr(high, blocks));
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write(&name);
            p.write("();");
            p.push_span(line, col_start, Vec::new(), None);
            p.write("\n");
        }
    }
}

pub(super) fn emit_simple(p: &mut Printer, indent: u32, text: &str, expr: Option<ExprId>) {
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    p.write(text);
    p.push_span(line, col_start, Vec::new(), expr);
    p.write("\n");
}

/// Номера меток, на которые ведёт `goto` дерева (от корня; регионы — DAG,
/// каждый обходится один раз).
fn goto_targets(st: &Structured) -> HashSet<u32> {
    let mut out = HashSet::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<RegionId> = st.root.into_iter().collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match st.region(id) {
            Region::Goto(l) => {
                out.insert(l.0);
            }
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                stack.extend(*els);
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => stack.push(*body),
            Region::Switch { cases, default, .. } => {
                stack.extend(cases.iter().map(|c| c.1));
                stack.extend(*default);
            }
            _ => {}
        }
    }
    out
}

pub(super) fn emit_labels(p: &mut Printer, st: &Structured, id: RegionId, indent: u32) {
    // Обратная карта меток — один раз на функцию: раньше каждый регион
    // перебирал все метки (DEC-14).
    if p.labels_of.is_none() {
        // Печатаются только метки, на которые есть `goto` в дереве: метку
        // построитель ставит на каждый разобранный блок, и без отбора C был
        // усыпан `L_n:` без единого перехода (RV-H H2).
        let targets = goto_targets(st);
        let mut m: HashMap<RegionId, Vec<u32>> = HashMap::new();
        for (l, r) in &st.labels {
            if targets.contains(&l.0) {
                m.entry(*r).or_default().push(l.0);
            }
        }
        for ns in m.values_mut() {
            ns.sort_unstable();
            ns.dedup();
        }
        p.labels_of = Some(m);
    }
    let ns = p.labels_of.as_ref().and_then(|m| m.get(&id)).cloned().unwrap_or_default();
    for n in ns {
        if !p.emitted_labels.insert(n) {
            continue;
        }
        p.indent(indent);
        p.write(&format!("L_{n}:\n"));
    }
}

pub(super) fn emit_leaf(p: &mut Printer, high: &HighFunc, bid: BlockId, indent: u32) {
    let Some(block) = high.block(bid) else {
        return;
    };
    p.cur_leaf = Some(bid);
    let mut zero16 = zero16::Zero16::default();
    for stmt in &block.stmts {
        zero16.observe(high, stmt);
        match stmt {
            Stmt::Assign { dst, src, addr } => emit_assign(p, high, *dst, *src, *addr, indent),
            Stmt::Store { addr, val, size, class, addr_insn, .. } => {
                if p.frame.elides_store(high, stmt, &p.abi) {
                    continue;
                }
                p.indent(indent);
                let line = p.line;
                let col_start = p.col;
                if *size > 8
                    && frame_slot(high, *addr, *class, &p.abi)
                        .is_none_or(|offset| !p.frame.memory.backed(offset))
                {
                    semantic::emit_unknown(p, high, OpCode::Store, &[*addr, *val], *size);
                    p.write(";");
                    p.push_span(line, col_start, vec![*addr_insn], Some(*val));
                    p.write("\n");
                    continue;
                }
                if let Some(offset) = frame_slot(high, *addr, *class, &p.abi)
                    && memory::emit_store(p, high, offset, *size, *val, zero16.knows(high, *val))
                {
                    p.write(";");
                    p.push_span(line, col_start, vec![*addr_insn], Some(*val));
                    p.write("\n");
                    continue;
                }
                let slot = frame_slot(high, *addr, *class, &p.abi);
                // A competing integer or pointer member means the declaration
                // alone cannot choose the floating arm of an overlapping layout.
                let declared_float = slot.is_none()
                    && types::has_scalar_field(p, high, *addr, *size, Access::FLOAT_WRITE)
                    && !types::has_scalar_field(p, high, *addr, *size, Access::INTEGER_READ);
                let floats = declared_float
                    || match slot {
                        Some(offset) => p.floats.contains_key(&slot_c_name(offset)),
                        None => {
                            fp::is_value(p, high, *val, *size)
                                && !types::has_scalar_field(
                                    p,
                                    high,
                                    *addr,
                                    *size,
                                    Access::INTEGER_WRITE,
                                )
                        }
                    };
                if slot.is_none() && floats {
                    fp::memory(p, high, *addr, *size, false);
                } else if !try_emit_typed_mem(p, high, *addr, *size, Access::INTEGER_WRITE) {
                    if let Some(offset) = slot {
                        p.write(&slot_c_name(offset));
                    } else if !data_names::emit_cell(p, high, *addr, *size) {
                        p.write("*(");
                        p.write(tname(&p.abi, false, *size));
                        p.write(" *)");
                        emit_wrapped(p, high, *addr);
                    }
                }
                p.write(" = ");
                if declared_float {
                    fp::emit_declared_float_value(p, high, *val, *size);
                } else if floats {
                    fp::emit_moved(p, high, *val, *size);
                } else {
                    emit_top(p, high, *val);
                }
                p.write(";");
                p.push_span(line, col_start, vec![*addr_insn], Some(*val));
                p.write("\n");
            }
            Stmt::Call { target, args, ret, addr } => {
                p.indent(indent);
                let line = p.line;
                let col_start = p.col;
                let ret = ret.filter(|v| !p.unread_rets.contains(v));
                if let Some(v) = ret {
                    p.write(&var_c_name(&high.vars[v.index()]));
                    p.write(" = ");
                }
                let tail = target.is_tail();
                if tail && p.ret_ty.is_some() {
                    p.write("return ");
                }
                callees::emit(p, high, callees::Call { target, args, ret, addr: *addr });
                p.write(";");
                if tail && p.ret_ty.is_none() {
                    p.write(" return;");
                }
                p.push_span(line, col_start, vec![*addr], None);
                p.write("\n");
            }
            Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => {}
        }
    }
}

/// `dst = src;`. Присваивания переменных-адресов стека не печатаются: на
/// месте их чтения печать пишет `&слот` ([`stack_address`]).
pub(super) fn emit_assign(
    p: &mut Printer,
    high: &HighFunc,
    dst: VarId,
    src: ExprId,
    addr: u64,
    indent: u32,
) {
    let var = &high.vars[dst.index()];
    if p.frame.elides_assign(high, dst, src, &p.abi) || p.elided_vars.contains(&dst) {
        if is_sp_fp_id(high, dst, &p.abi) && super::traps::stack_assign_hides_trap(high, src) {
            semantic::refuse(
                p,
                "C emission: a division that may trap is evaluated only conditionally in a stack-pointer assignment",
            );
        }
        return;
    }
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    let start = p.mark();
    // An instruction without a result is an assignment in High alone.
    if !matches!(high.expr(src), ExprKind::Op { code: OpCode::Intrinsic(_), size: 0, .. }) {
        p.write(&var_c_name(var));
        p.write(" = ");
    }
    fp::emit_assigned(p, high, &var_c_name(var), src);
    p.write(";");
    p.push_span(line, col_start, vec![addr], Some(src));
    p.write("\n");
    p.last_assign = Some((dst, start, p.text.len()));
}

/// Условие цикла в скобках: ненулевая константа — `(1)`. Бесконечный
/// цикл дерево строит на первой ненулевой константе арены
/// (`structure_build::ktrue`), и без этого C читал бы `while (5)` или
/// `while (4379368)`.
pub(super) fn emit_loop_cond(p: &mut Printer, high: &HighFunc, cond: ExprId) {
    match high.expr(cond) {
        ExprKind::Const { value, size } if const_in_width(*value, *size) != 0 => p.write("(1)"),
        _ => emit_paren(p, high, cond),
    }
}

/// The opposite of a comparison: `a >= b` for `a < b`.
pub(super) fn emit_opposite(p: &mut Printer, high: &HighFunc, id: ExprId) -> bool {
    if fp::emit_truth(p, high, id, true) {
        return true;
    }
    let ExprKind::Op { code, args, size } = high.expr(id) else { return false };
    let sign = match code {
        OpCode::IntEqual => "!=",
        OpCode::IntNotEqual => "==",
        OpCode::IntLess | OpCode::IntSLess => ">=",
        OpCode::IntLessEqual | OpCode::IntSLessEqual => ">",
        _ => return false,
    };
    if semantic::needs_boundary(high, *code, args, *size) {
        return false;
    }
    emit_bin(p, high, sign, args, *size, false, is_signed_code(*code));
    true
}

/// A condition, or its opposite, in parentheses. Two negations are none.
pub(super) fn emit_condition(p: &mut Printer, high: &HighFunc, cond: ExprId, opposite: bool) {
    if let ExprKind::Op { code: OpCode::BoolNot, args, .. } = high.expr(cond)
        && opposite
    {
        return emit_paren(p, high, args[0]);
    }
    if !opposite {
        return emit_paren(p, high, cond);
    }
    let m = p.mark();
    if !emit_opposite(p, high, cond) {
        p.write("!");
        emit_paren(p, high, cond);
        p.last_out.1 = Shape::Other;
    }
    if p.last_out.1 != Shape::Paren {
        p.insert_at(m, "(");
        p.write(")");
    }
}

/// Выражение ровно в одних скобках (условие `if`/`while`): двуместная
/// операция без приведения уже напечатана в скобках — `if (a == b)`, а не
/// `if ((a == b))`.
pub(super) fn emit_paren(p: &mut Printer, high: &HighFunc, cond: ExprId) {
    let m = p.mark();
    emit_expr(p, high, cond);
    if p.last_out.1 != Shape::Paren {
        p.insert_at(m, "(");
        p.write(")");
    }
}
