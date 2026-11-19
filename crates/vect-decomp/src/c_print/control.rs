//! Return/control printing, separate from machine return-PC semantics.
use super::*;

pub(super) fn emit_return(
    p: &mut Printer,
    high: &HighFunc,
    id: RegionId,
    indent: u32,
    val: Option<ExprId>,
) {
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    p.write("return");
    // Машинный RET несёт адрес управления, а не C-значение void.
    let block = p.ret_blocks.get(&id).copied().or(p.cur_leaf);
    if let Some(v) = block.and_then(|b| p.returns.get(&b)).copied() {
        p.write(" ");
        let float_bits = match p.ret_ty.as_deref() {
            Some("float") => Some("__vect_bits_f32("),
            Some("double") => Some("__vect_bits_f64("),
            _ => None,
        };
        if let Some(helper) = float_bits {
            p.write(helper);
        }
        // A returned stack address: its assignment is not printed, the
        // value is `&слот` ([`FrameUse::find`] counts it taken).
        if let Some(k) = var_stack_offset(high, v, &p.abi, 0) {
            emit_stack_address(p, k);
        } else {
            p.write(&var_c_name(&high.vars[v.index()]));
        }
        if float_bits.is_some() {
            p.write(")");
        }
    } else if p.ret_ty.is_none() {
        // Void is a type decision, independent of the machine return PC.
    } else if !high.blocks.is_empty()
        || block.is_some_and(|b| p.void_returns.contains(&b))
        || val.is_none()
    {
        p.write(&format!(" {}()", unknown_return_name(p.func_addr)));
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::OutOfSsa,
            addr: block.and_then(|b| high.block(b)).map_or(p.func_addr, |b| b.start),
            message: "печать C: сигнатура требует возврат, определение значения отсутствует".into(),
        });
    } else if let Some(e) = val {
        p.write(" ");
        let float_bits = match p.ret_ty.as_deref() {
            Some("float") => Some("__vect_bits_f32("),
            Some("double") => Some("__vect_bits_f64("),
            _ => None,
        };
        if let Some(helper) = float_bits {
            p.write(helper);
        }
        emit_top(p, high, e);
        if float_bits.is_some() {
            p.write(")");
        }
    }
    p.write(";");
    p.push_span(line, col_start, Vec::new(), val);
    p.write("\n");
}

pub(super) fn emit_jump(p: &mut Printer, high: &HighFunc, indent: u32, target: ExprId) {
    // A tail call printed its own `return f(args);` ([`CallTarget::Tail`]).
    if p.cur_leaf.and_then(|b| high.block(b)).is_some_and(|b| {
        b.stmts.iter().any(|s| {
            matches!(s, Stmt::Call { target: CallTarget::Tail(_) | CallTarget::TailInd(_), .. })
        })
    }) {
        return;
    }
    // Косвенный переход без собранного `switch` — не `return` своего
    // значения (RV-G). Блок без преемников уходит из функции:
    // хвостовой вызов цели, её результат — наш (`jmp [__imp_X]`).
    // Raw native targets are not GNU C label addresses. Keep the target
    // observable behind an explicit unresolved-transfer boundary.
    let addr = p.cur_leaf.and_then(|b| high.block(b)).map_or(p.func_addr, |b| b.start);
    if !p.diagnostics.iter().any(|d| d.addr == addr && d.kind == DiagnosticKind::IndirectUnresolved)
    {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::IndirectUnresolved,
            addr,
            message: if p.tail_jumps.contains(&target) {
                "печать C: хвостовой вызов — ABI/аргументы цели не восстановлены".into()
            } else {
                "печать C: машинная цель перехода не сопоставлена с меткой C".into()
            },
        });
    }
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    if p.tail_jumps.contains(&target) {
        p.write("/* tail ABI arguments unresolved */ ");
        let ret_ty = p.ret_ty.clone();
        if ret_ty.is_some() {
            p.write("return ");
        }
        match p.import_name(high, target) {
            Some((slot, name)) => p.write_symbol(name, Symbol::Import(slot)),
            None => {
                let ty = ret_ty.as_deref().unwrap_or("void");
                p.write(&format!("(({ty} (*)())("));
                emit_expr(p, high, target);
                p.write("))");
            }
        }
        p.write("();");
        if ret_ty.is_none() {
            p.write(" return;");
        }
    } else {
        p.write(&format!("{}((uintptr_t)(", transfer_name(p.func_addr)));
        emit_expr(p, high, target);
        p.write("));");
    }
    p.push_span(line, col_start, Vec::new(), Some(target));
    p.write("\n");
}

pub(super) fn declare_unknown_return(
    p: &mut Printer,
    sig: &Signature,
    high: &HighFunc,
    st: &Structured,
) {
    // An eight-byte stack parameter is ABI-exact as `uint64_t` (cdecl lays it
    // out in the same two slots). An EDX:EAX return needs both halves at every
    // exit ([`wide_return::compose`]); without them the function is refused.
    if p.abi.bits == 32
        && !p.wide_ret
        && sig.ret.is_some_and(|r| r.kind == ValueKind::Int && r.size > p.abi.ptr)
    {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: p.func_addr,
            message: "C emission does not yet compose an x86 wide integer (EDX:EAX) return; the value may be truncated".into(),
        });
    }
    if sig.ret.is_none() {
        return;
    }
    if !p.void_returns.is_empty()
        || st.regions.iter().enumerate().any(|(i, r)| {
            matches!(r, Region::Return { val: None })
                || (!high.blocks.is_empty()
                    && matches!(r, Region::Return { .. })
                    && !p
                        .ret_blocks
                        .get(&RegionId(i as u32))
                        .is_some_and(|b| p.returns.contains_key(b)))
        })
    {
        let ty = return_type(sig, &p.abi);
        p.write(&format!("{ty} {}(void);\n", unknown_return_name(p.func_addr)));
    }
}

pub(super) fn return_type(sig: &Signature, abi: &Abi) -> String {
    match sig.ret {
        // x87 return recovery is absent. Its explicit unknown boundary still
        // has the declared C type; never narrow a double to the pointer size.
        Some(r) if r.kind == ValueKind::Float => {
            if r.size == 4 { "float" } else { "double" }.to_owned()
        }
        Some(r) => c_type(TypeHint::Unknown { size: r.size }, abi),
        None => "void".to_owned(),
    }
}

fn unknown_return_name(addr: u64) -> String {
    format!("__vect_unknown_return_{addr:X}")
}

pub(super) fn transfer_name(addr: u64) -> String {
    format!("__vect_transfer_{addr:X}")
}

pub(super) fn needs_transfer(high: &HighFunc, st: &Structured, tails: &HashSet<ExprId>) -> bool {
    // A leave to `v` prints nothing when every block leaving to `v` makes it
    // a tail call ([`CallTarget::Tail`]): no transfer to declare.
    let tail_call_only = |v: u64| {
        high.blocks
            .iter()
            .filter(|b| {
                b.stmts.iter().any(|s| matches!(s, Stmt::Branch { leave: Some(l), .. } if *l == v))
            })
            .all(|b| {
                b.stmts
                    .iter()
                    .any(|s| matches!(s, Stmt::Call { target: CallTarget::Tail(t), .. } if *t == v))
            })
    };
    st.regions.iter().any(|r| match r {
        Region::JumpInd { target } if !tails.contains(target) => {
            !matches!(high.expr(*target), ExprKind::Const { value, .. } if tail_call_only(*value))
        }
        _ => false,
    })
}
