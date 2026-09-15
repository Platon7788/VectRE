//! Печать подмножества C из дерева регионов (B4).
//!
//! Ядро чистое: базы и salsa не видно. Вход — уже построенные [`HighFunc`],
//! [`Structured`] и [`Signature`]. Пустое дерево — `#include <stdint.h>` и
//! `/* empty */`. Имя функции — `sub_{addr:X}`. Параметры — `a0`… по
//! [`VarOrigin::Param`]. Печатаются все [`Region`]; арифметика — с явным
//! кастом размера, иначе промоции C ломают 8-битный wrap.

use vect_ir::{BlockId, OpCode};

use crate::diagnostic::Diagnostic;
use crate::high::{CallTarget, ExprId, ExprKind, HighFunc, Stmt, TypeHint, Var, VarOrigin};
use crate::signature::Signature;
use crate::structure::{Region, RegionId, Structured, SwitchArm};

/// Покрытие фрагмента напечатанного C: строка и колонки в байтах UTF-8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// 1-based номер строки в [`Decompiled::text`].
    pub line: u32,
    /// 1-based колонка начала, байты UTF-8.
    pub col_start: u32,
    /// 1-based колонка конца (исключая), байты UTF-8.
    pub col_end: u32,
    /// Адреса машинных insn, породивших фрагмент.
    pub addrs: Vec<u64>,
    /// Выражение High, если фрагмент — оператор с условием или значением.
    pub expr: Option<ExprId>,
}

/// Напечатанный C, спаны покрытия и диагностики печати.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decompiled {
    /// Текст C; перевод строки — `'\n'` даже на Windows.
    pub text: String,
    /// Покрытие операторов и выражений верхнего уровня.
    pub spans: Vec<Span>,
    /// То, что печать не смогла сделать или сочла подозрительным.
    pub diagnostics: Vec<Diagnostic>,
}

impl Decompiled {
    /// Пустой текст: ответ при отказе Low/SSA (спек §5.1: тотальность).
    pub fn empty() -> Self {
        Decompiled { text: String::new(), spans: Vec::new(), diagnostics: Vec::new() }
    }
}

/// Напечатать подмножество C из дерева регионов.
///
/// Пустой [`Structured`] (нет корня) даёт заголовок `stdint` и `/* empty */`.
/// `bits` зарезервирован для ABI; на этом подмножестве не влияет.
pub fn emit_c(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
) -> Decompiled {
    let _ = bits;
    let mut p = Printer::new();
    p.write("#include <stdint.h>\n");
    let Some(root) = st.root else {
        p.write("/* empty */\n");
        return p.finish();
    };
    for opaque in collect_opaques(high, st, root) {
        p.write(&format!("void {}(void);\n", opaque_name(opaque)));
    }
    emit_header(&mut p, high, sig, addr);
    emit_locals(&mut p, high);
    emit_region(&mut p, high, st, root, 1);
    p.write("}\n");
    p.finish()
}

fn emit_header(p: &mut Printer, high: &HighFunc, sig: &Signature, addr: u64) {
    let ret_ty = match sig.ret {
        Some(r) => c_type(TypeHint::Unknown { size: r.size }),
        None => "void".to_owned(),
    };
    p.write(&ret_ty);
    p.write(" ");
    p.write(&format!("sub_{addr:X}"));
    p.write("(");
    for (i, param) in sig.params.iter().enumerate() {
        if i > 0 {
            p.write(", ");
        }
        let ty = match high.vars.iter().find(|v| match v.origin {
            VarOrigin::Param { index } => index == param.index,
            _ => false,
        }) {
            Some(v) => c_type(v.hint),
            None => c_type(TypeHint::Unknown { size: param.size }),
        };
        p.write(&ty);
        p.write(" ");
        p.write(&format!("a{}", param.index));
    }
    p.write(") {\n");
}

fn emit_locals(p: &mut Printer, high: &HighFunc) {
    for v in &high.vars {
        if matches!(v.origin, VarOrigin::Param { .. }) {
            continue;
        }
        p.write("    ");
        p.write(&c_type(v.hint));
        p.write(" ");
        p.write(&v.name);
        p.write(";\n");
    }
}

fn emit_region(p: &mut Printer, high: &HighFunc, st: &Structured, id: RegionId, indent: u32) {
    emit_labels(p, st, id, indent);
    match *st.region(id) {
        Region::Seq(ref ids) => {
            for &child in ids {
                emit_region(p, high, st, child, indent);
            }
        }
        Region::If { cond, then, els } => {
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write("if (");
            emit_expr(p, high, cond);
            p.write(")");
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
        Region::While { cond, body } => {
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write("while (");
            emit_expr(p, high, cond);
            p.write(")");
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
            p.write("} while (");
            emit_expr(p, high, cond);
            p.write(")");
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
        Region::Switch { val, ref cases, default } => {
            emit_switch(p, high, st, val, cases, default, indent);
        }
        Region::Break => emit_simple(p, indent, "break;", None),
        Region::Continue => emit_simple(p, indent, "continue;", None),
        Region::Return { val } => {
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write("return");
            if let Some(e) = val {
                p.write(" ");
                emit_expr(p, high, e);
            }
            p.write(";");
            p.push_span(line, col_start, Vec::new(), val);
            p.write("\n");
        }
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

fn emit_simple(p: &mut Printer, indent: u32, text: &str, expr: Option<ExprId>) {
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    p.write(text);
    p.push_span(line, col_start, Vec::new(), expr);
    p.write("\n");
}

fn emit_switch(
    p: &mut Printer,
    high: &HighFunc,
    st: &Structured,
    val: ExprId,
    cases: &[(SwitchArm, RegionId)],
    default: Option<RegionId>,
    indent: u32,
) {
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    p.write("switch (");
    emit_expr(p, high, val);
    p.write(")");
    p.push_span(line, col_start, Vec::new(), Some(val));
    p.write(" {\n");
    let mut emitted_default = false;
    let mut i = 0;
    while i < cases.len() {
        let body = cases[i].1;
        let mut j = i + 1;
        while j < cases.len() && cases[j].1 == body {
            j += 1;
        }
        for arm in cases[i..j].iter().map(|(a, _)| a) {
            emit_arm_labels(p, arm, indent + 1);
        }
        if default == Some(body) {
            p.indent(indent + 1);
            p.write("default:\n");
            emitted_default = true;
        }
        emit_region(p, high, st, body, indent + 2);
        i = j;
    }
    if let Some(d) = default
        && !emitted_default
    {
        p.indent(indent + 1);
        p.write("default:\n");
        emit_region(p, high, st, d, indent + 2);
    }
    p.indent(indent);
    p.write("}\n");
}

fn emit_arm_labels(p: &mut Printer, arm: &SwitchArm, indent: u32) {
    match arm {
        SwitchArm::Dense(v) => {
            p.indent(indent);
            p.write(&format!("case {v}:\n"));
        }
        SwitchArm::Range { lo, hi } => {
            for v in *lo..=*hi {
                p.indent(indent);
                p.write(&format!("case {v}:\n"));
            }
        }
        SwitchArm::Cluster(xs) => {
            for v in xs {
                p.indent(indent);
                p.write(&format!("case {v}:\n"));
            }
        }
    }
}

fn emit_labels(p: &mut Printer, st: &Structured, id: RegionId, indent: u32) {
    let mut ns: Vec<u32> = st.labels.iter().filter(|(_, r)| **r == id).map(|(l, _)| l.0).collect();
    ns.sort_unstable();
    ns.dedup();
    for n in ns {
        p.indent(indent);
        p.write(&format!("L_{n}:\n"));
    }
}

fn emit_leaf(p: &mut Printer, high: &HighFunc, bid: BlockId, indent: u32) {
    let Some(block) = high.blocks.iter().find(|b| b.id == bid) else {
        return;
    };
    for stmt in &block.stmts {
        match stmt {
            Stmt::Assign { dst, src, addr } => {
                p.indent(indent);
                let line = p.line;
                let col_start = p.col;
                p.write(&var_c_name(&high.vars[dst.index()]));
                p.write(" = ");
                emit_expr(p, high, *src);
                p.write(";");
                p.push_span(line, col_start, vec![*addr], Some(*src));
                p.write("\n");
            }
            Stmt::Store { addr, val, size, addr_insn, .. } => {
                p.indent(indent);
                let line = p.line;
                let col_start = p.col;
                p.write("*(");
                p.write(int_name(false, *size));
                p.write(" *)(");
                emit_expr(p, high, *addr);
                p.write(") = ");
                emit_expr(p, high, *val);
                p.write(";");
                p.push_span(line, col_start, vec![*addr_insn], Some(*val));
                p.write("\n");
            }
            Stmt::Call { target, args, ret, addr } => {
                p.indent(indent);
                let line = p.line;
                let col_start = p.col;
                if let Some(v) = ret {
                    p.write(&var_c_name(&high.vars[v.index()]));
                    p.write(" = ");
                }
                match target {
                    CallTarget::Direct(a) => p.write(&format!("sub_{a:X}")),
                    CallTarget::Indirect(e) => {
                        p.write("(void(*)())(");
                        emit_expr(p, high, *e);
                        p.write(")");
                    }
                }
                p.write("(");
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        p.write(", ");
                    }
                    emit_expr(p, high, *a);
                }
                p.write(");");
                p.push_span(line, col_start, vec![*addr], None);
                p.write("\n");
            }
            Stmt::Branch { .. } | Stmt::Return { .. } => {}
        }
    }
}

fn emit_expr(p: &mut Printer, high: &HighFunc, id: ExprId) {
    match high.expr(id) {
        ExprKind::Var(vid) => p.write(&var_c_name(&high.vars[vid.index()])),
        ExprKind::Const { value, .. } => p.write(&value.to_string()),
        ExprKind::Load { addr, size, .. } => {
            p.write("*(");
            p.write(int_name(false, *size));
            p.write(" *)(");
            emit_expr(p, high, *addr);
            p.write(")");
        }
        ExprKind::Op { code, args, size } => emit_op(p, high, *code, args, *size),
    }
}

fn emit_op(p: &mut Printer, high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) {
    match code {
        OpCode::Copy => match args.first() {
            Some(&a) => emit_expr(p, high, a),
            None => p.write("0"),
        },
        OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece => {
            p.write("(");
            p.write(int_name(code == OpCode::IntSExt, size));
            p.write(")(");
            match args.first() {
                Some(&a) => emit_expr(p, high, a),
                None => p.write("0"),
            }
            p.write(")");
        }
        OpCode::BoolNot => {
            p.write("!");
            emit_operand(p, high, args.first().copied(), size, false);
        }
        OpCode::IntNegate => emit_unary(p, high, "-", args, size, true),
        OpCode::IntNot => emit_unary(p, high, "~", args, size, true),
        _ => match bin_op(code) {
            Some(op) => emit_bin(p, high, op, args, size, is_arith(code)),
            None => p.write("0"),
        },
    }
}

fn emit_unary(p: &mut Printer, high: &HighFunc, op: &str, args: &[ExprId], size: u16, arith: bool) {
    p.write("(");
    p.write(int_name(false, size));
    p.write(")(");
    p.write(op);
    emit_operand(p, high, args.first().copied(), size, arith);
    p.write(")");
}

fn emit_bin(p: &mut Printer, high: &HighFunc, op: &str, args: &[ExprId], size: u16, arith: bool) {
    p.write("(");
    p.write(int_name(false, size));
    p.write(")(");
    emit_operand(p, high, args.first().copied(), size, arith);
    p.write(" ");
    p.write(op);
    p.write(" ");
    emit_operand(p, high, args.get(1).copied(), size, arith);
    p.write(")");
}

fn emit_operand(p: &mut Printer, high: &HighFunc, id: Option<ExprId>, size: u16, arith: bool) {
    let Some(id) = id else {
        p.write("0");
        return;
    };
    if arith && let ExprKind::Const { value, .. } = high.expr(id) {
        p.write("(");
        p.write(int_name(false, size));
        p.write(")");
        p.write(&value.to_string());
        return;
    }
    emit_expr(p, high, id);
}

fn is_arith(code: OpCode) -> bool {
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

fn bin_op(code: OpCode) -> Option<&'static str> {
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

fn collect_opaques(high: &HighFunc, st: &Structured, id: RegionId) -> Vec<u64> {
    let mut out = Vec::new();
    walk_opaques(high, st, id, &mut out);
    out
}

fn walk_opaques(high: &HighFunc, st: &Structured, id: RegionId, out: &mut Vec<u64>) {
    match st.region(id) {
        Region::Seq(ids) => {
            for &c in ids {
                walk_opaques(high, st, c, out);
            }
        }
        Region::If { then, els, .. } => {
            walk_opaques(high, st, *then, out);
            if let Some(e) = els {
                walk_opaques(high, st, *e, out);
            }
        }
        Region::While { body, .. } | Region::DoWhile { body, .. } | Region::For { body, .. } => {
            walk_opaques(high, st, *body, out);
        }
        Region::Switch { cases, default, .. } => {
            for (_, b) in cases {
                walk_opaques(high, st, *b, out);
            }
            if let Some(d) = default {
                walk_opaques(high, st, *d, out);
            }
        }
        Region::Opaque { blocks, .. } => {
            let addr = opaque_addr(high, blocks);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        _ => {}
    }
}

fn opaque_addr(high: &HighFunc, blocks: &[BlockId]) -> u64 {
    for id in blocks {
        if let Some(b) = high.blocks.iter().find(|b| b.id == *id) {
            return b.start;
        }
    }
    0
}

fn opaque_name(addr: u64) -> String {
    format!("__opaque_{addr:#X}")
}

fn var_c_name(v: &Var) -> String {
    match v.origin {
        VarOrigin::Param { index } => format!("a{index}"),
        _ => v.name.clone(),
    }
}

fn c_type(hint: TypeHint) -> String {
    match hint {
        TypeHint::Pointer { .. } => "void *".to_owned(),
        TypeHint::Signed { size } => int_name(true, size).to_owned(),
        TypeHint::Unsigned { size } | TypeHint::Unknown { size } => {
            int_name(false, size).to_owned()
        }
    }
}

fn int_name(signed: bool, size: u16) -> &'static str {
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

struct Printer {
    text: String,
    spans: Vec<Span>,
    line: u32,
    col: u32,
}

impl Printer {
    fn new() -> Self {
        Printer { text: String::new(), spans: Vec::new(), line: 1, col: 1 }
    }

    fn write(&mut self, s: &str) {
        for ch in s.chars() {
            if ch == '\n' {
                self.text.push('\n');
                self.line += 1;
                self.col = 1;
            } else {
                self.text.push(ch);
                self.col += ch.len_utf8() as u32;
            }
        }
    }

    fn indent(&mut self, n: u32) {
        for _ in 0..n {
            self.write("    ");
        }
    }

    fn push_span(&mut self, line: u32, col_start: u32, addrs: Vec<u64>, expr: Option<ExprId>) {
        self.spans.push(Span { line, col_start, col_end: self.col, addrs, expr });
    }

    fn finish(self) -> Decompiled {
        Decompiled { text: self.text, spans: self.spans, diagnostics: Vec::new() }
    }
}
