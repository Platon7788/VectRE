//! Печать подмножества C из дерева регионов (B4).
//!
//! Ядро чистое: базы и salsa не видно. Вход — уже построенные [`HighFunc`],
//! [`Structured`] и [`Signature`]. Пустое дерево — `#include <stdint.h>` и
//! `/* empty */`. Имя функции — `sub_{addr:X}`. Параметры — `a0`… по
//! [`VarOrigin::Param`]. Печатаются [`Region::If`], [`Region::Return`] и
//! [`Region::Seq`]; остальные узлы этой стадией пропускаются.

use crate::diagnostic::Diagnostic;
use crate::high::{ExprId, ExprKind, HighFunc, TypeHint, Var, VarOrigin};
use crate::signature::Signature;
use crate::structure::{Region, RegionId, Structured};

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

/// Напечатать подмножество C из дерева регионов.
///
/// Пустой [`Structured`] (нет корня) даёт заголовок `stdint` и `/* empty */`.
/// `bits` зарезервирован для ABI; на If/Return/Seq не влияет.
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
        Region::While { .. }
        | Region::DoWhile { .. }
        | Region::For { .. }
        | Region::Switch { .. }
        | Region::Break
        | Region::Continue
        | Region::Goto(_)
        | Region::Leaf(_)
        | Region::Opaque { .. } => {}
    }
}

fn emit_expr(p: &mut Printer, high: &HighFunc, id: ExprId) {
    match *high.expr(id) {
        ExprKind::Var(vid) => p.write(&var_c_name(&high.vars[vid.index()])),
        ExprKind::Const { value, .. } => p.write(&value.to_string()),
        ExprKind::Op { .. } | ExprKind::Load { .. } => p.write("0"),
    }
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
