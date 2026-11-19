//! Печать подмножества C из дерева регионов (B4, C типы).
//!
//! Ядро чистое: базы и salsa не видно. Вход — уже построенные [`HighFunc`],
//! [`Structured`] и [`Signature`]. Пустое дерево — `#include <stdint.h>` и
//! `/* empty */`. Имя функции — `sub_{addr:X}`, либо карта overlay/export/PDB.
//! Параметры — `a0`… по
//! [`VarOrigin::Param`]. Печатаются все [`Region`]; арифметика — с явным
//! кастом размера, иначе промоции C ломают 8-битный wrap.
//!
//! С [`TypeStore`]: объявление `struct point { … }` один раз, параметр
//! `struct point *a0`, доступ `a0->x` при совпадении смещения. PDB побеждает
//! вывод `T_N`. Без типов — как B4.
//!
//! φ-переменные High печать не видит: до печати [`out_of_ssa`] переводит
//! их в обычные переменные с копиями у определений и сливает копии по
//! интерференции (DQ-1; устройство — в документации модуля). Значение
//! `return` — переменная возврата блока из того же перевода, не «последнее
//! напечатанное присваивание `rax`». Объявления не инициализируются: чтение
//! неопределённого значения — диагностика выхода из SSA, а не `= 0`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use vect_ir::{BlockId, OpCode, Varnode};

use vect_types::{Field, Prototype, Type, TypeId, TypeStore};

use crate::abi::Abi;
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::high::{
    AliasClass, CallTarget, ExprId, ExprKind, HighFunc, Stmt, TypeHint, Var, VarId, VarOrigin,
};
use crate::out_of_ssa;
use crate::signature::{Signature, ValueKind};
use crate::structure::{Region, RegionId, Structured, SwitchArm};

mod control;
mod ctype;
mod data_names;
use ctype::{CTy, Shape, UNKNOWN};
mod dead;
mod defined;
mod environment;
mod expr;
mod fp;
use expr::*;
mod frame_slots;
use frame_slots::*;
mod frame_use;
pub(crate) use frame_slots::{expr_is_sp_fp, is_sp_fp_id, stack_offset};
pub(crate) use frame_use::frame_address_store;
use frame_use::{FrameUse, stack_address};
mod identities;
mod import_targets;
mod lanes;
mod liveness;
mod memory;
mod param_copies;
mod param_proof;
mod printer;
mod return_bits;
mod saves;
mod semantic;
use liveness::{mark_expr_print_vars, mark_stmt_print_vars, reachable_print_vars};
mod switch;
mod type_layout;
mod types;
mod wide_return;
mod zero16;
use switch::emit_switch;
pub use types::types_for_func;
use types::{bind_params, emit_struct_defs, struct_ptr_ty, try_emit_typed_mem};

/// Покрытие фрагмента напечатанного C: строка и колонки в байтах UTF-8.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// Имя символа с адресом в тексте C (C-SPAN): строка и колонки — как у
/// [`Span`], ровно байты напечатанного имени.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SymbolSpan {
    /// 1-based номер строки в [`Decompiled::text`].
    pub line: u32,
    /// 1-based колонка начала имени, байты UTF-8.
    pub col_start: u32,
    /// 1-based колонка конца имени (исключая), байты UTF-8.
    pub col_end: u32,
    /// Чьё это имя.
    pub symbol: Symbol,
}

/// Символ, имя которого напечатано.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Symbol {
    /// Функция по адресу входа: заголовок и прямые вызовы.
    Function(u64),
    /// Импорт по адресу его ячейки IAT: косвенный вызов через ячейку.
    Import(u64),
}

/// Напечатанный C, спаны покрытия и диагностики печати.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Decompiled {
    /// Текст C; перевод строки — `'\n'` даже на Windows.
    pub text: String,
    /// Покрытие операторов и выражений верхнего уровня.
    pub spans: Vec<Span>,
    /// Имена символов с адресом, по порядку печати. Локальные и параметры
    /// сюда не входят: их имена в функции уникальны и адреса не несут.
    pub symbols: Vec<SymbolSpan>,
    /// То, что печать не смогла сделать или сочла подозрительным.
    pub diagnostics: Vec<Diagnostic>,
}

impl Decompiled {
    /// Пустой текст: ответ при отказе Low/SSA (спек §5.1: тотальность).
    pub fn empty() -> Self {
        Decompiled {
            text: String::new(),
            spans: Vec::new(),
            symbols: Vec::new(),
            diagnostics: Vec::new(),
        }
    }
}

/// Напечатать подмножество C из дерева регионов.
///
/// Пустой [`Structured`] (нет корня) даёт заголовок `stdint` и `/* empty */`.
/// `bits` задаёт ABI: слоты SP/FP и регистр возврата, чтобы кадр не печатался
/// как запись по нулевому указателю.
/// `types` — PDB или вывод [`crate::infer()`]; нет типов — как B4 (`uintN_t` / смещения).
pub fn emit_c(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
) -> Decompiled {
    emit_c_named(high, st, sig, addr, bits, types, None, None)
}

/// Предел байт напечатанного C одной функции по умолчанию (RV-H H2):
/// 4 МиБ. Дерево с копиями хвостов печатало сотни мегабайт (kernel32
/// `0x1800066c0` — 88 МБ), а UI и MCP держат текст целиком. Свой предел —
/// [`emit_c_capped`].
pub const MAX_C_BYTES: usize = 4 << 20;

/// То же, что [`emit_c`], с опциональной картой имён (overlay ?? export ?? pdb).
/// Нет ключа — `sub_{addr:X}`. Карту в salsa не кладут: её передаёт CLI/MCP.
///
/// `imports` — адрес ячейки IAT → имя импорта (DEC-4): косвенный вызов,
/// цель которого — чтение указательной ширины по константному адресу из
/// этой карты (прямо или через переменную с единственным определением),
/// печатается именем, `CreateFileW(…)`, а не `((void (*)())(v8))(…)`.
/// Само чтение (`v8 = *(uint64_t *)(slot);`) остаётся как было.
///
/// Текст не длиннее [`MAX_C_BYTES`] — см. [`emit_c_capped`].
#[allow(clippy::too_many_arguments)]
pub fn emit_c_named(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
) -> Decompiled {
    emit_c_capped(high, st, sig, addr, bits, types, names, imports, MAX_C_BYTES)
}

/// [`emit_c_named`] с пределом `max_bytes` байт текста. Дошла до предела —
/// печать останавливается: текст кончается явной отметкой обрыва и
/// закрывающей скобкой, спанов за пределом нет, диагностика
/// [`DiagnosticKind::BudgetExhausted`] снимает `done`.
#[allow(clippy::too_many_arguments)]
pub fn emit_c_capped(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
    max_bytes: usize,
) -> Decompiled {
    emit_c_impl(high, st, sig, addr, bits, types, names, imports, None, max_bytes)
}

/// [`emit_c_named`] и имена данных образа ([`crate::DataSym`]): строки и
/// ячейки печатаются именами, объявленными макросами над их адресами.
#[allow(clippy::too_many_arguments)]
pub fn emit_c_full(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
    data: Option<&crate::DataNames>,
) -> Decompiled {
    emit_c_impl(high, st, sig, addr, bits, types, names, imports, data, MAX_C_BYTES)
}

#[allow(clippy::too_many_arguments)]
fn emit_c_impl(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
    data: Option<&crate::DataNames>,
    max_bytes: usize,
) -> Decompiled {
    let abi = Abi::for_bits(bits);
    let orig = high;
    // Preserve register provenance: out_of_ssa turns materialized GPR values
    // into Scratch locals, which must never be narrowed based on width alone.
    // A vector register carrying only a narrow scalar is that scalar
    // ([`lanes`]); on x86 a GPR is its low word ([`return_bits::project_gp32`]).
    let (mut lowered, wide_ret) = lanes::lower(high, st, sig, &abi, addr);
    return_bits::project(&mut lowered.high, &lowered.returns, sig, st);
    return_bits::store_slice::fold(&mut lowered.high, st, &lowered.returns, &lowered.prologue);
    let high = &lowered.high;
    let mut p = Printer::new(abi, types, names);
    p.cap = max_bytes;
    p.func_addr = addr;
    p.diagnostics.extend(lowered.diagnostics.iter().cloned());
    p.returns = lowered.returns.clone();
    p.void_returns = lowered.void_returns.clone();
    p.wide_ret = wide_ret;
    p.ret_blocks = out_of_ssa::return_blocks(st);
    p.tail_jumps = tail_jumps(orig);
    if let Some(imports) = imports.filter(|m| !m.is_empty()) {
        p.imports = Some(imports);
        p.single_defs = single_defs(high);
    }
    p.write(crate::c_preamble::preamble(high, bits));
    if sig.ret.is_some_and(|r| r.kind == ValueKind::Float) {
        p.write("#include <string.h>\n");
    }
    if let Some(data) = data.filter(|d| !d.is_empty()) {
        p.data = Some(data);
        data_names::declare(&mut p, high);
    }
    let Some(root) = st.root else {
        p.write("/* empty */\n");
        return p.finish();
    };
    for opaque in collect_opaques(high, st, root) {
        p.write(&format!("void {}(void);\n", opaque_name(opaque)));
    }
    if control::needs_transfer(high, st, &p.tail_jumps) {
        p.write(&format!("_Noreturn void {}(uintptr_t);\n", control::transfer_name(addr)));
    }
    control::declare_unknown_return(&mut p, sig, high, st);
    if let Some(store) = types {
        // Типы параметров — по High до выхода из SSA: слияние может
        // переименовать псевдоним параметра. Прототип среза — по месту
        // аргумента в сигнатуре, иначе `T_N` вывода ([`bind_params`]).
        let hints = crate::infer::param_hints(orig);
        p.param_ty = bind_params(orig, store, &hints, store.function(), sig, p.abi.ptr);
        p.param_alias = crate::infer::param_aliases(high);
    }
    let returns: Vec<VarId> = lowered.returns.values().copied().collect();
    let declared = types.and_then(|t| Some((t, t.function()?))).map_or_else(
        frame_use::Declared::default,
        |(t, proto)| frame_use::Declared {
            variadic: Some(proto.variadic),
            named_end: param_proof::named_args_end(t, proto, p.abi.ptr),
        },
    );
    p.frame = FrameUse::find(high, st, &p.abi, &returns, &lowered.prologue, sig, declared);
    p.frame.bind_params(high, &p.abi, sig);
    p.frame.dead = dead::find(high, st, &p.abi, &p.frame, &lowered.prologue, &returns);
    memory::snapshots(&mut lowered.high, &p.frame.memory);
    // A local that is a parameter prints under its name ([`param_copies`]).
    let aliases =
        param_copies::find(&p, &lowered.high, st, &lowered.returns, &lowered.prologue, sig);
    for (v, name, index) in aliases {
        lowered.high.vars[v.index()].name = name;
        p.elided_vars.insert(v);
        // The local is the parameter: an address on it is an address on the
        // parameter, and a declared struct type names its fields.
        p.param_alias.insert_var(v, index);
    }
    if types.is_some() {
        param_proof::drop_redefined(&mut p, &lowered.high, &lowered.prologue, sig);
        emit_struct_defs(&mut p);
    }
    let high = &lowered.high;
    p.used_vars = reachable_print_vars(high, st, &p.abi, &p.frame);
    for s in &lowered.prologue {
        mark_stmt_print_vars(high, s, &p.abi, &p.frame, &mut p.used_vars);
    }
    for v in lowered.returns.values() {
        p.used_vars.insert(*v);
    }
    let targets = import_targets::find(&p, high, st, &lowered.returns, &lowered.prologue);
    p.elided_vars.extend(targets);
    for v in &p.elided_vars {
        p.used_vars.remove(v);
    }
    let (unread, undeclared) =
        import_targets::unread_call_results(high, st, &lowered.returns, &lowered.prologue);
    p.unread_rets = unread;
    for v in &undeclared {
        p.used_vars.remove(v);
    }
    environment::declare(&mut p, high);
    semantic::declare(&mut p, high, st, sig);
    memory::declare_helpers(&mut p, sig);
    emit_header(&mut p, high, sig, addr);
    emit_locals(&mut p, high);
    emit_frame_slots(&mut p, high, sig);
    memory::initializers(&mut p, sig);
    for s in &lowered.prologue {
        if let Stmt::Assign { dst, src, addr } = s {
            emit_assign(&mut p, high, *dst, *src, *addr, 1);
        }
    }
    emit_region(&mut p, high, st, root, 1);
    p.write("}\n");
    defined::check(&mut p, high);
    p.finish()
}

/// Слот возврата по сигнатуре: `rax`/`eax` для целого, `xmm0` для
/// вещественного на x64; `void` — `None`.
/// Слот значения возврата. x86: `eax` — слово, а не восьмибайтный слот
/// лифтера (переменная слияния `ret` иначе объявлялась `uint64_t`).
fn ret_slot(sig: &Signature, abi: &Abi) -> Option<Varnode> {
    let r = sig.ret?;
    match r.kind {
        // An EDX:EAX return is composed into one eight-byte variable.
        ValueKind::Int if abi.bits == 32 => {
            let size = if r.size > abi.ptr { r.size } else { abi.ret_int.size.min(abi.ptr) };
            Some(Varnode { size, ..abi.ret_int })
        }
        ValueKind::Int => Some(abi.ret_int),
        ValueKind::Float => abi.ret_float_of(sig.convention),
    }
}

/// Не-φ переменные, у которых во всей функции ровно одно `Assign`, → его
/// источник. Опора имени импорта у косвенного вызова через переменную.
fn single_defs(high: &HighFunc) -> HashMap<VarId, ExprId> {
    let mut defs: HashMap<VarId, Option<ExprId>> = HashMap::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    defs.entry(*dst).and_modify(|d| *d = None).or_insert(Some(*src));
                }
                // Результат вызова — тоже определение.
                Stmt::Call { ret: Some(v), .. } => {
                    defs.insert(*v, None);
                }
                _ => {}
            }
        }
    }
    defs.into_iter()
        .filter(|(v, _)| !high.phi.get(v.index()).copied().unwrap_or(false))
        // Параметр определён ещё и на входе.
        .filter(|(v, _)| {
            !matches!(high.vars.get(v.index()).map(|x| x.origin), Some(VarOrigin::Param { .. }))
        })
        .filter_map(|(v, d)| Some((v, d?)))
        .collect()
}

fn emit_header(p: &mut Printer, high: &HighFunc, sig: &Signature, addr: u64) {
    let ret_ty = control::return_type(sig, &p.abi);
    p.ret_ty = sig.ret.map(|_| ret_ty.clone());
    p.write(&ret_ty);
    p.write(" ");
    let name = p.func_name(addr);
    p.write_symbol(&name, Symbol::Function(addr));
    p.write("(");
    for (i, param) in sig.params.iter().enumerate() {
        if i > 0 {
            p.write(", ");
        }
        let ty = if let Some(&sid) = p.param_ty.get(&param.index) {
            struct_ptr_ty(p, sid)
        } else {
            match high.vars.iter().find(|v| match v.origin {
                VarOrigin::Param { index } => index == param.index,
                _ => false,
            }) {
                Some(v) => c_type(v.hint, &p.abi),
                None => c_type(TypeHint::Unknown { size: param.size }, &p.abi),
            }
        };
        if fp::float_param(p, param) {
            p.write(&format!("double a{}_f", param.index));
            continue;
        }
        p.write(&ty);
        p.write(" ");
        p.write(&format!("a{}", param.index));
    }
    p.write(") {\n");
    fp::float_param_bits(p, sig);
}

fn emit_locals(p: &mut Printer, high: &HighFunc) {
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
        p.write("    ");
        p.write(&c_type(v.hint, &p.abi));
        p.write(" ");
        p.write(&name);
        environment::initialize(p, v);
        p.write(";\n");
    }
}

fn emit_region(p: &mut Printer, high: &HighFunc, st: &Structured, id: RegionId, indent: u32) {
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
            p.write(if invert { "if (!" } else { "if " });
            emit_paren(p, high, cond);
            if invert {
                p.write(")");
            }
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
                emit_dispatch_copies(p, high, d, indent);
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

fn emit_simple(p: &mut Printer, indent: u32, text: &str, expr: Option<ExprId>) {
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

fn emit_labels(p: &mut Printer, st: &Structured, id: RegionId, indent: u32) {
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

fn emit_leaf(p: &mut Printer, high: &HighFunc, bid: BlockId, indent: u32) {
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
                if !try_emit_typed_mem(p, high, *addr, *size, false) {
                    if let Some(offset) = frame_slot(high, *addr, *class, &p.abi) {
                        p.write(&slot_c_name(offset));
                    } else if !data_names::emit_cell(p, high, *addr, *size) {
                        p.write("*(");
                        p.write(tname(&p.abi, false, *size));
                        p.write(" *)");
                        emit_wrapped(p, high, *addr);
                    }
                }
                p.write(" = ");
                emit_top(p, high, *val);
                p.write(";");
                p.push_span(line, col_start, vec![*addr_insn], Some(*val));
                p.write("\n");
            }
            Stmt::Call { target, args, ret, addr } => {
                p.indent(indent);
                let line = p.line;
                let col_start = p.col;
                let printed_ret = ret.filter(|v| !p.unread_rets.contains(v));
                if let Some(v) = printed_ret {
                    p.write(&var_c_name(&high.vars[v.index()]));
                    p.write(" = ");
                }
                let tail = matches!(target, CallTarget::Tail(_) | CallTarget::TailInd(_));
                if tail && p.ret_ty.is_some() {
                    p.write("return ");
                }
                match target {
                    CallTarget::Direct(a) | CallTarget::Tail(a) => {
                        let name = p.func_name(*a);
                        p.write_symbol(&name, Symbol::Function(*a));
                    }
                    // Косвенный вызов (IAT, виртуальный, указатель на функцию)
                    // — обычный оператор листа (DEC-4): приведение целиком в
                    // скобках, иначе C вызвал бы само число и привёл результат.
                    CallTarget::Indirect(e) | CallTarget::TailInd(e) => {
                        if let Some((slot, name)) = p.import_name(high, *e) {
                            p.write_symbol(name, Symbol::Import(slot));
                        } else {
                            // The pointer's return type is the value the
                            // call yields here: the assigned variable, the
                            // function's own result for a tail call, else
                            // nothing.
                            let fty = match printed_ret {
                                Some(v) => c_type(high.vars[v.index()].hint, &p.abi),
                                None if tail => p.ret_ty.clone().unwrap_or_else(|| "void".into()),
                                None => "void".into(),
                            };
                            p.write(&format!("(({fty} (*)())("));
                            emit_expr(p, high, *e);
                            p.write("))");
                        }
                    }
                }
                p.write("(");
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        p.write(", ");
                    }
                    emit_top(p, high, *a);
                    // Адрес локала уходит в вызов: по пометке проверка
                    // считает байты `[d, верх)` массива определёнными после
                    // вызова (`c_check::parse::frame_memory`, CS-0).
                    if stack_address(high, *a, &p.abi).is_some() {
                        let note =
                            match high.callee_writes.iter().find(|w| (w.0, w.1) == (*addr, i)) {
                                Some(&(.., n)) => {
                                    format!(" {}{n} bytes */", crate::c_check::WRITTEN_BY_CALLEE)
                                }
                                None => " /* may be written by callee */".to_owned(),
                            };
                        p.write(&note);
                    }
                }
                p.write(");");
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

/// Цели косвенных переходов, которые уходят из функции: `JumpInd` блока без
/// преемников (хвостовой `jmp` через указатель). Цель, стоящая и в блоке с
/// преемниками (переход внутри функции), сюда не входит.
fn tail_jumps(high: &HighFunc) -> HashSet<ExprId> {
    let mut tail = HashSet::new();
    let mut inner = HashSet::new();
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::JumpInd { target, .. } = s {
                if b.succs.is_empty() {
                    tail.insert(*target)
                } else {
                    inner.insert(*target)
                };
            }
        }
    }
    tail.retain(|t| !inner.contains(t));
    tail
}

/// Блок таблицы `switch` сам не печатается (адрес таблицы образа — не C).
/// Копии выхода из SSA в нём (вход φ рук — значение, определённое здесь)
/// печатаются перед `switch` вместе с присваиваниями блока, которые эти
/// копии читают: блок исполняется ровно перед рукой.
fn emit_dispatch_copies(p: &mut Printer, high: &HighFunc, d: BlockId, indent: u32) {
    let Some(block) = high.block(d) else { return };
    let mut needed: HashSet<VarId> = HashSet::new();
    let mut keep = vec![false; block.stmts.len()];
    for (i, s) in block.stmts.iter().enumerate().rev() {
        let Stmt::Assign { dst, src, .. } = s else { continue };
        let copy = matches!(high.expr(*src), ExprKind::Var(_));
        if !copy && !needed.contains(dst) {
            continue;
        }
        keep[i] = true;
        let mut used = HashSet::new();
        mark_expr_print_vars(high, *src, &p.abi, &mut used);
        needed.extend(used);
    }
    for (i, s) in block.stmts.iter().enumerate() {
        if let (true, Stmt::Assign { dst, src, addr }) = (keep[i], s) {
            emit_assign(p, high, *dst, *src, *addr, indent);
        }
    }
}

/// `dst = src;`. Присваивания переменных-адресов стека не печатаются: на
/// месте их чтения печать пишет `&слот` ([`stack_address`]).
fn emit_assign(p: &mut Printer, high: &HighFunc, dst: VarId, src: ExprId, addr: u64, indent: u32) {
    let var = &high.vars[dst.index()];
    if p.frame.elides_assign(high, dst, src, &p.abi) || p.elided_vars.contains(&dst) {
        return;
    }
    p.last_src.insert(dst, src);
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    p.write(&var_c_name(var));
    p.write(" = ");
    emit_top(p, high, src);
    p.write(";");
    p.push_span(line, col_start, vec![addr], Some(src));
    p.write("\n");
}

fn collect_opaques(high: &HighFunc, st: &Structured, id: RegionId) -> Vec<u64> {
    let mut out = Vec::new();
    for r in regions_preorder(st, id) {
        if let Region::Opaque { blocks, .. } = st.region(r) {
            let addr = opaque_addr(high, blocks);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// Регионы дерева от `root` в прямом порядке обхода, каждый один раз.
/// Стеком, не рекурсией; метки делают дерево DAG (руку, что кончается
/// `Return`, строитель переиспользует), и повторный заход ничего нового
/// не даёт тем, кто собирает множества.
fn regions_preorder(st: &Structured, root: RegionId) -> Vec<RegionId> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        out.push(id);
        let at = stack.len();
        match st.region(id) {
            Region::Seq(ids) => stack.extend(ids.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                stack.extend(*els);
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => {
                stack.push(*body);
            }
            Region::Switch { cases, default, .. } => {
                stack.extend(cases.iter().map(|(_, b)| *b));
                stack.extend(*default);
            }
            _ => {}
        }
        stack[at..].reverse();
    }
    out
}

fn opaque_addr(high: &HighFunc, blocks: &[BlockId]) -> u64 {
    for id in blocks {
        if let Some(b) = high.block(*id) {
            return b.start;
        }
    }
    0
}

fn opaque_name(addr: u64) -> String {
    format!("__opaque_{addr:#X}")
}

/// Условие цикла в скобках: ненулевая константа — `(1)`. Бесконечный
/// цикл дерево строит на первой ненулевой константе арены
/// (`structure_build::ktrue`), и без этого C читал бы `while (5)` или
/// `while (4379368)`.
fn emit_loop_cond(p: &mut Printer, high: &HighFunc, cond: ExprId) {
    match high.expr(cond) {
        ExprKind::Const { value, size } if const_in_width(*value, *size) != 0 => p.write("(1)"),
        _ => emit_paren(p, high, cond),
    }
}

/// Выражение ровно в одних скобках (условие `if`/`while`): двуместная
/// операция без приведения уже напечатана в скобках — `if (a == b)`, а не
/// `if ((a == b))`.
fn emit_paren(p: &mut Printer, high: &HighFunc, cond: ExprId) {
    let m = p.mark();
    emit_expr(p, high, cond);
    if p.last_out.1 != Shape::Paren {
        p.insert_at(m, "(");
        p.write(")");
    }
}

fn var_c_name(v: &Var) -> String {
    match v.origin {
        VarOrigin::Param { index } => format!("a{index}"),
        VarOrigin::Frame { offset } => slot_c_name(offset),
        _ => v.name.clone(),
    }
}

struct Printer<'a> {
    text: String,
    spans: Vec<Span>,
    symbols: Vec<SymbolSpan>,
    line: u32,
    col: u32,
    abi: Abi,
    /// Последний напечатанный лист — блок для `Return`, если он не стоит
    /// прямо за листом в `Seq`.
    cur_leaf: Option<BlockId>,
    /// Значение возврата блока с `Return` ([`out_of_ssa::OutOfSsa::returns`]).
    returns: rustc_hash::FxHashMap<BlockId, VarId>,
    /// `Return`/`JumpInd`-регион → блок листа перед ним.
    ret_blocks: rustc_hash::FxHashMap<RegionId, BlockId>,
    /// Блоки, чей `Return` значения не несёт ([`out_of_ssa::OutOfSsa::void_returns`]).
    void_returns: rustc_hash::FxHashSet<BlockId>,
    /// x86: the EDX:EAX return is composed at every exit ([`wide_return`]).
    wide_ret: bool,
    /// Тип возврата функции в C; `None` — `void`. Хвостовой косвенный
    /// переход печатается `return f();` или `f(); return;`.
    ret_ty: Option<String>,
    /// Цели `JumpInd`, которые уходят из функции ([`tail_jumps`]).
    tail_jumps: HashSet<ExprId>,
    /// Заглушка выражения уже названа диагностикой.
    elided_noted: bool,
    last_src: HashMap<VarId, ExprId>,
    emitted_labels: HashSet<u32>,
    used_vars: HashSet<VarId>,
    environment: HashMap<VarId, environment::EntryInit>,
    /// Слоты кадра печати и что из записей не печатается ([`FrameUse`]).
    frame: FrameUse,
    type_tags: HashMap<TypeId, String>,
    type_fields: HashMap<TypeId, Vec<String>>,
    invalid_types: HashSet<TypeId>,
    types: Option<&'a TypeStore>,
    names: Option<&'a dyn crate::NameLookup>,
    /// Ячейка IAT → имя импорта ([`emit_c_named`]); `None` — не печатать.
    imports: Option<&'a BTreeMap<u64, String>>,
    /// Имена данных образа ([`emit_c_full`], [`data_names`]).
    data: Option<&'a crate::DataNames>,
    /// Не-φ переменная с ровно одним `Assign` → его источник (только при
    /// `imports`).
    single_defs: HashMap<VarId, ExprId>,
    /// Variables neither declared nor assigned: one that only names an import
    /// call's target ([`import_targets`]), a local that is a parameter
    /// ([`param_copies`], printed under the parameter's name).
    elided_vars: HashSet<VarId>,
    /// Call results nobody reads: the call prints without `v = `.
    unread_rets: HashSet<VarId>,
    param_ty: HashMap<usize, TypeId>,
    param_alias: crate::infer::ParamAliases,
    /// Вложенность текущего [`emit_expr`] и число узлов выражения верхнего
    /// уровня — пределы [`MAX_PRINT_DEPTH`] / [`MAX_PRINT_NODES`].
    expr_depth: u32,
    expr_nodes: u32,
    /// Тип и форма текста последнего [`emit_expr`] ([`ctype`]) и уровень,
    /// который их записал.
    last_out: (CTy, Shape),
    last_depth: u32,
    /// Имя C переменной → её объявленный тип ([`Printer::var_ty`]), лениво.
    var_tys: Option<HashMap<String, Option<CTy>>>,
    /// Следующий [`emit_expr`] — значение оператора целиком
    /// ([`emit_top`]): двуместной операции на этом уровне скобки не нужны.
    bare_next: bool,
    /// То же для текущего уровня (двуместная операция читает его первой).
    top_bare: bool,
    diagnostics: Vec<Diagnostic>,
    /// Адрес функции — для диагностик печати.
    func_addr: u64,
    /// Метки по региону, отсортированные, — лениво в [`emit_labels`].
    labels_of: Option<HashMap<RegionId, Vec<u32>>>,
    /// Предел байт текста ([`emit_c_capped`]).
    cap: usize,
    /// Предел достигнут: запись и спаны больше не принимаются.
    truncated: bool,
}
