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

use std::collections::{BTreeMap, HashMap, HashSet};

use vect_ir::{BlockId, OpCode, Varnode};

use vect_types::{Field, Type, TypeId, TypeStore};

use crate::abi::Abi;
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::high::{
    AliasClass, CallTarget, ExprId, ExprKind, HighFunc, Stmt, TypeHint, Var, VarId, VarOrigin,
};
use crate::out_of_ssa;
use crate::signature::{Signature, ValueKind};
use crate::structure::{Region, RegionId, Structured, SwitchArm};

mod control;
mod environment;
mod identities;
mod liveness;
use liveness::{mark_expr_print_vars, mark_stmt_print_vars, reachable_print_vars};
mod switch;
mod type_layout;
mod types;
use switch::emit_switch;
pub use types::types_for_func;
use types::{bind_params, emit_struct_defs, struct_ptr_ty, try_emit_typed_mem};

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
    let abi = Abi::for_bits(bits);
    let lowered = out_of_ssa::out_of_ssa(high, st, &abi, ret_slot(sig, &abi), addr);
    let orig = high;
    let high = &lowered.high;
    let mut p = Printer::new(abi, types, names);
    p.cap = max_bytes;
    p.func_addr = addr;
    p.diagnostics.extend(lowered.diagnostics.iter().cloned());
    p.returns = lowered.returns.clone();
    p.void_returns = lowered.void_returns.clone();
    p.ret_blocks = out_of_ssa::return_blocks(st);
    p.tail_jumps = tail_jumps(orig);
    if let Some(imports) = imports.filter(|m| !m.is_empty()) {
        p.imports = Some(imports);
        p.single_defs = single_defs(high);
    }
    p.write(crate::c_preamble::preamble(high, bits));
    let Some(root) = st.root else {
        p.write("/* empty */\n");
        return p.finish();
    };
    for opaque in collect_opaques(high, st, root) {
        p.write(&format!("void {}(void);\n", opaque_name(opaque)));
    }
    if control::needs_transfer(st, &p.tail_jumps) {
        p.write(&format!("_Noreturn void {}(uintptr_t);\n", control::transfer_name(addr)));
    }
    control::declare_unknown_return(&mut p, sig, high, st);
    if let Some(store) = types {
        // Типы параметров — по High до выхода из SSA: слияние может
        // переименовать псевдоним параметра, а подбор структуры тот же, что
        // у [`types_for_func`].
        p.param_ty = bind_params(orig, store, &crate::infer::param_hints(orig));
        p.param_alias = crate::infer::param_aliases(high);
        emit_struct_defs(&mut p);
    }
    p.used_vars = reachable_print_vars(high, st, &p.abi);
    for s in &lowered.prologue {
        mark_stmt_print_vars(high, s, &p.abi, &mut p.used_vars);
    }
    for v in lowered.returns.values() {
        p.used_vars.insert(*v);
    }
    environment::declare(&mut p, high);
    emit_header(&mut p, high, sig, addr);
    emit_locals(&mut p, high);
    emit_frame_slots(&mut p, high, st, sig);
    for s in &lowered.prologue {
        if let Stmt::Assign { dst, src, addr } = s {
            emit_assign(&mut p, high, *dst, *src, *addr, 1);
        }
    }
    emit_region(&mut p, high, st, root, 1);
    p.write("}\n");
    p.finish()
}

/// Слот возврата по сигнатуре: `rax`/`eax` для целого, `xmm0` для
/// вещественного на x64; `void` — `None`.
fn ret_slot(sig: &Signature, abi: &Abi) -> Option<Varnode> {
    let r = sig.ret?;
    match r.kind {
        ValueKind::Int => Some(abi.ret_int),
        ValueKind::Float => abi.ret_float,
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
    p.write(&name);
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
        p.write(&ty);
        p.write(" ");
        p.write(&format!("a{}", param.index));
    }
    p.write(") {\n");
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

fn emit_frame_slots(p: &mut Printer, high: &HighFunc, st: &Structured, sig: &Signature) {
    let named: Vec<i64> = high
        .vars
        .iter()
        .filter_map(|v| match v.origin {
            VarOrigin::Frame { offset } if p.used_vars.contains(&v.id) => Some(offset),
            _ => None,
        })
        .collect();
    for (offset, size) in collect_slots(high, st, &p.abi) {
        if offset == 0 || named.contains(&offset) {
            continue;
        }
        p.write("    ");
        p.write(tname(&p.abi, false, size));
        p.write(" ");
        p.write(&slot_c_name(offset));
        if let Some(i) = param_index_at(offset, &p.abi, sig) {
            p.write(" = a");
            p.write(&i.to_string());
        }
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
            p.write(if invert { "if (!(" } else { "if (" });
            emit_expr(p, high, cond);
            p.write(if invert { "))" } else { ")" });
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
    for stmt in &block.stmts {
        match stmt {
            Stmt::Assign { dst, src, addr } => emit_assign(p, high, *dst, *src, *addr, indent),
            Stmt::Store { addr, val, size, class, addr_insn, .. } => {
                if expr_is_sp_fp(high, *val, &p.abi) {
                    continue;
                }
                p.indent(indent);
                let line = p.line;
                let col_start = p.col;
                if !try_emit_typed_mem(p, high, *addr, *size, false) {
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
                p.write(" = ");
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
                    CallTarget::Direct(a) => {
                        let name = p.func_name(*a);
                        p.write(&name);
                    }
                    // Косвенный вызов (IAT, виртуальный, указатель на функцию)
                    // — обычный оператор листа (DEC-4): приведение целиком в
                    // скобках, иначе C вызвал бы само число и привёл результат.
                    CallTarget::Indirect(e) => {
                        if let Some(name) = p.import_name(high, *e) {
                            p.write(name);
                        } else {
                            p.write("((void (*)())(");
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
                    emit_expr(p, high, *a);
                }
                p.write(");");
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

/// `dst = src;`. Присваивания SP/FP (и значения из них) не печатаются:
/// кадр печатается именами слотов.
fn emit_assign(p: &mut Printer, high: &HighFunc, dst: VarId, src: ExprId, addr: u64, indent: u32) {
    let var = &high.vars[dst.index()];
    if is_sp_fp_var(var, &p.abi) || expr_is_sp_fp(high, src, &p.abi) {
        return;
    }
    p.last_src.insert(dst, src);
    p.indent(indent);
    let line = p.line;
    let col_start = p.col;
    p.write(&var_c_name(var));
    p.write(" = ");
    emit_expr(p, high, src);
    p.write(";");
    p.push_span(line, col_start, vec![addr], Some(src));
    p.write("\n");
}

/// Предел вложенности печати выражения: печать рекурсивна по дереву, а
/// глубину дерева задаёт вход. Построитель High сам держит свёртку в
/// [`crate::high::MAX_FOLD_DEPTH`]; этот предел — страховка от деревьев,
/// собранных после него (деобфускатор, ручной High).
const MAX_PRINT_DEPTH: u32 = 256;

/// Предел узлов одного выражения: DAG после деобфускации (общие поддеревья)
/// печатается деревом, и `dup; mul` по кругу раздувает текст экспоненциально.
const MAX_PRINT_NODES: u32 = 1 << 16;

fn emit_expr(p: &mut Printer, high: &HighFunc, id: ExprId) {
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

fn emit_expr_inner(p: &mut Printer, high: &HighFunc, id: ExprId) {
    match high.expr(id) {
        ExprKind::Var(vid) => p.write(&var_c_name(&high.vars[vid.index()])),
        ExprKind::Const { value, size } => p.write(&const_in_width(*value, *size).to_string()),
        ExprKind::Load { addr, size, class } => {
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

fn emit_op(p: &mut Printer, high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) {
    if identities::zero(high, code, args) {
        p.write("0");
        return;
    }
    match code {
        OpCode::Copy => match args.first() {
            Some(&a) => emit_expr(p, high, a),
            None => p.write("0"),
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
            None => p.write("0"),
        },
    }
}

fn emit_subpiece(p: &mut Printer, high: &HighFunc, args: &[ExprId], size: u16) {
    let shift = args.get(1).and_then(|&a| as_const(high, a)).unwrap_or(0).saturating_mul(8);
    p.write("(");
    p.write(tname(&p.abi, false, size));
    p.write(")(");
    if p.abi.bits == 32 && shift >= 32 {
        let mul =
            args.first().and_then(|&a| match high.expr(a) {
                ExprKind::Op { code: OpCode::IntMult, .. } => Some(a),
                ExprKind::Var(v) => p.last_src.get(v).copied().filter(|&e| {
                    matches!(high.expr(e), ExprKind::Op { code: OpCode::IntMult, .. })
                }),
                _ => None,
            });
        if let Some(a) = mul {
            let (x, y) = match high.expr(a) {
                ExprKind::Op { args: m, .. } => (m.first().copied(), m.get(1).copied()),
                _ => (None, None),
            };
            p.write("__vect_umulh(");
            match x {
                Some(e) => emit_expr(p, high, e),
                None => p.write("0"),
            }
            p.write(", ");
            match y {
                Some(e) => emit_expr(p, high, e),
                None => p.write("0"),
            }
            p.write(")");
            p.write(")");
            return;
        }
        match args.first() {
            Some(&a) if matches!(high.expr(a), ExprKind::Op { code: OpCode::IntSExt, .. }) => {
                let inner = match high.expr(a) {
                    ExprKind::Op { args, .. } => args.first().copied(),
                    _ => None,
                };
                p.write("((int32_t)(");
                match inner {
                    Some(x) => emit_expr(p, high, x),
                    None => p.write("0"),
                }
                p.write(") >> 31)");
            }
            _ => p.write("0"),
        }
    } else {
        match args.first() {
            Some(&a) if shift == 0 => emit_expr(p, high, a),
            Some(&a) => {
                emit_expr(p, high, a);
                p.write(" >> ");
                p.write(&shift.to_string());
            }
            None => p.write("0"),
        }
    }
    p.write(")");
}

fn emit_piece(p: &mut Printer, high: &HighFunc, args: &[ExprId], size: u16) {
    // Младшая половина — машинное слово (EAX на x86). Сдвиг uint64_t на x86
    // тянет `__aullshr`; конструкторы сравнивают EAX, старшая половина слота
    // в C не нужна.
    let lo = args.get(1).copied().or_else(|| args.first().copied());
    p.write("(");
    p.write(tname(&p.abi, false, size));
    p.write(")(");
    match lo {
        Some(e) => emit_expr(p, high, e),
        None => p.write("0"),
    }
    p.write(")");
}

fn emit_unary(p: &mut Printer, high: &HighFunc, op: &str, args: &[ExprId], size: u16, arith: bool) {
    p.write("(");
    p.write(tname(&p.abi, false, size));
    p.write(")(");
    p.write(op);
    emit_operand(p, high, args.first().copied(), size, arith, false);
    p.write(")");
}

fn emit_bin(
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

fn emit_operand(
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
    if arith && let ExprKind::Const { value, size: own } = high.expr(id) {
        p.write("(");
        p.write(tname(&p.abi, false, size));
        p.write(")");
        p.write(&const_in_width(*value, *own).to_string());
        return;
    }
    emit_expr(p, high, id);
}

/// Значение константы в её ширине: лифтер может оставить биты выше неё
/// (`cmp eax, -1` — `u64::MAX` шириной 4), а C сравнил бы `uint32_t` с
/// 64-битным числом и не совпал бы никогда.
fn const_in_width(value: u64, size: u16) -> u64 {
    match size {
        1..=7 => value & ((1u64 << (8 * u32::from(size))) - 1),
        _ => value,
    }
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

fn is_signed_code(code: OpCode) -> bool {
    matches!(
        code,
        OpCode::IntSLess
            | OpCode::IntSLessEqual
            | OpCode::IntSDiv
            | OpCode::IntSRem
            | OpCode::IntSRight
    )
}

fn is_cmp_op(op: &str) -> bool {
    matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=")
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

fn var_c_name(v: &Var) -> String {
    match v.origin {
        VarOrigin::Param { index } => format!("a{index}"),
        VarOrigin::Frame { offset } => slot_c_name(offset),
        _ => v.name.clone(),
    }
}

fn slot_c_name(offset: i64) -> String {
    if offset < 0 { format!("s_m{}", offset.unsigned_abs()) } else { format!("s{offset}") }
}

fn is_sp_fp_var(v: &Var, abi: &Abi) -> bool {
    match v.origin {
        VarOrigin::LiveOut { slot } => slot == abi.sp.offset || slot == abi.fp.offset,
        _ => false,
    }
}

pub(crate) fn is_sp_fp_id(high: &HighFunc, id: VarId, abi: &Abi) -> bool {
    high.vars.get(id.index()).is_some_and(|v| is_sp_fp_var(v, abi))
}

/// Предел шагов по цепочке `Copy`/расширений/`base + const`: цепочку задаёт
/// вход, и петля в арене (её не строит никто, но арена — не доказательство)
/// не должна вешать печать.
const MAX_CHAIN: usize = 4096;

fn as_const(high: &HighFunc, id: ExprId) -> Option<u64> {
    let mut e = id;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Const { value, .. } => return Some(*value),
            ExprKind::Op {
                code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece,
                args,
                ..
            } => *args.first()?,
            _ => return None,
        };
    }
    None
}

/// Смещение адреса от SP/FP: цепочка `Copy`/расширений и `± const`. Одна
/// ветка на уровень — константная сторона `IntAdd` не может быть стековой
/// (`as_const` видит только `Const` за расширениями), так что обход линеен.
fn stack_offset(high: &HighFunc, addr: ExprId, abi: &Abi) -> Option<i64> {
    let mut e = addr;
    let mut acc = 0i64;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Var(v) if is_sp_fp_id(high, *v, abi) => return Some(acc),
            ExprKind::Op {
                code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece,
                args,
                ..
            } => *args.first()?,
            ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
                if let Some(c) = as_const(high, args[1]) {
                    acc = acc.wrapping_add(c as i64);
                    args[0]
                } else {
                    acc = acc.wrapping_add(as_const(high, args[0])? as i64);
                    args[1]
                }
            }
            ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
                acc = acc.wrapping_sub(as_const(high, args[1])? as i64);
                args[0]
            }
            _ => return None,
        };
    }
    None
}

fn frame_slot(high: &HighFunc, addr: ExprId, class: AliasClass, abi: &Abi) -> Option<i64> {
    match class {
        AliasClass::Frame { offset } => Some(offset),
        _ => stack_offset(high, addr, abi),
    }
}

fn collect_slots(high: &HighFunc, st: &Structured, abi: &Abi) -> BTreeMap<i64, u16> {
    let mut m = BTreeMap::new();
    let Some(root) = st.root else {
        return m;
    };
    for id in regions_preorder(st, root) {
        match *st.region(id) {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                collect_slot_expr(high, abi, cond, &mut m);
            }
            Region::For { init, cond, step, .. } => {
                if let Some(e) = init {
                    collect_slot_expr(high, abi, e, &mut m);
                }
                collect_slot_expr(high, abi, cond, &mut m);
                if let Some(e) = step {
                    collect_slot_expr(high, abi, e, &mut m);
                }
            }
            Region::Switch { val, .. } => collect_slot_expr(high, abi, val, &mut m),
            Region::Return { val: Some(e) } | Region::JumpInd { target: e } => {
                collect_slot_expr(high, abi, e, &mut m)
            }
            Region::Leaf(bid) => {
                if let Some(b) = high.block(bid) {
                    for s in &b.stmts {
                        collect_slots_stmt(high, abi, s, &mut m);
                    }
                }
            }
            Region::Seq(_)
            | Region::Opaque { .. }
            | Region::Break
            | Region::Continue
            | Region::Goto(_)
            | Region::Return { val: None } => {}
        }
    }
    m
}

fn collect_slots_stmt(high: &HighFunc, abi: &Abi, s: &Stmt, m: &mut BTreeMap<i64, u16>) {
    match s {
        Stmt::Assign { dst, src, .. } => {
            if is_sp_fp_id(high, *dst, abi) || expr_is_sp_fp(high, *src, abi) {
                return;
            }
            collect_slot_expr(high, abi, *src, m);
        }
        Stmt::Store { addr, val, size, class, .. } => {
            if expr_is_sp_fp(high, *val, abi) {
                return;
            }
            collect_slot_expr(high, abi, *addr, m);
            collect_slot_expr(high, abi, *val, m);
            if let Some(o) = frame_slot(high, *addr, *class, abi) {
                m.entry(o).and_modify(|s| *s = (*s).max(*size)).or_insert(*size);
            }
        }
        Stmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(e) = target {
                collect_slot_expr(high, abi, *e, m);
            }
            for &a in args {
                collect_slot_expr(high, abi, a, m);
            }
        }
        Stmt::Branch { cond: Some(c), .. } => collect_slot_expr(high, abi, *c, m),
        Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => {
            collect_slot_expr(high, abi, *v, m)
        }
        Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
    }
}

/// Слоты кадра в дереве `id`: стеком, не рекурсией, и каждый узел — один
/// раз (после деобфускации дерево может делить поддеревья).
fn collect_slot_expr(high: &HighFunc, abi: &Abi, id: ExprId, slots: &mut BTreeMap<i64, u16>) {
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match *high.expr(e) {
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
            ExprKind::Op { ref args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, size, class } => {
                stack.push(addr);
                if let Some(o) = frame_slot(high, addr, class, abi) {
                    slots.entry(o).and_modify(|s| *s = (*s).max(size)).or_insert(size);
                }
            }
        }
    }
}

fn expr_size(high: &HighFunc, id: ExprId) -> u16 {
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

fn param_index_at(offset: i64, abi: &Abi, sig: &Signature) -> Option<usize> {
    use crate::signature::ParamLoc;
    if let Some(p) = sig.params.iter().find(|p| p.loc == ParamLoc::Stack { offset }) {
        return Some(p.index);
    }
    // Win64 home slots retain their register parameter positions.
    let i = (abi.bits == 64 && (8..40).contains(&offset))
        .then(|| abi.stack_arg_index(sig.convention, offset))
        .flatten()?;
    sig.params.iter().find(|p| p.index == i && matches!(p.loc, ParamLoc::Reg(_))).map(|p| p.index)
}

/// Выведено ли значение из SP/FP копиями, расширениями и `±`. Стеком и с
/// множеством обойдённых: `any` по детям рекурсией экспоненциален на DAG.
pub(crate) fn expr_is_sp_fp(high: &HighFunc, id: ExprId, abi: &Abi) -> bool {
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(v) => {
                if is_sp_fp_id(high, *v, abi) {
                    return true;
                }
            }
            ExprKind::Op {
                code:
                    OpCode::Copy
                    | OpCode::IntZExt
                    | OpCode::IntSExt
                    | OpCode::SubPiece
                    | OpCode::Piece
                    | OpCode::IntAdd
                    | OpCode::IntSub,
                args,
                ..
            } => stack.extend(args.iter().copied()),
            _ => {}
        }
    }
    false
}

fn signed_const(value: u64, size: u16) -> String {
    let s = match size {
        1 => value as i8 as i64,
        2 => value as i16 as i64,
        4 => value as i32 as i64,
        _ => value as i64,
    };
    if s < 0 { format!("({s})") } else { s.to_string() }
}

fn c_type(hint: TypeHint, abi: &Abi) -> String {
    match hint {
        TypeHint::Pointer { .. } => "void *".to_owned(),
        TypeHint::Signed { size } => tname(abi, true, size).to_owned(),
        TypeHint::Unsigned { size } | TypeHint::Unknown { size } => {
            tname(abi, false, size).to_owned()
        }
    }
}

fn tname(abi: &Abi, signed: bool, size: u16) -> &'static str {
    int_name(signed, if abi.bits == 32 { size.min(abi.ptr) } else { size })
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

struct Printer<'a> {
    text: String,
    spans: Vec<Span>,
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
    environment: HashMap<VarId, &'static str>,
    type_tags: HashMap<TypeId, String>,
    type_fields: HashMap<TypeId, Vec<String>>,
    invalid_types: HashSet<TypeId>,
    types: Option<&'a TypeStore>,
    names: Option<&'a dyn crate::NameLookup>,
    /// Ячейка IAT → имя импорта ([`emit_c_named`]); `None` — не печатать.
    imports: Option<&'a BTreeMap<u64, String>>,
    /// Не-φ переменная с ровно одним `Assign` → его источник (только при
    /// `imports`).
    single_defs: HashMap<VarId, ExprId>,
    param_ty: HashMap<usize, TypeId>,
    param_alias: crate::infer::ParamAliases,
    /// Вложенность текущего [`emit_expr`] и число узлов выражения верхнего
    /// уровня — пределы [`MAX_PRINT_DEPTH`] / [`MAX_PRINT_NODES`].
    expr_depth: u32,
    expr_nodes: u32,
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

impl<'a> Printer<'a> {
    /// Выражение за пределом печати: компилируемая заглушка и одна
    /// диагностика на функцию — текст неполон, `done` снимается.
    fn elide_expr(&mut self) {
        self.write("0 /* выражение за пределом печати */");
        if !self.elided_noted {
            self.elided_noted = true;
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: self.func_addr,
                message: format!(
                    "печать C: выражение глубже {MAX_PRINT_DEPTH} или больше {MAX_PRINT_NODES} \
                     узлов заменено заглушкой"
                ),
            });
        }
    }

    fn new(
        abi: Abi,
        types: Option<&'a TypeStore>,
        names: Option<&'a dyn crate::NameLookup>,
    ) -> Self {
        Printer {
            text: String::new(),
            spans: Vec::new(),
            line: 1,
            col: 1,
            abi,
            cur_leaf: None,
            returns: rustc_hash::FxHashMap::default(),
            ret_blocks: rustc_hash::FxHashMap::default(),
            void_returns: rustc_hash::FxHashSet::default(),
            ret_ty: None,
            tail_jumps: HashSet::new(),
            elided_noted: false,
            last_src: HashMap::new(),
            emitted_labels: HashSet::new(),
            used_vars: HashSet::new(),
            environment: HashMap::new(),
            type_tags: HashMap::new(),
            type_fields: HashMap::new(),
            invalid_types: HashSet::new(),
            types,
            names,
            imports: None,
            single_defs: HashMap::new(),
            param_ty: HashMap::new(),
            param_alias: crate::infer::ParamAliases::default(),
            expr_depth: 0,
            expr_nodes: 0,
            diagnostics: Vec::new(),
            func_addr: 0,
            labels_of: None,
            cap: MAX_C_BYTES,
            truncated: false,
        }
    }

    fn func_name(&self, addr: u64) -> String {
        self.names.and_then(|m| m.function_name(addr)).unwrap_or_else(|| format!("sub_{addr:X}"))
    }

    /// Имя импорта, если цель косвенного вызова — чтение указательной
    /// ширины по константному адресу ячейки IAT: прямо (`call [slot]`,
    /// свёрнутое в выражение) или через переменную с единственным
    /// определением (`v = *(slot); call v`). Иначе `None`.
    fn import_name(&self, high: &HighFunc, target: ExprId) -> Option<&'a str> {
        let imports = self.imports?;
        let ptr = self.abi.ptr;
        let mut e = target;
        if let ExprKind::Var(v) = high.expr(e) {
            e = *self.single_defs.get(v)?;
        }
        let ExprKind::Load { addr, size, .. } = high.expr(e) else { return None };
        if *size != ptr {
            return None;
        }
        let ExprKind::Const { value, .. } = high.expr(*addr) else { return None };
        imports.get(value).map(String::as_str)
    }

    fn write(&mut self, s: &str) {
        if self.truncated {
            return;
        }
        if self.text.len().saturating_add(s.len()) > self.cap {
            self.truncated = true;
            return;
        }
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
        if self.truncated {
            return;
        }
        self.spans.push(Span { line, col_start, col_end: self.col, addrs, expr });
    }

    fn finish(mut self) -> Decompiled {
        if self.truncated {
            // Отметка обрыва — сверх предела: текст должен сказать, что он
            // неполон, а не кончиться на полуслове.
            let cap = self.cap;
            self.truncated = false;
            self.cap = usize::MAX;
            if !self.text.ends_with('\n') {
                self.write("\n");
            }
            self.write(&format!(
                "    /* печать C прервана: текст больше {cap} байт (предел печати) */\n}}\n"
            ));
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: self.func_addr,
                message: format!("печать C: текст больше {cap} байт — оборван"),
            });
        }
        Decompiled { text: self.text, spans: self.spans, diagnostics: self.diagnostics }
    }
}
