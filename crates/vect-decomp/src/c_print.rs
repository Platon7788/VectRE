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
    AliasClass, CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, Var, VarId,
    VarOrigin,
};
use crate::out_of_ssa;
use crate::signature::{Signature, ValueKind};
use crate::structure::{Region, RegionId, Structured, SwitchArm};

mod abi_tail;
mod callees;
mod control;
mod convention;
mod ctype;
mod data_names;
mod emit;
use ctype::{CTy, Shape, UNKNOWN};
use emit::*;
mod dead;
mod defined;
mod dispatch;
mod environment;
mod exception;
pub use exception::{
    CArg, CBookkeeping, CBookkeepingAccess, CCallThis, CCatch, CEhProven, CExceptionNotes,
    CProvenCatch, CResume, CTarget, CThis, CTryBlock, CUnwindAction, CUnwindStep,
};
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
mod loops;
mod memory;
mod observations;
use observations::{AtLine, from_hint, hint_width};
pub use observations::{DeclPlace, DeclType, TypeObservation};
mod param_copies;
mod param_proof;
mod printer;
mod return_bits;
mod saves;
mod semantic;
use liveness::{mark_expr_print_vars, mark_stmt_print_vars, reachable_print_vars};
mod switch;
mod traps;
mod type_layout;
mod types;
mod unused;
mod wide_return;
mod zero16;
pub use abi_tail::Pe32DoubleThunk;
use switch::emit_switch;
pub use types::types_for_func;
use types::{
    Access, bind_params, declared_param, emit_struct_defs, emit_struct_param, struct_ptr_ty,
    try_emit_typed_mem,
};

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

/// Native PE32 evidence for forwarding stack doubles without C value copies.
#[derive(Default)]
pub struct CAbiEvidence<'a> {
    pub thunk: Option<Pe32DoubleThunk<'a>>,
    /// Call-site address to typed named target and its number of doubles.
    pub raw_double_calls: BTreeMap<u64, (Symbol, usize)>,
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
/// печатается именем, `CreateFileW(…)`, а не `((void (*)(uint64_t))v8)(…)`.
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
    emit_c_impl(high, st, sig, addr, bits, types, names, imports, None, None, None, max_bytes, None)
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
    emit_c_with_exception_notes(high, st, sig, addr, bits, types, names, imports, data, None)
}

/// Like [emit_c_full] with observed exception notes inside the same byte
/// limit and line/column accounting as the C text.
#[allow(clippy::too_many_arguments)]
pub fn emit_c_with_exception_notes(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
    data: Option<&crate::DataNames>,
    notes: Option<&CExceptionNotes>,
) -> Decompiled {
    emit_c_impl(
        high,
        st,
        sig,
        addr,
        bits,
        types,
        names,
        imports,
        data,
        notes,
        None,
        MAX_C_BYTES,
        None,
    )
}

/// Print C with optional exact native transfer evidence. The PE32 thunk is
/// independent of a floating C value call: it does not load the arguments or
/// return value, and cannot change x87 state en route to the imported target.
#[allow(clippy::too_many_arguments)]
pub fn emit_c_with_machine_abi(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
    data: Option<&crate::DataNames>,
    notes: Option<&CExceptionNotes>,
    evidence: &CAbiEvidence<'_>,
) -> Decompiled {
    emit_c_machine(high, st, sig, addr, bits, types, names, imports, data, notes, evidence, None)
}

/// Print exactly as [`emit_c_with_machine_abi`] and observe the type decisions
/// at retained declarations. The side channel never becomes part of C output
/// or the persistent representation of [`Decompiled`]. The caller must
/// isolate the input from PDB evidence before using this as an accuracy test.
#[allow(clippy::too_many_arguments)]
pub fn emit_c_with_type_observations(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
    data: Option<&crate::DataNames>,
    notes: Option<&CExceptionNotes>,
    evidence: &CAbiEvidence<'_>,
) -> (Decompiled, Vec<TypeObservation>) {
    let mut observed = Vec::new();
    let c = emit_c_machine(
        high,
        st,
        sig,
        addr,
        bits,
        types,
        names,
        imports,
        data,
        notes,
        evidence,
        Some(&mut observed),
    );
    (c, observed)
}

#[allow(clippy::too_many_arguments)]
fn emit_c_machine(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    bits: u32,
    types: Option<&TypeStore>,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
    data: Option<&crate::DataNames>,
    notes: Option<&CExceptionNotes>,
    evidence: &CAbiEvidence<'_>,
    observed: Option<&mut Vec<TypeObservation>>,
) -> Decompiled {
    if let Some(thunk) = evidence.thunk
        && bits == 32
        && notes.is_none()
        && let Some(c) = abi_tail::emit(high, st, sig, addr, names, imports, thunk)
    {
        // The narrow writer already checked every physical stack formal
        // against the prototype it actually printed, before returning `c`.
        if let Some(sink) = observed {
            sink.extend(sig.params.iter().map(|param| TypeObservation {
                place: param.into(),
                ty: DeclType::Float { bytes: 8 },
            }));
        }
        return c;
    }
    let mut c = emit_c_impl(
        high,
        st,
        sig,
        addr,
        bits,
        types,
        names,
        imports,
        data,
        notes,
        Some(&evidence.raw_double_calls),
        MAX_C_BYTES,
        observed,
    );
    if evidence.thunk.is_some() {
        c.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr,
            message: "C emission: the PE32 double import jump is not proved bit-transparent".into(),
        });
    }
    c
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
    exception_notes: Option<&CExceptionNotes>,
    raw_double_calls: Option<&BTreeMap<u64, (Symbol, usize)>>,
    max_bytes: usize,
    observed: Option<&mut Vec<TypeObservation>>,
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
    let shown = exception_notes.and_then(|n| exception::projection::project(&mut lowered, st, n));
    let high = &lowered.high;
    let mut p = Printer::new(abi, types, names);
    p.cap = max_bytes;
    p.func_addr = addr;
    p.raw_double_calls = raw_double_calls;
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
    if let Some(notes) = exception_notes {
        exception::emit(&mut p, notes, addr, shown);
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
            named_upper: param_proof::named_args_upper_end(t, proto, p.abi.ptr),
        },
    );
    p.frame = FrameUse::find(high, st, &p.abi, &returns, &lowered.prologue, sig, declared);
    p.frame.bind_params(high, &p.abi, sig, &lowered.prologue);
    p.frame.dead = dead::find(high, st, &p.abi, &p.frame, &lowered.prologue, &returns);
    memory::snapshots(&mut lowered.high, &p.frame.memory);
    frame_slots::localize_unproven_param_loads(
        &mut lowered.high,
        &p.frame,
        &p.abi,
        sig,
        &lowered.prologue,
    );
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
    fp::types::find(&mut p, high, st, sig, &lowered.prologue);
    semantic::declare(&mut p, high, st, sig);
    memory::declare_helpers(&mut p, sig);
    fp::declare(&mut p, high, sig);
    callees::declare(&mut p, high, st, sig);
    // Forward prototypes are already printed; start at the actual definition.
    if observed.is_some() {
        p.observations = Some(Vec::new());
    }
    let (body, body_line) = (p.text.len(), p.line);
    emit_header(&mut p, high, sig, addr);
    let locals = p.text.len();
    emit_locals(&mut p, high);
    let mut locals = locals..p.text.len();
    emit_frame_slots(&mut p, high, sig);
    memory::initializers(&mut p, sig);
    for s in &lowered.prologue {
        if let Stmt::Assign { dst, src, addr } = s {
            emit_assign(&mut p, high, *dst, *src, *addr, 1);
        }
    }
    emit_region(&mut p, high, st, root, 1);
    control::drop_last_return(&mut p);
    fp::close_function(&mut p, body, body_line, &mut locals);
    defined::check(&mut p, high);
    defined::check_parameter_writes(&mut p);
    unused::remove(&mut p, body, locals);
    if !p.truncated
        && let Some(sink) = observed
        && let Some(tape) = p.observations.take()
    {
        sink.extend(tape.into_iter().map(|row| row.value));
    }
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

struct Printer<'a> {
    text: String,
    spans: Vec<Span>,
    symbols: Vec<SymbolSpan>,
    observations: Option<Vec<AtLine>>,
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
    /// What the function itself returns, and the functions the text calls as
    /// it names and declares them ([`callees`]).
    own_returns: callees::Returns,
    own_convention: convention::Convention,
    callees: vect_ir::ImageHashMap<Symbol, (String, callees::Callee)>,
    raw_double_calls: Option<&'a BTreeMap<u64, (Symbol, usize)>>,
    raw_bridges: vect_ir::ImageHashMap<Symbol, String>,
    /// C library functions declared for the text's helpers.
    libc: BTreeSet<&'static str>,
    /// Цели `JumpInd`, которые уходят из функции ([`tail_jumps`]).
    tail_jumps: HashSet<ExprId>,
    /// Заглушка выражения уже названа диагностикой.
    elided_noted: bool,
    /// The assignment printed last: its variable, where it starts and ends.
    last_assign: Option<(VarId, ctype::Mark, usize)>,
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
    /// C names that are `float` or `double`, with the width ([`fp::types`]),
    /// and those whose bits something sees.
    floats: HashMap<String, u16>,
    seen_bits: HashSet<String>,
    /// Support used by the SSE square-root expressions actually printed.
    sse_sqrt: fp::SqrtSupport,
    /// Reads and writes of each block, once a `switch` asks for them.
    uses: Option<dispatch::Uses>,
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
    /// The next [`emit_top`] is a whole call argument: a value handed over
    /// as is, so a struct-pointer parameter needs no integer cast there
    /// (`expr::emit_var`).
    call_arg: bool,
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
