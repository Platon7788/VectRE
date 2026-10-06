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
    p.write("#include <stdint.h>\n");
    if bits == 32 {
        p.write(
            "static uint32_t __vect_umulh(uint32_t a, uint32_t b) {\n    \
             uint32_t al = a & 0xffffu, ah = a >> 16, bl = b & 0xffffu, bh = b >> 16;\n    \
             uint32_t p0 = al * bl, p1 = al * bh, p2 = ah * bl, p3 = ah * bh;\n    \
             uint32_t c = (p0 >> 16) + (p1 & 0xffffu) + (p2 & 0xffffu);\n    \
             return p3 + (p1 >> 16) + (p2 >> 16) + (c >> 16);\n}\n",
        );
    }
    let Some(root) = st.root else {
        p.write("/* empty */\n");
        return p.finish();
    };
    for opaque in collect_opaques(high, st, root) {
        p.write(&format!("void {}(void);\n", opaque_name(opaque)));
    }
    if let Some(store) = types {
        // Типы параметров — по High до выхода из SSA: слияние может
        // переименовать псевдоним параметра, а подбор структуры тот же, что
        // у [`types_for_func`].
        p.param_alias = crate::infer::param_aliases(orig);
        p.param_ty = bind_params(orig, store, &p.param_alias);
        emit_struct_defs(&mut p);
    }
    p.used_vars = reachable_print_vars(high, st, &p.abi);
    for s in &lowered.prologue {
        mark_stmt_print_vars(high, s, &p.abi, &mut p.used_vars);
    }
    for v in lowered.returns.values() {
        p.used_vars.insert(*v);
    }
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

/// Срез арены: структуры параметров этой функции и их поля, не весь TPI.
/// Циклы (`node.next` → тот же id) сохраняются: placeholder intern, затем set.
pub fn types_for_func(high: &HighFunc, store: &TypeStore) -> TypeStore {
    let aliases = crate::infer::param_aliases(high);
    let bound = bind_params(high, store, &aliases);
    let roots: Vec<TypeId> = bound.values().copied().collect();
    let ids = used_structs(store, &roots);
    slice_store(store, &ids)
}

fn slice_store(store: &TypeStore, roots: &[TypeId]) -> TypeStore {
    let mut needed = Vec::new();
    let mut stack = roots.to_vec();
    let mut seen = HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        needed.push(id);
        match store.get(id) {
            Type::Struct { fields, .. } => stack.extend(fields.iter().map(|f| f.ty)),
            Type::Ptr { pointee, .. } | Type::Array { elem: pointee, .. } => stack.push(*pointee),
            _ => {}
        }
    }
    let mut out = TypeStore::new();
    let mut map = HashMap::new();
    for &id in &needed {
        map.insert(id, out.intern(Type::Unknown { size: 0 }));
    }
    for &id in &needed {
        out.set(map[&id], remap_into(store.get(id), &map));
    }
    out
}

fn remap_into(ty: &Type, map: &HashMap<TypeId, TypeId>) -> Type {
    let resolve = |id: TypeId| map.get(&id).copied().expect("TypeId interned in order");
    match ty {
        Type::Int { signed, size } => Type::Int { signed: *signed, size: *size },
        Type::Float { size } => Type::Float { size: *size },
        Type::Void => Type::Void,
        Type::Unknown { size } => Type::Unknown { size: *size },
        Type::Ptr { pointee, size } => Type::Ptr { pointee: resolve(*pointee), size: *size },
        Type::Array { elem, count } => Type::Array { elem: resolve(*elem), count: *count },
        Type::Struct { name, size, fields } => Type::Struct {
            name: name.clone(),
            size: *size,
            fields: fields
                .iter()
                .map(|f| Field { name: f.name.clone(), offset: f.offset, ty: resolve(f.ty) })
                .collect(),
        },
    }
}

fn bind_params(
    high: &HighFunc,
    store: &TypeStore,
    aliases: &crate::infer::ParamAliases,
) -> HashMap<usize, TypeId> {
    let accesses = collect_param_accesses(high, aliases);
    let mut cands: BTreeMap<usize, Vec<TypeId>> = BTreeMap::new();
    for (idx, acc) in &accesses {
        if acc.is_empty() {
            continue;
        }
        let cs = struct_candidates(store, *idx, acc);
        if !cs.is_empty() {
            cands.insert(*idx, cs);
        }
    }
    let mut freq: HashMap<TypeId, usize> = HashMap::new();
    for ids in cands.values() {
        for &id in ids {
            *freq.entry(id).or_insert(0) += 1;
        }
    }
    let mut out = HashMap::new();
    for (idx, ids) in cands {
        if let Some(id) = pick_struct(store, &ids, &freq) {
            out.insert(idx, id);
        }
    }
    out
}

fn collect_param_accesses(
    high: &HighFunc,
    aliases: &crate::infer::ParamAliases,
) -> BTreeMap<usize, BTreeMap<u32, u16>> {
    let mut fields: BTreeMap<usize, BTreeMap<u32, u16>> = BTreeMap::new();
    let mut add = |addr: ExprId, size: u16| {
        let Some((idx, offset)) = param_base(high, addr, aliases) else {
            return;
        };
        fields
            .entry(idx)
            .or_default()
            .entry(offset)
            .and_modify(|old| *old = (*old).max(size))
            .or_insert(size);
    };
    for e in &high.exprs {
        if let ExprKind::Load { addr, size, class } = e
            && *size > 0
            && !matches!(class, AliasClass::Frame { .. })
        {
            add(*addr, *size);
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Store { addr, size, class, .. } = s
                && *size > 0
                && !matches!(class, AliasClass::Frame { .. })
            {
                add(*addr, *size);
            }
        }
    }
    fields
}

fn param_base(
    high: &HighFunc,
    addr: ExprId,
    aliases: &crate::infer::ParamAliases,
) -> Option<(usize, u32)> {
    crate::infer::peel_param(high, addr, aliases)
}

fn struct_candidates(store: &TypeStore, idx: usize, acc: &BTreeMap<u32, u16>) -> Vec<TypeId> {
    let t_name = format!("T_{idx}");
    let mut out = Vec::new();
    for (id, ty) in store.iter() {
        let Type::Struct { name, fields, .. } = ty else { continue };
        if name.as_str() != t_name && (is_inferred_name(name) || !is_user_struct_name(name)) {
            continue;
        }
        if fields_cover(store, fields, acc) {
            out.push(id);
        }
    }
    out
}

fn fields_cover(store: &TypeStore, fields: &[Field], acc: &BTreeMap<u32, u16>) -> bool {
    acc.iter().all(|(&off, &sz)| {
        fields.iter().any(|f| f.offset == off && type_size_of(store, f.ty) == Some(sz))
    })
}

fn is_inferred_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("T_") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn is_user_struct_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !is_inferred_name(name)
}

fn pick_struct(store: &TypeStore, ids: &[TypeId], freq: &HashMap<TypeId, usize>) -> Option<TypeId> {
    ids.iter().copied().min_by_key(|&id| {
        let inferred = match store.get(id) {
            Type::Struct { name, .. } if is_inferred_name(name) => 1u8,
            _ => 0u8,
        };
        let nfields = match store.get(id) {
            Type::Struct { fields, .. } => fields.len(),
            _ => usize::MAX,
        };
        let rare = usize::MAX - freq.get(&id).copied().unwrap_or(0);
        (inferred, rare, nfields, id.0)
    })
}

fn type_size_of(store: &TypeStore, id: TypeId) -> Option<u16> {
    match store.get(id) {
        Type::Int { size, .. }
        | Type::Float { size }
        | Type::Ptr { size, .. }
        | Type::Unknown { size } => Some(*size),
        Type::Void => Some(0),
        Type::Struct { size, .. } => u16::try_from(*size).ok(),
        Type::Array { elem, count } => {
            let es = type_size_of(store, *elem)?;
            let n = (*count)?;
            u16::try_from(u32::from(es).saturating_mul(n)).ok()
        }
    }
}

fn used_structs(store: &TypeStore, roots: &[TypeId]) -> Vec<TypeId> {
    let mut out = Vec::new();
    let mut stack: Vec<TypeId> = roots.to_vec();
    let mut seen = HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match store.get(id) {
            Type::Struct { fields, .. } => {
                out.push(id);
                for f in fields {
                    stack.push(f.ty);
                }
            }
            Type::Ptr { pointee, .. } | Type::Array { elem: pointee, .. } => stack.push(*pointee),
            _ => {}
        }
    }
    out.sort_by_key(|id| id.0);
    out
}

fn emit_struct_defs(p: &mut Printer) {
    let Some(store) = p.types else {
        return;
    };
    let roots: Vec<TypeId> = p.param_ty.values().copied().collect();
    let ids = used_structs(store, &roots);
    for id in ids {
        emit_one_struct(p, id);
    }
}

fn emit_one_struct(p: &mut Printer, id: TypeId) {
    let Some(store) = p.types else {
        return;
    };
    let Type::Struct { name, size, fields } = store.get(id) else {
        return;
    };
    let name = name.clone();
    let size = *size;
    let mut fields = fields.clone();
    fields.sort_by_key(|f| f.offset);
    p.write("struct ");
    p.write(&name);
    p.write(" {\n");
    let mut off = 0u32;
    for f in &fields {
        if f.offset > off {
            emit_pad(p, off, f.offset - off);
        }
        p.write("    ");
        emit_field_decl(p, f);
        p.write(";\n");
        let sz = p.types.and_then(|s| type_size_of(s, f.ty)).unwrap_or(0);
        off = off.max(f.offset.saturating_add(u32::from(sz)));
    }
    if off < size {
        emit_pad(p, off, size - off);
    }
    p.write("};\n");
}

fn emit_pad(p: &mut Printer, offset: u32, gap: u32) {
    p.write("    uint8_t _pad");
    p.write(&offset.to_string());
    p.write("[");
    p.write(&gap.to_string());
    p.write("];\n");
}

fn emit_field_decl(p: &mut Printer, f: &Field) {
    let Some(store) = p.types else {
        p.write("uint32_t ");
        p.write(&f.name);
        return;
    };
    match store.get(f.ty) {
        Type::Array { elem, count } => {
            let elem = *elem;
            let count = *count;
            let ty = c_type_id(p, elem);
            p.write(&ty);
            p.write(" ");
            p.write(&f.name);
            p.write("[");
            if let Some(n) = count {
                p.write(&n.to_string());
            }
            p.write("]");
        }
        _ => {
            let ty = c_type_id(p, f.ty);
            p.write(&ty);
            p.write(" ");
            p.write(&f.name);
        }
    }
}

fn c_type_id(p: &Printer, id: TypeId) -> String {
    let Some(store) = p.types else {
        return "uint32_t".to_owned();
    };
    match store.get(id) {
        Type::Int { signed, size } => int_name(*signed, *size).to_owned(),
        Type::Float { size } if *size == 4 => "float".to_owned(),
        Type::Float { .. } => "double".to_owned(),
        Type::Ptr { pointee, .. } => format!("{} *", c_type_id(p, *pointee)),
        Type::Struct { name, .. } => format!("struct {name}"),
        Type::Void => "void".to_owned(),
        Type::Unknown { size } => int_name(false, if *size == 0 { 8 } else { *size }).to_owned(),
        Type::Array { elem, count } => match count {
            Some(n) => format!("{}[{n}]", c_type_id(p, *elem)),
            None => format!("{}[]", c_type_id(p, *elem)),
        },
    }
}

fn struct_ptr_ty(p: &Printer, sid: TypeId) -> String {
    match p.types.map(|s| s.get(sid)) {
        Some(Type::Struct { name, .. }) => format!("struct {name} *"),
        _ => "void *".to_owned(),
    }
}

fn try_emit_typed_mem(p: &mut Printer, high: &HighFunc, addr: ExprId, size: u16) -> bool {
    let Some((index, offset)) = crate::infer::peel_param(high, addr, &p.param_alias) else {
        return false;
    };
    let Some(&sid) = p.param_ty.get(&index) else {
        return false;
    };
    let Some(store) = p.types else {
        return false;
    };
    let base = format!("a{index}");
    if let Type::Struct { fields, .. } = store.get(sid)
        && let Some(f) = fields.iter().find(|f| f.offset == offset)
        && type_size_of(store, f.ty) == Some(size)
    {
        let fname = f.name.clone();
        p.write(&base);
        p.write("->");
        p.write(&fname);
        return true;
    }
    p.write("*(");
    p.write(tname(&p.abi, false, size));
    p.write(" *)((uint8_t *)");
    p.write(&base);
    if offset == 0 {
        p.write(")");
    } else {
        p.write(" + ");
        p.write(&offset.to_string());
        p.write(")");
    }
    true
}

fn emit_header(p: &mut Printer, high: &HighFunc, sig: &Signature, addr: u64) {
    let ret_ty = match sig.ret {
        Some(r) => c_type(TypeHint::Unknown { size: r.size }, &p.abi),
        None => "void".to_owned(),
    };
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
        if let Some(i) = param_index_at(offset, p.abi.ptr)
            && sig.params.iter().any(|par| par.index == i)
        {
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
        Region::Switch { val, ref cases, default, dispatch } => {
            if let Some(d) = dispatch {
                emit_dispatch_copies(p, high, d, indent);
            }
            emit_switch(p, high, st, val, cases, default, indent);
        }
        Region::Break => emit_simple(p, indent, "break;", None),
        Region::Continue => emit_simple(p, indent, "continue;", None),
        Region::Return { val } => {
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            p.write("return");
            // Значение возврата — переменная блока из выхода из SSA: блок —
            // лист перед `Return` в `Seq`, иначе последний напечатанный лист.
            // Без неё (сигнатура без возврата, дерево собрано руками) — как
            // раньше, выражение региона.
            let block = p.ret_blocks.get(&id).copied().or(p.cur_leaf);
            if let Some(v) = block.and_then(|b| p.returns.get(&b)).copied() {
                p.write(" ");
                p.write(&var_c_name(&high.vars[v.index()]));
            } else if block.is_some_and(|b| p.void_returns.contains(&b)) {
                // Регистр возврата не пишется ни на одном пути: значения нет.
            } else if let Some(e) = val {
                p.write(" ");
                emit_expr(p, high, e);
            }
            p.write(";");
            p.push_span(line, col_start, Vec::new(), val);
            p.write("\n");
        }
        Region::JumpInd { target } => {
            // Косвенный переход без собранного `switch` — не `return` своего
            // значения (RV-G). Блок без преемников уходит из функции:
            // хвостовой вызов цели, её результат — наш (`jmp [__imp_X]`).
            // Внутри функции (цели — преемники, таблица не собрана) —
            // вычисляемый `goto` (GNU C), цель — адрес, как у машины.
            p.indent(indent);
            let line = p.line;
            let col_start = p.col;
            if p.tail_jumps.contains(&target) {
                let ret_ty = p.ret_ty.clone();
                if ret_ty.is_some() {
                    p.write("return ");
                }
                match p.import_name(high, target) {
                    Some(name) => p.write(name),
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
                p.write("goto *(");
                emit_expr(p, high, target);
                p.write(");");
            }
            p.push_span(line, col_start, Vec::new(), Some(target));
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
    // Группы рук по телу в порядке печати: `(первая рука, конец, default?)`.
    let mut groups: Vec<(usize, usize, bool, RegionId)> = Vec::new();
    let mut emitted_default = false;
    let mut i = 0;
    while i < cases.len() {
        let body = cases[i].1;
        let mut j = i + 1;
        while j < cases.len() && cases[j].1 == body {
            j += 1;
        }
        let is_default = default == Some(body);
        emitted_default |= is_default;
        groups.push((i, j, is_default, body));
        i = j;
    }
    if let Some(d) = default
        && !emitted_default
    {
        groups.push((cases.len(), cases.len(), true, d));
    }
    // Рука дерева не проваливается в следующую: исполняется одна рука, а
    // проваливание построитель вписывает в неё самой (тело руки — её
    // операторы и тела следующих). В C руки идут подряд, поэтому рука, чей
    // регион кончается регионом следующей печатаемой руки, печатается без
    // этого хвоста (C провалится в него сам), а рука, которая может
    // закончиться обычным путём, — с `break;`. Прежде `break` ставил только
    // построитель и не везде: C проваливался туда, куда дерево не шло (lua
    // `pmain`: `case 101` падал в `case 108: goto L_56;`, RV-H H2).
    for (g, &(i, j, is_default, body)) in groups.iter().enumerate() {
        for arm in cases[i..j].iter().map(|(a, _)| a) {
            emit_arm_labels(p, arm, indent + 1);
        }
        if is_default {
            p.indent(indent + 1);
            p.write("default:\n");
        }
        let next = groups.get(g + 1).map(|x| x.3);
        let own = seq_items(st, body);
        // Хвост руки — сама следующая рука или её элементы подряд.
        let keep = next.and_then(|n| {
            if own.len() > 1 && own.last() == Some(&n) {
                return Some(own.len() - 1);
            }
            let tail = seq_items(st, n);
            (own.len() > tail.len() && own.ends_with(&tail)).then(|| own.len() - tail.len())
        });
        if let Some(k) = keep {
            for &x in &own[..k] {
                emit_region(p, high, st, x, indent + 2);
            }
            continue;
        }
        emit_region(p, high, st, body, indent + 2);
        if next.is_some() && !region_ends_flow(st, body) {
            emit_simple(p, indent + 2, "break;", None);
        }
    }
    p.indent(indent);
    p.write("}\n");
}

/// Элементы региона как последовательности: `Seq` — его дети, иначе сам.
fn seq_items(st: &Structured, id: RegionId) -> Vec<RegionId> {
    match st.region(id) {
        Region::Seq(xs) => xs.clone(),
        _ => vec![id],
    }
}

/// Регион не кончается обычным путём: его последний элемент — `return`,
/// косвенный переход, `break`, `continue` или `goto`.
fn region_ends_flow(st: &Structured, mut id: RegionId) -> bool {
    loop {
        match st.region(id) {
            Region::Seq(xs) => match xs.last() {
                Some(&x) => id = x,
                None => return false,
            },
            r => {
                return matches!(
                    r,
                    Region::Return { .. }
                        | Region::JumpInd { .. }
                        | Region::Break
                        | Region::Continue
                        | Region::Goto(_)
                );
            }
        }
    }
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
                if !try_emit_typed_mem(p, high, *addr, *size) {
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
            if !try_emit_typed_mem(p, high, *addr, *size) {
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

/// Переменные, которые печать ещё назовёт: дерево регионов (не опустошённые
/// блоки вне него — мусор диспетчера).
fn reachable_print_vars(high: &HighFunc, st: &Structured, abi: &Abi) -> HashSet<VarId> {
    let mut used = HashSet::new();
    let Some(root) = st.root else {
        return used;
    };
    for id in regions_preorder(st, root) {
        match *st.region(id) {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                mark_expr_print_vars(high, cond, abi, &mut used);
            }
            Region::For { init, cond, step, .. } => {
                if let Some(e) = init {
                    mark_expr_print_vars(high, e, abi, &mut used);
                }
                mark_expr_print_vars(high, cond, abi, &mut used);
                if let Some(e) = step {
                    mark_expr_print_vars(high, e, abi, &mut used);
                }
            }
            Region::Switch { val, dispatch, .. } => {
                mark_expr_print_vars(high, val, abi, &mut used);
                // Присваивания блока таблицы, которые печать может вывести
                // перед `switch` ([`emit_dispatch_copies`]).
                if let Some(b) = dispatch.and_then(|d| high.block(d)) {
                    for s in b.stmts.iter().filter(|s| matches!(s, Stmt::Assign { .. })) {
                        mark_stmt_print_vars(high, s, abi, &mut used);
                    }
                }
            }
            Region::Return { val: Some(e) } | Region::JumpInd { target: e } => {
                mark_expr_print_vars(high, e, abi, &mut used)
            }
            Region::Leaf(bid) => {
                if let Some(b) = high.block(bid) {
                    for s in &b.stmts {
                        mark_stmt_print_vars(high, s, abi, &mut used);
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
    used
}

fn mark_stmt_print_vars(high: &HighFunc, s: &Stmt, abi: &Abi, used: &mut HashSet<VarId>) {
    match s {
        Stmt::Assign { dst, src, .. } => {
            // Assign на SP/FP (или из них) печать пропускает целиком — ни dst,
            // ни переменные источника (`v4 = rsp - 24`) не объявляем, если
            // имя больше нигде не живёт. SP/FP в деревьях — mark_expr.
            if !(is_sp_fp_id(high, *dst, abi) || expr_is_sp_fp(high, *src, abi)) {
                used.insert(*dst);
                mark_expr_print_vars(high, *src, abi, used);
            }
        }
        Stmt::Store { addr, val, class, .. } => {
            // Запись значения из SP/FP печать тоже пропускает.
            if expr_is_sp_fp(high, *val, abi) {
                return;
            }
            if frame_slot(high, *addr, *class, abi).is_none() {
                mark_expr_print_vars(high, *addr, abi, used);
            }
            mark_expr_print_vars(high, *val, abi, used);
        }
        Stmt::Call { target, args, ret, .. } => {
            if let CallTarget::Indirect(e) = target {
                mark_expr_print_vars(high, *e, abi, used);
            }
            for &a in args {
                mark_expr_print_vars(high, a, abi, used);
            }
            if let Some(r) = ret {
                used.insert(*r);
            }
        }
        Stmt::Branch { cond: Some(c), .. } => mark_expr_print_vars(high, *c, abi, used),
        Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => {
            mark_expr_print_vars(high, *v, abi, used)
        }
        Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
    }
}

/// Переменные, которые печать выведет в тексте выражения `id` — ровно по
/// правилам [`emit_piece`] и [`emit_subpiece`]: у `piece` печатается только
/// младшая половина; на 32 битах `subpiece` старше слова — произведение
/// (`__vect_umulh` по операндам) или знаковое расширение, иначе `0`. Лишняя
/// отметка — объявление без чтения (без `= 0` оно видно); недостающая —
/// C2065, поэтому правила те же, что у печати.
fn mark_expr_print_vars(high: &HighFunc, id: ExprId, abi: &Abi, used: &mut HashSet<VarId>) {
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match *high.expr(e) {
            ExprKind::Const { .. } => {}
            ExprKind::Var(v) => {
                used.insert(v);
            }
            ExprKind::Op { code: OpCode::Piece, ref args, .. } => {
                stack.extend(args.get(1).or(args.first()).copied());
            }
            ExprKind::Op { code: OpCode::SubPiece, ref args, .. }
                if abi.bits == 32
                    && args
                        .get(1)
                        .and_then(|&k| as_const(high, k))
                        .is_some_and(|b| b.saturating_mul(8) >= 32) =>
            {
                // Произведение через переменную печать берёт из последнего
                // присваивания этой переменной — его операнды отмечены там.
                if let Some(&a) = args.first() {
                    match high.expr(a) {
                        ExprKind::Op { code: OpCode::IntMult, args: m, .. } => {
                            stack.extend(m.iter().copied());
                        }
                        ExprKind::Op { code: OpCode::IntSExt, args: m, .. } => {
                            stack.extend(m.first().copied());
                        }
                        _ => {}
                    }
                }
            }
            ExprKind::Op { ref args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, class, .. } => {
                if frame_slot(high, addr, class, abi).is_none() {
                    stack.push(addr);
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

fn param_index_at(offset: i64, ptr: u16) -> Option<usize> {
    let ptr = i64::from(ptr);
    if offset <= 0 || ptr == 0 || offset % ptr != 0 {
        return None;
    }
    usize::try_from(offset / ptr - 1).ok()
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
