//! Aggregate discovery and C declarations, separated from statement printing.
use super::*;

/// Срез арены: структуры параметров этой функции и их поля, не весь TPI.
/// Циклы (`node.next` → тот же id) сохраняются: placeholder intern, затем set.
///
/// `proto` — объявленный прототип функции из PDB (`TypeStore::prototype_at`
/// по RVA её начала). Срез несёт его дальше (`TypeStore::function`) с
/// типами его параметров и возврата, а печать по сигнатуре решает, какой
/// параметр декомпилятора — какой аргумент PDB (по месту, которое ему даёт
/// соглашение о вызове). Параметр, которого прототип не касается, может
/// получить только `T_N`, выведенный по его собственным доступам. Структура
/// PDB, чьи поля лишь совпали по смещениям с доступами, параметру не
/// назначается: это не доказательство.
pub fn types_for_func(high: &HighFunc, store: &TypeStore, proto: Option<&Prototype>) -> TypeStore {
    let aliases = crate::infer::param_hints(high);
    // By parameter index: the slice interns in root order, and its ids order
    // the printed declarations (a hash order differed per recomputation).
    let mut inferred: Vec<(usize, TypeId)> =
        inferred_params(high, store, &aliases).into_iter().collect();
    inferred.sort_unstable_by_key(|&(index, _)| index);
    let mut roots: Vec<TypeId> = inferred.into_iter().map(|(_, id)| id).collect();
    if let Some(proto) = proto {
        roots.extend(proto.params.iter().copied());
        roots.extend(proto.ret);
    }
    let (mut out, map) = slice_store(store, &roots);
    out.set_function(proto.map(|proto| Prototype {
        params: proto.params.iter().map(|id| map[id]).collect(),
        ret: proto.ret.map(|id| map[&id]),
        ..proto.clone()
    }));
    out
}

fn slice_store(store: &TypeStore, roots: &[TypeId]) -> (TypeStore, HashMap<TypeId, TypeId>) {
    let mut needed = Vec::new();
    // Reversed: the stack pops the first root first, so the slice's ids —
    // the declaration order — follow the roots' (parameter) order.
    let mut stack: Vec<TypeId> = roots.iter().rev().copied().collect();
    let mut seen = HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        needed.push(id);
        match store.get(id) {
            Type::Struct { fields, .. } | Type::Union { fields, .. } => {
                stack.extend(fields.iter().map(|f| f.ty))
            }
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
    (out, map)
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
        Type::Union { name, size, fields } => Type::Union {
            name: name.clone(),
            size: *size,
            fields: fields
                .iter()
                .map(|f| Field { name: f.name.clone(), offset: f.offset, ty: resolve(f.ty) })
                .collect(),
        },
    }
}

/// Параметр → структура, на которую он указывает. Только доказанное:
/// объявленный прототип функции (`proto`) — для параметра на месте его
/// аргумента ([`super::param_proof`]); параметру, которого прототип не
/// касается, — `T_N`, выведенный по его собственным доступам (имена полей —
/// смещения, `f8`, ничего сверх доступов они не утверждают). Указатель на
/// структуру — только у целого параметра шириной в указатель.
pub(super) fn bind_params(
    high: &HighFunc,
    store: &TypeStore,
    aliases: &crate::infer::ParamAliases,
    proto: Option<&Prototype>,
    sig: &Signature,
    ptr: u16,
) -> HashMap<usize, TypeId> {
    let (mut out, claimed) = match proto {
        Some(proto) => super::param_proof::declared(store, proto, sig, ptr),
        None => Default::default(),
    };
    for (idx, id) in inferred_params(high, store, aliases) {
        if !claimed.contains(&idx) {
            out.entry(idx).or_insert(id);
        }
    }
    out.retain(|index, _| {
        sig.params.iter().any(|q| q.index == *index && q.size == ptr && q.kind == ValueKind::Int)
    });
    out
}

/// `T_N` каждого параметра, чьи доступы он покрывает.
fn inferred_params(
    high: &HighFunc,
    store: &TypeStore,
    aliases: &crate::infer::ParamAliases,
) -> HashMap<usize, TypeId> {
    let mut out = HashMap::new();
    for (idx, acc) in collect_param_accesses(high, aliases) {
        if acc.is_empty() {
            continue;
        }
        if let Some(id) = inferred_struct(store, idx, &acc) {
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

/// `T_N` параметра `N` из вывода, если он покрывает доступы параметра.
/// The arena's aggregate of that name is the one interned last (the
/// inference goes in after the PDB); one that does not cover the accesses
/// (a PDB record that happens to be called `T_0`) binds nothing.
fn inferred_struct(store: &TypeStore, idx: usize, acc: &BTreeMap<u32, u16>) -> Option<TypeId> {
    let id = store.struct_named(&format!("T_{idx}"))?;
    let aggregate = store.get(id).aggregate()?;
    fields_cover(store, aggregate.fields, acc).then_some(id)
}

fn fields_cover(store: &TypeStore, fields: &[Field], acc: &BTreeMap<u32, u16>) -> bool {
    acc.iter().all(|(&off, &sz)| {
        fields.iter().any(|f| f.offset == off && type_size_of(store, f.ty) == Some(sz))
    })
}

fn type_size_of(store: &TypeStore, id: TypeId) -> Option<u16> {
    u16::try_from(super::type_layout::scalar_size(store, id)?).ok()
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
            Type::Struct { fields, .. } | Type::Union { fields, .. } => {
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

pub(super) fn emit_struct_defs(p: &mut Printer) {
    let Some(store) = p.types else { return };
    let roots: Vec<TypeId> = p.param_ty.values().copied().collect();
    let ids = used_structs(store, &roots);
    super::type_layout::emit_defs(p, &ids);
}

pub(super) fn struct_ptr_ty(p: &Printer, sid: TypeId) -> String {
    super::type_layout::pointer_type(p, sid)
}

/// The parameter `vid` prints as: it is one, or a local printed under its
/// name ([`param_copies`]).
pub(super) fn declared_param(p: &Printer, high: &HighFunc, vid: VarId) -> Option<usize> {
    match high.vars[vid.index()].origin {
        VarOrigin::Param { index } => Some(index),
        _ if p.elided_vars.contains(&vid) => p.param_alias.of(high, vid),
        _ => None,
    }
}

/// Parameter `index` declared a struct pointer, outside a typed field access,
/// is its address as an integer: `a0 + 12` is bytes, never scaled by the
/// struct's size. A whole call argument is handed over as is — no arithmetic
/// to scale, and the callee's parameter is the same pointer-wide value
/// (`luaL_error(a0, ..)` from `lstop`, not `(uint32_t)a0`).
pub(super) fn emit_struct_param(p: &mut Printer, name: &str, index: Option<usize>) -> bool {
    let whole_arg = p.call_arg && p.top_bare;
    if whole_arg || !index.is_some_and(|k| p.param_ty.contains_key(&k)) {
        return false;
    }
    let ty = tname(&p.abi, false, p.abi.ptr);
    p.write(&format!("({ty}){name}"));
    p.set_out(CTy::U(ctype::tw(&p.abi, p.abi.ptr)), Shape::Other);
    true
}

/// What an access to memory is for.
#[derive(Clone, Copy)]
pub(super) struct Access {
    pub read: bool,
    /// Of a floating value.
    pub float: bool,
}

impl Access {
    pub const INTEGER_READ: Access = Access { read: true, float: false };
    pub const INTEGER_WRITE: Access = Access { read: false, float: false };
    pub const FLOAT_READ: Access = Access { read: true, float: true };
    pub const FLOAT_WRITE: Access = Access { read: false, float: true };
}

fn scalar_field(
    store: &TypeStore,
    sid: TypeId,
    offset: u32,
    size: u16,
    float: bool,
) -> Option<(usize, &Field)> {
    store.get(sid).aggregate()?.fields.iter().enumerate().find(|(_, f)| {
        f.offset == offset
            && type_size_of(store, f.ty) == Some(size)
            && match store.get(f.ty) {
                Type::Int { .. } | Type::Ptr { .. } => !float,
                Type::Float { .. } => float,
                _ => false,
            }
    })
}

/// Whether the same field lookup the printer uses proves a usable scalar
/// lvalue of the requested type, not a byte-offset fallback.
pub(super) fn has_scalar_field(
    p: &Printer,
    high: &HighFunc,
    addr: ExprId,
    size: u16,
    access: Access,
) -> bool {
    let Some((index, offset, _)) = crate::infer::typed_base(high, addr, &p.param_alias) else {
        return false;
    };
    let Some(&sid) = p.param_ty.get(&index) else {
        return false;
    };
    !p.invalid_types.contains(&sid)
        && p.types.is_some_and(|store| {
            scalar_field(store, sid, offset, size, access.float)
                .is_some_and(|(_, f)| access.read || !matches!(store.get(f.ty), Type::Ptr { .. }))
        })
}

pub(super) fn try_emit_typed_mem(
    p: &mut Printer,
    high: &HighFunc,
    addr: ExprId,
    size: u16,
    access: Access,
) -> bool {
    let Access { read, float } = access;
    let Some((index, offset, current)) = crate::infer::typed_base(high, addr, &p.param_alias)
    else {
        return false;
    };
    let Some(&sid) = p.param_ty.get(&index) else {
        return false;
    };
    // A layout C cannot spell is byte storage: no fields, but the raw
    // offset below still addresses bytes (not `a0 + k` scaled by the
    // struct's size).
    let fields = !p.invalid_types.contains(&sid);
    let Some(store) = p.types else {
        return false;
    };
    let base = format!("a{index}");
    if fields && let Some((field_index, f)) = scalar_field(store, sid, offset, size, float) {
        if !read && matches!(store.get(f.ty), Type::Ptr { .. }) {
            return false;
        }
        let fname = super::type_layout::field_name(p, sid, field_index);
        let cast = read && !float;
        if cast {
            p.write(&format!("({})(", tname(&p.abi, false, size)));
        }
        if let Some(current) = current {
            p.write(&format!("(({})(", struct_ptr_ty(p, sid)));
            emit_expr(p, high, current);
            p.write("))");
        } else {
            p.write(&base);
        }
        p.write("->");
        p.write(&fname);
        if cast {
            p.write(")");
        }
        return true;
    }
    if current.is_some() {
        return false;
    }
    p.write("*(");
    p.write(match (float, size) {
        (true, 4) => "float",
        (true, _) => "double",
        _ => tname(&p.abi, false, size),
    });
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
