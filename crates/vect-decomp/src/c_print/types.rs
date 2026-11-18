//! Aggregate discovery and C declarations, separated from statement printing.
use super::*;

/// Срез арены: структуры параметров этой функции и их поля, не весь TPI.
/// Циклы (`node.next` → тот же id) сохраняются: placeholder intern, затем set.
pub fn types_for_func(high: &HighFunc, store: &TypeStore) -> TypeStore {
    let aliases = crate::infer::param_hints(high);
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

pub(super) fn bind_params(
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
        let Some(aggregate) = ty.aggregate() else { continue };
        let (name, fields) = (aggregate.name, aggregate.fields);
        if name != t_name && (is_inferred_name(name) || !is_user_struct_name(name)) {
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
            Type::Struct { name, .. } | Type::Union { name, .. } if is_inferred_name(name) => 1u8,
            _ => 0u8,
        };
        let nfields = match store.get(id) {
            Type::Struct { fields, .. } | Type::Union { fields, .. } => fields.len(),
            _ => usize::MAX,
        };
        let rare = usize::MAX - freq.get(&id).copied().unwrap_or(0);
        (inferred, rare, nfields, id.0)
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

pub(super) fn try_emit_typed_mem(
    p: &mut Printer,
    high: &HighFunc,
    addr: ExprId,
    size: u16,
    read: bool,
) -> bool {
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
    if fields
        && let Some(aggregate) = store.get(sid).aggregate()
        && let Some((field_index, f)) = aggregate.fields.iter().enumerate().find(|(_, f)| {
            f.offset == offset
                && type_size_of(store, f.ty) == Some(size)
                && matches!(store.get(f.ty), Type::Int { .. } | Type::Ptr { .. })
        })
    {
        if !read && matches!(store.get(f.ty), Type::Ptr { .. }) {
            return false;
        }
        let fname = super::type_layout::field_name(p, sid, field_index);
        if read {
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
        if read {
            p.write(")");
        }
        return true;
    }
    if current.is_some() {
        return false;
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
