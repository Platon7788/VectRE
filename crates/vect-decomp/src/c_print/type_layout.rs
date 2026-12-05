//! Deterministic C type identities and exact byte layout. Original alignment
//! is not inferred: packed declarations plus explicit gaps preserve PDB offsets.
use super::*;
use vect_types::AggregateKind;

const TYPE_DEPTH: usize = 256;

fn keyword(name: &str) -> bool {
    matches!(
        name,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "_Alignas"
            | "_Alignof"
            | "_Atomic"
            | "_Bool"
            | "_Complex"
            | "_Generic"
            | "_Imaginary"
            | "_Noreturn"
            | "_Static_assert"
            | "_Thread_local"
    )
}

fn identifier(name: &str) -> bool {
    !keyword(name)
        && name.as_bytes().first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn kind(kind: AggregateKind) -> &'static str {
    if kind == AggregateKind::Union { "union" } else { "struct" }
}

fn field_names(fields: &[Field]) -> Vec<String> {
    let mut counts = HashMap::new();
    for field in fields {
        *counts.entry(field.name.as_str()).or_insert(0usize) += 1;
    }
    fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            let name = &field.name;
            if identifier(name) && counts[name.as_str()] == 1 && !name.starts_with("__vect_") {
                name.clone()
            } else {
                format!("__vect_field_{index}")
            }
        })
        .collect()
}

pub(super) fn field_name(p: &Printer, id: TypeId, index: usize) -> String {
    p.type_fields[&id][index].clone()
}

pub(super) fn pointer_type(p: &Printer, id: TypeId) -> String {
    match p.types.and_then(|s| s.get(id).aggregate()) {
        Some(a) => format!(
            "{} {} *",
            kind(a.kind),
            p.type_tags.get(&id).map(String::as_str).unwrap_or(a.name)
        ),
        None => "void *".into(),
    }
}

pub(super) fn scalar_size(store: &TypeStore, mut id: TypeId) -> Option<u32> {
    let mut count = 1u32;
    let mut seen = HashSet::new();
    for _ in 0..TYPE_DEPTH {
        if !seen.insert(id) {
            return None;
        }
        let size = match store.get(id) {
            Type::Int { size, .. }
            | Type::Float { size }
            | Type::Ptr { size, .. }
            | Type::Unknown { size } => u32::from(*size),
            Type::Struct { size, .. } | Type::Union { size, .. } => *size,
            Type::Array { elem, count: Some(n) } => {
                count = count.checked_mul(*n)?;
                id = *elem;
                continue;
            }
            Type::Array { count: None, .. } | Type::Void => return None,
        };
        return count.checked_mul(size).filter(|&n| n > 0);
    }
    None
}

/// C declaration of `name` with type `id`. A pointer whose pointee has no C
/// spelling (a function — TPI `LF_PROCEDURE` is `Unknown { size: 0 }` —, an
/// opaque or unsized type) is still a pointer-sized field: it is declared a
/// pointer to `void` at that level, never dropped and never guessed.
fn declaration(p: &Printer, mut id: TypeId, name: &str) -> Option<String> {
    let store = p.types?;
    let mut name = name.to_owned();
    let mut seen = HashSet::new();
    // The declarator just past the innermost pointer: `void` completes it.
    let mut opaque: Option<String> = None;
    for _ in 0..TYPE_DEPTH {
        if !seen.insert(id) {
            return None;
        }
        let base = match store.get(id) {
            Type::Ptr { pointee, size } => {
                if usize::from(*size) != usize::from(p.abi.ptr) {
                    return None;
                }
                opaque = Some(format!("*{name}"));
                name = if matches!(
                    store.get(*pointee),
                    Type::Array { .. } | Type::Unknown { size: 1.. }
                ) {
                    format!("(*{name})")
                } else {
                    format!("*{name}")
                };
                id = *pointee;
                continue;
            }
            Type::Array { elem, count: Some(n) } if *n > 0 => {
                name = format!("{name}[{n}]");
                id = *elem;
                continue;
            }
            Type::Int { signed, size } if matches!(*size, 1 | 2 | 4 | 8) => {
                int_name(*signed, *size).to_owned()
            }
            Type::Float { size: 4 } => "float".into(),
            Type::Float { size: 8 } => "double".into(),
            Type::Void => "void".into(),
            Type::Unknown { size } if *size > 0 => return Some(format!("uint8_t {name}[{size}]")),
            ty if ty.aggregate().is_some() => {
                let a = ty.aggregate()?;
                match p.type_tags.get(&id) {
                    Some(tag) => format!("{} {tag}", kind(a.kind)),
                    None => return opaque.map(|name| format!("void {name}")),
                }
            }
            _ => return opaque.map(|name| format!("void {name}")),
        };
        return Some(format!("{base} {name}"));
    }
    None
}

fn value_dependencies(store: &TypeStore, id: TypeId) -> Vec<TypeId> {
    let mut dependencies = Vec::new();
    let Some(a) = store.get(id).aggregate() else { return dependencies };
    for field in a.fields {
        let mut id = field.ty;
        let mut seen = HashSet::new();
        for _ in 0..TYPE_DEPTH {
            if !seen.insert(id) {
                break;
            }
            match store.get(id) {
                Type::Array { elem, .. } => id = *elem,
                ty if ty.aggregate().is_some() => {
                    dependencies.push(id);
                    break;
                }
                _ => break,
            }
        }
    }
    dependencies.sort_by_key(|id| id.0);
    dependencies.dedup();
    dependencies
}

fn order(p: &mut Printer, ids: &[TypeId]) -> Vec<TypeId> {
    let Some(store) = p.types else { return Vec::new() };
    let mut visited = HashSet::new();
    let mut active = HashSet::new();
    let mut output = Vec::new();
    for &root in ids {
        let mut work = vec![(root, false)];
        while let Some((id, finish)) = work.pop() {
            if finish {
                active.remove(&id);
                if visited.insert(id) {
                    output.push(id);
                }
            } else if active.contains(&id) {
                p.invalid_types.extend(active.iter().copied());
            } else if !visited.contains(&id) {
                active.insert(id);
                work.push((id, true));
                for dependency in value_dependencies(store, id).into_iter().rev() {
                    work.push((dependency, false));
                }
            }
        }
    }
    output
}

fn valid_layout(p: &Printer, id: TypeId) -> bool {
    let Some(store) = p.types else { return false };
    let Some(a) = store.get(id).aggregate() else { return false };
    if a.size == 0 {
        return a.fields.is_empty();
    }
    let mut fields: Vec<_> = a.fields.iter().enumerate().collect();
    fields.sort_by_key(|(_, f)| f.offset);
    let mut end = 0;
    for (index, field) in fields {
        let Some(size) = scalar_size(store, field.ty) else { return false };
        let Some(next) = field.offset.checked_add(size) else { return false };
        if next > a.size
            || (a.kind == AggregateKind::Struct && field.offset < end)
            || (a.kind == AggregateKind::Union && field.offset != 0)
            || declaration(p, field.ty, &field_name(p, id, index)).is_none()
        {
            return false;
        }
        end = end.max(next);
    }
    true
}

pub(super) fn emit_defs(p: &mut Printer, ids: &[TypeId]) {
    let Some(store) = p.types else { return };
    let mut counts = HashMap::new();
    for &id in ids {
        if let Some(a) = store.get(id).aggregate() {
            *counts.entry(a.name).or_insert(0usize) += 1;
        }
    }
    for &id in ids {
        let Some(a) = store.get(id).aggregate() else { continue };
        let tag = if identifier(a.name) && counts[a.name] == 1 && !a.name.starts_with("__vect_") {
            a.name.to_owned()
        } else {
            format!("__vect_type_{}", id.0)
        };
        p.type_tags.insert(id, tag);
        p.type_fields.insert(id, field_names(a.fields));
    }
    let ordered = order(p, ids);
    for &id in &ordered {
        if !valid_layout(p, id) {
            p.invalid_types.insert(id);
        }
    }
    // A dependent aggregate cannot authorize field rewrites through an invalid layout.
    for &id in &ordered {
        if value_dependencies(store, id).iter().any(|id| p.invalid_types.contains(id)) {
            p.invalid_types.insert(id);
        }
    }
    for &id in ids {
        if let Some(a) = store.get(id).aggregate() {
            p.write(&format!("{} {};\n", kind(a.kind), p.type_tags[&id]));
        }
    }
    if !ids.is_empty() {
        // Not `<stddef.h>`: MSVC's declares `_errno`, which the text may call
        // and then declares itself.
        p.write(
            "#ifndef offsetof\n\
             #define offsetof(type, field) ((uintptr_t)&((type *)0)->field)\n\
             #endif\n",
        );
        p.write("#pragma pack(push, 1)\n");
    }
    for id in ordered {
        emit_one(p, id);
    }
    if !ids.is_empty() {
        p.write("#pragma pack(pop)\n");
    }
}

fn emit_one(p: &mut Printer, id: TypeId) {
    let Some(store) = p.types else { return };
    let Some(a) = store.get(id).aggregate() else { return };
    if a.size == 0 {
        return;
    }
    let tag = p.type_tags[&id].clone();
    p.write(&format!("{} {tag} {{\n", kind(a.kind)));
    if p.invalid_types.contains(&id) {
        p.write(&format!("    uint8_t __vect_storage[{}];\n", a.size));
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::PdbTypes,
            addr: p.func_addr,
            message: format!(
                "C layout of {} {tag} is not representable; byte storage and raw offsets retained",
                kind(a.kind)
            ),
        });
    } else {
        let mut fields: Vec<_> = a.fields.iter().enumerate().collect();
        fields.sort_by_key(|(_, f)| f.offset);
        let mut end = 0;
        for (index, field) in fields {
            if a.kind == AggregateKind::Struct && field.offset > end {
                p.write(&format!("    uint8_t __vect_pad_{end}[{}];\n", field.offset - end));
            }
            let name = field_name(p, id, index);
            let decl = declaration(p, field.ty, &name).expect("validated declaration");
            p.write(&format!("    {decl};\n"));
            end = end.max(field.offset + scalar_size(store, field.ty).expect("validated size"));
        }
        if a.kind == AggregateKind::Union {
            p.write(&format!("    uint8_t __vect_storage[{}];\n", a.size));
        } else if end < a.size {
            p.write(&format!("    uint8_t __vect_pad_{end}[{}];\n", a.size - end));
        }
    }
    p.write("};\n");
    p.write(&format!(
        "_Static_assert(sizeof({} {tag}) == {}, \"VectRE byte size\");\n",
        kind(a.kind),
        a.size
    ));
    if !p.invalid_types.contains(&id) {
        for (index, field) in a.fields.iter().enumerate() {
            let name = field_name(p, id, index);
            p.write(&format!(
                "_Static_assert(offsetof({} {tag}, {name}) == {}, \"VectRE field offset\");\n",
                kind(a.kind),
                field.offset
            ));
        }
    }
}
