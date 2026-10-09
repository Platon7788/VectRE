//! Text and Local Types views of aggregate facts.
use super::*;

// ── Типы (стадия C) ──────────────────────────────────────────────────────────
//
// Текст `vectre types` и инструмента MCP `types` — одни и те же байты.
// Полный TPI не валится: только пользовательские и выведенные `T_N`.

/// Одна строка структуры — для `TypesOut.structs` и отладки.
pub fn type_struct_line(store: &TypeStore, id: TypeId) -> Option<String> {
    let aggregate = store.get(id).aggregate()?;
    let (name, size, fields) = (aggregate.name, aggregate.size, aggregate.fields);
    let kind = if aggregate.kind == vect_types::AggregateKind::Union { "union" } else { "struct" };
    if !printable_struct_name(name) {
        return None;
    }
    let fields: Vec<String> = fields
        .iter()
        .map(|f| format!("{} @{} {}", f.name, f.offset, type_name(store, f.ty)))
        .collect();
    Some(format!("{kind} {name} size {size} {{ {} }}", fields.join("; ")))
}

/// Текст подкоманды `types`.
///
/// `complete` / `partial` — из `done`. Нет PDB — выведенные `T_N`, не ошибка.
pub fn types(path: &str, bits: u32, addr: u64, t: &Partial<TypeStore>) -> String {
    let mut lines: Vec<String> =
        t.value.iter().filter_map(|(id, _)| type_struct_line(&t.value, id)).collect();
    lines.sort();
    let mut out = format!(
        "{path}: {bits}-bit, types of {addr:#x} ({})\n",
        if t.done { "complete" } else { "partial" }
    );
    let _ = writeln!(out, "  structs: {}", lines.len());
    for line in &lines {
        let _ = writeln!(out, "    {line}");
    }
    out.push_str(&diagnostics_text(&t.diagnostics));
    out
}

fn printable_struct_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if let Some(rest) = name.strip_prefix("T_") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// C type name for a [`TypeId`] — shared by `types` text and Local Types.
pub fn type_c_name(store: &TypeStore, id: TypeId) -> String {
    type_name(store, id)
}

/// Byte size of a type. Arrays without a count are 0 — we do not invent a length.
pub fn type_byte_size(store: &TypeStore, id: TypeId) -> u32 {
    let mut id = id;
    let mut count = 1u32;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..256 {
        if !seen.insert(id) {
            return 0;
        }
        let size = match store.get(id) {
            Type::Int { size, .. } | Type::Float { size } | Type::Unknown { size } => {
                u32::from(*size)
            }
            Type::Ptr { size, .. } => u32::from(*size),
            Type::Void => 0,
            Type::Struct { size, .. } | Type::Union { size, .. } => *size,
            Type::Array { elem, count: n } => {
                count = count.saturating_mul(n.unwrap_or(0));
                id = *elem;
                continue;
            }
        };
        return count.saturating_mul(size);
    }
    0
}

/// IDA-like C definition for a named struct: offsets, field types, honest padding.
///
/// No XREF comments — this crate does not have type xrefs. Other kinds (ints,
/// pointers interned as dependencies) return `None`; they are not Local Types.
pub fn type_c_definition(store: &TypeStore, id: TypeId) -> Option<String> {
    let aggregate = store.get(id).aggregate()?;
    let (name, size, fields) = (aggregate.name, aggregate.size, aggregate.fields);
    if name.is_empty() {
        return None;
    }
    let kind = if aggregate.kind == vect_types::AggregateKind::Union { "union" } else { "struct" };
    Some(format_struct_definition(store, kind, name, size, fields))
}

/// Named structs in the arena, in `TypeId` order. Empty-name / non-struct
/// entries are omitted — those are interned dependents, not a parallel list.
pub fn local_type_entries(store: &TypeStore) -> Vec<(TypeId, String, u32, String)> {
    store
        .iter()
        .filter_map(|(id, ty)| {
            let aggregate = ty.aggregate()?;
            let (name, size) = (aggregate.name, aggregate.size);
            if name.is_empty() {
                return None;
            }
            let def = type_c_definition(store, id)?;
            Some((id, name.to_owned(), size, def))
        })
        .collect()
}

fn format_struct_definition(
    store: &TypeStore,
    kind: &str,
    name: &str,
    size: u32,
    fields: &[vect_types::Field],
) -> String {
    let mut fields: Vec<&vect_types::Field> = fields.iter().collect();
    fields.sort_by_key(|f| f.offset);
    let mut out = String::new();
    let _ = writeln!(out, "{:08X} {kind} {name}  // sizeof={size:#x}", 0u32);
    let _ = writeln!(out, "{{");
    let mut cursor = 0u32;
    for field in fields {
        if kind == "struct" && field.offset > cursor {
            emit_padding(&mut out, cursor, field.offset - cursor);
        }
        let ty = type_name(store, field.ty);
        let _ = writeln!(out, "{:08X}   {ty} {};", field.offset, field.name);
        cursor = cursor.max(field.offset.saturating_add(type_byte_size(store, field.ty)));
    }
    if kind == "struct" && size > cursor {
        emit_padding(&mut out, cursor, size - cursor);
    }
    let _ = writeln!(out, "}};");
    out
}

fn emit_padding(out: &mut String, offset: u32, len: u32) {
    if len == 0 {
        return;
    }
    if len == 1 {
        let _ = writeln!(out, "{offset:08X}   // padding byte");
    } else {
        let _ = writeln!(out, "{offset:08X}   // padding {len} bytes");
    }
}

fn type_name(store: &TypeStore, id: TypeId) -> String {
    type_name_depth(store, id, 0)
}

fn type_name_depth(store: &TypeStore, id: TypeId, depth: usize) -> String {
    if depth >= 256 {
        return "<recursive-or-deep-type>".into();
    }
    match store.get(id) {
        Type::Int { signed: true, size: 1 } => "int8_t".to_owned(),
        Type::Int { signed: true, size: 2 } => "int16_t".to_owned(),
        Type::Int { signed: true, size: 4 } => "int32_t".to_owned(),
        Type::Int { signed: true, size: 8 } => "int64_t".to_owned(),
        Type::Int { signed: false, size: 1 } => "uint8_t".to_owned(),
        Type::Int { signed: false, size: 2 } => "uint16_t".to_owned(),
        Type::Int { signed: false, size: 4 } => "uint32_t".to_owned(),
        Type::Int { signed: false, size: 8 } => "uint64_t".to_owned(),
        Type::Int { signed, size } => {
            format!("{}int{}_t", if *signed { "" } else { "u" }, size.saturating_mul(8))
        }
        Type::Float { size } if *size == 4 => "float".to_owned(),
        Type::Float { .. } => "double".to_owned(),
        Type::Ptr { pointee, .. } => format!("{} *", type_name_depth(store, *pointee, depth + 1)),
        Type::Struct { name, .. } => format!("struct {name}"),
        Type::Union { name, .. } => format!("union {name}"),
        Type::Void => "void".to_owned(),
        Type::Unknown { size } => format!("unk:{size}"),
        Type::Array { elem, count } => match count {
            Some(n) => format!("{}[{n}]", type_name_depth(store, *elem, depth + 1)),
            None => format!("{}[]", type_name_depth(store, *elem, depth + 1)),
        },
    }
}
