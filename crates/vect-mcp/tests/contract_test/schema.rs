//! Валидатор JSON Schema контракта (подмножество `schemars`) и его
//! самопроверка — вынесены из `contract_test.rs` (предел 1000 строк).

use serde_json::{Value, json};

/// Проверить `value` против JSON Schema `schema` (подмножество, которое
/// выдаёт `schemars`: `$ref` в `$defs`, `type` строкой или списком,
/// `anyOf`/`oneOf`/`allOf`, `enum`/`const`, `required`/`properties`/
/// `additionalProperties`, `items`/`prefixItems`, `minimum`). Ошибки — с
/// JSON-путём.
pub fn validate(schema: &Value, value: &Value, root: &Value, at: &str, errors: &mut Vec<String>) {
    let Some(schema) = schema.as_object() else {
        // `true` — любое значение; `false` — никакое.
        if schema == &Value::Bool(false) {
            errors.push(format!("{at}: schema `false` admits nothing"));
        }
        return;
    };
    if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        let target =
            r.strip_prefix("#/").and_then(|p| p.split('/').try_fold(root, |v, seg| v.get(seg)));
        match target {
            Some(t) => validate(t, value, root, at, errors),
            None => errors.push(format!("{at}: unresolved $ref {r}")),
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = schema.get(key).and_then(Value::as_array) {
            let fits = branches.iter().any(|b| {
                let mut e = Vec::new();
                validate(b, value, root, at, &mut e);
                e.is_empty()
            });
            if !fits {
                errors.push(format!("{at}: no {key} branch fits {value}"));
            }
        }
    }
    if let Some(all) = schema.get("allOf").and_then(Value::as_array) {
        for b in all {
            validate(b, value, root, at, errors);
        }
    }
    if let Some(ty) = schema.get("type") {
        let types: Vec<&str> = match ty {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let fits = types.iter().any(|t| match *t {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => false,
        });
        if !fits {
            errors.push(format!("{at}: {value} is not {types:?}"));
            return;
        }
    }
    if let Some(options) = schema.get("enum").and_then(Value::as_array)
        && !options.contains(value)
    {
        errors.push(format!("{at}: {value} not in enum {options:?}"));
    }
    if let Some(c) = schema.get("const")
        && c != value
    {
        errors.push(format!("{at}: {value} != const {c}"));
    }
    if let (Some(min), Some(v)) = (schema.get("minimum").and_then(Value::as_f64), value.as_f64())
        && v < min
    {
        errors.push(format!("{at}: {v} < minimum {min}"));
    }
    if let Some(obj) = value.as_object() {
        let props = schema.get("properties").and_then(Value::as_object);
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for key in required.iter().filter_map(Value::as_str) {
                if !obj.contains_key(key) {
                    errors.push(format!("{at}: required `{key}` is missing"));
                }
            }
        }
        for (key, v) in obj {
            let path = format!("{at}.{key}");
            match props.and_then(|p| p.get(key)) {
                Some(s) => validate(s, v, root, &path, errors),
                None => match schema.get("additionalProperties") {
                    Some(Value::Bool(false)) => {
                        errors.push(format!("{path}: not declared in the schema"));
                    }
                    Some(extra @ Value::Object(_)) => validate(extra, v, root, &path, errors),
                    _ => {}
                },
            }
        }
    }
    if let Some(items) = value.as_array() {
        let prefix = schema.get("prefixItems").and_then(Value::as_array);
        for (i, v) in items.iter().enumerate() {
            let path = format!("{at}[{i}]");
            match prefix.and_then(|p| p.get(i)) {
                Some(s) => validate(s, v, root, &path, errors),
                None => {
                    if let Some(s) = schema.get("items") {
                        validate(s, v, root, &path, errors);
                    }
                }
            }
        }
    }
}

/// Самопроверка валидатора: без неё зелёный контракт мог бы значить
/// «валидатор ничего не проверяет».
#[test]
fn the_validator_rejects_what_does_not_fit() {
    let schema = json!({
        "type": "object",
        "required": ["addr", "items"],
        "properties": {
            "addr": { "type": "integer", "minimum": 0 },
            "name": { "type": ["string", "null"] },
            "items": { "type": "array", "items": { "$ref": "#/$defs/Item" } },
        },
        "$defs": { "Item": { "type": "object", "required": ["kind"],
            "properties": { "kind": { "enum": ["a", "b"] } } } },
    });
    let check = |v: Value| {
        let mut e = Vec::new();
        validate(&schema, &v, &schema, "$", &mut e);
        e
    };
    assert!(check(json!({ "addr": 1, "name": null, "items": [{ "kind": "a" }] })).is_empty());
    assert!(!check(json!({ "items": [] })).is_empty(), "missing required");
    assert!(!check(json!({ "addr": -1, "items": [] })).is_empty(), "below minimum");
    assert!(!check(json!({ "addr": "1", "items": [] })).is_empty(), "wrong type");
    assert!(!check(json!({ "addr": 1, "items": [{ "kind": "c" }] })).is_empty(), "enum via $ref");
    assert!(!check(json!({ "addr": 1, "name": 5, "items": [] })).is_empty(), "type list");
}
