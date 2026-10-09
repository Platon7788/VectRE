//! Контракт инструментов (ENG-15): каждый инструмент из `tools/list`
//! отвечает на обычный вызов, и его `structuredContent` проходит по
//! объявленному `outputSchema`.
//!
//! Остальные тесты сверяют *содержание* ответов (с `vectre`, с
//! `vect_image::Image`, друг с другом) и ходят по системным образам хоста —
//! здесь проверяется *форма*: объявленная схема и то, что сервер реально
//! кладёт в ответ, не расходятся (поле переименовали в структуре, забыли в
//! схеме — клиент с валидацией отвергнет ответ). Образы — из
//! `corpus/build` (в репозитории), x64 и x86: результат не зависит от хоста.
//! Инструмент без случая здесь — провал: новый инструмент приходит сюда
//! вместе со своим вызовом.
//!
//! И полезное содержимое — в структуре (аудит structuredContent, H6):
//! многие клиенты и мосты MCP, увидев `structuredContent`, читают только
//! его, и `decompile` без C в структуре для них пуст. [`payload`] — таблица
//! «инструмент → где его содержимое»; инструмент без строки в ней — провал.

mod common;
#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;
#[path = "../../vect-db/tests/helpers/pe_fixture.rs"]
mod pe_fixture;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::{Live, call, start, text};
use serde_json::{Map, Value, json};

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name)
}

/// Адрес `name` по PDB рядом с `exe` — не магическая константа, которая
/// протухла бы от пересборки корпуса.
fn addr_of(exe: &Path, name: &str) -> u64 {
    let image = vect_image::Image::open(&std::fs::read(exe).unwrap()).unwrap();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    vect_symbols::pdb_functions(&pdb, image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name} is not in the pdb of {}", exe.display()))
        .addr
}

struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Проверить `value` против JSON Schema `schema` (подмножество, которое
/// выдаёт `schemars`: `$ref` в `$defs`, `type` строкой или списком,
/// `anyOf`/`oneOf`/`allOf`, `enum`/`const`, `required`/`properties`/
/// `additionalProperties`, `items`/`prefixItems`, `minimum`). Ошибки — с
/// JSON-путём.
fn validate(schema: &Value, value: &Value, root: &Value, at: &str, errors: &mut Vec<String>) {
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

/// Где у инструмента его содержимое в `structuredContent`.
enum Payload {
    /// Ответ — текст (C, VIR, SSA, дерево): поле `text` равно блоку
    /// `content` целиком.
    Text,
    /// Ответ — данные: эти поля есть в структуре, текст — их печать.
    Fields(&'static [&'static str]),
}

/// Таблица полезного содержимого по инструменту. Новый инструмент без
/// строки здесь — провал теста: решить, где его содержимое, до того, как
/// клиент без `content` получит пустой ответ.
fn payload(tool: &str) -> Payload {
    use Payload::{Fields, Text};
    match tool {
        "vir" | "ssa" | "structure" | "decompile" | "deobf" => Text,
        "open" => Fields(&["image", "path", "bits", "base", "entry", "sections", "warning"]),
        "close" => Fields(&["image", "path"]),
        "project_open" | "project_save" => Fields(&["path", "images"]),
        "project_close" => Fields(&["closed"]),
        "images" => Fields(&["images"]),
        "sections" => Fields(&["sections"]),
        "entry" => Fields(&["addr"]),
        "exports" => Fields(&["exports"]),
        "imports" => Fields(&["imports"]),
        "bytes" => Fields(&["addr", "len", "hex", "missing"]),
        "find_bytes" => Fields(&["hits", "total", "truncated", "next_cursor"]),
        "strings" => Fields(&["items", "total", "next_cursor"]),
        "functions" => Fields(&["items", "total", "next_cursor"]),
        "function" => Fields(&["addr", "name", "bounds", "blocks", "callers", "callees"]),
        "disasm" => Fields(&["addr", "blocks"]),
        "callers" | "callees" => Fields(&["addr", "items"]),
        "xrefs" => Fields(&["addr", "from", "to"]),
        "search" => Fields(&["items", "total", "truncated"]),
        "cfg" => Fields(&["addr", "entry", "blocks"]),
        "signature" => Fields(&[
            "addr",
            "convention",
            "params",
            "ret",
            "purge",
            "preserved",
            "noreturn",
            "done",
            "diagnostics",
        ]),
        "frame" => {
            Fields(&["addr", "balanced", "purge", "slots", "calls", "returns", "tails", "done"])
        }
        "high" => Fields(&["addr", "vars", "blocks", "done", "diagnostics"]),
        "types" => Fields(&["addr", "structs", "done", "diagnostics"]),
        "census" => Fields(&["functions", "blocks", "insns", "lifted", "refused", "by_code"]),
        "ssa_census" => Fields(&["functions", "complete", "same", "diverged", "flags"]),
        "rename" => Fields(&["addr", "name"]),
        "set_comment" => Fields(&["addr", "text"]),
        "make_function" => Fields(&["addr", "added"]),
        "patch" => Fields(&["addr", "applied"]),
        "patches" => Fields(&["patches"]),
        "perf" => Fields(&["reports"]),
        "diagnostics" => Fields(&["total", "info", "warn", "error", "groups"]),
        "heaps" => Fields(&[
            "heap_count",
            "block_count",
            "refusals",
            "notes",
            "place",
            "list",
            "heaps",
            "blocks",
            "total",
            "next_cursor",
        ]),
        // MG-5, только GUI-хост: ответ — и данные, и текст целиком в `text`
        // (спек MG §8).
        "gui_context" | "gui_goto" | "gui_highlight" | "gui_focus" | "gui_message" => Text,
        // MCP-1: ответ — и данные, и текст целиком в `text`.
        "server_info" | "changes" | "undo_origin" => Text,
        // MCP-2: образцы, знания, анализ, дамп, строки, классы.
        "projects" => Fields(&["current", "recent", "settings_dir"]),
        "project_samples" => Fields(&["project", "samples"]),
        "samples_recent" => Fields(&["scope", "samples"]),
        "comments" | "names" => Fields(&["items", "total", "no_project"]),
        "analysis_status" => Fields(&["image", "phase", "analyzed", "total", "paused"]),
        "code_regions" => Fields(&["regions", "excluded_functions"]),
        "modules" => Fields(&["modules", "hidden", "unloaded"]),
        "regions" => Fields(&["regions", "total", "guessed_protection"]),
        "string_xrefs" => Fields(&["addr", "refs"]),
        "classes" => Fields(&["module", "items", "total", "coverage", "abi_seen"]),
        "class" => Fields(&["module", "class", "slots", "proof", "derived"]),
        "vtables" => Fields(&["module", "items", "total"]),
        "virtual_call" => Fields(&["addr", "slot", "completeness", "reasons", "candidates"]),
        "gui_open" => Fields(&["image", "path", "tab", "in_project"]),
        "close_request" | "close_status" => Fields(&["ticket", "decision", "path", "origin"]),
        "analysis_control" => Fields(&["image", "paused", "changed"]),
        other => panic!("{other}: no entry in `payload` - decide where its answer lives"),
    }
}

/// Содержимое ответа — в структуре (см. [`payload`]), и `content` с
/// `structuredContent` согласны: один непустой текстовый блок, а поле
/// `text` текстового инструмента равно ему.
fn assert_payload(
    tool: &str,
    args: &Value,
    result: &rmcp::model::CallToolResult,
    structured: &Value,
) {
    let blocks: Vec<&str> =
        result.content.iter().filter_map(|c| c.as_text().map(|t| t.text.as_str())).collect();
    assert_eq!(blocks.len(), 1, "{tool} {args}: one text block in content");
    assert_eq!(result.content.len(), 1, "{tool} {args}: nothing but the text block");
    let printed = blocks[0];
    assert!(!printed.is_empty(), "{tool} {args}: empty text");
    match payload(tool) {
        Payload::Text => {
            assert_eq!(
                structured.get("text").and_then(Value::as_str),
                Some(printed),
                "{tool} {args}: the text answer is not in structuredContent"
            );
        }
        Payload::Fields(fields) => {
            for f in fields {
                assert!(structured.get(*f).is_some(), "{tool} {args}: `{f}` missing: {structured}");
            }
        }
    }
}

/// Позвать `tool` с `args`, убедиться, что это не отказ, и сверить
/// `structuredContent` со схемой; вернуть структуру.
async fn checked(
    live: &Live,
    schemas: &Map<String, Value>,
    seen: &mut BTreeSet<&'static str>,
    tool: &'static str,
    args: Value,
) -> Value {
    let result = call(live, tool, args.clone()).await;
    assert_ne!(result.is_error, Some(true), "{tool} {args}: {}", text(&result));
    let structured = result
        .structured_content
        .clone()
        .unwrap_or_else(|| panic!("{tool} {args}: no structuredContent"));
    let schema = schemas.get(tool).unwrap_or_else(|| panic!("{tool}: no output schema"));
    let mut errors = Vec::new();
    validate(schema, &structured, schema, "$", &mut errors);
    assert!(
        errors.is_empty(),
        "{tool} {args}: answer does not fit its schema:\n{}",
        errors.join("\n")
    );
    assert_payload(tool, &args, &result, &structured);
    // MCP-2: конверт состояния у каждого успешного ответа.
    let state = structured["status"]["state"].as_str();
    assert!(state.is_some(), "{tool} {args}: no `status.state` in {structured}");
    seen.insert(tool);
    structured
}

/// MCP-2: отказ несёт конверт в `_meta["vectre/status"]` (код по тексту), у
/// ошибки протокола — `error.data.status`; текст отказа — прежний.
#[tokio::test(flavor = "multi_thread")]
async fn refusals_and_protocol_errors_carry_the_status_envelope() {
    let exe = corpus("calls-x64-O2.exe");
    let live = start().await;
    let image = common::open(&live, exe.to_str().unwrap()).await;
    let base =
        call(&live, "entry", json!({ "image": image })).await.structured_content.unwrap()["addr"]
            .as_u64()
            .unwrap();
    let cases: [(&'static str, Value, &str); 3] = [
        ("xrefs", json!({ "image": image, "addr": base + 1 }), "not_a_function"),
        ("signature", json!({ "image": image, "addr": 1 }), "not_code"),
        ("heaps", json!({ "image": image }), "not_a_dump"),
    ];
    for (tool, args, code) in cases {
        let r = call(&live, tool, args.clone()).await;
        assert_eq!(r.is_error, Some(true), "{tool} {args}");
        let meta = r.meta.as_ref().and_then(|m| m.0.get("vectre/status")).cloned();
        let meta = meta.unwrap_or_else(|| panic!("{tool}: no vectre/status in _meta"));
        assert_eq!(meta["state"], "refused", "{tool}: {meta}");
        assert_eq!(meta["code"], code, "{tool}: {meta}");
        assert_eq!(meta["text"].as_str(), Some(text(&r).as_str()), "{tool}");
    }
    let gone = common::try_call(&live, "entry", json!({ "image": "nope.dll" })).await;
    let rmcp::ServiceError::McpError(e) = gone.unwrap_err() else { panic!("not an MCP error") };
    let status = &e.data.as_ref().expect("error data")["status"];
    assert_eq!(status["state"], "gone", "{status}");
    assert_eq!(status["code"], "no_such_image", "{status}");
    let bad =
        common::try_call(&live, "bytes", json!({ "image": image, "addr": base, "len": 1 << 20 }))
            .await;
    let rmcp::ServiceError::McpError(e) = bad.unwrap_err() else { panic!("not an MCP error") };
    assert_eq!(e.data.as_ref().expect("error data")["status"]["state"], "invalid");
}

/// F17: `heaps` отвечает только дампу. Дамп-фикстура без нитей — обход с
/// отказами rdex, списки пусты; формы сводки кучи, блока и места адреса
/// сверяются со схемой на собранном вручную ответе (кучу с блоками
/// фикстурой не построить: rdex принимает только `ntdll` 10.0.26100).
async fn dump_heaps(live: &Live, schemas: &Map<String, Value>, seen: &mut BTreeSet<&'static str>) {
    let base = 0x7FF6_0000_0000u64;
    let page = vec![0u8; 0x1000];
    let dump = minidump::DumpFile::write(&minidump::minidump_with_modules(
        &[(base, &page)],
        &[(base, 0x1000, r"C:\app.exe")],
    ));
    let opened = call(live, "open", json!({ "path": dump.0 })).await;
    let image = opened.structured_content.unwrap()["image"].clone();
    checked(live, schemas, seen, "heaps", json!({ "image": image })).await;
    checked(live, schemas, seen, "heaps", json!({ "image": image, "list": "blocks" })).await;
    checked(live, schemas, seen, "heaps", json!({ "image": image, "addr": base })).await;
    // MCP-2: модули и регионы дампа.
    let m = checked(live, schemas, seen, "modules", json!({ "image": image })).await;
    assert_eq!(m["modules"][0]["base"], base, "{m}");
    assert_eq!(m["status"]["state"], "ok", "{m}");
    let r = checked(live, schemas, seen, "regions", json!({ "image": image })).await;
    assert_eq!(r["total"], 1, "{r}");
    assert_eq!(r["regions"][0]["start"], base, "{r}");
    // LST-4: у дампа без нитей обход куч отказывает — диагностики не пусты,
    // группа несёт свои строки как есть.
    let d = checked(live, schemas, seen, "diagnostics", json!({ "image": image })).await;
    let groups = d["groups"].as_array().unwrap();
    assert!(d["total"].as_u64().unwrap() > 0 && !groups.is_empty(), "{d}");
    let lines: u64 = groups.iter().map(|g| g["count"].as_u64().unwrap()).sum();
    assert_eq!(lines, d["total"].as_u64().unwrap(), "{d}");
    assert_eq!(
        groups[0]["lines"].as_array().unwrap().len() as u64,
        groups[0]["count"].as_u64().unwrap()
    );
    call(live, "close", json!({ "image": image })).await;

    use vect_mcp::tools::heaps::*;
    let heap = HeapRefOut {
        base: 0x50_0000,
        width: 32,
        kind: "nt".into(),
        front_end: "lfh".into(),
        discovery: "signature_scan".into(),
        listed: false,
        layout: Some("nt-10.0.26100".into()),
    };
    let refusal = HeapRefusalOut {
        width: None,
        code: "PE0146".into(),
        at: Some(0x50_1000),
        sentence: "a block header's checksum fails".into(),
    };
    let block = HeapBlockOut {
        addr: 0x50_0640,
        heap: heap.base,
        width: 32,
        block_size: 0x20,
        user_addr: Some(0x50_0648),
        user_size: Some(0x10),
        state: "busy".into(),
        internal: None,
        container: false,
        origin: "lfh".into(),
        segment: None,
        subsegment: Some(0x50_0600),
        proof: "lfh_bitmap".into(),
        crt: Some(CrtBlockOut {
            block_use: "normal".into(),
            user_addr: 0x50_0668,
            user_size: 4,
            subtype: 0,
            request: 7,
            line: 12,
        }),
    };
    let out = HeapsOut {
        heap_count: 1,
        block_count: 1,
        refusals: vec![HeapRefusalOut { width: Some(64), at: None, ..refusal.clone() }],
        notes: vec![HeapNoteOut { code: "PE0167".into(), sentence: "a revision".into() }],
        place: Some(HeapPlaceOut {
            addr: 0x50_0700,
            kind: "gap".into(),
            heap: Some(heap.clone()),
            block: Some(block.clone()),
            gap: Some(HeapGapOut {
                start: 0x50_0700,
                end: 0x50_1000,
                kind: "unwalkable".into(),
                code: Some("PE0146".into()),
                sentence: Some("why".into()),
            }),
            refusal: Some(refusal.clone()),
        }),
        list: "heaps".into(),
        heaps: vec![HeapOut {
            heap,
            segments: 1,
            blocks: HeapBlockCounts { busy: 1, ..HeapBlockCounts::default() },
            gap_bytes: HeapGapBytes { unwalkable: 0x900, ..HeapGapBytes::default() },
            crt_debug_blocks: 1,
            refusals: vec![refusal],
        }],
        blocks: vec![block],
        total: 1,
        next_cursor: Some("cursor".into()),
    };
    let mut value = serde_json::to_value(&out).unwrap();
    // MCP-2: конверт кладёт сервер, а не структура инструмента.
    value["status"] = json!({ "state": "ok" });
    let mut errors = Vec::new();
    validate(&schemas["heaps"], &value, &schemas["heaps"], "$", &mut errors);
    assert!(
        errors.is_empty(),
        "a full heaps answer does not fit its schema:\n{}",
        errors.join("\n")
    );
}

/// F14: `exports` с полем `aliases` — у образов корпуса псевдонимов нет, и
/// поле в ответ не попадает; здесь — фикстура, у которой слот назван дважды,
/// и ответ с `aliases` сверяется со схемой.
async fn aliased_exports(
    live: &Live,
    schemas: &Map<String, Value>,
    seen: &mut BTreeSet<&'static str>,
) {
    let pe = pe_fixture::x64()
        .with_exports(vec![pe_fixture::Export { name: "Alpha", rva: pe_fixture::TEXT_RVA }])
        .with_export_alias(0, "Beta")
        .build();
    let file = std::env::temp_dir().join("vect-mcp-contract-aliased-export.dll");
    std::fs::write(&file, &pe).unwrap();
    let opened = checked(live, schemas, seen, "open", json!({ "path": file })).await;
    let _ = std::fs::remove_file(&file);
    let exports =
        checked(live, schemas, seen, "exports", json!({ "image": opened["image"] })).await;
    assert_eq!(exports["exports"][0]["aliases"], json!(["Beta"]), "{exports}");
}

/// Весь набор инструментов на одном образе корпуса.
async fn exercise(
    live: &Live,
    schemas: &Map<String, Value>,
    seen: &mut BTreeSet<&'static str>,
    exe: &Path,
    tag: &str,
) {
    let main = addr_of(exe, "main");
    let path = exe.display().to_string();

    let opened = checked(live, schemas, seen, "open", json!({ "path": path })).await;
    let image = opened["image"].as_str().unwrap().to_owned();
    // Живая схема действительно что-то требует: ответ без поля не проходит.
    let mut broken = opened.clone();
    broken.as_object_mut().unwrap().remove("image");
    broken["bits"] = json!("64");
    let mut errors = Vec::new();
    validate(&schemas["open"], &broken, &schemas["open"], "$", &mut errors);
    assert_eq!(errors.len(), 2, "the open schema should catch both defects: {errors:?}");
    let img = json!({ "image": image });
    let at = json!({ "image": image, "addr": main });

    checked(live, schemas, seen, "images", json!({})).await;
    checked(live, schemas, seen, "server_info", json!({})).await;
    checked(live, schemas, seen, "entry", img.clone()).await;
    checked(live, schemas, seen, "sections", img.clone()).await;
    checked(live, schemas, seen, "diagnostics", img.clone()).await;
    checked(live, schemas, seen, "imports", img.clone()).await;
    checked(live, schemas, seen, "exports", img.clone()).await;
    let strings = checked(
        live,
        schemas,
        seen,
        "strings",
        json!({ "image": image, "limit": 5, "with_xrefs": true, "kinds": ["ascii"] }),
    )
    .await;
    let s0 = &strings["items"][0];
    assert_eq!(s0["encoding"], "ascii", "{strings}");
    assert_eq!(s0["len_chars"], s0["len_bytes"], "{strings}");
    assert!(s0["xrefs"].is_u64(), "{strings}");
    checked(live, schemas, seen, "string_xrefs", json!({ "image": image, "addr": s0["addr"] }))
        .await;
    // MCP-2: у PE модулей и регионов нет — не ошибка, `not_applicable`.
    for tool in ["modules", "regions"] {
        let pe = checked(live, schemas, seen, tool, img.clone()).await;
        assert_eq!(pe["status"]["state"], "not_applicable", "{pe}");
        assert_eq!(pe["status"]["code"], "not_a_dump", "{pe}");
    }
    let st = checked(live, schemas, seen, "analysis_status", img.clone()).await;
    assert_eq!(st["phase"], "on_demand", "{st}");
    let cr = checked(live, schemas, seen, "code_regions", img.clone()).await;
    assert!(!cr["regions"].as_array().unwrap().is_empty(), "{cr}");
    let cls = checked(live, schemas, seen, "classes", img.clone()).await;
    assert_eq!(cls["coverage"], json!(["rtti", "p2"]), "{cls}");
    checked(live, schemas, seen, "vtables", img.clone()).await;
    checked(live, schemas, seen, "projects", json!({})).await;
    checked(live, schemas, seen, "samples_recent", json!({ "scope": "projectless" })).await;
    let bytes =
        checked(live, schemas, seen, "bytes", json!({ "image": image, "addr": main, "len": 4 }))
            .await;
    // `bytes` отдаёт сплошную строку, шаблон `find_bytes` — токены по байту.
    let packed = bytes["hex"].as_str().unwrap();
    let hex = (0..packed.len()).step_by(2).map(|i| &packed[i..i + 2]).collect::<Vec<_>>().join(" ");
    let found = checked(
        live,
        schemas,
        seen,
        "find_bytes",
        json!({ "image": image, "pattern": hex, "limit": 5 }),
    )
    .await;
    assert!(
        found["hits"].as_array().unwrap().iter().any(|h| h.as_u64() == Some(main)),
        "find_bytes {hex}: main {main:#x} not among {found}"
    );
    checked(live, schemas, seen, "functions", json!({ "image": image, "limit": 5 })).await;
    for tool in [
        "function",
        "cfg",
        "disasm",
        "vir",
        "xrefs",
        "callers",
        "callees",
        "signature",
        "frame",
        "high",
        "structure",
        "decompile",
        "deobf",
        "types",
    ] {
        checked(live, schemas, seen, tool, at.clone()).await;
    }
    checked(live, schemas, seen, "ssa", json!({ "image": image, "addr": main, "raw": false }))
        .await;
    checked(
        live,
        schemas,
        seen,
        "search",
        json!({ "image": image, "mode": "name", "query": "main" }),
    )
    .await;
    checked(live, schemas, seen, "census", json!({ "image": image, "intrinsics": false })).await;
    checked(live, schemas, seen, "ssa_census", json!({ "image": image, "states": 1 })).await;
    checked(live, schemas, seen, "perf", json!({ "limit": 5 })).await;

    // Проект: сохранить открытые образы в новый `.vectre`, открыть его,
    // записать имя и комментарий, закрыть.
    let vectre =
        std::env::temp_dir().join(format!("vect-mcp-contract-{}-{tag}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&vectre);
    let _guard = Guard(vectre.clone());
    let project = json!({ "path": vectre.display().to_string() });
    checked(live, schemas, seen, "project_save", project.clone()).await;
    checked(live, schemas, seen, "project_open", project).await;
    checked(
        live,
        schemas,
        seen,
        "rename",
        json!({ "image": image, "addr": main, "name": "contract_main" }),
    )
    .await;
    checked(
        live,
        schemas,
        seen,
        "set_comment",
        json!({ "image": image, "addr": main, "text": "contract" }),
    )
    .await;
    let made =
        checked(live, schemas, seen, "make_function", json!({ "image": image, "addr": main + 1 }))
            .await;
    assert_eq!(made["added"], true, "{made}");
    // MCP-2: знания с происхождением — имя и комментарий этого агента.
    let names =
        checked(live, schemas, seen, "names", json!({ "image": image, "names": "full" })).await;
    let n = &names["items"][0];
    assert_eq!((n["text"].as_str(), n["addr"].as_u64()), (Some("contract_main"), Some(main)));
    assert!(n["origin"].as_str().unwrap().starts_with("agent:"), "{names}");
    assert!(n["at_ms"].is_u64(), "{names}");
    let auto =
        checked(live, schemas, seen, "names", json!({ "image": image, "origin": "auto" })).await;
    assert!(auto["items"].as_array().unwrap().iter().all(|i| i["origin"] == "auto"), "{auto}");
    let notes = checked(live, schemas, seen, "comments", img.clone()).await;
    assert_eq!(notes["items"][0]["text"], "contract", "{notes}");
    let human =
        checked(live, schemas, seen, "comments", json!({ "image": image, "origin": "human" }))
            .await;
    assert_eq!(human["total"], 0, "{human}");
    let c1 = call(live, "decompile", at.clone()).await;
    let c2 = call(live, "decompile", at.clone()).await;
    assert!(text(&c1).contains("contract_main"), "{}", text(&c1));
    assert_eq!(text(&c1), text(&c2));
    assert_eq!(c1.structured_content, c2.structured_content);
    let samples = checked(live, schemas, seen, "project_samples", json!({})).await;
    let me = &samples["samples"][0];
    assert_eq!(me["image_id"], image.as_str(), "{samples}");
    assert_eq!(me["sha256"].as_str().map(str::len), Some(64), "{samples}");
    // MCP-1: кольцо изменений называет три записи; отмена своих правок.
    let ch = checked(live, schemas, seen, "changes", json!({ "limit": 10 })).await;
    assert!(ch["changes"].as_array().unwrap().len() >= 3, "{ch}");
    let undone = checked(live, schemas, seen, "undo_origin", json!({})).await;
    assert_eq!(undone["reverted"], 3, "{undone}");
    // MCP-2: печать C с именами проекта — из мемо, пока overlay тот же;
    // откат имени — новый ключ, имя ушло из текста.
    let after = call(live, "decompile", at.clone()).await;
    assert!(!text(&after).contains("contract_main"), "{}", text(&after));
    checked(live, schemas, seen, "project_close", json!({})).await;

    // Патч теми же байтами: журнал растёт, код не меняется.
    let patched =
        checked(live, schemas, seen, "patch", json!({ "image": image, "addr": main, "hex": hex }))
            .await;
    assert_eq!(patched["applied"], 4, "{patched}");
    let log = checked(live, schemas, seen, "patches", img.clone()).await;
    assert_eq!(log["patches"].as_array().unwrap().len(), 1, "{log}");

    checked(live, schemas, seen, "close", img).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_tool_answers_a_corpus_image_within_its_output_schema() {
    let x64 = corpus("calls-x64-O2.exe");
    let x86 = corpus("calls-x86-O2.exe");
    for exe in [&x64, &x86] {
        assert!(exe.is_file(), "{} is part of the repository", exe.display());
    }
    let live = start().await;
    let tools = live.client.list_all_tools().await.unwrap();
    let schemas: Map<String, Value> = tools
        .iter()
        .map(|t| {
            let schema =
                t.output_schema.as_ref().unwrap_or_else(|| panic!("{}: no schema", t.name));
            (t.name.to_string(), Value::Object((**schema).clone()))
        })
        .collect();
    for t in &tools {
        assert_eq!(
            t.input_schema.get("type").and_then(Value::as_str),
            Some("object"),
            "{}: input schema is not an object",
            t.name
        );
    }

    let mut seen = BTreeSet::new();
    exercise(&live, &schemas, &mut seen, &x64, "x64").await;
    exercise(&live, &schemas, &mut seen, &x86, "x86").await;
    aliased_exports(&live, &schemas, &mut seen).await;
    dump_heaps(&live, &schemas, &mut seen).await;

    // Строка таблицы содержимого есть у каждого инструмента списка (а не
    // только у вызванных) — и в схеме каждого `Text`-инструмента есть `text`.
    for t in &tools {
        if matches!(payload(&t.name), Payload::Text) {
            let props = &schemas[t.name.as_ref()]["properties"];
            assert!(props.get("text").is_some(), "{}: `text` is not in the output schema", t.name);
        }
    }
    classes_shapes(&live, &schemas, &mut seen).await;
    let listed: BTreeSet<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    let missing: Vec<&&str> = listed.iter().filter(|n| !seen.contains(**n)).collect();
    assert!(missing.is_empty(), "tools without a contract case: {missing:?}");
}

/// MCP-2: `class` и `virtual_call` на образе корпуса без C++: класса нет —
/// отказ с текстом; `call [reg+N]` образа `fptr -Od` (вызов через поле
/// структуры) — ответ открыт (получатель неизвестен, RTTI нет), без
/// кандидатов. Полные формы сверяются со схемой на собранных вручную
/// ответах (C++ в корпусе нет; классы настоящих DLL — `tools_test`).
async fn classes_shapes(
    live: &Live,
    schemas: &Map<String, Value>,
    seen: &mut BTreeSet<&'static str>,
) {
    let exe = corpus("fptr-x64-Od.exe");
    let image = common::open(live, exe.to_str().unwrap()).await;
    let none = call(live, "class", json!({ "image": image, "name": "Nope" })).await;
    assert_eq!(none.is_error, Some(true), "{}", text(&none));
    // Первый `call [reg+N]` по дизассемблеру функций образа.
    let funcs = call(live, "functions", json!({ "image": image, "limit": 200 })).await;
    let mut sites = Vec::new();
    for f in funcs.structured_content.unwrap()["items"].as_array().unwrap() {
        let d = call(live, "disasm", json!({ "image": image, "addr": f["addr"] })).await;
        for b in d.structured_content.unwrap()["blocks"].as_array().unwrap() {
            for i in b["insns"].as_array().unwrap() {
                let t = i["text"].as_str().unwrap().to_owned();
                if t.starts_with("call ") && t.contains('[') && !t.contains("rip") {
                    sites.push((i["addr"].as_u64().unwrap(), t));
                }
            }
        }
    }
    let mut site = None;
    for (addr, _) in &sites {
        let r = call(live, "virtual_call", json!({ "image": image, "addr": addr })).await;
        if r.is_error != Some(true) {
            site = Some(*addr);
            break;
        }
    }
    let site = site.unwrap_or_else(|| panic!("no call [reg+N] among {sites:?}"));
    let vc =
        checked(live, schemas, seen, "virtual_call", json!({ "image": image, "addr": site })).await;
    assert_eq!(vc["completeness"], "open", "{vc}");
    assert!(
        vc["reasons"].as_array().unwrap().iter().any(|r| r["code"] == "unknown_receiver"),
        "{vc}"
    );
    let not_a_call = call(live, "virtual_call", json!({ "image": image, "addr": site + 1 })).await;
    assert_eq!(not_a_call.is_error, Some(true), "{}", text(&not_a_call));

    use vect_mcp::tools::args::*;
    let class = ClassOut {
        class_key: Some("52434c53".into()),
        key_refusal: None,
        name: "Foo".into(),
        raw_name: Some(".?AVFoo@@".into()),
        tier: "proven".into(),
        source: "rtti+rttiless".into(),
        abi: Some("msvc".into()),
        vtables: vec![0x1000],
        bases: vec!["52434c54".into()],
        derived: 1,
    };
    let detail = ClassDetailOut {
        module: 0x40_0000,
        class,
        slots: vec![SlotOut2 {
            vtable: 0x1000,
            index: 0,
            addr: 0x1000,
            target: 0x2000,
            name: Some("Foo::f".into()),
            slot_kind: "function_entry".into(),
            symbol: None,
        }],
        proof: vec!["why".into()],
        derived: vec!["52434c55".into()],
    };
    let mut value = serde_json::to_value(&detail).unwrap();
    value["status"] = json!({ "state": "ok" });
    let mut errors = Vec::new();
    validate(&schemas["class"], &value, &schemas["class"], "$", &mut errors);
    assert!(
        errors.is_empty(),
        "a full class answer does not fit its schema:\n{}",
        errors.join("\n")
    );
    seen.insert("class");
    call(live, "close", json!({ "image": image })).await;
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

/// GUI-хост (MG-5, поддельный GUI `testkit::FakeGuiLink`): у каждого
/// инструмента его `tools/list` есть строка [`payload`] и объектная входная
/// схема, у `Text`-инструментов в схеме ответа — `text`; инструменты вида
/// `gui_*` отвечают в пределах своей схемы.
#[tokio::test(flavor = "multi_thread")]
async fn every_gui_host_tool_has_a_payload_row_and_gui_tools_fit_their_schemas() {
    let exe = corpus("calls-x64-O2.exe");
    let link = vect_mcp::testkit::FakeGuiLink::new();
    let ws = std::sync::Arc::new(vect_mcp::Workspace::gui(link.clone()));
    let live = common::start_server(
        vect_mcp::VectServer::new(ws),
        vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
        rmcp::model::ClientCapabilities::default(),
    )
    .await;
    link.open_tab(&exe).unwrap();
    let tools = live.client.list_all_tools().await.unwrap();
    let schemas: Map<String, Value> = tools
        .iter()
        .map(|t| {
            let schema =
                t.output_schema.as_ref().unwrap_or_else(|| panic!("{}: no schema", t.name));
            (t.name.to_string(), Value::Object((**schema).clone()))
        })
        .collect();
    for t in &tools {
        assert_eq!(
            t.input_schema.get("type").and_then(Value::as_str),
            Some("object"),
            "{}: input schema is not an object",
            t.name
        );
        if matches!(payload(&t.name), Payload::Text) {
            let props = &schemas[t.name.as_ref()]["properties"];
            assert!(props.get("text").is_some(), "{}: `text` is not in the output schema", t.name);
        }
    }

    let mut seen = BTreeSet::new();
    let main = addr_of(&exe, "main");
    checked(&live, &schemas, &mut seen, "images", json!({})).await;
    let now = checked(&live, &schemas, &mut seen, "gui_context", json!({})).await;
    assert_eq!(now["current"]["image"], "calls-x64-O2.exe", "{now}");
    let since = now["view_version"].clone();
    let idle = checked(
        &live,
        &schemas,
        &mut seen,
        "gui_context",
        json!({ "since": since, "timeout_ms": 0 }),
    )
    .await;
    assert_eq!(idle["changed"], false, "{idle}");
    let img = json!({ "image": "img1", "addr": main });
    checked(&live, &schemas, &mut seen, "gui_goto", img.clone()).await;
    checked(
        &live,
        &schemas,
        &mut seen,
        "gui_goto",
        json!({ "image": "img1", "addr": main, "activate": false }),
    )
    .await;
    let lit = checked(
        &live,
        &schemas,
        &mut seen,
        "gui_highlight",
        json!({ "image": "img1", "addrs": [main, main + 1] }),
    )
    .await;
    assert_eq!(lit["count"], 2, "{lit}");
    let ctx = checked(&live, &schemas, &mut seen, "gui_context", json!({})).await;
    assert_eq!(ctx["current"]["highlights"], 2, "{ctx}");
    checked(&live, &schemas, &mut seen, "gui_focus", json!({ "image": "img1" })).await;
    checked(
        &live,
        &schemas,
        &mut seen,
        "gui_message",
        json!({ "text": "contract", "level": "warn" }),
    )
    .await;
    // MCP-2: открыть вкладку, попросить закрыть (человек решает), пауза
    // автоанализа; знания вкладки проекта.
    let other = corpus("calls-x86-O2.exe");
    let opened = checked(
        &live,
        &schemas,
        &mut seen,
        "gui_open",
        json!({ "path": other.display().to_string(), "into_project": true }),
    )
    .await;
    assert!(opened["warning"].as_str().unwrap().contains("SCR-2"), "{opened}");
    let other_id = opened["image"].as_str().unwrap().to_owned();
    let asked =
        checked(&live, &schemas, &mut seen, "close_request", json!({ "image": other_id })).await;
    assert_eq!(asked["decision"], "pending", "{asked}");
    assert_eq!(asked["status"]["state"], "pending", "{asked}");
    let ticket = asked["ticket"].as_u64().unwrap();
    assert_eq!(asked["status"]["ticket"], ticket.to_string(), "{asked}");
    link.decide_close(ticket, true);
    let decided =
        checked(&live, &schemas, &mut seen, "close_status", json!({ "ticket": ticket })).await;
    assert_eq!(decided["decision"], "approved", "{decided}");
    let paused = checked(
        &live,
        &schemas,
        &mut seen,
        "analysis_control",
        json!({ "image": "img1", "action": "pause" }),
    )
    .await;
    assert_eq!((paused["paused"].as_bool(), paused["changed"].as_bool()), (Some(true), Some(true)));
    let status = call(&live, "analysis_status", json!({ "image": "img1" })).await;
    assert_eq!(status.structured_content.unwrap()["paused"], true);
    for name in vect_mcp::GUI_ONLY {
        assert!(seen.contains(name), "{name}: no GUI-host contract case");
    }
}

/// LST-2: в структуре `disasm` рядом с `text` — `framed`, тот же текст с
/// именами кадра (`[ebp+arg_0]`), только у инструкций, чьё смещение кадр
/// доказал; `text` и текстовый блок — машинный текст, как до LST-2.
#[tokio::test(flavor = "multi_thread")]
async fn disasm_names_the_frame_beside_the_machine_text() {
    let path = corpus("calls-x86-Od.exe");
    let live = start().await;
    let image = common::open(&live, path.to_str().unwrap()).await;
    let funcs = call(&live, "functions", json!({ "image": image, "limit": 50 })).await;
    let items = funcs.structured_content.unwrap()["items"].as_array().unwrap().clone();
    let mut framed = 0;
    for f in items {
        let d = call(&live, "disasm", json!({ "image": image, "addr": f["addr"] })).await;
        assert!(!text(&d).contains("arg_") && !text(&d).contains("var_"), "{}", text(&d));
        let d = d.structured_content.unwrap();
        for b in d["blocks"].as_array().unwrap() {
            for i in b["insns"].as_array().unwrap() {
                let Some(named) = i.get("framed") else { continue };
                let (named, raw) = (named.as_str().unwrap(), i["text"].as_str().unwrap());
                assert_ne!(named, raw);
                assert!(named.contains("arg_") || named.contains("var_"), "{named}");
                assert!(!raw.contains("arg_") && !raw.contains("var_"), "{raw}");
                framed += 1;
            }
        }
    }
    assert!(framed > 0, "x86 -Od reads its arguments through ebp");
}

/// MCP-02: `tools/list` объясняет оба числа `signature` и пример с дырами —
/// в описании инструмента и в описаниях полей схемы ответа.
#[tokio::test(flavor = "multi_thread")]
async fn signature_tells_min_arity_from_confirmed_params_in_tools_list() {
    let live = start().await;
    let tools = live.client.list_all_tools().await.unwrap();
    let sig = tools.iter().find(|t| t.name == "signature").unwrap();
    let d = sig.description.as_deref().unwrap();
    assert!(d.contains("min_arity") && d.contains("confirmed_params") && d.contains("дыры"), "{d}");
    let schema = Value::Object((**sig.output_schema.as_ref().unwrap()).clone());
    for f in ["confirmed", "min_arity", "confirmed_params"] {
        let desc = schema["properties"][f]["description"].as_str().unwrap_or_default();
        assert!(!desc.is_empty(), "{f}: no description in the output schema");
    }
    assert!(
        schema["properties"]["confirmed"]["description"]
            .as_str()
            .unwrap()
            .contains("confirmed_params` = 1"),
        "{schema}"
    );
}
