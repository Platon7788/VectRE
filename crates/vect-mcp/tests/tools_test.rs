//! Инструменты через живой сервер: список с `outputSchema`,
//! `open`/`close`/`images`, ошибки как `invalid_params`, пагинация,
//! нетекстовые инструменты против `vect_image::Image` и друг друга,
//! ресурсы — тот же текст, что у инструментов.

mod common;
#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;
#[path = "../../vect-db/tests/helpers/pe_fixture.rs"]
mod pe_fixture;

use common::{call, entry, open, start, text, try_call};
use rmcp::ServiceError;
use rmcp::model::{ErrorCode, ReadResourceRequestParams, ResourceContents};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

fn notepad() -> Option<&'static str> {
    std::path::Path::new(NOTEPAD).exists().then_some(NOTEPAD).or_else(|| {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        None
    })
}

fn invalid_params(e: ServiceError) -> String {
    match e {
        ServiceError::McpError(e) => {
            assert_eq!(e.code, ErrorCode::INVALID_PARAMS, "{e:?}");
            e.message.into_owned()
        }
        other => panic!("not a tool error: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_lists_its_tools_each_with_an_output_schema() {
    let live = start().await;
    let tools = live.client.list_all_tools().await.unwrap();
    let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "bytes",
            "callees",
            "callers",
            "census",
            "cfg",
            "close",
            "decompile",
            "deobf",
            "disasm",
            "entry",
            "exports",
            "find_bytes",
            "frame",
            "function",
            "functions",
            "high",
            "images",
            "imports",
            "make_function",
            "open",
            "patch",
            "patches",
            "perf",
            "project_close",
            "project_open",
            "project_save",
            "rename",
            "search",
            "sections",
            "set_comment",
            "signature",
            "ssa",
            "ssa_census",
            "strings",
            "structure",
            "types",
            "vir",
            "xrefs",
        ]
    );
    for t in &tools {
        assert!(t.output_schema.is_some(), "{} has no output schema", t.name);
        assert!(t.description.as_deref().is_some_and(|d| !d.is_empty()), "{}", t.name);
    }
    let info = live.client.peer_info().expect("server info");
    let instructions = info.instructions.as_deref().expect("instructions");
    assert!(instructions.starts_with("VectRE"));
    // Одно предложение за другим: переносы строк литерала не должны
    // просачиваться в текст пробелами.
    assert!(!instructions.contains("  "), "{instructions:?}");
    assert!(info.capabilities.resources.is_some(), "resources capability");
    assert!(info.capabilities.supports_tasks(), "tasks extension");
}

#[tokio::test(flavor = "multi_thread")]
async fn open_images_close_round_trip() {
    let Some(path) = notepad() else { return };
    let live = start().await;

    let empty = call(&live, "images", serde_json::json!({})).await;
    assert_eq!(text(&empty), "no images open\n");
    assert_eq!(empty.structured_content.unwrap()["images"].as_array().unwrap().len(), 0);

    let opened = call(&live, "open", serde_json::json!({ "path": path })).await;
    let o = opened.structured_content.clone().unwrap();
    assert_eq!(o["image"], "img1");
    assert_eq!(o["path"], path);
    assert_eq!(o["bits"], 64);
    assert!(o["base"].as_u64().unwrap() > 0);
    assert!(o["entry"].as_u64().unwrap() > o["base"].as_u64().unwrap());
    let sections = o["sections"].as_array().unwrap();
    assert!(sections.iter().any(|s| s["name"] == ".text" && s["executable"] == true));
    let text = text(&opened);
    assert!(text.starts_with(&format!("img1: {path}: 64-bit, base ")), "{text}");
    assert!(text.ends_with(&format!("{} sections", sections.len())), "{text}");

    // Тот же путь — тот же идентификатор.
    assert_eq!(open(&live, path).await, "img1");

    let listed = call(&live, "images", serde_json::json!({})).await;
    assert_eq!(common::text(&listed), format!("img1: {path}: 64-bit, 0 patches\n"));
    let l = listed.structured_content.unwrap();
    assert_eq!(l["images"][0]["image"], "img1");
    assert_eq!(l["images"][0]["patches"], 0);

    let closed = call(&live, "close", serde_json::json!({ "image": "img1" })).await;
    assert_eq!(common::text(&closed), "closed img1");
    assert_eq!(closed.structured_content.unwrap(), serde_json::json!({ "image": "img1" }));

    let again = try_call(&live, "close", serde_json::json!({ "image": "img1" })).await;
    assert_eq!(invalid_params(again.unwrap_err()), "no such image: img1");
    let gone = try_call(&live, "functions", serde_json::json!({ "image": "img1" })).await;
    assert_eq!(invalid_params(gone.unwrap_err()), "no such image: img1");

    // Заново открытый — под новым номером, сервер жив.
    assert_eq!(open(&live, path).await, "img2");
}

#[tokio::test(flavor = "multi_thread")]
async fn opening_what_is_not_a_pe_is_invalid_params_with_the_kernel_text() {
    let live = start().await;
    let missing = r"C:\definitely\not\here.exe";
    let e = try_call(&live, "open", serde_json::json!({ "path": missing })).await;
    let msg = invalid_params(e.unwrap_err());
    assert!(msg.starts_with(&format!("reading {missing}: ")), "{msg}");

    let file = std::env::temp_dir().join("vect-mcp-tools-not-a-pe.bin");
    std::fs::write(&file, b"MZ but nothing else").unwrap();
    let shown = file.to_string_lossy().into_owned();
    let e = try_call(&live, "open", serde_json::json!({ "path": shown })).await;
    let msg = invalid_params(e.unwrap_err());
    assert!(msg.starts_with(&format!("parsing {shown}: not a usable PE image")), "{msg}");
    let _ = std::fs::remove_file(&file);

    // Сервер отвечает дальше.
    let empty = call(&live, "images", serde_json::json!({})).await;
    assert_eq!(text(&empty), "no images open\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn functions_paginate_by_cursor_and_a_foreign_cursor_is_refused() {
    let Some(path) = notepad() else { return };
    let live = start().await;
    let image = open(&live, path).await;

    let first = call(&live, "functions", serde_json::json!({ "image": image, "limit": 100 })).await;
    let s = first.structured_content.clone().unwrap();
    let total = s["total"].as_u64().unwrap() as usize;
    assert!(total > 100, "notepad64 has {total} functions");
    assert_eq!(s["items"].as_array().unwrap().len(), 100);
    assert!(s["next_cursor"].is_string(), "{s}");
    // Текст страницы — принтер `functions` над её адресами.
    assert!(text(&first).contains(", 100 functions\n"), "{}", text(&first));
    // Размер и имя есть только там, где есть `.pdata` и экспорт.
    assert!(s["items"].as_array().unwrap().iter().any(|i| i["size"].is_u64()));

    let mut seen: Vec<u64> = Vec::new();
    let mut cursor = None::<String>;
    let mut pages = 0;
    loop {
        let mut args = serde_json::json!({ "image": image, "limit": 100 });
        if let Some(c) = &cursor {
            args["cursor"] = serde_json::Value::String(c.clone());
        }
        let page = call(&live, "functions", args).await;
        let s = page.structured_content.unwrap();
        assert_eq!(s["total"].as_u64().unwrap() as usize, total);
        seen.extend(s["items"].as_array().unwrap().iter().map(|i| i["addr"].as_u64().unwrap()));
        pages += 1;
        match s["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    assert_eq!(pages, total.div_ceil(100));
    assert_eq!(seen.len(), total);
    let mut dedup = seen.clone();
    dedup.sort_unstable();
    dedup.dedup();
    assert_eq!(dedup.len(), total, "no address twice");

    // Без `limit` — 500 за раз: notepad64 умещается целиком.
    let all = call(&live, "functions", serde_json::json!({ "image": image })).await;
    let s = all.structured_content.unwrap();
    assert_eq!(s["items"].as_array().unwrap().len(), total.min(500));

    // Курсор от другой версии списка (патч — задача 5; здесь он собран
    // руками) — `invalid_params`; мусор — тоже.
    let scope = format!("functions/{image}");
    let foreign = vect_mcp::tools::cursor::Cursor::at(&scope, 100, 7).encode();
    let e = try_call(&live, "functions", serde_json::json!({ "image": image, "cursor": foreign }))
        .await;
    let msg = invalid_params(e.unwrap_err());
    assert!(msg.starts_with("stale cursor"), "{msg}");
    let e =
        try_call(&live, "functions", serde_json::json!({ "image": image, "cursor": "??" })).await;
    let msg = invalid_params(e.unwrap_err());
    assert!(msg.starts_with("bad cursor"), "{msg}");
    // `limit: 0` — пустая страница с курсором на то же место, петля для
    // клиента: отвергается у всех трёх.
    for (tool, extra) in [("functions", ""), ("strings", ""), ("find_bytes", "48 8b")] {
        let mut args = serde_json::json!({ "image": image, "limit": 0 });
        if !extra.is_empty() {
            args["pattern"] = serde_json::Value::String(extra.to_owned());
        }
        let e = try_call(&live, tool, args).await;
        assert_eq!(invalid_params(e.unwrap_err()), "limit must be at least 1, got 0", "{tool}");
    }
    // `states: 0` у `ssa_census` — того же рода: перепись ни о чём.
    let e = try_call(&live, "ssa_census", serde_json::json!({ "image": image, "states": 0 })).await;
    assert_eq!(invalid_params(e.unwrap_err()), "states must be at least 1, got 0");
    // RV-H 33: курсор привязан к инструменту, образу и аргументам.
    // Курсор `functions` у `strings` и `find_bytes`, курсор `strings` с
    // другим `min_len`, курсор другого образа — отказ с тем, чей он.
    let page = call(&live, "functions", serde_json::json!({ "image": image, "limit": 3 })).await;
    let next = page.structured_content.unwrap()["next_cursor"].as_str().unwrap().to_owned();
    for (tool, args) in [
        ("strings", serde_json::json!({ "image": image, "cursor": next })),
        ("find_bytes", serde_json::json!({ "image": image, "pattern": "48 8b", "cursor": next })),
    ] {
        let msg = invalid_params(try_call(&live, tool, args).await.unwrap_err());
        assert!(
            msg.starts_with(&format!("cursor was issued for functions/{image}, not for {tool}/")),
            "{msg}"
        );
    }
    let strings = call(&live, "strings", serde_json::json!({ "image": image, "limit": 3 })).await;
    let next = strings.structured_content.unwrap()["next_cursor"].as_str().unwrap().to_owned();
    let msg = invalid_params(
        try_call(
            &live,
            "strings",
            serde_json::json!({ "image": image, "min_len": 9, "cursor": next }),
        )
        .await
        .unwrap_err(),
    );
    assert!(msg.contains("min_len=5, not for strings/") && msg.contains("min_len=9"), "{msg}");
    // Тот же шаблон, набранный иначе, — тот же запрос.
    let first = call(
        &live,
        "find_bytes",
        serde_json::json!({ "image": image, "pattern": "cc cc", "limit": 1 }),
    )
    .await;
    let next = first.structured_content.unwrap()["next_cursor"].as_str().unwrap().to_owned();
    call(
        &live,
        "find_bytes",
        serde_json::json!({ "image": image, "pattern": "CC  cc", "limit": 1, "cursor": next }),
    )
    .await;
    let other = open(&live, r"C:\Windows\System32\kernel32.dll").await;
    if other != image {
        let msg = invalid_params(
            try_call(
                &live,
                "functions",
                serde_json::json!({ "image": other, "cursor": page_cursor(&live, &image).await }),
            )
            .await
            .unwrap_err(),
        );
        assert!(
            msg.starts_with(&format!(
                "cursor was issued for functions/{image}, not for functions/{other}"
            )),
            "{msg}"
        );
    }
    // `limit` с потолком: больше `MAX_LIMIT` — `invalid_params`, и схема
    // аргумента его объявляет.
    let max = vect_mcp::tools::MAX_LIMIT;
    for tool in ["functions", "strings", "find_bytes"] {
        let mut args = serde_json::json!({ "image": image, "limit": max + 1 });
        if tool == "find_bytes" {
            args["pattern"] = serde_json::json!("48 8b");
        }
        let msg = invalid_params(try_call(&live, tool, args).await.unwrap_err());
        assert_eq!(msg, format!("limit must be at most {max}, got {}", max + 1), "{tool}");
    }
    let tools = live.client.list_all_tools().await.unwrap();
    for t in
        tools.iter().filter(|t| ["functions", "strings", "find_bytes"].contains(&t.name.as_ref()))
    {
        let limit = &t.input_schema["properties"]["limit"];
        assert_eq!(limit["maximum"], serde_json::json!(max), "{}: {limit}", t.name);
    }
}

/// Курсор второй страницы `functions` образа `image`.
async fn page_cursor(live: &common::Live, image: &str) -> String {
    let page = call(live, "functions", serde_json::json!({ "image": image, "limit": 1 })).await;
    page.structured_content.unwrap()["next_cursor"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn disasm_cfg_function_callers_and_callees_agree() {
    let Some(path) = notepad() else { return };
    let live = start().await;
    let image = open(&live, path).await;
    let addr = entry(&live, &image).await;
    let args = serde_json::json!({ "image": image, "addr": addr });

    let cfg = call(&live, "cfg", args.clone()).await;
    let cfg = cfg.structured_content.unwrap();
    let disasm = call(&live, "disasm", args.clone()).await;
    let d = disasm.structured_content.clone().unwrap();
    let blocks = d["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), cfg["blocks"].as_array().unwrap().len());
    assert_eq!(cfg["entry"].as_u64().unwrap(), addr);
    // Листинг — по возрастанию адреса; входной блок помечен `*`.
    let starts: Vec<u64> = blocks.iter().map(|b| b["start"].as_u64().unwrap()).collect();
    assert!(starts.windows(2).all(|w| w[0] < w[1]));
    assert!(text(&disasm).contains(&format!("* {addr:#x}..")), "{}", text(&disasm));
    for b in blocks {
        let insns = b["insns"].as_array().unwrap();
        assert!(!insns.is_empty());
        for i in insns {
            assert!(i["bytes"].as_str().unwrap().len() % 2 == 0);
            assert!(!i["text"].as_str().unwrap().is_empty());
        }
    }
    // Преемники и предшественники CFG — обратны друг другу.
    for b in cfg["blocks"].as_array().unwrap() {
        let start = b["start"].as_u64().unwrap();
        for s in b["succs"].as_array().unwrap() {
            let target = cfg["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["start"] == *s)
                .unwrap_or_else(|| panic!("successor {s} is a block"));
            assert!(target["preds"].as_array().unwrap().contains(&serde_json::json!(start)));
        }
    }

    let function = call(&live, "function", args.clone()).await;
    let f = function.structured_content.unwrap();
    assert_eq!(f["blocks"].as_u64().unwrap() as usize, blocks.len());
    assert!(f["bounds"]["start"] == addr, "{f}");
    let callees = call(&live, "callees", args.clone()).await;
    assert_eq!(callees.structured_content.clone().unwrap()["items"], f["callees"]);
    assert!(text(&callees).starts_with(&format!("{addr:#x}: ")), "{}", text(&callees));

    // Симметрия на первых 20 функциях.
    let all = call(&live, "functions", serde_json::json!({ "image": image, "limit": 20 })).await;
    let items = all.structured_content.unwrap()["items"].clone();
    let mut edges = 0;
    for item in items.as_array().unwrap() {
        let f = item["addr"].as_u64().unwrap();
        let out = call(&live, "callees", serde_json::json!({ "image": image, "addr": f })).await;
        for c in out.structured_content.unwrap()["items"].as_array().unwrap() {
            let back =
                call(&live, "callers", serde_json::json!({ "image": image, "addr": c })).await;
            assert!(
                back.structured_content.unwrap()["items"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!(f)),
                "{c} does not list {f:#x} as a caller"
            );
            edges += 1;
        }
        let inn = call(&live, "callers", serde_json::json!({ "image": image, "addr": f })).await;
        for c in inn.structured_content.unwrap()["items"].as_array().unwrap() {
            let fwd =
                call(&live, "callees", serde_json::json!({ "image": image, "addr": c })).await;
            assert!(
                fwd.structured_content.unwrap()["items"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!(f)),
                "{c} does not list {f:#x} as a callee"
            );
        }
    }
    assert!(edges > 0, "the first 20 functions call somebody");
}

#[tokio::test(flavor = "multi_thread")]
async fn bytes_strings_imports_find_bytes_and_headers_match_the_image() {
    let Some(path) = notepad() else { return };
    let live = start().await;
    let image = open(&live, path).await;
    let addr = entry(&live, &image).await;
    let file = std::fs::read(path).unwrap();
    let img = vect_image::Image::open(&file).unwrap();

    // `bytes` точки входа — те же, что видит `PageSource` (здесь — образ:
    // патчей нет).
    let got =
        call(&live, "bytes", serde_json::json!({ "image": image, "addr": addr, "len": 16 })).await;
    let b = got.structured_content.clone().unwrap();
    let expect = vect_mcp::tools::hex(&img.bytes_at(addr, 16).unwrap());
    assert_eq!(b["hex"], expect);
    assert_eq!(b["addr"], addr);
    assert!(text(&got).starts_with(&format!("{addr:#018x}  {} ", &expect[..2])), "{}", text(&got));
    // Заголовок DOS — не код, читается из образа.
    let got =
        call(&live, "bytes", serde_json::json!({ "image": image, "addr": img.base(), "len": 2 }))
            .await;
    assert_eq!(got.structured_content.unwrap()["hex"], "4d5a");
    // Через границу секции `.text` — сколько есть, без паники.
    let text_end = img.sections().iter().find(|s| s.name == ".text").unwrap().end;
    let got = call(
        &live,
        "bytes",
        serde_json::json!({ "image": image, "addr": text_end - 8, "len": 32 }),
    )
    .await;
    let hex = got.structured_content.unwrap()["hex"].as_str().unwrap().to_owned();
    assert_eq!(hex, vect_mcp::tools::hex(&img.bytes_at(text_end - 8, 32).unwrap()));
    // Последние байты образа: что есть — отдаётся, хвост за концом — `??`
    // и в `missing` (RV-H 23: прежде он молча отрезался).
    let end = img.end();
    let got =
        call(&live, "bytes", serde_json::json!({ "image": image, "addr": end - 4, "len": 16 }))
            .await;
    let s = got.structured_content.unwrap();
    assert_eq!(
        s["hex"],
        vect_mcp::tools::hex(&img.bytes_at(end - 4, 4).unwrap()) + &"??".repeat(12)
    );
    assert_eq!(s["missing"], serde_json::json!([{ "start": end, "end": end + 12 }]));
    // Вне образа — отказ; `len` вне 1..=4096 — `invalid_params`.
    let got =
        call(&live, "bytes", serde_json::json!({ "image": image, "addr": 0x10, "len": 4 })).await;
    assert_eq!(got.is_error, Some(true));
    for len in [0, 4097] {
        let e = try_call(
            &live,
            "bytes",
            serde_json::json!({ "image": image, "addr": addr, "len": len }),
        )
        .await;
        assert!(invalid_params(e.unwrap_err()).starts_with("len must be 1..=4096"));
    }

    // `strings` содержит `Notepad`.
    let got = call(
        &live,
        "strings",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    let s = got.structured_content.unwrap();
    let items = s["items"].as_array().unwrap();
    assert_eq!(items.len(), s["total"].as_u64().unwrap() as usize);
    assert!(items.iter().any(|i| i["text"].as_str().unwrap().contains("Notepad")), "no Notepad");
    assert!(items.iter().all(|i| i["text"].as_str().unwrap().len() >= 5));
    assert!(
        items.iter().any(|i| i["kind"] == "utf16") && items.iter().any(|i| i["kind"] == "ascii")
    );
    let longer = call(
        &live,
        "strings",
        serde_json::json!({ "image": image, "min_len": 20, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    let l = longer.structured_content.clone().unwrap();
    assert!(l["total"].as_u64().unwrap() < s["total"].as_u64().unwrap());
    assert!(text(&longer).contains("strings of 20+ characters"), "{}", text(&longer));

    // `imports` содержит `GetProcAddress` — из KERNEL32 или из API-set.
    let got = call(&live, "imports", serde_json::json!({ "image": image })).await;
    let imports = got.structured_content.clone().unwrap()["imports"].clone();
    let gpa = imports
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "GetProcAddress")
        .expect("GetProcAddress is imported");
    let dll = gpa["dll"].as_str().unwrap();
    assert!(
        dll.eq_ignore_ascii_case("KERNEL32.dll")
            || dll.starts_with("api-ms-win-core-libraryloader"),
        "{dll}"
    );
    assert!(text(&got).contains("!GetProcAddress\n"));
    assert_eq!(imports.as_array().unwrap().len(), img.imports_slice().len());

    // `find_bytes` по первым четырём байтам точки входа находит её.
    let pattern = img
        .bytes_at(addr, 4)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let got = call(
        &live,
        "find_bytes",
        serde_json::json!({ "image": image, "pattern": pattern, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    let f = got.structured_content.unwrap();
    assert!(f["hits"].as_array().unwrap().contains(&serde_json::json!(addr)), "{f}");
    assert_eq!(f["hits"].as_array().unwrap().len(), f["total"].as_u64().unwrap() as usize);
    let e =
        try_call(&live, "find_bytes", serde_json::json!({ "image": image, "pattern": "zz" })).await;
    assert!(invalid_params(e.unwrap_err()).starts_with("bad token"));
    // Пагинация — как у `functions`.
    let one = call(
        &live,
        "find_bytes",
        serde_json::json!({ "image": image, "pattern": "48 8b", "limit": 1 }),
    )
    .await;
    let o = one.structured_content.unwrap();
    assert_eq!(o["hits"].as_array().unwrap().len(), 1);
    assert!(o["next_cursor"].is_string());

    // `sections`/`entry`/`exports` — как у `vect_image::Image`.
    let got = call(&live, "sections", serde_json::json!({ "image": image })).await;
    let sections = got.structured_content.unwrap()["sections"].clone();
    let expect: Vec<serde_json::Value> = img
        .sections()
        .iter()
        .map(|s| serde_json::json!({ "name": s.name, "start": s.start, "end": s.end, "executable": s.executable }))
        .collect();
    assert_eq!(sections, serde_json::Value::Array(expect));
    let got = call(&live, "entry", serde_json::json!({ "image": image })).await;
    assert_eq!(got.structured_content.clone().unwrap()["addr"], img.entry_point().unwrap());
    assert_eq!(text(&got), format!("entry {:#x}\n", img.entry_point().unwrap()));
    let got = call(&live, "exports", serde_json::json!({ "image": image })).await;
    let exports = got.structured_content.unwrap()["exports"].clone();
    let expect: Vec<serde_json::Value> = img
        .exports_slice()
        .iter()
        .map(|e| serde_json::json!({ "name": e.name, "addr": e.addr, "ordinal": e.ordinal }))
        .collect();
    assert_eq!(exports, serde_json::Value::Array(expect));
}

#[tokio::test(flavor = "multi_thread")]
async fn resources_list_the_images_and_read_what_the_tools_print() {
    let Some(path) = notepad() else { return };
    let live = start().await;

    let templates = live.client.list_all_resource_templates().await.unwrap();
    let mut uris: Vec<&str> = templates.iter().map(|t| t.uri_template.as_str()).collect();
    uris.sort_unstable();
    assert_eq!(
        uris,
        [
            "vectre://{image}/disasm/{addr}",
            "vectre://{image}/function/{addr}",
            "vectre://{image}/ssa/{addr}"
        ]
    );
    assert!(live.client.list_all_resources().await.unwrap().is_empty());

    let image = open(&live, path).await;
    let resources = live.client.list_all_resources().await.unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0].uri, format!("vectre://{image}"));
    assert_eq!(resources[0].name, path);
    // Всё, что перечислено, читается: образ — его строка из `images` и
    // текст `sections`.
    for r in &resources {
        let read = live.client.read_resource(ReadResourceRequestParams::new(r.uri.clone())).await;
        let read = read.unwrap_or_else(|e| panic!("{} is listed but not readable: {e:?}", r.uri));
        let ResourceContents::TextResourceContents { uri: u, text: t, .. } = &read.contents[0]
        else {
            panic!("{}: not text", r.uri)
        };
        assert_eq!(u, &r.uri);
        let images = text(&call(&live, "images", serde_json::json!({})).await);
        let sections = text(&call(&live, "sections", serde_json::json!({ "image": image })).await);
        assert_eq!(t, &(images + &sections), "{}", r.uri);
    }
    let e = live.client.read_resource(ReadResourceRequestParams::new("vectre://img99")).await;
    assert_eq!(invalid_params(e.unwrap_err()), "no such image: img99");

    let addr = entry(&live, &image).await;
    let args = serde_json::json!({ "image": image, "addr": addr });
    for (kind, tool) in [("function", "function"), ("disasm", "disasm"), ("ssa", "ssa")] {
        let expect = text(&call(&live, tool, args.clone()).await);
        let uri = format!("vectre://{image}/{kind}/{addr:#x}");
        let read =
            live.client.read_resource(ReadResourceRequestParams::new(uri.clone())).await.unwrap();
        assert_eq!(read.contents.len(), 1, "{kind}");
        match &read.contents[0] {
            ResourceContents::TextResourceContents { uri: u, text: t, .. } => {
                assert_eq!(u, &uri);
                assert_eq!(t, &expect, "{kind}");
            }
            other => panic!("{kind}: not text: {other:?}"),
        }
    }

    // Не наш URI — `resource_not_found`, который SDK по протоколу
    // 2026-07-28 отдаёт как `invalid_params` (SEP-2164); адрес вне кода —
    // `invalid_params` с текстом отказа.
    let e =
        live.client.read_resource(ReadResourceRequestParams::new("vectre://img1/cfg/0x10")).await;
    assert_eq!(invalid_params(e.unwrap_err()), "not a VectRE resource: vectre://img1/cfg/0x10");
    let base =
        call(&live, "open", serde_json::json!({ "path": path })).await.structured_content.unwrap()
            ["base"]
            .as_u64()
            .unwrap();
    let e = live
        .client
        .read_resource(ReadResourceRequestParams::new(format!(
            "vectre://{image}/function/{base:#x}"
        )))
        .await;
    let msg = invalid_params(e.unwrap_err());
    assert_eq!(msg, format!("{base:#x} is not executable code in {path}"));
}

/// Тотальность на стороне сервера: `signature`, `frame`, `high`, `structure`,
/// `decompile`, `deobf` и `types` отвечают о любой функции, а ошибкой считают одно —
/// адрес, который не код.
///
/// Разница важна для клиента-агента: `is_error` значит «спрашивать было не о
/// чем», а `done: false` — «ответ есть, но неполон, и вот почему». Свалить
/// второе в первое значило бы заставить агента гадать.
#[tokio::test(flavor = "multi_thread")]
async fn signature_and_frame_answer_about_any_function_but_refuse_an_address_that_is_not_code() {
    let Some(path) = notepad() else { return };
    let live = start().await;
    let image = open(&live, path).await;
    let addr = entry(&live, &image).await;

    for tool in ["signature", "frame", "high", "structure", "decompile", "deobf", "types"] {
        let got = call(&live, tool, serde_json::json!({ "image": image, "addr": addr })).await;
        assert_ne!(got.is_error, Some(true), "{tool}: {}", text(&got));
        let out = got.structured_content.unwrap();
        assert_eq!(out["addr"].as_u64().unwrap(), addr);
        assert!(out["done"].is_boolean(), "{tool}: done is not a boolean");
        assert!(out["diagnostics"].is_array(), "{tool}: diagnostics is not an array");

        // Адрес не в коде — отказ с тем же текстом, что печатает `vectre`.
        let got = call(&live, tool, serde_json::json!({ "image": image, "addr": 0x10 })).await;
        assert_eq!(got.is_error, Some(true), "{tool}");
        assert!(text(&got).contains("is not executable code"), "{tool}: {}", text(&got));
    }
}

/// Функция, которую стадия разобрать не смогла, — это ответ, а не ошибка:
/// `done: false` и названная причина. Ищется она перебором найденных
/// функций: какая именно окажется такой, зависит от образа, и прибивать
/// адрес константой значило бы переписывать тест после каждой правки
/// лифтера.
#[tokio::test(flavor = "multi_thread")]
async fn a_function_the_stage_could_not_finish_is_an_answer_with_a_reason() {
    let Some(path) = notepad() else { return };
    let live = start().await;
    let image = open(&live, path).await;
    let found = call(&live, "functions", serde_json::json!({ "image": image, "limit": 400 })).await;
    let items = found.structured_content.unwrap()["items"].as_array().unwrap().clone();

    let mut seen = false;
    for item in items {
        let addr = item["addr"].as_u64().unwrap();
        let got =
            call(&live, "signature", serde_json::json!({ "image": image, "addr": addr })).await;
        if got.is_error == Some(true) {
            continue;
        }
        let out = got.structured_content.unwrap();
        if out["done"].as_bool() == Some(false) {
            let ds = out["diagnostics"].as_array().unwrap();
            assert!(!ds.is_empty(), "{addr:#x}: done is false with no reason");
            assert!(ds[0]["kind"].is_string() && ds[0]["message"].is_string(), "{addr:#x}");
            // Неполный `signature` не обязан делать `high` неполным, но
            // отвечать тот всё равно должен — отказ стадии не `is_error`.
            let high =
                call(&live, "high", serde_json::json!({ "image": image, "addr": addr })).await;
            assert_ne!(high.is_error, Some(true), "high {addr:#x}: {}", text(&high));
            let hout = high.structured_content.unwrap();
            assert!(hout["done"].is_boolean(), "high {addr:#x}");
            assert!(hout["diagnostics"].is_array(), "high {addr:#x}");
            let st =
                call(&live, "structure", serde_json::json!({ "image": image, "addr": addr })).await;
            assert_ne!(st.is_error, Some(true), "structure {addr:#x}: {}", text(&st));
            let sout = st.structured_content.unwrap();
            assert!(sout["done"].is_boolean(), "structure {addr:#x}");
            assert!(sout["diagnostics"].is_array(), "structure {addr:#x}");
            assert!(sout["regions"].is_array(), "structure {addr:#x}");
            let dc =
                call(&live, "decompile", serde_json::json!({ "image": image, "addr": addr })).await;
            assert_ne!(dc.is_error, Some(true), "decompile {addr:#x}: {}", text(&dc));
            let dout = dc.structured_content.unwrap();
            assert!(dout["done"].is_boolean(), "decompile {addr:#x}");
            assert!(dout["diagnostics"].is_array(), "decompile {addr:#x}");
            assert!(dout["span_count"].is_number(), "decompile {addr:#x}");
            let df =
                call(&live, "deobf", serde_json::json!({ "image": image, "addr": addr })).await;
            assert_ne!(df.is_error, Some(true), "deobf {addr:#x}: {}", text(&df));
            let fout = df.structured_content.unwrap();
            assert!(fout["done"].is_boolean(), "deobf {addr:#x}");
            assert!(fout["diagnostics"].is_array(), "deobf {addr:#x}");
            assert!(fout["recovered"].is_array(), "deobf {addr:#x}");
            let ty =
                call(&live, "types", serde_json::json!({ "image": image, "addr": addr })).await;
            assert_ne!(ty.is_error, Some(true), "types {addr:#x}: {}", text(&ty));
            let tout = ty.structured_content.unwrap();
            assert!(tout["done"].is_boolean(), "types {addr:#x}");
            assert!(tout["diagnostics"].is_array(), "types {addr:#x}");
            assert!(tout["structs"].is_array(), "types {addr:#x}");
            seen = true;
            break;
        }
    }
    assert!(seen, "no incomplete signature among the first 400 functions of {path}");
}

/// MCP-4 / MCP-12: шаблон из одних `??` — ошибка аргумента (он совпал бы с
/// каждым байтом кода), а `bytes` у самого конца адресного пространства не
/// паникует на переполнении.
#[tokio::test(flavor = "multi_thread")]
async fn an_all_wildcard_pattern_is_refused_and_bytes_at_the_top_of_memory_do_not_panic() {
    let Some(path) = notepad() else { return };
    let live = start().await;
    let image = open(&live, path).await;
    let err =
        try_call(&live, "find_bytes", serde_json::json!({ "image": image, "pattern": "?? ??" }))
            .await
            .expect_err("an all-wildcard pattern must be refused");
    let msg = invalid_params(err);
    assert!(msg.contains("concrete"), "{msg}");

    let r = try_call(
        &live,
        "bytes",
        serde_json::json!({ "image": image, "addr": u64::MAX - 3, "len": 16 }),
    )
    .await;
    // Ответ — отказ «не в образе», не паника сервера.
    let r = r.expect("bytes at the top of memory answers");
    assert_eq!(r.is_error, Some(true), "{}", text(&r));
}

/// Отчёты LOG-1 из `_meta["vectre/perf"]` ответа: `(phase, machine)`.
fn perf_of(r: &rmcp::model::CallToolResult) -> Vec<(String, String)> {
    let Some(items) = r.meta.as_ref().and_then(|m| m.0.get("vectre/perf")) else {
        return Vec::new();
    };
    items
        .as_array()
        .expect("an array of reports")
        .iter()
        .map(|i| {
            let machine = i["machine"].as_str().expect("machine line").to_owned();
            assert!(i["human"].as_str().is_some_and(|h| h.starts_with("notepad.exe: ")), "{i}");
            (i["phase"].as_str().expect("phase").to_owned(), machine)
        })
        .collect()
}

/// LOG-1: `open`, первый `functions` и `census` несут отчёты о времени в
/// `_meta` (текст и структура — зеркало `vectre`, их не трогают), а `perf`
/// отдаёт последние отчёты процесса.
#[tokio::test(flavor = "multi_thread")]
async fn answers_carry_their_timing_reports_and_perf_lists_them() {
    let Some(path) = notepad() else { return };
    let live = start().await;
    let opened = call(&live, "open", serde_json::json!({ "path": path })).await;
    let open = perf_of(&opened);
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].0, "open");
    assert!(
        open[0].1.starts_with("perf v=1 phase=open image=notepad.exe sha=- outcome=completed ")
    );
    assert!(open[0].1.contains(" kind=pe bits=64 "), "{}", open[0].1);
    let image = opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned();

    let page = call(&live, "functions", serde_json::json!({ "image": image, "limit": 1 })).await;
    let total = page.structured_content.as_ref().unwrap()["total"].as_u64().unwrap();
    let discovery = perf_of(&page);
    assert_eq!(discovery.len(), 1, "the first list runs discovery: {discovery:?}");
    assert!(discovery[0].1.contains(&format!(" functions={total} cached=0 src_pdata=")));
    let again = call(&live, "functions", serde_json::json!({ "image": image, "limit": 1 })).await;
    assert!(perf_of(&again).is_empty(), "a memo hit is not a discovery");

    let census = call(&live, "census", serde_json::json!({ "image": image })).await;
    let walk = perf_of(&census);
    assert_eq!(walk.len(), 1, "{walk:?}");
    assert_eq!(walk[0].0, "census");
    let done = format!(" done={total} failed=0 cancelled=0 total={total} ");
    assert!(walk[0].1.contains(&done), "{}", walk[0].1);
    assert!(walk[0].1.contains(" cpu_scope=thread "), "{}", walk[0].1);

    let listed = call(&live, "perf", serde_json::json!({ "limit": 64 })).await;
    let reports = listed.structured_content.clone().unwrap()["reports"].as_array().unwrap().clone();
    let machines: Vec<&str> = reports.iter().map(|r| r["machine"].as_str().unwrap()).collect();
    for (_, line) in open.iter().chain(&discovery).chain(&walk) {
        assert!(machines.contains(&line.as_str()), "perf does not list {line}");
    }
    assert!(text(&listed).contains(&walk[0].1));
}

/// RV-H 22: `search` и `find_bytes` не выдают урезанное число за «всего».
/// `search` с запросом, у которого находок больше предела (500), говорит
/// `truncated` (и заголовок текста — тоже); `find_bytes` идёт страницами с
/// места курсора: страницы вместе — полный список, `total` у всех одно.
#[tokio::test(flavor = "multi_thread")]
async fn search_and_find_bytes_say_when_the_count_is_truncated() {
    let Some(path) = notepad() else { return };
    let live = start().await;
    let image = open(&live, path).await;

    let r = call(
        &live,
        "search",
        serde_json::json!({ "image": image, "mode": "string", "query": "e" }),
    )
    .await;
    let s = r.structured_content.clone().unwrap();
    assert_eq!(s["total"], 500, "{s}");
    assert_eq!(s["truncated"], true, "{s}");
    assert!(text(&r).lines().next().unwrap().contains("truncated: more than 500 match"));
    let r = call(
        &live,
        "search",
        serde_json::json!({ "image": image, "mode": "name", "query": "wWinMain" }),
    )
    .await;
    assert_eq!(r.structured_content.unwrap()["truncated"], false);

    let all = call(
        &live,
        "find_bytes",
        serde_json::json!({ "image": image, "pattern": "cc cc", "limit": 10_000 }),
    )
    .await
    .structured_content
    .unwrap();
    let every: Vec<u64> =
        all["hits"].as_array().unwrap().iter().map(|h| h.as_u64().unwrap()).collect();
    assert!(every.len() > 7, "{all}");
    assert_eq!(
        (all["total"].as_u64().unwrap() as usize, &all["truncated"]),
        (every.len(), &serde_json::json!(false))
    );
    let mut paged = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut args = serde_json::json!({ "image": image, "pattern": "cc cc", "limit": 3 });
        if let Some(c) = &cursor {
            args["cursor"] = serde_json::Value::String(c.clone());
        }
        let page = call(&live, "find_bytes", args).await;
        let p = page.structured_content.unwrap();
        assert_eq!(p["total"], all["total"], "every page carries the first page's count");
        paged.extend(p["hits"].as_array().unwrap().iter().map(|h| h.as_u64().unwrap()));
        match p["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    assert_eq!(paged, every);
}

/// RV-H 23: `bytes` через границы захваченных диапазонов дампа. Прежде
/// чтение обрывалось на первой дырке (и чтение, начатое в дырке, было
/// отказом), теперь идёт через неё: отсутствующие байты — `??` в тексте и
/// `hex`, их диапазоны — в `missing`; отказ — только если в диапазоне нет
/// ни байта.
#[tokio::test(flavor = "multi_thread")]
async fn bytes_read_across_dump_ranges_and_mark_the_holes() {
    let lo: u64 = 0x10_0000;
    let module: u64 = 0x7FF6_0000_0000;
    let (a, b, c) = ([0xaau8; 0x40], [0xbbu8; 0x40], [0xccu8; 0x20]);
    let zeros = vec![0u8; 0x1000];
    let dump = minidump::minidump_with_ranges(
        &[(lo, &a), (lo + 0x40, &b), (lo + 0x100, &c), (module, &zeros)],
        module,
        0x1000,
        "app.exe",
    );
    let file = minidump::DumpFile::write(&dump);
    let live = start().await;
    let image = open(&live, &file.0.display().to_string()).await;

    // Два диапазона встык.
    let r =
        call(&live, "bytes", serde_json::json!({ "image": image, "addr": lo + 0x38, "len": 16 }))
            .await;
    let s = r.structured_content.unwrap();
    assert_eq!(s["hex"], format!("{}{}", "aa".repeat(8), "bb".repeat(8)), "{s}");
    assert_eq!(s["missing"], serde_json::json!([]));

    // Хвост B, дырка, C, дырка до конца запроса.
    let r = call(
        &live,
        "bytes",
        serde_json::json!({ "image": image, "addr": lo + 0x78, "len": 0x100 }),
    )
    .await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    let s = r.structured_content.clone().unwrap();
    assert_eq!(s["len"], 0x100);
    let hex = s["hex"].as_str().unwrap();
    let want = format!(
        "{}{}{}{}",
        "bb".repeat(8),
        "??".repeat(0x80),
        "cc".repeat(0x20),
        "??".repeat(0x100 - 8 - 0x80 - 0x20)
    );
    assert_eq!(hex, want);
    assert_eq!(
        s["missing"],
        serde_json::json!([
            { "start": lo + 0x80, "end": lo + 0x100 },
            { "start": lo + 0x120, "end": lo + 0x178 },
        ])
    );
    let first = text(&r).lines().next().unwrap().to_owned();
    assert_eq!(
        first,
        format!("{:#018x}  bb bb bb bb bb bb bb bb ?? ?? ?? ?? ?? ?? ?? ??", lo + 0x78)
    );

    // Начало в дырке — не отказ, если дальше есть байты.
    let r =
        call(&live, "bytes", serde_json::json!({ "image": image, "addr": lo + 0xf8, "len": 16 }))
            .await;
    assert_eq!(
        r.structured_content.unwrap()["hex"],
        format!("{}{}", "??".repeat(8), "cc".repeat(8))
    );
    // Ни байта — отказ образа.
    let r =
        call(&live, "bytes", serde_json::json!({ "image": image, "addr": lo + 0x90, "len": 4 }))
            .await;
    assert_eq!(r.is_error, Some(true), "{}", text(&r));
}

/// F12: `notepad.exe` с `ImageBase` = 0xFFFF_FFFF_FFFF_0000 — база
/// помещается, конец образа (`+ SizeOfImage`) нет: rdex 12 отказывает
/// (`PeLoadError::HeaderGeometry`). `None` — нет файла (не Windows).
fn image_ending_past_the_address_space() -> Option<Vec<u8>> {
    let mut pe = std::fs::read(NOTEPAD).ok()?;
    let e_lfanew = u32::from_le_bytes(pe[0x3C..0x40].try_into().unwrap()) as usize;
    let oh = e_lfanew + 24;
    assert_eq!(u16::from_le_bytes([pe[oh], pe[oh + 1]]), 0x20B, "notepad is PE32+");
    pe[oh + 0x18..oh + 0x20].copy_from_slice(&0xFFFF_FFFF_FFFF_0000u64.to_le_bytes());
    Some(pe)
}

/// F12: образ, чей конец уходит за потолок адресного пространства, —
/// находка о файле: `open` отвечает `invalid_params` с текстом загрузчика
/// (что именно не так с заголовком), сервер жив.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_ending_past_the_address_space_is_refused_with_the_geometry_named() {
    let Some(pe) = image_ending_past_the_address_space() else { return };
    let live = start().await;
    let file = std::env::temp_dir().join("vect-mcp-tools-geometry.exe");
    std::fs::write(&file, &pe).unwrap();
    let shown = file.to_string_lossy().into_owned();
    let e = try_call(&live, "open", serde_json::json!({ "path": shown })).await;
    let msg = invalid_params(e.unwrap_err());
    let _ = std::fs::remove_file(&file);
    assert!(msg.starts_with(&format!("parsing {shown}: not a usable PE image")), "{msg}");
    assert!(msg.contains("0xffffffffffff0000"), "{msg}");
    assert!(msg.contains("runs past the end of the address space"), "{msg}");
    let empty = call(&live, "images", serde_json::json!({})).await;
    assert_eq!(text(&empty), "no images open\n");
}

/// F14 (rdex 14): слот экспорта с двумя именами. `exports` отдаёт главное
/// имя (первое по таблице имён) и `aliases`, `function` называет функцию
/// главным, а `search` по имени находит тот же адрес и по псевдониму.
#[tokio::test(flavor = "multi_thread")]
async fn a_slot_named_twice_is_found_by_its_alias_and_named_by_its_primary() {
    let pe = pe_fixture::x64()
        .with_exports(vec![pe_fixture::Export { name: "Alpha", rva: pe_fixture::TEXT_RVA }])
        .with_export_alias(0, "Beta")
        .build();
    let va = pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA);
    let live = start().await;
    let file = std::env::temp_dir().join("vect-mcp-tools-aliased-export.dll");
    std::fs::write(&file, &pe).unwrap();
    let opened = call(&live, "open", serde_json::json!({ "path": file })).await;
    let _ = std::fs::remove_file(&file);
    let image = opened.structured_content.unwrap()["image"].clone();

    let got = call(&live, "exports", serde_json::json!({ "image": image })).await;
    assert!(text(&got).contains("  Alpha (aliases: Beta)\n"), "{}", text(&got));
    let exports = got.structured_content.unwrap()["exports"].clone();
    assert_eq!(
        exports,
        serde_json::json!([{ "name": "Alpha", "aliases": ["Beta"], "addr": va, "ordinal": 1 }])
    );

    let args = serde_json::json!({ "image": image, "addr": va });
    let f = call(&live, "function", args).await.structured_content.unwrap();
    assert_eq!(f["name"], "Alpha", "{f}");

    for query in ["Beta", "Alpha"] {
        let args = serde_json::json!({ "image": image, "mode": "name", "query": query });
        let s = call(&live, "search", args).await.structured_content.unwrap();
        let items = s["items"].as_array().unwrap();
        assert!(items.iter().any(|h| h["addr"] == va && h["preview"] == query), "{query}: {s}");
    }
}
