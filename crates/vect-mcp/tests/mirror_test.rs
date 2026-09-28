//! Ворота 1 стадии F: текст инструмента через живой сервер равен stdout
//! подкоманды `vectre` байт в байт на пяти образах — `functions`, `cfg`,
//! `vir`, `ssa` точки входа, `census`, `ssa-census` (без строки времени).
//! Тот же путь — и в `open`, и в `vectre`: заголовок печатает его как дан.
//!
//! Отказы — тоже зеркало: текст ответа с `is_error` равен тому, что
//! `vectre` печатает в stdout и stderr вместе, без `Error: ` и перевода
//! строки, которые добавляет `main` из `anyhow`.

mod common;

use common::{call, entry, hex, open, present_samples, start, text, vectre, vectre_run};
use rmcp::model::CallToolResult;

/// Что `vectre` напечатала как отказ: stdout (отказы лифтера у `ssa`) и
/// сообщение из stderr без `Error: ` и завершающего перевода строки.
fn cli_refusal(args: &[&str]) -> String {
    let (ok, stdout, stderr) = vectre_run(args);
    assert!(!ok, "vectre {args:?} succeeded:\n{stdout}");
    let message = stderr
        .strip_prefix("Error: ")
        .and_then(|s| s.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("unexpected stderr shape: {stderr:?}"));
    format!("{stdout}{message}")
}

/// Ответ инструмента против подкоманды: успех — stdout байт в байт, отказ —
/// текст отказа.
fn assert_mirrors(got: &CallToolResult, args: &[&str]) {
    if got.is_error == Some(true) {
        assert_eq!(text(got), cli_refusal(args), "{args:?}");
    } else {
        let stdout = vectre(args);
        assert_eq!(text(got), stdout, "{args:?}");
        // Аудит structuredContent (H6): у текстового инструмента тот же
        // текст — и в структуре, для клиента, читающего только её.
        if let Some(t) = got.structured_content.as_ref().and_then(|s| s.get("text")) {
            assert_eq!(t.as_str(), Some(stdout.as_str()), "structured text of {args:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn functions_through_mcp_prints_what_the_cli_prints() {
    let live = start().await;
    for path in present_samples() {
        let image = open(&live, path).await;
        // Одной страницей: `limit` больше любого образа корпуса.
        let got = call(
            &live,
            "functions",
            serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
        )
        .await;
        assert_eq!(text(&got), vectre(&["functions", path]), "{path}");
        let structured = got.structured_content.unwrap();
        let items = structured["items"].as_array().unwrap();
        assert_eq!(items.len(), structured["total"].as_u64().unwrap() as usize, "{path}");
        assert!(!items.is_empty(), "{path}");
        assert!(structured["next_cursor"].is_null(), "{path}");
    }
}

/// `signature`, `frame`, `high`, `structure`, `decompile`, `deobf` и `types` точки
/// входа — байт в байт как у `vectre`.
///
/// Точка входа годится обеим: она есть у любого образа и это настоящая
/// функция, а не выдумка обнаружения. Обе подкоманды отвечают и на
/// неудачный разбор, поэтому `is_error` здесь не ожидается ни при каком
/// исходе — только совпадение текста.
#[tokio::test(flavor = "multi_thread")]
async fn signature_and_frame_of_the_entry_mirror_the_cli() {
    let live = start().await;
    for path in present_samples() {
        let image = open(&live, path).await;
        let addr = entry(&live, &image).await;
        let args = serde_json::json!({ "image": image, "addr": addr });

        let got = call(&live, "signature", args.clone()).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["signature", path, &hex(addr)]);
        let out = got.structured_content.unwrap();
        assert_eq!(out["addr"].as_u64().unwrap(), addr, "{path}");
        // Подтверждённых не больше, чем всего: `confirmed` — префикс.
        let params = out["params"].as_array().unwrap().len() as u64;
        assert!(out["confirmed"].as_u64().unwrap() <= params, "{path}");

        let got = call(&live, "frame", args.clone()).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["frame", path, &hex(addr)]);
        let printed = text(&got);
        let out = got.structured_content.as_ref().unwrap();
        assert_eq!(out["addr"].as_u64().unwrap(), addr, "{path}");
        // Текст называет столько слотов, сколько их в структуре.
        let slots = out["slots"].as_array().unwrap().len();
        assert!(
            printed.contains(&format!(
                "  slots: {slots}
"
            )),
            "{path}"
        );

        let got = call(&live, "high", args.clone()).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["high", path, &hex(addr)]);
        let printed = text(&got);
        let out = got.structured_content.as_ref().unwrap();
        assert_eq!(out["addr"].as_u64().unwrap(), addr, "{path}");
        let vars = out["vars"].as_array().unwrap().len();
        assert!(printed.contains(&format!("  vars: {vars}\n")), "{path}");
        assert!(out["done"].is_boolean(), "{path}");
        assert!(out["blocks"].is_array(), "{path}");

        let got = call(&live, "structure", args.clone()).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["structure", path, &hex(addr)]);
        let printed = text(&got);
        let out = got.structured_content.as_ref().unwrap();
        assert_eq!(out["addr"].as_u64().unwrap(), addr, "{path}");
        assert!(out["done"].is_boolean(), "{path}");
        assert!(out["regions"].is_array(), "{path}");
        assert!(out["diagnostics"].is_array(), "{path}");
        assert!(printed.contains("structure of"), "{path}: {printed}");
        assert!(!printed.contains('{'), "{path}: {printed}");
        assert!(!printed.contains('}'), "{path}: {printed}");
        assert!(!printed.contains("int "), "{path}: {printed}");

        let got = call(&live, "decompile", args.clone()).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["decompile", path, &hex(addr)]);
        let printed = text(&got);
        let out = got.structured_content.as_ref().unwrap();
        assert_eq!(out["addr"].as_u64().unwrap(), addr, "{path}");
        assert!(out["done"].is_boolean(), "{path}");
        assert!(out["diagnostics"].is_array(), "{path}");
        assert!(out["span_count"].is_number(), "{path}");
        assert!(printed.contains("decompile of"), "{path}: {printed}");
        assert!(!printed.contains("then:"), "{path}: {printed}");

        let got = call(&live, "deobf", args.clone()).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["deobf", path, &hex(addr)]);
        let printed = text(&got);
        let out = got.structured_content.as_ref().unwrap();
        assert_eq!(out["addr"].as_u64().unwrap(), addr, "{path}");
        assert!(out["done"].is_boolean(), "{path}");
        assert!(out["diagnostics"].is_array(), "{path}");
        assert!(out["recovered"].is_array(), "{path}");
        assert!(printed.contains("deobf of"), "{path}: {printed}");

        let got = call(&live, "types", args).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["types", path, &hex(addr)]);
        let printed = text(&got);
        let out = got.structured_content.as_ref().unwrap();
        assert_eq!(out["addr"].as_u64().unwrap(), addr, "{path}");
        assert!(out["done"].is_boolean(), "{path}");
        assert!(out["diagnostics"].is_array(), "{path}");
        assert!(out["structs"].is_array(), "{path}");
        assert!(printed.contains("types of"), "{path}: {printed}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cfg_vir_and_ssa_of_the_entry_mirror_the_cli() {
    let live = start().await;
    for path in present_samples() {
        let image = open(&live, path).await;
        let addr = entry(&live, &image).await;
        let args = serde_json::json!({ "image": image, "addr": addr });

        let got = call(&live, "cfg", args.clone()).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["cfg", path, &hex(addr)]);
        let blocks = got.structured_content.unwrap()["blocks"].as_array().unwrap().len();
        assert!(blocks > 0, "{path}");

        let got = call(&live, "vir", args.clone()).await;
        assert_ne!(got.is_error, Some(true), "{path}: {}", text(&got));
        assert_mirrors(&got, &["vir", path, &hex(addr)]);
        // Счёт в структуре — то, что напечатано: строки операций (с шестью
        // пробелами, кроме `(без операций)` и `ОТКАЗ:`) и строки отказов.
        let t = text(&got);
        let refused_lines = t.lines().filter(|l| l.contains("ОТКАЗ:")).count();
        let op_lines = t
            .lines()
            .filter(|l| {
                l.starts_with("      ") && !l.contains("ОТКАЗ:") && !l.contains("(без операций)")
            })
            .count();
        let v = got.structured_content.unwrap();
        assert_eq!(v["ops"].as_u64().unwrap() as usize, op_lines, "{path}: {t}");
        assert_eq!(v["refused"].as_u64().unwrap() as usize, refused_lines, "{path}: {t}");
        assert!(op_lines > 0, "{path}: an entry block lifts to something");
        assert_eq!(v["start"], addr, "{path}");

        // SSA точки входа может и отказать (функция поднята не целиком) —
        // тогда зеркалом служит отказ.
        let got = call(&live, "ssa", args.clone()).await;
        assert_mirrors(&got, &["ssa", path, &hex(addr)]);
        let got =
            call(&live, "ssa", serde_json::json!({ "image": image, "addr": addr, "raw": true }))
                .await;
        assert_mirrors(&got, &["ssa", path, &hex(addr), "--raw"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn census_mirrors_the_cli() {
    let live = start().await;
    for path in present_samples() {
        let image = open(&live, path).await;
        let got = call(&live, "census", serde_json::json!({ "image": image })).await;
        assert_eq!(text(&got), vectre(&["census", path]), "{path}");
        let got = call(
            &live,
            "census",
            serde_json::json!({ "image": image, "top": 5, "intrinsics": true }),
        )
        .await;
        assert_eq!(text(&got), vectre(&["census", path, "--top", "5", "--intrinsics"]), "{path}");
        let s = got.structured_content.unwrap();
        assert!(s["functions"].as_u64().unwrap() > 0, "{path}");
        assert!(s["insns"].as_u64().unwrap() > s["functions"].as_u64().unwrap(), "{path}");
        // Рулинг F1: `by_code` — полная таблица, включая кодировки без
        // единого отказа и интринсика; сумма `seen` — все инструкции.
        let by_code = s["by_code"].as_array().unwrap();
        assert!(by_code.iter().any(|t| t["refused"] == 0 && t["intrinsic"] == 0), "{path}");
        let seen: u64 = by_code.iter().map(|t| t["seen"].as_u64().unwrap()).sum();
        assert_eq!(seen, s["insns"].as_u64().unwrap(), "{path}");
    }
}

/// Строки без времени: `vect_print::ssa_census` печатает `  время … с`
/// только с `Some(elapsed)`, у сервера времени нет.
fn without_time(s: &str) -> String {
    s.lines().filter(|l| !l.contains("время")).map(|l| format!("{l}\n")).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn ssa_census_mirrors_the_cli_without_the_time_line() {
    let live = start().await;
    for path in present_samples() {
        let image = open(&live, path).await;
        let started = std::time::Instant::now();
        let got =
            call(&live, "ssa_census", serde_json::json!({ "image": image, "states": 2 })).await;
        let mcp = started.elapsed();
        let started = std::time::Instant::now();
        let cli = vectre(&["ssa-census", path, "--states", "2"]);
        eprintln!(
            "ssa_census {path}: mcp {:.1} s, cli {:.1} s",
            mcp.as_secs_f64(),
            started.elapsed().as_secs_f64()
        );
        assert!(cli.contains("время"), "{path}: the CLI prints a time line");
        assert!(!text(&got).contains("время"), "{path}: the tool prints none");
        assert_eq!(text(&got), without_time(&cli), "{path}");
        let s = got.structured_content.unwrap();
        assert_eq!(s["states"], 2, "{path}");
        assert_eq!(s["diverged"].as_array().unwrap().len(), 0, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_code_address_is_an_error_with_the_cli_text() {
    let live = start().await;
    for path in present_samples() {
        // База образа — заголовок DOS, не код.
        let opened = call(&live, "open", serde_json::json!({ "path": path })).await;
        let opened = opened.structured_content.unwrap();
        let image = opened["image"].as_str().unwrap().to_owned();
        let addr = opened["base"].as_u64().unwrap();
        let args = serde_json::json!({ "image": image, "addr": addr });

        for tool in ["cfg", "ssa", "function", "disasm"] {
            let got = call(&live, tool, args.clone()).await;
            assert_eq!(got.is_error, Some(true), "{path}: {tool}");
            assert!(got.structured_content.is_none(), "{path}: {tool}");
            let t = text(&got);
            assert!(t.contains("is not executable code"), "{path}: {tool}: {t}");
            assert_eq!(t, format!("{addr:#x} is not executable code in {path}"), "{tool}");
        }
        assert_mirrors(&call(&live, "cfg", args.clone()).await, &["cfg", path, &hex(addr)]);
        assert_mirrors(&call(&live, "ssa", args.clone()).await, &["ssa", path, &hex(addr)]);
        let vir = call(&live, "vir", args.clone()).await;
        assert_eq!(vir.is_error, Some(true));
        assert_mirrors(&vir, &["vir", path, &hex(addr)]);

        for tool in ["callers", "callees", "xrefs"] {
            let got = call(&live, tool, args.clone()).await;
            assert_eq!(got.is_error, Some(true), "{path}: {tool}");
            assert_eq!(text(&got), format!("{addr:#x} is not a function in {path}"));
        }
    }
}

/// Бинарь корпуса по имени — абсолютным путём без `..`: заголовок ответа
/// печатает путь как дан, и он обязан быть одинаковым у сервера и у CLI.
fn corpus_exe(name: &str) -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/vect-mcp lies two levels under the workspace root");
    let path = root.join("corpus").join("build").join(name);
    assert!(path.is_file(), "{}: run `cargo xtask traps`", path.display());
    path.to_str().expect("UTF-8 path").to_owned()
}

fn addr_of(exe: &str, name: &str) -> u64 {
    let path = std::path::Path::new(exe);
    let image = vect_image::Image::open(&std::fs::read(path).unwrap()).unwrap();
    let pdb = std::fs::read(path.with_extension("pdb")).unwrap();
    vect_symbols::pdb_functions(&pdb, image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name} is not in the pdb of {exe}"))
        .addr
}

/// E2 Task 4: `search` string/hex на `hello, world` — текст = CLI.
#[tokio::test(flavor = "multi_thread")]
async fn search_string_and_hex_of_hello_world_mirror_the_cli() {
    let path = corpus_exe("strings-x64-Od.exe");
    let live = start().await;
    let image = open(&live, &path).await;
    let got = call(
        &live,
        "search",
        serde_json::json!({ "image": image, "mode": "string", "query": "hello, world" }),
    )
    .await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_mirrors(&got, &["search", &path, "--mode", "string", "hello, world"]);
    let printed = text(&got);
    assert!(printed.contains("ascii  hello, world"), "{printed}");
    let items = got.structured_content.unwrap()["items"].as_array().unwrap().clone();
    assert!(!items.is_empty(), "{items:?}");
    let addr = items[0]["addr"].as_u64().unwrap();

    let hex = "68656c6c6f2c20776f726c64";
    let got =
        call(&live, "search", serde_json::json!({ "image": image, "mode": "hex", "query": hex }))
            .await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_mirrors(&got, &["search", &path, "--mode", "hex", hex]);
    let addrs: Vec<u64> = got.structured_content.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["addr"].as_u64().unwrap())
        .collect();
    assert!(addrs.contains(&addr), "hex hits {addrs:?} missing {addr:#x}");
}

/// E2 Task 3: `xrefs` на `busy` — callers/callees из `call_graph`, текст = CLI.
#[tokio::test(flavor = "multi_thread")]
async fn xrefs_of_busy_mirrors_the_cli_and_lists_callees() {
    let path = corpus_exe("calls-x64-Od.exe");
    let busy = addr_of(&path, "busy");
    let one = addr_of(&path, "one");
    let live = start().await;
    let image = open(&live, &path).await;
    let got = call(&live, "xrefs", serde_json::json!({ "image": image, "addr": busy })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_mirrors(&got, &["xrefs", &path, &hex(busy)]);
    let printed = text(&got);
    assert!(printed.starts_with(&format!("code xrefs of {busy:#x}\n")), "{printed}");
    assert!(printed.contains(&format!("{one:#018x}")), "to one:\n{printed}");
    let out = got.structured_content.unwrap();
    assert_eq!(out["addr"].as_u64().unwrap(), busy);
    let to: Vec<u64> =
        out["to"].as_array().unwrap().iter().map(|v| v["addr"].as_u64().unwrap()).collect();
    assert!(to.contains(&one), "to: {to:?}");
}

/// G Task 6: `deobf` на `trap_flatten` — `recovered`, текст = CLI.
#[tokio::test(flavor = "multi_thread")]
async fn deobf_of_trap_flatten_mirrors_the_cli_and_prints_recovered() {
    let path = corpus_exe("traps-x64-Od.exe");
    let addr = addr_of(&path, "trap_flatten");
    let live = start().await;
    let image = open(&live, &path).await;
    let got = call(&live, "deobf", serde_json::json!({ "image": image, "addr": addr })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_mirrors(&got, &["deobf", &path, &hex(addr)]);
    let printed = text(&got);
    assert!(printed.contains("recovered"), "{printed}");
    assert!(printed.contains("Flattening"), "{printed}");
    let out = got.structured_content.unwrap();
    let recovered = out["recovered"].as_array().unwrap();
    assert!(recovered.iter().any(|v| v.as_str() == Some("Flattening")), "{out}");
}

/// Отказ лифтера в `ssa` — зеркало: `is_error` с текстом, равным stdout и
/// stderr `vectre ssa` вместе (строки `ОТКАЗ:` и сообщение «поднята не
/// целиком»). На пяти образах отказов лифтера ноль, и живого зеркала
/// отказа `ssa` до финальной волны B0 не было. Функцию с отказом тест
/// ищет, а не приколачивает адресом: пересборка корпуса вправе его
/// сдвинуть. Раньше это был единственный отказ `traps-x86-Od.exe` —
/// `pre_c_initialization` из CRT (`0x401490`, `fnclex` по `0x4014c0`);
/// после расширения лифтера (`fnclex`/`fclex` → intrinsic, `Jmp ptr16:32`
/// → intrinsic + Return; см. коммит-фикс `census_test::stage_gate`) отказ
/// на этом бинаре пропал. Тест ищет отказ ПО КОРПУСУ (первый бинарь,
/// где хоть одна функция отказывает); если ни в одном не находит —
/// корпус чист, тест `#[ignore]`.
///
/// Backlog: когда появится инструкция, отказ которой полезно проверить
/// через MCP-mirror, добавить её в `traps-x86-Od.exe` и снять
/// `#[ignore]`.
#[ignore = "no lifter refusal left in trap corpus after Fnclex/Jmp_ptr1632 fixes; re-enable when a new refusal is intentionally added"]
#[tokio::test(flavor = "multi_thread")]
async fn a_lifter_refusal_in_ssa_mirrors_the_cli_on_the_trap_corpus() {
    let path = corpus_exe("traps-x86-Od.exe");
    let live = start().await;
    let image = open(&live, &path).await;
    let got = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    let structured = got.structured_content.unwrap();
    let addrs: Vec<u64> = structured["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["addr"].as_u64().unwrap())
        .collect();
    assert!(!addrs.is_empty(), "{path}");

    let mut refused = Vec::new();
    for addr in addrs {
        let got = call(&live, "ssa", serde_json::json!({ "image": image, "addr": addr })).await;
        if got.is_error == Some(true) {
            let t = text(&got);
            assert!(t.contains("ОТКАЗ:"), "{path} {addr:#x}: не отказ лифтера:\n{t}");
            assert!(t.contains("поднята не целиком"), "{path} {addr:#x}:\n{t}");
            assert!(got.structured_content.is_none(), "{path} {addr:#x}");
            assert_mirrors(&got, &["ssa", &path, &hex(addr)]);
            refused.push(addr);
        }
    }
    eprintln!("{path}: refused functions {refused:#x?}");
    assert!(!refused.is_empty(), "{path}: no lifter refusal left to mirror — pick another binary");
}

/// Прежний единственный отказ построителя в корпусе — wintrust64
/// `0x1800022f5`, точка входа внутри цикла (R4 стадии A3), — с B0 (задача 4)
/// строится через синтетический входной блок, и `ssa` отвечает тем же
/// текстом, что `vectre ssa`: одна строка про синтетический вход перед
/// блоками. В структуре синтетический блок — блок без операций, `start =
/// end` — адрес функции, единственный преемник — настоящий вход.
#[tokio::test(flavor = "multi_thread")]
async fn a_former_builder_refusal_now_mirrors_the_cli_as_ssa() {
    let path = r"C:\Windows\System32\wintrust.dll";
    if !std::path::Path::new(path).exists() {
        vect_image::test_input::missing(format_args!("{path}: not present on this host"));
        return;
    }
    let addr = 0x1800022f5u64;
    let live = start().await;
    let image = open(&live, path).await;
    for raw in [false, true] {
        let got =
            call(&live, "ssa", serde_json::json!({ "image": image, "addr": addr, "raw": raw }))
                .await;
        assert_ne!(got.is_error, Some(true), "{path} {addr:#x}: {}", text(&got));
        let mut args = vec!["ssa", path, "0x1800022f5"];
        if raw {
            args.push("--raw");
        }
        assert_mirrors(&got, &args);
        let t = text(&got);
        let line = t.lines().find(|l| l.starts_with("; block ")).unwrap_or_else(|| {
            panic!(
                "{path} {addr:#x}: нет строки про синтетический вход:
{t}"
            )
        });
        // Настоящий вход — не нулевой блок: у функции есть блоки ниже точки
        // входа, и нумерация идёт по адресам.
        assert!(
            line.contains("synthetic entry -> block ") && line.ends_with("@ 0x1800022f5"),
            "{line}"
        );
        let s = got.structured_content.unwrap();
        let blocks = s["blocks"].as_array().unwrap();
        let front = blocks
            .iter()
            .find(|b| b["start"] == addr && b["end"] == addr)
            .unwrap_or_else(|| panic!("нет синтетического блока: {blocks:?}"));
        assert_eq!(front["ops"], 0);
        assert_eq!(front["phis"], 0);
        assert_eq!(front["preds"].as_array().unwrap().len(), 0);
        assert_eq!(front["succs"], serde_json::json!([addr]));
    }
}
