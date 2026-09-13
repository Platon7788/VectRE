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
        assert_eq!(text(got), vectre(args), "{args:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn functions_through_mcp_prints_what_the_cli_prints() {
    let live = start().await;
    for path in present_samples() {
        let image = open(&live, path).await;
        // Одной страницей: `limit` больше любого образа корпуса.
        let got =
            call(&live, "functions", serde_json::json!({ "image": image, "limit": 100_000 })).await;
        assert_eq!(text(&got), vectre(&["functions", path]), "{path}");
        let structured = got.structured_content.unwrap();
        let items = structured["items"].as_array().unwrap();
        assert_eq!(items.len(), structured["total"].as_u64().unwrap() as usize, "{path}");
        assert!(!items.is_empty(), "{path}");
        assert!(structured["next_cursor"].is_null(), "{path}");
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

        // SSA точки входа может и отказать (функция поднята не целиком,
        // R4) — тогда зеркалом служит отказ.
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

        for tool in ["callers", "callees"] {
            let got = call(&live, tool, args.clone()).await;
            assert_eq!(got.is_error, Some(true), "{path}: {tool}");
            assert_eq!(text(&got), format!("{addr:#x} is not a function in {path}"));
        }
    }
}

/// Отказы `ssa` внутри образа — те же тексты, что у `vectre ssa`: первые
/// найденные отказы каждого рода (поднята не целиком; SSA не построена)
/// на 32-битном notepad, где `.pdata` нет и отказы лифтера есть.
#[tokio::test(flavor = "multi_thread")]
async fn ssa_refusals_mirror_the_cli_stderr() {
    let live = start().await;
    let mut seen_incomplete = false;
    let mut seen_unbuilt = false;
    'images:     // 32-битные образы — первыми: у них нет `.pdata`, и отказы ближе.
    for path in present_samples().into_iter().rev() {
        let image = open(&live, path).await;
        let all =
            call(&live, "functions", serde_json::json!({ "image": image, "limit": 100_000 })).await;
        let items = all.structured_content.unwrap()["items"].clone();
        for item in items.as_array().unwrap() {
            let addr = item["addr"].as_u64().unwrap();
            let got = call(&live, "ssa", serde_json::json!({ "image": image, "addr": addr })).await;
            if got.is_error != Some(true) {
                continue;
            }
            let t = text(&got);
            let incomplete = t.contains("функция поднята не целиком");
            let unbuilt = t.contains("SSA не построена");
            assert!(incomplete || unbuilt, "{path} {addr:#x}: {t}");
            if (incomplete && seen_incomplete) || (unbuilt && seen_unbuilt) {
                continue;
            }
            eprintln!("{path} {addr:#x}:\n{t}");
            assert_mirrors(&got, &["ssa", path, &hex(addr)]);
            seen_incomplete |= incomplete;
            seen_unbuilt |= unbuilt;
            // Отказов лифтера в корпусе нет (A2c); увидев отказ
            // построителя, дальше не идём — тест короткий.
            if seen_unbuilt {
                break 'images;
            }
        }
    }
    eprintln!("refusals seen: incomplete {seen_incomplete}, unbuilt {seen_unbuilt}");
    assert!(
        seen_unbuilt,
        "wintrust64 0x1800022f5 is a known builder refusal (entry inside a loop)"
    );
}
