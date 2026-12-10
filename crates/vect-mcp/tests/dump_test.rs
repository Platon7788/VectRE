//! `bytes` на дампе через живой сервер: чтение идёт через дыры между
//! захваченными диапазонами.

mod common;
#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;
#[path = "../../vect-image/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use common::{call, open, start, text};
use rmcp::ServiceExt as _;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::{ConfigureCommandExt as _, TokioChildProcess};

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

/// Файл модуля и дамп, который его называет и не держит его заголовков.
fn dump_of_a_module_on_disk() -> (minidump::ModuleFile, minidump::DumpFile) {
    let module = minidump::ModuleFile::write(&pe_fixture::x64().build());
    let base = pe_fixture::PREFERRED_BASE_64;
    let dump = minidump::DumpFile::write(&minidump::minidump_with_modules(
        &[(base + u64::from(pe_fixture::TEXT_RVA), &[0xC3u8; 0x10])],
        &[(base, pe_fixture::SIZE_OF_IMAGE, &module.0.to_string_lossy())],
    ));
    (module, dump)
}

/// Файлы модулей дампа ищутся по умолчанию — и для дампа, открытого
/// агентом (решение владельца 2026-12-10; ограждения — у rdex: путь с
/// буквой диска, только тот самый модуль).
#[tokio::test(flavor = "multi_thread")]
async fn module_files_are_looked_for_by_default() {
    let (_module, dump) = dump_of_a_module_on_disk();
    let live = start().await;
    let opened =
        call(&live, "open", serde_json::json!({ "path": dump.0.display().to_string() })).await;
    let image = opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned();
    let modules = text(&call(&live, "modules", serde_json::json!({ "image": image })).await);
    assert!(!modules.contains("(no headers)"), "{modules}");
}

/// `--no-module-files` (офлайн): файлы модулей не ищутся.
#[tokio::test(flavor = "multi_thread")]
async fn offline_does_not_look_for_module_files() {
    let (_module, dump) = dump_of_a_module_on_disk();
    {
        let cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_vectre-mcp")).configure(|cmd| {
            cmd.args(["--stdio", "--headless", "--no-module-files"])
                .env(vect_mcp::credentials::APP_DIR_ENV, vect_perf::app_dir::for_tests())
                .kill_on_drop(true);
        });
        let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
        let ask = async |tool: &'static str, args: serde_json::Value| {
            let args = args.as_object().cloned().unwrap();
            client.call_tool(CallToolRequestParams::new(tool).with_arguments(args)).await.unwrap()
        };
        let opened = ask("open", serde_json::json!({ "path": dump.0.display().to_string() })).await;
        let image = opened.structured_content.unwrap()["image"].clone();
        let modules = text(&ask("modules", serde_json::json!({ "image": image })).await);
        assert!(modules.contains("(no headers)"), "{modules}");
        client.cancel().await.unwrap();
    }
}
