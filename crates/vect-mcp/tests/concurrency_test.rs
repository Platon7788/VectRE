//! Ворота 2–4 спека F сквозь MCP: восемь читателей делят один кэш, патч
//! пересчитывает одну функцию, патч под читателями ложится и все отвечают.

mod common;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real 310-second HTTP lifetime control; run explicitly with --ignored --nocapture"]
async fn actual_wall_clock_legacy_http_census_survives_300_seconds_without_ping() {
    use vect_mcp::check::RawClient;
    use vect_mcp::test_hooks::WalkGate;
    struct Release(Arc<WalkGate>);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.release();
        }
    }
    let gate = WalkGate::after(1);
    let _release = Release(Arc::clone(&gate));
    let ws = Arc::new(vect_mcp::Workspace::new());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/cond-x64-Od.exe")
        .to_string_lossy()
        .into_owned();
    let (image, _, _) = ws.open_image(path).await.unwrap();
    let live = common::start_server(
        vect_mcp::VectServer::new(ws).with_walk_gate(Arc::clone(&gate)),
        vect_mcp::HttpConfig::default(),
        rmcp::model::ClientCapabilities::default(),
    )
    .await;
    let mut first = RawClient::new(&live.url, None);
    first.initialize("silent-real-wall-control", &[]).await.unwrap();
    let started = Instant::now();
    let census = tokio::spawn(async move {
        let result = first.tool("census", json!({"image": image.0})).await.unwrap();
        let after = first.tool("server_info", json!({})).await.unwrap();
        first.close().await;
        (result, after)
    });
    assert!(
        tokio::task::spawn_blocking({
            let gate = Arc::clone(&gate);
            move || gate.wait_reached(Duration::from_secs(20))
        })
        .await
        .unwrap()
    );
    // Real clock, actual worker and HTTP response. No ping, no observer on
    // the tested SID and no paused-time advance throughout this interval.
    tokio::time::sleep(Duration::from_secs(310)).await;
    assert!(!census.is_finished(), "held response ended before the worker was released");
    gate.release();
    let (result, after) =
        tokio::time::timeout(Duration::from_secs(30), census).await.unwrap().unwrap();
    assert!(started.elapsed() > Duration::from_secs(300));
    for reply in [result, after] {
        assert_eq!(reply.status, 200, "{reply:?}");
        let body = reply.body.unwrap();
        assert!(body.get("error").is_none(), "{body}");
        assert!(body["result"]["structuredContent"].is_object(), "{body}");
        assert_ne!(body["result"]["isError"], true, "{body}");
    }
    eprintln!(
        "real HTTP no-heartbeat response and same-session follow-up: {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_legacy_census_does_not_block_another_clients_handshake() {
    use vect_mcp::check::RawClient;
    use vect_mcp::test_hooks::WalkGate;
    struct Release(Arc<WalkGate>);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.release();
        }
    }
    let gate = WalkGate::after(1);
    let _release = Release(Arc::clone(&gate));
    let ws = Arc::new(vect_mcp::Workspace::new());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/cond-x64-Od.exe")
        .to_string_lossy()
        .into_owned();
    let (image, _, _) = ws.open_image(path).await.unwrap();
    let live = common::start_server(
        vect_mcp::VectServer::new(ws).with_walk_gate(Arc::clone(&gate)),
        vect_mcp::HttpConfig::default(),
        rmcp::model::ClientCapabilities::default(),
    )
    .await;
    let mut first = RawClient::new(&live.url, None);
    first.initialize("held-legacy-census", &[]).await.unwrap();
    let census = tokio::spawn(async move {
        let out = first.tool("census", json!({"image": image.0})).await;
        first.close().await;
        out
    });
    assert!(
        tokio::task::spawn_blocking({
            let gate = Arc::clone(&gate);
            move || gate.wait_reached(Duration::from_secs(20))
        })
        .await
        .unwrap(),
        "the census must remain pending during the new handshake"
    );
    let mut second = RawClient::new(&live.url, None);
    let handshake = tokio::time::timeout(
        Duration::from_secs(5),
        second.initialize("independent-observer", &[]),
    )
    .await;
    gate.release();
    assert!(handshake.is_ok(), "pending census blocked session admission");
    handshake.unwrap().unwrap();
    assert_eq!(second.tool("server_info", json!({})).await.unwrap().status, 200);
    second.close().await;
    assert_eq!(census.await.unwrap().unwrap().status, 200);
}

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Live, call, entry, open, start, text, try_call};
use rmcp::model::{CallToolResult, ErrorCode};
use serde_json::json;
use vect_db::queries::{Function, cfg, functions, vir_low, vir_ssa};

const KERNEL32: &str = r"C:\Windows\System32\kernel32.dll";
const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

/// Предохранитель ожиданий по сигналу: граница зависания, не мера скорости.
const HANG: Duration = Duration::from_secs(300);

/// Тесты этого файла гоняют каждый свой сервер на восьми потоках и свой
/// kernel32; друг под другом они только мешают друг другу (и держат
/// память двух серверов сразу). Поэтому по одному.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn sample(path: &'static str) -> Option<&'static str> {
    std::path::Path::new(path).exists().then_some(path).or_else(|| {
        vect_image::test_input::missing(format_args!("{path}: not present on this host"));
        None
    })
}

/// Все функции образа одним ответом: адрес и размер по `.pdata`.
async fn all_functions_sized(live: &Live, image: &str) -> Vec<(u64, u64)> {
    let r = call(live, "functions", json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }))
        .await;
    r.structured_content.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["addr"].as_u64().unwrap(), i["size"].as_u64().unwrap_or(0)))
        .collect()
}

async fn all_functions(live: &Live, image: &str) -> Vec<u64> {
    all_functions_sized(live, image).await.into_iter().map(|(a, _)| a).collect()
}

/// Две восьмёрки функций: восемь после точки входа в порядке `functions`
/// (как велит спек) и восемь самых больших по `.pdata` — на первых `ssa`
/// занимает миллисекунды и мерится HTTP, на вторых — лифт и SSA.
async fn two_eights(live: &Live, image: &str) -> (Vec<u64>, Vec<u64>) {
    let all = all_functions_sized(live, image).await;
    let e = entry(live, image).await;
    let at = all.iter().position(|&(a, _)| a == e).expect("the entry is a function");
    let after_entry = all[at + 1..at + 9].iter().map(|&(a, _)| a).collect();
    let mut by_size = all.clone();
    by_size.sort_by_key(|&(a, size)| (std::cmp::Reverse(size), a));
    let largest = by_size[..8].iter().map(|&(a, _)| a).collect();
    (after_entry, largest)
}

async fn ssa(live: &Live, image: &str, addr: u64) -> CallToolResult {
    call(live, "ssa", json!({ "image": image, "addr": addr })).await
}

/// `ssa` восьми функций параллельно — по задаче на вызов.
async fn ssa_parallel(live: &Arc<Live>, image: &str, addrs: &[u64]) -> Vec<CallToolResult> {
    let handles: Vec<_> = addrs
        .iter()
        .map(|&a| {
            let live = live.clone();
            let image = image.to_owned();
            tokio::spawn(async move { ssa(&live, &image, a).await })
        })
        .collect();
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}

/// Счётчики журнала слота: сколько `cfg` и `vir_ssa` исполнилось после
/// первого патча образа (`patches` → `reexecuted_since`).
async fn executed_since_first_patch(live: &Live, image: &str) -> (u64, u64) {
    let p = call(live, "patches", json!({ "image": image })).await;
    let r = &p.structured_content.unwrap()["patches"][0]["reexecuted_since"];
    (r["cfg"].as_u64().unwrap(), r["vir_ssa"].as_u64().unwrap())
}

/// Патч входа теми же байтами: ничего не меняет, но заводит журнал
/// исполнений слота — дальше `patches` считает каждое исполнение `cfg` и
/// `vir_ssa`, в том числе первое.
async fn start_the_ledger(live: &Live, image: &str) {
    let e = entry(live, image).await;
    let byte = call(live, "bytes", json!({ "image": image, "addr": e, "len": 1 })).await;
    let hex = byte.structured_content.unwrap()["hex"].as_str().unwrap().to_owned();
    call(live, "patch", json!({ "image": image, "addr": e, "hex": hex })).await;
    assert_eq!(executed_since_first_patch(live, image).await, (0, 0));
}

/// Ворота 2: восемь клиентов делят один кэш. Свойство — механизмом, не
/// часами (RV-F3; замер ускорения — `concurrency_speedup`, `cargo xtask
/// measure`): журнал исполнений слота считает каждое исполнение `cfg` и
/// `vir_ssa`.
///
/// - Восемь разных функций kernel32 параллельно исполняют ровно те же
///   запросы, что подряд на другом сервере, и отвечают так же: ни одна
///   функция не считается дважды, ответы не зависят от порядка.
/// - Восемь читателей **одной** ещё не считанной функции — одно
///   исполнение: счёт растёт ровно на столько, на сколько его поднимает
///   один читатель (salsa: остальные ждут готового мемо), и не ноль.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn eight_readers_share_one_cache() {
    let _serial = SERIAL.lock().await;
    let Some(path) = sample(KERNEL32) else { return };

    let seq = start().await;
    let image = open(&seq, path).await;
    let (after_entry, largest) = two_eights(&seq, &image).await;
    let one = after_entry[0];
    start_the_ledger(&seq, &image).await;
    let mut sequential = Vec::new();
    for &a in &largest {
        sequential.push(ssa(&seq, &image, a).await);
    }
    let seq_eight = executed_since_first_patch(&seq, &image).await;
    let single = ssa(&seq, &image, one).await;
    let seq_one = executed_since_first_patch(&seq, &image).await;
    drop(seq);

    let par = Arc::new(start().await);
    let image = open(&par, path).await;
    assert_eq!(two_eights(&par, &image).await, (after_entry.clone(), largest.clone()));
    start_the_ledger(&par, &image).await;
    let parallel = ssa_parallel(&par, &image, &largest).await;
    let par_eight = executed_since_first_patch(&par, &image).await;
    let same_one = ssa_parallel(&par, &image, &[one; 8]).await;
    let par_one = executed_since_first_patch(&par, &image).await;

    for ((a, s), p) in largest.iter().zip(&sequential).zip(&parallel) {
        assert_eq!(text(s), text(p), "{a:#x}: parallel answer differs");
        assert_eq!(s.structured_content, p.structured_content, "{a:#x}");
        assert_eq!(s.is_error, p.is_error, "{a:#x}");
    }
    for p in &same_one {
        assert_eq!(text(p), text(&single), "{one:#x}: one of eight readers differs");
    }
    eprintln!(
        "kernel32 cfg/vir_ssa executions: eight largest sequential {seq_eight:?}, parallel {par_eight:?}; one more function, one reader +{:?}, eight readers +{:?}",
        (seq_one.0 - seq_eight.0, seq_one.1 - seq_eight.1),
        (par_one.0 - par_eight.0, par_one.1 - par_eight.1)
    );
    assert!(seq_eight.1 >= 8, "each of the eight functions runs vir_ssa: {seq_eight:?}");
    assert_eq!(par_eight, seq_eight, "parallel readers ran a query twice (or skipped one)");
    let one_reader = (seq_one.0 - seq_eight.0, seq_one.1 - seq_eight.1);
    let eight_readers = (par_one.0 - par_eight.0, par_one.1 - par_eight.1);
    assert!(one_reader.1 >= 1, "the new function ran no vir_ssa: {one_reader:?}");
    assert_eq!(
        eight_readers, one_reader,
        "eight readers of one function computed it more than once"
    );
}

/// Патч, который измеряется: вход функции, адрес внутри её тела, старый и
/// новый байт — как `vect-db/tests/patch_test.rs`: последний байт не
/// последней инструкции блока длиной ≥ 4, такой, что на отдельной базе граф
/// функции и список функций не меняются, а SSA меняется.
fn choose_target(file: &[u8]) -> (u64, u64, u8, u8) {
    let (mut db, img) = vect_db::open(file).unwrap();
    let all: Vec<u64> = functions(&db, img).clone();
    for &entry in &all {
        let f = Function::new(&db, entry);
        let graph = cfg(&db, img, f).clone();
        let ssa_before = vir_ssa(&db, img, f).as_ref().ok().cloned();
        if ssa_before.is_none() {
            continue;
        }
        let listing = vect_db::listing(&db, img, f).clone();
        for block in listing.blocks.iter().filter(|b| b.end - b.start >= 4) {
            let Some((_, body)) = block.insns.split_last() else { continue };
            for insn in body.iter().filter(|i| i.bytes.len() >= 2) {
                let addr = insn.addr + insn.bytes.len() as u64 - 1;
                let old = *insn.bytes.last().unwrap();
                let new = old ^ 0x01;
                vect_db::patch(&mut db, addr, &[new]).unwrap();
                let f = Function::new(&db, entry);
                let fits = cfg(&db, img, f) == &graph
                    && functions(&db, img) == &all
                    && vir_ssa(&db, img, f).as_ref().ok() != ssa_before.as_ref();
                if fits {
                    return (entry, addr, old, new);
                }
                vect_db::patch(&mut db, addr, &[old]).unwrap();
            }
        }
    }
    panic!("no instruction whose last byte can be patched without touching the graph");
}

/// Текст `vectre ssa` функции `addr` на базе из файла с тем же патчем.
fn reference_ssa(path: &str, file: &[u8], addr: u64, patched: (u64, u8)) -> String {
    let (mut db, img) = vect_db::open(file).unwrap();
    vect_db::patch(&mut db, patched.0, &[patched.1]).unwrap();
    let f = Function::new(&db, addr);
    let lifted = vir_low(&db, img, f);
    assert!(lifted.is_complete());
    let ssa = vir_ssa(&db, img, f).as_ref().unwrap();
    vect_print::ssa_header(path, img.parsed(&db).bits(), addr, lifted.end, ssa.blocks.len(), false)
        + &vect_print::ssa_body(lifted, ssa)
}

/// Ворота 3: `ssa` всех функций notepad64, патч одного байта в теле функции,
/// `ssa` всех снова — `vir_ssa` исполнилась заново не больше чем у двух
/// функций; `ssa` патченной функции равен `vectre ssa` на базе из файла с
/// тем же патчем.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_patch_through_mcp_recomputes_one_function() {
    let _serial = SERIAL.lock().await;
    let Some(path) = sample(NOTEPAD) else { return };
    let file = std::fs::read(path).unwrap();
    // MEM-2: рабочий набор шире образа — иначе пересчёт после вытеснения
    // (не после патча) попал бы в журнал; инкрементальность — свойство
    // мемо, рабочий набор — свойство памяти.
    let live = Arc::new(
        common::start_server(
            vect_mcp::VectServer::new(Arc::new(vect_mcp::Workspace::with_working_set(
                std::num::NonZeroUsize::new(1 << 16).unwrap(),
            ))),
            vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
            rmcp::model::ClientCapabilities::default(),
        )
        .await,
    );
    let image = open(&live, path).await;
    let all = all_functions(&live, &image).await;

    // Прогрев: SSA всех функций (ошибки построения допустимы) — иначе
    // «пересчёт» после патча был бы первым счётом. Подряд, не параллельно:
    // клиент SDK держит одно соединение на последовательные запросы, а на
    // параллельные открывает новые — девятьсот сокетов в TIME_WAIT на
    // прогон исчерпывали эфемерные порты Windows при повторных прогонах.
    let warm = async |live: &Arc<Live>| {
        let mut errors = 0;
        for &a in &all {
            errors += usize::from(ssa(live, &image, a).await.is_error == Some(true));
        }
        errors
    };
    let errors_before = warm(&live).await;

    let (entry, addr, old, new) = choose_target(&file);
    eprintln!("target: {addr:#x} in {entry:#x}, {old:#04x} -> {new:#04x}");
    let r =
        call(&live, "patch", json!({ "image": image, "addr": addr, "hex": format!("{new:02x}") }))
            .await;
    assert_eq!(
        r.structured_content.unwrap(),
        json!({ "addr": addr, "applied": 1, "status": { "state": "ok" } })
    );

    let errors_after = warm(&live).await;
    assert_eq!(errors_before, errors_after, "the patch changed how many functions refuse");

    let p = call(&live, "patches", json!({ "image": image })).await;
    let patches = p.structured_content.as_ref().unwrap()["patches"].clone();
    assert_eq!(patches.as_array().unwrap().len(), 1);
    assert_eq!(patches[0]["addr"], json!(addr));
    assert_eq!(patches[0]["old_hex"], json!(format!("{old:02x}")));
    assert_eq!(patches[0]["new_hex"], json!(format!("{new:02x}")));
    let reexecuted = &patches[0]["reexecuted_since"];
    let vir_ssa_reran = reexecuted["vir_ssa"].as_u64().unwrap();
    let cfg_reran = reexecuted["cfg"].as_u64().unwrap();
    eprintln!(
        "after one patch and ssa of {} functions: reexecuted cfg {cfg_reran}, vir_ssa {vir_ssa_reran}",
        all.len()
    );
    // Не больше двух — и не ноль: пустой журнал прошёл бы верхнюю границу,
    // ничего не доказав. Патченная функция пересчитывается точно (cfg —
    // её и всё, что зависит от страницы).
    assert!((1..=2).contains(&vir_ssa_reran), "vir_ssa re-executed for {vir_ssa_reran} functions");
    assert!(cfg_reran >= 1, "cfg re-executed for {cfg_reran} functions");
    assert!(text(&p).contains(&format!("reexecuted cfg {cfg_reran}, vir_ssa {vir_ssa_reran}")));

    let after = ssa(&live, &image, entry).await;
    assert_ne!(after.is_error, Some(true), "{}", text(&after));
    assert_eq!(text(&after), reference_ssa(path, &file, entry, (addr, new)));

    // Патч вне кода — ошибка ядра как `invalid_params`, и сервер отвечает дальше.
    let e = try_call(&live, "patch", json!({ "image": image, "addr": 0x10, "hex": "90" }))
        .await
        .unwrap_err();
    match e {
        rmcp::ServiceError::McpError(e) => {
            assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
            assert_eq!(e.message, "0x10 is not code");
        }
        other => panic!("{other:?}"),
    }
    for (hex, message) in [
        ("", "empty hex"),
        ("9", "hex has an odd number of digits (1)"),
        ("zz", "bad hex digit 'z'"),
    ] {
        let e = try_call(&live, "patch", json!({ "image": image, "addr": addr, "hex": hex }))
            .await
            .unwrap_err();
        match e {
            rmcp::ServiceError::McpError(e) => {
                assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
                assert_eq!(e.message, message);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(all_functions(&live, &image).await, all);
}

/// Ворота 4 (часть «писатель под читателями»): восемь `ssa` kernel32 и патч
/// одновременно — всё завершается быстрее минуты, патч ложится, пока
/// чтения идут, ответы равны ответам без патча (эталон — с отдельного
/// сервера, где те же восемь считались подряд), патч в журнале.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_patch_during_reads_lands_and_the_readers_answer() {
    let _serial = SERIAL.lock().await;
    let Some(path) = sample(KERNEL32) else { return };
    // Эталон без патча: самые большие функции — чтобы патч лёг посреди
    // чтений, а не после них.
    let quiet = start().await;
    let image = open(&quiet, path).await;
    let (_, eight) = two_eights(&quiet, &image).await;
    let mut baseline = Vec::new();
    for &a in &eight {
        baseline.push(ssa(&quiet, &image, a).await);
    }
    drop(quiet);

    // Свой `Workspace`: тесту нужен слот — счёт живых снимков. Восемь
    // читателей и патч идут от одного клиента (один агент): девятый вызов в
    // полёте сверх предела агента (MCP-1, 8) был бы отказом — здесь предел
    // шире, это «восемь агентов» одним клиентом.
    let ws = Arc::new(vect_mcp::Workspace::new());
    let live = Arc::new(
        common::start_server(
            vect_mcp::VectServer::new(ws.clone()).with_in_flight(16, 32),
            vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
            rmcp::model::ClientCapabilities::default(),
        )
        .await,
    );
    let image = open(&live, path).await;
    let slot = ws.get(&vect_mcp::ImageId(image.clone())).unwrap();
    assert_eq!(two_eights(&live, &image).await.1, eight);
    let e = entry(&live, &image).await;
    let byte = call(&live, "bytes", json!({ "image": image, "addr": e, "len": 1 })).await;
    let byte =
        u8::from_str_radix(byte.structured_content.unwrap()["hex"].as_str().unwrap(), 16).unwrap();

    // RV-F2: первое чтение встаёт со снимком, пока патч не поднимет флаг
    // записи (`test-hooks`), — патч ложится посреди чтения всегда. Прежняя
    // проверка «патч лёг раньше, чем кончились чтения» (`landed < elapsed`)
    // была истинна всегда: оба числа — с одних часов, второе снято позже.
    let hold = slot.hold_next_read();
    let started = Instant::now();
    let readers = {
        let live = live.clone();
        let image = image.clone();
        let eight = eight.clone();
        tokio::spawn(async move { ssa_parallel(&live, &image, &eight).await })
    };
    let reached = {
        let hold = hold.clone();
        tokio::task::spawn_blocking(move || hold.wait_reached(HANG)).await.unwrap()
    };
    assert!(reached, "no reader took a snapshot");
    let patched = call(
        &live,
        "patch",
        json!({ "image": image, "addr": e, "hex": format!("{:02x}", byte ^ 0x01) }),
    )
    .await;
    let landed = started.elapsed();
    assert_eq!(patched.structured_content.unwrap()["applied"], json!(1));
    // Патч ждал снимки: удержанная попытка уже кончилась — отменой.
    assert_eq!(hold.cancelled(), Some(true), "the patch did not cancel the read it landed under");
    let answers = tokio::time::timeout(HANG, readers).await.unwrap().unwrap();
    eprintln!(
        "eight ssa under a patch: patch landed at {landed:?}, readers done at {:?}",
        started.elapsed()
    );
    for ((a, r), b) in eight.iter().zip(&answers).zip(&baseline) {
        assert_eq!(r.is_error, b.is_error, "{a:#x}");
        assert_eq!(text(r), text(b), "{a:#x}: the answer under a patch differs");
        assert_eq!(r.structured_content, b.structured_content, "{a:#x}");
    }
    let p = call(&live, "patches", json!({ "image": image })).await;
    let patches = p.structured_content.unwrap()["patches"].clone();
    assert_eq!(patches.as_array().unwrap().len(), 1);
    assert_eq!(patches[0]["old_hex"], json!(format!("{byte:02x}")));
    let images = call(&live, "images", json!({})).await;
    assert!(text(&images).contains("1 patches"));
}
