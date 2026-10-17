//! RV-H H4: цена покадровых путей UI — образ размера mshtml.dll (74 144
//! функции, `.text` 17 МиБ) и дамп с 20 000 регионов (1,3 ГиБ). Каждый
//! замер печатает строку `FRAME_COST <находка> ключ=значение …`; порогов
//! нет (пороги — в тестах со счётчиками у самих путей). Гоняет
//! `cargo xtask measure ui_frame_cost` (release).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui_listing::{Line, LineBuilder, LineKind};
use vect_project::ImageKind;

use super::{App, Phase};
use crate::listing_doc::{CHUNK, DocSection, ListingDoc};
use crate::navmap::{NavMap, NavSection};
use crate::sample_probe::SectionInfo;
use crate::view::{FunctionRow, FunctionSnapshot, ImageTab, LoadState, ViewState};
use crate::worker::Msg;

const ID: u64 = crate::SCRATCH_IMAGE_ID;
const BASE: u64 = 0x1_8000_0000;
/// mshtml.dll (System32, 2026-03): функций и `.text`.
const MSHTML_FUNCTIONS: u64 = 74_144;
const MSHTML_TEXT: (u64, u64) = (BASE + 0x1000, BASE + 0x110_1000);
/// Дамп: регионов по 64 КиБ через 64 КиБ дыры (1,3 ГиБ содержимого).
const DUMP_REGIONS: u64 = 20_000;
const DUMP_FIRST: u64 = 0x1000_0000;
const REGION: u64 = 0x1_0000;

fn tab(bits: u32) -> ImageTab {
    ImageTab {
        image_id: ID,
        name: "frame-cost.dll".into(),
        path: PathBuf::from("frame-cost.dll"),
        kind: ImageKind::Pe,
        bits,
        base: BASE,
        entry: None,
        sha256: [0u8; 32],
    }
}

fn mshtml_rows() -> Vec<FunctionRow> {
    let step = (MSHTML_TEXT.1 - MSHTML_TEXT.0) / MSHTML_FUNCTIONS;
    (0..MSHTML_FUNCTIONS)
        .map(|i| FunctionRow::folded(MSHTML_TEXT.0 + i * step, BASE, None, None).with_bits(64))
        .collect()
}

fn dump_sections() -> Vec<SectionInfo> {
    (0..DUMP_REGIONS)
        .map(|i| {
            let start = DUMP_FIRST + i * 2 * REGION;
            SectionInfo {
                name: format!("region_{start:x}"),
                start,
                end: start + REGION,
                executable: i % 10 == 0,
            }
        })
        .collect()
}

fn mshtml_sections() -> Vec<SectionInfo> {
    vec![SectionInfo {
        name: ".text".into(),
        start: MSHTML_TEXT.0,
        end: MSHTML_TEXT.1,
        executable: true,
    }]
}

/// Вкладка со строками и открытым слотом, листинг разблокирован.
fn app_with(rows: Vec<FunctionRow>, sections: Vec<SectionInfo>, bits: u32) -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(ID);
    app.view.add_scratch(tab(bits));
    app.view.mark_slot_open(ID);
    if !rows.is_empty() {
        app.view.set_functions(ID, rows, None);
    }
    app.sample_sections.insert(ID, sections);
    app.ensure_doc(ID);
    app
}

fn data_line(addr: u64) -> Line {
    let mut l = Line::default();
    LineBuilder::new(&mut l).kind(LineKind::Data).address(addr).mnemonic("db").comment("dup(0)");
    l
}

fn insn_lines(key: u64, n: u64) -> Vec<Line> {
    (0..n)
        .map(|i| {
            let mut l = Line::default();
            LineBuilder::new(&mut l)
                .kind(LineKind::Instruction)
                .address(key + i * 4)
                .bytes(&[0x90, 0x90, 0x90, 0x90])
                .mnemonic("nop");
            l
        })
        .collect()
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn us(d: Duration, n: u64) -> f64 {
    d.as_secs_f64() * 1e6 / n.max(1) as f64
}

/// Ответить на все чанки образа в полёте: `lines(key)` — строки чанка.
fn answer_chunks(app: &mut App, lines: &dyn Fn(u64) -> Vec<Line>) {
    let keys: Vec<u64> =
        app.doc_requested.iter().filter(|(img, _)| *img == ID).map(|&(_, k)| k).collect();
    let generation = app.docs[&ID].generation();
    for key in keys {
        app.on_listing_chunk(ID, key, generation, lines(key), Vec::new());
    }
}

/// (6) пачки по 64 строки во время discovery.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn partial_function_batches() {
    let rows = mshtml_rows();
    let mut view = ViewState::new();
    view.add_scratch(tab(64));
    let t = Instant::now();
    let mut worst = Duration::ZERO;
    for batch in rows.chunks(64) {
        let b = Instant::now();
        view.extend_functions_partial(ID, batch.to_vec());
        worst = worst.max(b.elapsed());
    }
    let total = t.elapsed();
    println!(
        "FRAME_COST (6) batches={} total_ms={:.1} worst_batch_ms={:.3}",
        rows.len().div_ceil(64),
        ms(total),
        ms(worst)
    );
}

/// (7) нулевой регион: строка на чанк, экран шире кэша.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn zero_region_requests() {
    let zero = vec![SectionInfo {
        name: ".bss".into(),
        start: BASE + 0x1000,
        end: BASE + 0x1000 + 64 * 1024 * 1024,
        executable: false,
    }];
    let mut app = app_with(Vec::new(), zero, 64);
    let mut per_frame = Vec::new();
    // Окно строк стоит на месте (виджет держал бы адрес): пока чанки до
    // него сворачиваются в строку, окно идёт по адресам вперёд — запросы
    // кончаются, когда всё окно посчитано.
    for _ in 0..600 {
        let before = app.chunk_jobs;
        app.request_visible_chunks(ID, 1000..1060);
        answer_chunks(&mut app, &|k| vec![data_line(k)]);
        per_frame.push(app.chunk_jobs - before);
    }
    let frames_200_300: u64 = per_frame[200..300].iter().sum();
    let frames_500_600: u64 = per_frame[500..].iter().sum();
    println!(
        "FRAME_COST (7) frames=600 chunk_jobs={} jobs_frames_200_300={frames_200_300} jobs_frames_500_600={frames_500_600}",
        app.chunk_jobs
    );
}

/// (16) упавший чанк: ответ — отказ.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn failed_chunk_requests() {
    let mut app = app_with(Vec::new(), mshtml_sections(), 64);
    for _ in 0..100 {
        app.request_visible_chunks(ID, 0..60);
        let keys: Vec<u64> =
            app.doc_requested.iter().filter(|(img, _)| *img == ID).map(|&(_, k)| k).collect();
        for key in keys {
            let generation = app.docs[&ID].generation();
            app.handle_msg(Msg::ListingChunkFailed {
                image_id: ID,
                key,
                generation,
                err: "boom".into(),
            });
        }
    }
    println!("FRAME_COST (16) frames=100 chunk_jobs={}", app.chunk_jobs);
}

/// (15) индекс листинга дампа: вставка чанка и строки-заглушки.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn listing_index_of_a_dump() {
    let sections: Vec<DocSection> = dump_sections()
        .into_iter()
        .map(|s| DocSection { name: s.name, start: s.start, end: s.end, executable: s.executable })
        .collect();
    let t = Instant::now();
    let mut doc = ListingDoc::new(sections, "…".into());
    let build = t.elapsed();
    // Первые 200 чанков исполняемых регионов (хвост индекса — весь документ).
    let keys: Vec<u64> =
        (0..200u64).map(|i| DUMP_FIRST + (i / 16) * 10 * 2 * REGION + (i % 16) * CHUNK).collect();
    let mut chunks: Vec<(u64, Vec<Line>)> = keys.iter().map(|&k| (k, insn_lines(k, 600))).collect();
    let t = Instant::now();
    for (k, lines) in chunks.drain(..) {
        doc.insert_chunk(k, lines, Vec::new());
    }
    let insert = t.elapsed();
    // Строки-заглушки в конце документа (секция ищется на каждую).
    let n = doc.line_count();
    let t = Instant::now();
    let mut hits = 0usize;
    for i in 0..1000 {
        hits += usize::from(doc.line(n - 1 - i * 7).is_some());
    }
    let pending = t.elapsed();
    let last = DUMP_FIRST + (DUMP_REGIONS - 1) * 2 * REGION + 0x10;
    let t = Instant::now();
    for _ in 0..1000 {
        hits += usize::from(doc.line_of_addr(last).is_some());
        hits += usize::from(doc.fraction_of(last) > 0.0);
    }
    let by_addr = t.elapsed();
    println!(
        "FRAME_COST (15) lines={} build_ms={:.1} insert_us={:.1} pending_line_us={:.2} line_of_addr+fraction_us={:.2} ({hits})",
        n,
        ms(build),
        us(insert, keys.len() as u64),
        us(pending, 1000),
        us(by_addr, 1000)
    );
}

/// (13) навигатор дампа: сборка и кадр без пересборки.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn navigator_of_a_dump() {
    let sections = dump_sections();
    let exec: Vec<&SectionInfo> = sections.iter().filter(|s| s.executable).collect();
    let rows: Vec<FunctionRow> = (0..MSHTML_FUNCTIONS)
        .map(|i| {
            let s = exec[(i as usize) % exec.len()];
            let addr = s.start + (i / exec.len() as u64) * 0x20 % REGION;
            FunctionRow::folded(addr, BASE, None, None)
        })
        .collect();
    let nav: Vec<NavSection> = sections
        .iter()
        .map(|s| NavSection { name: s.name.clone(), start: s.start, end: s.end })
        .collect();
    let width = 1500;
    let t = Instant::now();
    let map = NavMap::new(nav, width);
    let statuses =
        map.column_statuses(rows.iter().map(|r| (r.addr, crate::analysis::MapStatus::Ready)));
    let build = t.elapsed();
    let painted = statuses.iter().filter(|s| **s != crate::analysis::MapStatus::Empty).count();
    let mut app = app_with(rows, sections, 64);
    let ctx = egui::Context::default();
    let input = || egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 900.0))),
        ..Default::default()
    };
    // Первый кадр собирает навигатор, дальше — кэш.
    ctx.run_ui(input(), |ui| app.paint_ida_strip(ui)).drop_without_applying_deltas();
    let t = Instant::now();
    for _ in 0..50 {
        ctx.run_ui(input(), |ui| app.paint_ida_strip(ui)).drop_without_applying_deltas();
    }
    let frame = t.elapsed();
    println!(
        "FRAME_COST (13) regions={DUMP_REGIONS} functions={MSHTML_FUNCTIONS} bands={} painted_columns={painted}/{width} build_ms={:.1} cached_frame_ms={:.3}",
        map.bands().len(),
        ms(build),
        ms(frame) / 50.0
    );
}

/// (14) «Функции [N/M]» во время автоанализа: снимок на кадр.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn analyzed_counter_during_autoanalyze() {
    let rows = mshtml_rows();
    let rvas: Vec<u64> = rows.iter().map(|r| r.rva).collect();
    let mut app = app_with(rows, mshtml_sections(), 64);
    let light = FunctionSnapshot { light: true, ..Default::default() };
    let t = Instant::now();
    let mut n = 0;
    for &rva in rvas.iter().take(500) {
        app.view.set_snapshot(ID, rva, light.clone());
        n = app.analyzed_count(ID);
    }
    println!("FRAME_COST (14) frames=500 analyzed={n} per_frame_us={:.1}", us(t.elapsed(), 500));
}

/// (19) пауза автоанализа: через сколько кадр просит перерисовку.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn paused_autoanalyze_repaint() {
    let mut app = app_with(mshtml_rows()[..64].to_vec(), mshtml_sections(), 64);
    app.enqueue_autoanalyze(ID);
    let ctx = egui::Context::default();
    let delay = |app: &mut App| {
        let out = ctx.run_ui(egui::RawInput::default(), |ui| app.paint_ida_strip(ui));
        let d = out.viewport_output.get(&egui::ViewportId::ROOT).map(|v| v.repaint_delay);
        out.drop_without_applying_deltas();
        d
    };
    // egui просит пару кадров на старте — смотрим установившийся.
    let _ = delay(&mut app);
    let _ = delay(&mut app);
    let running = delay(&mut app);
    app.set_autoanalyze_paused(ID, true);
    let _ = delay(&mut app);
    let paused = delay(&mut app);
    println!("FRAME_COST (19) running_repaint={running:?} paused_repaint={paused:?}");
}

/// (31) `va_bits` до пробы и обёртки строк Сегментов дампа.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn va_bits_and_segment_rows() {
    let mut app = app_with(mshtml_rows(), dump_sections(), 0);
    let t = Instant::now();
    let mut bits = 0;
    for _ in 0..12 * 100 {
        bits = app.va_bits();
    }
    let va = t.elapsed();
    let ctx = egui::Context::default();
    let input = || egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(400.0, 900.0))),
        ..Default::default()
    };
    ctx.run_ui(input(), |ui| app.sections_pane(ui)).drop_without_applying_deltas();
    let t = Instant::now();
    for _ in 0..50 {
        ctx.run_ui(input(), |ui| app.sections_pane(ui)).drop_without_applying_deltas();
    }
    let seg = t.elapsed();
    assert!(matches!(app.view.current_functions(), Some(LoadState::Ready(_))));
    println!(
        "FRAME_COST (31) va_bits={bits} va_bits_x12_per_frame_us={:.1} segments_frame_ms={:.3}",
        us(va, 100),
        ms(seg) / 50.0
    );
}

// ── RV-H H7: панель C и hex-панель ────────────────────────────────────────

/// Строк тела C большой функции (kernel32 печатает сотни КиБ).
const BIG_C_LINES: u32 = 12_000;
/// Кадров замера.
const FRAMES: u32 = 120;

/// Тело C, похожее на вывод декомпилятора: объявления, вызовы, ветви,
/// комментарии, строковые литералы. `BIG_C_LINES` строк.
fn big_c_body(lines: u32) -> String {
    let mut c =
        String::from("#include <stdint.h>\nint64_t sub_180001000(int64_t a0, int64_t a1) {\n");
    let mut n = 2;
    while n < lines - 1 {
        let i = n;
        let line = match i % 6 {
            0 => format!("    int64_t v{i};\n"),
            1 => format!(
                "    v{i} = sub_{:X}(a0, v{} + 0x{:x}); // call {i}\n",
                0x1_8000_1000u64 + u64::from(i) * 0x40,
                i - 1,
                i * 8
            ),
            2 => format!("    if (v{} == 0x{:x}) {{\n", i - 1, i),
            3 => format!("        *(uint32_t *)(a1 + 0x{:x}) = \"literal {i}\";\n", i * 4),
            4 => "    }\n".to_owned(),
            _ => format!("    v{i} = KERNEL32.dll!GetProcAddress(v{}, v{});\n", i - 2, i - 3),
        };
        c.push_str(&line);
        n += 1;
    }
    c.push_str("}\n");
    c
}

/// Снимок функции с большим C (баннер + тело).
fn big_snapshot() -> FunctionSnapshot {
    let body = big_c_body(BIG_C_LINES);
    let c = format!("frame-cost.dll: 64-bit, decompile of 0x180001000 (complete)\n{body}");
    let spans = (1..=BIG_C_LINES)
        .map(|line| crate::view::CSpan { line, addrs: vec![MSHTML_TEXT.0 + u64::from(line) * 4] })
        .collect();
    let c_symbols = big_c_symbols(&body);
    FunctionSnapshot { c, c_header_lines: 1, spans, c_symbols, ..FunctionSnapshot::default() }
}

/// Спаны имён тела [`big_c_body`], как их дала бы печать (C-SPAN): `sub_…`
/// — функции, `KERNEL32.dll!GetProcAddress` — импорт.
fn big_c_symbols(body: &str) -> Vec<crate::view::CSymbol> {
    use crate::view::{CSymbol, CSymbolTarget};
    const IMPORT: &str = "KERNEL32.dll!GetProcAddress";
    let mut out = Vec::new();
    for (i, text) in body.lines().enumerate() {
        let line = i as u32 + 1;
        let at = |start: usize, len: usize, target| CSymbol {
            line,
            col_start: start as u32 + 1,
            col_end: (start + len) as u32 + 1,
            target,
        };
        if let Some(start) = text.find("sub_") {
            let hex = text[start + 4..].bytes().take_while(u8::is_ascii_hexdigit).count();
            let addr = u64::from_str_radix(&text[start + 4..start + 4 + hex], 16).unwrap_or(0);
            out.push(at(start, 4 + hex, CSymbolTarget::Function(addr)));
        }
        if let Some(start) = text.find(IMPORT) {
            out.push(at(start, IMPORT.len(), CSymbolTarget::Import(0)));
        }
    }
    out
}

/// Вкладка размера mshtml, текущая функция — с [`big_snapshot`].
fn app_with_big_function() -> App {
    let mut app = app_with(mshtml_rows(), mshtml_sections(), 64);
    let rva = MSHTML_TEXT.0 - BASE;
    assert!(app.view.select_function(rva), "first function selected");
    app.view.set_snapshot(ID, rva, big_snapshot());
    app
}

/// Байт, которые держат галлеи кадра (текст, глифы, сетки строк) — оценка
/// памяти, которую панель держит в кэше галлей egui.
fn galley_bytes(out: &egui_test_rig::FrameOutput) -> usize {
    use std::mem::size_of;
    out.galleys()
        .iter()
        .map(|(_, g)| {
            let rows: usize = g
                .rows
                .iter()
                .map(|r| {
                    r.glyphs.len() * size_of::<egui::epaint::text::Glyph>()
                        + r.visuals.mesh.vertices.len() * size_of::<egui::epaint::Vertex>()
                        + r.visuals.mesh.indices.len() * size_of::<u32>()
                })
                .sum();
            g.job.text.len() + g.job.sections.len() * size_of::<egui::text::LayoutSection>() + rows
        })
        .sum()
}

/// Кадры панели: `idle` — без ввода, `scroll` — колесо над панелью каждый
/// кадр. Возвращает (мс на кадр покоя, мс на кадр прокрутки, байт галлей
/// одного кадра покоя).
fn pane_frames(app: &mut App, paint: fn(&mut App, &mut egui::Ui)) -> (f64, f64, usize) {
    let rig = egui_test_rig::Rig::new(egui::vec2(1200.0, 900.0));
    let center = egui::pos2(600.0, 450.0);
    let frame = |app: &mut App, events: Vec<egui::Event>| {
        rig.frame(events, |ui| {
            egui::CentralPanel::default().show(ui, |ui| paint(app, ui));
        })
    };
    // Прогрев: раскладка, атлас, кэши.
    for _ in 0..3 {
        let _ = frame(app, vec![egui::Event::PointerMoved(center)]);
    }
    let out = frame(app, vec![egui::Event::PointerMoved(center)]);
    let bytes = galley_bytes(&out);
    let t = Instant::now();
    for _ in 0..FRAMES {
        let _ = frame(app, Vec::new());
    }
    let idle = ms(t.elapsed()) / f64::from(FRAMES);
    let t = Instant::now();
    for _ in 0..FRAMES {
        let _ = frame(
            app,
            vec![
                egui::Event::PointerMoved(center),
                egui_test_rig::ev::wheel(egui::vec2(0.0, -60.0), egui::Modifiers::NONE),
            ],
        );
    }
    let scroll = ms(t.elapsed()) / f64::from(FRAMES);
    (idle, scroll, bytes)
}

fn paint_c(app: &mut App, ui: &mut egui::Ui) {
    app.c_body(ui, ID);
}

fn paint_hex(app: &mut App, ui: &mut egui::Ui) {
    app.hex_body(ui);
}

/// (1) панель C на функции с C в сотни КиБ: кадр покоя и прокрутки, память
/// (галлеи кадра + модель текста).
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn c_pane_of_a_big_function() {
    let mut app = app_with_big_function();
    let text = match app.view.current_snapshot() {
        Some(LoadState::Ready(s)) => s.c.len(),
        _ => 0,
    };
    let (idle, scroll, bytes) = pane_frames(&mut app, paint_c);
    let pane = app.tables.get(&ID).map(|t| &t.c_pane.model);
    let model = pane.map_or(0, crate::c_view::CModel::heap_bytes);
    let fallback = pane.map_or(0, crate::c_view::CModel::fallback_refs);
    println!(
        "FRAME_COST (1) c_lines={BIG_C_LINES} c_bytes={text} idle_frame_ms={idle:.3} scroll_frame_ms={scroll:.3} galley_bytes={bytes} model_bytes={model} fallback_refs={fallback}"
    );
}

/// (29) hex-панель на всём образе: mshtml.dll (System32) и полный дамп
/// процесса (`VECTRE_FRAME_COST_DUMP`, иначе дамп владельца, если есть) —
/// построение отрезков, кадр покоя и прокрутки, память. Нет файла —
/// строка `skipped`.
#[test]
#[ignore = "measurement: cargo xtask measure ui_frame_cost"]
fn hex_pane_of_a_big_image() {
    let dump = std::env::var_os("VECTRE_FRAME_COST_DUMP").map_or_else(
        || std::path::PathBuf::from(r"F:\Games\AdenLand\system-aden.land\LOG\child_overlay.dmp"),
        std::path::PathBuf::from,
    );
    let mshtml = std::path::PathBuf::from(r"C:\Windows\System32\mshtml.dll");
    for (label, path) in [("mshtml.dll", mshtml), ("dump", dump)] {
        let Ok(image) = vect_image::Image::open_path(&path) else {
            println!("FRAME_COST (29) {label} skipped: no {}", path.display());
            continue;
        };
        let image = std::sync::Arc::new(image);
        let t = Instant::now();
        let src = crate::hex_pane::ImageBytes::new(std::sync::Arc::clone(&image));
        let build = t.elapsed();
        let ranges = src.ranges().len();
        let mut app = app_with_big_function();
        app.slot_images.insert(ID, image);
        let (idle, scroll, bytes) = pane_frames(&mut app, paint_hex);
        println!(
            "FRAME_COST (29) image={label} ranges={ranges} ranges_build_ms={:.3} idle_frame_ms={idle:.3} scroll_frame_ms={scroll:.3} galley_bytes={bytes} snapshot_hex_bytes=0",
            ms(build)
        );
    }
}
