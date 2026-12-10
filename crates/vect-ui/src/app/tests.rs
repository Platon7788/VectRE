//! Тесты `App`: общие помощники; сами тесты — в `tests/<тема>.rs`.

mod agent_annotation_writes;
mod annotations;
mod autoanalyze;
mod autoanalyze_strip;
mod basics;
mod dock1;
mod dup;
mod emulate;
mod export;
mod file_triage;
mod fix_rn;
mod functions_table;
mod graph_refresh;
mod heaps;
mod hub;
mod layout;
mod listing;
mod listing_xrefs;
mod make_function;
mod mp;
mod mp2;
mod mp3;
mod names;
mod notices;
mod palette;
mod places;
mod project;
mod recorded;
mod rgn;
mod rgn3;
mod sample_tabs;
mod scr2;
mod search;
mod set1;
mod tool_windows;
mod uifix;
mod window_frames;
mod window_layout;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::vtable::GraphKey;
use egui::Ui;
use egui_icons::icons::{
    ICON_ACCOUNT_TREE, ICON_ALT_ROUTE, ICON_CODE, ICON_DATA_OBJECT, ICON_DOWNLOAD, ICON_EDIT,
    ICON_SEARCH, ICON_SETTINGS, ICON_TAG, ICON_TERMINAL, ICON_UPLOAD,
};
use egui_vtable::TableEvents;
use vect_project::ImageKind;

use super::drop::{DropAction, classify_drop};
use super::panes::{cfg_graph_pane, loading_line};
use super::*;
use crate::i18n::Key;
use crate::nav::NavItem;
use crate::project_hub;
use crate::sound::Cue;
use crate::view::LoadState;
use crate::worker::{Msg, ProjectFileOp};

fn six_rows() -> Vec<crate::view::FunctionRow> {
    let base = 0x1400_0000;
    (1..=6u64)
        .map(|i| crate::view::FunctionRow::folded(base + i * 0x1000, base, None, None))
        .collect()
}

/// LOG-1: отчёты, опубликованные для образа `image` (слушатель процесса
/// общий — тесты различают свои по имени образа).
struct PerfCapture {
    seen: Arc<std::sync::Mutex<Vec<vect_perf::PerfReport>>>,
    id: vect_perf::ListenerId,
}

impl PerfCapture {
    fn of(image: &'static str) -> Self {
        let seen: Arc<std::sync::Mutex<Vec<vect_perf::PerfReport>>> = Arc::default();
        let id = vect_perf::add_listener({
            let seen = Arc::clone(&seen);
            move |r: &vect_perf::PerfReport| {
                if r.image == image {
                    seen.lock().unwrap().push(r.clone());
                }
            }
        });
        Self { seen, id }
    }

    fn of_phase(&self, phase: vect_perf::Phase) -> Vec<vect_perf::PerfReport> {
        self.seen.lock().unwrap().iter().filter(|r| r.phase == phase).cloned().collect()
    }
}

impl Drop for PerfCapture {
    fn drop(&mut self) {
        vect_perf::remove_listener(self.id);
    }
}

fn walk_of(r: &vect_perf::PerfReport) -> vect_perf::WalkStats {
    match &r.detail {
        vect_perf::Detail::Walk(w) => w.clone(),
        other => panic!("not a walk: {other:?}"),
    }
}

fn light_reply(app: &mut App, image_id: u64, rva: u64) {
    app.handle_msg(Msg::Snapshot { image_id, rva, snap: light_snapshot(), open_gen: 0 });
}

/// MEM-1a: прогрев сигнатур образа кончился (ответ последней порции).
fn warmed(app: &mut App, image_id: u64) {
    app.handle_msg(Msg::SignaturesWarmed {
        image_id,
        warmed: Vec::new(),
        next: None,
        done: 0,
        total: 0,
    });
}

fn inflight_of(app: &App, image_id: u64) -> usize {
    app.autoanalyze_inflight.iter().filter(|(img, _)| *img == image_id).count()
}

fn queued_of(app: &App, image_id: u64) -> usize {
    app.autoanalyze.get(&image_id).map_or(0, |s| s.queue.len())
}

/// Образец проекта; его файл есть: об образце, которого нет на месте, VectRE
/// спрашивает.
fn project_tab(id: u64, name: &str) -> crate::view::ImageTab {
    let path = std::env::temp_dir().join(name);
    if !path.exists() {
        std::fs::write(&path, b"MZ").expect("a sample file");
    }
    crate::view::ImageTab {
        image_id: id,
        name: name.into(),
        path,
        kind: ImageKind::Pe,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        sha256: [0u8; 32],
    }
}

fn opened_project(path: &Path, overlay: BTreeMap<(u64, u64), String>) -> Msg {
    let mut comments = BTreeMap::new();
    if !overlay.is_empty() {
        comments.insert((1u64, 0x1010u64), "old project comment".to_string());
    }
    Msg::OpenedProject {
        path: path.to_path_buf(),
        images: Vec::new(),
        overlay,
        comments,
        user_functions: BTreeMap::new(),
    }
}

/// Проект с одним открытым образом 1 и готовым списком функций.
fn app_with_project_image() -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.settings.application.autosave_functions_after_discover = false;
    let path = std::env::temp_dir().join(format!("vect-ui-b6-{}.vectre", std::process::id()));
    app.handle_msg(opened_project(&path, BTreeMap::new()));
    app.view.push_image_ex(project_tab(1, "a.exe"), true);
    app.analysis_unlocked.insert(1);
    // P7.4: индекс сохраняется со штампом фактов из `Msg::Opened`.
    app.handle_msg(Msg::Opened {
        image_id: 1,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        dump_meta: None,
        facts: "discovery-facts/1:test".into(),
        source: vect_project::IndexSource::capture(
            &std::env::current_exe().expect("exe"),
            &[],
            vect_db::DISCOVERY_ANALYZER,
        )
        .ok(),
        image: None,
        key: None,
    });
    app.handle_msg(Msg::Functions {
        image_id: 1,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        rows: six_rows(),
    });
    app
}

/// Ответить на все чанки образа `id` в полёте строками `lines(key)`.
fn answer_chunks(app: &mut App, id: u64, lines: &dyn Fn(u64) -> Vec<egui_listing::Line>) {
    let keys: Vec<u64> =
        app.doc_requested.iter().filter(|(img, _)| *img == id).map(|&(_, k)| k).collect();
    let generation = app.docs[&id].generation();
    for key in keys {
        app.on_listing_chunk(id, key, generation, lines(key), Vec::new());
    }
}

/// Тексты всех `Shape::Text` кадра.
fn painted_texts(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
    shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
            _ => None,
        })
        .collect()
}

/// Один кадр каркаса; фигуры — для проверок.
fn frame(app: &mut App, ctx: &egui::Context) -> Vec<egui::epaint::ClippedShape> {
    shapes_of(ctx.run_ui(screen_input(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }))
}

fn functions_table(app: &App) -> &egui_vtable::TableState {
    &app.tables.get(&crate::SCRATCH_IMAGE_ID).expect("per-image table state").functions
}

/// Адрес, который приложение запросило у листинга и который ещё не
/// забрал кадр: так проверяется переход, не дожидаясь отрисовки виджета.
fn pending_goto(app: &App) -> Option<u64> {
    app.tables.get(&crate::SCRATCH_IMAGE_ID)?.pending_goto
}

/// `TableEvents` теперь `#[non_exhaustive]` — литерал с полем и
/// `..Default::default()` из внешнего крейта запрещён. Хелперы собирают
/// одно событие поверх пустого дефолта.
fn ev_click(n: usize) -> TableEvents {
    let mut e = TableEvents::default();
    e.clicked = Some(n);
    e
}
fn ev_activate(n: usize) -> TableEvents {
    let mut e = TableEvents::default();
    e.activated = Some(n);
    e
}
fn ev_double(n: usize) -> TableEvents {
    let mut e = TableEvents::default();
    e.double_clicked = Some(n);
    e
}

/// Приложение с одной функцией `main` в scratch-образе: каркас анализа
/// рисуется целиком — колонка, зазор, контент.
fn shell_app() -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![main_row()], None);
    app
}

fn shell_ctx() -> egui::Context {
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_icons::install(&ctx);
    vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
    ctx
}

const SCREEN: egui::Rect = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1200.0, 800.0));

fn screen_input() -> egui::RawInput {
    egui::RawInput { screen_rect: Some(SCREEN), ..Default::default() }
}

/// Фигуры кадра — и сразу отпустить `FullOutput`: красный assert при
/// живом `out` уронил бы debug_assert в Drop `TexturesDelta` и убил бы
/// весь тестовый бинарник, а не один тест.
fn shapes_of(mut out: egui::FullOutput) -> Vec<egui::epaint::ClippedShape> {
    let shapes = std::mem::take(&mut out.shapes);
    out.drop_without_applying_deltas();
    shapes
}

/// Рамки блоков — Сегменты, Функции, контент, в этом порядке: высокие
/// прямоугольники с обводкой правее рейла (чипы и поле поиска — по
/// 20 px, рейл — у самого левого края окна).
fn painted_boxes(shapes: &[egui::epaint::ClippedShape]) -> (egui::Rect, egui::Rect, egui::Rect) {
    let mut boxes: Vec<egui::Rect> = shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Rect(r)
                if r.stroke.width > 0.0 && r.rect.height() >= 100.0 && r.rect.left() >= 1.0 =>
            {
                Some(r.rect)
            }
            _ => None,
        })
        .collect();
    boxes.sort_by(|a, b| a.left().total_cmp(&b.left()).then(a.top().total_cmp(&b.top())));
    assert_eq!(boxes.len(), 3, "Segments, Functions and the content box: {boxes:?}");
    assert!((boxes[0].left() - boxes[1].left()).abs() <= 0.5, "{boxes:?}");
    assert!(boxes[0].top() < boxes[1].top(), "{boxes:?}");
    (boxes[0], boxes[1], boxes[2])
}

fn section(name: &str, start: u64, end: u64) -> crate::sample_probe::SectionInfo {
    crate::sample_probe::SectionInfo {
        name: name.into(),
        start,
        end,
        executable: name.starts_with(".text"),
    }
}

/// Текст заголовка колонки `label` в кадре: левый край его галереи.
fn header_x(shapes: &[egui::epaint::ClippedShape], label: &str) -> f32 {
    shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == label => Some(t.pos.x),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{label:?} painted"))
}

/// Сколько раз кадр рисует `text`. Заголовок окна считается рядом с
/// одноимённым чипом полосы инструментов, поэтому сравнивают с кадром,
/// где окно закрыто, а не с нулём.
fn text_count(shapes: &[egui::epaint::ClippedShape], text: &str) -> usize {
    painted_texts(shapes).iter().filter(|t| t.as_str() == text).count()
}

/// Кадр одной полосы инструментов: её прямоугольник, коробки чипов
/// (обведённые `CHIP_H`-прямоугольники) и чернила подписей: у текста —
/// квад первого глифа (заглавная, по ней мерим высоту заглавных), у
/// иконки Material (частная зона Unicode) — чернила всего глифа.
fn tool_strip_geometry(
    app: &mut App,
    ctx: &egui::Context,
) -> (egui::Rect, Vec<egui::Rect>, Vec<(String, egui::Rect)>) {
    let mut strip = egui::Rect::NOTHING;
    let out = ctx.run_ui(screen_input(), |ui| {
        strip = ui.scope(|ui| app.paint_tools_strip(ui)).response.rect;
    });
    let mut chips = Vec::new();
    let mut inks = Vec::new();
    for s in &out.shapes {
        match &s.shape {
            egui::Shape::Rect(r)
                if r.stroke.width > 0.0
                    && (r.rect.height() - crate::shell::CHIP_H).abs() < 0.01 =>
            {
                chips.push(r.rect);
            }
            egui::Shape::Text(t) => {
                let text = t.galley.text().to_owned();
                let icon = text.chars().any(|c| ('\u{E000}'..='\u{F8FF}').contains(&c));
                let ink = if icon {
                    t.galley.mesh_bounds.translate(t.pos.to_vec2())
                } else {
                    let row = &t.galley.rows[0];
                    let g = &row.glyphs[0];
                    let top = t.pos.y + row.pos.y + (g.pos.y + g.uv_rect.offset.y).round();
                    let left = t.pos.x + row.pos.x + g.pos.x + g.uv_rect.offset.x;
                    // Заглавная — от вершины до базовой линии: выносной
                    // элемент (`Д` у «Диагностики») в высоту буквы не входит.
                    let baseline = (t.pos.y + row.pos.y + g.pos.y).round();
                    let h = g.uv_rect.size.y.min((baseline - top).max(1.0));
                    egui::Rect::from_min_size(
                        egui::pos2(left, top),
                        egui::vec2(g.uv_rect.size.x, h),
                    )
                };
                inks.push((text, ink));
            }
            _ => {}
        }
    }
    out.drop_without_applying_deltas();
    (strip, chips, inks)
}

/// Все окна `App` с иконкой заголовка: `(заголовок, глиф)`. Граф и C
/// носят в заголовке текущую функцию (`shell_app` выбирает `main`).
fn tool_window_titles(app: &App) -> Vec<(String, &'static str)> {
    let loc = app.locale();
    let row = app.view.current_row().expect("shell_app selects main");
    let of_function = |pane: &str| format!("{}:{:#x} - {}", row.name, row.addr, pane);
    vec![
        (loc.t(Key::ConsoleTitle).to_owned(), ICON_TERMINAL.codepoint),
        (of_function(loc.t(Key::PaneGraph)), ICON_ACCOUNT_TREE.codepoint),
        (of_function(loc.t(Key::PaneC)), ICON_CODE.codepoint),
        (loc.t(Key::PaneHex).to_owned(), ICON_TAG.codepoint),
        (loc.t(Key::XrefsHeader).to_owned(), ICON_ALT_ROUTE.codepoint),
        (loc.t(Key::PaneImports).to_owned(), ICON_DOWNLOAD.codepoint),
        (loc.t(Key::PaneExports).to_owned(), ICON_UPLOAD.codepoint),
        (loc.t(Key::PaneTypes).to_owned(), ICON_DATA_OBJECT.codepoint),
        (loc.t(Key::SearchTitle).to_owned(), ICON_SEARCH.codepoint),
        (loc.t(Key::RenameTitle).to_owned(), ICON_EDIT.codepoint),
        (loc.t(Key::SettingsTitle).to_owned(), ICON_SETTINGS.codepoint),
    ]
}

fn set_all_tool_windows(app: &mut App, open: bool) {
    app.settings_open = open;
    app.console_open = open;
    app.graph_open = open;
    app.c_open = open;
    app.hex_open = open;
    app.xrefs_open = open;
    app.imports_open = open;
    app.exports_open = open;
    app.types_open = open;
    app.search_open = open;
    app.rename = open.then(|| RenameState {
        image_id: crate::SCRATCH_IMAGE_ID,
        rva: main_row().rva,
        text: "main".into(),
    });
}

/// Кадр с клавишей `key` (без модификаторов).
fn key_frame(
    app: &mut App,
    ctx: &egui::Context,
    key: egui::Key,
) -> Vec<egui::epaint::ClippedShape> {
    let input = egui::RawInput {
        screen_rect: Some(SCREEN),
        // Нажатие и отпускание в одном кадре: иначе egui считает
        // следующее нажатие той же клавиши автоповтором (клавиша «зажата»).
        events: vec![
            egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::default(),
            },
            egui::Event::Key {
                key,
                physical_key: None,
                pressed: false,
                repeat: false,
                modifiers: egui::Modifiers::default(),
            },
        ],
        ..Default::default()
    };
    shapes_of(ctx.run_ui(input, |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }))
}

fn offer_for_test() -> SampleOffer {
    SampleOffer {
        image_id: crate::SCRATCH_IMAGE_ID,
        probe: SampleProbe {
            path: PathBuf::from("foo.exe"),
            name: "foo.exe".into(),
            kind: ImageKind::Pe,
            bits: 64,
            base: 0x1_4000_0000,
            entry: Some(0x1_4000_1000),
            entry_rva: Some(0x1000),
            size_of_image: 0x5000,
            file_size: 4096,
            timestamp: None,
            subsystem: None,
            sections: vec![],
            pdb: None,
            version: Default::default(),
            module_count: None,
            captured_bytes: None,
        },
        function_count: None,
    }
}

/// Глиф заголовка окна C в кадре — окно нарисовано.
fn c_window_painted(app: &mut App, ctx: &egui::Context) -> bool {
    // Второй кадр: первый у новой `Area` — невидимый sizing pass.
    let _ = frame(app, ctx);
    text_count(&frame(app, ctx), ICON_CODE.codepoint) > 0
}

fn scratch_tab(name: &str) -> crate::view::ImageTab {
    scratch_tab_id(name, crate::SCRATCH_IMAGE_ID)
}

fn scratch_tab_id(name: &str, image_id: u64) -> crate::view::ImageTab {
    crate::view::ImageTab {
        image_id,
        name: name.into(),
        path: PathBuf::from(name),
        kind: ImageKind::Pe,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        sha256: [0u8; 32],
    }
}

fn main_row() -> crate::view::FunctionRow {
    crate::view::FunctionRow::folded(0x1400_1000, 0x1400_0000, Some("main"), None)
}

fn light_snapshot() -> crate::view::FunctionSnapshot {
    crate::view::FunctionSnapshot {
        light: true,
        listing: "light list".into(),
        ..Default::default()
    }
}

fn hit(text: &str) -> crate::view::SearchHit {
    crate::view::SearchHit {
        addr: 0x1400_1000,
        rva: 0x1000,
        kind: vect_db::HitKind::Ascii,
        section: ".rdata".into(),
        text: text.into(),
        func_rva: Some(0x1000),
    }
}

fn search_seq_of(app: &App, image_id: u64) -> u64 {
    app.search_state.images.get(&image_id).map_or(0, |e| e.seq)
}

fn run_ui(ctx: &egui::Context, input: egui::RawInput, add: impl FnMut(&mut Ui)) {
    ctx.run_ui(input, add).drop_without_applying_deltas();
}

// --- B9b «Make function here» ------------------------------------------

/// Собрать App с одной scratch-вкладкой, известной base и одной
/// исполняемой секцией `.text` в `[0x1400_1000, 0x1400_5000)`.
/// Функций в таблице ещё нет — `add_user_function_row` в
/// `make_function_here` должен создать первый Ready-slot.
fn app_with_exec_section() -> App {
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab_id("foo.exe", id));
    app.view.set_image_meta(id, 64, 0x1400_0000);
    app.sample_sections.insert(id, vec![section(".text", 0x1400_1000, 0x1400_5000)]);
    app
}

/// Проект с образом 1 (вкладка открыта, база и `.text` те же, что у
/// [`app_with_exec_section`]) — «Make function» пишется только образу
/// проекта (RV-H H3).
fn project_app_with_exec_section() -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.set_project(PathBuf::from("t.vectre"), vec![project_tab(1, "a.exe")]);
    app.view.set_image_meta(1, 64, 0x1400_0000);
    app.sample_sections.insert(1, vec![section(".text", 0x1400_1000, 0x1400_5000)]);
    app
}
