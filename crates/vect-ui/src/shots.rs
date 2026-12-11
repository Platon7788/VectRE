//! Снимки экрана UI без окна (фича `test-harness`; запуск — `cargo xtask
//! shots`, раздел «UI testing» в `AGENTS.md`).
//!
//! Настоящий [`App`] (пул, воркер, писатель проекта; хост MCP выключен,
//! настройки — умолчания, не `VectRE.app` пользователя) на потоке теста:
//! кадр `App::ui` тем же `run_frame`, что у окна, с той же темой и шрифтами
//! (`vect_theme::install_window_fonts`, `NXT_DARK`, иконки Material), рисуется
//! `egui_wgpu` в текстуру (`gpu`) и пишется в PNG. Окна ОС нет ни на одном
//! шаге — ни видимого, ни скрытого.
//!
//! Сцена — функция над [`Stage`]: что-то открыть, дождаться данных, снять.
//! Общая стартовая точка всех сцен — проект из двух образов корпуса
//! (`lua-x64-O2.exe` сохранён, `strings-x64-Od.exe` с несохранённым
//! индексом функций), текущая — первая, в Функциях выбрана точка входа.
//! Шрифты системы — тот же провайдер, что у окна (`vect_theme::window_font_set`),
//! подключённый до первой сцены. Чего здесь нет: масштаба экрана — кадр
//! всегда 1600 × 1000 при `pixels_per_point = 1`.

mod dup;
mod emu;
mod gpu;
mod mp;
mod pop;
mod rgn;
mod set1;
mod str2;
mod ui4;
mod ui5;
mod ui6;
mod ui7;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::app::App;

/// Размер кадра, px.
pub const SIZE: [u32; 2] = [1600, 1000];

/// Предохранитель ожиданий сцены (открытие образа, строки) — не мера.
const HANG: Duration = Duration::from_secs(180);

/// Шаг часов egui за кадр: анимации (появление окна, вкладки) кончаются за
/// пару кадров, снимок не ловит полупрозрачный промежуток.
const TICK: f64 = 0.25;

/// Метка подписи баннера листинга (`worker/banner.rs`), сцена `banner`.
const BANNER_MARK: &str = "Pl\u{2200}ton";

/// Образы корпуса сцен: текущий (сохранён), с несохранённым индексом
/// функций, ещё один сохранённый (под указателем в сцене `tabs`).
const LUA: &str = "lua-x64-O2.exe";
const STRINGS: &str = "strings-x64-Od.exe";
const CALLS: &str = "calls-x64-Od.exe";
const EMULATE_SCENE: &str = "emulate-function";
const EMULATE_MODAL: &str = "vect_emulate_function";

/// Угол кадра сцены `tabs` (заголовок, вкладки, навигатор), px кадра.
const TABS_STRIP: [u32; 2] = [800, 80];

/// Вырез сцены `banner` вокруг подписи баннера листинга, px кадра.
const BANNER_CROP: [u32; 2] = [560, 90];

/// Сцены по порядку: имя файла и что делает.
pub const SCENES: &[(&str, &str)] = &[
    ("main", "main window: three sample tabs, the second one with unsaved state"),
    ("tabs", "the sample tab strip, 2x: active, dirty and hovered tabs"),
    ("settings", "the Settings window"),
    ("settings-places", "Settings → Projects: where files live (APPDIR)"),
    ("strings", "the Strings window of the current tab"),
    ("diagnostics", "the Diagnostics window of the current tab"),
    ("recovery", "the listing recovery window with one draft"),
    ("tabs-menu", "right click on the second sample tab"),
    ("splitter-hover", "the pointer over the Сегменты / Функции splitter"),
    ("windows-menu", "the toolbar «Окна ▾» menu open"),
    ("banner", "the listing banner signature, 2x"),
    ("refusal-toast", "Hex: Ctrl+G past the image three times — one toast «(×3)»"),
    ("hex-menu", "right click on a hex byte, «Копировать как» open"),
    ("graph-menu", "right click on a CFG block of the first tab"),
    ("graph-tab2", "the Graph window on the third tab: its own CFG"),
    ("typed-data", "the second tab's listing at __security_cookie: a typed global and its xrefs"),
    ("typed-data-tip", "the same line hovered: the proof tip (i18n)"),
    (EMULATE_SCENE, "the Run function dialog for busy, before executing it"),
    // Последней: кнопка остаётся нажатой, а размер колонки — в памяти egui.
    ("splitter-drag", "the column splitter dragged 60 px to the right, button held"),
];

/// Все сцены: [`SCENES`], затем сцены UI-4 ([`ui4::SCENES`]) и UI-5
/// ([`ui5::SCENES`]), но
/// `splitter-drag` — последней (кнопка остаётся нажатой).
fn all_scenes() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    let (last, head) = SCENES.split_last().expect("scenes");
    head.iter()
        .chain(ui4::SCENES)
        .chain(ui5::SCENES)
        .chain(ui6::SCENES)
        .chain(ui7::SCENES)
        .chain(dup::SCENES)
        .chain(mp::SCENES)
        .chain(rgn::SCENES)
        .chain(set1::SCENES)
        .chain(str2::SCENES)
        .chain(pop::SCENES)
        .chain(emu::SCENES)
        .chain(std::iter::once(last))
}

/// Снять сцены `only` (пусто — все) в `out/<сцена>.png`; итог — пути
/// снимков и строка «чем рисовали».
pub fn run(corpus: &Path, out: &Path, only: &[String]) -> Result<(Vec<PathBuf>, String)> {
    for name in only {
        if !all_scenes().any(|(s, _)| s == name) {
            let known: Vec<&str> = all_scenes().map(|(s, _)| *s).collect();
            bail!("unknown scene {name:?}; known: {}", known.join(", "));
        }
    }
    std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    let work = out.join(".work");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).with_context(|| format!("create {}", work.display()))?;
    let result = (|| {
        let mut stage = Stage::new(corpus, &work)?;
        let adapter = stage.gpu.adapter.clone();
        let mut written = Vec::new();
        for (name, _) in all_scenes() {
            if !only.is_empty() && !only.iter().any(|o| o == name) {
                continue;
            }
            stage.reset()?;
            stage.scene(name)?;
            // Модалку сцены просят только сцены вопроса (DUP-1, MP-2); у прочих
            // открытая — утечка состояния.
            if let Some(modal) = stage.app.shots_open_modal().filter(|_| {
                !dup::wants_modal(name)
                    && !mp::wants_modal(name)
                    && !rgn::wants_modal(name)
                    && !set1::wants_modal(name)
            }) {
                bail!("scene {name:?}: the {modal} modal is open");
            }
            if *name != EMULATE_SCENE && stage.emulate_modal_visible() {
                bail!("scene {name:?}: the emulation modal is open");
            }
            let path = out.join(format!("{name}.png"));
            let crop = stage.crop.take();
            stage.shoot(&path, crop)?;
            written.push(path);
        }
        stage.app.shutdown();
        Ok((written, adapter))
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

/// App, его контекст egui и цель отрисовки — состояние между кадрами.
pub struct Stage {
    app: App,
    ctx: egui::Context,
    gpu: gpu::Offscreen,
    time: f64,
    /// Позиция указателя, пока сцена его держит (меню вкладки).
    pointer: Option<egui::Pos2>,
    /// Вырез снимка сцены: левый верхний угол и размер, px кадра (снимок
    /// увеличен вдвое); `None` — весь кадр.
    crop: Option<([u32; 2], [u32; 2])>,
    /// Первый образ проекта (сохранён, текущий в сценах).
    lua: u64,
    /// Третий образ (сцена `graph-tab2`).
    calls: u64,
    /// Второй образ и адрес его `__security_cookie` по карте данных
    /// (сцена `typed-data`, F21).
    strings: u64,
    cookie: Option<u64>,
    /// Каталог образов корпуса (сцены DUP-1 открывают их файлы ещё раз).
    corpus: PathBuf,
    /// Рабочий каталог сцен и проект сцен (MP-1: сцена второго проекта
    /// кладёт свой рядом, `reset` закрывает все прочие).
    work: PathBuf,
    project: PathBuf,
    /// Фигуры последнего кадра — найти, куда щёлкнуть.
    last: Vec<egui::epaint::ClippedShape>,
    /// Текстуры, отпущенные последним кадром: освобождаются перед
    /// следующим, когда его фигуры уже нарисованы.
    pending_free: Vec<egui::TextureId>,
}

/// Фигуры одного кадра.
struct Frame {
    shapes: Vec<egui::epaint::ClippedShape>,
    pixels_per_point: f32,
}

impl Stage {
    fn new(corpus: &Path, work: &Path) -> Result<Self> {
        let gpu = gpu::Offscreen::new(SIZE)?;
        let ctx = egui::Context::default();
        // The window's set (`vect_theme::window_font_set`): the system fonts
        // through the same provider, so the shot shows the window's glyphs.
        vect_theme::install_window_fonts(&ctx);
        crate::theme::install(&ctx, &crate::theme::startup_tokens());

        let project = work.join("shots.vectre");
        let (lua, strings, calls) = {
            let p = vect_project::Project::create(&project).context("create the project")?;
            let add = |name: &str| p.add_image(&corpus.join(name), None).context(name.to_owned());
            (add(LUA)?, add(STRINGS)?, add(CALLS)?)
        };
        let mut settings = crate::settings::Settings::default();
        // Список функций не пишется сам — у второй вкладки остаётся
        // несохранённое (первую сцена сохраняет явно).
        settings.application.autosave_functions_after_discover = false;
        let app = App::headless(settings, || {});
        let cookie = std::fs::read(corpus.join(STRINGS)).ok().and_then(|file| {
            let (db, img) = vect_db::open(&file).ok()?;
            let m = vect_db::ModuleBase::new(&db, img.parsed(&db).base());
            let types = vect_db::module_data_types(&db, img, m);
            types.rows.iter().find(|r| r.label() == Some("__security_cookie")).map(|r| r.start)
        });
        let mut stage = Self {
            app,
            ctx,
            gpu,
            time: 0.0,
            pointer: None,
            crop: None,
            lua,
            calls,
            strings,
            cookie,
            corpus: corpus.to_path_buf(),
            work: work.to_path_buf(),
            project: project.clone(),
            last: Vec::new(),
            pending_free: Vec::new(),
        };
        stage.app.shots_open_project(project, lua);
        stage.wait("the first sample opens", |app| app.shots_tab_ready(lua))?;
        stage.app.shots_open_sample(strings);
        stage.wait("the second sample opens", |app| app.shots_tab_ready(strings))?;
        stage.app.shots_open_sample(calls);
        stage.wait("the third sample opens", |app| app.shots_tab_ready(calls))?;
        stage.app.shots_save(lua);
        stage.app.shots_save(calls);
        stage.wait("the first and third samples are saved", |app| {
            !app.shots_unsaved(lua) && app.shots_unsaved(strings) && !app.shots_unsaved(calls)
        })?;
        Ok(stage)
    }

    /// Чистое главное окно: окна закрыты, текущая — первая вкладка, в
    /// Функциях — её точка входа.
    fn reset(&mut self) -> Result<()> {
        self.pointer = None;
        self.crop = None;
        self.app.shots_close_windows();
        self.app.shots_clear_heaps();
        self.app.shots_clear_recovery();
        self.app.shots_clear_toasts();
        self.app.shots_close_modals();
        // MP-1: проекты, открытые сценой, — закрыть; проект сцен остаётся.
        self.app.shots_keep_only_project(&self.project);
        egui::Popup::close_all(&self.ctx);
        self.app.shots_activate(self.lua);
        if let Some(entry) = self.app.shots_entry(self.lua) {
            self.app.harness_click_function(self.lua, entry);
            let id = self.lua;
            self.wait("the entry function loads", move |app| {
                app.harness_full_snapshot(id, entry).is_some()
            })?;
        }
        self.settle(vec![egui::Event::PointerGone])
    }

    fn scene(&mut self, name: &str) -> Result<()> {
        match name {
            "main" => Ok(()),
            "tabs" => {
                let Some(at) = self.text_center(CALLS) else {
                    bail!("the tab {CALLS:?} is not painted");
                };
                self.pointer = Some(at);
                self.crop = Some(([0, 0], TABS_STRIP));
                self.settle(vec![egui::Event::PointerMoved(at)])
            }
            "settings" => {
                self.app.shots_open_settings();
                self.app.shots_settings_tab(crate::settings::SettingsTab::Program);
                self.settle(vec![])
            }
            "settings-places" => {
                self.app.shots_open_settings();
                self.app.shots_settings_tab(crate::settings::SettingsTab::Projects);
                self.settle(vec![])
            }
            "strings" => {
                self.app.open_strings_window();
                let id = self.lua;
                self.wait("the strings load", move |app| app.shots_strings_ready(id))?;
                self.settle(vec![])
            }
            "diagnostics" => {
                self.app.open_diagnostics_window();
                let id = self.lua;
                self.wait("the diagnostics load", move |app| app.shots_diagnostics_ready(id))?;
                self.settle(vec![])
            }
            "recovery" => {
                let at = self.app.shots_entry(self.lua).unwrap_or_default();
                self.app.shots_recovery_draft(self.lua, at, "проверить: вызов через таблицу");
                self.settle(vec![])
            }
            "tabs-menu" => {
                let name = STRINGS;
                let Some(at) = self.text_center(name) else {
                    bail!("the tab {name:?} is not painted");
                };
                let click = |pressed| egui::Event::PointerButton {
                    pos: at,
                    button: egui::PointerButton::Secondary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                self.pointer = Some(at);
                self.frame(vec![egui::Event::PointerMoved(at)]);
                self.frame(vec![click(true)]);
                self.frame(vec![click(false)]);
                // Указатель — на первый пункт меню, как у человека.
                let inside = at + egui::vec2(24.0, 14.0);
                self.pointer = Some(inside);
                self.settle(vec![egui::Event::PointerMoved(inside)])
            }
            "splitter-hover" => {
                let Some(grip) = self.splitter_grip(false) else {
                    bail!("the Сегменты / Функции splitter grip is not painted");
                };
                let at = grip - egui::vec2(120.0, 0.0);
                self.pointer = Some(at);
                self.settle(vec![egui::Event::PointerMoved(at)])
            }
            "splitter-drag" => {
                let Some(grip) = self.splitter_grip(true) else {
                    bail!("the column splitter grip is not painted");
                };
                let from = grip + egui::vec2(0.0, 80.0);
                let to = from + egui::vec2(60.0, 0.0);
                let press = egui::Event::PointerButton {
                    pos: from,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                };
                self.frame(vec![egui::Event::PointerMoved(from)]);
                self.frame(vec![press]);
                self.pointer = Some(to);
                self.settle(vec![egui::Event::PointerMoved(to)])
            }
            "windows-menu" => {
                let label = "Окна \u{25BE}";
                let Some(at) = self.text_center(label) else {
                    bail!("the chip {label:?} is not painted");
                };
                let click = |pressed| egui::Event::PointerButton {
                    pos: at,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                self.pointer = Some(at);
                self.frame(vec![egui::Event::PointerMoved(at)]);
                self.frame(vec![click(true)]);
                self.frame(vec![click(false)]);
                // Указатель — на втором пункте, как у человека.
                let inside = at + egui::vec2(30.0, 48.0);
                self.pointer = Some(inside);
                self.settle(vec![egui::Event::PointerMoved(inside)])
            }
            "banner" => {
                let base = self.app.shots_base(self.lua);
                self.app.listing_goto(base);
                self.settle(vec![])?;
                let Some(r) = self.text_rect(BANNER_MARK) else {
                    bail!("the banner signature {BANNER_MARK:?} is not painted");
                };
                let x = (r.left() - 40.0).max(0.0) as u32;
                let y = (r.top() - 30.0).max(0.0) as u32;
                self.crop = Some(([x, y], BANNER_CROP));
                Ok(())
            }
            "refusal-toast" => {
                self.app.shots_open_hex();
                self.settle(vec![])?;
                for _ in 0..3 {
                    if !self.app.shots_hex_goto_past_end(self.lua) {
                        bail!("the hex window has no bytes");
                    }
                    let _ = self.frame(vec![]);
                    let _ = self.frame(vec![]);
                }
                self.settle(vec![])
            }
            "hex-menu" => {
                self.app.shots_open_hex();
                self.settle(vec![])?;
                let Some(row) = self.app.shots_hex_row_text(self.lua) else {
                    bail!("the hex window has no bytes");
                };
                let Some(r) = self.text_rect(&row) else {
                    bail!("the hex row {row:?} is not painted");
                };
                let at = egui::pos2(r.left() + 200.0, r.center().y);
                self.right_click(at);
                self.popup_shown(egui::Id::unique("vect_hex_menu"))?;
                // Указатель — на «Копировать как»: подменю форматов открыто.
                let inside = at + egui::vec2(30.0, 14.0);
                self.pointer = Some(inside);
                self.settle(vec![egui::Event::PointerMoved(inside)])
            }
            "graph-menu" => {
                self.graph_on(self.lua, "main")?;
                if !self.app.shots_graph_zoom_entry(self.lua) {
                    bail!("the CFG entry block is not laid out");
                }
                self.settle(vec![])?;
                let Some(at) = self.app.shots_graph_entry_at(self.lua) else {
                    bail!("the CFG entry block is not laid out");
                };
                self.right_click(at);
                let id = egui::Id::unique(("vect_graph_menu", crate::notice::Surface::Graph));
                self.popup_shown(id)?;
                let inside = at + egui::vec2(30.0, 14.0);
                self.pointer = Some(inside);
                self.settle(vec![egui::Event::PointerMoved(inside)])
            }
            "graph-tab2" => {
                self.app.shots_activate(self.calls);
                self.graph_on(self.calls, "busy")?;
                if !self.app.shots_graph_zoom_entry(self.calls) {
                    bail!("the CFG entry block is not laid out");
                }
                self.settle(vec![])
            }
            "typed-data" => {
                self.typed_cookie()?;
                self.settle(vec![])
            }
            "typed-data-tip" => {
                let r = self.typed_cookie()?;
                // Указатель на имени: подсказка с доказательством.
                let on = r.center();
                self.pointer = Some(on);
                self.frame(vec![egui::Event::PointerMoved(on)]);
                for _ in 0..40 {
                    let _ = self.frame(vec![]);
                }
                self.settle(vec![])
            }
            EMULATE_SCENE => self.emulate_function(),
            other => match self
                .scene_ui4(other)
                .or_else(|| self.scene_ui5(other))
                .or_else(|| self.scene_ui6(other))
                .or_else(|| self.scene_ui7(other))
                .or_else(|| self.scene_dup(other))
                .or_else(|| self.scene_mp(other))
                .or_else(|| self.scene_rgn(other))
                .or_else(|| self.scene_set1(other))
                .or_else(|| self.scene_str2(other))
                .or_else(|| self.scene_pop(other))
                .or_else(|| self.scene_emu(other))
            {
                Some(done) => done,
                None => bail!("unknown scene {other:?}"),
            },
        }
    }

    /// Диалог аргументов выбранной функции, без запуска гостя.
    fn emulate_function(&mut self) -> Result<()> {
        let id = self.calls;
        let entry = self.app.shots_function_named(id, "busy").context("no busy function")?;
        if !self.app.harness_click_function(id, entry) {
            bail!("cannot select busy in {CALLS}");
        }
        self.wait("the busy function loads", |app| {
            app.harness_full_snapshot(id, entry) == Some(true)
        })?;
        if !self.app.open_emulation(id, entry) {
            bail!("cannot open the emulation dialog for busy in {CALLS}");
        }
        self.settle(vec![])?;
        let title = self.app.locale().t(crate::i18n::Key::EmulateTitle);
        if !self.emulate_modal_visible() || self.text_center(title).is_none() {
            bail!("the emulation dialog is not painted");
        }
        Ok(())
    }

    fn emulate_modal_visible(&self) -> bool {
        egui_modal::Modal::card_rect(&self.ctx, EMULATE_MODAL).is_some()
    }

    /// Листинг второй вкладки на `__security_cookie`, когда фон построил
    /// карту данных и чанк пересобран с типами; итог — место имени.
    fn typed_cookie(&mut self) -> Result<egui::Rect> {
        let Some(at) = self.cookie else {
            bail!("{STRINGS} states no security cookie in its data map");
        };
        self.app.shots_activate(self.strings);
        self.app.listing_goto(at);
        // Карту строит фон (задание диагностик); чанк пересобирается
        // с типами, когда она готова.
        let deadline = Instant::now() + HANG;
        loop {
            self.settle(vec![])?;
            if let Some(r) = self.text_rect("__security_cookie") {
                return Ok(r);
            }
            if Instant::now() >= deadline {
                bail!("the typed global __security_cookie is not painted");
            }
        }
    }

    /// Окно Граф на функции `name` образа (нет такой — точка входа).
    fn graph_on(&mut self, id: u64, name: &str) -> Result<()> {
        let f = self.app.shots_function_named(id, name).or_else(|| self.app.shots_entry(id));
        let Some(f) = f else {
            bail!("no function to show in the graph");
        };
        self.app.harness_click_function(id, f);
        self.wait("the graph function loads", move |app| {
            app.harness_full_snapshot(id, f) == Some(true)
        })?;
        self.app.shots_open_graph();
        self.settle(vec![])
    }

    /// Кадры, пока попап `id` не откроется (egui открывает его кадром
    /// позже щелчка); не открылся за 10 кадров — отказ сцены.
    fn popup_shown(&mut self, id: egui::Id) -> Result<()> {
        for _ in 0..10 {
            if egui::Popup::is_id_open(&self.ctx, id) {
                return Ok(());
            }
            let _ = self.frame(vec![]);
        }
        bail!("the popup {id:?} did not open")
    }

    /// Правый щелчок в `at` (указатель остаётся там).
    fn right_click(&mut self, at: egui::Pos2) {
        let click = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        self.pointer = Some(at);
        self.frame(vec![egui::Event::PointerMoved(at)]);
        self.frame(vec![click(true)]);
        self.frame(vec![click(false)]);
    }

    /// Один кадр App: `run_frame` окна; новые текстуры — сразу в
    /// рендерер, отпущенные — после отрисовки (в начале следующего кадра).
    fn frame(&mut self, mut events: Vec<egui::Event>) -> Frame {
        self.gpu.free_textures(&std::mem::take(&mut self.pending_free));
        self.time += TICK;
        self.app.shots_tick();
        if let Some(p) = self.pointer
            && events.is_empty()
        {
            events.push(egui::Event::PointerMoved(p));
        }
        let rect =
            egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(SIZE[0] as f32, SIZE[1] as f32));
        let mut viewport = egui::ViewportInfo { focused: Some(true), ..Default::default() };
        viewport.inner_rect = Some(rect);
        let input = egui::RawInput {
            screen_rect: Some(rect),
            time: Some(self.time),
            max_texture_side: Some(self.gpu.max_texture_side()),
            focused: true,
            events,
            viewports: std::iter::once((egui::ViewportId::ROOT, viewport)).collect(),
            ..Default::default()
        };
        let app = &mut self.app;
        let mut frame = egui_host::Frame::detached(true, false);
        let mut out = self.ctx.run_ui(input, |ui| app.ui(ui, &mut frame));
        for (id, deltas) in &out.textures_delta.set {
            for image in deltas {
                self.gpu.update_texture(*id, image);
            }
        }
        self.pending_free = out.textures_delta.free.drain().collect();
        out.textures_delta.clear();
        Frame { shapes: std::mem::take(&mut out.shapes), pixels_per_point: out.pixels_per_point }
    }

    /// Кадры, пока App не успокоится; последний — в `last`.
    fn settle(&mut self, events: Vec<egui::Event>) -> Result<()> {
        let mut f = self.frame(events);
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(15));
            f = self.frame(vec![]);
        }
        self.last = f.shapes;
        Ok(())
    }

    /// Кадры, пока `done` не станет верным; не дольше [`HANG`].
    fn wait(&mut self, what: &str, done: impl Fn(&App) -> bool) -> Result<()> {
        let deadline = Instant::now() + HANG;
        while !done(&self.app) {
            if Instant::now() >= deadline {
                bail!("{what}: not within {HANG:?}");
            }
            let _ = self.frame(vec![]);
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    /// Ещё один кадр — отрисовать и записать (`crop` — только левый
    /// верхний угол этого размера, увеличенный вдвое: разглядеть мелочи).
    fn shoot(&mut self, path: &Path, crop: Option<([u32; 2], [u32; 2])>) -> Result<()> {
        let f = self.frame(vec![]);
        let rgba = self.gpu.render(&self.ctx, f.shapes, f.pixels_per_point)?;
        match crop {
            None => gpu::write_png(path, SIZE, &rgba),
            Some((at, c)) => {
                let (size, px) = gpu::crop_2x(SIZE, &rgba, at, c);
                gpu::write_png(path, size, &px)
            }
        }
    }

    /// Середина грипа сплиттера (три точки на его линии, `crate::shell::
    /// grip_dots`) в последнем кадре: `vertical` — грип между колонкой и
    /// контентом (точки столбиком), иначе между Сегментами и Функциями.
    fn splitter_grip(&self, vertical: bool) -> Option<egui::Pos2> {
        let dots: Vec<egui::Pos2> = self
            .last
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Circle(c) => Some(c.center),
                _ => None,
            })
            .collect();
        dots.iter().copied().find(|d| {
            let along = |o: &egui::Pos2| {
                if vertical {
                    o.x == d.x && (o.y - d.y).abs() == crate::shell::GRIP_STEP
                } else {
                    o.y == d.y && (o.x - d.x).abs() == crate::shell::GRIP_STEP
                }
            };
            dots.iter().filter(|o| along(o)).count() == 2
        })
    }

    /// Рамка первой надписи, содержащей `text`, в последнем кадре.
    fn text_rect(&self, text: &str) -> Option<egui::Rect> {
        self.last.iter().find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().contains(text) => {
                Some(s.shape.visual_bounding_rect())
            }
            _ => None,
        })
    }

    /// Центр надписи `text` в последнем кадре (верхняя из найденных).
    fn text_center(&self, text: &str) -> Option<egui::Pos2> {
        self.last
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == text => {
                    Some(s.shape.visual_bounding_rect().center())
                }
                _ => None,
            })
            .min_by(|a, b| a.y.total_cmp(&b.y))
    }
}
