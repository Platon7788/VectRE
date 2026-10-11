//! Снимки экрана UI без окна (фича `test-harness`; запуск — `cargo xtask
//! shots`, раздел «UI testing» в `AGENTS.md`).
//!
//! Настоящий [`App`] (пул, воркер, писатель проекта; хост MCP выключен,
//! настройки — умолчания, не `VectRE.app` пользователя) на потоке теста:
//! кадр `App::ui` тем же `run_frame`, что у окна, с той же темой и шрифтами
//! (`vect_theme::install_fonts`, `NXT_DARK`, иконки Material), рисуется
//! `egui_wgpu` в текстуру (`gpu`) и пишется в PNG. Окна ОС нет ни на одном
//! шаге — ни видимого, ни скрытого.
//!
//! Сцена — функция над [`Stage`]: что-то открыть, дождаться данных, снять.
//! Общая стартовая точка всех сцен — проект из двух образов корпуса
//! (`lua-x64-O2.exe` сохранён, `strings-x64-Od.exe` с несохранённым
//! индексом функций), текущая — первая, в Функциях выбрана точка входа.
//! Шрифты-замены системы (`spawn_fallback_fonts`) — те же, что у окна,
//! загруженные до первой сцены. Чего здесь нет: масштаба экрана — кадр
//! всегда 1600 × 1000 при `pixels_per_point = 1`.

mod gpu;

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

/// Образы корпуса сцен: текущий (сохранён), с несохранённым индексом
/// функций, ещё один сохранённый (под указателем в сцене `tabs`).
const LUA: &str = "lua-x64-O2.exe";
const STRINGS: &str = "strings-x64-Od.exe";
const CALLS: &str = "calls-x64-Od.exe";

/// Угол кадра сцены `tabs` (заголовок, вкладки, навигатор), px кадра.
const TABS_STRIP: [u32; 2] = [800, 80];

/// Сцены по порядку: имя файла и что делает.
pub const SCENES: &[(&str, &str)] = &[
    ("main", "main window: three sample tabs, the second one with unsaved state"),
    ("tabs", "the sample tab strip, 2x: active, dirty and hovered tabs"),
    ("settings", "the Settings window"),
    ("strings", "the Strings window of the current tab"),
    ("diagnostics", "the Diagnostics window of the current tab"),
    ("recovery", "the listing recovery window with one draft"),
    ("tabs-menu", "right click on the second sample tab"),
];

/// Снять сцены `only` (пусто — все) в `out/<сцена>.png`; итог — пути
/// снимков и строка «чем рисовали».
pub fn run(corpus: &Path, out: &Path, only: &[String]) -> Result<(Vec<PathBuf>, String)> {
    for name in only {
        if !SCENES.iter().any(|(s, _)| s == name) {
            let known: Vec<&str> = SCENES.iter().map(|(s, _)| *s).collect();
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
        for (name, _) in SCENES {
            if !only.is_empty() && !only.iter().any(|o| o == name) {
                continue;
            }
            stage.reset()?;
            stage.scene(name)?;
            let path = out.join(format!("{name}.png"));
            stage.shoot(&path, (*name == "tabs").then_some(TABS_STRIP))?;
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
    /// Первый образ проекта (сохранён, текущий в сценах).
    lua: u64,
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
        vect_theme::install_fonts(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        egui_material_icons::initialize(&ctx);
        // Шрифты-замены — тем же загрузчиком, что у окна, но дождавшись его:
        // у окна они приходят через кадр-другой, снимку нужны сразу.
        let fonts = vect_theme::spawn_fallback_fonts(&ctx).context("the fallback font thread")?;
        let _ = fonts.join();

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
        let mut stage = Self {
            app,
            ctx,
            gpu,
            time: 0.0,
            pointer: None,
            lua,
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
        self.app.shots_close_windows();
        self.app.shots_clear_recovery();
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
                self.settle(vec![egui::Event::PointerMoved(at)])
            }
            "settings" => {
                self.app.shots_open_settings();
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
            other => bail!("unknown scene {other:?}"),
        }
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
        let (mut out, _) = crate::event_loop::util::run_frame(&self.ctx, input, |ui| app.ui(ui));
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
    fn shoot(&mut self, path: &Path, crop: Option<[u32; 2]>) -> Result<()> {
        let f = self.frame(vec![]);
        let rgba = self.gpu.render(&self.ctx, f.shapes, f.pixels_per_point)?;
        match crop {
            None => gpu::write_png(path, SIZE, &rgba),
            Some(c) => {
                let (size, px) = gpu::crop_2x(SIZE, &rgba, c);
                gpu::write_png(path, size, &px)
            }
        }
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
