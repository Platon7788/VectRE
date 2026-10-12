//! Окно «Профайлер» (F11): tool window программы (`egui-window`, как
//! остальные инструменты), внутри — исследование C egui-prof
//! (`ProfPanel::show_guided`, организация демо `prof-demo`). Сверху —
//! только то, чем владеет программа, а не панель: учёт памяти и стеки
//! выделений (`#[global_allocator]` — наш, `prof-alloc`), состояние
//! внешнего `prof-viewer` и итог последней операции окна. Сохранение,
//! экспорт и база сравнения — кнопки самой панели; программа выбирает
//! путь диалогом, запись и чтение — в фоне (`ProfPanel::save_to` /
//! `export_chrome_trace` / `load_baseline`).

use egui::RichText;
use egui_material_icons::icons::ICON_MONITORING;
use egui_prof::{IoOp, ProfEvents, ProfStrings};

use super::{ALLOC, DEFAULT_STACK_DEPTH, Profiling};
use crate::dialogs;
use crate::i18n::{Key, Locale};
use crate::windows::{WindowSpec, tool_window};

/// Ключ временных данных egui: окно профайлера под указателем (и не
/// перекрыто) — на конец прошлого кадра ([`pointer_over_window`]).
const HOVER_ID: &str = "vect_profiler.hovered";

const DLG_SAVE: &str = "profiling.save";
const DLG_EXPORT: &str = "profiling.export";
const DLG_BASELINE: &str = "profiling.baseline";

/// Указатель над окном профайлера — в прошлом кадре (окно рисуется после
/// `App::ui`). Горячие клавиши программы, которые панель egui-prof берёт
/// себе под указателем (F3 / Shift+F3 — поиск зоны, этапы 1–4 от
/// 2026-09-27), в этот момент не срабатывают у программы (EXT-1).
pub(crate) fn pointer_over_window(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(egui::Id::new(HOVER_ID))).unwrap_or(false)
}

impl Profiling {
    /// Окно профайлера (если открыто); закрытые диалоги сохранения и
    /// загрузки.
    pub(crate) fn show(&mut self, ctx: &egui::Context, locale: Locale) {
        self.poll_dialogs();
        if !self.open {
            ctx.data_mut(|d| d.insert_temp(egui::Id::new(HOVER_ID), false));
            return;
        }
        self.set_strings(locale);
        let default_pos = {
            let r = ctx.content_rect();
            [r.left() + 40.0, (r.bottom() - 700.0).max(60.0)]
        };
        let spec =
            WindowSpec::sized(default_pos, [1180.0, 660.0], [560.0, 320.0], [8000.0, 6000.0])
                .collapsible();
        let mut open = true;
        let title = locale.t(Key::ProfilerTitle);
        let resp = tool_window(
            crate::app::window_layout::PROFILER,
            title,
            ICON_MONITORING,
            &mut open,
            spec,
            locale,
        )
        .show(ctx, |ui| {
            self.header(ui, locale);
            self.panel.as_mut().map(|p| p.show_guided(ui))
        });
        ctx.data_mut(|d| d.insert_temp(egui::Id::new(HOVER_ID), resp.hovered));
        if let Some(Some(ev)) = resp.inner {
            self.handle(ctx, ev, locale);
        }
        if !open {
            self.set_open(false);
        }
    }

    /// Строка над панелью: учёт памяти, стеки, внешний вьюер, итог операции.
    fn header(&mut self, ui: &mut egui::Ui, locale: Locale) {
        ui.horizontal(|ui| {
            let mut memory = prof_core::mem::is_enabled();
            let r = ui
                .checkbox(&mut memory, locale.t(Key::ProfilerMemory))
                .on_hover_text(locale.t(Key::ProfilerMemoryHint));
            if r.changed() {
                prof_alloc::set_enabled(memory);
            }
            let mut stacks = ALLOC.callstack_depth() > 0;
            let r = ui.add_enabled(
                memory,
                egui::Checkbox::new(&mut stacks, locale.t(Key::ProfilerStacks)),
            );
            if r.changed() {
                ALLOC.set_callstack_depth(if stacks { DEFAULT_STACK_DEPTH } else { 0 });
            }
            #[cfg(windows)]
            if let Some(shm) = &self.shm {
                ui.separator();
                let connected = shm.stats().connected;
                let text =
                    if connected { locale.t(Key::ProfilerViewer) } else { "prof-viewer …" };
                ui.label(RichText::new(text).small().color(if connected {
                    crate::theme::ink()
                } else {
                    crate::theme::muted()
                }));
            }
            if let Some((text, ok)) = &self.status {
                ui.separator();
                let color = if *ok { crate::theme::ink_dim() } else { crate::theme::danger() };
                ui.label(RichText::new(text).small().color(color));
            }
        });
    }

    /// Запросы панели, которые выполняет приложение.
    pub(super) fn handle(&mut self, ctx: &egui::Context, ev: ProfEvents, locale: Locale) {
        if ev.save_requested {
            let dialog = rfd::FileDialog::new()
                .add_filter("prof", &["prof"])
                .set_file_name(default_name("prof"));
            dialogs::spawn(ctx, DLG_SAVE, dialogs::Kind::Save, dialog);
        }
        if ev.export_requested {
            let dialog = rfd::FileDialog::new()
                .add_filter("Chrome Trace", &["json"])
                .set_file_name(default_name("json"));
            dialogs::spawn(ctx, DLG_EXPORT, dialogs::Kind::Save, dialog);
        }
        if ev.baseline_requested {
            let dialog = rfd::FileDialog::new().add_filter("prof", &["prof"]);
            dialogs::spawn(ctx, DLG_BASELINE, dialogs::Kind::File, dialog);
        }
        // Редактора исходников у VectRE нет: место зоны («к исходнику») и
        // кадр стека («открыть в IDE», только файл, найденный на диске) —
        // в буфер обмена, строкой `файл:строка[:столбец]` для IDE.
        let place = ev
            .source_jump
            .map(|j| match j.column {
                Some(col) => format!("{}:{}:{col}", j.file, j.line),
                None => format!("{}:{}", j.file, j.line),
            })
            .or_else(|| ev.go_to_source.map(|s| format!("{}:{}", s.file, s.line)));
        if let Some(place) = place {
            ctx.copy_text(place.clone());
            self.status = Some((format!("{} {place}", locale.t(Key::ProfilerSourceCopied)), true));
        }
        // Итоги фоновых операций панели (база сравнения уже применена).
        for done in ev.io {
            let path = done.path.display().to_string();
            self.status = Some(match (&done.result, done.op) {
                (Err(e), _) => {
                    tracing::warn!("profiler: {path}: {e}");
                    (format!("{path}: {e}"), false)
                }
                (Ok(_), IoOp::Load) => (path, true),
                (Ok(_), IoOp::Save | IoOp::ExportChromeTrace) => {
                    (format!("{} {path}", locale.t(Key::ProfilerSaved)), true)
                }
            });
        }
    }

    /// Строки панели на языке программы.
    pub(super) fn set_strings(&mut self, locale: Locale) {
        let Some(panel) = &mut self.panel else { return };
        if self.strings == Some(locale) {
            return;
        }
        self.strings = Some(locale);
        panel.theme.strings = match locale {
            Locale::Ru => ProfStrings::ru(),
            Locale::En => ProfStrings::en(),
        };
    }

    /// Закрытые диалоги окна → фоновая запись или загрузка панели
    /// (`ProfPanel::save_to` / `export_chrome_trace` / `load_baseline`,
    /// поток ввода-вывода панели; итог — [`ProfEvents::io`]).
    fn poll_dialogs(&mut self) {
        let pending = [
            (DLG_SAVE, IoOp::Save),
            (DLG_EXPORT, IoOp::ExportChromeTrace),
            (DLG_BASELINE, IoOp::Load),
        ];
        for (id, op) in pending {
            let Some(Some(path)) = dialogs::take_one(id) else { continue };
            let Some(panel) = &mut self.panel else { continue };
            let started = match op {
                IoOp::Save => panel.save_to(path.clone()),
                IoOp::ExportChromeTrace => panel.export_chrome_trace(path.clone()),
                IoOp::Load => panel.load_baseline(path.clone()),
            };
            if let Err(e) = started {
                self.status = Some((format!("{}: {e}", path.display()), false));
            }
        }
    }
}

/// `vectre-<время>.<ext>`: имя по умолчанию в диалоге сохранения.
fn default_name(ext: &str) -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("vectre-{secs}.{ext}")
}
