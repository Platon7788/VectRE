//! Окно «Профайлер» (F11): tool window программы (`egui-window`, как
//! остальные инструменты), внутри — исследование C egui-prof
//! (`ProfPanel::show_with`, организация демо `prof-demo`). В слоте
//! приложения карточки источника (строка «приём идёт / Пауза») — только то,
//! чем владеет программа, а не панель: учёт памяти и стеки выделений
//! (`#[global_allocator]` — наш, `prof-alloc`) и состояние внешнего
//! `prof-viewer`. Сохранение, экспорт и база сравнения — кнопки самой
//! панели; программа выбирает путь диалогом, запись и чтение — в фоне
//! (`ProfPanel::save_to` / `export_chrome_trace` / `load_baseline`), итог
//! панель показывает сама (`ProfWorkspace::notice`).

use egui::RichText;
use egui_icons::icons::ICON_MONITORING;
use egui_prof::{IoOp, ProfEvents, ProfStrings, SourceNotice};

use super::{ALLOC, DEFAULT_STACK_DEPTH, Profiling};
use crate::dialogs;
use crate::i18n::{Key, Locale};
use crate::overlay::Tip as _;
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
    ctx.data(|d| d.get_temp::<bool>(egui::Id::unique(HOVER_ID))).unwrap_or(false)
}

impl Profiling {
    /// Окно профайлера (если открыто); закрытые диалоги сохранения и
    /// загрузки.
    pub(crate) fn show(&mut self, ctx: &egui::Context, locale: Locale) {
        self.poll_dialogs();
        if !self.open {
            ctx.data_mut(|d| d.insert_temp(egui::Id::unique(HOVER_ID), false));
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
            #[cfg(windows)]
            let viewer = self.shm.as_ref().map(|shm| shm.stats().connected);
            #[cfg(not(windows))]
            let viewer = None;
            self.panel.as_mut().map(|p| p.show_with(ui, |ui| slot(ui, locale, viewer)))
        });
        ctx.data_mut(|d| d.insert_temp(egui::Id::unique(HOVER_ID), resp.hovered));
        if let Some(Some(ev)) = resp.inner {
            self.handle(ctx, ev, locale);
        }
        if !open {
            self.set_open(false);
        }
    }

    /// Запросы панели, которые выполняет приложение.
    pub(super) fn handle(&mut self, ctx: &egui::Context, ev: ProfEvents, locale: Locale) {
        // «Включить учёт памяти» в «Фактах» вопроса «Память».
        if ev.memory_accounting_requested {
            prof_alloc::set_enabled(true);
        }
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
            let text = format!("{} {place}", locale.t(Key::ProfilerSourceCopied));
            self.notice(text, false);
        }
        // Итоги фоновых операций панель показывает сама; в журнал — ошибки.
        for done in ev.io {
            if let Err(e) = &done.result {
                tracing::warn!("profiler: {}: {e}", done.path.display());
            }
        }
    }

    /// Итог действия окна — в карточку источника панели (там же, где итоги
    /// её сохранения и загрузки).
    fn notice(&mut self, text: String, error: bool) {
        if let Some(panel) = &mut self.panel {
            panel.workspace.set_notice(Some(SourceNotice { text, error }));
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
                self.notice(format!("{}: {e}", path.display()), true);
            }
        }
    }
}

/// Слот приложения в карточке источника: учёт памяти, стеки, внешний
/// вьюер (`viewer` — подключён ли; `None` — транспорта нет).
fn slot(ui: &mut egui::Ui, locale: Locale, viewer: Option<bool>) {
    let mut memory = prof_core::mem::is_enabled();
    let r = ui
        .checkbox(&mut memory, locale.t(Key::ProfilerMemory))
        .tip(locale.t(Key::ProfilerMemoryHint));
    if r.changed() {
        prof_alloc::set_enabled(memory);
    }
    let mut stacks = ALLOC.callstack_depth() > 0;
    let r = ui.add_enabled(memory, egui::Checkbox::new(&mut stacks, locale.t(Key::ProfilerStacks)));
    if r.changed() {
        ALLOC.set_callstack_depth(if stacks { DEFAULT_STACK_DEPTH } else { 0 });
    }
    if let Some(connected) = viewer {
        ui.separator();
        let text = if connected { locale.t(Key::ProfilerViewer) } else { "prof-viewer …" };
        let color = if connected { crate::theme::ink() } else { crate::theme::muted() };
        ui.label(RichText::new(text).small().color(color));
    }
}

/// `vectre-<время>.<ext>`: имя по умолчанию в диалоге сохранения.
fn default_name(ext: &str) -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("vectre-{secs}.{ext}")
}
