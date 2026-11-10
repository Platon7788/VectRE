//! UI-6: экспорт таблиц в файл на стороне App — запрос, диалог
//! «Сохранить», снимок порядка, кадры задачи, карточка хода, итог.
//! Ядро (формат, поток записи, бюджет кадра) — [`crate::export`].

use std::sync::Arc;

use super::App;
use crate::export::{Done, Format, Job, Plan, RowSource, Step, Stop, Table, Target};
use crate::i18n::Key;
use crate::notice::{Notice, Surface};
use crate::view::LoadState;

/// Ключ диалога «Сохранить» экспорта ([`crate::dialogs`]).
pub(crate) const DLG_EXPORT: &str = "vect_table_export";

/// Через сколько карточка хода появляется: короткий экспорт не мигает ею.
const CARD_AFTER: std::time::Duration = std::time::Duration::from_millis(150);

/// Экспорт на стороне App: диалог открыт для таблицы, идущая задача.
#[derive(Default)]
pub(crate) struct ExportState {
    /// Диалог «Сохранить» открыт для этой таблицы.
    dialog: Option<Target>,
    job: Option<Job>,
    /// Кнопка тоста «Экспортировать всё в файл…» (у неё нет контекста).
    pub(crate) asked: Vec<Target>,
}

/// Почему источника нет на этом кадре.
enum Missing {
    /// Вкладки (или её данных) больше нет.
    Gone,
    /// Таблица ещё не показана / считает порядок.
    NotReady,
}

impl Table {
    fn surface(self) -> Surface {
        match self {
            Self::Functions => Surface::Functions,
            Self::Strings => Surface::Strings,
            Self::Imports => Surface::Imports,
            Self::Exports => Surface::Exports,
            Self::Diagnostics => Surface::Diagnostics,
            Self::HeapBlocks => Surface::Heaps,
            Self::Debug(_) => Surface::Debug,
        }
    }

    /// Подпись таблицы и часть имени файла.
    fn label(self) -> (Key, &'static str) {
        match self {
            Self::Functions => (Key::SurfaceFunctions, "functions"),
            Self::Strings => (Key::SurfaceStrings, "strings"),
            Self::Imports => (Key::SurfaceImports, "imports"),
            Self::Exports => (Key::SurfaceExports, "exports"),
            Self::Diagnostics => (Key::SurfaceDiagnostics, "diagnostics"),
            Self::HeapBlocks => (Key::SurfaceHeaps, "heap-blocks"),
            Self::Debug(slot) => {
                (crate::debug_pane::export_section(slot).unwrap_or(Key::SurfaceDebug), "debug")
            }
        }
    }
}

impl App {
    /// Кнопка тоста или запрос окна: экспорт таблицы `target`.
    pub(crate) fn request_export(&mut self, ctx: &egui::Context, target: Target) {
        let loc = self.locale();
        if let Some(job) = &self.export.job {
            let what = job.what().to_owned();
            self.notify(&Notice::Refused {
                surface: target.table.surface(),
                why: Key::ExportBusy,
                detail: what,
            });
            return;
        }
        let (key, slug) = target.table.label();
        let image = self.view.images().iter().find(|i| i.image_id == target.image_id);
        let Some(image) = image else {
            return;
        };
        let stem = std::path::Path::new(&image.name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("table")
            .to_owned();
        let name = format!("{stem}-{slug}.{}", Format::Csv.ext());
        let start = image.path.parent().map(std::path::Path::to_path_buf);
        let mut dialog = rfd::FileDialog::new()
            .set_title(loc.t(key))
            .set_file_name(name)
            .add_filter("CSV (UTF-8, Excel)", &["csv"])
            .add_filter("TSV (UTF-8)", &["tsv"]);
        if let Some(dir) = start.filter(|d| d.is_dir()) {
            dialog = dialog.set_directory(dir);
        }
        self.export.dialog = Some(target);
        crate::dialogs::spawn(ctx, DLG_EXPORT, crate::dialogs::Kind::Save, dialog);
    }

    /// Раз в кадр: запросы окон, ответ диалога, шаг задачи, карточка хода.
    pub(crate) fn export_frame(&mut self, ctx: &egui::Context) {
        let asked = std::mem::take(&mut self.export.asked);
        for target in asked.into_iter().chain(crate::export::ui::drain(ctx)) {
            self.request_export(ctx, target);
        }
        // Ответ диалога забирает только тот, кто его открыл (реестр диалогов
        // общий на процесс).
        if self.export.dialog.is_some()
            && let Some(picked) = crate::dialogs::take_one(DLG_EXPORT)
            && let Some(target) = self.export.dialog.take()
            && let Some(path) = picked
        {
            self.start_export(ctx, target, &path);
        }
        self.pump_export(ctx);
    }

    fn start_export(&mut self, ctx: &egui::Context, target: Target, path: &std::path::Path) {
        let surface = target.table.surface();
        let plan = match self.export_source(target, true, &mut |_, _| {}) {
            Ok(Some(plan)) => plan,
            Ok(None) | Err(Missing::NotReady) => {
                let what = self.locale().t(target.table.label().0).to_owned();
                self.notify(&Notice::Refused { surface, why: Key::ExportNotReady, detail: what });
                return;
            }
            Err(Missing::Gone) => {
                let detail = path.display().to_string();
                self.notify(&Notice::Refused { surface, why: Key::ExportGone, detail });
                return;
            }
        };
        let wake = {
            let ctx = ctx.clone();
            Arc::new(move || ctx.request_repaint()) as Arc<dyn Fn() + Send + Sync>
        };
        match Job::start(target, path, plan, wake) {
            Ok(job) => self.export.job = Some(job),
            Err(e) => self.notify(&Notice::Refused {
                surface,
                why: Key::NoticeExportFailed,
                detail: format!("{}: {e}", path.display()),
            }),
        }
    }

    /// Шаг задачи: строки в пределах бюджета кадра, итог потока записи,
    /// карточка хода.
    fn pump_export(&mut self, ctx: &egui::Context) {
        let Some(mut job) = self.export.job.take() else {
            return;
        };
        let target = job.target;
        let mut step = Ok(Step::Working);
        let found = self.export_source(target, false, &mut |src: &dyn RowSource, frame| {
            step = job.pump(src, frame, crate::export::FRAME_BUDGET);
        });
        let step = match found {
            Ok(_) => step,
            Err(_) => Err(job.source_gone()),
        };
        let done = match step {
            Err(stop) => Some(Done::Stopped(stop)),
            Ok(_) => job.poll(),
        };
        if let Some(done) = done {
            self.finish_export(&job, done);
            return;
        }
        let (n, total) = job.progress();
        let flushing = n >= total;
        let cancel = job.started.elapsed() >= CARD_AFTER
            && crate::export::ui::progress_card(
                ctx,
                self.locale(),
                &crate::export::ui::Progress { what: job.what(), done: n, total, flushing },
            );
        if cancel {
            let stop = job.cancel();
            self.finish_export(&job, Done::Stopped(stop));
            return;
        }
        ctx.request_repaint();
        self.export.job = Some(job);
    }

    fn finish_export(&mut self, job: &Job, done: Done) {
        let loc = self.locale();
        let surface = job.target.table.surface();
        let path = job.path.display().to_string();
        let notice = match done {
            Done::Written { path, rows, format, .. } => Notice::Done {
                surface,
                what: Key::ExportDone,
                detail: loc
                    .t(Key::ExportRows)
                    .replace("{rows}", &rows.to_string())
                    .replace("{format}", format.label())
                    .replace("{path}", &path.display().to_string()),
            },
            Done::Stopped(Stop::Cancelled) => {
                Notice::Refused { surface, why: Key::ExportCancelled, detail: path }
            }
            Done::Stopped(Stop::Changed) => {
                Notice::Refused { surface, why: Key::ExportChanged, detail: path }
            }
            Done::Stopped(Stop::Gone) => {
                Notice::Refused { surface, why: Key::ExportGone, detail: path }
            }
            Done::Stopped(Stop::Io(e)) => Notice::Refused {
                surface,
                why: Key::NoticeExportFailed,
                detail: format!("{path}: {e}"),
            },
        };
        self.notify(&notice);
    }

    /// Живой источник таблицы `target` на этом кадре: `f` получает строки и
    /// отметку; `plan` — ещё и снимок порядка ([`Plan`]).
    fn export_source(
        &mut self,
        target: Target,
        plan: bool,
        f: &mut dyn FnMut(&dyn RowSource, crate::export::Frame<'_>),
    ) -> Result<Option<Plan>, Missing> {
        let id = target.image_id;
        let loc = self.locale();
        let bits = self.image_bits(id).ok_or(Missing::Gone)?;
        let what = loc.t(target.table.label().0);
        let tables = self.tables.get_mut(&id).ok_or(Missing::Gone)?;
        match target.table {
            Table::Functions => {
                let Some(LoadState::Ready(rows)) = self.view.functions_of(id) else {
                    return Err(Missing::Gone);
                };
                let version = self.view.function_rows_version(id);
                let ctx = crate::vtable::FunctionsCtx { mode: self.view.name_display(), loc };
                let cols = crate::vtable::function_columns(loc, bits);
                // В ячейках — только строки и их версия (данные крейта).
                let stamp = 0;
                Ok(crate::export::table_frame(
                    &mut tables.functions,
                    rows,
                    &ctx,
                    version,
                    &cols,
                    stamp,
                    what,
                    plan,
                    f,
                ))
            }
            Table::Exports => {
                let Some(LoadState::Ready(rows)) = self.view.exports_of(id) else {
                    return Err(Missing::Gone);
                };
                let version = self.view.catalog_version(id);
                let ctx = crate::catalog_rows::ExportCtx::new(bits, loc);
                let cols = crate::catalog_rows::export_columns(loc, bits);
                // В ячейках — только строки и их версия (данные крейта).
                let stamp = 0;
                Ok(crate::export::table_frame(
                    &mut tables.exports,
                    rows,
                    &ctx,
                    version,
                    &cols,
                    stamp,
                    what,
                    plan,
                    f,
                ))
            }
            Table::Imports => {
                if !matches!(self.view.imports_of(id), Some(LoadState::Ready(_))) {
                    return Err(Missing::Gone);
                }
                Ok(crate::export::imports::imports_frame(
                    &tables.imports_tree,
                    loc,
                    bits,
                    what,
                    plan,
                    f,
                ))
            }
            Table::Strings => {
                let xrefs = self.view.string_xrefs_of(id).map(|(_, c)| c);
                crate::strings_window::export_frame(
                    &mut tables.strings,
                    xrefs,
                    bits,
                    loc,
                    what,
                    plan,
                    f,
                )
                .ok_or(Missing::NotReady)
            }
            Table::Diagnostics => {
                let Some(Ok(groups)) = self.view.diagnostics_of(id) else {
                    return Err(Missing::NotReady);
                };
                Ok(crate::diagnostics_window::export_frame(
                    &mut tables.diagnostics,
                    groups,
                    loc,
                    what,
                    plan,
                    f,
                ))
            }
            Table::HeapBlocks => {
                crate::heaps_window::export_frame(&mut tables.heaps, bits, loc, what, plan, f)
                    .ok_or(Missing::NotReady)
            }
            Table::Debug(slot) => {
                let meta = self.dump_meta.get(&id).ok_or(Missing::Gone)?;
                let symbols = super::tool_windows::debug_symbols(&self.view, id);
                crate::debug_pane::export_frame(
                    &mut tables.debug,
                    slot,
                    meta,
                    &symbols,
                    bits,
                    loc,
                    what,
                    plan,
                    f,
                )
                .ok_or(Missing::NotReady)
            }
        }
    }

    /// Разрядность образа вкладки (`None` — вкладки нет).
    fn image_bits(&self, image_id: u64) -> Option<u32> {
        let tab = self.view.images().iter().find(|i| i.image_id == image_id)?;
        Some(if matches!(tab.bits, 32 | 64) { tab.bits } else { self.va_bits() })
    }

    /// Таблица, у которой копирование упёрлось в предел (`surface` текущей
    /// вкладки), — для кнопки «Экспортировать всё в файл…» в тосте.
    pub(crate) fn export_target_of(&self, surface: Surface) -> Option<Target> {
        let image_id = self.view.current_tab()?;
        let table = match surface {
            Surface::Functions => Table::Functions,
            Surface::Strings => Table::Strings,
            Surface::Imports => Table::Imports,
            Surface::Exports => Table::Exports,
            Surface::Diagnostics => Table::Diagnostics,
            Surface::Heaps => Table::HeapBlocks,
            Surface::Debug => Table::Debug(crate::debug_pane::current_export_slot(
                &self.tables.get(&image_id)?.debug,
            )?),
            _ => return None,
        };
        Some(Target { image_id, table })
    }

    /// Идёт ли экспорт (тесты).
    #[cfg(test)]
    pub(crate) fn export_running(&self) -> bool {
        self.export.job.is_some()
    }
}
