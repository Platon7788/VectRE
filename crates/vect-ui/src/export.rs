//! UI-6: «Экспорт…» — таблица целиком в файл CSV / TSV.
//!
//! Копирование с пределом остаётся как есть (начало + уведомление, UI-4);
//! весь вывод без предела идёт сюда. Экспортируется то, что видит
//! пользователь: текущий фильтр и сортировка, **все** строки под фильтром
//! (не только прокрученные на экран), видимые колонки, полный текст ячейки
//! (`TableRowCtx::cell`, не `cell_display`), первой строкой — заголовок.
//!
//! Как устроено (вердикт в `docs/superpowers/plans/2026-09-27-sequence.md`,
//! «UI-6 — сделано»):
//! - **снимок порядка, не строк:** в начале берётся порядок показа таблицы
//!   — индексы строк источника (`TableState::view`, 8 байт на строку) и
//!   отметка данных ([`Plan::stamp`]); строки не копируются;
//! - **текст — на кадре, запись — в потоке:** раз в кадр App отдаёт
//!   задаче живой источник строк ([`RowSource`]) — тот же, что у таблицы, —
//!   и задача формирует строки файла в пределах бюджета кадра
//!   ([`FRAME_BUDGET`]); готовые куски уходят потоку записи через канал с
//!   ограниченной ёмкостью: UI-поток не ждёт диск, память ограничена
//!   [`CHUNK_BYTES`] × [`CHANNEL_CHUNKS`];
//! - **данные сменились — экспорт прерван, а не перемешан:** отметка
//!   источника на кадре не совпала со снимком — задача останавливается,
//!   файл не пишется, уведомление называет причину;
//! - **файл целиком или никак:** поток пишет в `<путь>.part` и
//!   переименовывает его в `<путь>` только после последнего байта; отмена,
//!   ошибка или прерывание удаляют `.part`.
//!
//! Формат — по расширению выбранного пути ([`Format::of_path`]): CSV — RFC
//! 4180 (запятая, кавычки, CRLF), UTF-8 **с** BOM (Excel открывает
//! кириллицу); TSV — табуляция, LF, UTF-8 без BOM (для скриптов), табуляции
//! и переводы строк внутри ячейки — `\t` `\n` `\r`, обратная косая — `\\`.
//! В обоих форматах ячейка, начинающаяся с `=`, `+`, `-`, `@`, получает
//! ведущий апостроф: строки из чужого образа не становятся формулами в
//! табличном редакторе (CSV injection).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod format;
pub(crate) mod imports;
#[cfg(test)]
mod tests;
pub(crate) mod ui;
mod writer;

pub(crate) use format::Format;
use format::write_row;
use writer::{Outcome, Writer};

/// Какая таблица.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Table {
    Functions,
    Strings,
    Imports,
    Exports,
    Diagnostics,
    HeapBlocks,
    /// Раздел-таблица окна «Отладка» (`debug_pane::Section::slot`).
    Debug(u8),
}

/// Таблица вкладки: что экспортировать.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Target {
    pub image_id: u64,
    pub table: Table,
}

/// Бюджет кадра на формирование строк файла.
pub(crate) const FRAME_BUDGET: Duration = Duration::from_millis(6);
/// Размер куска, который уходит потоку записи.
pub(crate) const CHUNK_BYTES: usize = 256 * 1024;
/// Сколько кусков ждут записи, пока кадр не перестанет формировать новые.
pub(crate) const CHANNEL_CHUNKS: usize = 8;

/// Ячейки строк источника: `src` — индекс строки в данных таблицы (тот же,
/// что в `TableState::view`), `col` — колонка таблицы. Текст — полный
/// (`cell`, не показ).
pub(crate) trait RowSource {
    fn cell(&self, src: usize, col: usize, out: &mut String);
}

/// Источник поверх строк таблицы `egui-vtable` с контекстом — ровно то, что
/// таблица рисует.
pub(crate) struct Rows<'a, R, C: ?Sized> {
    pub rows: &'a [R],
    pub ctx: &'a C,
}

impl<R: egui_vtable::TableRowCtx<C>, C: ?Sized> RowSource for Rows<'_, R, C> {
    fn cell(&self, src: usize, col: usize, out: &mut String) {
        out.clear();
        if let Some(r) = self.rows.get(src) {
            r.cell(self.ctx, col, out);
        }
    }
}

/// Что экспортировать: порядок строк источника, колонки (индекс и
/// заголовок), отметка данных.
#[derive(Debug, Clone)]
pub(crate) struct Plan {
    pub order: Vec<usize>,
    pub columns: Vec<(usize, String)>,
    /// Отметка данных таблицы (версия строк / поколение порядка): на кадре
    /// источник обязан отдать ту же.
    pub stamp: u64,
    /// Подпись таблицы в уведомлениях («Строки»).
    pub what: String,
}

impl Plan {
    /// План по снимку порядка таблицы (`TableState::export_order_with`):
    /// порядок показа после фильтра и сортировки и видимые колонки с их
    /// заголовками.
    pub(crate) fn of_view(
        view: egui_vtable::ExportView,
        cols: &[egui_vtable::ColumnDef],
        stamp: u64,
        what: String,
    ) -> Self {
        let columns = view.columns.iter().map(|&i| (i, cols[i].name.clone())).collect();
        Self { order: view.order, columns, stamp, what }
    }
}

/// Отметка данных из нескольких частей (поколение, указатель `Arc`, …).
#[must_use]
pub(crate) fn stamp(parts: &[u64]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

/// Кадр источника-таблицы: если просят план — снимок порядка крейта
/// (`TableState::export_order_with` — тот же индекс, что у виджета, на
/// данных кадра) в [`Plan`]; затем отдать `f` строки и отметку. Общий путь
/// всех таблиц на `egui-vtable`.
///
/// Устаревание на кадре — по нашей отметке данных (`stamp`: версия строк и
/// то, что кроме строк входит в ячейки — ссылки, поколения), а не
/// `ExportView::is_stale`: тот считает устаревшим и снимок, у которого
/// пользователь сменил фильтр, сортировку или колонки, а экспорт пишет
/// порядок и колонки, снятые в начале, — смена вида его не портит.
#[allow(clippy::too_many_arguments)]
pub(crate) fn table_frame<R: egui_vtable::TableRowCtx<C>, C>(
    state: &mut egui_vtable::TableState,
    rows: &[R],
    ctx: &C,
    version: u64,
    cols: &[egui_vtable::ColumnDef],
    stamp: u64,
    what: &str,
    plan: bool,
    f: &mut dyn FnMut(&dyn RowSource, u64),
) -> Option<Plan> {
    let p = plan.then(|| {
        let view = state.export_order_with(rows, ctx, version, cols);
        Plan::of_view(view, cols, stamp, what.to_owned())
    });
    f(&Rows { rows, ctx }, stamp);
    p
}

/// Шаг задачи на кадре.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Ещё есть строки — нужен следующий кадр.
    Working,
    /// Все строки отданы потоку записи; ждём его итога.
    Flushing,
}

/// Почему задача остановлена без файла.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stop {
    /// Пользователь нажал «Отменить».
    Cancelled,
    /// Данные таблицы сменились во время экспорта.
    Changed,
    /// Источника больше нет (вкладка закрыта).
    Gone,
    /// Ошибка ввода-вывода (текст ОС).
    Io(String),
}

/// Итог задачи.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Done {
    Written { path: PathBuf, rows: usize, bytes: u64, format: Format },
    Stopped(Stop),
}

/// Идущий экспорт.
pub(crate) struct Job {
    pub target: Target,
    pub path: PathBuf,
    pub format: Format,
    plan: Plan,
    next: usize,
    /// Кусок, который не влез в канал на прошлом кадре.
    pending: Option<Vec<u8>>,
    buf: String,
    cell: String,
    writer: Writer,
    finishing: bool,
    pub started: Instant,
}

impl Job {
    /// Начать: открыть `<path>.part`, отдать потоку BOM и заголовок.
    pub(crate) fn start(
        target: Target,
        path: &Path,
        plan: Plan,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> std::io::Result<Self> {
        let format = Format::of_path(path);
        let writer = Writer::spawn(path, wake)?;
        let mut job = Self {
            target,
            path: path.to_path_buf(),
            format,
            plan,
            next: 0,
            pending: None,
            buf: String::with_capacity(CHUNK_BYTES + 4096),
            cell: String::new(),
            writer,
            finishing: false,
            started: Instant::now(),
        };
        job.buf.push_str(format.preamble());
        let header: Vec<&str> = job.plan.columns.iter().map(|(_, h)| h.as_str()).collect();
        write_row(format, header.iter().copied(), &mut job.buf);
        Ok(job)
    }

    /// Сколько строк данных уже сформировано и сколько всего.
    #[must_use]
    pub(crate) fn progress(&self) -> (usize, usize) {
        (self.next, self.plan.order.len())
    }

    /// Подпись таблицы.
    #[must_use]
    pub(crate) fn what(&self) -> &str {
        &self.plan.what
    }

    /// Кадр: сформировать строки в пределах `budget` из живого источника.
    /// `stamp` — отметка источника этого кадра; не совпала со снимком —
    /// [`Stop::Changed`].
    pub(crate) fn pump(
        &mut self,
        src: &dyn RowSource,
        stamp: u64,
        budget: Duration,
    ) -> Result<Step, Stop> {
        if stamp != self.plan.stamp {
            self.writer.abort();
            return Err(Stop::Changed);
        }
        self.pump_rows(|src_ix, col, out| src.cell(src_ix, col, out), budget)
    }

    /// Кадр без источника (вкладка закрыта): задача прервана.
    pub(crate) fn source_gone(&mut self) -> Stop {
        self.writer.abort();
        Stop::Gone
    }

    /// «Отменить».
    pub(crate) fn cancel(&mut self) -> Stop {
        self.writer.abort();
        Stop::Cancelled
    }

    fn pump_rows(
        &mut self,
        mut cell: impl FnMut(usize, usize, &mut String),
        budget: Duration,
    ) -> Result<Step, Stop> {
        if let Some(Outcome::Failed(e)) = self.writer.peek_failure() {
            return Err(Stop::Io(e));
        }
        if !self.flush_pending() {
            return Ok(Step::Working);
        }
        if self.finishing {
            return Ok(Step::Flushing);
        }
        if self.next >= self.plan.order.len() && self.buf.is_empty() {
            return self.finish();
        }
        let start = Instant::now();
        let format = self.format;
        while self.next < self.plan.order.len() {
            let src = self.plan.order[self.next];
            let (buf, scratch, cols) = (&mut self.buf, &mut self.cell, &self.plan.columns);
            format::write_cells(format, cols.len(), buf, scratch, |i, out| {
                cell(src, cols[i].0, out);
            });
            self.next += 1;
            if self.buf.len() >= CHUNK_BYTES {
                let chunk = std::mem::take(&mut self.buf).into_bytes();
                self.buf.reserve(CHUNK_BYTES + 4096);
                self.pending = Some(chunk);
                if !self.flush_pending() {
                    return Ok(Step::Working);
                }
            }
            // Время — раз на 64 строки: `Instant::now` не бесплатен.
            if self.next.is_multiple_of(64) && start.elapsed() >= budget {
                return Ok(Step::Working);
            }
        }
        if !self.buf.is_empty() {
            self.pending = Some(std::mem::take(&mut self.buf).into_bytes());
            if !self.flush_pending() {
                return Ok(Step::Working);
            }
        }
        self.finish()
    }

    /// Строки кончились: попросить поток закончить файл.
    fn finish(&mut self) -> Result<Step, Stop> {
        if self.writer.try_finish() {
            self.finishing = true;
            Ok(Step::Flushing)
        } else {
            Ok(Step::Working)
        }
    }

    /// Отдать отложенный кусок; `false` — канал полон, ждём кадра.
    fn flush_pending(&mut self) -> bool {
        match self.pending.take() {
            None => true,
            Some(chunk) => match self.writer.try_send(chunk) {
                Ok(()) => true,
                Err(chunk) => {
                    self.pending = Some(chunk);
                    false
                }
            },
        }
    }

    /// Итог потока записи, если он есть.
    pub(crate) fn poll(&mut self) -> Option<Done> {
        match self.writer.poll()? {
            Outcome::Written { bytes } => Some(Done::Written {
                path: self.path.clone(),
                rows: self.plan.order.len(),
                bytes,
                format: self.format,
            }),
            Outcome::Failed(e) => Some(Done::Stopped(Stop::Io(e))),
            Outcome::Aborted => None,
        }
    }
}
