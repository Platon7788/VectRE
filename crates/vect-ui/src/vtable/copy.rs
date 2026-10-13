//! Своё копирование таблиц с пределом крейта (UI-4, UIB-2): окна, чей
//! Ctrl+C копирует не «все видимые колонки» (это делает сам `egui-vtable`),
//! а свою форму — «Строки» (текст, адрес ⇥ текст, литерал C, байты),
//! «Диагностики» (строки групп как есть), «Кучи».
//!
//! Предел — тот же [`CopyLimits`] и тот же сборщик
//! [`egui_vtable::clipboard::BoundedTsv`], что у копирования крейта: строк,
//! байт, ячеек и просмотренных строк. Поведение то же, что у таблиц крейта
//! с `CopyOverflow::Truncate` (решение владельца, ADOPT-1): в буфер идёт
//! начало — столько строк, сколько влезло, — и уведомление «скопировано N
//! из M — превышен предел …» ([`crate::notice::Notice::CopyTruncated`]).
//! Молча обрезанной копии не бывает.

use egui_vtable::clipboard::BoundedTsv;
use egui_vtable::{CopyLimitKind, CopyLimits};

use crate::notice::{Notice, Surface};

/// Итог копирования.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Copied {
    /// Текст для буфера (TSV: колонки через табуляцию, строка на строку).
    pub text: String,
    /// Сколько строк данных вошло (без заголовка).
    pub copied: usize,
    /// Сколько строк просили.
    pub total: usize,
    /// Какой предел не дал скопировать всё (`None` — скопировано всё).
    pub limit: Option<CopyLimitKind>,
}

/// Строки `rows` (их `total`) по `columns` колонок, `header` — первой
/// строкой, если есть; ячейку пишет `cell(строка, колонка, буфер)`. Один
/// проход: при превышении предела `BoundedTsv::finish_partial` отдаёт
/// начало по границу последней полной строки.
pub(crate) fn bounded<R>(
    limits: CopyLimits,
    total: usize,
    columns: usize,
    header: Option<&[&str]>,
    rows: impl IntoIterator<Item = R>,
    mut cell: impl FnMut(&R, usize, &mut String),
) -> Copied {
    let mut w = BoundedTsv::new(limits);
    let mut done = 0;
    let head_ok = header.is_none_or(|h| {
        w.push_row(columns, 0, |c, out| out.push_str(h.get(c).unwrap_or(&""))).is_ok()
    });
    if head_ok {
        for row in rows {
            let step =
                w.scan_row().and_then(|()| w.push_row(columns, 0, |c, out| cell(&row, c, out)));
            if step.is_err() {
                break;
            }
            done += 1;
        }
    }
    let (text, _, rejection) = w.finish_partial();
    Copied { text, copied: done, total, limit: rejection.map(|r| r.reason) }
}

impl Copied {
    /// Положить текст в буфер (если есть что) и, если вошло не всё,
    /// уведомление с причиной.
    pub(crate) fn publish(self, ctx: &egui::Context, surface: Surface) {
        if let Some(limit) = self.limit {
            crate::notice::post(
                ctx,
                Notice::CopyTruncated {
                    surface,
                    limit: crate::notice::copy_limit(limit),
                    copied: self.copied,
                    total: Some(self.total),
                },
            );
        }
        if !self.text.is_empty() {
            ctx.copy_text(self.text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(n: usize) -> std::ops::Range<usize> {
        0..n
    }

    #[test]
    fn everything_fits_no_limit() {
        let c = bounded(CopyLimits::default(), 3, 2, None, lines(3), |r, col, out| {
            out.push_str(&format!("{r}:{col}"));
        });
        assert_eq!(c.text, "0:0\t0:1\n1:0\t1:1\n2:0\t2:1\n");
        assert_eq!((c.copied, c.total, c.limit), (3, 3, None));
    }

    #[test]
    fn the_head_that_fits_is_copied_and_the_limit_is_named() {
        let limits = CopyLimits { max_rows: 3, ..CopyLimits::default() };
        let c = bounded(limits, 10, 1, Some(&["H"]), lines(10), |r, _, out| {
            out.push_str(&r.to_string());
        });
        // Заголовок — тоже строка буфера.
        assert_eq!(c.text, "H\n0\n1\n");
        assert_eq!((c.copied, c.total, c.limit), (2, 10, Some(CopyLimitKind::Rows)));

        let limits = CopyLimits { max_bytes: 7, ..CopyLimits::default() };
        let c = bounded(limits, 5, 1, None, lines(5), |_, _, out| out.push_str("abc"));
        assert_eq!(c.text, "abc\n");
        assert_eq!((c.copied, c.limit), (1, Some(CopyLimitKind::Bytes)));
    }

    #[test]
    fn a_million_rows_stop_at_the_scan_budget_without_touching_the_rest() {
        let limits = CopyLimits { max_scan_rows: 1000, ..CopyLimits::default() };
        let mut calls = 0usize;
        let c = bounded(limits, 1_000_000, 1, None, lines(1_000_000), |_, _, out| {
            calls += 1;
            out.push('x');
        });
        assert_eq!((c.copied, c.limit), (1000, Some(CopyLimitKind::ScanRows)));
        assert_eq!(c.text.len(), 2000);
        assert!(calls <= 2001, "callbacks stop at the budget: {calls}");
    }
}
