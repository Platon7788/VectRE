//! Копирование выделенных строк окна «Строки» (UI-4, решение координатора):
//!
//! | Действие | Что в буфере |
//! |---|---|
//! | Ctrl+C | только текст, строка на строку, целиком (не обрезка ячейки) |
//! | Ctrl+Shift+C | адрес ⇥ текст |
//! | «Копировать как…» | текст · адрес ⇥ текст · адрес · строка таблицы (видимые колонки TSV с заголовком) · литерал C · байты hex |
//!
//! Текст — как его показывает таблица: декодированный (UTF-16 копируется
//! текстом, не байтами), управляющие символы экранированы, чтобы «строка на
//! строку» оставалась правдой. Предел — [`crate::vtable::copy::bounded`]
//! (`CopyLimits` крейта): вошло не всё — в буфере начало и уведомление
//! «скопировано N из M».

use std::fmt::Write as _;

use egui_vtable::{ColumnDef, CopyLimits, TableRowCtx, TableState};
use vect_db::StringKind;

use super::filter::escape_text;
use super::table::{StrCtx, StrIx};
use crate::notice::{Notice, Surface};
use crate::shell::va_digits;
use crate::view::StrRow;
use crate::vtable::copy::{Copied, bounded};

/// Форма копии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CopyAs {
    /// Ctrl+C.
    Text,
    /// Ctrl+Shift+C.
    AddrText,
    Addr,
    /// Видимые колонки TSV с заголовком.
    Row,
    /// `"…"` / `L"…"` с экранированием C.
    CLiteral,
    /// Байты строки в hex через пробел.
    Hex,
}

impl CopyAs {
    /// Порядок пунктов подменю.
    pub(crate) const MENU: [CopyAs; 6] =
        [Self::Text, Self::AddrText, Self::Addr, Self::Row, Self::CLiteral, Self::Hex];
}

/// Выделенные строки в порядке показа (позиции в `order`).
fn selected_rows<'a>(
    cx: &'a StrCtx<'_>,
    order: &'a [StrIx],
    positions: &'a [usize],
) -> impl Iterator<Item = (StrIx, &'a StrRow)> + 'a {
    positions.iter().filter_map(move |&p| {
        let ix = *order.get(p)?;
        Some((ix, cx.row(ix)?))
    })
}

/// Собрать копию выделения в форме `what`. `cols` и `table` — для «строки
/// таблицы» (видимые колонки и их заголовки). `Err` — адрес строки, байты
/// которой не восстановить из текста (форма `Hex`).
pub(crate) fn build(
    what: CopyAs,
    cx: &StrCtx<'_>,
    order: &[StrIx],
    table: &TableState,
    cols: &[ColumnDef],
    limits: CopyLimits,
) -> Result<Copied, u64> {
    let mut positions: Vec<usize> = table.selected().collect();
    positions.sort_unstable();
    let total = positions.len();
    let rows = || selected_rows(cx, order, &positions);
    let w = va_digits(cx.bits);
    let one = |f: &dyn Fn(&StrRow, &mut String)| {
        bounded(limits, total, 1, None, rows(), |(_, r), _, out| f(r, out))
    };
    Ok(match what {
        CopyAs::Text => one(&|r, out| out.push_str(&escape_text(&r.text, usize::MAX))),
        CopyAs::Addr => one(&|r, out| {
            let _ = write!(out, "{:0w$X}", r.addr);
        }),
        CopyAs::CLiteral => one(&|r, out| out.push_str(&c_literal(r))),
        CopyAs::Hex => {
            if let Some((_, bad)) = rows().find(|(_, r)| bytes_of(r).is_none()) {
                return Err(bad.addr);
            }
            one(&|r, out| out.push_str(&hex_of(&bytes_of(r).unwrap_or_default())))
        }
        CopyAs::AddrText => bounded(limits, total, 2, None, rows(), |(_, r), c, out| {
            if c == 0 {
                let _ = write!(out, "{:0w$X}", r.addr);
            } else {
                out.push_str(&escape_text(&r.text, usize::MAX));
            }
        }),
        CopyAs::Row => {
            let visible: Vec<usize> =
                (0..cols.len()).filter(|&c| !table.is_column_hidden(c)).collect();
            let header: Vec<&str> = visible.iter().map(|&c| cols[c].name.as_str()).collect();
            bounded(limits, total, visible.len(), Some(&header), rows(), |(ix, _), c, out| {
                ix.cell(cx, visible[c], out);
            })
        }
    })
}

/// Байты строки в образе по её тексту и виду: текст строк — печатные ASCII
/// (`vect_db::FoundString`), так что кодирование обратно точно; проверка —
/// длина в байтах. `None` — не совпало (вид или текст новой стадии STR).
pub(crate) fn bytes_of(r: &StrRow) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = match r.kind {
        StringKind::Ascii => r.text.as_bytes().to_vec(),
        StringKind::Utf16 => r.text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
    };
    (bytes.len() as u64 == r.len).then_some(bytes)
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02X}");
    }
    out
}

/// Литерал C: `"…"` (UTF-16 — `L"…"`), экранированы `\` `"` и управляющие;
/// не-ASCII — `\u`/`\U` (литерал остаётся ASCII и вставляется в любой
/// исходник).
pub(crate) fn c_literal(r: &StrRow) -> String {
    let mut out = String::with_capacity(r.text.len() + 3);
    if r.kind == StringKind::Utf16 {
        out.push('L');
    }
    out.push('"');
    for c in r.text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\x{:02X}", c as u32);
            }
            c if c.is_ascii() => out.push(c),
            c if (c as u32) <= 0xFFFF => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08X}", c as u32);
            }
        }
    }
    out.push('"');
    out
}

/// Скопировать выделение в форме `what`: буфер, при обрезке — уведомление,
/// при отказе — уведомление с причиной (буфер не тронут).
pub(crate) fn copy(
    ctx: &egui::Context,
    what: CopyAs,
    cx: &StrCtx<'_>,
    order: &[StrIx],
    table: &TableState,
    cols: &[ColumnDef],
    limits: CopyLimits,
) {
    if !table.has_selection() {
        return;
    }
    match build(what, cx, order, table, cols, limits) {
        Ok(copied) => copied.publish(ctx, Surface::Strings),
        Err(addr) => crate::notice::post(
            ctx,
            Notice::Refused {
                surface: Surface::Strings,
                why: crate::i18n::Key::StringsBytesUnknown,
                detail: crate::shell::format_va(addr, cx.bits),
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use egui_vtable::CopyLimitKind;

    use super::*;
    use crate::i18n::Locale;
    use crate::strings_window::table::columns;
    use crate::strings_window::{StringsFrame, StringsWindow, show};
    use crate::view::LoadState;

    fn row(addr: u64, kind: StringKind, text: &str) -> StrRow {
        let unit = if kind == StringKind::Utf16 { 2 } else { 1 };
        let len = text.encode_utf16().count() as u64 * unit;
        let len = if kind == StringKind::Ascii { text.len() as u64 } else { len };
        StrRow { addr, segment: ".rdata".into(), len, kind, text: text.into() }
    }

    fn sample() -> Vec<StrRow> {
        vec![
            row(0x1000, StringKind::Ascii, "Hello \"World\"\\"),
            row(0x1010, StringKind::Utf16, "kernel32.dll"),
            row(0x1040, StringKind::Ascii, "abc\tdef"),
            row(0x1080, StringKind::Utf16, "Привет"),
        ]
    }

    fn all_selected(n: usize) -> TableState {
        let mut t = TableState::new();
        t.replace_selection(0..n);
        t
    }

    fn copied(what: CopyAs, rows: &[StrRow], table: &TableState) -> Copied {
        let cx = StrCtx { rows, xrefs: None, bits: 32, loc: Locale::En };
        let order: Vec<StrIx> = (0..rows.len() as u32).map(StrIx).collect();
        let cols = columns(Locale::En, 32);
        build(what, &cx, &order, table, &cols, CopyLimits::default()).expect("copied")
    }

    #[test]
    fn every_form_of_the_copy_menu() {
        let rows = sample();
        let t = all_selected(rows.len());
        let text = copied(CopyAs::Text, &rows, &t).text;
        assert_eq!(text, "Hello \"World\"\\\nkernel32.dll\nabc\\tdef\nПривет\n");
        let at = copied(CopyAs::AddrText, &rows, &t).text;
        assert_eq!(at.lines().next(), Some("00001000\tHello \"World\"\\"));
        assert_eq!(
            copied(CopyAs::Addr, &rows, &t).text,
            "00001000\n00001010\n00001040\n00001080\n"
        );
        let c = copied(CopyAs::CLiteral, &rows, &t).text;
        let c: Vec<&str> = c.lines().collect();
        assert_eq!(c[0], r#""Hello \"World\"\\""#);
        assert_eq!(c[1], r#"L"kernel32.dll""#);
        assert_eq!(c[2], r#""abc\tdef""#);
        // Не-ASCII — `\uXXXX` (литерал остаётся ASCII).
        let escaped: String = "Привет".chars().map(|c| format!("\\u{:04X}", c as u32)).collect();
        assert_eq!(c[3], format!("L\"{escaped}\""));
        assert!(c[3].is_ascii() && c[3].starts_with("L\"\\u041F"), "{}", c[3]);
        let hex = copied(CopyAs::Hex, &rows, &t).text;
        let hex: Vec<&str> = hex.lines().collect();
        assert_eq!(
            hex[1],
            "6B 00 65 00 72 00 6E 00 65 00 6C 00 33 00 32 00 2E 00 64 00 6C 00 6C 00"
        );
        assert_eq!(hex[3], "1F 04 40 04 38 04 32 04 35 04 42 04");
        // Строка таблицы: видимые колонки с заголовком; скрытая не копируется.
        let mut t2 = all_selected(1);
        assert!(t2.set_column_hidden(crate::strings_window::COL_SEG, true));
        let row = copied(CopyAs::Row, &rows, &t2).text;
        let lines: Vec<&str> = row.lines().collect();
        assert_eq!(lines[0], "ADDR\tKIND\tLEN\tTEXT\tXREF");
        assert_eq!(lines[1], "00001000\tASCII\tE\tHello \"World\"\\\t");
    }

    #[test]
    fn the_whole_text_is_copied_even_when_the_cell_shows_a_part() {
        let long = "x".repeat(super::super::TEXT_CELL_MAX * 3);
        let rows = vec![row(0x2000, StringKind::Ascii, &long)];
        let text = copied(CopyAs::Text, &rows, &all_selected(1)).text;
        assert_eq!(text.trim_end().len(), long.len());
    }

    #[test]
    fn bytes_that_the_text_does_not_rebuild_are_refused_with_the_address() {
        let mut rows = sample();
        rows[0].len += 1;
        let cx = StrCtx { rows: &rows, xrefs: None, bits: 32, loc: Locale::En };
        let order: Vec<StrIx> = (0..rows.len() as u32).map(StrIx).collect();
        let cols = columns(Locale::En, 32);
        let t = all_selected(rows.len());
        let r = build(CopyAs::Hex, &cx, &order, &t, &cols, CopyLimits::default());
        assert_eq!(r, Err(0x1000));
    }

    /// Ctrl+A, Ctrl+C на 10⁶ строк в окне: в буфере начало (предел строк
    /// крейта), уведомление «скопировано N из M».
    #[test]
    fn ctrl_a_ctrl_c_on_a_million_rows_copies_the_head_and_says_so() {
        let n = 1_000_000u64;
        let rows: Arc<[StrRow]> = (0..n)
            .map(|i| row(i * 16, StringKind::Ascii, &format!("s{i}")))
            .collect::<Vec<_>>()
            .into();
        let mut win = StringsWindow::default();
        win.open = true;
        win.wait_view(&rows, None, Duration::from_secs(120));
        let state = LoadState::Ready(Arc::clone(&rows));
        let fr = StringsFrame {
            image_id: 7,
            title: "Strings",
            loc: Locale::Ru,
            bits: 32,
            analysis_open: true,
            state: Some(&state),
            xrefs: None,
            xrefs_note: None,
        };
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 1000.0));
        let raw = |events: Vec<egui::Event>, modifiers: egui::Modifiers| egui::RawInput {
            screen_rect: Some(screen),
            focused: true,
            events: std::iter::once(egui::Event::ModifiersChanged(modifiers))
                .chain(events)
                .collect(),
            ..Default::default()
        };
        let frame = |win: &mut StringsWindow, events, modifiers| {
            let out = ctx.run_ui(raw(events, modifiers), |ui| {
                let _ = show(ui.ctx(), &fr, win);
            });
            let copied = out.platform_output.commands.iter().find_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            });
            out.drop_without_applying_deltas();
            copied
        };
        let _ = frame(&mut win, vec![], egui::Modifiers::NONE);
        ctx.memory_mut(|m| m.request_focus(egui::Id::unique(("vect_strings_table", 7u64))));
        let _ = frame(&mut win, vec![], egui::Modifiers::NONE);
        let key = |k| egui::Event::Key {
            key: k,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        };
        let _ = frame(&mut win, vec![key(egui::Key::A)], egui::Modifiers::COMMAND);
        assert_eq!(win.table.selection_len(), n as usize, "Ctrl+A selects every row");
        let text =
            frame(&mut win, vec![key(egui::Key::C)], egui::Modifiers::COMMAND).expect("copied");
        let limit = CopyLimits::default().max_rows;
        assert_eq!(text.lines().count(), limit);
        assert_eq!(text.lines().next(), Some("s0"));
        let notices = crate::notice::drain(&ctx);
        assert!(
            notices.contains(&Notice::CopyTruncated {
                surface: Surface::Strings,
                limit: crate::notice::copy_limit(CopyLimitKind::Rows),
                copied: limit,
                total: Some(n as usize),
            }),
            "{notices:?}"
        );
        let said = notices[0].text(Locale::Ru, 32);
        assert!(said.starts_with("Строки: скопировано 100000 из 1000000"), "{said}");
    }
}
