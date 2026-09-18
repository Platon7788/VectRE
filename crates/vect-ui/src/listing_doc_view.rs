//! Отрисовка непрерывного листинга: строки [`ListingDoc`] от позиции `top`,
//! сколько влезает в панель; колесо / клавиши / скроллбар двигают `top`,
//! клик по строке отдаёт её адрес. Скроллбар — доля адресного пространства
//! (как навигатор), не номер строки.

use std::collections::HashSet;

use egui::{Align2, Color32, FontId, Pos2, Rect, Sense, Ui, Vec2};

use crate::listing_doc::{Line, ListingDoc, Pos};
use crate::theme::{accent, chrome_bg, hair, ink, ink_dim, muted, ok, selection, surface, warn};

pub const ROW_H: f32 = 18.0;
const GUTTER_W: f32 = 14.0;
/// Отступ после адресной колонки; её ширина — по самому длинному
/// `сегмент:VA` документа, см. [`addr_col_width`].
const ADDR_PAD: f32 = 12.0;
const BYTES_W: f32 = 320.0;
const TEXT_GAP: f32 = 12.0;
const BAR_W: f32 = 10.0;
/// Сколько чанков вперёд/назад от вьюпорта запрашивать заранее.
const PREFETCH: usize = 2;

/// Что панель сообщила наверх за кадр.
#[derive(Debug, Default)]
pub struct DocEvents {
    /// Новая верхняя позиция (после прокрутки / перехода).
    pub top: Option<Pos>,
    /// Клик по строке с адресом.
    pub click_addr: Option<u64>,
    /// Чанки, которых нет и которые нужны для вьюпорта и префетча.
    pub want_chunks: Vec<u64>,
}

/// Верхняя позиция после ввода за кадр: колесо и клавиши. Чистая функция —
/// проверяется без окна.
pub fn apply_scroll(
    doc: &ListingDoc,
    top: Pos,
    wheel_lines: i32,
    page_rows: usize,
    key: Option<egui::Key>,
) -> Pos {
    let mut pos = top;
    if wheel_lines > 0 {
        pos = doc.step_forward(pos, wheel_lines as usize);
    } else if wheel_lines < 0 {
        pos = doc.step_back(pos, wheel_lines.unsigned_abs() as usize);
    }
    match key {
        Some(egui::Key::ArrowDown) => pos = doc.step_forward(pos, 1),
        Some(egui::Key::ArrowUp) => pos = doc.step_back(pos, 1),
        Some(egui::Key::PageDown) => pos = doc.step_forward(pos, page_rows.max(1)),
        Some(egui::Key::PageUp) => pos = doc.step_back(pos, page_rows.max(1)),
        Some(egui::Key::Home) => {
            if let Some(k) = doc.first_key() {
                pos = Pos { chunk: k, line: 0 };
            }
        }
        Some(egui::Key::End) => {
            if let Some(p) = doc.sections().last().and_then(|s| doc.pos_for_addr(s.end - 1)) {
                pos = doc.step_back(p, page_rows.saturating_sub(1));
            }
        }
        _ => {}
    }
    pos
}

/// Адрес строки как в IDA: `сегмент:VA`, VA по разрядности образа (8 или 16
/// hex-цифр). Вне всех секций — голый VA.
fn format_seg_addr(doc: &ListingDoc, addr: u64, bits: u32) -> String {
    let va = crate::shell::format_va(addr, bits);
    match doc.sections().iter().find(|s| (s.start..s.end).contains(&addr)) {
        Some(s) if !s.name.is_empty() => format!("{}:{va}", s.name),
        _ => va,
    }
}

/// Ширина адресной колонки: самое длинное имя секции + `:` + hex-цифры VA,
/// в ширинах «0» моноширинного шрифта, плюс [`ADDR_PAD`] — ничего не
/// обрезается ни у x86, ни у x64.
fn addr_col_width(ui: &Ui, doc: &ListingDoc, bits: u32, font: &FontId) -> f32 {
    let name_len = doc.sections().iter().map(|s| s.name.chars().count()).max().unwrap_or(0);
    let hex_digits = crate::shell::format_va(0, bits).len();
    let char_w = ui.fonts_mut(|f| f.glyph_width(font, '0'));
    (name_len + 1 + hex_digits) as f32 * char_w + ADDR_PAD
}

fn ascii_of(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect()
}

/// Рисует документ; `scroll_to` потребляется (переход к адресу); `bits` —
/// разрядность образа для ширины VA в адресной колонке.
pub(crate) fn doc_pane(
    ui: &mut Ui,
    doc: &ListingDoc,
    top: Option<Pos>,
    selected: Option<u64>,
    scroll_to: &mut Option<u64>,
    bits: u32,
) -> DocEvents {
    let mut ev = DocEvents::default();
    let Some(first) = doc.first_key() else {
        ui.label(egui::RichText::new("—").color(muted()));
        return ev;
    };
    let mut top = top.unwrap_or(Pos { chunk: first, line: 0 });
    if let Some(addr) = scroll_to.take()
        && let Some(p) = doc.pos_for_addr(addr)
    {
        top = p;
    }

    let size = ui.available_size();
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let rows = ((rect.height() / ROW_H).ceil() as usize).max(1) + 1;
    let content = Rect::from_min_max(rect.min, Pos2::new(rect.right() - BAR_W, rect.bottom()));

    // Ввод: колесо и клавиши — когда курсор над панелью или у неё фокус.
    if resp.clicked() {
        resp.request_focus();
    }
    let active = resp.hovered() || resp.has_focus();
    if active {
        let wheel = ui.input(|i| i.smooth_scroll_delta.y);
        let wheel_lines = (-wheel / ROW_H).round() as i32;
        let key = ui.input(|i| {
            [
                egui::Key::ArrowDown,
                egui::Key::ArrowUp,
                egui::Key::PageDown,
                egui::Key::PageUp,
                egui::Key::Home,
                egui::Key::End,
            ]
            .into_iter()
            .find(|k| i.key_pressed(*k))
        });
        if wheel_lines != 0 || key.is_some() {
            top = apply_scroll(doc, top, wheel_lines, rows.saturating_sub(2), key);
        }
    }

    // Скроллбар по доле адресного пространства.
    let bar = Rect::from_min_max(Pos2::new(rect.right() - BAR_W, rect.top()), rect.max);
    let bar_resp = ui.interact(bar, ui.id().with("doc_bar"), Sense::click_and_drag());
    if (bar_resp.dragged() || bar_resp.clicked())
        && let Some(p) = bar_resp.interact_pointer_pos()
    {
        let f = ((p.y - bar.top()) / bar.height().max(1.0)).clamp(0.0, 1.0);
        if let Some(addr) = doc.addr_at_fraction(f)
            && let Some(pos) = doc.pos_for_addr(addr)
        {
            top = pos;
        }
    }

    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, surface());
    painter.rect_filled(bar, 0.0, chrome_bg());
    {
        let f = doc.fraction_of(doc.addr_at(top));
        let thumb_h = 24.0f32.min(bar.height());
        let y = bar.top() + (bar.height() - thumb_h) * f;
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(bar.left() + 2.0, y), Vec2::new(BAR_W - 4.0, thumb_h)),
            2.0,
            muted(),
        );
    }

    let font = FontId::monospace(12.0);
    let addr_w = addr_col_width(ui, doc, bits, &font);
    let lines = doc.lines_from(top, rows);
    let mut pending: HashSet<u64> = HashSet::new();
    let mut clicked_row: Option<usize> = None;
    if resp.clicked()
        && let Some(p) = resp.interact_pointer_pos()
        && content.contains(p)
    {
        clicked_row = Some(((p.y - rect.top()) / ROW_H) as usize);
    }
    for (i, (_pos, line)) in lines.iter().enumerate() {
        let y = rect.top() + i as f32 * ROW_H;
        let row_rect =
            Rect::from_min_size(Pos2::new(content.left(), y), Vec2::new(content.width(), ROW_H));
        let x0 = content.left() + GUTTER_W;
        let is_selected = selected.is_some_and(|a| a == line.addr())
            && matches!(line, Line::Insn { .. } | Line::Data { .. });
        if is_selected {
            painter.rect_filled(row_rect, 0.0, selection());
        }
        match line {
            Line::Section { name, start, end, executable } => {
                painter.rect_filled(row_rect, 0.0, chrome_bg());
                painter.rect_filled(
                    Rect::from_min_size(row_rect.min, Vec2::new(3.0, ROW_H)),
                    0.0,
                    accent(),
                );
                let kind = if *executable { "code" } else { "data" };
                let text =
                    format!("; ═══════════  {name}  {start:016X}–{end:016X}  {kind}  ═══════════");
                painter.text(
                    Pos2::new(x0, y + 1.0),
                    Align2::LEFT_TOP,
                    text,
                    font.clone(),
                    accent(),
                );
            }
            Line::Entry { .. } => {
                painter.text(
                    Pos2::new(x0, y + 1.0),
                    Align2::LEFT_TOP,
                    "; ▶ entry point",
                    font.clone(),
                    ok(),
                );
            }
            Line::Function { name, .. } => {
                let text =
                    format!("; --------------- S U B R O U T I N E --- {name} ---------------");
                painter.text(Pos2::new(x0, y + 1.0), Align2::LEFT_TOP, text, font.clone(), warn());
            }
            Line::Insn { addr, bytes, text, owned } => {
                let (ac, bc, tc) =
                    if *owned { (accent(), ink_dim(), ink()) } else { (muted(), muted(), muted()) };
                painter.text(
                    Pos2::new(x0, y + 1.0),
                    Align2::LEFT_TOP,
                    format_seg_addr(doc, *addr, bits),
                    font.clone(),
                    ac,
                );
                let clip =
                    Rect::from_min_size(Pos2::new(x0 + addr_w, y), Vec2::new(BYTES_W - 4.0, ROW_H));
                painter.with_clip_rect(clip).text(
                    Pos2::new(x0 + addr_w, y + 1.0),
                    Align2::LEFT_TOP,
                    bytes,
                    font.clone(),
                    bc,
                );
                painter.text(
                    Pos2::new(x0 + addr_w + BYTES_W + TEXT_GAP, y + 1.0),
                    Align2::LEFT_TOP,
                    text,
                    font.clone(),
                    tc,
                );
            }
            Line::Data { addr, bytes } => {
                painter.text(
                    Pos2::new(x0, y + 1.0),
                    Align2::LEFT_TOP,
                    format_seg_addr(doc, *addr, bits),
                    font.clone(),
                    Color32::from_rgba_unmultiplied(accent().r(), accent().g(), accent().b(), 160),
                );
                let hex: String =
                    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
                let clip =
                    Rect::from_min_size(Pos2::new(x0 + addr_w, y), Vec2::new(BYTES_W - 4.0, ROW_H));
                painter.with_clip_rect(clip).text(
                    Pos2::new(x0 + addr_w, y + 1.0),
                    Align2::LEFT_TOP,
                    hex,
                    font.clone(),
                    ink_dim(),
                );
                painter.text(
                    Pos2::new(x0 + addr_w + BYTES_W + TEXT_GAP, y + 1.0),
                    Align2::LEFT_TOP,
                    format!("db  ; {}", ascii_of(bytes)),
                    font.clone(),
                    muted(),
                );
            }
            Line::Gap { start, end } => {
                painter.text(
                    Pos2::new(x0, y + 1.0),
                    Align2::LEFT_TOP,
                    format!("; … {start:016X}–{end:016X} not captured"),
                    font.clone(),
                    muted(),
                );
            }
            Line::Pending { start, end } => {
                pending.insert(ListingDoc::chunk_key(*start));
                painter.text(
                    Pos2::new(x0, y + 1.0),
                    Align2::LEFT_TOP,
                    format!("; … {start:016X}–{end:016X} computing"),
                    font.clone(),
                    muted(),
                );
            }
        }
        if clicked_row == Some(i)
            && matches!(
                line,
                Line::Insn { .. } | Line::Data { .. } | Line::Function { .. } | Line::Entry { .. }
            )
        {
            ev.click_addr = Some(line.addr());
        }
    }
    painter.vline(content.right() + 0.5, rect.y_range(), egui::Stroke::new(1.0, hair()));

    let mut want: Vec<u64> = doc.missing_around(top, PREFETCH, PREFETCH);
    want.extend(pending);
    want.sort_unstable();
    want.dedup();
    ev.want_chunks = want;
    ev.top = Some(top);
    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listing_doc::DocSection;

    fn doc() -> ListingDoc {
        let mut d = ListingDoc::new(vec![DocSection {
            name: ".text".into(),
            start: 0x1000,
            end: 0x3000,
            executable: true,
        }]);
        d.insert_chunk(
            0x1000,
            (0..8u64)
                .map(|i| Line::Insn {
                    addr: 0x1000 + i * 2,
                    bytes: "90".into(),
                    text: "nop".into(),
                    owned: true,
                })
                .collect(),
        );
        d
    }

    #[test]
    fn wheel_and_keys_move_the_top_by_lines_and_pages() {
        let d = doc();
        let top = Pos { chunk: 0x1000, line: 0 };
        assert_eq!(apply_scroll(&d, top, 3, 10, None).line, 3);
        assert_eq!(apply_scroll(&d, Pos { chunk: 0x1000, line: 5 }, -2, 10, None).line, 3);
        assert_eq!(apply_scroll(&d, top, 0, 10, Some(egui::Key::ArrowDown)).line, 1);
        assert_eq!(apply_scroll(&d, top, 0, 4, Some(egui::Key::PageDown)).line, 4);
        assert_eq!(
            apply_scroll(&d, Pos { chunk: 0x1000, line: 6 }, 0, 4, Some(egui::Key::PageUp)).line,
            2
        );
        assert_eq!(
            apply_scroll(&d, Pos { chunk: 0x1000, line: 6 }, 0, 4, Some(egui::Key::Home)),
            top
        );
        // End: последняя строка документа (pending-чанк 0x2000) внизу страницы
        // из 4 строк → верх на три строки раньше, в чанке 0x1000.
        let end = apply_scroll(&d, top, 0, 4, Some(egui::Key::End));
        assert_eq!(end, Pos { chunk: 0x1000, line: 5 });
    }

    #[test]
    fn address_column_is_segment_colon_va_by_width() {
        let doc = ListingDoc::new(vec![DocSection {
            name: ".text".into(),
            start: 0x1_4000_1000,
            end: 0x1_4000_2000,
            executable: true,
        }]);
        assert_eq!(format_seg_addr(&doc, 0x1_4000_1090, 64), ".text:0000000140001090");
        let doc32 = ListingDoc::new(vec![DocSection {
            name: ".aaz2".into(),
            start: 0x1000_1000,
            end: 0x1000_2000,
            executable: true,
        }]);
        assert_eq!(format_seg_addr(&doc32, 0x1000_1058, 32), ".aaz2:10001058");
        assert_eq!(
            format_seg_addr(&doc32, 0x2000_0000, 32),
            "20000000",
            "outside every section: bare VA"
        );
    }

    /// Левый край байтов и правый край адреса в первой строке `Insn` кадра.
    fn addr_and_bytes_x(section: &str, bits: u32) -> (f32, f32) {
        let mut d = ListingDoc::new(vec![DocSection {
            name: section.into(),
            start: 0x1_4000_1000,
            end: 0x1_4000_3000,
            executable: true,
        }]);
        d.insert_chunk(
            0x1_4000_1000,
            vec![Line::Insn {
                addr: 0x1_4000_1000,
                bytes: "90".into(),
                text: "nop".into(),
                owned: true,
            }],
        );
        let ctx = egui::Context::default();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            doc_pane(ui, &d, None, None, &mut None, bits);
        });
        let shapes = std::mem::take(&mut out.shapes);
        out.drop_without_applying_deltas();
        let text = |pred: &dyn Fn(&str) -> bool| {
            shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if pred(t.galley.text()) => {
                        Some(s.shape.visual_bounding_rect())
                    }
                    _ => None,
                })
                .expect("text painted")
        };
        let addr = text(&|t| t.starts_with(section) && t.contains(':'));
        let bytes = text(&|t| t == "90");
        (addr.right(), bytes.left())
    }

    #[test]
    fn address_column_width_follows_the_longest_segment_name_and_the_va_width() {
        // Длинное имя секции + 16 цифр: байты никогда не наезжают на адрес,
        // и колонка не шире текста плюс отступ.
        let (addr_right, bytes_left) = addr_and_bytes_x(".verylongsectionname", 64);
        assert!(
            bytes_left >= addr_right + 4.0,
            "bytes start right of the address: addr right {addr_right}, bytes left {bytes_left}"
        );
        assert!(
            bytes_left <= addr_right + 24.0,
            "the column tracks the text: addr right {addr_right}, bytes left {bytes_left}"
        );
        // x86 — 8 цифр: колонка уже, чем у x64 с тем же именем.
        let (_, x86) = addr_and_bytes_x(".text", 32);
        let (_, x64) = addr_and_bytes_x(".text", 64);
        assert!(x86 < x64, "8 digits narrower than 16: {x86} vs {x64}");
    }

    #[test]
    fn the_pane_paints_and_asks_for_missing_chunks_without_a_window() {
        let d = doc();
        let ctx = egui::Context::default();
        let mut scroll_to = Some(0x1004u64);
        let mut events = DocEvents::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            events = doc_pane(ui, &d, None, Some(0x1004), &mut scroll_to, 64);
        })
        .drop_without_applying_deltas();
        assert_eq!(scroll_to, None, "scroll_to is consumed");
        assert_eq!(events.top, Some(Pos { chunk: 0x1000, line: 2 }));
        assert_eq!(events.want_chunks, vec![0x2000], "the pending neighbour is requested once");
    }
}
