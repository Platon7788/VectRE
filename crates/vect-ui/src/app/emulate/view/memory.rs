//! «Память»: таблица записанных диапазонов и под ней один hex-вид на всю
//! записанную память. Источник [`WrittenBytes`] держит байты каждого
//! диапазона, как они легли в конце прогона; между диапазонами — дырки,
//! которые виджет сжимает в строку с размером пропуска
//! (`collapse_holes`), так что стек, куча и образ видны рядом, а адреса —
//! настоящие. Каждый диапазон — регион hex (подсветка и подпись «где»).
//! Хвост длинного диапазона, которого отчёт не сохранил, — `??`, не нули.
//! Строка таблицы ведёт hex к своему диапазону; клик в hex выбирает
//! строку диапазона под курсором.

use egui::{Color32, RichText, Ui};
use egui_hex::{
    BytesPerRow, HexRegions, HexSource, HexState, NoView, OverviewMode, Region, RegionKind,
    ScrollAlign,
};
use vect_image::Image;
use vect_image::emulate::report::WrittenRange;

use super::super::explain::place;
use super::tables::region_label;
use crate::i18n::{Key, Locale};

/// Строк hex в строке байт: ровно 16, адрес выровнен.
const ROW: u64 = 16;

/// Байты записанных диапазонов: отрезки по возрастанию, склеенные встык.
pub(super) struct WrittenBytes {
    base: u64,
    len: u64,
    /// `(начало, байты)` — читаемые отрезки по возрастанию, не пересекаются.
    chunks: Vec<(u64, Vec<u8>)>,
}

impl WrittenBytes {
    /// Отрезки из списка отчёта. Пересечение (диапазоны отчёта его не
    /// дают, но источник не должен на нём ломаться) — байты более позднего.
    pub(super) fn new(list: &[WrittenRange]) -> Option<Self> {
        let mut spans: Vec<(u64, &[u8])> = list
            .iter()
            .filter(|w| !w.bytes.is_empty())
            .map(|w| (w.va, w.bytes.as_slice()))
            .collect();
        spans.sort_by_key(|s| s.0);
        let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
        for (va, bytes) in spans {
            match chunks.last_mut() {
                Some((start, have)) if va <= *start + have.len() as u64 => {
                    let at = (va - *start) as usize;
                    let end = at + bytes.len();
                    if end > have.len() {
                        have.resize(end, 0);
                    }
                    have[at..end].copy_from_slice(bytes);
                }
                _ => chunks.push((va, bytes.to_vec())),
            }
        }
        let first = chunks.first()?.0;
        let base = first - first % ROW;
        let end = chunks.last().map(|(s, b)| s + b.len() as u64)?;
        Some(Self { base, len: end - base, chunks })
    }

    /// Отрезок, в котором лежит `addr`.
    fn chunk(&self, addr: u64) -> Option<&(u64, Vec<u8>)> {
        let i = self.chunks.partition_point(|(s, _)| *s <= addr).checked_sub(1)?;
        let c = &self.chunks[i];
        (addr < c.0 + c.1.len() as u64).then_some(c)
    }

    /// Смещение адреса в источнике.
    pub(super) fn offset_of(&self, va: u64) -> Option<u64> {
        va.checked_sub(self.base).filter(|o| *o < self.len)
    }
}

impl HexSource for WrittenBytes {
    fn len(&self) -> u64 {
        self.len
    }

    fn base(&self) -> u64 {
        self.base
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> usize {
        let Some(addr) = self.base.checked_add(offset) else { return 0 };
        let Some((start, bytes)) = self.chunk(addr) else { return 0 };
        let from = (addr - start) as usize;
        let n = out.len().min(bytes.len() - from);
        out[..n].copy_from_slice(&bytes[from..from + n]);
        n
    }

    fn next_readable(&self, offset: u64) -> Option<u64> {
        let addr = self.base.checked_add(offset)?;
        let i = self.chunks.partition_point(|(s, b)| s + b.len() as u64 <= addr);
        self.chunks.get(i).map(|(s, _)| (*s).max(addr) - self.base)
    }

    fn readable_end(&self, offset: u64) -> Option<u64> {
        let addr = self.base.checked_add(offset)?;
        self.chunk(addr).map(|(s, b)| s + b.len() as u64 - self.base)
    }
}

/// Hex всех записей: источник, регионы, состояние, синхронизация с
/// таблицей.
#[derive(Default)]
pub(super) struct MemoryHex {
    source: Option<WrittenBytes>,
    regions: HexRegions,
    pub(super) state: HexState,
    /// Строка таблицы, к которой hex уже приведён.
    pub(super) synced: Option<usize>,
    built: bool,
}

impl MemoryHex {
    /// Источник и регионы — раз на окно.
    pub(super) fn ensure(&mut self, list: &[WrittenRange], loc: Locale) {
        if self.built {
            return;
        }
        self.built = true;
        self.source = WrittenBytes::new(list);
        let mut regions = HexRegions::new();
        for w in list {
            let color = tint(w);
            let label = region_label(loc, w.region);
            let _ = regions
                .add(Region::new(w.va..w.va + w.len.max(1), color, label).kind(RegionKind::Data));
        }
        self.regions = regions;
    }

    /// Курсор и выделение — на диапазон `w`, прокрутка к нему.
    pub(super) fn go_to(&mut self, w: &WrittenRange) {
        let Some(src) = &self.source else { return };
        let Some(off) = src.offset_of(w.va) else { return };
        let end = (off + w.len.max(1)).min(src.len);
        self.state.set_cursor_offset(off);
        self.state.select_offsets(off..end);
        self.state.scroll_to_offset(off, ScrollAlign::Center);
    }

    /// Нарисовать hex; ответ — строка таблицы под кликнутым байтом.
    pub(super) fn show(
        &mut self,
        ui: &mut Ui,
        id: egui::Id,
        list: &[WrittenRange],
        bits: u32,
        loc: Locale,
    ) -> Option<usize> {
        let src = self.source.as_ref()?;
        let mut cfg = crate::hex_pane::config(u8::try_from(bits).unwrap_or(64), loc);
        cfg.bytes_per_row = BytesPerRow::Fixed(ROW as u16);
        cfg.overview = OverviewMode::Off;
        cfg.gutter = false;
        let events = egui_hex::hex_view(
            ui,
            id,
            src,
            &self.regions,
            &cfg,
            crate::theme::hex_theme(),
            &egui_hex::KeyMap::default(),
            &mut self.state,
            &NoView,
        );
        let (offset, _) = events.clicked?;
        let va = src.base + offset;
        list.iter().position(|w| (w.va..w.va + w.len.max(1)).contains(&va))
    }
}

/// Цвет подсветки диапазона: код — акцент, ответ API — предупреждение,
/// доставка исключения — приглушённо, освобождённая память — опасность.
fn tint(w: &WrittenRange) -> Color32 {
    let base = if w.freed {
        crate::theme::danger()
    } else if w.by == "api" {
        crate::theme::warn()
    } else if w.by == "exception" {
        crate::theme::muted()
    } else {
        crate::theme::accent()
    };
    base.gamma_multiply(0.18)
}

/// Подпись над hex: адрес, где лежит, длина и сколько байт сохранено.
pub(super) fn caption(loc: Locale, w: &WrittenRange, image: &Image, bits: u32) -> RichText {
    let place = place(image, w.va).map_or_else(
        || region_label(loc, w.region).to_owned(),
        |p| format!("{} · {p}", region_label(loc, w.region)),
    );
    let mut text = loc
        .t(Key::EmuHexCaption)
        .replace("{va}", &crate::shell::format_va(w.va, bits))
        .replace("{where}", &place)
        .replace("{len}", &w.len.to_string());
    if (w.bytes.len() as u64) < w.len {
        text.push_str(&loc.t(Key::EmuHexCut).replace("{shown}", &w.bytes.len().to_string()));
    }
    RichText::new(text).color(crate::theme::muted())
}

/// Диапазон `[start, end)` списка — для тестов источника.
#[cfg(test)]
pub(super) fn readable(src: &WrittenBytes, offset: u64) -> Option<std::ops::Range<u64>> {
    let start = src.next_readable(offset)?;
    Some(start..src.readable_end(start)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(va: u64, bytes: &[u8]) -> WrittenRange {
        WrittenRange {
            va,
            len: bytes.len() as u64,
            region: "own_frame",
            section: None,
            buffer: None,
            bytes: bytes.to_vec(),
            by: "guest",
            freed: false,
            rewritten: false,
            text: None,
        }
    }

    #[test]
    fn ranges_become_one_source_with_holes_between_and_an_aligned_base() {
        let list = [range(0x1005, &[1, 2]), range(0x1007, &[3]), range(0x2000, &[9; 4])];
        let src = WrittenBytes::new(&list).expect("source");
        assert_eq!(src.base(), 0x1000);
        assert_eq!(src.len(), 0x1004);
        let mut out = [0u8; 8];
        assert_eq!(src.read(5, &mut out), 3, "the two ranges touch: one chunk");
        assert_eq!(&out[..3], &[1, 2, 3]);
        assert_eq!(src.read(0, &mut out), 0, "before the first range: a hole");
        assert_eq!(readable(&src, 0), Some(5..8));
        assert_eq!(readable(&src, 8), Some(0x1000..0x1004));
        assert_eq!(src.offset_of(0x2003), Some(0x1003));
        assert_eq!(src.offset_of(0x2004), None);
    }

    #[test]
    fn a_cut_tail_stays_unreadable() {
        let mut w = range(0x40, &[7; 4]);
        w.len = 64;
        let src = WrittenBytes::new(&[w]).expect("source");
        assert_eq!(src.len(), 4, "only the kept bytes are readable");
        assert!(WrittenBytes::new(&[]).is_none());
    }
}
