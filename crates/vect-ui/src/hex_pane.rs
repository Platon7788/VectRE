//! RV-H H7 (29): hex-панель на `egui-hex`.
//!
//! До H7 панель показывала только байты инструкций текущей функции —
//! строки `HexRow`, собранные воркером в каждый полный снимок (64 КиБ кода
//! — 4 096 строк по три `String`), адрес всегда в 16 цифр. Теперь это вид
//! всего образа: источник [`ImageBytes`] читает `vect_image::Image`
//! (тот же `Arc`, что держит база слота), без копии; байты, которых у
//! образа нет (дырки дампа, байт вне секций PE, обрезанный файл), — `??`,
//! не нули (F12/H6). Ширина адреса — по разрядности образа (8 цифр у
//! 32-бит, 16 у 64-бит, как у листинга). Секции — регионы виджета
//! (полоса и overview). Курсор листинга подводит курсор hex и связанный
//! диапазон (байты инструкции под курсором); клик, `Ctrl+G`, история hex
//! ведут листинг. Правки байт выключены: патчей в GUI нет.

use std::ops::Range;
use std::sync::Arc;

use egui::{Color32, Id, Ui};
use egui_hex::{
    AddressWidth, ColumnLabels, EditMode, HexConfig, HexEvents, HexLabels, HexRegions, HexSource,
    HexState, HexView, KeyMap, Region, RegionKind, ScrollAlign, SmolStr, hex_view,
};

use crate::i18n::Locale;
use crate::listing_source::DataNames;
use crate::view::FunctionRow;

/// Байты образа для `egui-hex`: `[base, base + len)` — от меньшего
/// читаемого адреса до конца большего; `ranges` — читаемые отрезки по
/// возрастанию (дырки между ними — `??`, `next_readable` их перепрыгивает
/// одним вызовом). С `HexConfig::collapse_holes` (ADOPT-1) строки hex — только
/// по отрезкам (`readable_end`), между ними — строка с размером пропуска:
/// дамп процесса в десятки ТиБ адресов не тянет полосу прокрутки через `??`.
pub(crate) struct ImageBytes {
    image: Arc<vect_image::Image>,
    base: u64,
    len: u64,
    ranges: Vec<Range<u64>>,
    /// Версия набора отрезков (`HexSource::holes_version`): своя у каждого
    /// источника — отрезки нового образа не берутся из кэша прежнего.
    holes: u64,
}

/// Счётчик версий наборов отрезков ([`ImageBytes::holes`]).
static HOLES_VERSION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl ImageBytes {
    /// Читаемые отрезки: заголовок до первой секции и каждая секция —
    /// по `Image::stretches` (байты и заполнение нулями за ними), соседние
    /// встык — один отрезок.
    #[must_use]
    pub(crate) fn new(image: Arc<vect_image::Image>) -> Self {
        let _prof = prof_core::profile_scope!("hex::ranges");
        let mut spans: Vec<(u64, u64)> = Vec::new();
        let sections = image.sections();
        let first = sections.iter().map(|s| s.start).min().unwrap_or(image.end());
        let mut push = |start: u64, end: u64| {
            if end <= start {
                return;
            }
            for s in image.stretches(start, end - start) {
                let e = s.addr.saturating_add(s.bytes.len() as u64).saturating_add(s.zero_after);
                spans.push((s.addr, e.min(end)));
            }
        };
        push(image.base(), first);
        for s in sections {
            push(s.start, s.end);
        }
        spans.sort_unstable();
        let mut ranges: Vec<Range<u64>> = Vec::with_capacity(spans.len());
        for (s, e) in spans {
            match ranges.last_mut() {
                Some(last) if s <= last.end => last.end = last.end.max(e),
                _ => ranges.push(s..e),
            }
        }
        let base = ranges.first().map_or(image.base(), |r| r.start);
        let end = ranges.last().map_or(base, |r| r.end);
        let holes = HOLES_VERSION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self { image, base, len: end - base, ranges, holes }
    }

    /// Тот же образ (слот открыт заново — новый `Arc`).
    #[must_use]
    pub(crate) fn is_of(&self, image: &Arc<vect_image::Image>) -> bool {
        Arc::ptr_eq(&self.image, image)
    }

    /// Читаемые отрезки (замер, тесты).
    #[must_use]
    #[cfg(test)]
    pub(crate) fn ranges(&self) -> &[Range<u64>] {
        &self.ranges
    }
}

impl HexSource for ImageBytes {
    fn len(&self) -> u64 {
        self.len
    }

    fn base(&self) -> u64 {
        self.base
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> usize {
        let Some(addr) = self.base.checked_add(offset) else {
            return 0;
        };
        match self.image.bytes_from(addr, out.len()) {
            Some(run) => {
                out[..run.len()].copy_from_slice(run);
                run.len()
            }
            None => 0,
        }
    }

    fn next_readable(&self, offset: u64) -> Option<u64> {
        let addr = self.base.checked_add(offset)?;
        let i = self.ranges.partition_point(|r| r.end <= addr);
        self.ranges.get(i).map(|r| r.start.max(addr) - self.base)
    }

    fn readable_end(&self, offset: u64) -> Option<u64> {
        let addr = self.base.checked_add(offset)?;
        let i = self.ranges.partition_point(|r| r.end <= addr);
        self.ranges.get(i).filter(|r| r.start <= addr).map(|r| r.end - self.base)
    }

    fn holes_version(&self) -> u64 {
        self.holes
    }
}

/// Хуки имён для `egui-hex`: `Ctrl+G` по имени и имя цели указателя.
pub(crate) struct HexNames<'a> {
    /// Строки Функций вкладки (по адресу).
    pub functions: &'a [FunctionRow],
    pub data_names: Option<&'a DataNames>,
    pub names_version: u64,
    /// LST-1: режим показа имён — имя цели указателя.
    pub display: vect_db::NameDisplay,
}

impl HexView for HexNames<'_> {
    fn resolve_pointer(&self, value: u64) -> Option<SmolStr> {
        let i = self.functions.binary_search_by_key(&value, |r| r.addr).ok()?;
        Some(SmolStr::new(self.functions[i].shown(self.display)))
    }

    fn resolve_symbol(&self, name: &str) -> Option<u64> {
        let name = name.trim();
        if let Some(row) = self.functions.iter().find(|r| r.is_named(name)) {
            return Some(row.addr);
        }
        self.data_names.and_then(|d| d.lookup(name))
    }

    fn version(&self) -> u64 {
        self.names_version
    }
}

/// Панель hex образа: источник, регионы секций, состояние виджета и
/// адрес курсора листинга, под который курсор hex уже подведён.
#[derive(Default)]
pub(crate) struct HexPane {
    pub source: Option<ImageBytes>,
    pub regions: HexRegions,
    pub state: HexState,
    pub synced: Option<u64>,
    /// Показать диапазон (окно «Строки» → Hex): курсор на начале, выделение —
    /// байты строки; ставится на кадре панели, когда источник готов.
    pub pending: Option<Range<u64>>,
    /// Курсор листинга, пришедший с [`Self::pending`]: под него курсор hex не
    /// подводим — выделение диапазона остаётся.
    pub skip: Option<u64>,
    /// UI-3: открытое контекстное меню (правый клик).
    pub menu: Option<crate::hex_menu::HexMenu>,
}

impl HexPane {
    /// Источник и регионы под образ (раз на слот).
    pub(crate) fn ensure(&mut self, image: &Arc<vect_image::Image>) {
        if self.source.as_ref().is_some_and(|s| s.is_of(image)) {
            return;
        }
        let mut regions = HexRegions::new();
        for s in image.listing_sections() {
            let color = if s.executable { exec_tint() } else { data_tint() };
            regions
                .add(Region::new(s.start..s.end, color, s.name.as_str()).kind(RegionKind::Section));
        }
        self.regions = regions;
        self.source = Some(ImageBytes::new(Arc::clone(image)));
        self.synced = None;
    }

    /// Поставить [`Self::pending`]: курсор на начало, выделение, прокрутка к
    /// центру. Диапазон вне источника — отбрасывается.
    pub(crate) fn apply_pending(&mut self) {
        let Some(src) = self.source.as_ref() else {
            return;
        };
        let Some(r) = self.pending.take() else {
            return;
        };
        let Some(off) = r.start.checked_sub(src.base).filter(|&o| o < src.len) else {
            return;
        };
        let end = off.saturating_add(r.end.saturating_sub(r.start).max(1)).min(src.len);
        self.state.set_cursor_offset(off);
        self.state.select_offsets(off..end);
        self.state.scroll_to_offset(off, ScrollAlign::Center);
        self.skip = Some(r.start);
    }

    /// Курсор листинга `addr` (инструкция `len` байт) — курсор hex на нём,
    /// прокрутка до видимости, связанный диапазон — байты инструкции.
    /// Только при смене адреса.
    pub(crate) fn follow_listing(&mut self, addr: Option<u64>, len: u64) {
        if self.synced == addr {
            return;
        }
        self.synced = addr;
        if addr.is_some() && self.skip == addr {
            self.skip = None;
            return;
        }
        let Some(src) = self.source.as_ref() else {
            return;
        };
        let Some(addr) = addr else {
            self.state.set_linked_offsets(None);
            return;
        };
        let Some(off) = addr.checked_sub(src.base).filter(|&o| o < src.len) else {
            self.state.set_linked_offsets(None);
            return;
        };
        self.state.set_cursor_offset(off);
        self.state.scroll_to_offset(off, ScrollAlign::Nearest);
        self.state.set_linked_offsets(Some(off..off.saturating_add(len.max(1)).min(src.len)));
    }
}

fn exec_tint() -> Color32 {
    crate::theme::accent().gamma_multiply(0.10)
}

fn data_tint() -> Color32 {
    crate::theme::ok().gamma_multiply(0.07)
}

/// Конфиг виджета: адрес по разрядности, только чтение, детект указателей
/// шириной указателя образа, подписи колонок по языку.
#[must_use]
pub(crate) fn config(va_bits: u8, locale: Locale) -> HexConfig {
    let ptr = if va_bits == 32 { 4 } else { 8 };
    let mut cfg = HexConfig {
        address_width: AddressWidth::Digits(if va_bits == 32 { 8 } else { 16 }),
        edit: EditMode::ReadOnly,
        collapse_holes: true,
        font_size: crate::listing_pane::FONT_SIZE,
        labels: match locale {
            Locale::Ru => ColumnLabels::default(),
            Locale::En => ColumnLabels::english(),
        },
        // Тексты окон, меню и подсказок крейта — на языке интерфейса.
        texts: match locale {
            Locale::Ru => HexLabels::russian(),
            Locale::En => HexLabels::english(),
        },
        ..HexConfig::default()
    };
    cfg.detect.pointer_size = ptr;
    cfg.detect.pointer_align = ptr;
    cfg
}

/// Id виджета — на образ.
#[must_use]
pub(crate) fn hex_id(image_id: u64) -> Id {
    Id::unique(("hex", image_id))
}

/// Нарисовать панель. `None` — источника ещё нет.
pub(crate) fn show(
    ui: &mut Ui,
    image_id: u64,
    pane: &mut HexPane,
    cfg: &HexConfig,
    names: &HexNames<'_>,
) -> Option<HexEvents> {
    let _prof = prof_core::profile_scope!("ui::hex", category = "ui");
    let src = pane.source.as_ref()?;
    Some(hex_view(
        ui,
        hex_id(image_id),
        src,
        &pane.regions,
        cfg,
        crate::theme::hex_theme(),
        &keymap(),
        &mut pane.state,
        names,
    ))
}

/// Раскладка hex — умолчание крейта; слоты закладок в нём с
/// egui-custom-mods `886a438` — Alt+цифра / Ctrl+Alt+цифра, как в листинге
/// (Ctrl+1…9 — вкладки образцов, UIA-3).
fn keymap() -> KeyMap {
    KeyMap::default()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_column_follows_the_image_bits() {
        assert_eq!(config(32, Locale::Ru).address_width, AddressWidth::Digits(8));
        assert_eq!(config(64, Locale::En).address_width, AddressWidth::Digits(16));
        assert_eq!(config(32, Locale::Ru).detect.pointer_size, 4);
        assert_eq!(config(64, Locale::Ru).edit, EditMode::ReadOnly);
        assert_eq!(config(64, Locale::En).labels, ColumnLabels::english());
        assert!(config(64, Locale::Ru).collapse_holes, "dump holes fold into one row");
    }
}
