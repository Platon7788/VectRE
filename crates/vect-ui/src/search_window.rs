//! Окно «Поиск»: режим, строка, «Искать», флаги (только в текущей функции,
//! регистр, целиком) и таблица находок на [`egui_vtable::virtual_table_with`]
//! — Адрес | Тип | Секция | Текст, виртуализация без потолка, сортировка
//! по любой колонке, фильтр с «N из M», Enter / двойной клик — переход,
//! Ctrl+C — выделенные строки. Находки, их таблица и фильтр — **свои у
//! каждого образа** ([`SearchState::images`]): вкладка, на которую вернулись,
//! показывает свои результаты.
//!
//! Сам поиск — [`vect_db::search_with`] на воркере; здесь — какой запрос
//! слать (ключ [`SearchKey`]), отмена прежнего (флаг в
//! [`vect_db::SearchOptions::cancel`]) и приём ответа по `seq`.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use egui::{RichText, Ui};
use egui_vtable::{CellStyle, ColumnDef, Selection, TableRowCtx, TableState, virtual_table_with};
use vect_db::{SearchMode, SearchOptions};

use crate::i18n::{Key, Locale};
use crate::shell::va_digits;
use crate::theme::{danger, muted};
use crate::view::{LoadState, SearchHit, rva_of};
use crate::vtable::{
    cmp_ignore_ascii_case, dim_cell, filter_bar_counted, filter_matches, hex_column, hex_matches,
    normalize_filter, table_config,
};

/// Предел находок окна: не «первые 500», как у CLI/MCP, — таблица
/// виртуальная. Предел только от памяти (однобайтовый hex по гигабайтному
/// дампу); дойти до него — строка «достигнут предел» над таблицей.
pub(crate) const UI_LIMIT: usize = 1_000_000;

/// Колонки таблицы находок.
pub(crate) const COL_ADDR: usize = 0;
pub(crate) const COL_KIND: usize = 1;
pub(crate) const COL_SECTION: usize = 2;
pub(crate) const COL_TEXT: usize = 3;

/// Длиннее — текст ячейки подсказкой целиком (в ячейке он обрезан).
const TOOLTIP_CHARS: usize = 40;

/// Что искали: без образа (ключи — свои у образа). `addr` — функция для
/// `insn`, `scope` — функция «только в текущей функции».
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SearchKey {
    pub mode: SearchMode,
    pub query: String,
    pub addr: Option<u64>,
    pub scope: Option<u64>,
    pub case_sensitive: bool,
    pub whole: bool,
    /// Версия имён образа (RV-H H3, 17): находки несут имена функций
    /// (текст листинга, C) — переименование ищет заново.
    pub names: u64,
}

/// Поиск одного образа: последний ключ, ответ, таблица и её фильтр.
#[derive(Default)]
pub(crate) struct ImageSearch {
    pub key: Option<SearchKey>,
    /// `seq` задания, чей ответ ждём; ответ с другим — устаревший.
    pub seq: u64,
    pub state: Option<LoadState<Vec<SearchHit>>>,
    /// Версия строк для индекса таблицы: растёт с каждым новым ответом.
    pub version: u64,
    pub table: TableState,
    pub filter: String,
    cancel: Option<Arc<AtomicBool>>,
}

impl ImageSearch {
    /// Поднять флаг отмены задания в полёте (если есть).
    fn cancel_in_flight(&mut self) {
        if let Some(flag) = self.cancel.take() {
            flag.store(true, AtomicOrdering::Relaxed);
        }
    }
}

/// Поля окна и поиски образов.
pub(crate) struct SearchState {
    pub mode: SearchMode,
    pub query: String,
    pub in_function: bool,
    pub case_sensitive: bool,
    pub whole: bool,
    /// Последний выданный `seq` (общий счётчик — уникален по всем образам).
    pub seq: u64,
    pub images: HashMap<u64, ImageSearch>,
    /// LST-1: режим показа имён — текст находок по имени (ставит App).
    pub display: vect_db::NameDisplay,
}

impl Default for SearchState {
    fn default() -> Self {
        Self {
            mode: SearchMode::Name,
            query: String::new(),
            in_function: false,
            case_sensitive: false,
            whole: false,
            seq: 0,
            images: HashMap::new(),
            display: vect_db::NameDisplay::default(),
        }
    }
}

/// Что делать с запросом окна для образа.
#[derive(Debug, Clone)]
pub(crate) enum Plan {
    /// Тот же ключ, что у последнего поиска, — ничего.
    Keep,
    /// Пустая строка: результаты образа убраны.
    Cleared,
    /// Искать нечего без функции (insn / «только в функции»): отказ в окне.
    NoFunction,
    /// Слать задание.
    Send { seq: u64, key: SearchKey, options: SearchOptions },
}

impl SearchState {
    /// Ключ запроса окна при текущей функции `current` (её вход).
    /// `Err(())` — нужна функция, а её нет.
    fn key(&self, current: Option<u64>, names: u64) -> Result<Option<SearchKey>, ()> {
        let query = self.query.trim();
        if query.is_empty() {
            return Ok(None);
        }
        let needs_fn = self.mode == SearchMode::Insn || self.in_function;
        if needs_fn && current.is_none() {
            return Err(());
        }
        let textual = self.mode.is_textual();
        Ok(Some(SearchKey {
            mode: self.mode,
            query: query.to_owned(),
            addr: (self.mode == SearchMode::Insn).then_some(current).flatten(),
            scope: if self.in_function { current } else { None },
            case_sensitive: textual && self.case_sensitive,
            whole: textual && self.whole,
            names,
        }))
    }

    /// Запрос окна для образа `image_id`: решить, слать ли задание, и если
    /// да — отменить прежнее задание образа, выдать новый `seq`, показать
    /// «считается». `force` — слать и при том же ключе (кнопка «Искать»,
    /// Enter: пользователь просит повторить).
    pub(crate) fn plan(
        &mut self,
        image_id: u64,
        current: Option<u64>,
        names: u64,
        force: bool,
    ) -> Plan {
        let key = self.key(current, names);
        let entry = self.images.entry(image_id).or_default();
        let key = match key {
            Ok(Some(key)) => key,
            Ok(None) => {
                entry.cancel_in_flight();
                entry.key = None;
                entry.state = None;
                return Plan::Cleared;
            }
            Err(()) => {
                entry.cancel_in_flight();
                entry.key = None;
                entry.state = None;
                return Plan::NoFunction;
            }
        };
        if !force && entry.key.as_ref() == Some(&key) {
            return Plan::Keep;
        }
        entry.cancel_in_flight();
        let cancel = Arc::new(AtomicBool::new(false));
        entry.cancel = Some(Arc::clone(&cancel));
        self.seq = self.seq.wrapping_add(1);
        entry.seq = self.seq;
        entry.key = Some(key.clone());
        entry.state = Some(LoadState::Loading);
        let options = SearchOptions {
            from: 0,
            case_sensitive: key.case_sensitive,
            whole: key.whole,
            scope: key.scope,
            limit: Some(UI_LIMIT),
            cancel: Some(cancel),
        };
        Plan::Send { seq: self.seq, key, options }
    }

    /// Ответ воркера. `false` — устаревший (другой `seq`), не принят.
    pub(crate) fn finish(
        &mut self,
        image_id: u64,
        seq: u64,
        result: Result<Vec<SearchHit>, String>,
    ) -> bool {
        let Some(entry) = self.images.get_mut(&image_id) else {
            return false;
        };
        if entry.seq != seq || entry.state.is_none() {
            return false;
        }
        entry.cancel = None;
        entry.state = Some(match result {
            Ok(hits) => LoadState::Ready(hits),
            Err(err) => LoadState::Failed(err),
        });
        entry.version = entry.version.wrapping_add(1);
        entry.table.clear_selection();
        true
    }

    /// Имена, overlay или образы сменились: задания в полёте отменены, их
    /// ответы устарели, а тот же запрос уйдёт заново (ключи сброшены).
    /// Показанные находки остаются до нового ответа.
    pub(crate) fn invalidate(&mut self) {
        self.seq = self.seq.wrapping_add(1);
        for entry in self.images.values_mut() {
            entry.cancel_in_flight();
            entry.key = None;
            if matches!(entry.state, Some(LoadState::Loading)) {
                entry.state = None;
            }
        }
    }

    /// Образ закрыт: его поиск забыт (задание отменено).
    pub(crate) fn forget(&mut self, image_id: u64) {
        if let Some(mut entry) = self.images.remove(&image_id) {
            entry.cancel_in_flight();
        }
    }

    /// Находки образа (F3 листинга идёт по ним).
    pub(crate) fn state_of(&self, image_id: u64) -> Option<&LoadState<Vec<SearchHit>>> {
        self.images.get(&image_id).and_then(|e| e.state.as_ref())
    }

    #[cfg(test)]
    pub(crate) fn key_of(&self, image_id: u64) -> Option<&SearchKey> {
        self.images.get(&image_id).and_then(|e| e.key.as_ref())
    }
}

/// Находки базы → строки таблицы: RVA, секция (у дампа — модуль региона;
/// один `Arc` на секцию), полный текст.
pub(crate) fn rows_of(
    hits: Vec<vect_db::SearchHit>,
    base: u64,
    sections: &[vect_image::Section],
) -> Vec<SearchHit> {
    let mut spans: Vec<(u64, u64, Arc<str>)> =
        sections.iter().map(|s| (s.start, s.end, Arc::from(s.name.as_str()))).collect();
    spans.sort_by_key(|&(start, end, _)| (start, end));
    let empty: Arc<str> = Arc::from("");
    hits.into_iter()
        .map(|h| {
            let i = spans.partition_point(|&(start, _, _)| start <= h.addr);
            let section = i
                .checked_sub(1)
                .map(|i| &spans[i])
                .filter(|(_, end, _)| h.addr < *end)
                .map_or_else(|| Arc::clone(&empty), |(_, _, name)| Arc::clone(name));
            SearchHit {
                addr: h.addr,
                rva: rva_of(h.addr, base),
                kind: h.kind,
                section,
                text: h.text,
                func_rva: h.func.map(|a| rva_of(a, base)),
            }
        })
        .collect()
}

/// Контекст строк таблицы: разрядность образа для колонки адреса.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HitsCtx {
    pub bits: u32,
    /// LST-1: режим показа имён (находки по имени) и язык подсказки.
    pub mode: vect_db::NameDisplay,
    pub loc: Locale,
}

impl SearchHit {
    /// Находка по имени (функция, метка, экспорт, импорт).
    fn is_name(&self) -> bool {
        use vect_db::HitKind as K;
        matches!(self.kind, K::Function | K::Label | K::Export | K::Import)
    }

    /// Сырое имя находки по имени: у импорта — за `dll!`.
    fn name_part(&self) -> &str {
        match self.kind {
            vect_db::HitKind::Import => self.text.split_once('!').map_or(&self.text, |(_, n)| n),
            _ => &self.text,
        }
    }

    /// Текст в режиме имён (LST-1): имя — формой режима, прочее как есть.
    fn shown(&self, mode: vect_db::NameDisplay) -> std::borrow::Cow<'_, str> {
        if !self.is_name() {
            return std::borrow::Cow::Borrowed(&self.text);
        }
        let name = vect_db::shown_name(self.name_part(), mode);
        match self.text.split_once('!').filter(|_| self.kind == vect_db::HitKind::Import) {
            Some((dll, _)) => std::borrow::Cow::Owned(format!("{dll}!{name}")),
            None => name,
        }
    }
}

pub(crate) fn columns(loc: Locale, bits: u32) -> [ColumnDef; 4] {
    [
        hex_column(loc.t(Key::ColAddr), va_digits(bits)),
        ColumnDef::new(loc.t(Key::ColKind)).min(64.0),
        ColumnDef::new(loc.t(Key::ColSection)).min(72.0),
        ColumnDef::new(loc.t(Key::ColText)).stretch(1.0).min(160.0).hideable(false),
    ]
}

impl TableRowCtx<HitsCtx> for SearchHit {
    fn cell(&self, cx: &HitsCtx, col: usize, out: &mut String) {
        out.clear();
        match col {
            COL_ADDR => {
                let _ = write!(out, "{:0w$X}", self.addr, w = va_digits(cx.bits));
            }
            COL_KIND => out.push_str(self.kind.as_str()),
            COL_SECTION => out.push_str(&self.section),
            COL_TEXT => out.push_str(&self.shown(cx.mode)),
            _ => {}
        }
    }

    fn cell_style(&self, _cx: &HitsCtx, col: usize) -> Option<CellStyle> {
        if col == COL_TEXT { None } else { dim_cell() }
    }

    /// Ничьи — по адресу.
    fn compare(&self, cx: &HitsCtx, other: &Self, col: usize) -> Ordering {
        let by_addr = self.addr.cmp(&other.addr);
        match col {
            COL_KIND => self.kind.as_str().cmp(other.kind.as_str()).then(by_addr),
            COL_SECTION => cmp_ignore_ascii_case(&self.section, &other.section).then(by_addr),
            COL_TEXT => {
                cmp_ignore_ascii_case(&self.shown(cx.mode), &other.shown(cx.mode)).then(by_addr)
            }
            _ => by_addr,
        }
    }

    /// Фильтр по тексту, виду, секции или hex-адресу.
    fn matches(&self, _cx: &HitsCtx, needle: &str) -> bool {
        filter_matches(&self.text, needle)
            || (self.is_name()
                && vect_db::any_form(self.name_part(), |n| filter_matches(n, needle)))
            || filter_matches(self.kind.as_str(), needle)
            || filter_matches(&self.section, needle)
            || hex_matches(self.addr, needle)
    }

    fn key(&self, _cx: &HitsCtx) -> Option<u64> {
        Some(self.addr)
    }

    /// Длинный текст ячейка обрезает — подсказкой он целиком; у имени — и
    /// прочие его формы (LST-1).
    fn hover_text(&self, cx: &HitsCtx, col: usize) -> Option<String> {
        if col != COL_TEXT {
            return None;
        }
        let shown = self.shown(cx.mode);
        let long = (shown.chars().count() > TOOLTIP_CHARS).then(|| shown.into_owned());
        let forms = if self.is_name() { vect_db::name_forms(self.name_part()) } else { None };
        let tip = crate::vtable::name_tip(self.name_part(), forms.as_deref(), cx.mode, cx.loc);
        match (long, tip) {
            (Some(l), Some(t)) => Some(format!("{l}\n{t}")),
            (l, t) => l.or(t),
        }
    }
}

/// Подпись режима в списке.
pub(crate) fn mode_label(loc: Locale, mode: SearchMode) -> &'static str {
    loc.t(match mode {
        SearchMode::Name => Key::SearchModeName,
        SearchMode::String => Key::SearchModeString,
        SearchMode::Insn => Key::SearchModeInsn,
        SearchMode::Hex => Key::SearchModeHex,
        SearchMode::Pattern => Key::SearchModePattern,
        SearchMode::Comment => Key::SearchModeComment,
    })
}

/// Что окно просит за кадр: запустить поиск, перейти к находке.
#[derive(Debug, Default)]
pub(crate) struct BodyOut {
    /// «Искать» или Enter в поле — повторить даже тот же запрос.
    pub run: bool,
    /// Флаги сменились — искать, если ключ другой.
    pub changed: bool,
    pub goto: Option<SearchHit>,
}

/// Тело окна: поля, флаги, строка состояния и таблица находок образа
/// `image` (разрядности `bits`).
pub(crate) fn body(
    ui: &mut Ui,
    loc: Locale,
    state: &mut SearchState,
    image: Option<u64>,
    bits: u32,
) -> BodyOut {
    let mut out = BodyOut::default();
    ui.horizontal(|ui| {
        let before = state.mode;
        egui::ComboBox::from_id_salt("search_modal_mode")
            .selected_text(mode_label(loc, state.mode))
            .width(110.0)
            .show_ui(ui, |ui| {
                for mode in SearchMode::ALL {
                    ui.selectable_value(&mut state.mode, mode, mode_label(loc, mode));
                }
            });
        out.changed |= state.mode != before;
        let resp = ui.add(
            egui::TextEdit::singleline(&mut state.query)
                .desired_width((ui.available_width() - 90.0).max(160.0))
                .hint_text(loc.t(Key::SearchHint)),
        );
        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            out.run = true;
        }
        if ui.button(loc.t(Key::SearchRun)).clicked() {
            out.run = true;
        }
    });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        out.changed |= ui.checkbox(&mut state.in_function, loc.t(Key::SearchInRange)).changed();
        let textual = state.mode.is_textual();
        ui.add_enabled_ui(textual, |ui| {
            out.changed |=
                ui.checkbox(&mut state.case_sensitive, loc.t(Key::SearchMatchCase)).changed();
            out.changed |= ui.checkbox(&mut state.whole, loc.t(Key::SearchWhole)).changed();
        });
    });
    ui.add_space(4.0);
    let Some(image_id) = image else {
        ui.label(RichText::new(loc.t(Key::SearchEmpty)).color(muted()));
        return out;
    };
    let entry = state.images.entry(image_id).or_default();
    let hits = match &entry.state {
        None => {
            ui.label(RichText::new(loc.t(Key::SearchEmpty)).color(muted()));
            return out;
        }
        Some(LoadState::Loading) => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(muted()));
            return out;
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(danger()));
            return out;
        }
        Some(LoadState::Ready(hits)) => hits,
    };
    if hits.is_empty() {
        ui.label(RichText::new(loc.t(Key::SearchEmpty)).color(muted()));
        return out;
    }
    let cx = HitsCtx { bits, mode: state.display, loc };
    let cols = columns(loc, bits);
    // Поле фильтра с общим счётом «N из M» внутри (UI-4) — по фильтру
    // **этого** кадра (`filtered_len_with` строит тот же индекс, что
    // возьмёт таблица).
    entry.table.set_filter(&normalize_filter(&entry.filter));
    let shown = entry.table.filtered_len_with(hits, &cx, entry.version, &cols);
    // У поиска число находок — ответ сам по себе: счёт виден всегда, не
    // только под фильтром (у прочих таблиц без фильтра он в заголовке).
    // Поле крейта прячет счёт без фильтра (`count_visible`), режима
    // «всегда» у него нет (просьба ADOPT-1 в VECTRE-FEEDBACK) — тогда
    // счёт стоит справа от поля.
    let total = hits.len();
    let hidden = !egui_mods_core::filter_bar::count_visible(&entry.filter, shown, total);
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if hidden {
                ui.label(RichText::new(crate::vtable::shown_of(loc, shown, total)).color(muted()));
            }
            filter_bar_counted(
                ui,
                loc,
                loc.t(Key::TableFilterHint),
                &mut entry.filter,
                shown,
                total,
            );
        });
    });
    if hits.len() >= UI_LIMIT {
        ui.label(RichText::new(loc.t(Key::SearchLimitReached)).color(muted()));
    }
    let mut cfg = table_config();
    cfg.selection = Selection::Multi;
    cfg.copy_to_clipboard = true;
    let theme = crate::theme::table_theme();
    let events = virtual_table_with(
        ui,
        egui::Id::new(("search_hits", image_id)),
        hits.as_slice(),
        &cx,
        entry.version,
        &cols,
        &cfg,
        theme,
        &mut entry.table,
    );
    crate::notice::table_events(ui.ctx(), crate::notice::Surface::Search, &events);
    out.goto = activated(&events).and_then(|i| hits.get(i)).cloned();
    out
}

/// Переход — Enter или двойной клик; одиночный клик только выделяет.
pub(crate) fn activated(events: &egui_vtable::TableEvents) -> Option<usize> {
    events.activated.or(events.double_clicked)
}

#[cfg(test)]
mod tests {
    use vect_db::HitKind;

    use super::*;

    fn hit(addr: u64, kind: HitKind, text: &str) -> SearchHit {
        SearchHit {
            addr,
            rva: addr - 0x1400_0000,
            kind,
            section: ".rdata".into(),
            text: text.into(),
            func_rva: None,
        }
    }

    #[test]
    fn plan_sends_once_per_key_cancels_the_previous_job_and_keeps_results_per_image() {
        let mut s =
            SearchState { query: "hello".into(), mode: SearchMode::String, ..Default::default() };
        let Plan::Send { seq: first, options, .. } = s.plan(1, None, 0, false) else { panic!() };
        let flag = options.cancel.clone().expect("cancel flag");
        assert_eq!(options.limit, Some(UI_LIMIT), "no 500 cap in the window");
        assert!(matches!(s.plan(1, None, 0, false), Plan::Keep), "same key is not re-sent");
        // «Искать» повторяет тот же запрос, отменяя задание в полёте.
        let Plan::Send { seq: second, .. } = s.plan(1, None, 0, true) else { panic!() };
        assert!(second > first);
        assert!(flag.load(AtomicOrdering::Relaxed), "the first job is cancelled");
        assert!(!s.finish(1, first, Ok(vec![hit(0x1400_1000, HitKind::Ascii, "stale")])));
        assert!(s.finish(1, second, Ok(vec![hit(0x1400_2000, HitKind::Ascii, "hello")])));
        // Другой образ — свой ключ и свои находки; первый их не теряет.
        let Plan::Send { seq: third, .. } = s.plan(2, None, 0, false) else { panic!() };
        assert!(s.finish(2, third, Ok(vec![])));
        match s.state_of(1) {
            Some(LoadState::Ready(h)) => assert_eq!(h[0].text, "hello"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(s.plan(1, None, 0, false), Plan::Keep));
        // Пустая строка убирает находки образа.
        s.query = "  ".into();
        assert!(matches!(s.plan(1, None, 0, false), Plan::Cleared));
        assert!(s.state_of(1).is_none());
    }

    #[test]
    fn scope_insn_and_flags_are_part_of_the_key() {
        let mut s =
            SearchState { query: "mov".into(), mode: SearchMode::Insn, ..Default::default() };
        assert!(matches!(s.plan(1, None, 0, false), Plan::NoFunction), "insn needs a function");
        let Plan::Send { key, .. } = s.plan(1, Some(0x1000), 0, false) else { panic!() };
        assert_eq!((key.addr, key.scope), (Some(0x1000), None));
        let Plan::Send { key, .. } = s.plan(1, Some(0x2000), 0, false) else { panic!() };
        assert_eq!(key.addr, Some(0x2000), "another function — another search");
        s.mode = SearchMode::String;
        s.in_function = true;
        let Plan::Send { key, options, .. } = s.plan(1, Some(0x2000), 0, false) else { panic!() };
        assert_eq!((key.addr, key.scope, options.scope), (None, Some(0x2000), Some(0x2000)));
        assert!(matches!(s.plan(1, None, 0, false), Plan::NoFunction));
        s.in_function = false;
        s.case_sensitive = true;
        s.whole = true;
        let Plan::Send { options, .. } = s.plan(1, None, 0, false) else { panic!() };
        assert!(options.case_sensitive && options.whole);
        // Байтовым режимам регистр и «целиком» не применимы — не в ключе.
        s.mode = SearchMode::Hex;
        s.query = "90".into();
        let Plan::Send { options, key, .. } = s.plan(1, None, 0, false) else { panic!() };
        assert!(!options.case_sensitive && !options.whole && !key.whole);
    }

    #[test]
    fn a_names_change_searches_again() {
        // RV-H H3 (17): hits carry function names (listing text, C).
        let mut s = SearchState { query: "call".into(), ..SearchState::default() };
        assert!(matches!(s.plan(1, None, 5, false), Plan::Send { .. }));
        assert!(matches!(s.plan(1, None, 5, false), Plan::Keep));
        assert!(matches!(s.plan(1, None, 6, false), Plan::Send { .. }), "renamed → re-sent");
    }

    #[test]
    fn invalidate_cancels_in_flight_and_resends_the_same_query() {
        let mut s = SearchState { query: "x".into(), ..Default::default() };
        let Plan::Send { seq, options, .. } = s.plan(7, None, 0, false) else { panic!() };
        s.invalidate();
        assert!(options.cancel.unwrap().load(AtomicOrdering::Relaxed));
        assert!(!s.finish(7, seq, Ok(vec![])), "in-flight answer is stale");
        assert!(matches!(s.plan(7, None, 0, false), Plan::Send { .. }));
        s.forget(7);
        assert!(s.state_of(7).is_none() && s.key_of(7).is_none());
    }

    #[test]
    fn rows_carry_section_names_including_executable_and_dump_regions() {
        let sec = |name: &str, start: u64, end: u64, executable: bool| vect_image::Section {
            name: name.into(),
            start,
            end,
            executable,
        };
        // Порядок секций дампа — модули первыми, не по адресу.
        let sections = [sec("app.exe", 0x7000, 0x8000, true), sec("", 0x1000, 0x2000, false)];
        let db_hit = |addr: u64, kind: HitKind, text: &str| vect_db::SearchHit {
            addr,
            preview: text.into(),
            func: None,
            kind,
            text: text.into(),
        };
        let rows = rows_of(
            vec![
                db_hit(0x1010, HitKind::Utf16, "wide"),
                db_hit(0x7010, HitKind::Ascii, "code string"),
                db_hit(0x9000, HitKind::Bytes, "90"),
            ],
            0x1000,
            &sections,
        );
        let names: Vec<&str> = rows.iter().map(|r| &*r.section).collect();
        assert_eq!(names, ["", "app.exe", ""]);
        assert_eq!(rows[1].rva, 0x6010);
        assert_eq!(rows[0].text, "wide", "full text, no kind prefix");
    }

    #[test]
    fn cells_sort_filter_and_tooltip() {
        let cx = HitsCtx { bits: 32, mode: vect_db::NameDisplay::Short, loc: Locale::En };
        let long = "x".repeat(TOOLTIP_CHARS + 1);
        let a = hit(0x1400_2000, HitKind::Utf16, "beta");
        let b = hit(0x1400_1000, HitKind::Ascii, &long);
        let mut s = String::new();
        a.cell(&cx, COL_ADDR, &mut s);
        assert_eq!(s, "14002000");
        a.cell(&cx, COL_KIND, &mut s);
        assert_eq!(s, "utf16");
        a.cell(&cx, COL_SECTION, &mut s);
        assert_eq!(s, ".rdata");
        assert_eq!(a.compare(&cx, &b, COL_ADDR), Ordering::Greater);
        assert_eq!(a.compare(&cx, &b, COL_KIND), Ordering::Greater, "ascii < utf16");
        assert!(a.matches(&cx, "utf") && a.matches(&cx, "2000") && !a.matches(&cx, "zzz"));
        assert_eq!(a.hover_text(&cx, COL_TEXT), None, "short text needs no tooltip");
        assert_eq!(b.hover_text(&cx, COL_TEXT), Some(long));
        assert_eq!(a.key(&cx), Some(0x1400_2000));
    }

    /// Один кадр тела окна 720×460 с данным вводом; тексты кадра.
    fn frame(
        ctx: &egui::Context,
        state: &mut SearchState,
        events: Vec<egui::Event>,
    ) -> (Vec<String>, BodyOut) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(720.0, 460.0),
            )),
            events,
            ..Default::default()
        };
        let mut result = None;
        let out = ctx.run_ui(input, |ui| {
            result = Some(body(ui, Locale::Ru, state, Some(1), 64));
        });
        let texts = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        (texts, result.expect("body ran"))
    }

    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        ctx
    }

    #[test]
    fn the_table_paints_every_column_without_a_cap_and_counts_n_of_m() {
        let ctx = ctx();
        let mut s =
            SearchState { query: "a".into(), mode: SearchMode::String, ..Default::default() };
        let Plan::Send { seq, .. } = s.plan(1, None, 0, false) else { panic!() };
        // Больше прежних 400/500 — все в таблице (виртуально).
        let hits: Vec<SearchHit> = (0..5000u64)
            .map(|i| hit(0x1400_1000 + i * 16, HitKind::Ascii, &format!("str{i}")))
            .collect();
        assert!(s.finish(1, seq, Ok(hits)));
        let (texts, _) = frame(&ctx, &mut s, vec![]);
        for t in ["АДРЕС", "ТИП", "СЕКЦИЯ", "ТЕКСТ", "0000000014001000", "ascii", ".rdata", "str0"]
        {
            assert!(texts.iter().any(|x| x == t), "{t:?} painted: {texts:?}");
        }
        assert!(texts.iter().any(|x| x == "5000 из 5000"), "{texts:?}");
        assert!(!texts.iter().any(|x| x == "str4999"), "virtualized: only visible rows");
        // Фильтр таблицы: «N из M» в том же кадре.
        s.images.get_mut(&1).unwrap().filter = "str4999".into();
        let (texts, _) = frame(&ctx, &mut s, vec![]);
        assert!(texts.iter().any(|x| x == "1 из 5000"), "{texts:?}");
        assert!(texts.iter().any(|x| x == "str4999"), "{texts:?}");
    }

    #[test]
    fn enter_and_double_click_navigate_a_single_click_only_selects() {
        let mut e = egui_vtable::TableEvents::default();
        e.clicked = Some(3);
        assert_eq!(activated(&e), None);
        e.double_clicked = Some(3);
        assert_eq!(activated(&e), Some(3));
        let mut e = egui_vtable::TableEvents::default();
        e.activated = Some(1);
        assert_eq!(activated(&e), Some(1));
    }
}
