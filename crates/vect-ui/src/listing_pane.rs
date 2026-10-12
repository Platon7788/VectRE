//! Листинг на `egui_listing`: конфиг и раскладка клавиш виджета, его
//! отрисовка в панели контента и разбор событий за кадр. Состояние виджета
//! (курсор, прокрутка, история, закладки, открытые панели) — на образ, в
//! [`ImageTables::listing`](crate::vtable::ImageTables), и уходит вместе с
//! вкладкой; тема — [`crate::theme::listing_theme`]; строки — из
//! [`DocSource`] над документом образа.
//!
//! Внешние переходы (Функции, Сегменты, навигатор, поиск, окна) идут через
//! [`App::listing_goto`]: виджет разрешает адрес в строку на следующем
//! кадре и кладёт его в свою историю. Обратно — только в одну сторону:
//! курсор виджета подводит выделение Функций/Сегментов и подсветку
//! Hex/Graph/C, но листинг от этого не прокручивается.

use std::ops::Range;

use egui::{Id, Ui};
use egui_listing::{
    AddrFormat, KeyMap, LinkTarget, ListingConfig, ListingEvents, ListingState, Selection,
    SymbolRename, Xref, listing,
};

use crate::app::App;
use crate::listing_source::{DocSource, Xrefs};
use crate::view::ViewStatus;
use crate::worker::Job;

/// Размер моноширинного шрифта листинга — тот же, что был у старого вида и
/// у чисел в таблицах.
pub(crate) const FONT_SIZE: f32 = 12.0;
/// Сколько чанков просить за кадр под видимый диапазон и сколько — про
/// запас на экран вверх/вниз. Кэш документа держит видимое и запас
/// (касание — [`crate::listing_doc::ListingDoc::touch_lines`]), а не 64
/// последних вставленных (RV-H H4 (7)).
const VISIBLE_REQUESTS: usize = 16;
const PREFETCH_REQUESTS: usize = 4;

/// Конфиг виджета. Живой крейт: поля, которых здесь нет, — из `Default`.
/// `va_bits` — разрядность образа (32 / 64): ширина hex-адреса подгоняется
/// под неё, чтобы у 32-битных PE не тянуть 16 hex-цифр вместо 8.
#[must_use]
pub(crate) fn config(va_bits: u8) -> ListingConfig {
    ListingConfig {
        row_h: 0.0,
        font_size: FONT_SIZE,
        // `.text:0000000140001000` — как в IDA; ширина под разрядность
        // образа (крейт: `AddrFormat::seg_offset_bits`, feedback 22.09.2026).
        addr_format: AddrFormat::seg_offset_bits(va_bits),
        bytes_max: 8,
        mnemonic_width: 8,
        comment_column: 40,
        selection: Selection::Multi,
        keyboard_nav: true,
        editable: true,
        copy_to_clipboard: true,
        auto_scroll_on_append: false,
        block_striping: true,
        sticky_header: true,
        font_zoom: true,
        follow_on_double_click: true,
        history_cap: 100,
        show_gutter_marks: true,
        hover: true,
        auto_focus: true,
        context_menu: true,
        horizontal_scroll: true,
        // Widget-wrap выключен: длинные `LineKind::Comment` (signature,
        // preserved/frame, баннер PE0064, диагностика) режет
        // `line_build::header_meta_wrapped` на этапе сборки Doc-а, каждый
        // кусок — своя строка с общим адресом и сегментом. Дефолт-wrap
        // кладёт продолжение под первый ведущий `;` без адреса и без
        // выравнивания под колонку значения, из-за чего ломается фокус на
        // строке (feedback 22.09.2026).
        wrap_comments: false,
        ..ListingConfig::default()
    }
}

/// Раскладка клавиш — умолчание крейта, IDA-совместимое: `G`/`Ctrl+G`,
/// `N`, `;`, `X`, `Esc`, `Ctrl+C`… Кроме слотов закладок: Ctrl+1…9 —
/// вкладки образцов (UIA-3), поэтому переход к слоту — Alt+цифра, запись
/// слота — Ctrl+Alt+цифра (полоса вкладок с Alt клавиш не берёт).
#[must_use]
pub(crate) fn keymap() -> KeyMap {
    KeyMap {
        bookmark_slot_goto: egui::Modifiers::ALT,
        bookmark_slot_set: egui::Modifiers::COMMAND | egui::Modifiers::ALT,
        ..KeyMap::default()
    }
}

/// Id виджета — на образ: у каждой вкладки свой фокус и своя память egui.
#[must_use]
pub(crate) fn listing_id(image_id: u64) -> Id {
    Id::new(("listing", image_id))
}

/// Что панель отдала наверх за кадр: события виджета и видимый диапазон
/// строк (под него просятся чанки).
///
/// `make_function_here_addr` — B9b: пользователь нажал P на строке
/// с этим адресом (виджет `Key::P` не занимает, поэтому мы слушаем сами
/// в [`show`]). `None`, если P не нажат или у виджета нет фокуса.
#[derive(Debug, Default)]
pub(crate) struct PaneOutput {
    pub events: ListingEvents,
    pub visible: Range<usize>,
    pub make_function_here_addr: Option<u64>,
}

/// Нарисовать листинг образа в панели и собрать его события.
///
/// B9b (2026-09-23): также ловит нажатие `P` (IDA-совместимо: «Make
/// function here») — виджет `Key::P` не занимает, слушаем сами через
/// `ctx.input`. Возвращаем через `PaneOutput::make_function_here_addr`
/// адрес курсора, если P был нажат; App его обрабатывает в
/// `on_listing_frame`.
pub(crate) fn show(
    ui: &mut Ui,
    image_id: u64,
    va_bits: u8,
    src: &DocSource<'_>,
    state: &mut ListingState,
) -> PaneOutput {
    let _prof = prof_core::profile_scope!("ui::listing", category = "ui");
    crate::listing_source::sync_xrefs(state, src);
    let events = listing(
        ui,
        listing_id(image_id),
        src,
        &config(va_bits),
        crate::theme::listing_theme(),
        &keymap(),
        state,
    );
    // B9b: P — «Make function here». Слушаем ТОЛЬКО когда фокус
    // ввода — на нашем виджете листинга (иначе P «в поле поиска» /
    // «в комментарии» вызывал бы make-function по последнему адресу
    // курсора). `has_focus(listing_id)` — простой и надёжный чек;
    // виджет ставит focus на любой клик по строке.
    let has_focus = ui.ctx().memory(|m| m.has_focus(listing_id(image_id)));
    let make_function_here_addr = if has_focus {
        let pressed_p = ui.ctx().input(|i| i.key_pressed(egui::Key::P) && i.modifiers.is_none());
        pressed_p.then(|| state.cursor_address()).flatten()
    } else {
        None
    };
    PaneOutput { events, visible: state.visible_range(), make_function_here_addr }
}

/// Адрес, на который указывает ссылка, — для статуса о неудачном переходе.
pub(crate) fn link_addr(target: LinkTarget) -> u64 {
    match target {
        LinkTarget::Address(a) | LinkTarget::XrefList(a) | LinkTarget::StringLit(a) => a,
        LinkTarget::Symbol(s) => s.0,
    }
}

impl App {
    /// События листинга за кадр → приложение.
    pub(crate) fn on_listing_frame(&mut self, image_id: u64, out: PaneOutput) {
        let mut ev = out.events;
        self.consume_listing_recovery(
            image_id,
            crate::app::listing_recovery::RecoveryPane::Listing,
            &mut ev,
        );
        // UI-3: отказы массовых действий — до разбора событий по полям.
        let bulk = crate::notice::listing_notices(crate::notice::Surface::Listing, &ev);
        // MCP-1: клик, клавиша навигации — переход человека (следование за
        // агентом снято); переход, который вызвал агент, — нет.
        let moved = ev.navigated.is_some() || ev.cursor_moved.is_some();
        let by_agent = moved && self.agent.lane.agent_moved.remove(&image_id);
        if ev.clicked.is_some() || ev.double_clicked.is_some() || (moved && !by_agent) {
            self.human_navigated();
        }
        self.note_visible_lines(image_id, out.visible.clone());
        // Клик по строке с `mod!name` — прыжок по импорту (как у старого
        // вида): вкладка сменилась, синхронить курсор в ней нечего.
        let import_jump = ev
            .clicked
            .and_then(|_| self.listing_cursor(image_id))
            .is_some_and(|addr| self.view.click_import_in_listing(addr));
        if !import_jump {
            self.sync_listing_cursor(image_id, ev.clicked.is_some() || ev.navigated.is_some());
        }
        if let Some(r) = ev.symbol_renamed {
            self.rename_from_listing(image_id, r);
        }
        if let Some(c) = ev.comment_edited
            && let Some(addr) = c.address
        {
            // Тот же путь, что у агента (MG-4): вид, чанк, проект.
            let _ = self.apply_comment(image_id, addr, &c.text, false, vect_project::origin::HUMAN);
        }
        if let Some(t) = ev.follow_failed {
            self.view.set_status(Some(ViewStatus::FollowFailed(link_addr(t))));
        }
        if ev.find_requested {
            self.search_open = true;
        }
        // UI-3: F3 — следующая находка поиска; отказы массовых действий.
        if ev.find_next_requested {
            self.find_next(image_id);
        }
        for n in &bulk {
            self.notify(n);
        }
        if let Some(addr) = ev.xrefs_shown {
            self.request_xrefs(image_id, addr);
        }
        // B9b: P — «Make function here». Обрабатываем после остальных
        // событий кадра, чтобы rename/comment под тем же курсором ушли
        // раньше (у них тоже свои коммит-хоткеи, но защита от гонок
        // дёшева).
        if let Some(addr) = out.make_function_here_addr {
            self.make_function_here(image_id, addr);
        }
        self.request_visible_chunks(image_id, out.visible);
    }

    /// Адрес курсора листинга образа.
    pub(crate) fn listing_cursor(&self, image_id: u64) -> Option<u64> {
        self.tables.get(&image_id)?.listing.cursor_address()
    }

    /// Курсор виджета → подсветка Hex/Graph/C (`select_listing`) и функция,
    /// содержащая адрес (Функции/Сегменты подводятся механизмом
    /// `synced_rva`/`synced_pos`). Только при смене адреса; в историю
    /// функций — клики и переходы, не шаг курсора клавиатурой.
    fn sync_listing_cursor(&mut self, image_id: u64, record: bool) {
        let cursor = self.listing_cursor(image_id);
        let tables = self.tables.entry(image_id).or_default();
        if tables.synced_cursor == cursor {
            return;
        }
        tables.synced_cursor = cursor;
        let Some(addr) = cursor else {
            return;
        };
        if self.view.current_tab() != Some(image_id) {
            return;
        }
        if let Some(rva) = self.view.function_row_for_addr(addr).map(|r| r.rva)
            && self.view.current_rva() != Some(rva)
        {
            let _ = self.view.select_function_ex(rva, record);
        }
        self.view.select_listing(addr);
    }

    /// `N` в листинге: символ — начало функции → тот же путь, что у диалога
    /// F2 (строка, overlay, снимок, чанки, `.vectre`). FIX-RN: иначе — тост
    /// с причиной и путём: список ещё строится; метка внутри функции —
    /// какой; не функция — «Сделать функцией» (P), затем N.
    pub(crate) fn rename_from_listing(&mut self, image_id: u64, r: SymbolRename) {
        let name = r.new.trim().to_string();
        if name.is_empty() || name == r.old.as_str() {
            return;
        }
        let addr = r.symbol.0;
        if let Some(rva) = self.view.row_at_addr(image_id, addr).map(|f| f.rva) {
            self.apply_rename(image_id, rva, name);
            return;
        }
        self.refuse_listing_rename(image_id, addr);
    }

    /// Пересчитать чанк заново (комментарий изменился): старые строки
    /// остаются на экране, пока не придёт замена.
    pub(crate) fn refresh_chunk(&mut self, image_id: u64, key: u64) {
        self.doc_requested.remove(&(image_id, key));
        self.chunk_failures.remove(&(image_id, key));
        self.request_chunks(image_id, &[key]);
    }

    /// Чанки под видимый диапазон виджета (плюс сосед с каждой стороны) —
    /// первыми, затем запас на экран вверх и вниз; в полёте — ограниченно.
    pub(crate) fn request_visible_chunks(&mut self, image_id: u64, visible: Range<usize>) {
        let Some(doc) = self.docs.get_mut(&image_id) else {
            return;
        };
        let len = visible.len();
        let around_lines = visible.start.saturating_sub(len)..visible.end.saturating_add(len);
        // Видимое и запас — свежие в кэше: их не вытеснит то, что придёт.
        doc.touch_lines(around_lines.clone());
        let mut keys = doc.chunks_for_lines(visible.clone());
        keys.truncate(VISIBLE_REQUESTS);
        let around = doc.chunks_for_lines(around_lines);
        let extra: Vec<u64> =
            around.into_iter().filter(|k| !keys.contains(k)).take(PREFETCH_REQUESTS).collect();
        keys.extend(extra);
        if !keys.is_empty() {
            self.request_chunks(image_id, &keys);
        }
    }

    /// `X` в листинге: перекрёстные ссылки адреса — у воркера, один раз на
    /// адрес; ответ ложится в кэш образа и в открытую панель.
    pub(crate) fn request_xrefs(&mut self, image_id: u64, addr: u64) {
        if self.queue_xrefs(image_id, addr) {
            self.view.set_status(Some(ViewStatus::XrefsWaitDiscovery));
        }
    }

    /// Задание перекрёстков без статуса; `true` — ждёт конца discovery.
    /// Статус ставит вызывающий: явное `X` — каждый раз, обновление
    /// открытых панелей на кадр — только при переходе в ожидание.
    pub(crate) fn queue_xrefs(&mut self, image_id: u64, addr: u64) -> bool {
        if self.xrefs.get(&image_id).is_some_and(|m| m.contains_key(&addr)) {
            return false;
        }
        // UI-C-13 (аудит 2026-09-23): перекрёстки строятся по списку
        // функций; пока discovery идёт, `functions_of` на воркере ждал бы
        // её минуты, занимая поток пула. Панель покажет то, что виджет
        // собрал сам по токенам, а статус — почему нет входящих.
        if !self.view.functions_final(image_id) {
            return true;
        }
        if self.xrefs_requested.contains_key(&(image_id, addr)) {
            return false;
        }
        let request_id = self.next_xrefs_request.checked_add(1).expect("xref request ID exhausted");
        self.next_xrefs_request = request_id;
        self.xrefs_requested.insert((image_id, addr), request_id);
        let names = self.names_arc(image_id);
        let names_version = self.view.names_version(image_id);
        let display = self.view.name_display();
        self.send_job(Job::Xrefs { image_id, addr, names, display, names_version, request_id });
        false
    }

    /// Ответ воркера на [`Job::Xrefs`]: в кэш образа; панель `X`, открытая
    /// на этом адресе, получает managed-ответ из Source перед рисованием.
    /// Пустые секции подтверждены. У legacy-панелей сохраняется совместимый
    /// fallback «из строки», пока потребитель не переведён на managed API.
    ///
    /// RV-H H3 (17): ответ, посчитанный с прежними именами (переименование
    /// случилось, пока задание шло), в кэш не ложится — иначе панель
    /// показывала бы старые имена до закрытия вкладки; открытая на этом
    /// адресе панель просит заново.
    pub(crate) fn on_xrefs(
        &mut self,
        image_id: u64,
        addr: u64,
        to: Vec<Xref>,
        from: Vec<Xref>,
        names_version: u64,
        request_id: u64,
    ) {
        if !self.view.images().iter().any(|img| img.image_id == image_id) {
            return;
        }
        // Старый ответ не снимает новое outstanding-задание того же адреса.
        if names_version != self.view.names_version(image_id)
            || self.xrefs_requested.get(&(image_id, addr)) != Some(&request_id)
        {
            return;
        }
        self.xrefs_requested.remove(&(image_id, addr));
        // Панель `X` листинга и панели C (RV-H H7) — у каждой своя.
        if let Some(t) = self.tables.get_mut(&image_id) {
            for state in [&mut t.listing, &mut t.c_pane.state] {
                // Managed-панель получит кэш через Source с актуальной
                // версией и проверкой токена перед следующим рисованием.
                if state.xrefs_status().is_some() {
                    continue;
                }
                if let Some(p) = state.xref_popup.as_mut()
                    && p.addr == addr
                {
                    p.to = to.clone();
                    if !from.is_empty() {
                        p.from = from.clone();
                    }
                }
            }
        }
        self.xrefs.entry(image_id).or_default().insert(addr, Xrefs { to, from });
    }

    /// Внешний переход в листинг текущей вкладки: адрес ложится в намерение
    /// образа, кадр листинга отдаёт его виджету — тот разрешит адрес в строку
    /// и запишет переход в свою историю.
    pub(crate) fn listing_goto(&mut self, addr: u64) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        // MCP-1: внешний переход (Функции, навигатор, поиск, окна) — переход
        // человека; агент двигает вид своим путём (`move_view_for_agent`).
        self.human_navigated();
        self.tables.entry(image_id).or_default().pending_goto = Some(addr);
    }

    /// MCP-1: видимые строки листинга вкладки — адреса первой и последней
    /// (изменения агентов в них — просмотрены).
    fn note_visible_lines(&mut self, image_id: u64, visible: Range<usize>) {
        let Some(doc) = self.docs.get(&image_id) else { return };
        let first = (visible.start..visible.end).find_map(|i| doc.line(i).and_then(|l| l.address));
        let last =
            (visible.start..visible.end).rev().find_map(|i| doc.line(i).and_then(|l| l.address));
        if let (Some(lo), Some(hi)) = (first, last) {
            self.agent.visible.insert(image_id, (lo, hi));
            self.agent.lane.seen(image_id, lo, hi);
        }
    }

    /// Отдать виджету накопленное намерение перехода — вызывается один раз
    /// за кадр, перед отрисовкой листинга.
    pub(crate) fn take_pending_goto(&mut self, image_id: u64) {
        let tables = self.tables.entry(image_id).or_default();
        if let Some(addr) = tables.pending_goto.take() {
            tables.listing.goto_address(addr);
        }
    }

    /// Адрес верхней видимой строки листинга — отметка навигатора.
    pub(crate) fn listing_top_addr(&self, image_id: u64) -> Option<u64> {
        let first = self.tables.get(&image_id)?.listing.visible_range().start;
        self.docs.get(&image_id)?.line(first)?.address
    }

    /// `сегмент:VA` курсора листинга текущей вкладки — для статус-строки;
    /// ширина VA по разрядности образа.
    pub(crate) fn listing_cursor_text(&self) -> Option<String> {
        let image_id = self.view.current_tab()?;
        let addr = self.listing_cursor(image_id)?;
        let va = crate::shell::format_va(addr, self.va_bits());
        let seg =
            self.docs.get(&image_id).and_then(|d| d.section_of(addr)).map(|s| s.name.as_str());
        Some(match seg {
            Some(s) if !s.is_empty() => format!("{s}:{va}"),
            _ => va,
        })
    }

    /// Виджет листинга текущей вкладки держит клавиатурный фокус: его
    /// хоткеи (история `Alt+←/→`, `Esc`) важнее одноимённых у каркаса.
    pub(crate) fn listing_has_focus(&self, ctx: &egui::Context) -> bool {
        self.view.current_tab().is_some_and(|id| ctx.memory(|m| m.has_focus(listing_id(id))))
    }
}

#[cfg(test)]
mod anchor_test;
#[cfg(test)]
mod xref_nav_test;

#[cfg(test)]
mod tests {
    use super::*;
    use egui_listing::SymbolId;

    #[test]
    fn the_config_is_ida_like_and_the_rest_is_the_crates_default() {
        let c = config(64);
        assert_eq!(c.addr_format, AddrFormat::seg_offset_bits(64));
        assert!(
            !c.wrap_comments,
            "wrap выполняет line_build::header_meta_wrapped на сборке — виджет не должен трогать"
        );
        let c32 = config(32);
        assert_eq!(c32.addr_format, AddrFormat::seg_offset_bits(32));
        assert_eq!(c.font_size, 12.0);
        assert_eq!((c.bytes_max, c.mnemonic_width, c.comment_column), (8, 8, 40));
        assert_eq!(c.selection, Selection::Multi);
        assert!(c.editable && c.copy_to_clipboard && c.block_striping && c.sticky_header);
        assert!(c.font_zoom && c.follow_on_double_click && c.show_gutter_marks && c.hover);
        assert!(c.auto_focus && c.context_menu && c.horizontal_scroll && c.keyboard_nav);
        assert!(!c.auto_scroll_on_append);
        assert_eq!(c.history_cap, 100);
        assert_eq!(c.row_h, 0.0, "auto row height: font + 6");
        assert_eq!(c.row_height(12.0), 18.0, "the old ROW_H");
        let km = keymap();
        // Всё — умолчание крейта, кроме слотов закладок: Ctrl+цифра —
        // вкладки образцов (UIA-3).
        let alt = egui::Modifiers::ALT;
        assert_eq!(
            (km.bookmark_slot_goto, km.bookmark_slot_set),
            (alt, egui::Modifiers::COMMAND | alt)
        );
        let slots_default = KeyMap {
            bookmark_slot_goto: KeyMap::default().bookmark_slot_goto,
            bookmark_slot_set: KeyMap::default().bookmark_slot_set,
            ..km.clone()
        };
        assert_eq!(slots_default, KeyMap::default());
        assert_eq!(km.goto_alt.logical_key, egui::Key::G);
        assert_eq!(km.xrefs.logical_key, egui::Key::X);
        assert_eq!(km.rename.logical_key, egui::Key::N);
    }

    #[test]
    fn link_addr_covers_every_target() {
        assert_eq!(link_addr(LinkTarget::Address(1)), 1);
        assert_eq!(link_addr(LinkTarget::XrefList(2)), 2);
        assert_eq!(link_addr(LinkTarget::StringLit(3)), 3);
        assert_eq!(link_addr(LinkTarget::Symbol(SymbolId(4))), 4);
        assert_ne!(listing_id(1), listing_id(2), "one widget id per image");
    }
}
