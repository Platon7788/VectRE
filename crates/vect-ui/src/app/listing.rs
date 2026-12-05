//! Листинг и Функции: секции, переходы, куски листинга, таблица функций.

use std::sync::Arc;
use std::time::Instant;

use egui::Ui;
use egui_vtable::{TableEvents, virtual_table_with};

use super::panes::{loading_line, pane_state_line};
use super::{App, ChunkFailure, chunk_retry_after, sections_key};
use crate::i18n::Key;
use crate::listing_doc::{ChunkArrow, DocSection, ListingDoc};
use crate::theme::{danger, muted};
use crate::view::LoadState;
use crate::vtable::{SegmentCtx, section_has_va};
use crate::worker::Job;

impl App {
    /// Тело блока «Сегменты» (заголовок рисует блок): таблица Имя | Старт до
    /// низа блока или «Нет сегментов». Выделена строка сегмента, в котором
    /// стоит листинг.
    pub(super) fn sections_pane(&mut self, ui: &mut Ui) {
        let loc = self.locale();
        // Ширина VA — по разрядности образа: 8 hex-цифр у x86, 16 у x64.
        let bits = self.va_bits();
        let pos = self.listing_position();
        let Some((image_id, sections)) = self
            .view
            .current_tab()
            .and_then(|id| Some((id, self.sample_sections.get(&id)?)))
            .filter(|(_, s)| !s.is_empty())
        else {
            pane_state_line(ui, loc.t(Key::SectionsEmpty), muted());
            return;
        };

        let tables = self.tables.entry(image_id).or_default();
        if tables.synced_pos != pos {
            let inside = pos.and_then(|p| {
                sections.iter().position(|s| section_has_va(s) && s.start <= p && p < s.end)
            });
            match inside {
                Some(idx) => tables.segments.replace_selection([idx]),
                None => tables.segments.clear_selection(),
            }
            tables.synced_pos = pos;
        }

        let theme = crate::theme::table_theme();
        let cols = crate::vtable::segment_columns(loc, bits);
        // Ни фильтра, ни сортировки — индекс тождественный, версии строк не нужно.
        let events = egui_vtable::virtual_table_with(
            ui,
            egui::Id::unique(("segments", image_id)),
            sections,
            &SegmentCtx { bits, loc },
            0,
            &cols,
            &crate::vtable::table_config(),
            theme,
            &mut tables.segments,
        );
        crate::notice::table_events(ui.ctx(), crate::notice::Surface::Segments, &events);
        self.handle_segment_events(image_id, &events);
    }

    /// Позиция листинга для выделения в Сегментах: подсвеченный адрес, а без
    /// него — старт текущей функции.
    pub(super) fn listing_position(&self) -> Option<u64> {
        self.view
            .highlighted_listing_addrs()
            .first()
            .copied()
            .or_else(|| self.view.current_row().map(|r| r.addr))
    }

    /// Клик или Enter по строке Сегментов — переход в начало сегмента
    /// ([`Self::jump_to_section`]); строка без VA переходить некуда.
    pub(super) fn handle_segment_events(&mut self, image_id: u64, events: &TableEvents) {
        let Some(idx) = events.clicked.or(events.activated) else {
            return;
        };
        let Some((start, end)) = self
            .sample_sections
            .get(&image_id)
            .and_then(|s| s.get(idx))
            .filter(|s| section_has_va(s))
            .map(|s| (s.start, s.end))
        else {
            return;
        };
        self.jump_to_section(start, end);
    }

    /// Клик по секции — переход, не Hex: первая функция, начинающаяся внутри
    /// `[start, end)`, а без функций (`.rdata`, `.pdata`) — начало секции:
    /// документ листинга покрывает все секции, данные там есть; выбор
    /// функции не меняется. (Раньше искалась функция *до* адреса, и для
    /// секции перед первой функцией открывался Hex.)
    pub(super) fn jump_to_section(&mut self, start: u64, end: u64) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let first_inside = match self.view.functions_of(image_id) {
            Some(LoadState::Ready(rows)) => rows
                .iter()
                .filter(|r| r.addr >= start && r.addr < end)
                .min_by_key(|r| r.addr)
                .map(|r| (r.rva, r.addr)),
            _ => None,
        };
        let addr = match first_inside {
            Some((rva, addr)) => {
                let _ = self.view.select_function(rva);
                addr
            }
            None => start,
        };
        self.view.select_listing(addr);
        self.listing_goto(addr);
    }

    /// Jump listing to a VA: nearest function at/before addr, highlight, scroll.
    pub(super) fn jump_to_va(&mut self, addr: u64) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        let best = self.view.row_containing(image_id, addr).map(|r| r.rva);
        if let Some(rva) = best {
            let _ = self.view.select_function(rva);
        }
        self.view.select_listing(addr);
        self.listing_goto(addr);
        // Also surface hex if the VA is outside the current function's code.
        if best.is_none() {
            self.hex_open = true;
        }
    }

    /// Чанк непрерывного листинга от воркера.
    ///
    /// UI-V-3: чанк, запрошенный до сброса документа (rename, reload,
    /// финальный список функций), несёт старые имена — его поколение не
    /// совпадает, и он отбрасывается; запрос того же ключа после сброса
    /// остаётся в `doc_requested` и ответит сам.
    pub(super) fn on_listing_chunk(
        &mut self,
        image_id: u64,
        key: u64,
        generation: u64,
        lines: Vec<egui_listing::Line>,
        arrows: Vec<ChunkArrow>,
    ) {
        let Some(doc) = self.docs.get_mut(&image_id) else {
            self.doc_requested.remove(&(image_id, key));
            return;
        };
        if doc.generation() != generation {
            tracing::debug!(image_id, key, "stale listing chunk dropped");
            return;
        }
        self.doc_requested.remove(&(image_id, key));
        self.chunk_failures.remove(&(image_id, key));
        doc.insert_chunk(key, lines, arrows);
    }

    /// F21: подсказки строк данных пришедшего чанка — после
    /// [`Self::on_listing_chunk`] (устаревший чанк не вставлен — и подсказок
    /// нет).
    pub(super) fn on_chunk_tips(
        &mut self,
        image_id: u64,
        key: u64,
        generation: u64,
        tips: Vec<crate::data_items::ChunkTip>,
    ) {
        if let Some(doc) = self.docs.get_mut(&image_id)
            && doc.generation() == generation
        {
            doc.set_chunk_tips(key, tips);
        }
    }

    /// F21: карта данных модуля построена — диагностики с её строками, и
    /// чанки документа пересобираются (строки данных — с типами из карты).
    /// `None` — задание упало: показанное не трогается.
    pub(super) fn on_data_map_ready(
        &mut self,
        image_id: u64,
        base: u64,
        groups: Option<std::sync::Arc<[vect_db::DiagGroup]>>,
    ) {
        let Some(groups) = groups else { return };
        tracing::debug!(image_id, base, "data map ready");
        self.view.set_diagnostics(image_id, Ok(groups));
        if let Some(doc) = self.docs.get_mut(&image_id) {
            doc.clear_chunks();
        }
        self.doc_requested.retain(|(img, _)| *img != image_id);
    }

    /// RV-H H4 (16): воркер не построил чанк — заглушка с причиной и пауза
    /// до повтора, нарастающая с каждым отказом того же поколения.
    pub(super) fn on_listing_chunk_failed(
        &mut self,
        image_id: u64,
        key: u64,
        generation: u64,
        err: &str,
    ) {
        // До pending/backoff/заглушки: старый отказ того же ключа не
        // завершает запрос, отправленный после сброса документа.
        if self.docs.get(&image_id).is_none_or(|doc| doc.generation() != generation) {
            tracing::debug!(image_id, key, generation, "stale listing chunk failure dropped");
            return;
        }
        tracing::debug!(image_id, key, %err, "listing chunk not computed; will ask again later");
        self.doc_requested.remove(&(image_id, key));
        let text = format!("{}: {err}", self.locale().t(Key::ListingChunkFailed));
        let Some(doc) = self.docs.get_mut(&image_id) else { return };
        doc.mark_failed(key, &text);
        let attempts = match self.chunk_failures.get(&(image_id, key)) {
            Some(f) if f.generation == generation => f.attempts.saturating_add(1),
            _ => 1,
        };
        let retry_at = Instant::now() + chunk_retry_after(attempts);
        self.chunk_failures
            .insert((image_id, key), ChunkFailure { generation, attempts, retry_at });
    }

    /// Документ листинга образа — по секциям из пробы. Пока секций нет,
    /// документа нет (панель показывает «считается»).
    pub(super) fn ensure_doc(&mut self, image_id: u64) {
        if self.docs.contains_key(&image_id) {
            return;
        }
        let Some(list) = self.sample_sections.get(&image_id) else {
            return;
        };
        if list.is_empty() {
            return;
        }
        let sections = list
            .iter()
            // UI-V-6: калибровка средней длины инструкции идёт только по
            // исполняемым секциям — с `false` везде она не работала вовсе.
            .map(|s| DocSection {
                name: s.name.clone(),
                start: s.start,
                end: s.end,
                executable: s.executable,
            })
            .collect();
        // Заглушка несчитанного чанка — на языке интерфейса; виджет сам
        // ставит перед ней `; `.
        let pending = format!("… {}", self.locale().t(Key::StateComputing));
        self.docs.insert(image_id, ListingDoc::new(sections, pending));
    }

    /// Запросить у воркера чанки, которых ещё не просили (с именами и
    /// комментариями образа).
    pub(crate) fn request_chunks(&mut self, image_id: u64, keys: &[u64]) {
        // D3: воркер держит слот сразу после `Msg::Opened` (до конца discovery);
        // ранее ждали финального `Msg::Functions`, и `computing` висел
        // минутами на упакованных образах.
        if !self.analysis_unlocked.contains(&image_id) || !self.view.is_slot_open(image_id) {
            return;
        }
        let generation = self.docs.get(&image_id).map_or(0, ListingDoc::generation);
        // UI-V-12: сначала — что ещё не просили; пока чанки в пути, кадр не
        // собирает ни имён, ни комментариев. RV-H H4 (16): упавший чанк того
        // же поколения ждёт своей паузы.
        let now = Instant::now();
        let mut fresh: Vec<u64> = Vec::new();
        for &k in keys {
            if let Some(f) = self.chunk_failures.get(&(image_id, k))
                && f.generation == generation
                && now < f.retry_at
            {
                let at = self.chunk_retry_wake.map_or(f.retry_at, |w| w.min(f.retry_at));
                self.chunk_retry_wake = Some(at);
                continue;
            }
            if self.doc_requested.insert((image_id, k)) {
                fresh.push(k);
            }
        }
        if fresh.is_empty() {
            return;
        }
        let names = self.names_arc(image_id);
        let comments = self.view.comments_of(image_id);
        for key in fresh {
            self.chunk_jobs += 1;
            self.send_job(Job::ListingChunk {
                image_id,
                key,
                names: Arc::clone(&names),
                display: self.view.name_display(),
                look: self.view.listing_look(),
                comments: Arc::clone(&comments),
                generation,
            });
        }
    }

    /// Листинг едет к текущей функции (клик в «Функциях», перекрёстки,
    /// история ◀ ▶).
    pub(super) fn focus_current_function(&mut self) {
        if let Some(addr) = self.view.current_row().map(|r| r.addr) {
            self.listing_goto(addr);
        }
    }

    /// Разрядность для ширины VA в таблицах (8 или 16 hex-цифр): из вкладки
    /// образа — её заполняет проба, затем загрузка функций; пока она
    /// неизвестна — по самому дальнему адресу сегментов и функций (за
    /// `u32::MAX` → 64, иначе 32), а не «64 по умолчанию»: иначе «Старт»
    /// x86-образа печатал 16 цифр во время загрузки и 8 после неё.
    pub(crate) fn va_bits(&self) -> u32 {
        let known = self.view.current_image().map(|i| i.bits).filter(|b| matches!(b, 32 | 64));
        if let Some(bits) = known {
            return bits;
        }
        // RV-H H4 (31): строки отсортированы по адресу — дальняя последняя;
        // дальний конец секций — один проход на образ и список секций.
        let far_section = self.view.current_tab().map_or(0, |id| {
            let Some(list) = self.sample_sections.get(&id) else { return 0 };
            let key = sections_key(id, list);
            if let Some((k, far)) = self.far_section.get()
                && k == key
            {
                return far;
            }
            #[cfg(test)]
            self.far_section_scans.set(self.far_section_scans.get() + 1);
            let far = list.iter().map(|s| s.end).max().unwrap_or(0);
            self.far_section.set(Some((key, far)));
            far
        });
        let far_function = match self.view.current_functions() {
            Some(LoadState::Ready(rows)) => rows.last().map_or(0, |r| r.addr),
            _ => 0,
        };
        if far_section.max(far_function) > u64::from(u32::MAX) { 64 } else { 32 }
    }

    /// Сколько функций образа имеют снимок Ready (light или full) — счёт
    /// вида, который ведётся по ходу (RV-H H4 (14)).
    pub(super) fn analyzed_count(&self, image_id: u64) -> usize {
        self.view.analyzed_count(image_id)
    }

    /// Тело блока «Функции» (заголовок рисует блок): состояние одной строкой
    /// — или поиск и таблица Имя | Старт до низа блока.
    pub(super) fn functions(&mut self, ui: &mut Ui) {
        let loc = self.locale();
        let filter = crate::vtable::normalize_filter(&self.function_filter);
        let current_rva = self.view.current_rva();
        // Ширина VA — по разрядности образа: 8 hex-цифр у x86, 16 у x64.
        let bits = self.va_bits();
        let mut events = None;
        // Строки идут вместе с id вкладки: карта хранит их на каждый образ, а
        // состояние таблицы — по образу текущей вкладки.
        match self.view.current_functions_with_id() {
            None if !self.sample_analysis_open(self.view.current_tab()) => {
                pane_state_line(ui, loc.t(Key::SampleLockedHint), muted());
            }
            None | Some((_, LoadState::Loading)) => {
                // Воркер шлёт полный путь образа — в одну строку влезает
                // только имя файла. Ход загрузки — у состояния этого образа.
                let detail = self
                    .view
                    .current_tab()
                    .and_then(|id| self.image_analysis.get(&id))
                    .and_then(|s| s.current.as_ref())
                    .map(|c| loading_line(&c.detail).to_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| loc.t(Key::FunctionsLoading).to_owned());
                pane_state_line(ui, detail, muted());
            }
            Some((_, LoadState::Failed(err))) => {
                pane_state_line(ui, err, danger());
            }
            Some((image_id, LoadState::Ready(rows))) => {
                let total = rows.len();
                // LST-1: версия строк — с режимом имён: сортировка и фильтр
                // идут по показанному имени.
                let rows_version = self.view.function_rows_version(image_id);
                let fctx = crate::vtable::FunctionsCtx { mode: self.view.name_display(), loc };
                let tables = self.tables.entry(image_id).or_default();
                // Фильтр — виджету; индекс он пересобирает только по смене
                // ключа (версия строк, фильтр, сортировка). Смена
                // фильтра снимает отметку синхронизации: отфильтрованную
                // функцию `scroll_to_row` не находит, и после снятия фильтра
                // таблица должна снова подъехать к ней.
                if tables.functions.filter() != filter {
                    tables.functions.set_filter(&filter);
                    tables.synced_rva = None;
                }
                // UI-V-17: «N из M» — индекс самого виджета
                // (`TableState::filtered_len`): тот же фильтр, та же сортировка,
                // те же `rows`/версия/колонки, что уйдут в `virtual_table` этого
                // кадра, поэтому второго прохода по строкам нет (и O(1) при
                // неизменном ключе), и нет кадра «пусто» после смены фильтра.
                let cols = crate::vtable::function_columns(loc, bits);
                let shown = tables.functions.filtered_len_with(rows, &fctx, rows_version, &cols);
                // Поиск — над таблицей: таблица забирает всю высоту блока.
                // «N из M» — общий счёт в поле при активном фильтре (UI-4).
                crate::vtable::filter_bar_counted(
                    ui,
                    loc,
                    loc.t(Key::FunctionsFilterHint),
                    &mut self.function_filter,
                    shown,
                    total,
                );
                // Выделение таблицы — за выбранной функцией (листинг,
                // навигатор, поиск): подводится при смене, не каждый кадр.
                if tables.synced_rva != current_rva {
                    if let Some(idx) =
                        current_rva.and_then(|rva| rows.iter().position(|r| r.rva == rva))
                    {
                        tables.functions.replace_selection([idx]);
                        tables.functions.scroll_to_row(idx);
                    }
                    tables.synced_rva = current_rva;
                }
                if shown == 0 {
                    pane_state_line(ui, loc.t(Key::StateEmpty), muted());
                } else {
                    // Имя | Старт (ни сегмента, ни длины — решения владельца,
                    // A8 и A11). Ключ индекса — версия списка: снимки её не
                    // трогают, и автоанализ таблицу не пересортировывает.
                    let theme = crate::theme::table_theme();
                    events = Some((
                        image_id,
                        virtual_table_with(
                            ui,
                            egui::Id::unique(("functions", image_id)),
                            rows,
                            &fctx,
                            rows_version,
                            &cols,
                            &crate::vtable::table_config(),
                            theme,
                            &mut tables.functions,
                        ),
                    ));
                }
            }
        }
        if let Some((image_id, events)) = events {
            crate::notice::table_events(ui.ctx(), crate::notice::Surface::Functions, &events);
            self.handle_function_events(image_id, &events);
            self.show_function_menu(ui, image_id);
        }
    }

    /// LST-1: меню имени строки Функций — копировать показанное, искажённое
    /// и полный демангл.
    fn show_function_menu(&mut self, ui: &Ui, image_id: u64) {
        let Some(mut menu) = self.tables.get(&image_id).and_then(|t| t.functions_menu) else {
            return;
        };
        let mode = self.view.name_display();
        let row = match self.view.functions_of(image_id) {
            Some(LoadState::Ready(rows)) => {
                rows.binary_search_by_key(&menu.addr, |r| r.addr).ok().map(|i| &rows[i])
            }
            _ => None,
        };
        let mut execute = false;
        let can_execute = self.can_open_emulation(image_id, menu.addr);
        let open = row.is_some_and(|r| {
            let items =
                crate::name_menu::copy_items(&r.name, r.forms.as_deref(), mode, self.locale());
            let target = crate::export::Target { image_id, table: crate::export::Table::Functions };
            let (open, run) = crate::name_menu::show(
                ui,
                &mut menu,
                &items,
                Some((self.locale(), target)),
                can_execute.then(|| self.locale().t(Key::EmulateMenu)),
            );
            execute = run;
            open
        });
        if let Some(t) = self.tables.get_mut(&image_id) {
            t.functions_menu = open.then_some(menu);
        }
        if execute {
            self.open_emulation(image_id, menu.addr);
        }
    }

    /// `(rva, addr)` строки `idx` (исходный порядок) списка функций образа.
    fn function_at(&self, image_id: u64, idx: usize) -> Option<(u64, u64)> {
        match self.view.functions_of(image_id)? {
            LoadState::Ready(rows) => rows.get(idx).map(|r| (r.rva, r.addr)),
            _ => None,
        }
    }

    /// Клик, Enter или двойной клик по строке Функций: функция выбирается,
    /// позиция листинга встаёт на её старт (как в [`Self::jump_to_section`] —
    /// иначе после клика по сегменту данных и повторного клика по той же
    /// функции Сегменты показывали бы старый сегмент); двойной клик —
    /// переименование, остальное — переход листинга. Виджет строку уже
    /// выделил: отмечаем выбор подведённым, чтобы кадр не прокручивал
    /// таблицу к ней.
    pub(super) fn handle_function_events(&mut self, image_id: u64, events: &TableEvents) {
        if let Some((i, pos)) = events.context
            && let Some((_, addr)) = self.function_at(image_id, i)
            && let Some(tables) = self.tables.get_mut(&image_id)
        {
            tables.functions_menu = Some(crate::name_menu::NameMenu::at(addr, pos));
        }
        let row = events.double_clicked.or(events.clicked).or(events.activated);
        let Some((rva, addr)) = row.and_then(|i| self.function_at(image_id, i)) else {
            return;
        };
        self.view.select_function(rva);
        self.view.select_listing(addr);
        if let Some(tables) = self.tables.get_mut(&image_id) {
            tables.synced_rva = Some(rva);
        }
        if events.double_clicked.is_some() {
            self.begin_rename();
        } else {
            self.focus_current_function();
        }
    }
}
