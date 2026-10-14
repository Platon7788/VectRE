//! UI-5: окно «Кучи» вкладки минидампа — открытие, задания обхода,
//! переписи и объекта блока, действия окна, «где этот адрес» о кучах.

use std::sync::Arc;
use std::time::Instant;

use egui::Ui;
use rdex::facts::{BlockState, HeapPlace};

use super::App;
use crate::heaps_window::{CensusData, HeapObject, HeapsAction, HeapsData, HeapsReply};
use crate::i18n::Key;
use crate::notice::{Notice, NoticeAction, Surface};
use crate::shell::format_va;
use crate::worker::Job;

impl App {
    /// Вкладка — минидамп (у неё есть контекст дампа).
    pub(crate) fn is_dump_tab(&self, image_id: u64) -> bool {
        self.dump_meta.contains_key(&image_id)
    }

    /// Окно куч вкладки открыто.
    pub(crate) fn heaps_window_open(&self, image_id: u64) -> bool {
        self.tables.get(&image_id).is_some_and(|t| t.heaps.open)
    }

    /// Чип «Кучи» / Ctrl+Shift+H: открыть окно куч текущей вкладки-дампа
    /// (открытое — поднять). Обход просит первый кадр окна. `false` —
    /// вкладки нет или она не дамп.
    pub(crate) fn open_heaps_window(&mut self) -> bool {
        let Some(image_id) = self.view.current_tab().filter(|&id| self.is_dump_tab(id)) else {
            return false;
        };
        let win = &mut self.tables.entry(image_id).or_default().heaps;
        win.raise = win.open;
        win.open = true;
        true
    }

    fn tab_name(&self, image_id: u64) -> String {
        self.view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .map_or_else(String::new, |i| i.name.clone())
    }

    /// Начать обход куч образа (окно или «где этот адрес»), если он не идёт
    /// и не кончился.
    fn start_heaps_walk(&mut self, image_id: u64, again: bool) {
        let name = self.tab_name(image_id);
        let win = &mut self.tables.entry(image_id).or_default().heaps;
        match &win.data {
            HeapsData::Walking { .. } => return,
            HeapsData::Done(_) if !again => return,
            _ => {}
        }
        let stop = vect_db::QueryStop::named(format!("heap walk in {name}"));
        win.data = HeapsData::Walking { since: Instant::now(), stop: stop.clone() };
        self.send_job(Job::Heaps { image_id, stop });
    }

    pub(super) fn on_heaps(&mut self, image_id: u64, walk: HeapsReply) {
        // Ответ закрытой вкладки отброшен раньше (эпоха, `is_stale_reply`).
        let t = self.tables.entry(image_id).or_default();
        if let HeapsReply::Failed(err) = &walk {
            tracing::warn!(image_id, %err, "heap walk failed");
        }
        t.heaps.data = HeapsData::Done(walk);
    }

    pub(super) fn on_heap_census(
        &mut self,
        image_id: u64,
        census: Result<(Arc<rdex::facts::Census>, std::time::Duration), String>,
    ) {
        let Some(t) = self.tables.get_mut(&image_id) else { return };
        t.heaps.census = match census {
            Ok((c, took)) => CensusData::Ready(c, took),
            Err(err) if err.is_empty() => CensusData::Cancelled,
            Err(err) => CensusData::Failed(err),
        };
        // Ответы о объектах по слову vptr устарели: перепись главнее.
        t.heaps.objects.clear();
        t.heaps.pending_objects.clear();
    }

    pub(super) fn on_heap_object(&mut self, image_id: u64, addr: u64, object: HeapObject) {
        let Some(t) = self.tables.get_mut(&image_id) else { return };
        if t.heaps.pending_objects.remove(&addr) {
            t.heaps.objects.insert(addr, object);
        }
    }

    /// Окно куч **текущей** вкладки и его действия.
    pub(super) fn show_heaps(&mut self, ui: &mut Ui) {
        let Some(image_id) = self.view.current_tab() else { return };
        if !self.heaps_window_open(image_id) || !self.is_dump_tab(image_id) {
            return;
        }
        let loc = self.locale();
        let title = loc.t(Key::HeapsWindowTitle).replace("{name}", &self.tab_name(image_id));
        let fr =
            crate::heaps_window::HeapsFrame { image_id, title: &title, loc, bits: self.va_bits() };
        let ctx = ui.ctx().clone();
        let win = &mut self.tables.entry(image_id).or_default().heaps;
        let actions = crate::heaps_window::show(&ctx, &fr, win);
        for a in actions {
            self.heaps_action(image_id, a);
        }
    }

    fn heaps_action(&mut self, image_id: u64, action: HeapsAction) {
        match action {
            HeapsAction::Walk => self.start_heaps_walk(image_id, true),
            HeapsAction::StopWalk => {
                if let Some(t) = self.tables.get_mut(&image_id)
                    && let HeapsData::Walking { stop, .. } = &t.heaps.data
                {
                    // Ответ задания (`Cancelled`) придёт сам; окно ждёт его.
                    stop.stop();
                }
            }
            HeapsAction::Census => {
                let name = self.tab_name(image_id);
                let win = &mut self.tables.entry(image_id).or_default().heaps;
                let Some(heaps) = win.data.heaps().cloned() else { return };
                if matches!(win.census, CensusData::Running { .. }) {
                    return;
                }
                let stop = vect_db::QueryStop::named(format!("object census in {name}"));
                win.census = CensusData::Running { since: Instant::now(), stop: stop.clone() };
                self.send_job(Job::HeapCensus { image_id, heaps, stop });
            }
            HeapsAction::StopCensus => {
                if let Some(t) = self.tables.get_mut(&image_id)
                    && let CensusData::Running { stop, .. } = &t.heaps.census
                {
                    stop.stop();
                }
            }
            HeapsAction::Object { addr, width } => {
                let census =
                    self.tables.get(&image_id).and_then(|t| t.heaps.census.census().cloned());
                self.send_job(Job::HeapObject { image_id, addr, width, census });
            }
            HeapsAction::Listing(addr) => {
                self.view.select_listing(addr);
                self.listing_goto(addr);
            }
            HeapsAction::Hex(addr, len) => {
                self.view.select_listing(addr);
                self.listing_goto(addr);
                self.hex_open = true;
                self.tables.entry(image_id).or_default().hex.pending =
                    Some(addr..addr.saturating_add(len.max(1)));
            }
            HeapsAction::Refs { addr, width } => self.search_pointer(addr, width),
        }
    }

    /// «Ссылки на блок»: окно «Поиск» в режиме hex с байтами указателя на
    /// `addr` (младший байт первым) по всей памяти дампа.
    fn search_pointer(&mut self, addr: u64, width: u64) {
        let n = usize::try_from(width).unwrap_or(8).min(8);
        let bytes = &addr.to_le_bytes()[..n];
        let query = bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
        self.search_state.mode = vect_db::SearchMode::Hex;
        self.search_state.query = query;
        self.search_state.in_function = false;
        self.search_open = true;
        self.run_search(true);
    }

    /// «Где этот адрес» с ответом о кучах (у дампа): тост с местом, а если
    /// адрес в блоке — с предложением открыть окно «Кучи» на нём.
    pub(crate) fn post_where_is(
        &mut self,
        ctx: &egui::Context,
        image_id: u64,
        addr: u64,
        surface: Surface,
    ) {
        let mut detail = self.where_is(image_id, addr);
        let mut action = None;
        if let Some((heap, block)) = self.where_in_heaps(image_id, addr) {
            detail.push_str(" · ");
            detail.push_str(&heap);
            action = block.map(|addr| NoticeAction::OpenHeapBlock { image_id, addr });
        }
        let notice = match action {
            Some(action) => Notice::Offer { surface, what: Key::NoticeWhereIs, detail, action },
            None => Notice::Done { surface, what: Key::NoticeWhereIs, detail },
        };
        crate::notice::post(ctx, notice);
    }

    /// Часть ответа о кучах и адрес блока для «открыть в Кучах». `None` —
    /// не дамп. Кучи ещё не обойдены — обход начинается, ответ говорит это.
    pub(crate) fn where_in_heaps(
        &mut self,
        image_id: u64,
        addr: u64,
    ) -> Option<(String, Option<u64>)> {
        if !self.is_dump_tab(image_id) {
            return None;
        }
        let loc = self.locale();
        let bits = self.va_bits();
        let heaps = self.tables.get(&image_id).and_then(|t| t.heaps.data.heaps().cloned());
        let Some(heaps) = heaps else {
            self.start_heaps_walk(image_id, false);
            return Some((loc.t(Key::WhereHeapWalking).to_owned(), None));
        };
        Some(match heaps.place_at(addr) {
            HeapPlace::Block(h, b) => {
                let mut state = String::new();
                crate::heaps_window::state_label(b.state, loc, &mut state);
                let from = match (b.state, b.user_address) {
                    (BlockState::Busy | BlockState::Free, Some(u)) if addr >= u => u,
                    _ => b.address,
                };
                let text = loc
                    .t(Key::WhereHeapBlock)
                    .replace("{heap}", &format_va(h.base, bits))
                    .replace("{block}", &format_va(b.address, bits))
                    .replace("{state}", &state)
                    .replace("{off}", &format!("{:X}", addr - from));
                (text, Some(addr))
            }
            HeapPlace::Gap(h, g) => {
                let (kind, _) = vect_image::heap_words::gap_words(&g.kind);
                let mut kind = kind.into_owned();
                if let Some(code) = g.kind.code() {
                    kind = format!("{kind} {code}");
                }
                let text = loc
                    .t(Key::WhereHeapGap)
                    .replace("{heap}", &format_va(h.base, bits))
                    .replace("{kind}", &kind);
                (text, None)
            }
            HeapPlace::RefusedHeap(h, r) => {
                let text = loc
                    .t(Key::WhereHeapRefused)
                    .replace("{heap}", &format_va(h.base, bits))
                    .replace("{code}", &format!("{} {}", r.code(), r.reason));
                (text, None)
            }
            _ => (loc.t(Key::WhereHeapOutside).to_owned(), None),
        })
    }

    /// Кнопка тоста «Открыть в «Кучах»».
    pub(crate) fn notice_action(&mut self, action: NoticeAction) {
        match action {
            NoticeAction::OpenHeapBlock { image_id, addr } => {
                if self.view.current_tab() != Some(image_id) {
                    return;
                }
                if self.open_heaps_window() {
                    self.tables.entry(image_id).or_default().heaps.focus = Some(addr);
                }
            }
            NoticeAction::ExportAll(target) => self.export.asked.push(target),
            NoticeAction::OpenDumpFolder { image_id } => self.open_region_folder(image_id),
        }
    }

    /// Ctrl+Shift+W в листинге: «где этот адрес» для курсора листинга.
    pub(super) fn where_listing_cursor(&mut self, ctx: &egui::Context) {
        let Some(image_id) = self.view.current_tab() else { return };
        if let Some(addr) = self.listing_cursor(image_id) {
            self.post_where_is(ctx, image_id, addr, Surface::Listing);
        }
    }
}
