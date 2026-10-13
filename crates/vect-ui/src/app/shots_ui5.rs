//! Ручки App для сцен снимков UI-5 (`crate::shots::ui5`, фича
//! `test-harness`): окно «Кучи», объект блока, «где этот адрес». У корпуса
//! снимков минидампа нет (три PE), поэтому вкладка получает пустой
//! контекст дампа, а окно — синтетический ответ обхода
//! (`heaps_window::synthetic`, форма rdex через serde); окно, тост и
//! «где этот адрес» рисует настоящий код.

use std::sync::Arc;
use std::time::Duration;

use super::App;
use crate::heaps_window::{HeapObject, HeapsData, HeapsReply};
use crate::notice::Surface;

impl App {
    /// Вкладка `image_id` — «дамп» с синтетическими кучами (`n` блоков с
    /// `base`), окно «Кучи» открыто, выбран блок `block` первой кучи.
    pub(crate) fn shots_heaps(&mut self, image_id: u64, base: u64, n: u64, block: u32) {
        self.dump_meta.entry(image_id).or_default();
        let heaps = Arc::new(crate::heaps_window::synthetic::heaps(base, n));
        let win = &mut self.tables.entry(image_id).or_default().heaps;
        win.data = HeapsData::Done(HeapsReply::Walked(heaps, Duration::from_millis(3)));
        win.open = true;
        win.heap = Some(0);
        win.block = Some(block);
    }

    /// Начало польз. данных блока `block` первой кучи окна.
    pub(crate) fn shots_heap_user(&self, image_id: u64, block: u32) -> Option<u64> {
        let heaps = self.tables.get(&image_id)?.heaps.data.heaps()?;
        heaps.heaps.first()?.blocks.get(block as usize)?.user_address
    }

    /// Ответ об объекте блока пришёл (или подложен сценой).
    pub(crate) fn shots_heap_object_ready(&self, image_id: u64, addr: u64) -> bool {
        self.tables.get(&image_id).is_some_and(|t| t.heaps.objects.contains_key(&addr))
    }

    /// Подложить ответ об объекте блока (как `Msg::HeapObject`).
    pub(crate) fn shots_heap_object(&mut self, image_id: u64, addr: u64, object: HeapObject) {
        let win = &mut self.tables.entry(image_id).or_default().heaps;
        win.pending_objects.remove(&addr);
        win.objects.insert(addr, object);
    }

    /// «Где этот адрес» из hex на `addr` — тем же путём, что пункт меню.
    pub(crate) fn shots_where(&mut self, ctx: &egui::Context, image_id: u64, addr: u64) {
        self.post_where_is(ctx, image_id, addr, Surface::Hex);
    }

    /// Сцены UI-5 не оставляют за собой «дамп» и окно куч. Контекст
    /// настоящего дампа (вкладка не PE — папка дампа RGN-1) остаётся.
    pub(crate) fn shots_clear_heaps(&mut self) {
        let images = self.view.images();
        self.dump_meta.retain(|id, _| {
            images.iter().any(|t| t.image_id == *id && t.kind != vect_project::ImageKind::Pe)
        });
        for t in self.tables.values_mut() {
            t.heaps = crate::heaps_window::HeapsWindow::default();
        }
    }
}
