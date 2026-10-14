//! F21: карта данных модуля (rdex K3) для листинга — готовность по модулю.
//!
//! Чанк листинга **не ждёт** карты (вердикт F21: строки данных берут типы,
//! только если карта модуля уже построена — как полная сигнатура заголовка
//! у MEM-1a): построить её — секунды на большом модуле (`libcef.dll` дампа
//! L2Reborn — 7,7 с), а первый экран — доли секунды. Карту строит задание
//! пула [`Job::DataMap`]: у PE — задание диагностик (`Job::Diagnostics`
//! группирует и строки карты, `vect_db::image_diagnostic_groups`), у модуля
//! дампа — первый чанк модуля после discovery ([`want`]). Ответ
//! [`Msg::DataMapReady`] — группы диагностик со строками построенных карт (и
//! строками типов их модулей, F22) и
//! пересборка чанков документа: строки данных модуля приходят с типами.
//!
//! Готовность — множество баз модулей, чья проекция
//! (`vect_db::module_data_types`) уже в memo базы; проекция не вытесняется
//! (не слой L2), так что «готово» не устаревает.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{Job, JobInbox, Msg, Opened};

#[derive(Debug, Default)]
struct State {
    /// Базы модулей, чья карта в memo.
    ready: BTreeSet<u64>,
    /// Базы, чьё [`Job::DataMap`] стоит в очереди или идёт.
    queued: BTreeSet<u64>,
}

/// Готовность карт данных слота — общая у всех клонов слота.
#[derive(Debug, Default)]
pub(crate) struct DataMaps {
    state: Mutex<State>,
}

impl DataMaps {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Карта модуля с базой `base` построена.
    pub(crate) fn is_ready(&self, base: u64) -> bool {
        self.lock().ready.contains(&base)
    }

    /// Базы построенных карт, по возрастанию.
    pub(crate) fn ready(&self) -> Vec<u64> {
        self.lock().ready.iter().copied().collect()
    }

    pub(super) fn mark_ready(&self, base: u64) {
        let mut st = self.lock();
        st.queued.remove(&base);
        st.ready.insert(base);
    }

    fn unqueue(&self, base: u64) {
        self.lock().queued.remove(&base);
    }
}

/// Поставить [`Job::DataMap`] модуля, которому принадлежит `addr`, если
/// образ — дамп, discovery кончилась, карты нет и задания ещё нет. У PE
/// карту строит задание диагностик. Зовётся после сборки чанка, на том же
/// снимке слота (второе чтение слота отменила бы запись seed'ов).
pub(super) fn want(slot: &Opened, jobs: &JobInbox, epoch: u64, image_id: u64, addr: u64) {
    let parsed = slot.img.parsed(&slot.db);
    if !parsed.is_dump() || !slot.functions_final.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let Some(base) = vect_db::module_base_of(parsed, addr) else { return };
    let maps = &slot.data_maps;
    let due = {
        let mut st = maps.lock();
        let due = !st.ready.contains(&base) && !st.queued.contains(&base);
        if due {
            st.queued.insert(base);
        }
        due
    };
    if due {
        jobs.push_tagged(epoch, Job::DataMap { image_id, base });
    }
}

/// Группы диагностик образа для окна и чипа: `image_diagnostic_groups`
/// (у PE — со строками его карты; карта при этом построена — отмечается
/// готовой), у дампа — и строки построенных карт модулей.
pub(super) fn diagnostic_groups(slot: &Opened) -> Arc<[vect_db::DiagGroup]> {
    let parsed = slot.img.parsed(&slot.db);
    if !parsed.is_dump() {
        let groups = Arc::from(&vect_db::image_diagnostic_groups(&slot.db, slot.img)[..]);
        slot.data_maps.mark_ready(parsed.base());
        return groups;
    }
    let mut lines = vect_db::image_diagnostics(&slot.db, slot.img).clone();
    for base in slot.data_maps.ready() {
        let m = vect_db::ModuleBase::new(&slot.db, base);
        lines.extend(vect_db::module_data_types(&slot.db, slot.img, m).diagnostics.iter().cloned());
        // F22: и строки типов модуля (`PE0046` о непрочитанных страницах,
        // отказ rdex) — типы уже посчитал листинг модуля (`module_layout`).
        lines.extend(
            vect_db::module_types_answer(&slot.db, slot.img, m).diagnostics.iter().cloned(),
        );
    }
    Arc::from(vect_db::group_diagnostics(&lines))
}

/// [`Job::DataMap`]: построить карту модуля (отмена — раскрутка, как у
/// любого запроса), отметить готовой, ответить группами диагностик.
pub(super) fn compute(slot: &Opened, image_id: u64, base: u64) -> Msg {
    /// Снимает «в очереди» при любом исходе (отмена, паника).
    struct Unqueue<'a>(&'a DataMaps, u64);
    impl Drop for Unqueue<'_> {
        fn drop(&mut self) {
            self.0.unqueue(self.1);
        }
    }
    let _unqueue = Unqueue(&slot.data_maps, base);
    let m = vect_db::ModuleBase::new(&slot.db, base);
    let _ = vect_db::module_data_types(&slot.db, slot.img, m);
    slot.data_maps.mark_ready(base);
    Msg::DataMapReady { image_id, base, groups: Some(diagnostic_groups(slot)) }
}
