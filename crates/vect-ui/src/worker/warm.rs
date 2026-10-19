//! MEM-1a: прогрев сигнатур слота порциями (`Job::WarmSignatures`) и отметки
//! «сигнатура готова» для листинга.
//!
//! Листинг не ждёт межпроцедурного анализа (дизайн 2026-10-05, I3): заголовок
//! функции показывает полную сигнатуру, только если она уже прогрета, иначе —
//! локальную (`vect_db::local_signature`) с пометкой `local`. Прогрев идёт
//! снизу вверх по графу вызовов (`vect_db::warm_step`) после снимков
//! автоанализа, задание — порция функций: между порциями пул берёт задания
//! выше по приоритету и обслуживает слот (вытеснение L2), а UI
//! перезапрашивает чанки листинга с заголовками прогретых функций.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::{PoisonError, RwLock};

use super::Opened;
use super::protocol::Msg;

/// Функции слота, чья полная сигнатура уже в мемо базы (прогрета) — общее у
/// всех клонов слота.
#[derive(Debug, Default)]
pub(crate) struct SigReady(RwLock<HashSet<u64>>);

impl SigReady {
    pub(crate) fn contains(&self, entry: u64) -> bool {
        self.0.read().unwrap_or_else(PoisonError::into_inner).contains(&entry)
    }

    fn mark(&self, entries: &[u64]) {
        self.0.write().unwrap_or_else(PoisonError::into_inner).extend(entries.iter().copied());
    }

    /// MEM-1b: решение об области сменилось — прогретые сигнатуры устарели
    /// (заголовки — локальные, пока прогрев не пройдёт заново).
    pub(super) fn clear(&self) {
        self.0.write().unwrap_or_else(PoisonError::into_inner).clear();
    }
}

/// Функций за задание: порция — секунды на обфусцированном образе, доли
/// секунды на обычном.
const BATCH: usize = 512;

/// Одна порция прогрева слота с компоненты `from`. До конца discovery
/// прогревать нечего — пустой ответ без продолжения.
pub(super) fn warm_batch(slot: &Opened, image_id: u64, from: u32) -> Msg {
    if !slot.functions_final.load(Ordering::Relaxed) {
        return Msg::SignaturesWarmed {
            image_id,
            warmed: Vec::new(),
            next: None,
            done: 0,
            total: 0,
        };
    }
    let step = vect_db::warm_step(&slot.db, slot.img, from, BATCH);
    slot.sig_ready.mark(&step.warmed);
    // CAS-1: образ прогрет — простой: записать кэш, самопроверка.
    if step.next.is_none() {
        super::cache::idle(slot);
    }
    Msg::SignaturesWarmed {
        image_id,
        warmed: step.warmed,
        next: step.next,
        done: step.done,
        total: step.total,
    }
}
