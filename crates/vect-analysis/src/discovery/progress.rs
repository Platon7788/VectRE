//! Живой прогресс обхода для наблюдателя (UI): счётчики, стадия, их
//! установка на поток.

/// Живой прогресс `discover_functions` для внешнего наблюдателя (UI): счётчики
/// обновляются из горячего цикла (2 атомарных ops на итерацию), стадия —
/// на переключениях фаз обхода. Snapshot читается heartbeat-потоком раз в
/// 500 мс и превращается в человекочитаемый `detail` полосы прогресса.
///
/// Salsa-чистоту не ломает: `discover_functions` возвращает то же значение
/// для тех же входов независимо от установленного прогресса — счётчики
/// только записываются, не читаются алгоритмом.
pub struct DiscoveryProgress {
    /// Сколько функций подтверждено (добавлено в `found`).
    pub found: std::sync::atomic::AtomicUsize,
    /// Сколько адресов проверено (кандидаты + слоты таблиц) — грубая
    /// метрика «работа идёт», монотонная.
    pub checked: std::sync::atomic::AtomicUsize,
    /// Стадия обхода: 0 — семена, 1 — основной цикл по коду, 2 — sweep
    /// по указателям в данных, 3 — готово. Держим `u8`-атомик, а не
    /// строку, чтобы не тянуть блокировку в горячий путь; строку
    /// склеивает потребитель.
    pub stage: std::sync::atomic::AtomicU8,
}

/// Стадии [`DiscoveryProgress::stage`].
pub mod discovery_stage {
    pub const SEEDS: u8 = 0;
    pub const CODE_DRAIN: u8 = 1;
    pub const DATA_SWEEP: u8 = 2;
    pub const DONE: u8 = 3;
}

impl DiscoveryProgress {
    #[must_use]
    pub fn new() -> Self {
        Self {
            found: std::sync::atomic::AtomicUsize::new(0),
            checked: std::sync::atomic::AtomicUsize::new(0),
            stage: std::sync::atomic::AtomicU8::new(discovery_stage::SEEDS),
        }
    }
}

impl Default for DiscoveryProgress {
    fn default() -> Self {
        Self::new()
    }
}

std::thread_local! {
    /// Прогресс текущего вызова [`discover_functions`](super::discover_functions) на этом потоке.
    /// Устанавливается [`install_progress`] перед вызовом и снимается
    /// [`clear_progress`] после. Гарантия «per thread» подходит и для
    /// пула воркеров: у каждого потока — свой Arc.
    static DISCOVERY_PROGRESS: std::cell::RefCell<Option<std::sync::Arc<DiscoveryProgress>>>
        = const { std::cell::RefCell::new(None) };
}

/// Поставить прогресс на этот поток; следующий [`discover_functions`](super::discover_functions)
/// начнёт заполнять его счётчики.
pub fn install_progress(p: std::sync::Arc<DiscoveryProgress>) {
    DISCOVERY_PROGRESS.with(|slot| *slot.borrow_mut() = Some(p));
}

/// Снять прогресс — счётчики больше не обновляются.
pub fn clear_progress() {
    DISCOVERY_PROGRESS.with(|slot| *slot.borrow_mut() = None);
}

pub(super) fn progress_stage(stage: u8) {
    DISCOVERY_PROGRESS.with(|slot| {
        if let Some(p) = slot.borrow().as_ref() {
            p.stage.store(stage, std::sync::atomic::Ordering::Relaxed);
        }
    });
}

pub(super) fn progress_checked_add(n: usize) {
    DISCOVERY_PROGRESS.with(|slot| {
        if let Some(p) = slot.borrow().as_ref() {
            p.checked.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        }
    });
}

pub(super) fn progress_found_set(n: usize) {
    DISCOVERY_PROGRESS.with(|slot| {
        if let Some(p) = slot.borrow().as_ref() {
            p.found.store(n, std::sync::atomic::Ordering::Relaxed);
        }
    });
}
