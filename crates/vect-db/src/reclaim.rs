//! Отложенное освобождение значений слоя L2 (MEM-2, дизайн 2026-10-05
//! §3.2 п. 2).
//!
//! **Зачем.** salsa вытесняет мемо (`trigger_lru_eviction`, новая ревизия)
//! под исключительным доступом к базе и освобождает значение тут же:
//! `memo.value = None`. Значение L2 — SSA, кадр, High, дерево — тысячи
//! мелких выделений; освобождение шло 250–400 МБ/с (INV-2), и вытеснение
//! замыкания клика держало слот вкладки в отлучке 2–17 с — все задания
//! вкладки ждали.
//!
//! **Как.** Значение запроса L2 — [`Reclaim<T>`]: `Box<T>`, чей `Drop`
//! отдаёт бокс потоку-утилизатору по каналу. Под исключительным доступом
//! остаётся только отцепление (перенос указателя в канал), а сами байты
//! освобождает поток `vect-reclaim` — вне замка, не задерживая ни слот, ни
//! задания. Для salsa обёртка прозрачна: равенство (откат дат) и
//! `Deref` — делегированием к `T`; наружу запросы отдают `&T`.
//!
//! **Счёт.** [`pending`] — сколько значений ещё ждут утилизатора;
//! [`flush`] ждёт, пока он их освободит (замеры и тесты меряют память после
//! вытеснения, а не очередь на освобождение).

use std::fmt;
use std::ops::Deref;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

/// Значение, освобождаемое потоком-утилизатором (модульный комментарий).
pub struct Reclaim<T: Send + 'static>(Option<Box<T>>);

impl<T: Send + 'static> Reclaim<T> {
    #[must_use]
    pub fn new(value: T) -> Self {
        Self(Some(Box::new(value)))
    }
}

impl<T: Send + 'static> Deref for Reclaim<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0.as_deref().expect("a Reclaim holds its value until drop")
    }
}

impl<T: Send + PartialEq + 'static> PartialEq for Reclaim<T> {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl<T: Send + Eq + 'static> Eq for Reclaim<T> {}

impl<T: Send + fmt::Debug + 'static> fmt::Debug for Reclaim<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(f)
    }
}

impl<T: Send + 'static> Drop for Reclaim<T> {
    fn drop(&mut self) {
        if let Some(boxed) = self.0.take() {
            send(boxed);
        }
    }
}

/// Бокс любого значения — то, что получает утилизатор.
type Garbage = Box<dyn Send>;

/// Значения в канале и в руках утилизатора.
static PENDING: AtomicUsize = AtomicUsize::new(0);

/// Канал утилизатора; поток стартует при первом значении.
static REAPER: OnceLock<Option<Sender<Garbage>>> = OnceLock::new();

fn reaper() -> Option<&'static Sender<Garbage>> {
    REAPER
        .get_or_init(|| {
            let (tx, rx) = channel::<Garbage>();
            let spawned =
                std::thread::Builder::new().name("vect-reclaim".into()).spawn(move || {
                    for garbage in rx {
                        let _prof = prof_core::profile_scope!("db::reclaim", category = "db");
                        // Паника в `Drop` значения не роняет утилизатор: иначе
                        // следующие значения освобождал бы уже вызывающий поток.
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            drop(garbage);
                        }));
                        PENDING.fetch_sub(1, Ordering::Release);
                    }
                });
            // Поток не стартовал (ресурсы ОС) — значения освобождаются на
            // месте, как до MEM-2.
            spawned.ok().map(|_| tx)
        })
        .as_ref()
}

/// Освобождать на месте, как до MEM-2 — только замер «до/после»
/// (`memory_gate`: исключительный участок вытеснения).
static INLINE: AtomicBool = AtomicBool::new(false);

/// Замер: `true` — значения L2 освобождает вызывающий поток (как до
/// MEM-2), `false` — утилизатор.
#[doc(hidden)]
pub fn free_inline(on: bool) {
    INLINE.store(on, Ordering::Relaxed);
}

fn send<T: Send + 'static>(boxed: Box<T>) {
    if INLINE.load(Ordering::Relaxed) {
        drop(boxed);
        return;
    }
    let Some(tx) = reaper() else {
        drop(boxed);
        return;
    };
    PENDING.fetch_add(1, Ordering::AcqRel);
    if let Err(back) = tx.send(boxed) {
        // Утилизатор кончился (выход процесса) — освободить здесь.
        PENDING.fetch_sub(1, Ordering::AcqRel);
        drop(back.0);
    }
}

/// Сколько значений L2 ждут освобождения утилизатором.
#[must_use]
pub fn pending() -> usize {
    PENDING.load(Ordering::Acquire)
}

/// Дождаться, пока утилизатор освободит всё, отданное ему до вызова, — не
/// дольше `limit`. `true` — очередь пуста.
pub fn flush(limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if pending() == 0 {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// Значение, помнящее, на каком потоке его освободили.
    struct Marker(Arc<AtomicBool>);

    impl Drop for Marker {
        fn drop(&mut self) {
            let reaper = std::thread::current().name() == Some("vect-reclaim");
            self.0.store(reaper, Ordering::SeqCst);
        }
    }

    #[test]
    fn values_are_freed_on_the_reclaim_thread() {
        let on_reaper = Arc::new(AtomicBool::new(false));
        let r = Reclaim::new(Marker(Arc::clone(&on_reaper)));
        drop(r);
        assert!(flush(Duration::from_secs(60)), "the reaper did not drain");
        assert!(on_reaper.load(Ordering::SeqCst), "freed on the caller's thread");
    }

    #[test]
    fn equality_and_deref_delegate_to_the_value() {
        let a = Reclaim::new(vec![1, 2, 3]);
        let b = Reclaim::new(vec![1, 2, 3]);
        assert_eq!(a, b);
        assert_eq!(a.len(), 3);
        assert_eq!(format!("{a:?}"), "[1, 2, 3]");
    }
}
