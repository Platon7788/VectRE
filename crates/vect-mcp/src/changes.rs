//! Кольцо изменений (MCP-1, дизайн 2026-10-05 §4.3): агент, державший у себя
//! имена и декомпиляции, узнаёт, что устарело, не перечитывая всё.
//!
//! Одно глобальное ограниченное кольцо ([`CAPACITY`] событий, номер `seq`)
//! вместо очередей на сессию: память не зависит от числа агентов
//! (4096 × ~120 Б ≈ 0,5 МБ). Читатель просит «с номера N»: отстал больше
//! кольца — `missed: M, resync: true` (перечитать то, что держит), а не
//! тихий пропуск. Доступ — длинный опрос (инструмент `changes`,
//! `gui_context(changes_since)`) и, если клиент умеет, уведомление
//! `resources/updated` ресурса [`CHANGES_URI`] без данных. Шины событий нет.
//!
//! Пишут: GUI — каждую запись (человека и агента), открытие и закрытие
//! вкладки, конец анализа; отдельный сервер — записи агентов в проект,
//! открытие и закрытие образов. Образ — каноническим путём; идентификатор
//! для агента — при чтении (книга идентификаторов хоста).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

/// Событий в кольце не больше.
pub const CAPACITY: usize = 4096;
/// Ресурс кольца для подписки (`resources/updated` без данных).
pub const CHANGES_URI: &str = "vectre://changes";

/// Что изменилось.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Rename,
    Comment,
    MakeFunction,
    /// Отмена правок (человеком — Ctrl+Z, агентом — `undo_origin`).
    Undo,
    TabOpen,
    TabClose,
    /// Анализ образа дошёл до конца (поиск функций, автоанализ).
    Analysis,
}

impl ChangeKind {
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Rename => "rename",
            Self::Comment => "comment",
            Self::MakeFunction => "make_function",
            Self::Undo => "undo",
            Self::TabOpen => "tab_open",
            Self::TabClose => "tab_close",
            Self::Analysis => "analysis",
        }
    }
}

/// Событие кольца.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub seq: u64,
    pub kind: ChangeKind,
    /// Канонический путь образа.
    pub image: Option<PathBuf>,
    /// MP-3: проект вкладки образа (у GUI-хоста один файл бывает вкладкой
    /// двух проектов — идентификатор события берётся по паре).
    pub project: Option<PathBuf>,
    pub addr: Option<u64>,
    /// Было (имя, комментарий) — урезано до [`TEXT_MAX`] символов.
    pub old: Option<String>,
    /// Стало.
    pub new: Option<String>,
    /// Происхождение (`human`, `agent:<имя>`).
    pub origin: String,
    /// Когда, мс Unix.
    pub at_ms: u64,
}

/// Длиннее текста в событии не бывает (символов).
pub const TEXT_MAX: usize = 200;

fn clip(s: String) -> String {
    if s.chars().count() <= TEXT_MAX {
        s
    } else {
        s.chars().take(TEXT_MAX).collect::<String>() + "…"
    }
}

/// Ответ «с номера N».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Since {
    pub changes: Vec<Change>,
    /// Номер для следующего вопроса.
    pub next_seq: u64,
    /// Событий, выпавших из кольца, пока читатель не спрашивал.
    pub missed: u64,
    /// `missed > 0` или `since` новее последнего номера (кольцо начато
    /// заново): перечитать то, что держишь.
    pub resync: bool,
}

#[derive(Debug, Default)]
struct Inner {
    buf: VecDeque<Change>,
    /// Номер следующего события (первое — 1).
    next: u64,
}

/// Кольцо (см. модуль).
#[derive(Debug)]
pub struct ChangeRing {
    cap: usize,
    inner: Mutex<Inner>,
    /// Последний выданный номер — будит длинные опросы и подписки.
    tx: watch::Sender<u64>,
}

impl Default for ChangeRing {
    fn default() -> Self {
        Self::with_capacity(CAPACITY)
    }
}

impl ChangeRing {
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            inner: Mutex::new(Inner { buf: VecDeque::new(), next: 1 }),
            tx: watch::Sender::new(0),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Записать событие; его номер.
    pub fn push(
        &self,
        kind: ChangeKind,
        image: Option<PathBuf>,
        addr: Option<u64>,
        old: Option<String>,
        new: Option<String>,
        origin: &str,
    ) -> u64 {
        self.push_in(kind, image, None, addr, old, new, origin)
    }

    /// [`Self::push`] с проектом образа (MP-3, GUI-хост).
    #[allow(clippy::too_many_arguments)]
    pub fn push_in(
        &self,
        kind: ChangeKind,
        image: Option<PathBuf>,
        project: Option<PathBuf>,
        addr: Option<u64>,
        old: Option<String>,
        new: Option<String>,
        origin: &str,
    ) -> u64 {
        let at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let seq = {
            let mut inner = self.inner();
            let seq = inner.next;
            inner.next += 1;
            inner.buf.push_back(Change {
                seq,
                kind,
                image,
                project,
                addr,
                old: old.map(clip),
                new: new.map(clip),
                origin: origin.to_owned(),
                at_ms,
            });
            while inner.buf.len() > self.cap {
                inner.buf.pop_front();
            }
            seq
        };
        self.tx.send_replace(seq);
        seq
    }

    /// Номер последнего события (0 — событий не было).
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.inner().next - 1
    }

    /// События с номером больше `since`, не больше `limit`.
    ///
    /// `since` больше последнего номера — номер из прошлой жизни кольца
    /// (хост перезапущен, номера пошли с 1, или мост `--stdio` сменил хост):
    /// `resync: true` и события с начала кольца, а не пустой ответ, который
    /// читатель принял бы за «ничего не менялось».
    #[must_use]
    pub fn since(&self, since: u64, limit: usize) -> Since {
        let inner = self.inner();
        if since > inner.next - 1 {
            let changes: Vec<Change> = inner.buf.iter().take(limit).cloned().collect();
            let first = inner.buf.front().map_or(inner.next, |c| c.seq);
            let next_seq = changes.last().map_or(inner.next - 1, |c| c.seq);
            return Since { changes, next_seq, missed: first - 1, resync: true };
        }
        let first = inner.buf.front().map_or(inner.next, |c| c.seq);
        // Выпали из кольца: (since, first) — открытый интервал.
        let missed = first.saturating_sub(since.saturating_add(1));
        let changes: Vec<Change> =
            inner.buf.iter().filter(|c| c.seq > since).take(limit).cloned().collect();
        let next_seq = changes.last().map_or_else(|| (inner.next - 1).max(since), |c| c.seq);
        Since { changes, next_seq, missed, resync: missed > 0 }
    }

    /// Подписка на номер последнего события.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }

    /// Ждать события новее `since` не дольше `timeout`.
    pub async fn wait_after(&self, since: u64, timeout: std::time::Duration) {
        if since > self.last_seq() {
            return; // номер из прошлой жизни кольца: ответ — `resync`, ждать нечего
        }
        let mut rx = self.subscribe();
        let _ = tokio::time::timeout(timeout, rx.wait_for(|&last| last > since)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(r: &ChangeRing, n: u64) -> u64 {
        r.push(ChangeKind::Rename, None, Some(n), None, Some(format!("f{n}")), "agent:a")
    }

    #[test]
    fn a_reader_gets_what_it_missed_counted_and_a_resync() {
        let r = ChangeRing::with_capacity(4);
        assert_eq!(
            r.since(0, 100),
            Since { changes: vec![], next_seq: 0, missed: 0, resync: false }
        );
        for n in 1..=3 {
            assert_eq!(push(&r, n), n);
        }
        let s = r.since(1, 100);
        assert_eq!(s.changes.iter().map(|c| c.seq).collect::<Vec<_>>(), [2, 3]);
        assert_eq!((s.next_seq, s.missed, s.resync), (3, 0, false));
        for n in 4..=10 {
            push(&r, n);
        }
        // Кольцо держит 7..=10; читатель с номером 3 пропустил 4, 5, 6.
        let s = r.since(3, 100);
        assert_eq!(s.changes.first().map(|c| c.seq), Some(7));
        assert_eq!((s.missed, s.resync, s.next_seq), (3, true, 10));
        // Ничего нового — тот же номер, без пропуска.
        let s = r.since(10, 100);
        assert!(s.changes.is_empty());
        assert_eq!((s.next_seq, s.missed, s.resync), (10, 0, false));
        // Предел страницы.
        let s = r.since(6, 2);
        assert_eq!(s.changes.iter().map(|c| c.seq).collect::<Vec<_>>(), [7, 8]);
        assert_eq!(s.next_seq, 8);
    }

    /// Хост перезапущен: номера снова с 1, а читатель держит `since` из
    /// прошлой жизни — `resync`, а не тишина.
    #[tokio::test]
    async fn a_number_from_before_a_restart_asks_for_a_resync() {
        let r = ChangeRing::with_capacity(4);
        let s = r.since(57, 100);
        assert_eq!((s.changes.len(), s.next_seq, s.missed, s.resync), (0, 0, 0, true));
        for n in 1..=2 {
            push(&r, n);
        }
        let s = r.since(57, 100);
        assert_eq!(s.changes.iter().map(|c| c.seq).collect::<Vec<_>>(), [1, 2]);
        assert_eq!((s.next_seq, s.missed, s.resync), (2, 0, true));
        // После ответа читатель на своём номере — обычный ход.
        assert!(!r.since(s.next_seq, 100).resync);
        // Длинный опрос с чужим номером не ждёт.
        let t0 = std::time::Instant::now();
        r.wait_after(57, std::time::Duration::from_secs(30)).await;
        assert!(t0.elapsed() < std::time::Duration::from_secs(5));
        // Кольцо уже потеряло начало: пропущенное посчитано.
        for n in 3..=6 {
            push(&r, n);
        }
        let s = r.since(57, 100);
        assert_eq!((s.changes.first().map(|c| c.seq), s.missed, s.resync), (Some(3), 2, true));
    }

    #[test]
    fn texts_are_clipped() {
        let r = ChangeRing::default();
        r.push(ChangeKind::Comment, None, None, Some("x".repeat(500)), None, "human");
        let c = &r.since(0, 1).changes[0];
        assert_eq!(c.old.as_ref().map(|s| s.chars().count()), Some(TEXT_MAX + 1));
    }

    #[tokio::test]
    async fn a_waiter_wakes_on_a_new_change() {
        let r = std::sync::Arc::new(ChangeRing::default());
        let w = std::sync::Arc::clone(&r);
        let t0 = std::time::Instant::now();
        let waiting =
            tokio::spawn(async move { w.wait_after(0, std::time::Duration::from_secs(30)).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        push(&r, 1);
        waiting.await.unwrap();
        assert!(t0.elapsed() < std::time::Duration::from_secs(5));
    }
}
