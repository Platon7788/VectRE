//! Данные окна «Кучи», которые несут задания пула (UI-5): ответ обхода,
//! перепись объектов, объект блока. Без egui — их строит воркер
//! (`worker::heaps`), держит окно вкладки.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rdex::facts::{BlockState, Census, DumpHeaps};

/// Ответ задания обхода куч (`Job::Heaps`).
#[derive(Debug, Clone)]
pub(crate) enum HeapsReply {
    /// Образ — PE-файл: куч у файла нет.
    NotADump,
    /// Обход дампа (отказы rdex — внутри) и сколько он занял на потоке
    /// задания (из memo — доли мс).
    Walked(Arc<DumpHeaps>, Duration),
    /// Отменён пользователем или закрытием вкладки: частичного ответа нет.
    Cancelled,
    /// Отказ (сторож памяти, паника) — текстом.
    Failed(String),
}

/// Состояние данных окна у вкладки.
#[derive(Default)]
pub(crate) enum HeapsData {
    /// Ещё не просили.
    #[default]
    Idle,
    /// Задание обхода идёт: с какого момента и чем его остановить.
    Walking { since: Instant, stop: vect_db::QueryStop },
    /// Ответ пришёл.
    Done(HeapsReply),
}

impl HeapsData {
    /// Кучи, если обход кончился.
    pub(crate) fn heaps(&self) -> Option<&Arc<DumpHeaps>> {
        match self {
            Self::Done(HeapsReply::Walked(h, _)) => Some(h),
            _ => None,
        }
    }
}

/// Перепись объектов дампа (rdex K2) у вкладки: по кнопке окна, долго.
#[derive(Default)]
pub(crate) enum CensusData {
    #[default]
    Idle,
    Running {
        since: Instant,
        stop: vect_db::QueryStop,
    },
    Ready(Arc<Census>, Duration),
    Cancelled,
    Failed(String),
}

impl CensusData {
    pub(crate) fn census(&self) -> Option<&Arc<Census>> {
        match self {
            Self::Ready(c, _) => Some(c),
            _ => None,
        }
    }
}

/// Объект блока: что лежит первым словом его пользовательских данных.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeapObject {
    /// Первое слово ширины указателя кучи (`None` — не захвачено).
    pub word: Option<u64>,
    pub answer: ObjectAnswer,
}

/// Чем кончился вопрос «чей это объект».
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ObjectAnswer {
    /// Слова в дампе нет.
    NoWord,
    /// Слово не указывает в модуль дампа.
    NotInModule,
    /// Слово в модуле, но rdex не восстановил его типы (RTTI) — текстом
    /// почему, если сказано.
    NoTypes { module: String },
    /// Слово в модуле с типами, но это не vtable известного класса.
    NotAVtable { module: String },
    /// Перепись есть, а объекта на начале блока у неё нет (её отказы и
    /// ступени — в её ответе, не здесь).
    CensusNone,
    /// Класс: модуль, имя, vtable и на чём стоит ответ.
    Class { module: String, class: String, vtable: u64, tier: ObjectTier },
}

/// На чём стоит ответ о классе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ObjectTier {
    /// Только слово vptr: оно — адрес vftable RTTI класса (`complete` —
    /// vftable самого полного объекта, смещение подобъекта 0). Это не
    /// перепись: ни ступени, ни времени жизни rdex не сказал.
    Vptr { complete: bool },
    /// Перепись rdex K2: ступень, точность класса, доказательства, время
    /// жизни — словами rdex; `start` — начало объекта переписи.
    Census {
        start: u64,
        tier: &'static str,
        exactness: &'static str,
        state: &'static str,
        proofs: Vec<&'static str>,
        lifecycle: Option<&'static str>,
    },
}

/// Сводка обхода для строки заголовка.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    pub heaps: usize,
    pub blocks: usize,
    /// Пользовательские байты занятых блоков (у блока без доказанного
    /// пользовательского размера — его размер).
    pub busy_bytes: u64,
    /// Байты свободных блоков (их размер).
    pub free_bytes: u64,
    /// Отказы мира и куч.
    pub refusals: usize,
    pub notes: usize,
}

impl Totals {
    pub(crate) fn of(heaps: &DumpHeaps) -> Self {
        let mut t = Totals {
            heaps: heaps.heaps.len(),
            refusals: heaps.refusals.len(),
            notes: heaps.notes.iter().count(),
            ..Totals::default()
        };
        for h in &heaps.heaps {
            t.blocks += h.blocks.len();
            t.refusals += h.refusals.len();
            for b in &h.blocks {
                match b.state {
                    BlockState::Busy => {
                        t.busy_bytes =
                            t.busy_bytes.saturating_add(b.user_size.unwrap_or(b.block_size));
                    }
                    BlockState::Free => t.free_bytes = t.free_bytes.saturating_add(b.block_size),
                    _ => {}
                }
            }
        }
        t
    }
}
