//! Кучи захваченного процесса (rdex K1, фасад 17): каждый блок каждой кучи
//! дампа — по метаданным самого аллокатора, с состоянием и доказательством.
//!
//! Обход — дверь rdex `walk_dump_heaps` над загрузчиком дампа, с пробой
//! отмены ([`Cancel`], R8): линейный по захваченным байтам куч (на дампах
//! владельца 1,3 ГБ — 7–25 мс release, замер rdex). Здесь он не
//! кэшируется: раз на образ его считает запрос `vect_db::dump_heaps`, и
//! ответ делят все (GUI, агент MCP) через `Arc`.
//!
//! Три состояния не смешиваются: PE-файл — [`HeapWalk::NotADump`] (у файла
//! куч нет, это не пустой список), обойдённый дамп —
//! [`HeapWalk::Walked`] (с отказами rdex внутри), отмена — [`Cancelled`]
//! (частичного ответа нет).
//!
//! Отказы и заметки обхода — строками диагностики образа
//! ([`heap_diagnostics`]): по коду rdex (`code()`) и его фразе, без выбора
//! по вариантам, сгруппированно — строка на мир и код, на код по всем
//! кучам, на код заметки, а не строка на блок.

use std::collections::BTreeMap;
use std::sync::Arc;

use rdex::facts::{
    Census, DumpHeaps, HeapRefusal, HeapWidth, MethodReceiver, ReceiversRefusal, census_of_dump,
    receivers_of, walk_dump_heaps,
};

use crate::cancel::{Cancel, Cancelled};
use crate::pe::{Image, Inner};

/// Ответ обхода куч образа ([`Image::dump_heaps`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeapWalk {
    /// Образ — PE-файл: куч у файла нет (они есть только у процесса).
    NotADump,
    /// Дамп обойдён: кучи, отказы мира и куч, заметки — как ответил rdex.
    Walked(Arc<DumpHeaps>),
    /// Образ — снимок процесса, но обойти кучи нечем (RGN-1: у папки дампа
    /// нет загрузчика минидампа, а обход rdex идёт через него) — с причиной.
    Unavailable(&'static str),
}

/// Почему у папки дампа нет набора модулей rdex (RGN-1).
pub(crate) const FOLDER_MODULE_SET: &str =
    "a dump folder has no minidump loader: its modules are read through memory";

/// Почему у папки дампа нет куч (RGN-1).
pub(crate) const FOLDER_HEAPS: &str = concat!(
    "a dump folder has no minidump loader, and rdex walks heaps through one; ",
    "heaps of a folder wait for rdex's process-snapshot door (request R37)"
);

/// Почему у одного файла сырого региона нет куч (RGN-3).
pub(crate) const REGION_HEAPS: &str = "a single raw region is not a process and has no heaps: \
     open the whole dump folder or a minidump for them";

/// Почему у одного файла сырого региона нет набора модулей (RGN-3).
pub(crate) const REGION_MODULE_SET: &str = "a single raw region has no modules";

impl HeapWalk {
    /// Кучи обойдённого дампа; `None` — не дамп.
    #[must_use]
    pub fn heaps(&self) -> Option<&DumpHeaps> {
        match self {
            HeapWalk::Walked(heaps) => Some(heaps),
            HeapWalk::NotADump | HeapWalk::Unavailable(_) => None,
        }
    }
}

impl Image {
    /// Кучи захваченного процесса — один обход rdex (`walk_dump_heaps`) с
    /// пробой `cancel` и потолками `rdex::limits` по умолчанию. PE —
    /// [`HeapWalk::NotADump`]; отмена — `Err(Cancelled)`, не неполный
    /// список. Считается на каждый вызов: кэш — у вызывающего
    /// (`vect_db::dump_heaps`).
    pub fn dump_heaps(&self, cancel: &Cancel) -> Result<HeapWalk, Cancelled> {
        let Inner::Dump(dump) = &self.inner else { return Ok(HeapWalk::NotADump) };
        let Some(loader) = dump.loader() else {
            let why = if self.is_region() { REGION_HEAPS } else { FOLDER_HEAPS };
            return Ok(HeapWalk::Unavailable(why));
        };
        let heaps = walk_dump_heaps(loader, &cancel.heap_options())?;
        Ok(HeapWalk::Walked(Arc::new(heaps)))
    }

    /// Перепись живых объектов C++ дампа (rdex K2, `census_of_dump`) над
    /// уже обойдёнными кучами `heaps` (их же ответ [`Self::dump_heaps`]).
    /// PE — `None` (объектов процесса у файла нет). Дорого: восстановление
    /// RTTI и карты функций каждого модуля, стеки потоков — на дампе
    /// L2Reborn 1,6 ГБ 28,8 с release (замер UI-5). Не кэшируется: окно
    /// «Кучи» просит её явно и держит ответ, пока открыта вкладка.
    pub fn dump_census(
        &self,
        heaps: &DumpHeaps,
        cancel: &Cancel,
    ) -> Result<Option<Census>, Cancelled> {
        let Inner::Dump(dump) = &self.inner else { return Ok(None) };
        let Some(loader) = dump.loader() else { return Ok(None) };
        Ok(Some(census_of_dump(loader, heaps, &cancel.census_options())?))
    }

    /// Объекты переписи `census`, на которых можно звать виртуальный метод
    /// `method`, лучшие первыми (rdex `receivers_of`): чья vftable держит
    /// его в слоте, с `this` для вызова. Слоты vftable читаются из памяти
    /// дампа: столько, сколько дал RTTI модуля (`rtti`: vftable → число
    /// слотов), иначе пока слот указывает в исполняемую память образа. PE —
    /// `None`; метод, которого нет ни в одной vftable переписи (не
    /// виртуальный), — отказ по имени.
    pub fn method_receivers(
        &self,
        census: &Census,
        method: u64,
        rtti: &[(u64, usize)],
    ) -> Option<Result<Vec<MethodReceiver>, ReceiversRefusal>> {
        let Inner::Dump(dump) = &self.inner else { return None };
        Some(receivers_of(census, dump.memory(), method, &self.exec, rtti))
    }
}

/// Ширина мира кучи в битах (32, 64).
#[must_use]
pub fn width_bits(width: HeapWidth) -> u64 {
    width.pointer_bytes() * 8
}

/// Строки диагностики образа из обхода куч: отказы уровня мира (нет TEB,
/// не найден список куч) — строка на мир и код; отказы куч — строка на код
/// по всем кучам (сколько раз, в скольких кучах, первый — адресом и
/// кучей); заметки обхода (`PE0167`, …) — строка на код. Код и фраза —
/// rdex (`code()` и `Display`), без разбора вариантов: новый код rdex
/// попадает сюда без правки. Порядок — по коду. Пусто — обход ничего не
/// сказал.
#[must_use]
pub fn heap_diagnostics(heaps: &DumpHeaps) -> Vec<String> {
    let mut out = Vec::new();

    let mut worlds: BTreeMap<(u64, &str), (usize, &HeapRefusal)> = BTreeMap::new();
    for (width, refusal) in &heaps.refusals {
        worlds.entry((width_bits(*width), refusal.code())).or_insert((0, refusal)).0 += 1;
    }
    for ((bits, _), (n, first)) in worlds {
        out.push(format!("heap walk, {bits}-bit world: {first}{}", more_like_it(n)));
    }

    let mut codes: BTreeMap<&str, Group<'_>> = BTreeMap::new();
    for (h, heap) in heaps.heaps.iter().enumerate() {
        for refusal in &heap.refusals {
            let group = codes.entry(refusal.code()).or_insert(Group {
                times: 0,
                heaps: 0,
                last_heap: None,
                first: refusal,
                base: heap.base,
                bits: width_bits(heap.width),
            });
            group.times += 1;
            if group.last_heap != Some(h) {
                group.heaps += 1;
                group.last_heap = Some(h);
            }
        }
    }
    let total = heaps.heaps.len();
    for (code, g) in codes {
        let at = g.first.at.map(|at| format!(" at {at:#x}")).unwrap_or_default();
        out.push(format!(
            "heap walk: {code} {} time(s) in {} of {total} heap(s): {} (first{at} in the {}-bit \
             heap at {:#x})",
            g.times, g.heaps, g.first.reason, g.bits, g.base
        ));
    }

    let mut notes: BTreeMap<&str, (usize, String)> = BTreeMap::new();
    for note in heaps.notes.iter() {
        notes.entry(note.code).or_insert((0, note.to_string())).0 += 1;
    }
    for (n, first) in notes.into_values() {
        out.push(format!("heap walk note: {first}{}", more_like_it(n)));
    }
    out
}

/// Отказы куч с одним кодом: сколько раз, в скольких кучах, первый.
struct Group<'a> {
    times: usize,
    heaps: usize,
    /// Индекс кучи последнего учтённого отказа: кучи идут по порядку.
    last_heap: Option<usize>,
    first: &'a HeapRefusal,
    base: u64,
    bits: u64,
}

/// Хвост строки о `n` одинаковых отказах: пусто у одного.
fn more_like_it(n: usize) -> String {
    if n > 1 { format!("; and {} more like it", n - 1) } else { String::new() }
}
