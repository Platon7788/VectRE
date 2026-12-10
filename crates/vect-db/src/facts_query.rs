//! Факты rdex как запросы (R7, план rdex-интеграции §7.3 P7.1).
//!
//! [`function_map`] — `rdex::facts::FunctionMap` образа: начала функций,
//! экстенты, фрагменты, имена с источником и доказательства, которые rdex
//! читает из таблиц файла. **Только чтение**: обнаружение VectRE его пока не
//! потребляет (это P7.3), имена из него — [`crate::rdex_names`] (P7.2, свёртка `fold_names`).
//!
//! Запрос, а не поле входа: `parsed` неизменяем (`Durability::HIGH`),
//! патчи живут в страницах и на факты файла не влияют, а ленивость
//! избавляет открытие от сборки карты (0,5 с на mshtml.dll, 8,6 с на
//! msedge.dll), пока у неё нет потребителя в UI. Сборка отменяема (R8):
//! дверь `of_parsed_with` спрашивает пробу базы (`crate::cancel`) — флаг
//! задания (закрытая вкладка), локальную отмену salsa, ожидающую запись
//! (патч в другом клоне), — и отказ становится отменой salsa: memo нет,
//! следующий вызов строит карту заново. `Eq` карты («те же факты», без
//! диагностики) позволяет salsa сохранить старое значение, если пересчёт
//! дал то же.

use std::sync::Arc;

use rdex::facts::{EntryKind, Evidence, FunctionMap};

use crate::{Db, ImageInput};

/// Карта функций rdex для PE-файла; `None` у дампа (карта строится по
/// файлу, `of_mapped_memory` для модулей дампа — P7.4).
///
/// Одно чтение: `FunctionMap::of_parsed_with` берёт `.pdata`, экспорты,
/// импорты с заметками и отложенные импорты из директорий, которые
/// `open_pe` уже прочитал ([`vect_image::Image::function_map`]); rdex
/// обещает ту же карту (`==` и отпечаток), что `FunctionMap::of`
/// (FACADE2 B1), и без пробы — ту же, что дверь без опций (R8).
#[salsa::tracked(returns(ref))]
pub fn function_map(db: &dyn Db, img: ImageInput) -> Option<Arc<FunctionMap>> {
    crate::cancel::rdex(db, |cancel| img.parsed(db).function_map(cancel)).map(Arc::new)
}

/// Версия формата [`discovery_facts`]: меняется — все сохранённые индексы
/// функций считаются устаревшими. Двигается и тогда, когда при тех же фактах
/// меняется ответ обнаружения: 2 — RV-B (2), семена `.pdata` модулей дампа
/// ниже первого модуля списка больше не теряются.
const DISCOVERY_FACTS_FORMAT: &str = "discovery-facts/3";

/// Отпечаток фактов rdex, из которых `queries::functions` и свёртка имён
/// строят список функций образа (P7.4, план rdex-интеграции §7.3): точка
/// входа, семена таблиц загрузчика и таблиц указателей
/// (`Image::seed_entries`), границы `.pdata`, экспорты, импорты (модель
/// noreturn читает их имена), и `FACTS_VERSION`. Входит в штамп
/// сохранённого индекса функций (`vect_project::FunctionIndex::facts`):
/// обновление rdex, которое меняет эти факты при том же файле, само
/// делает индекс устаревшим.
///
/// Текста демангера (классы RTTI в именах rdex `Foo::vftable[N]`) здесь
/// нет и быть не должно: из индекса берутся только адреса, имя строки —
/// заново из источников при загрузке (RV-H H3, `worker::discovery::cached_rows`), так
/// что смена демангера rdex (UND-1, `rdex-undname`) индекс не портит и не
/// требует пересчёта обнаружения. Когда сюда войдёт
/// `FunctionMap::fingerprint` (ниже), в штамп войдут и имена классов
/// RTTI — их текст демангера rdex хеширует; смена написания тогда один
/// раз пересчитает индекс, это цена, а не ошибка.
///
/// Не карта rdex: строить `FunctionMap` (секунды на большом образе) ради
/// штампа, пока обнаружение её не потребляет (P7.3), незачем. Когда P7.3
/// переключит семена на карту, сюда войдёт `FunctionMap::fingerprint`
/// вместо `seed_entries`. Семена читаются лениво (CAS-1b, таблицы
/// указателей — до секунды на большом образе); отпечаток — продукт кэша
/// анализа, так что у переоткрытия с кэшем ради штампа их не читают.
#[must_use]
pub fn discovery_facts(db: &dyn Db, img: ImageInput) -> String {
    crate::cache::serve::<crate::cache::products::DiscoveryFacts>(db, img, 0, || {
        discovery_facts_compute(db, img)
    })
}

/// Тело [`discovery_facts`] — без кэша (самопроверка зовёт его напрямую).
pub(crate) fn discovery_facts_compute(db: &dyn Db, img: ImageInput) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;

    struct Hasher(sha2::Sha256);
    impl std::fmt::Write for Hasher {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0.update(s.as_bytes());
            Ok(())
        }
    }
    let image = img.parsed(db);
    let mut h = Hasher(sha2::Sha256::new());
    // `Debug` — полная и однозначная запись полей; поле, добавленное в
    // структуру, меняет отпечаток — индекс пересчитается один раз, что
    // безопаснее, чем пропустить новый факт.
    let _ = write!(
        h,
        "{DISCOVERY_FACTS_FORMAT}\nfacts {}\nbits {}\nbase {:#x}\nentry {:?}\nseeds {:?}\nbounds {:?}\nexports {:?}\nimports {:?}",
        rdex::facts::FACTS_VERSION,
        image.bits(),
        image.base(),
        image.entry_point(),
        image.seed_entries(),
        image.function_bounds_slice(),
        image.exports_slice(),
        image.imports_slice(),
    );
    // PDB now contributes starts and names. Changing its contents must
    // invalidate persisted function rows, including a missing -> present PDB.
    if let Some(digest) = crate::pdb_query::pdb_fingerprint(db, img) {
        h.0.update(b"\naccepted-pdb\n");
        h.0.update(digest);
    }
    // SYM-2: имена из PDB модулей дампа — в строках функций; их появление
    // (скачали, положили в хранилище) тоже меняет отпечаток.
    if !image.module_symbols().is_empty() {
        h.0.update(b"\nmodule-symbols\n");
        for s in image.module_symbols() {
            h.0.update(s.addr.to_le_bytes());
            h.0.update(s.name.as_bytes());
            h.0.update([0]);
        }
    }
    let digest = h.0.finalize();
    let mut out = String::with_capacity(DISCOVERY_FACTS_FORMAT.len() + 65);
    out.push_str(DISCOVERY_FACTS_FORMAT);
    out.push(':');
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Начала функций, которые карта rdex доказывает, а наше обнаружение само
/// не выводит, — затравки обнаружения (источник `rdex_map`), по
/// возрастанию:
///
/// - `JumpThunkTarget` — цель, к которой предложение (вызов) пришло через
///   прямой переходник `jmp`. На x86 без `.pdata` у хвостового перехода в
///   функцию за заполнителем нет нашего правила (`discovery.rs`, источник
///   4): lua x86 `/O2` `checkcontrol`, `luaE_warning`. Сверка карты с PDB
///   корпуса — 47 из 47 в PDB; отложенная проверка rdex (FACTS 30, S4) —
///   4 ложных из 15 906.
/// - `Seed(ExceptionHandler)` — языковой обработчик, который называет
///   `UNWIND_INFO` (x64): у MSVC это часто переходник
///   `jmp [__imp___C_specific_handler]`, к которому не ведёт ни вызов, ни
///   таблица загрузчика (45 образцов корпуса, все в PDB).
///
/// Начала по перемещённому указателю (`RelocatedPointer`) здесь нет: у
/// clang-cl `/INCREMENTAL` их точность ниже порога (FACTS 30, S4), и наш
/// обход с проверкой кода их и так находит.
#[must_use]
pub fn map_seeds(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let Some(map) = function_map(db, img) else { return Vec::new() };
    let base = img.parsed(db).base();
    let mut out: Vec<u64> = map
        .functions()
        .iter()
        .filter(|f| {
            f.evidence.iter().any(|e| {
                matches!(
                    e,
                    Evidence::JumpThunkTarget { .. } | Evidence::Seed(EntryKind::ExceptionHandler)
                )
            })
        })
        .map(|f| base + u64::from(f.start))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}
