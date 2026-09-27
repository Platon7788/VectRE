//! LOG-1: факты образа для отчёта о времени анализа (`vect-perf`) — одни на
//! UI, CLI и сервер: что открыто и откуда взялись найденные функции.

use crate::queries::{functions, seed_sets};
use crate::{Db, ImageInput};

/// Разобранный образ для отчёта об открытии: вид, разрядность, секции
/// (у дампа — регионы памяти), модули и сколько образов модулей дампа
/// прочитано с диска (`MiniDumpNormal`, EXT-1).
#[must_use]
pub fn open_stats(image: &vect_image::Image) -> vect_perf::ParsedStats {
    let meta = image.dump_meta();
    vect_perf::ParsedStats {
        kind: if meta.is_some() { vect_perf::ImageKind::Dump } else { vect_perf::ImageKind::Pe },
        bits: image.bits(),
        sections: image.sections().len(),
        modules: image.modules().len(),
        disk_modules: meta
            .map_or(0, |m| m.headerless_modules.iter().filter(|h| h.from_disk).count()),
    }
}

/// Найденные функции ([`functions`]) по источнику, назвавшему начало:
/// каждая — в первом по доверию ряду, где её адрес есть (`.pdata`, экспорт,
/// вход, таблицы загрузчика, пользователь, слоты указателей), остальные
/// нашёл обход по вызовам. Сумма рядов — число функций.
///
/// Зовётся после discovery: список — из мемо, семена — из входов; цена —
/// сортировка семян и двоичный поиск на функцию, миллисекунды.
#[must_use]
pub fn discovery_sources(db: &dyn Db, img: ImageInput) -> vect_perf::SourceCounts {
    let sets = seed_sets(db, img);
    let sorted = |mut v: Vec<u64>| {
        v.sort_unstable();
        v.dedup();
        v
    };
    let pdata = sorted(sets.pdata);
    let exports = sorted(sets.exports);
    let pointers = sorted(sets.pointers);
    let loader =
        sorted(sets.loader.into_iter().filter(|a| pointers.binary_search(a).is_err()).collect());
    let user = sorted(sets.user);
    let has = |v: &[u64], a: &u64| v.binary_search(a).is_ok();
    let mut c = vect_perf::SourceCounts::default();
    for a in functions(db, img) {
        let row = if has(&pdata, a) {
            &mut c.pdata
        } else if has(&exports, a) {
            &mut c.exports
        } else if sets.entry == Some(*a) {
            &mut c.entry
        } else if has(&loader, a) {
            &mut c.loader
        } else if has(&user, a) {
            &mut c.user
        } else if has(&pointers, a) {
            &mut c.pointers
        } else {
            &mut c.calls
        };
        *row += 1;
    }
    c
}
