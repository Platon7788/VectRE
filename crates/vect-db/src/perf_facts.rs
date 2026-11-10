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
    let mut c = vect_perf::SourceCounts::default();
    for (_, source) in function_sources(db, img) {
        let row = match source {
            FunctionSource::Pdata => &mut c.pdata,
            FunctionSource::Pdb => &mut c.pdb,
            FunctionSource::Export => &mut c.exports,
            FunctionSource::Entry => &mut c.entry,
            FunctionSource::Loader => &mut c.loader,
            FunctionSource::User => &mut c.user,
            FunctionSource::Pointer => &mut c.pointers,
            FunctionSource::Crt => &mut c.crt,
            FunctionSource::RdexMap => &mut c.map,
            FunctionSource::Scan => &mut c.scan,
            FunctionSource::Holes => &mut c.holes,
            FunctionSource::Call => &mut c.calls,
        };
        *row += 1;
    }
    c
}

/// Кто назвал начало найденной функции (LST-3: «откуда эта функция» рядом
/// с каждой функцией, а не только числом в отчёте) — первый по доверию.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FunctionSource {
    /// Запись `.pdata` (x64).
    Pdata,
    /// Соответствующий образу PDB (процедура или function public).
    Pdb,
    /// Экспорт.
    Export,
    /// Точка входа образа.
    Entry,
    /// Таблицы загрузчика (CFG, TLS, SafeSEH, …).
    Loader,
    /// «Сделать функцию здесь» пользователя.
    User,
    /// Тело помощника CRT, сертифицированное rdex по поведению (проба
    /// стека или alloca, проверка куки /GS, её отчёт о сбое — R22, F30c).
    Crt,
    /// Начало, которое доказывает карта функций rdex и не выводит наш обход:
    /// цель прямого переходника (хвостовой `jmp` на x86 без `.pdata`),
    /// языковой обработчик `UNWIND_INFO`.
    RdexMap,
    /// Слот таблицы указателей (эвристика с проверкой кода).
    Pointer,
    /// Начало по прологу в коде, куда не ведёт ни одна затравка (эвристика с
    /// проверкой кода, DUMP-SEED).
    Scan,
    /// Начало по строгому прологу, до которого обход не дошёл, или функция,
    /// видная лишь из такого (F24, `hole_prologue`; эвристика с проверкой
    /// кода).
    Holes,
    /// Обход: цель вызова или перехода из уже найденной функции.
    Call,
}

impl FunctionSource {
    /// Ключ для отчётов и JSON.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Pdata => "pdata",
            Self::Pdb => "pdb",
            Self::Export => "export",
            Self::Entry => "entry",
            Self::Loader => "loader",
            Self::User => "user",
            Self::Crt => "crt_helper",
            Self::RdexMap => "rdex_map",
            Self::Pointer => "pointer",
            Self::Scan => "scan",
            Self::Holes => "hole_prologue",
            Self::Call => "call",
        }
    }
}

/// Источник каждой найденной функции ([`functions`]), в их порядке: каждая —
/// в первом по доверию ряду, где её адрес есть (`.pdata`, экспорт, вход,
/// таблицы загрузчика, пользователь, слоты указателей), остальные нашёл
/// обход по вызовам. Цена — как у [`discovery_sources`].
#[must_use]
pub fn function_sources(db: &dyn Db, img: ImageInput) -> Vec<(u64, FunctionSource)> {
    let sets = seed_sets(db, img);
    let sorted = |mut v: Vec<u64>| {
        v.sort_unstable();
        v.dedup();
        v
    };
    let pdata = sorted(sets.pdata);
    let pdb = sorted(sets.pdb);
    let exports = sorted(sets.exports);
    let pointers = sorted(sets.pointers);
    let crt = sorted(sets.crt);
    let map = sorted(sets.map);
    let scan = sorted(sets.scan);
    let holes = crate::queries::hole_functions(db, img);
    let loader =
        sorted(sets.loader.into_iter().filter(|a| pointers.binary_search(a).is_err()).collect());
    let user = sorted(sets.user);
    let has = |v: &[u64], a: &u64| v.binary_search(a).is_ok();
    functions(db, img)
        .iter()
        .map(|a| {
            let source = if has(&pdata, a) {
                FunctionSource::Pdata
            } else if has(&exports, a) {
                FunctionSource::Export
            } else if sets.entry == Some(*a) {
                FunctionSource::Entry
            } else if has(&loader, a) {
                FunctionSource::Loader
            } else if has(&user, a) {
                FunctionSource::User
            } else if has(&pdb, a) {
                FunctionSource::Pdb
            } else if has(&crt, a) {
                FunctionSource::Crt
            } else if has(&map, a) {
                FunctionSource::RdexMap
            } else if has(&pointers, a) {
                FunctionSource::Pointer
            } else if has(&scan, a) {
                FunctionSource::Scan
            } else if has(holes, a) {
                FunctionSource::Holes
            } else {
                FunctionSource::Call
            };
            (*a, source)
        })
        .collect()
}
