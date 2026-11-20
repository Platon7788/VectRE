//! Семена обнаружения функций по источникам ([`SeedSets`]) — вход обхода
//! [`super::functions`] и раскладки найденного по источникам.

use rdex::facts::{MAX_PDATA_FILLER_RUN, PdataStart, pdata_start};

use crate::{Db, ImageInput, PageSource, SymbolClass, export_names_data, symbol_class};

/// Семена обнаружения [`functions`](super::functions) по источникам. Доверенные — в порядке,
/// в каком они идут в `discover_functions` ([`Self::trusted`]); `checked` —
/// семена-эвристики, которые обход пропускает только через проверку кода.
/// Раскладка найденных функций по источникам в отчёте LOG-1
/// ([`crate::discovery_sources`]) берёт те же списки.
pub(crate) struct SeedSets {
    pub(crate) exports: Vec<u64>,
    pub(crate) entry: Option<u64>,
    /// Таблицы загрузчика, начинающие функцию (в том числе эвристики — они
    /// и в `checked`).
    pub(crate) loader: Vec<u64>,
    /// Эвристики среди `loader` (слоты таблиц указателей).
    pub(crate) pointers: Vec<u64>,
    pub(crate) pdata: Vec<u64>,
    pub(crate) pdb: Vec<u64>,
    /// Тела помощников CRT, сертифицированные rdex (`crt_query`, F30c).
    pub(crate) crt: Vec<u64>,
    /// Начала, которые доказывает карта rdex и не выводит наш обход
    /// (`facts_query::map_seeds`: цели переходников, обработчики `UNWIND_INFO`).
    pub(crate) map: Vec<u64>,
    pub(crate) user: Vec<u64>,
    /// Начала по прологу в исполняемых секциях без единой доверенной
    /// затравки (DUMP-SEED); все — и в `checked`.
    pub(crate) scan: Vec<u64>,
    /// Начала по строгому прологу в секциях с затравками (F24,
    /// `hole_prologue`), по возрастанию: поздние затравки с проверкой кода —
    /// обход берёт их после всех прочих ([`vect_analysis::discover_functions_late`]),
    /// в [`Self::trusted`] и `checked` их нет.
    pub(crate) holes: Vec<u64>,
    pub(crate) checked: Vec<u64>,
}

impl SeedSets {
    /// Доверенные семена одним списком — экспорты, вход, загрузчик, `.pdata`,
    /// пользователь.
    pub(crate) fn trusted(&self) -> Vec<u64> {
        let mut seeds = Vec::with_capacity(
            self.exports.len()
                + 1
                + self.loader.len()
                + self.pdata.len()
                + self.pdb.len()
                + self.crt.len()
                + self.map.len()
                + self.user.len()
                + self.scan.len(),
        );
        seeds.extend_from_slice(&self.exports);
        seeds.extend(self.entry);
        seeds.extend_from_slice(&self.loader);
        seeds.extend_from_slice(&self.pdata);
        seeds.extend_from_slice(&self.pdb);
        seeds.extend_from_slice(&self.crt);
        seeds.extend_from_slice(&self.map);
        seeds.extend_from_slice(&self.user);
        seeds.extend_from_slice(&self.scan);
        seeds
    }
}

/// Семена [`functions`](super::functions) образа (не запрос: читает только входы и
/// [`function_bounds`](super::function_bounds), дешевле обхода на порядки).
pub(crate) fn seed_sets(db: &dyn Db, img: ImageInput) -> SeedSets {
    let image = img.parsed(db);
    // LST-4: экспорт символа данных (vftable `??_7…@@6B@`, RTTI, переменная
    // `?…@@3…`) — не начало функции, даже в исполняемой секции (у дампа
    // `Engine.dll` — 1 144 ложные функции); имя остаётся меткой данных.
    // Решают все имена слота: хоть одно — код, и слот сеется.
    let exports: Vec<u64> = image
        .exports_slice()
        .iter()
        .filter(|e| !export_names_data(e.names()))
        .map(|e| e.addr)
        .collect();
    // LST-4: экспорт, чьё имя ничего не доказывает (не искажено: `DllMain`,
    // `intUCanvasexecDrawText` UE2 — переменная), — семя с проверкой кода,
    // как слот указателя, если начала не назвал и другой источник. Имя
    // искажённое функции (`?f@@YAXXZ`) — доверенное, как прежде.
    let unproven: Vec<u64> = image
        .exports_slice()
        .iter()
        .filter(|e| e.names().all(|n| symbol_class(n) == SymbolClass::Unknown))
        .map(|e| e.addr)
        .collect();
    let entry = image.entry_point();
    // C3: семена из таблиц загрузчика. `GuardCFFunctionTable` перечисляет
    // все функции с взятым адресом (обычно 600–1000 записей на средний
    // MSVC-бинарь). TLS-callbacks, SafeSEH и __try/__finally funclet-ы
    // читает `rdex::pe_seeds` через `Image::seed_entries()`;
    // discover_functions дедуп берёт на себя. Точки возобновления
    // (EH-continuation, long-jump-targets, отделённые сегменты C++ EH) —
    // не начала функций (R7, расхождения 1–2): не сеются
    // (`SeedKind::starts_a_function`). Код за ними обход находит сам — это
    // продолжение функции, куда управление приходит и обычным путём.
    let seeds = crate::cancel::rdex(db, |c| image.seed_entries_with(c));
    let loader_seeds = || seeds.iter().filter(|s| s.kind.starts_a_function());
    let loader: Vec<u64> = loader_seeds().map(|s| s.addr).collect();
    // C4: начала функций из `.pdata` — но НЕ фрагменты с `UNW_FLAG_CHAININFO`
    // (их семя дало бы отдельную функцию вместо продолжения родителя).
    // `discover_functions` больше не авто-сеет из `bounds`, поэтому этот
    // extend теперь обязателен. R7 расхождение 4: `BeginAddress` внутри
    // `int3`-заполнителя сеется с первого байта после него, запись из одного
    // заполнителя — не сеется вовсе (`pdata_start`, правило rdex); границы
    // остаются как объявлены. RV-B (2): RVA записи — от базы её модуля
    // (`Image::module_at`), не от `image.base()`: у дампа это база первого
    // модуля списка, и записи модулей ниже него прежде молча терялись.
    let pdata: Vec<u64> = image
        .function_bounds_slice()
        .iter()
        .filter(|b| b.parent.is_none())
        .filter_map(|b| pdata_seed(image, b))
        .collect();
    // B9b: пользовательские семена «Make function here». В исполняемых
    // секциях (defense-in-depth: битый `.vectre` не должен уронить
    // discovery на чтении данных); дедуп берёт на себя `discover_functions`.
    let user: Vec<u64> =
        img.user_seeds(db).iter().copied().filter(|&addr| image.is_executable(addr)).collect();
    // ANA-5: семена-эвристики (слоты таблиц указателей) — только через
    // проверку кода в discovery, если адреса нет ни в одном доверенном
    // источнике выше.
    let pointers: Vec<u64> =
        loader_seeds().filter(|s| s.kind.needs_code_check()).map(|s| s.addr).collect();
    let symbols = crate::pdb_function_symbols(db, img);
    let mut pdb: Vec<u64> = symbols.iter().map(|f| f.addr).collect();
    pdb.sort_unstable();
    pdb.dedup();
    let procedures: std::collections::BTreeSet<_> =
        symbols.iter().filter(|f| f.len > 0).map(|f| f.addr).collect();
    let mut sets = SeedSets {
        exports,
        entry,
        loader,
        pointers,
        pdata,
        pdb,
        crt: crate::crt_query::crt_bodies(db, img).to_vec(),
        map: crate::facts_query::map_seeds(db, img),
        user,
        scan: Vec::new(),
        holes: Vec::new(),
        checked: Vec::new(),
    };
    let mut checked = sets.pointers.clone();
    checked.extend(unproven);
    checked.extend(
        symbols.iter().filter(|f| f.len == 0 && !procedures.contains(&f.addr)).map(|f| f.addr),
    );
    if !checked.is_empty() {
        // `seed_entries` без дублей по адресу, так что адрес семени-эвристики
        // встречается в доверенных семенах ещё раз, только если его назвал
        // другой источник (экспорт, вход, `.pdata`, загрузчик, пользователь).
        checked.sort_unstable();
        let mut hits: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
        for a in sets.trusted().iter().filter(|a| checked.binary_search(a).is_ok()) {
            *hits.entry(*a).or_default() += 1;
        }
        checked.retain(|a| hits.get(a).copied().unwrap_or(0) <= 1);
        checked.dedup();
    }
    // Доказательство затравки — семя без проверки кода: слот таблицы
    // указателей или неискажённый экспорт, которых проверка ещё может
    // отвергнуть, секцию затравленной не делают.
    let mut firm: Vec<u64> =
        sets.trusted().into_iter().filter(|a| checked.binary_search(a).is_err()).collect();
    // RGN-2: регион кода папки дампа затравлен своим первым байтом (семя с
    // проверкой кода) и адресами, о которых спросил код модулей; началами
    // по прологу его не прочёсывают — точность важнее полноты, как у одного
    // региона, открытого отдельно (RGN-3).
    firm.extend(
        image
            .seed_entries_with(&db.rdex_cancel())
            .unwrap_or_else(|_| crate::cancel::unwind(db))
            .iter()
            .filter(|s| s.kind == vect_image::SeedKind::RegionStart)
            .map(|s| s.addr),
    );
    sets.scan = seedless_scan(db, img, &firm);
    sets.holes = crate::hole_scan::hole_scan(db, img, &sets);
    checked.extend_from_slice(&sets.scan);
    checked.sort_unstable();
    checked.dedup();
    sets.checked = checked;
    sets
}

/// DUMP-SEED: кандидаты в начала функций в исполняемых секциях, куда не
/// ведёт ни одна доверенная затравка без проверки кода (`trusted`). Так бывает у образа, чей
/// вход затёр протектор (антидамп): 32-битный exe без `.pdata` и экспортов
/// иначе даёт ноль функций. У обычного образа в каждой секции кода есть
/// затравка — список пуст, и обнаружение не меняется. Каждый кандидат идёт
/// через проверку кода (`checked`), с бюджетом спуска
/// `vect_analysis::SANE_INSNS_MAX`.
fn seedless_scan(db: &dyn Db, img: ImageInput, trusted: &[u64]) -> Vec<u64> {
    let image = img.parsed(db);
    let mut trusted = trusted.to_vec();
    trusted.sort_unstable();
    let code = PageSource::new(db, img);
    let mut out = Vec::new();
    for s in image.sections().iter().filter(|s| s.executable && s.start < s.end) {
        let i = trusted.partition_point(|&a| a < s.start);
        if trusted.get(i).is_some_and(|&a| a < s.end) {
            continue;
        }
        out.extend(vect_analysis::seedless_starts(&code, image.bits(), s.start, s.end));
    }
    out
}

/// Сколько байт записи `.pdata` смотрит [`pdata_seed`]: заполнитель у rdex —
/// не длиннее [`MAX_PDATA_FILLER_RUN`] байт, а запись длиннее окна из одного
/// заполнителя не бывает (у rdex самая длинная такая — 8 байт на Chromium
/// x64). Окно ограничивает и цену враждебной `.pdata`: `pdata_start` rdex
/// без окна декодирует `nop` до конца записи.
const PDATA_START_WINDOW: u64 = 256;
const _: () = assert!(PDATA_START_WINDOW > MAX_PDATA_FILLER_RUN as u64);

/// Семя первичной записи `.pdata` `b` (R7, расхождение 4): правило rdex
/// `pdata_start` (фасад, R15) — начало после `int3`-заполнителя, `None` у
/// записи из одного заполнителя. Правилу нужны RVA записи — от базы
/// модуля, которому она принадлежит (RV-B, находка 2). Запись, которую не
/// отнести ни к модулю, ни к 32-битному RVA, или чьих байт нет, сеется как
/// объявлена: не теряется молча.
fn pdata_seed(image: &vect_image::Image, b: &vect_image::FunctionBounds) -> Option<u64> {
    let declared = Some(b.start);
    let Some(base) = image.module_at(b.start).map(|m| m.base) else { return declared };
    let (Ok(begin), Ok(end)) = (u32::try_from(b.start - base), u32::try_from(b.end - base)) else {
        return declared;
    };
    let Ok(len) = usize::try_from((b.end - b.start).min(PDATA_START_WINDOW)) else {
        return declared;
    };
    let Some(code) = image.bytes_at(b.start, len) else { return declared };
    match pdata_start(&code, begin, end, image.bits() == 64) {
        PdataStart::AllFiller => None,
        PdataStart::AfterFiller { start, .. } => base.checked_add(u64::from(start)).or(declared),
        _ => declared,
    }
}
