//! Host-oracle: тот же приём, что в `rdex/tests/pe_image_host_oracle.rs`.
//! Проверяет не эталонное значение, а то, что на настоящих образах ничего не
//! разваливается и результат правдоподобен. Синтетическая фикстура этого
//! доказать не может — у неё три секции и одна инструкция.

use std::path::Path;

use vect_analysis::{AllReturn, FunctionChunks, discover_functions, recover_cfg, recover_cfg_in};
use vect_db::queries::{Function, cfg};
use vect_disasm::Disassembler;
use vect_image::Image;

/// Небольшие системные DLL, присутствующие на любой современной Windows.
const SAMPLES_64: &[&str] =
    &[r"C:\Windows\System32\wintrust.dll", r"C:\Windows\System32\netapi32.dll"];
const SAMPLES_32: &[&str] = &[r"C:\Windows\SysWOW64\wintrust.dll"];

/// Прогнать оракул на одном образе. Возвращает `false`, если образа на хосте
/// нет: отдельный отсутствующий сэмпл — законный пропуск, а вот прогон, где не
/// нашлось *ни одного*, обязан провалиться, а не молча позеленеть.
fn check(path: &str) -> bool {
    if !Path::new(path).exists() {
        vect_image::test_input::missing(format_args!("{path}: not present on this host"));
        return false;
    }
    let file = std::fs::read(path).expect("readable");
    let image = Image::open(&file).expect("a system DLL is a valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");

    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
    let mut seeds: Vec<u64> = image.exports_slice().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());
    // C4: `discover_functions` больше не авто-сеет из `bounds`, чтобы
    // фрагменты-цепочки (`UNW_FLAG_CHAININFO`) не становились отдельными
    // функциями. Здесь фильтрация не нужна — тест берёт всё, что видит
    // компилятор.
    seeds.extend(
        image.function_bounds_slice().iter().filter(|b| b.parent.is_none()).map(|b| b.start),
    );

    let functions = discover_functions(&image, &dis, &seeds, &bounds);
    assert!(
        functions.len() > 50,
        "{path}: found only {} functions, which is not plausible",
        functions.len()
    );

    // CFG первых полусотни функций строится и непуст.
    for &start in functions.iter().take(50) {
        let limit = bounds.iter().find(|(b, _)| *b == start).map(|(_, e)| *e);
        let cfg = recover_cfg(&image, &dis, start, limit);
        assert!(!cfg.is_empty(), "{path}: empty CFG at {start:#x}");
    }

    true
}

#[test]
fn x64_system_dlls_yield_plausible_function_sets() {
    let checked = SAMPLES_64.iter().filter(|p| check(p)).count();
    assert!(
        checked > 0,
        "none of the x64 samples were present — the oracle proved nothing: {SAMPLES_64:?}"
    );
}

#[test]
fn x86_system_dlls_yield_plausible_function_sets() {
    // На x86 `.pdata` нет — весь набор приходит из экспортов и спуска. Это тот
    // путь, которым пойдёт половина целевых образов.
    let checked = SAMPLES_32.iter().filter(|p| check(p)).count();
    assert!(
        checked > 0,
        "none of the x86 samples were present — the oracle proved nothing: {SAMPLES_32:?}"
    );
}

/// С A4 подкоманда `cfg` берёт граф из базы. Печатать она обязана то же,
/// что печатала по ядру напрямую: обе строки — из той же функции печати,
/// на входной функции notepad64, и сравниваются целиком. Прямой путь — с
/// теми же пределами функции, что у базы ([`FunctionChunks`]): куски
/// `.pdata` её, переход на начало чужой функции (найденной или записи
/// `.pdata`) — хвост (вход notepad кончается `jmp
/// __scrt_common_main_seh`); и на первой многоблочной.
#[test]
fn cfg_through_the_database_prints_what_the_direct_path_printed() {
    let path = r"C:\Windows\System32\notepad.exe";
    if !Path::new(path).exists() {
        vect_image::test_input::missing(format_args!("{path}: not present on this host"));
        return;
    }
    let file = std::fs::read(path).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let entry = image.entry_point().expect("у exe есть точка входа");
    let bounds = image.function_bounds_slice();
    let chunks =
        FunctionChunks::new(bounds.iter().filter_map(|b| b.parent.map(|p| (p, b.start, b.end))))
            .with_entries(bounds.iter().map(|b| b.start));
    let (db, img) = vect_db::open(&file).expect("valid PE");
    // Стопы хвостовых вызовов — найденные функции и начала `.pdata`
    // (`tail_stop_starts`).
    let mut stops: Vec<u64> = vect_db::queries::functions(&db, img).clone();
    stops.extend(bounds.iter().map(|b| b.start));
    stops.sort_unstable();
    stops.dedup();
    let both = |start: u64| {
        let limit = bounds.iter().find(|b| b.start == start).map(|b| b.end);
        let extent = chunks.extent(start, limit).tail_calls_at(start, &stops);
        let direct =
            recover_cfg_in(&image, &dis, start, extent, &AllReturn, &|| false).expect("без отмены");
        let direct = vect_print::cfg(start, &direct);
        let through_db = vect_print::cfg(start, cfg(&db, img, Function::new(&db, start)));
        (direct, through_db)
    };
    let (direct, through_db) = both(entry);
    assert_eq!(through_db, direct);
    // Вход notepad — `call; jmp` в CRT: один блок. Многоблочная функция —
    // первая первичная запись `.pdata` больше чем в два блока.
    let big = bounds
        .iter()
        .filter(|b| b.parent.is_none())
        .map(|b| both(b.start))
        .find(|(direct, _)| direct.lines().count() > 3)
        .expect("в notepad есть функция больше чем в два блока");
    assert_eq!(big.1, big.0);
}

/// Строка времени в переписи SSA печатается только когда время передано:
/// у MCP-сервера времени нет, и `None` обязан ту строку опустить, а `Some`
/// — напечатать. Task 4 отфильтровывает именно её при зеркальном сравнении.
#[test]
fn ssa_census_omits_the_time_line_without_an_elapsed() {
    use std::time::Duration;

    use vect_db::SsaCensus;

    let c = SsaCensus::default();
    let without = vect_print::ssa_census("образ", 64, &c, None);
    assert!(!without.contains("время"), "без времени строки времени быть не должно:\n{without}");

    let with = vect_print::ssa_census("образ", 64, &c, Some(Duration::from_secs_f64(1.5)));
    assert!(with.contains("  время 1.5 с"), "со временем строка времени обязана быть:\n{with}");
}
