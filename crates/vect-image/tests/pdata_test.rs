mod pe_fixture;

use pe_fixture::RuntimeFunction;
use vect_image::Image;

#[test]
fn reads_function_bounds_from_the_exception_directory() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
            RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
    assert_eq!(bounds, vec![(base + 0x1000, base + 0x1020), (base + 0x1020, base + 0x1080)]);
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}

#[test]
fn an_image_without_an_exception_directory_yields_nothing() {
    // Ни один x86-образ не несёт `.pdata` — это не пустой случай, а норма для
    // 32-битного мира: функции там ищет спуск.
    let file = pe_fixture::x86().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.function_bounds_slice().is_empty());

    let file = pe_fixture::x86()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(
        image.function_bounds_slice().is_empty(),
        "PE32 has no .pdata even if a directory says so"
    );
    assert!(image.diagnostics().is_empty());
}

#[test]
fn an_entry_whose_end_is_not_past_its_begin_is_dropped() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1000 },
            RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
    assert_eq!(bounds, vec![(image.base() + 0x1020, image.base() + 0x1080)]);
}

#[test]
fn a_directory_that_runs_past_size_of_image_is_dropped_by_name() {
    // Директории, не помещающейся в образ, который она описывает, верить
    // нельзя. Загрузка для анализа (`load_lenient`, F30) образ не закрывает:
    // директория отброшена целиком и названа (`PE0002`), границ `.pdata` нет.
    let mut file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();
    let at = pe_fixture::exception_directory_size_offset();
    file[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let image = Image::open(&file).expect("the image opens without the forged directory");
    assert!(image.function_bounds_slice().is_empty());
    let line = image.diagnostics().iter().find(|d| d.contains("PE0002")).cloned();
    let line = line.unwrap_or_else(|| panic!("{:?}", image.diagnostics()));
    assert!(line.contains("SizeOfImage"), "{line}");
}

#[test]
fn a_table_that_is_not_sorted_is_refused_into_diagnostics_not_read_wrong() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
        ])
        .build();
    let image = Image::open(&file).expect("the image itself is fine");
    assert!(
        image.function_bounds_slice().is_empty(),
        "a table RtlLookupFunctionEntry cannot search is no table"
    );
    let diag = image.diagnostics();
    assert_eq!(diag.len(), 1, "{diag:?}");
    assert!(diag[0].starts_with("exception directory: "), "{diag:?}");
    assert!(diag[0].contains("not sorted by BeginAddress"), "{diag:?}");
}

#[test]
fn a_size_that_is_not_whole_entries_is_refused_into_diagnostics() {
    let mut file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();
    let at = pe_fixture::exception_directory_size_offset();
    file[at..at + 4].copy_from_slice(&16u32.to_le_bytes()); // 12 + 4: не кратно 12, внутри образа
    let image = Image::open(&file).expect("the image itself is fine");
    assert!(image.function_bounds_slice().is_empty());
    let diag = image.diagnostics();
    assert_eq!(diag.len(), 1, "{diag:?}");
    assert!(diag[0].contains("not a multiple of the 12-byte"), "{diag:?}");
}

#[test]
fn verify_exception_directory_size_offset() {
    // Sanity check: the offset calculation in the helper should point to the Size field
    // of the exception directory. Read it from an unmodified fixture with one pdata entry
    // and confirm it reads 12 (one RUNTIME_FUNCTION).
    let file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();

    let offset = pe_fixture::exception_directory_size_offset();
    let size_bytes = &file[offset..offset + 4];
    let size = u32::from_le_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]);

    assert_eq!(size, 12, "exception directory size offset is wrong: expected 12, got {}", size);
}

/// Строки открытия и читателей семян (CAS-1b: семена — лениво,
/// `Image::seed_diagnostics_with`).
fn all_diagnostics(image: &Image) -> String {
    let seeds = image.seed_diagnostics_with(&vect_image::Cancel::none()).expect("no probe");
    image.diagnostics().iter().chain(seeds).cloned().collect::<Vec<_>>().join("\n")
}

/// fuzz `slow-unit` (image_open, 2026-09-23): `.pdata`, отсортированная по
/// `begin`, где каждая запись тянется до конца `.text`. rdex
/// `pointer_tables` декодировал код каждой записи целиком — на 240-КБ входе
/// с 1064 записями ~140 МБ декодирования, 3,5 с в release. С R13 таблица
/// идёт в rdex целиком: он сам декодирует общий код один раз и называет
/// перекрытие — `PE0068`, по находке на запись, свёрнутые у нас в первую и
/// счёт; границы функций (`function_bounds`) — как объявлены.
#[test]
fn overlapping_pdata_entries_go_to_rdex_whole_and_come_back_as_pe0068() {
    let entries: Vec<RuntimeFunction> =
        (0..40).map(|i| RuntimeFunction { begin_rva: 0x1000 + i, end_rva: 0x1100 }).collect();
    let file = pe_fixture::x64().with_text(vec![0xC3; 0x100]).with_pdata(entries).build();
    let image = Image::open(&file).expect("the image itself is fine");
    assert_eq!(image.function_bounds_slice().len(), 40);
    let diag = all_diagnostics(&image);
    assert!(!diag.contains("overlap the entry before them"), "VectRE's own filter is gone: {diag}");
    assert_eq!(diag.matches("PE0068: the entry").count(), 1, "one finding verbatim: {diag}");
    assert!(diag.contains("PE0068: 38 more such finding(s) listed by rdex"), "{diag}");
}

/// Три fuzz `slow-unit` входа (`fuzz/artifacts/image_open`, 245 КБ, 1064
/// записи `.pdata` до конца `.text`): без фильтра VectRE открытие быстрое
/// сторонами rdex (бюджет декодирования по размеру образа, R13; у rdex
/// 6–10 мс, до R13 — 2,6–3,9 с в release), а перекрытие названо `PE0068`
/// с итогом rdex. Предел — с запасом на debug и занятую машину; регрессия
/// R13 в debug — десятки секунд.
/// Входы — локальный каталог fuzz вне git, не корпус: тест идёт всегда,
/// когда они есть, а без них пропускается с причиной (и в строгом режиме
/// ворот — это не обязательный вход). Тест `.pdata` выше создаёт свою
/// фикстуру и этот каталог не читает.
#[test]
fn the_fuzz_slow_units_open_fast_and_name_the_overlap() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/artifacts/image_open");
    let mut inputs: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    inputs.retain(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("slow-unit-")));
    if inputs.is_empty() {
        eprintln!("skipping: {}: no slow-unit inputs (local fuzz artifacts)", dir.display());
        return;
    }
    for p in inputs {
        let started = std::time::Instant::now();
        let image = Image::open_path(&p).expect("a slow unit opens");
        // CAS-1b: семена (таблицы указателей — их `PE0068`) читаются лениво.
        let diag = all_diagnostics(&image);
        let spent = started.elapsed();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        assert!(spent < std::time::Duration::from_secs(5), "{name}: {spent:?}");
        assert_eq!(diag.matches("PE0068: the entry").count(), 1, "{name}: {diag}");
        assert!(diag.contains("more pdata overlap findings under PE0068"), "{name}: {diag}");
        assert!(diag.len() < 8_000, "{name}: the banner stays readable ({} bytes)", diag.len());
    }
}

/// R1: таблица `.pdata`, которую VectRE прочитал и отдал в `ParsedImage`, —
/// та же, что rdex прочёл бы сам: на корпусе контекст ничего не отбрасывает.
#[test]
fn the_parsed_context_discards_nothing_on_the_corpus() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        vect_image::test_input::missing(format_args!("{}: corpus not built", dir.display()));
        return;
    };
    let mut checked = 0;
    for p in entries.flatten().map(|e| e.path()) {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if !(name.contains("-x64-") && name.ends_with(".exe")) {
            continue;
        }
        let image = Image::open_path(&p).expect("a corpus exe opens");
        assert!(
            !image.diagnostics().iter().any(|d| d.contains("rdex discarded")),
            "{name}: {:?}",
            image.diagnostics()
        );
        checked += 1;
    }
    eprintln!("checked {checked} x64 corpus images");
}
