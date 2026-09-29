mod pe_fixture;

use pe_fixture::Export;
use vect_image::Image;

#[test]
fn reads_named_exports_with_their_addresses() {
    let file = pe_fixture::x64()
        .with_exports(vec![
            Export::code("parse_header", 0x1000),
            Export::code("free_header", 0x1040),
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();

    let exports = image.exports_slice();
    assert_eq!(exports.len(), 2);
    assert_eq!(exports[0].name, "parse_header");
    assert_eq!(exports[0].addr, base + 0x1000);
    assert_eq!(exports[0].ordinal, 1);
    assert_eq!(exports[1].name, "free_header");
    assert_eq!(exports[1].addr, base + 0x1040);
    assert_eq!(exports[1].ordinal, 2);
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}

#[test]
fn an_image_without_an_export_directory_yields_nothing() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.exports_slice().is_empty());
    assert!(image.diagnostics().is_empty());
}

#[test]
fn an_ordinal_only_slot_is_named_ord_n_and_exports_are_sorted_by_ordinal() {
    // Слот 0 без имени → `ord_1`; именованный слот 1 → ординал 2. Порядок —
    // по ординалу, не «именованные сначала».
    let file = pe_fixture::x64()
        .with_exports(vec![Export::code("", 0x1000), Export::code("named", 0x1040)])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let names: Vec<(String, u16)> =
        image.exports_slice().iter().map(|e| (e.name.clone(), e.ordinal)).collect();
    assert_eq!(names, vec![("ord_1".to_string(), 1), ("named".to_string(), 2)]);
}

#[test]
fn a_forwarder_is_skipped_and_the_rest_are_kept() {
    let file = pe_fixture::x64()
        .with_exports(vec![
            Export::code("real", 0x1000),
            Export::forward("Forwarded", "OTHER.dll.Target"),
            Export::code("also_real", 0x1040),
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();
    let got: Vec<(String, u64, u16)> =
        image.exports_slice().iter().map(|e| (e.name.clone(), e.addr, e.ordinal)).collect();
    assert_eq!(
        got,
        vec![("real".to_string(), base + 0x1000, 1), ("also_real".to_string(), base + 0x1040, 3)],
        "forwarder (ordinal 2) is not code and must not become a seed"
    );
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}

#[test]
fn a_zero_address_slot_is_a_hole_not_an_export() {
    let file = pe_fixture::x64()
        .with_exports(vec![Export::code("real", 0x1000), Export::code("hole", 0)])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let names: Vec<String> = image.exports_slice().iter().map(|e| e.name.clone()).collect();
    assert_eq!(names, vec!["real".to_string()]);
}

#[test]
fn an_export_directory_too_small_to_be_one_is_named_in_diagnostics_not_fatal() {
    let mut file = pe_fixture::x64().with_exports(vec![Export::code("real", 0x1000)]).build();
    let at = pe_fixture::export_directory_size_offset();
    file[at..at + 4].copy_from_slice(&16u32.to_le_bytes());
    let image =
        Image::open(&file).expect("a directory the code does not need must not close the image");
    assert!(image.exports_slice().is_empty());
    let diag = image.diagnostics();
    // C3 добавил чтение семян загрузчика (`rdex::pe_seeds`), которое
    // тоже проходит через директорию экспортов; на битой директории
    // оба читателя пишут по строке — «export directory: …» и
    // «seeds: … export …». Обе жалобы на одну причину — это
    // нормально: пользователь видит, что сломанная директория
    // задевает и общий список экспортов, и sead-подсистему.
    assert!(diag.iter().any(|d| d.starts_with("export directory: ")), "{diag:?}");
    assert!(diag.iter().any(|d| d.contains("smaller than IMAGE_EXPORT_DIRECTORY")), "{diag:?}");
}

/// F12 (rdex 12): таблицы имён и ординалов экспорта, уходящие в заполнение
/// нулями, rdex читает до нулей, а дальше считает (заметка `PE1014`); у
/// слотов в нулях имя по указателю 0 — `MZ`, как читает хост. VectRE отдаёт
/// ровно то, что читает фасад, и не падает.
///
/// F14 (rdex 14, R25 item 3): `MZ` падает на слот 0 вторым именем — прежде
/// оставалось последнее (`MZ`) и терялось `parse_header`; теперь главное —
/// `parse_header`, `MZ` — псевдоним, а `PE1014` виден в диагностике.
#[test]
fn export_names_in_zero_fill_are_what_rdex_reads() {
    let mut file =
        pe_fixture::x64().with_exports(vec![Export::code("parse_header", 0x1000)]).build();
    // NumberOfNames: 0x300 — таблица имён (0xC00 байт) и ординалов выходят
    // из 0x200 байт сырых данных `.edata` в её нули.
    let edata_raw = 0x400 + 2 * 0x200;
    pe_fixture::write32(&mut file, edata_raw + 24, 0x300);
    let pe = rdex::facts::PeImage::load(&file).expect("valid fixture");
    let rdex_exports = rdex::facts::read_pe_exports_typed(&pe).expect("exports read");
    let image = Image::open(&file).expect("the image opens");
    assert_eq!(image.exports_slice().len(), rdex_exports.len());
    let first = &image.exports_slice()[0];
    assert_eq!(first.names().collect::<Vec<_>>(), rdex_exports[0].names().collect::<Vec<_>>());
    assert_eq!(first.name, "parse_header", "the name before the zero fill stays primary");
    assert!(first.is_named("MZ"), "{:?}", first.aliases);
    let diag = image.diagnostics();
    assert!(diag.iter().any(|d| d.starts_with("export directory: PE1014: ")), "{diag:?}");
}

/// F14 (rdex 14): две записи таблицы имён на один слот — один экспорт:
/// главное имя — первое в порядке таблицы, остальные — псевдонимы;
/// `names()` / `is_named` видят все. Прежде rdex оставлял последнее имя и
/// терял остальные.
#[test]
fn a_slot_named_twice_is_one_export_with_its_first_name_and_an_alias() {
    let file = pe_fixture::x64()
        .with_exports(vec![Export::code("Alpha", 0x1000), Export::code("other", 0x1040)])
        .with_export_alias(0, "Beta")
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();
    let exports = image.exports_slice();
    assert_eq!(exports.len(), 2, "one export a slot, not a name");
    assert_eq!(exports[0].name, "Alpha", "the first name in table order");
    assert_eq!(exports[0].aliases, vec!["Beta".to_string()]);
    assert_eq!(exports[0].addr, base + 0x1000);
    assert_eq!(exports[0].names().collect::<Vec<_>>(), vec!["Alpha", "Beta"]);
    assert!(exports[0].is_named("Beta") && exports[0].is_named("Alpha"));
    assert!(exports[1].aliases.is_empty());
    assert!(!exports[1].is_named("Beta"));
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
    // Столько же имён, сколько у rdex.
    let pe = rdex::facts::PeImage::load(&file).expect("valid fixture");
    let rdex_exports = rdex::facts::read_pe_exports_typed(&pe).expect("exports read");
    assert_eq!(rdex_exports[0].names().collect::<Vec<_>>(), vec!["Alpha", "Beta"]);
}

/// F14: заметки обхода экспорта — в `Image::diagnostics`, с кодом rdex, в
/// формате заметок релокаций (F12b): запись таблицы имён, повторяющая
/// предыдущую (тот же указатель, тот же ординал), — `PE1016`, псевдонимом
/// не становится.
#[test]
fn a_repeated_name_entry_is_a_pe1016_line_in_diagnostics() {
    let file = pe_fixture::x64()
        .with_exports(vec![Export::code("Alpha", 0x1000), Export::code("other", 0x1040)])
        .with_export_name_repeats(2)
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let exports = image.exports_slice();
    assert_eq!(exports[0].name, "Alpha");
    assert!(exports[0].aliases.is_empty(), "a repeat is no alias: {:?}", exports[0].aliases);
    assert_eq!(exports[1].name, "other");
    let pe = rdex::facts::PeImage::load(&file).expect("valid fixture");
    let (_, notes) = rdex::facts::read_pe_exports_with_notes_typed(&pe).expect("exports read");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].code(), "PE1016");
    let expected = format!("export directory: {}", notes[0]);
    assert!(expected.starts_with("export directory: PE1016: "), "{expected}");
    assert_eq!(image.diagnostics(), [expected]);
}
