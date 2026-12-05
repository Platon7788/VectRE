//! Модуль дампа без страниц, прочитанный с диска (EXT-1, F26, RGN-2): что
//! снимок rdex отдаёт из файла модуля, а что — нет, и что говорят строки о
//! модуле без образа. Отделено от `minidump_test` по размеру файла.

mod common;
mod pe_fixture;

use common::minidump::*;

use vect_image::Image;

/// Открыть дамп, для которого пользователь разрешил искать файлы модулей.
fn open_searching(dump: &std::path::Path) -> Result<Image, Box<dyn std::error::Error>> {
    vect_image::allow_module_files(dump)?;
    Ok(Image::open_path(dump)?)
}

/// Где файл модуля, говорит сам дамп: без разрешения пользователя файл не
/// ищется, даже если он на месте, — ни образом модуля, ни стеками. Дамп
/// говорит, что не прочитано и почему.
#[test]
fn opening_a_dump_does_not_look_for_its_modules_files() {
    let module = ModuleFile::write(&pe_fixture::x64().build());
    let path = module.0.to_string_lossy().into_owned();
    let base = pe_fixture::PREFERRED_BASE_64;
    let window_at = base + u64::from(pe_fixture::TEXT_RVA);
    let dump = DumpFile::write(&minidump_with_modules(
        &[(window_at, &[0xC3u8; 0x10])],
        &[(base, pe_fixture::SIZE_OF_IMAGE, &path)],
    ));
    let image = Image::open_path(&dump.0).expect("the dump opens");
    let meta = image.dump_meta().expect("a dump");
    assert!(!meta.module_files && !meta.headerless_modules[0].from_disk);
    assert_eq!(image.bytes_at(base, 2), None);
    let diag = image.diagnostics().join("\n").replace('-', "_");
    // Строки читает и агент: как разрешить поиск, они не говорят.
    assert!(diag.contains("not looked for") && !diag.contains("module_files"), "{diag}");

    drop(image);

    // Разрешение — на этот дамп: тот же файл теперь найден.
    let image = open_searching(&dump.0).expect("the dump opens");
    assert!(image.dump_meta().expect("a dump").headerless_modules[0].from_disk);
    assert_eq!(image.bytes_at(base, 2).as_deref(), Some(&b"MZ"[..]));
    drop(image);

    // Другой дамп на том же месте и той же длины разрешения не получает; тот же
    // дамп в другом месте — получает.
    let bytes = std::fs::read(&dump.0).expect("the dump");
    let moved = DumpFile::write(&bytes);
    let mut other = bytes;
    *other.last_mut().expect("a byte") ^= 1;
    std::fs::write(&dump.0, other).expect("another dump");
    for (file, searched) in [(&dump.0, false), (&moved.0, true)] {
        let image = Image::open_path(file).expect("the dump opens");
        let meta = image.dump_meta().expect("a dump");
        assert_eq!((meta.module_files, meta.headerless_modules[0].from_disk), (searched, searched));
    }
}

/// RGN-2: диапазон, который пишет загрузчик или сам модуль после старта, —
/// здесь секция `.mrdata` («изменяемые данные только для чтения») — у
/// модуля без страниц в дампе из файла **не** берётся: значение файла там —
/// не значение процесса. До RGN-2 старый вид rdex отдавал его байтами файла
/// и «только для чтения», то есть доказанным значением.
#[test]
fn a_range_the_loader_writes_is_not_read_from_the_modules_file() {
    let mut pe_file = pe_fixture::x64().build();
    let at = pe_file.windows(8).position(|w| w == b".edata\0\0").expect("the third section");
    pe_file[at..at + 8].copy_from_slice(b".mrdata\0");
    let module = ModuleFile::write(&pe_file);
    let path = module.0.to_string_lossy().into_owned();
    let base = pe_fixture::PREFERRED_BASE_64;
    let window_at = base + u64::from(pe_fixture::TEXT_RVA);
    let dump = DumpFile::write(&minidump_with_modules(
        &[(window_at, &[0xC3u8; 0x10])],
        &[(base, pe_fixture::SIZE_OF_IMAGE, &path)],
    ));
    let image = open_searching(&dump.0).expect("the dump opens");
    assert!(image.dump_meta().expect("a dump").headerless_modules[0].from_disk);

    // Заголовки и `.pdata` — из файла, только для чтения; `.mrdata` — нет.
    let pdata_at = base + u64::from(pe_fixture::PDATA_RVA);
    let mrdata_at = base + u64::from(pe_fixture::EDATA_RVA);
    assert_eq!(image.bytes_at(base, 2).as_deref(), Some(&b"MZ"[..]));
    assert!(image.is_read_only(pdata_at, 0x10));
    assert_eq!(image.bytes_at(mrdata_at, 1), None);
    assert!(!image.is_read_only(mrdata_at, 1));
    let name = module.0.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        image.sections().iter().filter(|s| s.name == name).all(|s| s.end <= mrdata_at),
        "{:x?}",
        image.sections()
    );
}

/// F26 (R26.3): файл модуля найден и совпал с записью дампа, но rdex не
/// отображает его по базе модуля (фикстура без `.reloc`, модуль — не по
/// предпочитаемой базе) — `Err` поиска, который вид держит как «нет
/// образа». Причина — текстом rdex, строкой о модуле.
#[test]
fn a_module_whose_file_does_not_map_at_its_base_says_why() {
    let pe_file = pe_fixture::x64().build();
    let module = ModuleFile::write(&pe_file);
    let path = module.0.to_string_lossy().into_owned();
    let base = pe_fixture::PREFERRED_BASE_64 + 0x1000_0000;
    let window = [0xCCu8; 0x10];
    let dump = DumpFile::write(&minidump_with_modules(
        &[(base + u64::from(pe_fixture::TEXT_RVA), &window)],
        &[(base, pe_fixture::SIZE_OF_IMAGE, &path)],
    ));
    let image = open_searching(&dump.0).expect("the dump opens");
    assert!(!image.dump_meta().expect("a dump").headerless_modules[0].from_disk);
    let name = module.0.file_name().unwrap().to_string_lossy().into_owned();
    let head = format!("module image of {name} at {base:#x} not read from disk: ");
    let lines: Vec<&String> = image.diagnostics().iter().filter(|d| d.starts_with(&head)).collect();
    assert_eq!(lines.len(), 1, "{:?}", image.diagnostics());
    assert!(lines[0].contains("cannot be mapped at its base"), "{}", lines[0]);
}

/// F15 (R27): путь, записанный в дампе, — UNC: rdex не открывает его по
/// форме (`PE0077`, `\\host\share` открыл бы сетевую шару), и вид держит
/// этот отказ ответом своего поиска. Строка о модуле — текст отказа с кодом.
#[test]
fn a_module_recorded_on_a_unc_path_says_it_was_refused_by_shape() {
    let base = 0x7ff6_1000_0000u64;
    let window = [0xCCu8; 0x10];
    let path = r"\\host\share\far.dll";
    let dump = DumpFile::write(&minidump_with_modules(
        &[(base + 0x1000, &window)],
        &[(base, 0x2000, path)],
    ));
    let image = open_searching(&dump.0).expect("the dump opens");
    assert!(!image.dump_meta().expect("a dump").headerless_modules[0].from_disk);
    let head = format!("module image of far.dll at {base:#x} not read from disk: ");
    let lines: Vec<&String> = image.diagnostics().iter().filter(|d| d.starts_with(&head)).collect();
    assert_eq!(lines.len(), 1, "{:?}", image.diagnostics());
    assert!(lines[0].contains("a UNC path") && lines[0].ends_with("(PE0077)"), "{}", lines[0]);
}

/// F15 (R27): два модуля на одной базе (враждебный список). Вид rdex держит
/// на базу один слот — первый в порядке списка — и ищет только его файл;
/// второй модуль не получает ни чужого ответа поиска, ни своих секций, а
/// получает строку: базу занял первый.
#[test]
fn two_modules_at_one_base_search_only_the_first() {
    let base = 0x7ff6_2000_0000u64;
    let window = [0xCCu8; 0x10];
    let dump = DumpFile::write(&minidump_with_modules(
        &[(base + 0x1000, &window)],
        &[(base, 0x2000, r"C:\nowhere\first.dll"), (base, 0x2000, r"C:\nowhere\second.dll")],
    ));
    let image = open_searching(&dump.0).expect("the dump opens");
    let headerless = &image.dump_meta().expect("a dump").headerless_modules;
    assert_eq!(headerless.len(), 1, "{headerless:?}");
    assert_eq!(headerless[0].name, r"C:\nowhere\first.dll");
    let diag = image.diagnostics().join("\n");
    let first = format!(
        "module image of first.dll at {base:#x} not read from disk: no file on this machine \
         matches the dump's record of C:\\nowhere\\first.dll (PE0070; searched: \
         C:\\nowhere\\first.dll"
    );
    assert_eq!(diag.matches(&first).count(), 1, "{diag}");
    let second = format!(
        "module image of second.dll at {base:#x} not read from disk: the dump lists \
         C:\\nowhere\\first.dll at the same base first, and only that module's file was searched"
    );
    assert_eq!(diag.matches(&second).count(), 1, "{diag}");
    assert_eq!(diag.matches("module image of second.dll").count(), 1, "{diag}");
}

/// Полный дамп (заголовки модуля захвачены) диска не касается: вида с
/// образами нет, секции — ровно захваченные диапазоны.
#[test]
fn a_dump_with_every_header_captured_reads_nothing_from_disk() {
    let pe_file = pe_fixture::x64().build();
    let mapped = rdex::facts::PeImage::load(&pe_file).expect("fixture is a PE").image().to_flat();
    let base = pe_fixture::PREFERRED_BASE_64;
    let dump = DumpFile::write(&minidump_with_ranges(
        &[(base, &mapped)],
        base,
        pe_fixture::SIZE_OF_IMAGE,
        r"C:\nowhere\full.dll",
    ));
    let image = Image::open_path(&dump.0).expect("the dump opens");
    assert!(image.dump_meta().expect("a dump").headerless_modules.is_empty());
    assert_eq!(image.sections().len(), 1);
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}

/// F12 (rdex 12, `MemoryTrait::stretch_at`): память дампа, которую отдаёт
/// rdex, знает без чтения страниц, где кончается захваченный диапазон
/// (`Held` до его конца) и где начнётся следующий (`Absent` до него). Своих
/// реализаций `MemoryTrait` у VectRE нет — дамп читается памятью rdex, —
/// так что проверка здесь: ответ тот, на который опирается
/// `Image::stretches`, и отрезки дампа — ровно захваченные диапазоны, дыра
/// перепрыгнута, не прочитана.
#[test]
fn a_dump_knows_its_stretches_without_reading_pages() {
    use rdex::facts::{MemoryTrait as _, MinidumpLoader, ProcessTrait as _, Stretch};
    let second = PAYLOAD_ADDR + 0x3000;
    let dump = minidump_with_ranges(
        &[(PAYLOAD_ADDR, PAYLOAD), (second, PAYLOAD)],
        MODULE_BASE,
        MODULE_SIZE,
        MODULE_NAME,
    );
    let file = DumpFile::write(&dump);
    let loader = MinidumpLoader::load(&file.0).expect("rdex must accept this dump");
    let memory = loader.create_memory().expect("memory");
    let end = PAYLOAD_ADDR + PAYLOAD.len() as u64;
    assert_eq!(memory.stretch_at(PAYLOAD_ADDR + 3), Stretch::Held { end });
    assert_eq!(memory.stretch_at(end), Stretch::Absent { end: second });
    assert_eq!(memory.stretch_at(second + PAYLOAD.len() as u64), Stretch::Absent { end: u64::MAX });

    let image = Image::open_path(&file.0).expect("the same dump as an image");
    // F12b: у модуля нет страницы заголовков — образ читает дамп видом с
    // образами с диска, а тот до R26.3 на всё, чего дамп не держит, отвечал
    // `Unknown` («читай сам»), и обход вставал на первой дыре: второй
    // отрезок терялся (F12b обходил это своим `next_held_after`). С R26.3
    // вид отвечает `Absent { end }` до следующего захваченного диапазона —
    // F26 шагает по его ответу, без чтения страниц.
    assert_eq!(image.dump_meta().expect("a dump").headerless_modules.len(), 1);
    let stretches = image.stretches(PAYLOAD_ADDR, 0x4000);
    let got: Vec<(u64, &[u8], u64)> =
        stretches.iter().map(|s| (s.addr, &s.bytes[..], s.zero_after)).collect();
    assert_eq!(got, vec![(PAYLOAD_ADDR, PAYLOAD, 0), (second, PAYLOAD, 0)]);
    assert_eq!(image.readable_len(PAYLOAD_ADDR, 0x4000), PAYLOAD.len() as u64);
    assert_eq!(image.readable_len(end, 0x4000), 0, "a hole reads nothing");
}
