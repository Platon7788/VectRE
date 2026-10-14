//! F22: модуль дампа, у которого дампер не захватил часть страниц.
//!
//! rdex (ARCH-AUDIT-3, `origin/main` 54394514) читает такой модуль одним
//! телом через обе двери и по странице, которой нет, отказывает, а не
//! читает нули: vtable, слоты которой доходят до дыры, кончается
//! `VTableEnd::NotRead` (таблица — префикс), а сама дыра — запись `PE0046`
//! `Degraded`. Здесь — что из этого видит пользователь: образ открыт,
//! экспорты и импорты прочитаны, листинг модуля строится, строки типов
//! модуля — с кодом и уровнем Warn; отказ директории отложенного импорта —
//! одной фразой (сборка по адресу читает ту же директорию тем же обходом);
//! у x86 `.pdata` нет и строки о нём нет; модуль не x86/AMD64 — строка
//! уровня Info.

#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;

use vect_db::{DiagLevel, ModuleBase, diagnostic_level};

const SHELL32: &str = r"C:\Windows\System32\shell32.dll";
const PAGE: usize = 0x1000;
/// Путь модуля в дампе: файла по нему нет, и диск не подставляет страницы
/// на место дыр.
const RECORDED: &str = r"C:\f22-nowhere\holes.dll";

/// Файл, отображённый как загрузчик: база и байты образа.
fn mapped(path: &str) -> Option<(u64, Vec<u8>)> {
    if !vect_image::test_input::present(path) {
        return None;
    }
    let file = std::fs::read(path).ok()?;
    let pe = rdex::facts::PeImage::load(&file).expect("a real PE");
    Some((pe.base(), pe.image().to_flat()))
}

/// Дамп модуля по его базе без страниц `holes` (RVA, кратны странице).
fn dump_without(base: u64, image: &[u8], holes: &[usize], name: &str) -> minidump::DumpFile {
    let mut holes = holes.to_vec();
    holes.sort_unstable();
    holes.dedup();
    let mut ranges: Vec<(u64, &[u8])> = Vec::new();
    let mut from = 0usize;
    for &h in &holes {
        if h > from {
            ranges.push((base + from as u64, &image[from..h]));
        }
        from = h + PAGE;
    }
    if from < image.len() {
        ranges.push((base + from as u64, &image[from..]));
    }
    let size = u32::try_from(image.len()).expect("under 4 GiB");
    minidump::DumpFile::write(&minidump::minidump_with_ranges(&ranges, base, size, name))
}

fn data_directory(image: &[u8], index: usize) -> (usize, usize) {
    let nt = u32::from_le_bytes(image[0x3C..0x40].try_into().unwrap()) as usize;
    let magic = u16::from_le_bytes(image[nt + 24..nt + 26].try_into().unwrap());
    let dirs = nt + 24 + if magic == 0x20b { 0x70 } else { 0x60 };
    let at = dirs + index * 8;
    let rva = u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(image[at + 4..at + 8].try_into().unwrap()) as usize;
    (rva, size)
}

/// Смещение в файле байта по RVA (по таблице секций).
fn file_offset(file: &[u8], rva: usize) -> usize {
    let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap()) as usize;
    let u16_at = |at: usize| u16::from_le_bytes(file[at..at + 2].try_into().unwrap()) as usize;
    let nt = u32_at(0x3C);
    let count = u16_at(nt + 6);
    let table = nt + 24 + u16_at(nt + 20);
    (0..count)
        .map(|i| table + i * 40)
        .find(|&h| (u32_at(h + 12)..u32_at(h + 12) + u32_at(h + 8)).contains(&rva))
        .map(|h| rva - u32_at(h + 12) + u32_at(h + 20))
        .expect("the RVA is in a section")
}

/// vtable'ы модуля, с RTTI и без (P2: у System32 RTTI нет): адрес, число
/// слотов, почему кончились.
fn runs(t: &rdex::facts::TypeInfo) -> Vec<(u64, usize, String)> {
    let rtti = t.vtables.iter().map(|v| (v.va, v.slots.len(), format!("{:?}", v.ended_by)));
    let p2 = t.rttiless.iter().map(|v| (v.va, v.slots.len(), format!("{:?}", v.ended_by)));
    rtti.chain(p2).collect()
}

/// Страница под vtable посреди её слотов: слоты до границы прочитаны,
/// следующий — на странице, которой нет. Таблица кончается `NotRead`, её
/// слоты — префикс; дыра — строка `PE0046` уровня Warn с модулем и базой.
/// Образ открыт, экспорты и импорты прочитаны, листинг модуля строится.
#[test]
fn a_vtable_that_runs_into_an_uncaptured_page_is_a_prefix_and_says_so() {
    let Some((base, image)) = mapped(SHELL32) else { return };
    let whole = dump_without(base, &image, &[], RECORDED);
    let (db, img) = vect_db::open_path(&whole.0).expect("the whole dump opens");
    let m = ModuleBase::new(&db, base);
    let types = vect_db::module_types(&db, img, m).clone().expect("shell32 has RTTI");
    // vtable, у которой слотов хватает за границу страницы, и та граница.
    let (va, hole, before) = runs(&types)
        .into_iter()
        .find_map(|(va, len, _)| {
            let first = (va - base) as usize;
            let end = first + len * 8;
            let page = (first / PAGE + 1) * PAGE;
            (len >= 4 && page >= first + 16 && page + 8 <= end).then_some((va, page, len))
        })
        .expect("a vtable across a page boundary");
    drop((db, whole));

    let holed = dump_without(base, &image, &[hole], RECORDED);
    let (db, img) = vect_db::open_path(&holed.0).expect("a dump with a hole opens");
    let parsed = img.parsed(&db);
    assert!(!parsed.exports_slice().is_empty(), "{:?}", parsed.diagnostics());
    assert!(!parsed.imports_slice().is_empty(), "{:?}", parsed.diagnostics());
    let m = ModuleBase::new(&db, base);
    let answer = vect_db::module_types_answer(&db, img, m);
    let types = answer.types.clone().expect("types of a module with a hole");
    let (_, len, ended) = runs(&types).into_iter().find(|r| r.0 == va).expect("the same vtable");
    assert!(ended.starts_with("NotRead"), "{ended}");
    assert_eq!(len, (hole - (va - base) as usize) / 8, "a prefix up to the hole");
    assert!(len < before);
    let head = format!("type recovery of holes.dll at {base:#x}: PE0046: ");
    let line = answer
        .diagnostics
        .iter()
        .find(|l| l.starts_with(&head) && l.contains("is not in the memory"))
        .unwrap_or_else(|| panic!("no line on the hole: {:?}", answer.diagnostics));
    assert_eq!(diagnostic_level(line), DiagLevel::Warn, "{line}");
    // Сводки скана (`Note`) в диагностику не поднимаются.
    assert!(!answer.diagnostics.iter().any(|l| l.contains("summary")), "{:?}", answer.diagnostics);
    // Листинг модуля строится поверх дыры.
    assert!(!vect_db::module_layout(&db, img, m).all().is_empty());
    // У дампа строки типов — по модулю, не в группах образа (как карта).
    assert!(vect_db::type_diagnostics(&db, img).is_empty());
}

/// Дыра под дескрипторами отложенного импорта: обход отказывает
/// (`Unreadable`), сборка по адресу читает ту же директорию тем же обходом
/// (ARCH-AUDIT-3c) — строка говорит это одной фразой, без второй копии
/// отказа. Обычные импорты и экспорты прочитаны.
#[test]
fn an_uncaptured_delay_load_directory_is_one_refusal_not_two() {
    let Some((base, image)) = mapped(SHELL32) else { return };
    let (rva, size) = data_directory(&image, 13);
    assert!(size > 0, "shell32 delay-loads");
    let page = rva / PAGE * PAGE;
    let holed = dump_without(base, &image, &[page], RECORDED);
    let (db, img) = vect_db::open_path(&holed.0).expect("the dump opens");
    let parsed = img.parsed(&db);
    let head = format!("delay-load import directory of {RECORDED} at {base:#x}: ");
    let line = parsed
        .diagnostics()
        .iter()
        .find(|l| l.contains(&head))
        .unwrap_or_else(|| panic!("no delay-load line: {:?}", parsed.diagnostics()));
    assert!(
        line.contains(
            "not rebuilt by address: the rebuild reads the directory through the same walk"
        ),
        "{line}"
    );
    assert!(!line.contains("rebuild refused"), "{line}");
    assert!(parsed.imports_slice().iter().any(|i| !i.delay), "ordinary imports are read");
}

/// x86: `.pdata` у PE32 нет — ни файл, ни его модуль в дампе не говорят о
/// директории исключений ни слова (не пугать пользователя нормой).
#[test]
fn a_32_bit_image_says_nothing_about_pdata() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/arrays-x86-O2.exe")
        .to_string_lossy()
        .into_owned();
    let Some((base, image)) = mapped(&path) else { return };
    let file = std::fs::read(&path).unwrap();
    let (db, img) = vect_db::open(&file).expect("the PE32 opens");
    let groups = vect_db::image_diagnostic_groups(&db, img);
    assert!(!groups.iter().flat_map(|g| &g.lines).any(|l| l.contains("exception")), "{groups:?}");
    let dump = dump_without(base, &image, &[], r"C:\f22-nowhere\x86.exe");
    let (db, img) = vect_db::open_path(&dump.0).expect("the dump opens");
    let lines = vect_db::image_diagnostics(&db, img);
    assert!(!lines.iter().any(|l| l.contains("exception")), "{lines:?}");
    let types = vect_db::module_types_answer(&db, img, ModuleBase::new(&db, base));
    assert!(types.types.is_some(), "{:?}", types.diagnostics);
}

/// Модуль PE32+ с `Machine` ARM64 в дампе: `.pdata` другой формы rdex не
/// читает (`PeExceptionError::UnsupportedMachine`), типы — тоже
/// (`PeRttiError::UnsupportedMachine`). Обе строки — уровня Info: это не
/// изъян модуля.
#[test]
fn a_module_of_another_machine_is_info_not_an_error() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/calls-x64-Od.exe")
        .to_string_lossy()
        .into_owned();
    let Some((base, mut image)) = mapped(&path) else { return };
    let nt = u32::from_le_bytes(image[0x3C..0x40].try_into().unwrap()) as usize;
    image[nt + 4..nt + 6].copy_from_slice(&0xAA64u16.to_le_bytes());
    let dump = dump_without(base, &image, &[], r"C:\f22-nowhere\arm64.exe");
    let (db, img) = vect_db::open_path(&dump.0).expect("the dump opens");
    let lines = vect_db::image_diagnostics(&db, img);
    let pdata = lines
        .iter()
        .find(|l| l.starts_with("exception directory of "))
        .unwrap_or_else(|| panic!("no .pdata line: {lines:?}"));
    assert!(pdata.contains(vect_image::NOT_THIS_MACHINE) && pdata.contains("0xaa64"), "{pdata}");
    assert_eq!(diagnostic_level(pdata), DiagLevel::Info, "{pdata}");
    let types = vect_db::module_types_answer(&db, img, ModuleBase::new(&db, base));
    assert!(types.types.is_none());
    let [line] = &types.diagnostics[..] else { panic!("{:?}", types.diagnostics) };
    assert!(line.starts_with("type recovery of arm64.exe at "), "{line}");
    assert_eq!(diagnostic_level(line), DiagLevel::Info, "{line}");
}

/// Импорт без имени библиотеки (`Name` дескриптора — 0; rdex с
/// ARCH-AUDIT-3c отказывает директории `NoLibraryName`, а не читает DOS-
/// заголовок как имя `MZ…`): образ открыт, отказ — строкой о директории.
#[test]
fn an_import_descriptor_without_a_library_name_is_a_refusal_line() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/calls-x64-Od.exe");
    if !vect_image::test_input::present(&path) {
        return;
    }
    let mut file = std::fs::read(&path).unwrap();
    let (rva, _) = data_directory(&file, 1);
    let at = file_offset(&file, rva);
    file[at + 12..at + 16].copy_from_slice(&0u32.to_le_bytes()); // Name дескриптора 0
    let (db, img) = vect_db::open(&file).expect("an import table does not close the image");
    let lines = vect_db::image_diagnostics(&db, img);
    let line = lines
        .iter()
        .find(|l| l.starts_with("import directory: "))
        .unwrap_or_else(|| panic!("no import line: {lines:?}"));
    assert!(line.contains("names no library"), "{line}");
    assert!(img.parsed(&db).imports_slice().iter().all(|i| i.delay));
}
