//! DBG-1: ключ PDB образа — читатель каталога отладки rdex (FACTS 20), файл и
//! модуль дампа; отказы — строкой диагностики с кодом rdex. Фиксированные
//! раскладки PE32/PE32+ строят `RSDS` байтами, не через читатель.
mod common;
mod pe_fixture;

use common::minidump::{DumpFile, minidump_with_ranges};
use pe_fixture as fixture;
use vect_image::{Image, PdbInfo, PdbKeyError, pdb_basename};

/// Директория отладки на RVA 0x3000 (файл 0x800) размером `size`; первая
/// запись — CodeView на RVA 0x3040 (файл 0x840), 34 байта `RSDS`.
fn pe(bits: u32, size: u32) -> Vec<u8> {
    let mut file = if bits == 64 { fixture::x64() } else { fixture::x86() }.build();
    let directory = 0x98 + if bits == 64 { 112 } else { 96 } + 6 * 8;
    file[directory..directory + 4].copy_from_slice(&0x3000u32.to_le_bytes());
    file[directory + 4..directory + 8].copy_from_slice(&size.to_le_bytes());
    file[0x800 + 12..0x800 + 16].copy_from_slice(&2u32.to_le_bytes());
    file[0x800 + 16..0x800 + 20].copy_from_slice(&34u32.to_le_bytes());
    file[0x800 + 20..0x800 + 24].copy_from_slice(&0x3040u32.to_le_bytes());
    file[0x840..0x844].copy_from_slice(b"RSDS");
    file[0x844..0x854].copy_from_slice(&[0x12; 16]);
    file[0x854..0x858].copy_from_slice(&7u32.to_le_bytes());
    file[0x858..0x862].copy_from_slice(b"test.pdb\0\0");
    file
}

fn key(filename: &str) -> PdbInfo {
    PdbInfo { guid: [0x12; 16], age: 7, filename: filename.into() }
}

/// Код отказа rdex у PE-файла и строка диагностики с ним.
fn refused_code(file: &[u8]) -> &'static str {
    let image = Image::open(file).unwrap();
    let Err(PdbKeyError::Refused(e)) = image.pdb_key() else {
        panic!("refused: {:?}", image.pdb_key())
    };
    let lines = image.debug_directory_diagnostics();
    let head = format!("debug directory: {}: ", e.code());
    assert!(matches!(&lines[..], [l] if l.starts_with(&head)), "{lines:?}");
    e.code()
}

#[test]
fn rsds_file_byte_order_and_filename_are_exact_in_both_modes() {
    for bits in [32, 64] {
        let image = Image::open(&pe(bits, 28)).unwrap();
        assert_eq!(image.pdb_key().unwrap(), Some(key("test.pdb")));
        assert!(image.debug_directory_diagnostics().is_empty());
    }
}

#[test]
fn absent_directory_is_no_key_and_no_line() {
    let image = Image::open(&fixture::x64().build()).unwrap();
    assert_eq!(image.pdb_key().unwrap(), None);
    assert!(image.debug_directory_diagnostics().is_empty());
}

/// Каталог не целым числом записей и сверх потолка rdex — отказ с кодом, не
/// «нет ключа»; две разные записи `RSDS` — не ключ (наше правило).
#[test]
fn hostile_directories_are_refused_by_code() {
    for size in [1, 27, 29] {
        assert_eq!(refused_code(&pe(64, size)), "PE0237", "size {size}");
    }
    assert_eq!(refused_code(&pe(64, 28 * 65)), "PE0238");
    // Каталог за `SizeOfImage`: загрузка для анализа (`load_lenient`, F30)
    // образ не закрывает — директория отброшена и названа (`PE0002`).
    let image = Image::open(&pe(64, 28 * 4097)).expect("lenient load keeps the image");
    assert_eq!(image.pdb_key().unwrap(), None);
    assert!(image.diagnostics().iter().any(|d| d.contains("PE0002")), "{:?}", image.diagnostics());
    let mut file = pe(64, 56);
    file.copy_within(0x800..0x81c, 0x81c);
    file[0x81c + 20..0x81c + 24].copy_from_slice(&0x3080u32.to_le_bytes());
    file.copy_within(0x840..0x862, 0x880);
    file[0x884] = 0x13;
    let image = Image::open(&file).unwrap();
    assert_eq!(image.pdb_key(), Err(PdbKeyError::Ambiguous(2)));
    let lines = image.debug_directory_diagnostics();
    assert!(matches!(&lines[..], [l] if l.contains("2 distinct RSDS")), "{lines:?}");
    // Та же запись дважды — один ключ.
    file[0x884] = 0x12;
    assert_eq!(Image::open(&file).unwrap().pdb_key().unwrap(), Some(key("test.pdb")));
}

/// Строка диагностики PE-файла о записи, чью нагрузку rdex не прочитал
/// (R30.2): ключа из неё нет, каталог не отвергнут, отказ — с кодом.
fn entry_refused_code(file: &[u8]) -> String {
    let image = Image::open(file).unwrap();
    assert_eq!(image.pdb_key(), Ok(None), "the only RSDS was not read: no key, no refusal");
    let lines = image.debug_directory_diagnostics();
    let [line] = &lines[..] else { panic!("{lines:?}") };
    let code = line.strip_prefix("debug directory: ").expect(line).split(": ").next().unwrap();
    assert!(line.contains("entry 0") && line.contains("(type 2)"), "the entry is named: {line}");
    code.to_owned()
}

/// Полезная нагрузка вне RVA, вне образа и сверх потолка — с FACTS 21
/// (R30.2) отказ этой записи (`NotRead`) по коду, а не всего каталога.
#[test]
fn hostile_payloads_are_refused_per_entry_by_code() {
    let payload = |offset: usize, value: u32| {
        let mut file = pe(64, 28);
        file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        file
    };
    assert_eq!(entry_refused_code(&payload(0x814, 0xffff_fff0)), "PE0239");
    assert_eq!(entry_refused_code(&payload(0x814, 0x3ff0)), "PE0240");
    assert_eq!(entry_refused_code(&payload(0x810, 0x1_0001)), "PE0241");
}

/// Каталог из двух записей: CodeView с `RSDS` (запись 0) и вторая —
/// копия первой с типом `kind`, полезная нагрузка которой задана `edit`.
fn two_entries(kind: u32, edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut file = pe(64, 56);
    file.copy_within(0x800..0x81c, 0x81c);
    file[0x81c + 12..0x81c + 16].copy_from_slice(&kind.to_le_bytes());
    edit(&mut file[0x81c..0x838]);
    file
}

/// Суть R30.2: плохая нагрузка посторонней записи (POGO за `SizeOfImage`)
/// не прячет целую `RSDS` рядом — ключ найден, о плохой записи — строка с
/// кодом и номером записи.
#[test]
fn an_intact_rsds_is_found_next_to_a_bad_unrelated_entry() {
    let file = two_entries(13, |e| e[20..24].copy_from_slice(&0x3ff0u32.to_le_bytes()));
    let image = Image::open(&file).unwrap();
    assert_eq!(image.pdb_key().unwrap(), Some(key("test.pdb")));
    let lines = image.debug_directory_diagnostics();
    assert!(
        matches!(&lines[..], [l] if l.starts_with("debug directory: PE0240: ")
            && l.contains("entry 1 (type 13)")),
        "{lines:?}"
    );
}

/// Нагрузка только в файле (`AddressOfRawData` 0, `SizeOfData` не 0) —
/// `FileOnly`: не прочитана ни одной дверью; строка без кода, ключ из
/// соседней `RSDS` цел.
#[test]
fn a_file_only_payload_is_a_line_and_keeps_the_key() {
    let file = two_entries(2, |e| {
        e[20..24].fill(0);
        e[24..28].copy_from_slice(&0x1234u32.to_le_bytes());
    });
    let image = Image::open(&file).unwrap();
    assert_eq!(image.pdb_key().unwrap(), Some(key("test.pdb")));
    let lines = image.debug_directory_diagnostics();
    assert!(
        matches!(&lines[..], [l] if l.starts_with("debug directory: the payload of debug directory entry 1 (type 2) is only in the file")
            && l.contains("at file offset 0x1234")),
        "{lines:?}"
    );
}

/// Где прежний разбор отказывал, а rdex читает — ключ по байтам цел: запись
/// без пути (24 байта) и путь без NUL до конца записи. GUID и age — ключ;
/// путь — только подсказка имени, и `pdb_basename` его не пропустит.
#[test]
fn a_short_or_unterminated_path_keeps_the_guid_and_age() {
    let mut file = pe(64, 28);
    file[0x810..0x814].copy_from_slice(&24u32.to_le_bytes());
    assert_eq!(Image::open(&file).unwrap().pdb_key().unwrap(), Some(key("")));
    let mut file = pe(64, 28);
    file[0x858..0x862].fill(b'x');
    assert_eq!(Image::open(&file).unwrap().pdb_key().unwrap(), Some(key("xxxxxxxxxx")));
    assert_eq!(pdb_basename("xxxxxxxxxx"), None);
}

/// Дамп с одним модулем — отображённым файлом `pe_file`; захвачены первые
/// `captured` байт образа.
fn dump_of(pe_file: &[u8], captured: usize) -> (DumpFile, u64) {
    let mapped = rdex::facts::PeImage::load(pe_file).unwrap().image().to_flat();
    let base = fixture::PREFERRED_BASE_64;
    let ranges = [(base, &mapped[..captured])];
    let dump = minidump_with_ranges(&ranges, base, fixture::SIZE_OF_IMAGE, r"C:\mapped.dll");
    (DumpFile::write(&dump), base)
}

/// Модуль дампа — дверь rdex по памяти: тот же ключ, что у файла; у дампа
/// как целого ключа нет.
#[test]
fn a_dump_module_answers_its_key_through_the_memory_door() {
    let (dump, base) = dump_of(&pe(64, 28), fixture::SIZE_OF_IMAGE as usize);
    let image = Image::open_path(&dump.0).unwrap();
    assert_eq!(image.module_pdb_key(base).unwrap(), Some(key("test.pdb")));
    assert_eq!(image.pdb_key().unwrap(), None);
    assert!(image.debug_directory_diagnostics().is_empty());
}

/// Страница полезной нагрузки не захвачена — с FACTS 21 (R30.2) это
/// `NotRead` записи: ключа нет, каталог не отвергнут, строка `PE0243` с
/// модулем и базой.
#[test]
fn an_uncaptured_payload_of_a_dump_module_is_named_with_module_and_base() {
    let (dump, base) = dump_of(&pe(64, 28), 0x3040);
    let image = Image::open_path(&dump.0).unwrap();
    assert_eq!(image.module_pdb_key(base), Ok(None));
    let head = format!("debug directory of mapped.dll at {base:#x}: PE0243: ");
    let lines = image.debug_directory_diagnostics();
    assert!(
        matches!(&lines[..], [l] if l.starts_with(&head) && l.contains("entry 0 (type 2)")),
        "{lines:?}"
    );
}

/// Настоящие файлы: дверь по памяти над отображённым файлом отвечает тем же
/// ключом, что дверь по файлу.
#[test]
fn system_files_answer_one_key_through_both_doors() {
    for path in [
        r"C:\Windows\System32\ntdll.dll",
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Windows\System32\shell32.dll",
    ] {
        if !vect_image::test_input::present(path) {
            return;
        }
        let file = std::fs::read(path).unwrap();
        let pe = rdex::facts::PeImage::load(&file).unwrap();
        let base = pe.base();
        let mapped = pe.image().to_flat();
        let size = u32::try_from(mapped.len()).unwrap();
        let dump = DumpFile::write(&minidump_with_ranges(&[(base, &mapped)], base, size, path));
        let from_dump = Image::open_path(&dump.0).unwrap();
        let from_file = Image::open(&file).unwrap();
        let key = from_file.pdb_key().unwrap();
        assert!(key.is_some(), "{path} has an RSDS record");
        assert_eq!(from_dump.module_pdb_key(base).unwrap(), key, "{path}");
    }
}

#[test]
fn recorded_paths_only_select_a_valid_local_basename() {
    assert_eq!(pdb_basename(r"D:\build\NxT.pdb"), Some("NxT.pdb"));
    assert_eq!(pdb_basename(r"\\host\share\NxT.pdb"), Some("NxT.pdb"));
    for bad in [
        "..",
        ".",
        "",
        "file.pdb:stream",
        "file.pdb.",
        "file.pdb ",
        "NUL.pdb",
        "COM1.pdb",
        "COM¹.pdb",
        "com².pdb",
        "COM³.extra.pdb",
        "LPT¹.pdb",
        "lpt².pdb",
        "LPT³.pdb",
        "file.exe",
        "a\nb.pdb",
    ] {
        assert_eq!(pdb_basename(bad), None, "{bad:?}");
    }
}
