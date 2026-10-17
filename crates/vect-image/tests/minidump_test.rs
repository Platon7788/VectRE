//! Minidump as a read-only [`Image`]: sniff `MDMP`, load through rdex, never panic.
//!
//! The dump bytes are a compact header+streams fixture — not a copy of rdex's
//! thousand-line CONTEXT builder. Opening goes through [`Image::open_path`]: rdex
//! maps the file, so a dump has to live on disk — bytes are refused by name.

mod common;
mod pe_fixture;

use common::minidump::*;

use vect_image::Image;

fn library_temp_files() -> usize {
    std::fs::read_dir(std::env::temp_dir())
        .map(|d| {
            d.filter_map(Result::ok)
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.starts_with("vect-image-")
                        && !name.starts_with("vect-image-test-")
                        && name.ends_with(".dmp")
                })
                .count()
        })
        .unwrap_or(0)
}

const PAYLOAD: &[u8] = b"vect-minidump-payload";
const PAYLOAD_ADDR: u64 = 0x0001_4000_1000;
const MODULE_BASE: u64 = 0x0001_4000_0000;
const MODULE_SIZE: u32 = 0x2000;
const MODULE_NAME: &str = r"C:\app.exe";

#[test]
fn a_truncated_minidump_is_an_error_not_a_panic() {
    let err = match Image::open(b"MDMP") {
        Ok(_) => panic!("four bytes of MDMP are not a dump"),
        Err(e) => e,
    };
    let text = err.to_string();
    assert!(text.contains("minidump"), "sniffed dump path must name minidump: {text}");

    let mut header = vec![0u8; 32];
    header[0..4].copy_from_slice(&MDMP.to_le_bytes());
    header[4..8].copy_from_slice(&MDMP_VERSION.to_le_bytes());
    let err = match Image::open(&header) {
        Ok(_) => panic!("header without streams is not a dump"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("minidump"), "{err}");

    let mut garbage = vec![0u8; 128];
    garbage[0..4].copy_from_slice(b"MDMP");
    garbage[4..8].copy_from_slice(&MDMP_VERSION.to_le_bytes());
    assert!(Image::open(&garbage).is_err());
    assert!(Image::open_bytes(b"MDMP").is_err());
}

#[test]
fn module_backed_ranges_are_labelled_and_come_before_anonymous_ranges() {
    // Дамп с двумя диапазонами: heap-подобная страница ниже модуля и
    // диапазон внутри модуля. rdex вернёт `ranges` отсортированными по
    // адресу — heap-страница будет первой. VectRE обязан перевесить
    // модульную наверх и подписать её именем PE (иначе `take(32)` в
    // sample-probe и в UI-каталоге сегментов покажет одни `unnamed`).
    const HEAP_ADDR: u64 = 0x0000_0000_1000;
    let dump = minidump_with_ranges(
        &[(HEAP_ADDR, PAYLOAD), (PAYLOAD_ADDR, PAYLOAD)],
        MODULE_BASE,
        MODULE_SIZE,
        MODULE_NAME,
    );
    let file = DumpFile::write(&dump);
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let names: Vec<&str> = image.sections().iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["app.exe", ""],
        "named module ranges come first, then anon: {:?}",
        image.sections(),
    );
}

/// T8: `DumpMeta.hidden_modules` — новое поле, `hidden_modules_with_diagnostics`
/// на compact-фикстуре (без `PEB.Ldr` и `MemoryInfoListStream`) возвращает
/// diagnostics-degradation, не Err. Наш обёрточный слой глотает Err и
/// показывает пустой список; здесь проверяем ровно это — поле есть, оно
/// пустое, и никто не паникнул.
#[test]
fn hidden_modules_is_empty_on_a_compact_dump_without_peb_ldr() {
    let dump =
        minidump_with_mapped_bytes(PAYLOAD_ADDR, PAYLOAD, MODULE_BASE, MODULE_SIZE, MODULE_NAME);
    let file = DumpFile::write(&dump);
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let meta = image.dump_meta().expect("compact dump has DumpMeta");
    assert!(
        meta.hidden_modules.is_empty(),
        "no PEB.Ldr → no hidden-module evidence; got {:?}",
        meta.hidden_modules
    );
}

#[test]
fn a_minidump_fixture_yields_mapped_bytes_without_copying_the_file() {
    let dump =
        minidump_with_mapped_bytes(PAYLOAD_ADDR, PAYLOAD, MODULE_BASE, MODULE_SIZE, MODULE_NAME);
    let file = DumpFile::write(&dump);
    let before = library_temp_files();
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    assert_eq!(library_temp_files(), before, "the library must not spill the dump into temp_dir()");

    assert_eq!(image.bytes_at(PAYLOAD_ADDR, PAYLOAD.len()).as_deref(), Some(PAYLOAD));
    assert_eq!(image.bytes_at(PAYLOAD_ADDR + PAYLOAD.len() as u64, 1), None);
    assert_eq!(
        image.bytes_at(PAYLOAD_ADDR + 1, PAYLOAD.len()),
        None,
        "a read past the region end is None, not a shorter slice"
    );
    assert_eq!(image.bytes_at(0, 1), None);
    // `bytes_from` — сколько есть подряд, до конца диапазона (RV-H 23).
    assert_eq!(image.bytes_from(PAYLOAD_ADDR + 1, 1 << 20), Some(&PAYLOAD[1..]));
    assert_eq!(image.bytes_from(PAYLOAD_ADDR, 2), Some(&PAYLOAD[..2]));
    assert_eq!(image.bytes_from(PAYLOAD_ADDR + PAYLOAD.len() as u64, 16), None);
    assert_eq!(image.bytes_from(PAYLOAD_ADDR, 0), None);

    let modules = image.modules();
    assert!(
        modules.iter().any(|m| m.base == MODULE_BASE && m.size == u64::from(MODULE_SIZE)),
        "dump modules: {modules:?}"
    );
    assert!(modules.iter().any(|m| m.name.ends_with("app.exe")), "dump modules: {modules:?}");
    assert!(
        image.sections().iter().any(|s| s.contains(PAYLOAD_ADDR)),
        "sections: {:?}",
        image.sections()
    );
    assert_eq!(image.bits(), 64);
    // EXT-1: модуль без страницы заголовков и без файла на диске — строка
    // сводки, не молчание (и не строка на каждую директорию); F26 — и
    // строка о модуле: почему образа с диска нет.
    // No module header is captured and C:\app.exe is no file here.
    assert_no_image_lines(image.diagnostics());
}

/// Строки диагностики о единственном модуле фикстуры без заголовков и без
/// файла на этой машине: сводка (EXT-1) и ответ поиска rdex о модуле — того
/// же, которым искал вид (F15, R27): где искал, первым — путь из дампа. За
/// ним — хранилища `_NT_SYMBOL_PATH`, если переменная задана у того, кто
/// гоняет тест, поэтому хвост списка не сверяется.
fn assert_no_image_lines(diag: &[String]) {
    assert_eq!(diag.len(), 2, "{diag:?}");
    assert_eq!(
        diag[0],
        "1 module(s) have no page of their headers in the dump and no matching image on this \
         machine (the recorded path, then _NT_SYMBOL_PATH's local stores) — not read: app.exe"
    );
    let head = format!(
        "module image of app.exe at {MODULE_BASE:#x} not read from disk: no file on this \
         machine matches the dump's record of C:\\app.exe (PE0070; searched: C:\\app.exe"
    );
    assert!(diag[1].starts_with(&head) && diag[1].ends_with(')'), "{}", diag[1]);
}

#[test]
fn minidump_bytes_are_refused_by_name_open_by_path_instead() {
    let dump =
        minidump_with_mapped_bytes(PAYLOAD_ADDR, PAYLOAD, MODULE_BASE, MODULE_SIZE, MODULE_NAME);
    let err = match Image::open(&dump) {
        Ok(_) => panic!("a dump is mapped by rdex, not copied: bytes have no path to map"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("minidump"), "{err}");
    assert!(err.contains("Image::open_path"), "{err}");
}

#[test]
fn overlapping_captured_ranges_are_refused_by_the_loader() {
    // Два дескриптора памяти, описывающие один байт двумя способами. Раньше
    // отказывал vect-image; теперь — rdex, и текст его.
    let dump = minidump_with_two_ranges(PAYLOAD_ADDR, PAYLOAD, PAYLOAD_ADDR + 4, PAYLOAD);
    let file = DumpFile::write(&dump);
    let err = match Image::open_path(&file.0) {
        Ok(_) => panic!("overlapping ranges cannot be one address space"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("overlaps"), "{err}");
}

#[test]
fn a_module_with_captured_headers_gets_its_pdata_from_memory() {
    // Отображённый (не файловый) образ: rdex сам раскладывает фикстуру по
    // RVA — берём `PeImage::image()` и кладём его в дамп одним диапазоном по
    // базе модуля. Тогда заголовки, директории и `.pdata` лежат там, где их
    // ждёт загрузчик.
    let pe_file = pe_fixture::x64()
        .with_pdata(vec![
            pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
            pe_fixture::RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
        ])
        .build();
    let mapped = rdex::facts::PeImage::load(&pe_file).expect("fixture is a PE").image().to_flat();
    let base = pe_fixture::PREFERRED_BASE_64;
    let dump = minidump_with_mapped_bytes(
        base,
        &mapped,
        base,
        pe_fixture::SIZE_OF_IMAGE,
        r"C:\mapped.exe",
    );
    let file = DumpFile::write(&dump);
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
    assert_eq!(bounds, vec![(base + 0x1000, base + 0x1020), (base + 0x1020, base + 0x1080)]);
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
    assert_eq!(image.entry_point(), Some(base + 0x1000));
}

/// IMG-8: карта памяти оракула из дампа, где захваченные диапазоны стоят
/// встык. Раньше каждая секция доставалась одним `bytes_at` с
/// `expect("section lies within the image")`: секция, которую память rdex
/// держит не одним регионом, роняла процесс. Теперь — по сегменту на
/// непрерывный кусок, и все байты на месте.
#[test]
fn the_oracle_image_map_of_a_dump_with_adjacent_ranges_holds_every_byte() {
    let a = [0xAAu8; 0x20];
    let b = [0xBBu8; 0x10];
    let dump = minidump_with_two_ranges(PAYLOAD_ADDR, &a, PAYLOAD_ADDR + a.len() as u64, &b);
    let file = DumpFile::write(&dump);
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let map = vect_analysis::oracle2::ImageMap::from(&image);
    let mut bytes = Vec::new();
    let mut next = PAYLOAD_ADDR;
    for seg in &map.segments {
        assert_eq!(seg.base, next, "segments are contiguous: {:?}", map.segments);
        bytes.extend_from_slice(&seg.bytes);
        next = seg.base + seg.bytes.len() as u64;
    }
    assert_eq!(bytes, [&a[..], &b[..]].concat());
}

/// Дамп с одним отображённым модулем, у которого есть директория экспортов.
fn dump_of_module_with_exports(patch: impl FnOnce(&mut [u8])) -> DumpFile {
    let pe_file = pe_fixture::x64()
        .with_exports(vec![
            pe_fixture::Export::code("parse_header", 0x1000),
            pe_fixture::Export::code("free_header", 0x1040),
        ])
        .build();
    dump_of_module(&pe_file, patch)
}

/// Дамп с одним отображённым модулем — файлом `pe_file`, отображённым rdex.
fn dump_of_module(pe_file: &[u8], patch: impl FnOnce(&mut [u8])) -> DumpFile {
    let mut mapped =
        rdex::facts::PeImage::load(pe_file).expect("fixture is a PE").image().to_flat();
    patch(&mut mapped);
    let base = pe_fixture::PREFERRED_BASE_64;
    let dump = minidump_with_mapped_bytes(
        base,
        &mapped,
        base,
        pe_fixture::SIZE_OF_IMAGE,
        r"C:\mapped.dll",
    );
    DumpFile::write(&dump)
}

/// F26: заметки обхода цепочки релокаций модуля дампа — строками ответа
/// `pointer_relocations` с модулем и базой впереди, с кодом, без выбора по
/// коду (как F12b у PE). Модуль обходится лениво — при открытии этих строк
/// в `Image::diagnostics` нет; показывает их `vect_db::image_diagnostics`.
#[test]
fn a_dump_modules_relocation_walk_notes_carry_the_module_and_base() {
    use vect_image::Cancel;
    let dir_rva = pe_fixture::EDATA_RVA + 0x100;
    let pe_file = pe_fixture::x64().with_reloc_dir(dir_rva, 0xE).build();
    let dump = dump_of_module(&pe_file, |mapped| {
        let at = dir_rva as usize;
        pe_fixture::write32(mapped, at, pe_fixture::PDATA_RVA);
        // 0xE — не кратно четырём: `PE1001`, загрузчик блок принимает.
        pe_fixture::write32(mapped, at + 4, 0xE);
        pe_fixture::write16(mapped, at + 8, (0xA << 12) | 0x10); // DIR64
    });
    let image = Image::open_path(&dump.0).expect("the dump opens");
    assert!(image.diagnostics().is_empty(), "the walk is lazy: {:?}", image.diagnostics());
    let relocs = image.pointer_relocations(&Cancel::none()).expect("not cancelled");
    let base = pe_fixture::PREFERRED_BASE_64;
    assert_eq!(relocs.sites, [base + u64::from(pe_fixture::PDATA_RVA) + 0x10]);
    let head = format!("relocation directory of mapped.dll at {base:#x}: PE1001: ");
    assert!(
        matches!(&relocs.refused[..], [line] if line.starts_with(&head)),
        "{:?}",
        relocs.refused
    );
}

#[test]
fn a_dump_module_exports_are_read_through_rdex() {
    let file = dump_of_module_with_exports(|_| {});
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let base = pe_fixture::PREFERRED_BASE_64;
    let got: Vec<(String, u64, u16)> =
        image.exports_slice().iter().map(|e| (e.name.clone(), e.addr, e.ordinal)).collect();
    assert_eq!(
        got,
        vec![
            ("parse_header".to_string(), base + 0x1000, 1),
            ("free_header".to_string(), base + 0x1040, 2)
        ]
    );
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}

/// F14 (rdex 14): у модуля дампа — те же правила, что у файла: слот с двумя
/// именами — одно главное (первое по таблице) и псевдоним, а заметка обхода
/// (`PE1016`, повтор записи таблицы имён) — строкой в диагностике, с именем
/// модуля и кодом.
#[test]
fn a_dump_module_keeps_every_name_of_a_slot_and_shows_its_export_notes() {
    let pe_file = pe_fixture::x64()
        .with_exports(vec![
            pe_fixture::Export::code("Alpha", 0x1000),
            pe_fixture::Export::code("other", 0x1040),
        ])
        .with_export_alias(0, "Beta")
        .with_export_name_repeats(1)
        .build();
    let file = dump_of_module(&pe_file, |_| {});
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let first = &image.exports_slice()[0];
    assert_eq!(first.name, "Alpha");
    assert_eq!(first.aliases, vec!["Beta".to_string()]);
    let base = pe_fixture::PREFERRED_BASE_64;
    let diag = image.diagnostics();
    let prefix = format!(r"export directory of C:\mapped.dll at {base:#x}: PE1016: ");
    assert_eq!(diag.iter().filter(|d| d.starts_with(&prefix)).count(), 1, "{diag:?}");
    assert_eq!(diag.len(), 1, "{diag:?}");
}

/// IMG-1: `NumberOfFunctions = 0xFFFFFFFF` в модуле дампа. Прежний reader
/// брал потолок от объёма всего дампа и резервировал под него, а затем
/// крутил 10⁸ пустых итераций. Теперь это отказ rdex по имени — быстро, без
/// гигабайтных резервов, образ открывается.
#[test]
fn a_hostile_export_count_in_a_dump_module_is_refused_by_name_not_allocated() {
    let file = dump_of_module_with_exports(|mapped| {
        let at = pe_fixture::EDATA_RVA as usize + 20; // NumberOfFunctions
        mapped[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    });
    let started = std::time::Instant::now();
    let image = Image::open_path(&file.0).expect("an export table must not close the dump");
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    assert!(image.exports_slice().is_empty());
    let diag = image.diagnostics();
    assert!(diag.iter().any(|d| d.starts_with("export directory of ")), "{diag:?}");
}

/// Семена `cargo xtask fuzz minidump_open` — дампы этого файла, закоммиченные
/// в `crates/vect-image/fuzz/seeds/minidump_open/` (без них libFuzzer
/// начинал с пустого корпуса и почти не выходил за заголовок: cov 531).
fn fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mapped = |pe: Vec<u8>| rdex::facts::PeImage::load(&pe).expect("PE").image().to_flat();
    let base = pe_fixture::PREFERRED_BASE_64;
    let with_pdata = mapped(
        pe_fixture::x64()
            .with_pdata(vec![
                pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
                pe_fixture::RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
            ])
            .build(),
    );
    let with_exports = mapped(
        pe_fixture::x64()
            .with_exports(vec![
                pe_fixture::Export::code("parse_header", 0x1000),
                pe_fixture::Export::code("free_header", 0x1040),
            ])
            .build(),
    );
    vec![
        (
            "one_range",
            minidump_with_mapped_bytes(
                PAYLOAD_ADDR,
                PAYLOAD,
                MODULE_BASE,
                MODULE_SIZE,
                MODULE_NAME,
            ),
        ),
        (
            "heap_and_module",
            minidump_with_ranges(
                &[(0x1000, PAYLOAD), (PAYLOAD_ADDR, PAYLOAD)],
                MODULE_BASE,
                MODULE_SIZE,
                MODULE_NAME,
            ),
        ),
        (
            "module_with_pdata",
            minidump_with_mapped_bytes(
                base,
                &with_pdata,
                base,
                pe_fixture::SIZE_OF_IMAGE,
                r"C:\mapped.exe",
            ),
        ),
        (
            "module_with_exports",
            minidump_with_mapped_bytes(
                base,
                &with_exports,
                base,
                pe_fixture::SIZE_OF_IMAGE,
                r"C:\mapped.dll",
            ),
        ),
    ]
}

/// Закоммиченные семена совпадают с фикстурами и открываются. Пересоздать:
/// `VECT_WRITE_FUZZ_SEEDS=1 cargo test -p vect-image --test minidump_test fuzz_seeds`.
#[test]
fn the_minidump_fuzz_seeds_match_the_fixtures_and_open() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/minidump_open");
    let write = std::env::var_os("VECT_WRITE_FUZZ_SEEDS").is_some();
    for (name, bytes) in fuzz_seeds() {
        let path = dir.join(format!("{name}.dmp"));
        if write {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        let committed = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(committed == bytes, "{} differs from its fixture", path.display());
        let image = Image::open_path(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!image.sections().is_empty(), "{name}");
    }
}

/// Compact minidump: SystemInfo + MemoryList + ModuleList. Not rdex's CONTEXT builder.
fn minidump_with_mapped_bytes(
    addr: u64,
    payload: &[u8],
    module_base: u64,
    module_size: u32,
    module_name: &str,
) -> Vec<u8> {
    minidump_with_ranges(&[(addr, payload)], module_base, module_size, module_name)
}

fn minidump_with_two_ranges(addr_a: u64, bytes_a: &[u8], addr_b: u64, bytes_b: &[u8]) -> Vec<u8> {
    minidump_with_ranges(
        &[(addr_a, bytes_a), (addr_b, bytes_b)],
        MODULE_BASE,
        MODULE_SIZE,
        MODULE_NAME,
    )
}

// ── R2: импорты модулей дампа ────────────────────────────────────────────────

/// Файл с диска, отображённый в дамп одним диапазоном по своей базе, — и
/// тот же файл, открытый как PE.
fn file_and_its_dump(path: &str) -> Option<(Image, Image, String)> {
    let file = std::fs::read(path).ok()?;
    let pe = rdex::facts::PeImage::load(&file).expect("a real PE");
    let base = pe.base();
    let mapped = pe.image().to_flat();
    let size = u32::try_from(mapped.len()).expect("image under 4 GiB");
    let dump = DumpFile::write(&minidump_with_mapped_bytes(base, &mapped, base, size, path));
    let from_dump = Image::open_path(&dump.0).expect("rdex must accept this dump");
    let from_file = Image::open(&file).expect("the same file as a PE");
    let name = path.rsplit(['/', '\\']).next().unwrap().to_owned();
    Some((from_file, from_dump, name))
}

/// Модуль дампа отвечает теми же импортами (обычными и отложенными), что и
/// его файл, открытый с диска, — плюс `importer`, имя модуля.
#[test]
fn a_dump_module_imports_match_the_same_file_opened_from_disk() {
    let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/calls-x64-Od.exe")
        .to_string_lossy()
        .into_owned();
    let candidates = [
        corpus.as_str(),
        r"C:\Windows\System32\shell32.dll",
        r"C:\Windows\System32\user32.dll",
        r"C:\Windows\System32\mmc.exe",
    ];
    let (mut checked, mut with_delay) = (0, 0);
    for path in candidates {
        let Some((from_file, from_dump, name)) = file_and_its_dump(path) else {
            vect_image::test_input::missing(format_args!("{path}: not present"));
            continue;
        };
        let want = from_file.imports_slice();
        assert!(!want.is_empty(), "{path}: the file imports something");
        let got = from_dump.imports_slice();
        assert!(got.iter().all(|i| i.importer.as_deref() == Some(name.as_str())), "{path}");
        let stripped: Vec<_> =
            got.iter().map(|i| vect_image::Import { importer: None, ..i.clone() }).collect();
        assert_eq!(stripped, want, "{path}: dump module imports differ from the file's");
        let diag = from_dump.diagnostics();
        assert!(!diag.iter().any(|d| d.contains("import")), "{path}: {diag:?}");
        checked += 1;
        with_delay += usize::from(want.iter().any(|i| i.delay));
    }
    assert!(checked > 0, "no candidate present on this host");
    eprintln!("checked {checked} images, {with_delay} with delay-load imports");
}

/// Каталог импорта модуля дампа смотрит в код: «дескрипторы» не кончаются
/// нулевым и называют что попало. Отказ rdex — строка с именем модуля,
/// образ открыт, быстро.
#[test]
fn a_hostile_import_directory_in_a_dump_module_is_refused_by_name() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/calls-x64-Od.exe");
    let Ok(file) = std::fs::read(&path) else {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    };
    let pe = rdex::facts::PeImage::load(&file).expect("a real PE");
    let base = pe.base();
    let mut mapped = pe.image().to_flat();
    let nt = u32::from_le_bytes(mapped[0x3C..0x40].try_into().unwrap()) as usize;
    let import_dir = nt + 4 + 20 + 0x70 + 8; // PE32+: DataDirectory[1]
    let text = pe.sections().iter().find(|s| s.name == ".text").expect(".text").rva;
    mapped[import_dir..import_dir + 4].copy_from_slice(&text.to_le_bytes());
    mapped[import_dir + 4..import_dir + 8].copy_from_slice(&0x10_0000u32.to_le_bytes());
    let size = u32::try_from(mapped.len()).unwrap();
    let dump =
        DumpFile::write(&minidump_with_mapped_bytes(base, &mapped, base, size, r"C:\hostile.exe"));
    let started = std::time::Instant::now();
    let image = Image::open_path(&dump.0).expect("an import table must not close the dump");
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    let diag = image.diagnostics();
    assert!(diag.iter().any(|d| d.contains(r"import directory of C:\hostile.exe at ")), "{diag:?}");
}

/// Модуль без захваченной заголовочной страницы — не шум: ни строки про
/// импорт, ни импортов.
#[test]
fn a_dump_module_without_captured_headers_has_no_import_line() {
    let dump = DumpFile::write(&minidump_with_mapped_bytes(
        PAYLOAD_ADDR,
        PAYLOAD,
        MODULE_BASE,
        MODULE_SIZE,
        MODULE_NAME,
    ));
    let image = Image::open_path(&dump.0).expect("rdex must accept this dump");
    assert!(image.imports_slice().is_empty());
    assert_no_image_lines(image.diagnostics());
}

/// P2c: дескриптор импорта без таблицы имён (`OriginalFirstThunk = 0`, как
/// у `Core.dll`/`Engine.dll`/`NWindow.dll` AdenLand в `child_overlay.dmp`).
/// В памяти его IAT — уже адреса, и имена слотам даёт rdex по адресу через
/// экспорты других модулей дампа. Два слота указывают на экспорты
/// соседнего модуля — названы; остальные держат то, что в файле (RVA
/// hint/name, ничей не адрес), — безымянные. Строка диагностики говорит,
/// сколько тех и других.
#[test]
fn unnamed_iat_slots_of_a_dump_module_are_named_through_the_other_modules_exports() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/calls-x64-Od.exe");
    let Ok(file) = std::fs::read(&path) else {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    };
    let pe = rdex::facts::PeImage::load(&file).expect("a real PE");
    let base = pe.base();
    let mut mapped = pe.image().to_flat();
    let get32 = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let nt = get32(&mapped, 0x3C) as usize;
    let import_rva = get32(&mapped, nt + 4 + 20 + 0x70 + 8) as usize; // PE32+: DataDirectory[1]
    let first_thunk = get32(&mapped, import_rva + 16) as usize;
    // Слоты первого дескриптора до терминатора: столько rdex и насчитает.
    let slots = (0..)
        .take_while(|i| mapped[first_thunk + i * 8..first_thunk + i * 8 + 8] != [0u8; 8])
        .count();
    assert!(slots >= 3, "the first descriptor of calls-x64-Od imports a few functions");
    mapped[import_rva..import_rva + 4].copy_from_slice(&0u32.to_le_bytes()); // OriginalFirstThunk

    // Соседний модуль с двумя экспортами, по своей базе.
    let lib_base = 0x7FF0_0000_0000u64;
    let lib = rdex::facts::PeImage::load(
        &pe_fixture::x64()
            .with_base(lib_base)
            .with_exports(vec![
                pe_fixture::Export::code("parse_header", 0x1000),
                pe_fixture::Export::code("free_header", 0x1040),
            ])
            .build(),
    )
    .expect("fixture is a PE")
    .image()
    .to_flat();
    mapped[first_thunk..first_thunk + 8].copy_from_slice(&(lib_base + 0x1040).to_le_bytes());
    mapped[first_thunk + 8..first_thunk + 16].copy_from_slice(&(lib_base + 0x1000).to_le_bytes());

    let size = u32::try_from(mapped.len()).unwrap();
    let dump = DumpFile::write(&minidump_with_modules(
        &[(base, &mapped), (lib_base, &lib)],
        &[
            (base, size, r"C:\game\Core.dll"),
            (lib_base, pe_fixture::SIZE_OF_IMAGE, r"C:\game\lib.dll"),
        ],
    ));
    let image = Image::open_path(&dump.0).expect("rdex must accept this dump");
    let named: Vec<(u64, Option<&str>)> = image
        .imports_slice()
        .iter()
        .filter(|i| {
            i.importer.as_deref() == Some("Core.dll") && i.iat_addr < base + first_thunk as u64 + 16
        })
        .filter(|i| i.iat_addr >= base + first_thunk as u64)
        .map(|i| (i.iat_addr, i.name.as_deref()))
        .collect();
    let slot = base + first_thunk as u64;
    assert_eq!(named, vec![(slot, Some("free_header")), (slot + 8, Some("parse_header"))]);
    let line = format!(
        r"C:\game\Core.dll: 1 import descriptors without a name table (PE0120), {slots} IAT slots: 2 named by address through the dump's module exports, {} unnamed",
        slots - 2
    );
    let diag = image.diagnostics();
    assert!(diag.iter().any(|d| d.contains(&line)), "want {line:?} in {diag:?}");
}

// ── R4: секции дампа — его захваченные регионы ───────────────────────────────

/// Секции дампа — ровно регионы `captured_regions()` (начало, конец, EXEC),
/// и права каждого региона — те же, что прежний источник
/// (`create_memory().permissions(start)`): старый и новый код отвечают
/// одинаково. Диапазоны в дампе — вразнобой и встык.
#[test]
fn sections_of_a_dump_are_exactly_its_captured_regions_with_their_permissions() {
    use rdex::facts::{MemoryTrait as _, MinidumpLoader, Permission, ProcessTrait as _};
    let dump = minidump_with_ranges(
        &[
            (PAYLOAD_ADDR + 0x3000, PAYLOAD),
            (0x1000, PAYLOAD),
            (PAYLOAD_ADDR, &[0xCC; 0x40]),
            (PAYLOAD_ADDR + 0x40, PAYLOAD),
        ],
        MODULE_BASE,
        MODULE_SIZE,
        MODULE_NAME,
    );
    let file = DumpFile::write(&dump);
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let loader = MinidumpLoader::load(&file.0).expect("the same dump through rdex");
    let memory = loader.create_memory().expect("memory");
    let regions: Vec<(u64, u64, bool)> = loader
        .captured_regions()
        .map(|r| {
            let old = memory.permissions(r.start()).ok().map(|p| p.bits());
            assert_eq!(Some(r.permissions().bits()), old, "{:#x}", r.start());
            (r.start(), r.end(), r.permissions().contains(Permission::EXEC))
        })
        .collect();
    let mut sections: Vec<(u64, u64, bool)> =
        image.sections().iter().map(|s| (s.start, s.end, s.executable)).collect();
    sections.sort_unstable();
    assert_eq!(sections, regions);
    assert_eq!(image.end(), regions.last().unwrap().1);
    let meta = image.dump_meta().expect("a dump");
    assert_eq!(meta.guessed_protection.regions, regions.len(), "no memory-info stream here");
    assert!(meta.guessed_protection.no_info_stream);
}

/// Регион модуля дампа без `MemoryInfoListStream` (права угаданы: всё
/// исполняемо) листинг режет по таблице секций модуля: `.text` — код,
/// заголовки, `.pdata`, `.edata` — данные. Анализ (`sections`) не меняется.
#[test]
fn listing_sections_of_a_dump_module_follow_its_section_table() {
    let pe_file = pe_fixture::x64()
        .with_pdata(vec![pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();
    let mapped = rdex::facts::PeImage::load(&pe_file).expect("fixture is a PE").image().to_flat();
    let base = pe_fixture::PREFERRED_BASE_64;
    let dump = minidump_with_mapped_bytes(
        base,
        &mapped,
        base,
        pe_fixture::SIZE_OF_IMAGE,
        r"C:\mapped.exe",
    );
    let file = DumpFile::write(&dump);
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    assert!(
        image.sections().iter().all(|s| s.executable),
        "no memory info stream: the dump guesses every range executable"
    );
    let pieces: Vec<(u64, u64, bool)> = image
        .listing_sections()
        .iter()
        .map(|s| (s.start - base, s.end - base, s.executable))
        .collect();
    let text = u64::from(pe_fixture::TEXT_RVA);
    let pdata = u64::from(pe_fixture::PDATA_RVA);
    let edata = u64::from(pe_fixture::EDATA_RVA);
    let end = u64::from(pe_fixture::SIZE_OF_IMAGE);
    assert_eq!(
        pieces,
        vec![(0, text, false), (text, pdata, true), (pdata, edata, false), (edata, end, false)]
    );
    assert!(image.listing_sections().iter().all(|s| s.name == "mapped.exe"));
}

/// Файл образа модуля для дампа — на диске, по drive-absolute пути (такой
/// путь rdex открывает сам); удаляется при drop.
struct ModuleFile(std::path::PathBuf);

impl ModuleFile {
    fn write(bytes: &[u8]) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("vect-image-test-module-{}-{seq}.dll", std::process::id()));
        std::fs::write(&path, bytes).expect("write module file");
        Self(path)
    }
}

impl Drop for ModuleFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// EXT-1: `MiniDumpNormal` — у модуля в дампе нет ни одной страницы, кроме
/// окна вокруг `rip` потока. Его заголовки, `.text`, `.pdata` и экспорты
/// приходят из файла модуля на диске (rdex сверил `TimeDateStamp` и
/// `SizeOfImage` с записью дампа), байты дампа — поверх; куски с диска —
/// секции модуля, только для чтения; `DumpMeta::headerless_modules` и
/// строка диагностики говорят, что пришло с диска и чему образа нет.
#[test]
fn a_module_without_pages_in_the_dump_is_read_from_its_image_on_disk() {
    let text: Vec<u8> = (0..0x80u8).map(|i| 0x90 ^ i).collect();
    let pe_file = pe_fixture::x64()
        .with_text(text.clone())
        .with_pdata(vec![
            pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
            pe_fixture::RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
        ])
        .with_exports(vec![
            pe_fixture::Export::code("parse_header", 0x1000),
            pe_fixture::Export::code("free_header", 0x1040),
        ])
        .build();
    let module = ModuleFile::write(&pe_file);
    let path = module.0.to_string_lossy().into_owned();
    assert!(path.as_bytes().get(1) == Some(&b':'), "drive-absolute: {path}");
    let base = pe_fixture::PREFERRED_BASE_64;
    let gone = base + 0x0010_0000;
    // Окно вокруг `rip` — байты процесса, не файла: они и должны читаться.
    let window_at = base + u64::from(pe_fixture::TEXT_RVA) + 0x10;
    let window = [0xCCu8; 0x10];
    let dump = DumpFile::write(&minidump_with_modules(
        &[(window_at, &window)],
        &[(base, pe_fixture::SIZE_OF_IMAGE, &path), (gone, 0x2000, r"C:\nowhere\gone.dll")],
    ));
    let image = Image::open_path(&dump.0).expect("the dump opens");

    // Байты: заголовки и `.text` — из файла, окно — из дампа.
    assert_eq!(image.bytes_at(base, 2).as_deref(), Some(&b"MZ"[..]));
    let text_at = base + u64::from(pe_fixture::TEXT_RVA);
    assert_eq!(image.bytes_at(text_at, 0x10).as_deref(), Some(&text[..0x10]));
    assert_eq!(image.bytes_at(window_at, 0x10).as_deref(), Some(&window[..]));
    assert_eq!(image.bytes_at(window_at + 0x10, 0x10).as_deref(), Some(&text[0x20..0x30]));

    // Секции модуля: куски с диска вокруг захваченного окна, `.text` —
    // исполняемый, всё с диска — только для чтения.
    let name = module.0.file_name().unwrap().to_string_lossy().into_owned();
    let mine: Vec<&vect_image::Section> =
        image.sections().iter().filter(|s| s.name == name).collect();
    assert!(mine.iter().any(|s| s.start == base), "headers: {mine:?}");
    assert!(mine.iter().any(|s| s.executable && s.start == text_at && s.end == window_at));
    assert!(mine.iter().any(|s| s.executable && s.start == window_at + 0x10));
    assert!(image.is_executable(text_at) && image.is_executable(window_at + 0x10));
    assert!(image.is_read_only(text_at, 0x10));
    let mut sorted: Vec<(u64, u64)> = mine.iter().map(|s| (s.start, s.end)).collect();
    sorted.sort_unstable();
    assert!(sorted.windows(2).all(|w| w[0].1 <= w[1].0), "no overlap: {sorted:x?}");
    assert!(image.end() >= base + u64::from(pe_fixture::SIZE_OF_IMAGE) - 0x1000);

    // Директории модуля читаются: `.pdata`, экспорты, точка входа.
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
    assert_eq!(bounds, [(text_at, text_at + 0x20), (text_at + 0x20, text_at + 0x80)]);
    let exports: Vec<&str> = image.exports_slice().iter().map(|e| e.name.as_str()).collect();
    assert!(exports.contains(&"parse_header") && exports.contains(&"free_header"), "{exports:?}");
    assert_eq!(image.entry_point(), Some(text_at));

    // Видно, что пришло с диска и чему образа нет.
    let meta = image.dump_meta().expect("a dump");
    assert_eq!(
        meta.headerless_modules,
        [
            vect_image::HeaderlessModule {
                base,
                size: u64::from(pe_fixture::SIZE_OF_IMAGE),
                name: path.clone(),
                from_disk: true,
            },
            vect_image::HeaderlessModule {
                base: gone,
                size: 0x2000,
                name: r"C:\nowhere\gone.dll".to_owned(),
                from_disk: false,
            },
        ]
    );
    let diag = image.diagnostics().join("\n");
    assert!(diag.contains("1 module(s) read from their image on disk"), "{diag}");
    assert!(diag.contains(&name) && diag.contains("not read: gone.dll"), "{diag}");
    // F26: и почему образа нет — строкой о модуле, одной.
    let why = format!(
        "module image of gone.dll at {gone:#x} not read from disk: no file on this machine \
         matches the dump's record of C:\\nowhere\\gone.dll"
    );
    assert_eq!(diag.matches(&why).count(), 1, "{diag}");
    assert!(!diag.contains(&format!("module image of {name}")), "{diag}");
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
    let image = Image::open_path(&dump.0).expect("the dump opens");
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
    let image = Image::open_path(&dump.0).expect("the dump opens");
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
    let image = Image::open_path(&dump.0).expect("the dump opens");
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
    let image = Image::open_path(&dump.0).expect("the dump opens");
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
