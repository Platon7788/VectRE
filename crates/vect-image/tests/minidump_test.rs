//! Minidump as a read-only [`Image`]: sniff `MDMP`, load through rdex, never panic.
//!
//! The dump bytes are a compact header+streams fixture — not a copy of rdex's
//! thousand-line CONTEXT builder. Opening goes through [`Image::open_path`]: rdex
//! maps the file, so a dump has to live on disk — bytes are refused by name.

mod pe_fixture;

use std::path::PathBuf;

use vect_image::Image;

/// Фикстура дампа на диске: rdex отображает файл (mmap), а не читает байты —
/// поэтому путь. Файл удаляется при drop.
struct DumpFile(PathBuf);

impl DumpFile {
    fn write(bytes: &[u8]) -> Self {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        // Счётчик вдобавок к времени: тесты идут параллельно, а часы Windows
        // грубее наносекунды — два фикстура с одним именем перезаписывали
        // друг друга (флейки на соседних тестах).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("vect-image-test-{}-{n}-{seq}.dmp", std::process::id()));
        std::fs::write(&path, bytes).expect("write dump fixture");
        DumpFile(path)
    }
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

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

const MDMP: u32 = 0x504d_444d;
const MDMP_VERSION: u32 = 42899;
const MODULE_LIST_STREAM: u32 = 4;
const MEMORY_LIST_STREAM: u32 = 5;
const SYSTEM_INFO_STREAM: u32 = 7;
const ARCH_AMD64: u16 = 9;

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

    assert_eq!(image.bytes_at(PAYLOAD_ADDR, PAYLOAD.len()), Some(PAYLOAD));
    assert_eq!(image.bytes_at(PAYLOAD_ADDR + PAYLOAD.len() as u64, 1), None);
    assert_eq!(
        image.bytes_at(PAYLOAD_ADDR + 1, PAYLOAD.len()),
        None,
        "a read past the region end is None, not a shorter slice"
    );
    assert_eq!(image.bytes_at(0, 1), None);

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
    assert!(
        image.diagnostics().is_empty(),
        "no module header is captured, so nothing to diagnose: {:?}",
        image.diagnostics()
    );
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
    let mapped = rdex::facts::PeImage::load(&pe_file).expect("fixture is a PE").image().to_vec();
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
        image.function_bounds().iter().map(|b| (b.start, b.end)).collect();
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
    let mut mapped =
        rdex::facts::PeImage::load(&pe_file).expect("fixture is a PE").image().to_vec();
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

#[test]
fn a_dump_module_exports_are_read_through_rdex() {
    let file = dump_of_module_with_exports(|_| {});
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let base = pe_fixture::PREFERRED_BASE_64;
    let got: Vec<(String, u64, u16)> =
        image.exports().iter().map(|e| (e.name.clone(), e.addr, e.ordinal)).collect();
    assert_eq!(
        got,
        vec![
            ("parse_header".to_string(), base + 0x1000, 1),
            ("free_header".to_string(), base + 0x1040, 2)
        ]
    );
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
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
    assert!(image.exports().is_empty());
    let diag = image.diagnostics();
    assert!(diag.iter().any(|d| d.starts_with("export directory of ")), "{diag:?}");
}

/// Семена `cargo xtask fuzz minidump_open` — дампы этого файла, закоммиченные
/// в `crates/vect-image/fuzz/seeds/minidump_open/` (без них libFuzzer
/// начинал с пустого корпуса и почти не выходил за заголовок: cov 531).
fn fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mapped = |pe: Vec<u8>| rdex::facts::PeImage::load(&pe).expect("PE").image().to_vec();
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

/// Один `MINIDUMP_MEMORY_DESCRIPTOR` на диапазон: StartOfMemoryRange (u64),
/// DataSize (u32), Rva (u32) — 16 байт; данные всех диапазонов лежат подряд
/// сразу за каталогом потоков.
fn minidump_with_ranges(
    ranges: &[(u64, &[u8])],
    module_base: u64,
    module_size: u32,
    module_name: &str,
) -> Vec<u8> {
    let mut name = Vec::new();
    let units: Vec<u16> = module_name.encode_utf16().collect();
    name.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
    for u in units {
        name.extend_from_slice(&u.to_le_bytes());
    }

    let stream_count = 3u32;
    let dir_rva = 32u32;
    let body_rva = dir_rva + stream_count * 12;

    let payload_rva = body_rva;
    let payload_len: usize = ranges.iter().map(|(_, b)| b.len()).sum();
    let sys_rva = payload_rva + payload_len as u32;
    let sys_size = 56u32;
    let mem_rva = sys_rva + sys_size;
    let mem_size = 4 + 16 * ranges.len() as u32;
    let mod_rva = mem_rva + mem_size;
    let mod_size = 4 + 108;
    let name_rva = mod_rva + mod_size;

    let mut f = vec![0u8; name_rva as usize + name.len()];
    put32(&mut f, 0, MDMP);
    put32(&mut f, 4, MDMP_VERSION);
    put32(&mut f, 8, stream_count);
    put32(&mut f, 12, dir_rva);

    put32(&mut f, dir_rva as usize, SYSTEM_INFO_STREAM);
    put32(&mut f, dir_rva as usize + 4, sys_size);
    put32(&mut f, dir_rva as usize + 8, sys_rva);

    put32(&mut f, dir_rva as usize + 12, MEMORY_LIST_STREAM);
    put32(&mut f, dir_rva as usize + 16, mem_size);
    put32(&mut f, dir_rva as usize + 20, mem_rva);

    put32(&mut f, dir_rva as usize + 24, MODULE_LIST_STREAM);
    put32(&mut f, dir_rva as usize + 28, mod_size);
    put32(&mut f, dir_rva as usize + 32, mod_rva);

    put32(&mut f, mem_rva as usize, ranges.len() as u32);
    let mut at = payload_rva as usize;
    for (i, (addr, bytes)) in ranges.iter().enumerate() {
        f[at..at + bytes.len()].copy_from_slice(bytes);
        let d = mem_rva as usize + 4 + i * 16;
        put64(&mut f, d, *addr);
        put32(&mut f, d + 8, bytes.len() as u32);
        put32(&mut f, d + 12, at as u32);
        at += bytes.len();
    }

    put16(&mut f, sys_rva as usize, ARCH_AMD64);
    put16(&mut f, sys_rva as usize + 2, 6);
    f[sys_rva as usize + 6] = 8;
    f[sys_rva as usize + 7] = 1;
    put32(&mut f, sys_rva as usize + 8, 10);
    put32(&mut f, sys_rva as usize + 16, 22631);
    put32(&mut f, sys_rva as usize + 20, 2);

    put32(&mut f, mod_rva as usize, 1);
    let m = mod_rva as usize + 4;
    put64(&mut f, m, module_base);
    put32(&mut f, m + 8, module_size);
    put32(&mut f, m + 20, name_rva);

    f[name_rva as usize..name_rva as usize + name.len()].copy_from_slice(&name);
    f
}

fn put16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(f: &mut [u8], at: usize, v: u64) {
    f[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

// ── R2: импорты модулей дампа ────────────────────────────────────────────────

/// Файл с диска, отображённый в дамп одним диапазоном по своей базе, — и
/// тот же файл, открытый как PE.
fn file_and_its_dump(path: &str) -> Option<(Image, Image, String)> {
    let file = std::fs::read(path).ok()?;
    let pe = rdex::facts::PeImage::load(&file).expect("a real PE");
    let base = pe.base();
    let mapped = pe.image().to_vec();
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
            eprintln!("skipping {path}: not present");
            continue;
        };
        let want = from_file.imports();
        assert!(!want.is_empty(), "{path}: the file imports something");
        let got = from_dump.imports();
        assert!(got.iter().all(|i| i.importer.as_deref() == Some(name.as_str())), "{path}");
        let stripped: Vec<_> =
            got.into_iter().map(|i| vect_image::Import { importer: None, ..i }).collect();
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
        eprintln!("skipping {}: not present", path.display());
        return;
    };
    let pe = rdex::facts::PeImage::load(&file).expect("a real PE");
    let base = pe.base();
    let mut mapped = pe.image().to_vec();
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
    assert!(image.imports().is_empty());
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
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
