//! Качество 2026-09-23: шаблон из одних `??` отвергается, находки
//! ограничены, `search hex/pattern` видит патч (как `find_bytes`), страницы
//! не копируют образ до патча, телеметрия выключается и ограничена.

use std::path::{Path, PathBuf};

use vect_analysis::CodeSource;
use vect_db::{
    Db as _, MAX_FIND_HITS, PageSource, Pattern, PatternError, SearchMode, SearchQuery, find_bytes,
    open, patch, search,
};

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    if !p.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", p.display()));
        return None;
    }
    Some(std::fs::read(p).unwrap())
}

#[test]
fn an_all_wildcard_pattern_is_rejected() {
    assert!(matches!("?? ??".parse::<Pattern>(), Err(PatternError::NoConcreteByte)));
    assert!(matches!("??".parse::<Pattern>(), Err(PatternError::NoConcreteByte)));
    assert!("?? 90".parse::<Pattern>().is_ok());
}

#[test]
fn find_bytes_is_capped_and_sorted() {
    let Some(file) = corpus("calls-x64-Od.exe") else { return };
    let (db, img) = open(&file).unwrap();
    // Один байт с джокером — совпадает почти везде в коде.
    let pat: Pattern = "00 ??".parse().unwrap();
    let hits = find_bytes(&db, img, &pat);
    assert!(hits.len() <= MAX_FIND_HITS);
    assert!(hits.windows(2).all(|w| w[0] < w[1]));
}

fn hex_search(
    db: &vect_db::Database,
    img: vect_db::ImageInput,
    mode: SearchMode,
    q: &str,
) -> Vec<u64> {
    let names = Default::default();
    let overlay = Default::default();
    let query = SearchQuery { mode, query: q, insn_addr: None, names: &names, overlay: &overlay };
    search(db, img, &query).unwrap().into_iter().map(|h| h.addr).collect()
}

#[test]
fn search_hex_and_pattern_see_patches_like_find_bytes() {
    let Some(file) = corpus("calls-x64-Od.exe") else { return };
    let (mut db, img) = open(&file).unwrap();
    let entry = img.parsed(&db).entry_point().unwrap();
    let old = PageSource::new(&db, img).bytes_at(entry, 6).unwrap().to_vec();
    let new: Vec<u8> = old.iter().map(|b| b ^ 0xa5).collect();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ");

    assert!(hex_search(&db, img, SearchMode::Hex, &hex(&old)).contains(&entry));
    patch(&mut db, entry, &new).unwrap();
    assert!(hex_search(&db, img, SearchMode::Hex, &hex(&new)).contains(&entry));
    assert!(!hex_search(&db, img, SearchMode::Hex, &hex(&old)).contains(&entry));
    let loose = format!("{} ?? {}", hex(&new[..2]), hex(&new[3..]));
    assert!(hex_search(&db, img, SearchMode::Pattern, &loose).contains(&entry));
    // Превью — патченные байты.
    let names = Default::default();
    let overlay = Default::default();
    let q = SearchQuery {
        mode: SearchMode::Hex,
        query: &hex(&new),
        insn_addr: None,
        names: &names,
        overlay: &overlay,
    };
    let hit = search(&db, img, &q).unwrap().into_iter().find(|h| h.addr == entry).unwrap();
    assert!(hit.preview.starts_with(&hex(&new[..2])), "{}", hit.preview);
}

#[test]
fn search_hex_still_finds_bytes_in_data_sections() {
    let Some(file) = corpus("calls-x64-Od.exe") else { return };
    let (db, img) = open(&file).unwrap();
    let image = img.parsed(&db);
    let data = image.sections().iter().find(|s| !s.executable && s.end - s.start >= 64).unwrap();
    // Первые 8 ненулевых байт секции данных.
    let bytes = image.bytes_at(data.start, (data.end - data.start) as usize).unwrap();
    let off = bytes.windows(8).position(|w| w.iter().all(|&b| b != 0)).expect("8 non-zero bytes");
    let needle: Vec<String> = bytes[off..off + 8].iter().map(|b| format!("{b:02x}")).collect();
    let hits = hex_search(&db, img, SearchMode::Hex, &needle.join(" "));
    assert!(hits.contains(&(data.start + off as u64)), "{hits:x?}");
    assert!(hits.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn pages_share_the_image_until_patched() {
    let Some(file) = corpus("calls-x64-Od.exe") else { return };
    let (mut db, img) = open(&file).unwrap();
    let entry = img.parsed(&db).entry_point().unwrap();
    let page = db.pages().page_at(entry).unwrap();
    assert!(!page.bytes(&db).is_owned(), "a fresh page borrows the image");
    let byte = page.bytes(&db)[(entry - page.start(&db)) as usize];
    patch(&mut db, entry, &[byte ^ 1]).unwrap();
    let page = db.pages().page_at(entry).unwrap();
    assert!(page.bytes(&db).is_owned(), "a patched page owns its copy");
    // Соседняя страница (если есть) по-прежнему заём.
    if let Some(other) = db.pages().page_at(page.end(&db) + 32) {
        assert!(!other.bytes(&db).is_owned());
    }
    // Образ не изменился.
    assert_eq!(img.parsed(&db).bytes_at(entry, 1).unwrap()[0], byte);
}

#[test]
fn telemetry_can_be_switched_off_and_on() {
    let Some(file) = corpus("calls-x64-Od.exe") else { return };
    let (db, img) = open(&file).unwrap();
    db.set_telemetry(false);
    let _ = vect_db::queries::functions(&db, img);
    assert!(db.take_executed().is_empty(), "disabled telemetry records nothing");
    db.set_telemetry(true);
    let _ = vect_db::imports(&db, img);
    assert!(!db.take_executed().is_empty());
    assert_eq!(db.telemetry_dropped(), 0);
}

#[test]
fn a_hex_needle_longer_than_the_halo_is_found_across_a_page_boundary() {
    let Some(file) = corpus("lua-x64-O2.exe").or_else(|| corpus("calls-x64-Od.exe")) else {
        return;
    };
    let (db, img) = open(&file).unwrap();
    let image = img.parsed(&db);
    // Граница страницы с 20 байтами кода до и после — в любой исполняемой
    // секции (RV-F1: раньше короткая первая секция тихо пропускала тест).
    let boundary = image
        .sections()
        .iter()
        .filter(|s| s.executable)
        .find_map(|s| {
            let b = s.start + vect_db::PAGE;
            (b + 32 <= s.end).then_some(b)
        })
        .expect("the sample has code across a page boundary");
    let at = boundary - 20;
    let bytes = image.bytes_at(at, 40).unwrap();
    let needle: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let hits = hex_search(&db, img, SearchMode::Hex, &needle.join(""));
    assert!(hits.contains(&at), "{hits:x?}");
}

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

/// fuzz `slow-unit` (image_open): `.pdata`, где каждая запись тянется до
/// конца `.text`. Образ отдаёт записи как объявлены, а запрос
/// `function_bounds` — предел обхода: запись кончается на начале следующей,
/// и CFG функции не проходит код соседей (иначе обнаружение и каждый `cfg`
/// квадратичны: 45 с в release на 196-КБ `.text` из NOP).
#[test]
fn overlapping_pdata_entries_bound_each_walk_by_the_next_start() {
    use vect_db::queries::{Function, cfg, function_bounds, functions};
    const N: u32 = 40;
    const STEP: u32 = 8;
    let text_end = pe_fixture::TEXT_RVA + 0x200;
    let mut text = vec![0x90; 0x200];
    text[0x1FF] = 0xC3;
    let entries: Vec<pe_fixture::RuntimeFunction> = (0..N)
        .map(|i| pe_fixture::RuntimeFunction {
            begin_rva: pe_fixture::TEXT_RVA + i * STEP,
            end_rva: text_end,
        })
        .collect();
    let file = pe_fixture::x64().with_text(text).with_pdata(entries).build();
    let (db, img) = open(&file).unwrap();
    let base = img.parsed(&db).base();
    let declared = img.parsed(&db).function_bounds_slice();
    assert!(declared.iter().all(|b| b.end == base + u64::from(text_end)), "image keeps them as is");

    let bounds = function_bounds(&db, img);
    assert_eq!(bounds.len(), N as usize);
    for (i, &(s, e)) in bounds.iter().enumerate() {
        let next =
            if i + 1 < N as usize { s + u64::from(STEP) } else { base + u64::from(text_end) };
        assert_eq!(e, next, "entry {i} at {s:#x}");
    }
    let found = functions(&db, img);
    assert!(found.len() >= N as usize, "{found:x?}");
    let first = base + u64::from(pe_fixture::TEXT_RVA);
    let graph = cfg(&db, img, Function::new(&db, first));
    let last_end = graph.blocks().map(|(_, b)| b.end).max().unwrap();
    assert!(last_end <= first + u64::from(STEP), "walked past the next entry: {last_end:#x}");
}

#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;

/// Модуль дампа — фикстура, отображённая rdex по RVA и положенная одним
/// диапазоном по базе `base`.
fn mapped_module(base: u64, text: Vec<u8>, pdata: Vec<pe_fixture::RuntimeFunction>) -> Vec<u8> {
    let file = pe_fixture::x64().with_base(base).with_text(text).with_pdata(pdata).build();
    rdex::facts::PeImage::load(&file).expect("fixture is a PE").image().to_flat()
}

/// RV-B (2): семена `.pdata` модуля дампа, лежащего ниже первого модуля
/// списка (база дампа — база первого модуля), не теряются, и правило
/// `int3`-заполнителя считает RVA от базы своего модуля. Прежде
/// `checked_sub(image.base())` молча выбрасывал все записи такого модуля.
#[test]
fn pdata_seeds_of_a_dump_module_below_the_first_module_are_kept() {
    let (high, low) = (0x2_0000_0000u64, 0x1_0000_0000u64);
    let text_rva = u64::from(pe_fixture::TEXT_RVA);
    // `ret` на +0; на +0xC — четыре `int3` до границы 16, `ret` на +0x10.
    let mut text = vec![0xC3; 0x20];
    text[0xC..0x10].fill(0xCC);
    let pdata = |begin: u64, end: u64| pe_fixture::RuntimeFunction {
        begin_rva: (text_rva + begin) as u32,
        end_rva: (text_rva + end) as u32,
    };
    let first = mapped_module(high, vec![0xC3], Vec::new());
    let below = mapped_module(low, text, vec![pdata(0, 1), pdata(0xC, 0x11)]);
    let size = pe_fixture::SIZE_OF_IMAGE;
    let bytes = minidump::minidump_with_modules(
        &[(low, &below), (high, &first)],
        &[(high, size, r"C:\app.exe"), (low, size, r"C:\below.dll")],
    );
    let dump = minidump::DumpFile::write(&bytes);
    let (db, img) = vect_db::open_path(&dump.0).expect("open dump");
    let image = img.parsed(&db);
    assert_eq!(image.base(), high, "the dump's base is the first module's");
    let declared: Vec<u64> = image.function_bounds_slice().iter().map(|b| b.start).collect();
    assert_eq!(declared, vec![low + text_rva, low + text_rva + 0xC]);

    let found = vect_db::queries::functions(&db, img);
    assert!(found.contains(&(low + text_rva)), "{found:x?}");
    assert!(found.contains(&(low + text_rva + 0x10)), "moved past the filler: {found:x?}");
    assert!(!found.contains(&(low + text_rva + 0xC)), "filler is not a start: {found:x?}");
}

/// RV-B (11): у образа без релокаций слоты-указатели угадываются по
/// выровненным словам неисполняемых секций; регион дампа в последних байтах
/// адресного пространства (начало не выровнено, до выровненного слота —
/// переполнение `u64`) пропускается, а не роняет запрос.
#[test]
fn a_data_region_at_the_top_of_the_address_space_does_not_overflow_the_slot_scan() {
    let top = u64::MAX - 6; // [top, u64::MAX): 6 байт, до кратного 8 — за 2^64
    let code = 0x10000u64;
    let bytes = minidump::minidump_with_info(
        &[(code, &[0xC3][..]), (top, &[1, 2, 3, 4, 5, 6][..])],
        &[],
        &[(code, 1, minidump::PAGE_EXECUTE_READ), (top, 6, minidump::PAGE_READONLY)],
    );
    let dump = minidump::DumpFile::write(&bytes);
    let (db, img) = vect_db::open_path(&dump.0).expect("open dump");
    let index = vect_db::section_index(&db, img);
    assert!(
        index.iter().any(|s| s.start == top && !s.executable),
        "the top region is a data section: {index:x?}"
    );
    assert!(vect_db::pointer_relocations(&db, img).sites.is_empty(), "no relocations");
    let _ = vect_db::data_refs(&db, img);
}

/// Граница rdex (29): `unwind_infos` читает таблицу, которую rdex прочитал
/// из директории исключений, а не байты секции `.pdata`. На MSVC-образах
/// корпуса ответ тот же, что у прежнего разбора секции (эталон ниже).
#[test]
fn unwind_infos_from_the_rdex_table_match_the_pdata_section_scan() {
    for name in ["calls-x64-Od.exe", "arrays-x64-O2.exe", "lua-x64-O2.exe"] {
        let Some(file) = corpus(name) else { continue };
        let (db, img) = open(&file).unwrap();
        let image = img.parsed(&db);
        let mut want = Vec::new();
        for s in image.sections().iter().filter(|s| s.name == ".pdata") {
            let bytes = image.bytes_at(s.start, (s.end - s.start) as usize).unwrap();
            for e in bytes.as_chunks::<12>().0 {
                let rd = |i: usize| u32::from_le_bytes([e[i], e[i + 1], e[i + 2], e[i + 3]]);
                if rd(0) == 0 && rd(4) == 0 {
                    break;
                }
                if rd(8) != 0 && rd(8) & 1 == 0 {
                    want.push(image.base() + u64::from(rd(8)));
                }
            }
        }
        want.sort_unstable();
        want.dedup();
        assert!(!want.is_empty(), "{name}");
        assert_eq!(vect_db::unwind_infos(&db, img), &want, "{name}");
    }
}

/// F26: модули дампа обходятся лениво (`pointer_relocations`), и заметок их
/// цепочки релокаций в `Image::diagnostics` открытия нет; их несёт
/// `image_diagnostics` — то, что показывает баннер листинга, — с модулем,
/// базой и кодом, после строк открытия. У PE строки уже в диагностике
/// открытия (F12b), и дважды они не попадают.
#[test]
fn a_dump_modules_relocation_walk_notes_reach_the_image_diagnostics() {
    let base = pe_fixture::PREFERRED_BASE_64;
    let mut mapped = mapped_module(base, vec![0xC3], Vec::new());
    let dir = pe_fixture::EDATA_RVA as usize + 0x100;
    // IMAGE_DIRECTORY_ENTRY_BASERELOC: e_lfanew 0x80, optional header —
    // 0x98, DataDirectory — +0x70, запись 5.
    pe_fixture::write32(&mut mapped, 0x108 + 5 * 8, dir as u32);
    pe_fixture::write32(&mut mapped, 0x108 + 5 * 8 + 4, 0xE);
    pe_fixture::write32(&mut mapped, dir, pe_fixture::PDATA_RVA);
    // SizeOfBlock 0xE — не кратно четырём: `PE1001`, загрузчик блок берёт.
    pe_fixture::write32(&mut mapped, dir + 4, 0xE);
    pe_fixture::write16(&mut mapped, dir + 8, (0xA << 12) | 0x10); // DIR64
    let bytes = minidump::minidump_with_modules(
        &[(base, &mapped)],
        &[(base, pe_fixture::SIZE_OF_IMAGE, r"C:\walked.dll")],
    );
    let dump = minidump::DumpFile::write(&bytes);
    let (db, img) = vect_db::open_path(&dump.0).expect("open dump");
    assert!(img.parsed(&db).diagnostics().is_empty(), "{:?}", img.parsed(&db).diagnostics());
    let shown = vect_db::image_diagnostics(&db, img);
    let head = format!("relocation directory of walked.dll at {base:#x}: PE1001: ");
    // F17: за строками релокаций — что сказал обход куч (у дампа без нитей —
    // нет TEB, строкой на мир).
    let [line, heaps @ ..] = &shown[..] else { panic!("{shown:?}") };
    assert!(line.starts_with(&head), "{shown:?}");
    assert!(!heaps.is_empty() && heaps.iter().all(|l| l.starts_with("heap walk")), "{shown:?}");
    assert_eq!(
        vect_db::pointer_relocations(&db, img).sites,
        [base + u64::from(pe_fixture::PDATA_RVA) + 0x10]
    );

    let file = pe_fixture::x64().build();
    let (db, img) = vect_db::open(&file).expect("valid PE");
    assert_eq!(vect_db::image_diagnostics(&db, img), img.parsed(&db).diagnostics());
}
