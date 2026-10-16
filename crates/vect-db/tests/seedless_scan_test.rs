//! DUMP-SEED: образ, у которого протектор затёр `AddressOfEntryPoint`, а
//! `.pdata` и экспортов нет (32-битный exe из дампа процесса), — функции
//! находит поиск прологов в коде без затравок; у образа с затравкой в той же
//! секции поиска нет.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use vect_db::FunctionSource;
use vect_db::queries::functions;

/// `.text`: f, `int3`, g (зовёт f), `int3`, мусор с прологом (`aaa`).
fn text() -> Vec<u8> {
    // f: push ebp; mov ebp,esp; mov eax,[ebp+8]; pop ebp; ret
    let mut t = vec![0x55, 0x8B, 0xEC, 0x8B, 0x45, 0x08, 0x5D, 0xC3, 0xCC];
    // g (+9): push ebp; mov ebp,esp; call f; pop ebp; ret
    t.extend([0x55, 0x8B, 0xEC, 0xE8]);
    let next = t.len() as i32 + 4;
    t.extend((-next).to_le_bytes());
    t.extend([0x5D, 0xC3, 0xCC]);
    // junk (+0x16): push ebp; mov ebp,esp; aaa; ret
    t.extend([0x55, 0x8B, 0xEC, 0x37, 0xC3]);
    t
}

/// PE с `AddressOfEntryPoint`, переписанным на `entry_rva`.
fn image(entry_rva: u32) -> Vec<u8> {
    let mut file = pe_fixture::x86().with_text(text()).build();
    let pe = u32::from_le_bytes(file[0x3C..0x40].try_into().unwrap()) as usize;
    file[pe + 0x28..pe + 0x2C].copy_from_slice(&entry_rva.to_le_bytes());
    file
}

#[test]
fn code_without_any_seed_is_found_by_prologue_with_a_code_check() {
    let (db, img) = vect_db::open(&image(0)).expect("open fixture");
    let text = img.parsed(&db).base() + u64::from(pe_fixture::TEXT_RVA);
    assert_eq!(img.parsed(&db).entry_point(), None, "the wiped entry is no seed");
    let found = functions(&db, img);
    assert_eq!(found, &[text, text + 9], "f and g, not the junk: {found:x?}");
    let sources = vect_db::function_sources(&db, img);
    assert_eq!(sources, vec![(text, FunctionSource::Scan), (text + 9, FunctionSource::Scan)]);
    assert_eq!(FunctionSource::Scan.key(), "scan");
    assert_eq!(vect_db::discovery_sources(&db, img).scan, 2);
}

#[test]
fn a_section_with_a_seed_is_not_scanned() {
    // Вход на g: f находит обход по вызову, мусор не трогается.
    let (db, img) = vect_db::open(&image(pe_fixture::TEXT_RVA + 9)).expect("open fixture");
    let text = img.parsed(&db).base() + u64::from(pe_fixture::TEXT_RVA);
    let sources = vect_db::function_sources(&db, img);
    assert_eq!(sources, vec![(text, FunctionSource::Call), (text + 9, FunctionSource::Entry)]);
}
