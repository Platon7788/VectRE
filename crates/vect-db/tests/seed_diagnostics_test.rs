//! SYNC-FIX: что сказали читатели семян — по строке на диагностику, и у
//! каждой свой уровень. Раньше строки одного чтения склеивались в одну, и
//! уровень брался из первого кода: отказ рядом с предупреждением показывался
//! предупреждением, а отказ scope/C++-читателя не показывался вовсе.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use vect_db::DiagLevel;

/// `AddressOfEntryPoint` фикстуры (`e_lfanew` 0x80, optional header 0x98).
const ENTRY_POINT: usize = 0x98 + 0x10;

/// Образ, чьё чтение семян говорит и предупреждение (точка входа вне кода,
/// `PE0018`), и отказы: `UNWIND_INFO` единственной записи `.pdata` — не
/// `UNWIND_INFO`, и scope- и C++-читатели rdex отказывают целиком.
fn mixed() -> Vec<u8> {
    let entry = pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1001 };
    let mut file = pe_fixture::x64().with_pdata(vec![entry]).build();
    pe_fixture::write32(&mut file, ENTRY_POINT, pe_fixture::PDATA_RVA);
    file
}

#[test]
fn a_refusal_and_a_warning_of_one_reading_keep_their_own_levels() {
    let (db, img) = vect_db::open(&mixed()).expect("the image itself opens");
    let lines = vect_db::seed_diagnostics(&db, img);
    let level = |l: DiagLevel| lines.iter().filter(|x| vect_db::diagnostic_level(x) == l).count();
    assert_eq!(level(DiagLevel::Warn), 1, "the entry point outside the code: {lines:#?}");
    assert_eq!(level(DiagLevel::Error), 2, "the scope and the C++ reader: {lines:#?}");

    // То же — в группах, которые видят баннер, MCP и CLI.
    let groups = vect_db::group_diagnostics(lines);
    let counts = vect_db::diagnostic_counts(&groups);
    assert_eq!((counts.warn, counts.error), (1, 2), "{groups:#?}");
    let warn = groups.iter().find(|g| g.code.as_deref() == Some("PE0018")).expect("its own group");
    assert_eq!((warn.level, warn.count()), (DiagLevel::Warn, 1));
}
