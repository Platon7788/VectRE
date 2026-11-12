//! Окно «Vftable»: `Job::LoadVtables` на слоте — модуль адреса и его
//! таблицы (факты rdex), у PE — сам образ.

use super::*;

#[test]
fn a_real_dll_answers_its_module_and_vftables() {
    const DLL: &str = r"C:\Windows\System32\msvcp140.dll";
    let path = PathBuf::from(DLL);
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{DLL}: not present on this host"));
        return;
    }
    let slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("open");
    let parsed = slot.img.parsed(&slot.db);
    let (base, end) = (parsed.base(), parsed.end());
    let answer = super::super::handle::vtables_of(&slot, base).expect("rdex recovers the types");
    assert_eq!((answer.base, answer.end), (base, end));
    assert_eq!(answer.module, "msvcp140.dll");
    assert!(answer.rows.len() > 20, "{}", answer.rows.len());
    assert!(answer.rows.iter().all(|r| (base..end).contains(&r.addr)));
}

#[test]
fn a_c_image_without_classes_answers_an_empty_list() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-O2.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("corpus");
    let base = slot.img.parsed(&slot.db).base();
    let answer = super::super::handle::vtables_of(&slot, base).expect("an answer");
    assert_eq!(answer.module, "calls-x64-O2.exe");
    assert!(answer.rows.is_empty(), "{:?}", answer.rows.first());
}
