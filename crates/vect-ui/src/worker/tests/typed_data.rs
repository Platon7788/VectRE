//! F21: строки данных с типом из карты данных модуля (rdex K3) — только
//! когда карта построена (`worker::data_maps`), с именем по соглашению MSVC
//! CRT, типом и ступенью в комментарии и доказательством в подсказке.

use super::*;

#[test]
fn a_typed_global_appears_once_the_data_map_is_ready() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/strings-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("corpus");
    let _ = functions_of(&slot.db, slot.img);
    slot.functions_final.store(true, Ordering::Relaxed);
    slot.facts.mark_ready();
    let base = slot.img.parsed(&slot.db).base();
    let types =
        vect_db::module_data_types(&slot.db, slot.img, vect_db::ModuleBase::new(&slot.db, base));
    let cookie = types
        .rows
        .iter()
        .find(|r| r.label() == Some("__security_cookie"))
        .expect("an MSVC image states its security cookie")
        .start;
    let key = ListingDoc::chunk_key(cookie);
    let chunk = |slot: &Opened| {
        super::super::chunk::build_chunk_with_tips(
            slot,
            key,
            &Arc::default(),
            &BTreeMap::new(),
            Default::default(),
            Default::default(),
        )
    };
    let labelled = |lines: &[Line]| {
        lines.iter().any(|l| {
            l.address == Some(cookie) && l.operands.iter().any(|t| t.text == "__security_cookie")
        })
    };

    // Карта ещё не построена (её строит задание) — чанк её не ждёт.
    let (lines, _, tips) = chunk(&slot);
    assert!(!labelled(&lines), "the chunk must not use a map that is not ready");
    assert!(tips.is_empty());

    let msg = super::super::data_maps::compute(&slot, 1, base);
    assert!(matches!(msg, Msg::DataMapReady { base: b, groups: Some(_), .. } if b == base));
    let (lines, _, tips) = chunk(&slot);
    assert!(
        labelled(&lines),
        "{:#?}",
        lines.iter().filter(|l| l.address == Some(cookie)).collect::<Vec<_>>()
    );
    let line =
        lines.iter().find(|l| l.address == Some(cookie) && l.kind == LineKind::Data).unwrap();
    let comment = line.comment.as_ref().map(|c| c.text.as_str()).unwrap_or("");
    assert!(comment.starts_with("uintptr_t · proven"), "{comment}");
    assert_eq!(line_build::data_directive(line), "dq");
    let tip = tips.iter().find(|t| t.0 == cookie).map(|t| t.1.as_str()).expect("a tip");
    assert!(tip.starts_with("global uintptr_t — proven"), "{tip}");
    assert!(tip.contains("MSVC CRT convention") && tip.contains("proof: "), "{tip}");
}
