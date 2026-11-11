//! F21: строки данных с типом из карты данных модуля (rdex K3) — только
//! когда карта построена (`worker::data_maps`), с именем по соглашению MSVC
//! CRT, типом и ступенью в комментарии и доказательством в подсказке.

use super::*;
use crate::i18n::Locale;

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
    assert!(comment.starts_with("uintptr_t · proven · DATA XREF: "), "{comment}");
    assert_eq!(line_build::data_directive(line), "dq");
    // UI-4: ровно строка элемента и продолжения его ссылок — ни одной пустой
    // строки с тем же адресом (в снимке F21 они казались пустыми: их закрыла
    // подсказка, а первая ссылка уезжала со строки элемента).
    let at_cookie: Vec<&Line> = lines.iter().filter(|l| l.address == Some(cookie)).collect();
    assert_eq!(at_cookie[0].kind, LineKind::Data);
    for l in &at_cookie[1..] {
        assert_eq!(l.kind, LineKind::Comment);
        let text = l.comment.as_ref().map(|c| c.text.as_str()).unwrap_or("");
        assert!(!text.trim().is_empty(), "an empty row at the cookie: {at_cookie:#?}");
    }
    // Строк ровно столько, сколько разных ссылок: продолжение — ссылка.
    let texts: std::collections::BTreeSet<&str> =
        at_cookie.iter().filter_map(|l| l.comment.as_ref().map(|c| c.text.as_str())).collect();
    assert_eq!(texts.len(), at_cookie.len(), "{at_cookie:#?}");
    assert!(at_cookie.len() >= 2, "the cookie is read by the CRT more than once");
    let next = lines.iter().position(|l| l.address == Some(cookie)).unwrap() + at_cookie.len();
    assert_eq!(lines[next].address, Some(cookie + 8), "the next item follows the cookie");

    let row = tips.iter().find(|t| t.0 == cookie).map(|t| &t.1).expect("a tip");
    let (title, body) = crate::data_items::DataIndex::typed_tip(row, Locale::En);
    let texts: Vec<&str> = body.iter().map(|(_, l)| l.as_str()).collect();
    assert_eq!(title, "global uintptr_t — proven");
    assert!(texts.iter().any(|l| l.contains("MSVC CRT convention")), "{texts:?}");
    assert!(texts.iter().any(|l| l.starts_with("proof: ")), "{texts:?}");
    let (title, body) = crate::data_items::DataIndex::typed_tip(row, Locale::Ru);
    let texts: Vec<&str> = body.iter().map(|(_, l)| l.as_str()).collect();
    assert_eq!(title, "глобал uintptr_t — доказано");
    assert!(texts.iter().any(|l| l.contains("соглашение MSVC CRT")), "{texts:?}");
    // UI-POP: доказательство и значение — по-русски, по виду; цитаты rdex
    // нет — все виды доказательств cookie знакомы.
    assert!(texts.iter().any(|l| l.starts_with("доказательство: ")), "{texts:?}");
    assert!(texts.contains(&"значение: из файла"), "{texts:?}");
    assert!(body.iter().all(|(k, _)| *k != egui_listing::HintKind::Dim), "{texts:?}");
    let latin = |l: &&&str| {
        l.split(|c: char| !c.is_alphanumeric())
            .any(|w| w.len() > 3 && w.chars().all(|c| c.is_ascii_lowercase()))
    };
    // Ни одного английского слова, кроме имён и кода: строка имени
    // (`__security_cookie`) не проверяется, тип — в заголовке.
    let english: Vec<&&str> =
        texts.iter().filter(|l| !l.starts_with("имя: ")).filter(latin).collect();
    assert!(english.is_empty(), "English in the Russian tip: {english:?}");
}

/// F22: у дампа строки типов модуля (отказ rdex, `PE0046` о незахваченной
/// странице) приходят в группы окна «Диагностики» вместе со строками его
/// карты — когда задание карты модуля отработало. Модуль с `Machine` ARM64:
/// типы rdex не читает, строка — уровня Info.
#[test]
fn type_lines_of_a_dump_module_join_the_groups_with_its_data_map() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let file = std::fs::read(&path).unwrap();
    let pe = rdex::facts::PeImage::load(&file).unwrap();
    let base = pe.base();
    let mut mapped = pe.image().to_flat();
    let nt = u32::from_le_bytes(mapped[0x3C..0x40].try_into().unwrap()) as usize;
    mapped[nt + 4..nt + 6].copy_from_slice(&0xAA64u16.to_le_bytes());
    let size = u32::try_from(mapped.len()).unwrap();
    let dump =
        crate::minidump_fixture::DumpFile::write(&crate::minidump_fixture::minidump_with_ranges(
            &[(base, &mapped)],
            base,
            size,
            r"C:\f22-nowhere\arm64.exe",
        ));
    let slot = open_slot(&dump.0, None, Arc::from(Vec::<u64>::new())).expect("the dump opens");
    let msg = super::super::data_maps::compute(&slot, 1, base);
    let Msg::DataMapReady { groups: Some(groups), .. } = msg else { panic!("no groups") };
    let head = format!("type recovery of arm64.exe at {base:#x}: ");
    let group = groups
        .iter()
        .find(|g| g.lines.iter().any(|l| l.starts_with(&head)))
        .unwrap_or_else(|| panic!("no type line: {groups:#?}"));
    assert_eq!(group.level, vect_db::DiagLevel::Info, "{group:?}");
}
