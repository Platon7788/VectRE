//! `data_refs` — ссылки кода на данные: строки, которые код берёт как
//! значение (`lea rcx, [aFmt]`), и чтения глобалов, по всему образу.

use vect_db::{DataRefKind, data_refs, open_path, strings};

#[test]
fn the_strings_corpus_references_its_strings_from_code() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/strings-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let (db, img) = open_path(&path).unwrap();
    let refs = data_refs(&db, img);
    assert!(!refs.all().is_empty(), "code of a C program touches data");
    let image = img.parsed(&db);
    assert!(
        refs.all()
            .iter()
            .all(|r| image.sections().iter().any(|s| (s.start..s.end).contains(&r.to))),
        "every target lies in a section"
    );
    assert!(refs.all().windows(2).all(|w| w[0] <= w[1]), "sorted by target");
    let strs = strings(&db, img);
    let referenced = strs
        .iter()
        .filter(|s| refs.to(s.addr).iter().any(|r| r.kind == DataRefKind::Offset))
        .count();
    assert!(referenced > 0, "at least one string is taken by `lea` / `push offset`");
    // Мемо: второй вызов — та же ссылка.
    assert!(std::ptr::eq(refs, data_refs(&db, img)));
}

/// Пункт 5: слоты по релокациям — только в неисполняемых секциях, у
/// каждого — ссылка «данные → данные» на адрес внутри секций; запрос не
/// ждёт discovery (факт о байтах). x86 и x64 корпуса `fptr` — таблицы
/// указателей на функции в `.rdata`/`.data`.
#[test]
fn relocated_slots_in_data_become_data_to_data_references() {
    for name in ["fptr-x86-O2.exe", "fptr-x64-O2.exe"] {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
        if !path.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", path.display()));
            continue;
        }
        let (db, img) = open_path(&path).unwrap();
        let image = img.parsed(&db);
        let relocs = vect_db::pointer_relocations(&db, img);
        assert!(relocs.refused.is_empty(), "{name}: {:?}", relocs.refused);
        assert!(!relocs.sites.is_empty(), "{name}: an MSVC image relocates its data pointers");
        assert!(
            relocs.sites.iter().all(|&a| !image.is_executable(a)),
            "{name}: only slots outside code"
        );
        let refs = vect_db::data_pointer_refs(&db, img);
        assert!(!refs.all().is_empty(), "{name}");
        for r in refs.all() {
            assert_eq!(r.kind, DataRefKind::Pointer);
            assert!(relocs.sites.binary_search(&r.from).is_ok(), "{name}: {r:x?}");
            assert!(image.sections().iter().any(|s| s.contains(r.to)), "{name}: {r:x?}");
        }
    }
}
