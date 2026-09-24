//! `data_refs` — ссылки кода на данные: строки, которые код берёт как
//! значение (`lea rcx, [aFmt]`), и чтения глобалов, по всему образу.

use vect_db::{DataRefKind, data_refs, open_path, strings};

#[test]
fn the_strings_corpus_references_its_strings_from_code() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/strings-x64-Od.exe");
    if !path.is_file() {
        eprintln!("skipping {}: not present", path.display());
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
