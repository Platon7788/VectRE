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

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

/// LST-4: `mov al,[eax+table]` — чтение таблицы по индексу: начало таблицы
/// в секции данных — ссылка с шириной доступа (`byte_X`); в исполняемой
/// секции — если там не код; поле `[ecx+10h]` — не ссылка.
#[test]
fn a_register_based_table_read_references_the_table_in_data() {
    let base = pe_fixture::PREFERRED_BASE_32;
    let data = (base + u64::from(pe_fixture::PDATA_RVA)) as u32;
    let code_va = (base + u64::from(pe_fixture::TEXT_RVA) + 0x40) as u32;
    let mut text = vec![0x8A, 0x80]; // mov al,[eax+data]
    text.extend_from_slice(&data.to_le_bytes());
    text.extend_from_slice(&[0x8B, 0x80]); // mov eax,[eax+code_va]
    text.extend_from_slice(&code_va.to_le_bytes());
    text.extend_from_slice(&[0x8B, 0x41, 0x10, 0xC3]); // mov eax,[ecx+10h]; ret
    let file = pe_fixture::x86().with_text(text).build();
    let (db, img) = vect_db::open(&file).unwrap();
    let refs = data_refs(&db, img);
    let to_data = refs.to(u64::from(data));
    assert_eq!(to_data.len(), 1, "{:?}", refs.all());
    assert_eq!((to_data[0].kind, to_data[0].size), (DataRefKind::Access, 1));
    // `+0x40` в `.text` — не код ни одной функции (там нули за `ret`):
    // таблица в исполняемой секции, как у дампа с одной `.ncg0`.
    assert_eq!(refs.to(u64::from(code_va)).len(), 1, "{:?}", refs.all());
    assert!(refs.all().iter().all(|r| r.to != 0x10));

    // Смещение на собственный код функции — не таблица.
    let entry = (base + u64::from(pe_fixture::TEXT_RVA)) as u32;
    let mut text = vec![0x8A, 0x80]; // mov al,[eax+entry]
    text.extend_from_slice(&entry.to_le_bytes());
    text.push(0xC3);
    let file = pe_fixture::x86().with_text(text).build();
    let (db, img) = vect_db::open(&file).unwrap();
    assert!(data_refs(&db, img).to(u64::from(entry)).is_empty());
}
