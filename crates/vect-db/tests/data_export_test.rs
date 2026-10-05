//! LST-4: экспорт символа данных (vftable, RTTI, переменная) — не семя
//! функции, даже в исполняемой секции; его имя остаётся на адресе.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use vect_db::FunctionSource;
use vect_db::queries::functions;

/// `.text`: `ret` на входе, затем «vftable» из двух указателей на код
/// (байты, которые `looks_like_code` принял бы), затем функция `f`.
fn fixture(vftable_name: &'static str) -> Vec<u8> {
    let mut text = vec![0xC3; 0x10];
    // +0x10: 8 байт «таблицы» — `push ebp; mov ebp,esp; …` как код.
    text.extend_from_slice(&[0x55, 0x8B, 0xEC, 0x5D, 0xC3, 0x90, 0x90, 0x90]);
    text.resize(0x20, 0xCC);
    // +0x20: настоящая функция.
    text.extend_from_slice(&[0x55, 0x8B, 0xEC, 0x5D, 0xC3]);
    pe_fixture::x86()
        .with_text(text)
        .with_exports(vec![
            pe_fixture::Export { name: vftable_name, rva: pe_fixture::TEXT_RVA + 0x10 },
            pe_fixture::Export { name: "?f@@YAXXZ", rva: pe_fixture::TEXT_RVA + 0x20 },
        ])
        .build()
}

#[test]
fn a_data_symbol_export_does_not_start_a_function() {
    for name in ["??_7UBTQuery@@6B@", "??_R4UBTQuery@@6B@", "?GPropObject@@3PAVUObject@@A"] {
        let file = fixture(name);
        let (db, img) = vect_db::open(&file).expect("open fixture");
        let base = img.parsed(&db).base();
        let text = base + u64::from(pe_fixture::TEXT_RVA);
        assert!(img.parsed(&db).is_executable(text + 0x10), "the table sits in code");
        let found = functions(&db, img);
        assert!(!found.contains(&(text + 0x10)), "{name}: false function {found:x?}");
        assert!(found.contains(&(text + 0x20)), "{name}: the code export stays {found:x?}");
        let sources = vect_db::function_sources(&db, img);
        assert!(sources.contains(&(text + 0x20, FunctionSource::Export)), "{sources:?}");
        // Имя остаётся у адреса — меткой данных, а не функцией.
        assert_eq!(
            vect_db::export_names(&db, img).get(&(text + 0x10)).map(String::as_str),
            Some(name)
        );
    }
}

/// Неискажённое имя ничего не доказывает: такой экспорт в коде сеется с
/// проверкой кода, как слот указателя (`intUCanvasexecDrawText` у UE2 —
/// переменная в исполняемой секции дампа, `_ctype` msvcrt x86): код — да,
/// байты, которые кодом не выглядят, — нет.
#[test]
fn an_unmangled_export_in_code_is_seeded_after_a_code_check() {
    let file = fixture("kTable");
    let (db, img) = vect_db::open(&file).expect("open fixture");
    let text = img.parsed(&db).base() + u64::from(pe_fixture::TEXT_RVA);
    assert!(functions(&db, img).contains(&(text + 0x10)), "code passes");

    // Нули на месте «функции» — данные (`add [eax],al` — не код компилятора).
    let mut code = vec![0xC3; 0x10];
    code.extend_from_slice(&[0; 0x10]);
    code.extend_from_slice(&[0x55, 0x8B, 0xEC, 0x5D, 0xC3]);
    let file = pe_fixture::x86()
        .with_text(code)
        .with_exports(vec![
            pe_fixture::Export { name: "_ctype", rva: pe_fixture::TEXT_RVA + 0x10 },
            pe_fixture::Export { name: "Real", rva: pe_fixture::TEXT_RVA + 0x20 },
        ])
        .build();
    let (db, img) = vect_db::open(&file).expect("open fixture");
    let found = functions(&db, img);
    assert!(!found.contains(&(text + 0x10)), "zeros are data: {found:x?}");
    assert!(found.contains(&(text + 0x20)), "{found:x?}");
}
