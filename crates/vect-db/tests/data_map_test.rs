//! F21: карта данных модуля (rdex K3, FACTS 21) — запрос
//! `vect_db::module_data_types` над настоящим файлом System32 и над его
//! модулем в дампе: заголовочные глобалы и структуры названы (соглашение
//! MSVC CRT) и типизированы, строки диагностики карты — все, с кодом
//! первым, и доходят до групп диагностик образа.

#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;

use vect_db::{ModuleBase, module_data_types};
use vect_image::Cancel;

const KERNEL32: &str = r"C:\Windows\System32\kernel32.dll";

fn code_of(line: &str) -> Option<&str> {
    line.split(": ")
        .find(|p| p.len() == 6 && p.starts_with("PE") && p[2..].bytes().all(|c| c.is_ascii_digit()))
}

/// PE: `__security_cookie` (поле `SecurityCookie` конфигурации загрузки) —
/// `uintptr_t`, доказан заголовком; `_load_config_used` — структура
/// заголовка; диагностика — все записи rdex, ни одна не потеряна.
#[test]
fn a_pe_names_and_types_its_header_items_and_keeps_every_diagnostic() {
    if !vect_image::test_input::present(KERNEL32) {
        return;
    }
    let file = std::fs::read(KERNEL32).unwrap();
    let (db, img) = vect_db::open(&file).unwrap();
    let base = img.parsed(&db).base();
    let t = module_data_types(&db, img, ModuleBase::new(&db, base));
    assert_eq!(t.door, Some("file"));
    assert!(t.rows.len() > 100, "{} rows", t.rows.len());
    let cookie = t.rows.iter().find(|r| r.label() == Some("__security_cookie")).expect("cookie");
    assert_eq!((cookie.kind, cookie.ty.as_deref()), ("global", Some("uintptr_t")));
    assert_eq!(cookie.tier, "proven");
    assert!(!cookie.proof.is_empty());
    assert_eq!(t.typed_at(cookie.start).map(|r| r.start), Some(cookie.start));
    let config = t.rows.iter().find(|r| r.label() == Some("_load_config_used")).expect("config");
    assert_eq!(config.ty.as_deref(), Some("IMAGE_LOAD_CONFIG_DIRECTORY"));

    // Ни одна запись rdex не потеряна: столько строк, сколько записей у
    // самой карты, каждая — `data map: <код>: …`.
    let raw = img.parsed(&db);
    let types = vect_db::module_types(&db, img, ModuleBase::new(&db, base)).clone();
    let map = vect_db::function_map(&db, img).clone();
    let (map, _) = raw
        .module_data_map(base, types.as_deref(), map.as_deref(), None, &Cancel::none())
        .unwrap()
        .expect("the image is its module");
    assert_eq!(t.diagnostics.len(), map.diagnostics().iter().count());
    for line in &t.diagnostics {
        assert!(line.starts_with("data map: ") && code_of(line).is_some(), "{line}");
    }
    // …и доходят до групп диагностик образа тем же разбором, что прочие.
    let groups = vect_db::image_diagnostic_groups(&db, img);
    for line in &t.diagnostics {
        assert!(groups.iter().any(|g| g.lines.contains(line)), "{line} is not in the groups");
    }
    for g in groups.iter().filter(|g| g.context == "data map") {
        assert!(g.code.as_deref().is_some_and(|c| c.starts_with("PE0")), "{g:?}");
    }
}

/// Модуль дампа — дверь модуля дампа (база в наборе модулей rdex): те же
/// заголовочные элементы, значения — из дампа; у дампа как целого строк
/// карты в диагностике образа нет (карта — по модулю, по запросу).
#[test]
fn a_dump_module_goes_through_the_dump_door() {
    if !vect_image::test_input::present(KERNEL32) {
        return;
    }
    let file = std::fs::read(KERNEL32).unwrap();
    let pe = rdex::facts::PeImage::load(&file).unwrap();
    let base = pe.base();
    let mapped = pe.image().to_flat();
    let size = u32::try_from(mapped.len()).unwrap();
    let dump = minidump::DumpFile::write(&minidump::minidump_with_ranges(
        &[(base, &mapped)],
        base,
        size,
        KERNEL32,
    ));
    let (db, img) = vect_db::open_path(&dump.0).unwrap();
    let t = module_data_types(&db, img, ModuleBase::new(&db, base));
    assert!(matches!(t.door, Some("dump-module" | "memory")), "{:?}", t.door);
    let cookie = t.rows.iter().find(|r| r.label() == Some("__security_cookie")).expect("cookie");
    assert_eq!(cookie.ty.as_deref(), Some("uintptr_t"));
    assert!(cookie.value.starts_with("dump") || cookie.value == "memory", "{}", cookie.value);
    for line in &t.diagnostics {
        assert!(line.starts_with(&format!("data map of kernel32.dll at {base:#x}: ")), "{line}");
    }
    assert!(vect_db::data_map_diagnostics(&db, img).is_empty());
    // Не модуль — пустая проекция без двери.
    let none = module_data_types(&db, img, ModuleBase::new(&db, base + 0x10));
    assert!(none.door.is_none() && none.rows.is_empty());
}
