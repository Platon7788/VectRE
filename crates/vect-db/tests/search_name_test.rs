//! Pin: `search` name находит VA экспорта, в том числе `OrdN` и данные.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use std::collections::BTreeMap;

use vect_db::{SearchMode, SearchQuery, search};

fn name_hits(file: &[u8], query: &str) -> Vec<vect_db::SearchHit> {
    let (db, img) = vect_db::open(file).expect("open fixture");
    let names = BTreeMap::new();
    let overlay = BTreeMap::new();
    let q = SearchQuery {
        mode: SearchMode::Name,
        query,
        insn_addr: None,
        names: &names,
        overlay: &overlay,
    };
    search(&db, img, &q).expect("name search")
}

#[test]
fn search_name_finds_export_va() {
    let file = pe_fixture::x64()
        .with_exports(vec![pe_fixture::Export { name: "parse_header", rva: pe_fixture::TEXT_RVA }])
        .build();
    let image = vect_image::Image::open(&file).expect("image");
    let va = image.base() + u64::from(pe_fixture::TEXT_RVA);
    let hits = name_hits(&file, "parse_header");
    let hit = hits.iter().find(|h| h.preview.contains("parse_header")).expect("export hit");
    assert_eq!(hit.addr, va, "{hits:?}");
}

#[test]
fn search_name_ordinal_only_export_is_ordn() {
    let file = pe_fixture::x64()
        .with_exports(vec![pe_fixture::Export { name: "", rva: pe_fixture::TEXT_RVA }])
        .build();
    let image = vect_image::Image::open(&file).expect("image");
    let va = image.base() + u64::from(pe_fixture::TEXT_RVA);
    assert_eq!(image.exports_slice()[0].name, "ord_1");
    let hits = name_hits(&file, "Ord1");
    let hit = hits.iter().find(|h| h.addr == va).expect("Ord1 hit");
    assert_eq!(hit.preview, "Ord1");
}

#[test]
fn search_name_data_export_has_no_containing_function() {
    let file = pe_fixture::x64()
        .with_exports(vec![
            pe_fixture::Export { name: "parse_header", rva: pe_fixture::TEXT_RVA },
            pe_fixture::Export { name: "kData", rva: pe_fixture::PDATA_RVA },
        ])
        .build();
    let image = vect_image::Image::open(&file).expect("image");
    let va = image.base() + u64::from(pe_fixture::PDATA_RVA);
    assert!(!image.is_executable(va));
    let hits = name_hits(&file, "kData");
    let hit = hits.iter().find(|h| h.preview.contains("kData")).expect("data export");
    assert_eq!(hit.addr, va);
    assert_eq!(hit.func, None);
}
