mod pe_fixture;

use vect_image::Image;

#[test]
fn a_malformed_relocation_chain_does_not_close_the_image_but_is_named() {
    // Дамп, сохранённый как PE, часто несёт битую цепочку релокаций. Анализ
    // идёт по предпочитаемой базе — релокации не нужны, а образ нужен.
    let file = pe_fixture::x64().with_reloc_dir(pe_fixture::PDATA_RVA, 16).build();
    let image = Image::open(&file).expect("the image opens without its relocation table");
    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_64);
    assert!(image.bytes_at(image.base() + u64::from(pe_fixture::TEXT_RVA), 1).is_some());
    let diag = image.diagnostics();
    assert_eq!(diag.len(), 1, "{diag:?}");
    assert!(diag[0].starts_with("relocation table ignored: "), "{diag:?}");
    assert!(diag[0].contains("malformed"), "{diag:?}");
}

#[test]
fn an_image_with_a_good_or_absent_relocation_table_has_nothing_to_say() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.diagnostics().is_empty());
}
