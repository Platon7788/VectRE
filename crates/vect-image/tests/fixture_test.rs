mod pe_fixture;

#[test]
fn the_x64_fixture_is_a_pe_that_rdex_accepts() {
    let file = pe_fixture::x64().build();
    let image = rdex::pe_image::PeImage::load(&file).expect("fixture must be a valid PE");
    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_64);
    assert!(image.is_64_bit());
    assert_eq!(
        image.entry_point(),
        Some(pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA))
    );
}

#[test]
fn the_x86_fixture_is_a_pe_that_rdex_accepts() {
    let file = pe_fixture::x86().build();
    let image = rdex::pe_image::PeImage::load(&file).expect("fixture must be a valid PE");
    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_32);
    assert!(!image.is_64_bit());
}
