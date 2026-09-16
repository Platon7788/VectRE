mod pe_fixture;

use vect_image::Image;

#[test]
fn reports_base_bitness_and_entry_point() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");

    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_64);
    assert_eq!(image.bits(), 64);
    assert_eq!(
        image.entry_point(),
        Some(pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA))
    );
}

#[test]
fn a_32_bit_image_reports_32() {
    let file = pe_fixture::x86().build();
    let image = Image::open(&file).expect("valid fixture");
    assert_eq!(image.bits(), 32);
}

#[test]
fn bytes_at_returns_the_code_that_was_put_there() {
    // `mov eax, 1` / `ret`
    let text = vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
    let file = pe_fixture::x64().with_text(text.clone()).build();
    let image = Image::open(&file).expect("valid fixture");

    let entry = image.entry_point().expect("fixture declares an entry point");
    assert_eq!(image.bytes_at(entry, text.len()), Some(&text[..]));
}

#[test]
fn bytes_outside_the_image_are_none_rather_than_a_panic() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");

    assert_eq!(image.bytes_at(image.base() - 1, 1), None);
    assert_eq!(image.bytes_at(image.base() + 0xFFFF_FFFF, 1), None);
    // Начало внутри, конец за краем — самый частый источник паник.
    let last = image.base() + u64::from(pe_fixture::SIZE_OF_IMAGE) - 1;
    assert_eq!(image.bytes_at(last, 2), None);
}

#[test]
fn only_the_code_section_is_executable() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");

    assert!(image.is_executable(image.base() + u64::from(pe_fixture::TEXT_RVA)));
    assert!(!image.is_executable(image.base() + u64::from(pe_fixture::PDATA_RVA)));
}

#[test]
fn a_file_that_is_not_a_pe_is_an_error_not_a_panic() {
    assert!(Image::open(b"MZ but nothing after it").is_err());
    assert!(Image::open(&[]).is_err());
}

#[test]
fn a_native_subsystem_pe_is_not_a_parse_reject() {
    // `.sys` is PE with IMAGE_SUBSYSTEM_NATIVE (1). Same parser as .exe/.dll.
    let file = pe_fixture::x64().with_subsystem(1).build();
    let image = Image::open(&file).expect("native subsystem is not a parse reject");
    assert_eq!(image.bits(), 64);
    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_64);
}

#[test]
fn a_base_at_the_top_of_the_address_space_is_an_error_not_an_overflow() {
    let file = pe_fixture::x64().with_base(u64::MAX - 0x1000).build();
    assert!(Image::open(&file).is_err());
}
