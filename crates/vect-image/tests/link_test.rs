//! Доказывает, что path-зависимость на rdex действительно резолвится и
//! линкуется. Это первое, что ломается при переносе репозиториев, и первое,
//! что должно ломаться громко.

#[test]
fn rdex_refuses_a_file_that_is_not_a_pe() {
    let not_a_pe = b"this is not a PE image at all, not even close";
    let result = rdex::pe_image::PeImage::load(not_a_pe);
    assert!(result.is_err(), "rdex must refuse non-PE input");
}
