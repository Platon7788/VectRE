mod pe_fixture;

use pe_fixture::Export;
use vect_image::Image;

#[test]
fn reads_named_exports_with_their_addresses() {
    let file = pe_fixture::x64()
        .with_exports(vec![
            Export {
                name: "parse_header",
                rva: 0x1000,
            },
            Export {
                name: "free_header",
                rva: 0x1040,
            },
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();

    let exports = image.exports();
    assert_eq!(exports.len(), 2);
    assert_eq!(exports[0].name, "parse_header");
    assert_eq!(exports[0].addr, base + 0x1000);
    assert_eq!(exports[1].name, "free_header");
    assert_eq!(exports[1].addr, base + 0x1040);
}

#[test]
fn an_image_without_an_export_directory_yields_nothing() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.exports().is_empty());
}
