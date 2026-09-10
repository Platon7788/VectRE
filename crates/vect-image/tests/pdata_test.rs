mod pe_fixture;

use pe_fixture::RuntimeFunction;
use vect_image::Image;

#[test]
fn reads_function_bounds_from_the_exception_directory() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
            RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();

    let bounds = image.function_bounds();
    assert_eq!(bounds.len(), 2);
    assert_eq!(bounds[0].start, base + 0x1000);
    assert_eq!(bounds[0].end, base + 0x1020);
    assert_eq!(bounds[1].start, base + 0x1020);
    assert_eq!(bounds[1].end, base + 0x1080);
}

#[test]
fn an_image_without_an_exception_directory_yields_nothing() {
    // Ни один x86-образ не несёт `.pdata` — это не пустой случай, а норма для
    // половины целевой платформы.
    let file = pe_fixture::x86().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.function_bounds().is_empty());
}

#[test]
fn entries_with_end_before_begin_are_dropped_rather_than_trusted() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
            RuntimeFunction { begin_rva: 0x1080, end_rva: 0x1040 }, // задом наперёд
            RuntimeFunction { begin_rva: 0x1100, end_rva: 0x1100 }, // пустая
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");

    let bounds = image.function_bounds();
    assert_eq!(bounds.len(), 1, "only the well-formed entry survives");
    assert_eq!(bounds[0].start, image.base() + 0x1000);
}
