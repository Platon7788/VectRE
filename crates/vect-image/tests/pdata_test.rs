mod pe_fixture;

use pe_fixture::RuntimeFunction;
use vect_image::Image;

#[test]
fn reads_function_bounds_from_the_exception_directory() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction {
                begin_rva: 0x1000,
                end_rva: 0x1020,
            },
            RuntimeFunction {
                begin_rva: 0x1020,
                end_rva: 0x1080,
            },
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
            RuntimeFunction {
                begin_rva: 0x1000,
                end_rva: 0x1020,
            },
            RuntimeFunction {
                begin_rva: 0x1080,
                end_rva: 0x1040,
            }, // задом наперёд
            RuntimeFunction {
                begin_rva: 0x1100,
                end_rva: 0x1100,
            }, // пустая
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");

    let bounds = image.function_bounds();
    assert_eq!(bounds.len(), 1, "only the well-formed entry survives");
    assert_eq!(bounds[0].start, image.base() + 0x1000);
}

#[test]
fn verify_exception_directory_size_offset() {
    // Sanity check: the offset calculation in the helper should point to the Size field
    // of the exception directory. Read it from an unmodified fixture with one pdata entry
    // and confirm it reads 12 (one RUNTIME_FUNCTION).
    let file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction {
            begin_rva: 0x1000,
            end_rva: 0x1020,
        }])
        .build();

    let offset = pe_fixture::exception_directory_size_offset();
    let size_bytes = &file[offset..offset + 4];
    let size = u32::from_le_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]);

    assert_eq!(
        size, 12,
        "exception directory size offset is wrong: expected 12, got {}",
        size
    );
}

#[test]
fn a_table_that_runs_past_the_end_of_the_image_stops_rather_than_reading_garbage() {
    // Директория объявляет больше записей, чем помещается в секцию. Читаем
    // столько, сколько реально есть, и останавливаемся — а не берём то, что
    // лежит за краем, и не резервируем память под объявленный размер.
    let mut file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction {
            begin_rva: 0x1000,
            end_rva: 0x1020,
        }])
        .build();

    // Раздуть объявленный размер директории исключений до предела `u32`.
    let dir_size_at = pe_fixture::exception_directory_size_offset();
    file[dir_size_at..dir_size_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());

    let image = Image::open(&file).expect("the header itself is still well-formed");
    let bounds = image.function_bounds();
    assert!(
        bounds.len() < 16,
        "a forged size must not turn into that many entries, got {}",
        bounds.len()
    );
}
