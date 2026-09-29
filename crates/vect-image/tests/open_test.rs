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
    assert_eq!(image.bytes_at(entry, text.len()).as_deref(), Some(&text[..]));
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

/// F12 (rdex 12): `ImageBase + SizeOfImage` за потолком адресного
/// пространства — отказ загрузчика (`PeLoadError::HeaderGeometry`), и
/// VectRE показывает его находкой о файле: ошибка открытия с текстом rdex,
/// не паника и не «что-то не так».
#[test]
fn an_image_that_ends_past_the_address_space_is_a_finding_about_the_file() {
    // База выровнена на 64 КиБ и сама помещается; за потолок уходит конец:
    // 0xFFFF_FFFF_FFFF_0000 + 0x20000.
    let mut file = pe_fixture::x64().with_base(0xFFFF_FFFF_FFFF_0000).build();
    pe_fixture::write32(&mut file, SIZE_OF_IMAGE_AT, 0x2_0000);
    let Err(error) = Image::open(&file) else { panic!("the image must be refused") };
    let text = error.to_string();
    assert!(matches!(error, vect_image::ImageError::NotAPe(_)), "{error:?}");
    assert!(text.contains("runs past the end of the address space"), "{text}");
    assert!(text.contains("0xffffffffffff0000"), "the base is named: {text}");
}

/// Смещение `SizeOfImage` в фикстуре x64: optional header с 0x98, поле —
/// на 0x38 от него.
const SIZE_OF_IMAGE_AT: usize = 0x98 + 0x38;

/// F12 (rdex 12): образ PE держит только байты файла. Хвост секции за её
/// сырыми данными (0x200 из 0x1000) — заполнение нулями: `bytes_at` читает
/// его нулями, как прежний плоский буфер, — и через край сырых данных
/// (копией), и целиком в нулях (заём); `bytes_lent` одалживает только
/// один кусок.
#[test]
fn zero_fill_reads_as_zeros_and_only_one_piece_is_lent() {
    let text = vec![0x90u8; 0x200];
    let file = pe_fixture::x64().with_text(text).build();
    let image = Image::open(&file).expect("valid fixture");
    let text_at = image.base() + u64::from(pe_fixture::TEXT_RVA);

    let edge = image.bytes_at(text_at + 0x1F8, 16).expect("raw data runs into zero fill");
    assert_eq!(&edge[..8], &[0x90; 8]);
    assert_eq!(&edge[8..], &[0; 8]);
    assert!(image.bytes_lent(text_at + 0x1F8, 16).is_none(), "two pieces are not one slice");
    assert_eq!(image.bytes_lent(text_at, 0x200), Some(&[0x90u8; 0x200][..]));
    assert_eq!(image.bytes_lent(text_at + 0x400, 0x100), Some(&[0u8; 0x100][..]));
    // Вся секция — тот же ответ, что давал плоский буфер.
    let whole = image.bytes_at(text_at, 0x1000).expect("the section reads whole");
    let flat = rdex::facts::PeImage::load(&file).unwrap().image().to_flat();
    let at = pe_fixture::TEXT_RVA as usize;
    assert_eq!(&whole[..], &flat[at..at + 0x1000]);

    // Отрезки: сырые данные и сколько нулей за ними.
    let s = image.stretches(text_at, 0x1000);
    assert_eq!(s.len(), 1);
    assert_eq!((s[0].addr, s[0].bytes.len(), s[0].zero_after), (text_at, 0x200, 0xE00));
    assert_eq!(image.readable_len(image.base(), u64::MAX), u64::from(pe_fixture::SIZE_OF_IMAGE));
    // Держит заголовки и три раза по 0x200 сырых данных, не 0x4000.
    assert_eq!(image.bytes_present(), Some(0x400 + 3 * 0x200));
    // `bytes_from` — до конца куска: сырые данные, затем нули.
    assert_eq!(image.bytes_from(text_at + 0x100, usize::MAX).map(<[u8]>::len), Some(0x100));
    assert!(image.bytes_from(text_at + 0x200, 16).is_some_and(|b| b == [0; 16]));
}

/// F12: байты, которые не покрывает ни заголовок, ни секция (`SizeOfImage`
/// дальше последней секции), — не нули, а их отсутствие: хост оставляет их
/// зарезервированными и падает на чтении. Прежний плоский буфер отвечал
/// нулями.
#[test]
fn bytes_no_section_claims_are_none_not_zeros() {
    let mut file = pe_fixture::x64().build();
    pe_fixture::write32(&mut file, SIZE_OF_IMAGE_AT, pe_fixture::SIZE_OF_IMAGE + 0x1000);
    let image = Image::open(&file).expect("a longer SizeOfImage still loads");
    let past = image.base() + u64::from(pe_fixture::SIZE_OF_IMAGE);
    assert_eq!(image.end(), past + 0x1000);
    assert_eq!(image.bytes_at(past, 1), None);
    assert_eq!(image.bytes_at(past - 4, 8), None, "a window running into it is refused too");
    assert!(image.bytes_at(past - 4, 4).is_some());
    assert_eq!(image.bytes_from(past, 16), None);
    assert_eq!(image.readable_len(image.base(), u64::MAX), u64::from(pe_fixture::SIZE_OF_IMAGE));
    assert!(image.stretches(past, 0x1000).is_empty());
}
