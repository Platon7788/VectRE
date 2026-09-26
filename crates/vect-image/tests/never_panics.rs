mod pe_fixture;

use proptest::prelude::*;
use vect_image::{Cancel, Image};

/// Значения, на которых ломаются разборщики: границы, знаковые переходы и
/// потолки. Случайное число почти никогда не попадает в такое, а поле,
/// выставленное в одно из них, попадает всегда.
const INTERESTING_U32: &[u32] =
    &[0, 1, 0x0000_FFFF, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFF0, u32::MAX];

const INTERESTING_U64: &[u64] = &[
    0,
    1,
    u32::MAX as u64,
    0x8000_0000_0000_0000,
    u64::MAX - 0x1_0000,
    u64::MAX - 0x1000,
    u64::MAX,
];

/// Валидная фикстура с одной испорченной величиной — байтом, 32-битным или
/// 64-битным полем.
///
/// Это не «случайные байты»: случайные байты почти всегда отсекаются на
/// сигнатуре `MZ` и не доходят ни до одного разборщика. Мутация валидного
/// образа — вход, который проходит первые проверки и ломается глубоко, то есть
/// ровно там, где живут интересные паники.
///
/// **Почему трёх видов мутации, а не одного перевёрнутого байта.** Одиночная
/// инверсия байта структурно не достаёт до класса переполнений, ради которого
/// этот тест в основном и существует: у базы фикстуры `0x0001_4000_0000` даже
/// старший байт, выставленный в `0xFF`, оставляет до потолка `u64` запас
/// порядка 7·10¹⁶ — больше, чем любое 32-битное слагаемое. Проверено
/// негативным контролем: с откаченным `checked_add` в `pdata.rs` тест на одном
/// байте всё равно проходил. Запись целого поля из набора крайних значений
/// достаёт и до базы у потолка, и до объявленного размера под `u32::MAX`, и до
/// директории, перенесённой, а не сдвинутой на байт.
fn mutated_pe() -> impl Strategy<Value = Vec<u8>> {
    let original = pe_fixture::x64()
        .with_pdata(vec![pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .with_exports(vec![pe_fixture::Export::code("f", 0x1000)])
        .build();
    let len = original.len();

    let one_byte = {
        let original = original.clone();
        (0..len, any::<u8>()).prop_map(move |(at, value)| {
            let mut file = original.clone();
            file[at] = value;
            file
        })
    };

    let one_u32 = {
        let original = original.clone();
        (0..len / 4, prop::sample::select(INTERESTING_U32)).prop_map(move |(slot, value)| {
            let mut file = original.clone();
            let at = slot * 4;
            file[at..at + 4].copy_from_slice(&value.to_le_bytes());
            file
        })
    };

    let one_u64 =
        (0..len / 8, prop::sample::select(INTERESTING_U64)).prop_map(move |(slot, value)| {
            let mut file = original.clone();
            let at = slot * 8;
            file[at..at + 8].copy_from_slice(&value.to_le_bytes());
            file
        });

    prop_oneof![one_byte, one_u32, one_u64]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Каждый публичный вход `vect-image` либо отвечает, либо возвращает
    /// ошибку. Паники нет ни при каком входе — это контракт крейта, а не
    /// свойство текущей реализации.
    #[test]
    fn no_input_makes_the_parser_panic(file in mutated_pe()) {
        let Ok(image) = Image::open(&file) else {
            return Ok(());
        };
        let _ = image.function_bounds_slice();
        let _ = image.exports_slice();
        let _ = image.sections();
        // Листинг (RV-F2): секции листинга, слоты релокаций, модуль по адресу.
        let _ = image.listing_sections();
        let _ = image.pointer_relocations(&Cancel::none());
        let _ = image.module_at(image.base());

        // Обход всего адресного пространства образа шагом в страницу, включая
        // хвост, где диапазон заведомо выйдет за край.
        //
        // Арифметика насыщающая, и это не педантизм: мутация может выставить
        // базу к самому потолку `u64`, и обычное сложение уронило бы паникой
        // сам тест — то есть ворота сообщили бы о панике там, где её нет.
        let base = image.base();
        let ceiling = base
            .saturating_add(u64::from(pe_fixture::SIZE_OF_IMAGE))
            .saturating_add(0x2000);
        let mut addr = base;
        while addr < ceiling {
            let _ = image.bytes_at(addr, 16);
            let _ = image.is_executable(addr);
            let Some(next) = addr.checked_add(0x1000) else {
                break;
            };
            addr = next;
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// `MDMP` и мусор за ним: по байтам — отказ по имени, по пути — rdex
    /// разбирает и отказывает, но не паникует. Файл на диске, потому что
    /// загрузчик отображает его, а не читает байты.
    #[test]
    fn no_minidump_garbage_makes_the_loader_panic(tail in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut file = b"MDMP".to_vec();
        file.extend_from_slice(&tail);
        prop_assert!(Image::open(&file).is_err(), "bytes of a dump have no path to map");

        let path = std::env::temp_dir().join(format!(
            "vect-image-test-{}-{}.dmp",
            std::process::id(),
            tail.iter().fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
        ));
        std::fs::write(&path, &file).expect("write dump fixture");
        let opened = Image::open_path(&path);
        let _ = std::fs::remove_file(&path);
        if let Ok(image) = opened {
            let _ = image.function_bounds_slice();
            let _ = image.exports_slice();
            let _ = image.sections();
            let _ = image.bytes_at(image.base(), 16);
            let _ = image.listing_sections();
            let _ = image.pointer_relocations(&Cancel::none());
            let _ = image.module_at(image.base());
        }
    }
}
