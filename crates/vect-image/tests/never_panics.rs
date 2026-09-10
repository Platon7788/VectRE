mod pe_fixture;

use proptest::prelude::*;
use vect_image::Image;

/// Байт валидной фикстуры, перевёрнутый в произвольном месте.
///
/// Это не «случайные байты»: случайные байты почти всегда отсекаются на
/// сигнатуре `MZ` и не доходят ни до одного разборщика. Мутация валидного
/// образа — вход, который проходит первые проверки и ломается глубоко, то есть
/// ровно там, где живут интересные паники.
fn mutated_pe() -> impl Strategy<Value = Vec<u8>> {
    let base = pe_fixture::x64()
        .with_pdata(vec![pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .with_exports(vec![pe_fixture::Export { name: "f", rva: 0x1000 }])
        .build();
    let len = base.len();

    (0..len, any::<u8>()).prop_map(move |(at, value)| {
        let mut file = base.clone();
        file[at] = value;
        file
    })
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
        let _ = image.function_bounds();
        let _ = image.exports();
        let _ = image.sections();

        // Обход всего адресного пространства образа шагом в страницу, включая
        // хвост, где диапазон заведомо выйдет за край.
        let base = image.base();
        let mut addr = base;
        while addr < base + u64::from(pe_fixture::SIZE_OF_IMAGE) + 0x2000 {
            let _ = image.bytes_at(addr, 16);
            let _ = image.is_executable(addr);
            addr += 0x1000;
        }
    }
}
