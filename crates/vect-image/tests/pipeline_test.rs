//! Сквозной тест стадии A1: от файла PE до восстановленных CFG.
//!
//! Это тот единственный крейт, что уже видит и `vect-image`, и
//! `vect-analysis`, а значит — единственное место, где `impl CodeSource for
//! Image` (шов, ради которого стадия и существует) проверяется
//! детерминированно, без опоры на системные DLL хоста. И это 32-битный путь:
//! `.pdata` нет, весь набор функций приходит из экспортов и спуска.
//!
//! Фикстуру мы контролируем целиком, поэтому проверяются точные адреса и точные
//! числа блоков, а не «правдоподобные» диапазоны.

mod pe_fixture;

use iced_x86::code_asm::*;
use pe_fixture::{Export, PREFERRED_BASE_32, TEXT_RVA};
use vect_analysis::{discover_functions, recover_cfg};
use vect_disasm::Disassembler;
use vect_image::Image;

/// Адрес, по которому лежит `.text`: предпочитаемая база 32-битной фикстуры плюс
/// [`TEXT_RVA`].
const ORIGIN: u64 = PREFERRED_BASE_32 + TEXT_RVA as u64;

/// Собрать маленький граф вызовов: `entry` напрямую зовёт `second`, а `third`
/// не вызывается ниоткуда и достижим только через таблицу экспортов.
///
/// Возвращает байты `.text` и точные адреса начал трёх функций, чтобы тест
/// сверял ровно их, а не пересчитывал длины инструкций у себя.
fn assemble() -> (Vec<u8>, [u64; 3]) {
    let mut a = CodeAssembler::new(32).expect("assembler");

    let mut second = a.create_label();
    let mut third = a.create_label();

    // entry: call second; ret
    a.call(second).expect("call");
    a.ret().expect("ret");

    // second: mov eax, 1; ret
    a.set_label(&mut second).expect("label");
    a.mov(eax, 1i32).expect("mov");
    a.ret().expect("ret");

    // third: xor eax, eax; ret — достижим только через экспорт
    a.set_label(&mut third).expect("label");
    a.xor(eax, eax).expect("xor");
    a.ret().expect("ret");

    let bytes = a.assemble(ORIGIN).expect("encodes");

    // Кодировка фиксирована: call rel32 (5) + ret (1); mov eax,imm32 (5) +
    // ret (1); xor eax,eax (2) + ret (1). Отсюда точные начала.
    let entry = ORIGIN;
    let second = ORIGIN + 6;
    let third = ORIGIN + 12;
    (bytes, [entry, second, third])
}

#[test]
fn a_32_bit_image_yields_its_exact_call_graph() {
    let (text, [entry, second, third]) = assemble();
    assert_eq!(text.len(), 15, "call/ret + mov/ret + xor/ret");

    // Экспорт называет точку входа и `third`; `second` не экспортирован — его
    // должен найти только спуск по прямым вызовам.
    let entry_rva = (entry - PREFERRED_BASE_32) as u32;
    let third_rva = (third - PREFERRED_BASE_32) as u32;
    let file = pe_fixture::x86()
        .with_text(text)
        .with_exports(vec![
            Export { name: "entry", rva: entry_rva },
            Export { name: "third", rva: third_rva },
        ])
        .build();

    let image = Image::open(&file).expect("valid fixture");
    assert_eq!(image.bits(), 32);
    assert_eq!(image.entry_point(), Some(entry));

    let dis = Disassembler::new(image.bits()).expect("32");

    // Затравки: адреса экспортов и точка входа. `.pdata` на x86 нет.
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());

    let functions = discover_functions(&image, &dis, &seeds, &[]);
    assert_eq!(
        functions,
        vec![entry, second, third],
        "entry и third — из экспортов, second — из прямого вызова внутри entry"
    );

    // CFG каждой функции: ровно один блок с точными границами и без преемников
    // (call не завершает блок, ret завершает и не проваливается дальше).
    let entry_cfg = recover_cfg(&image, &dis, entry, None);
    assert_eq!(entry_cfg.len(), 1);
    let b = entry_cfg.block(entry_cfg.entry().expect("entry block"));
    assert_eq!((b.start, b.end), (entry, second));
    assert!(b.succs.is_empty(), "call+ret is one block with no successors");

    let second_cfg = recover_cfg(&image, &dis, second, None);
    assert_eq!(second_cfg.len(), 1);
    let b = second_cfg.block(second_cfg.entry().expect("entry block"));
    assert_eq!((b.start, b.end), (second, third));
    assert!(b.succs.is_empty());

    let third_cfg = recover_cfg(&image, &dis, third, None);
    assert_eq!(third_cfg.len(), 1);
    let b = third_cfg.block(third_cfg.entry().expect("entry block"));
    assert_eq!((b.start, b.end), (third, ORIGIN + 15));
    assert!(b.succs.is_empty());
}

#[test]
fn an_ordinal_only_export_is_a_function_seed() {
    // x86, без `.pdata`: функция не зовётся и не именована. Её слот в
    // AddressOfFunctions — единственная затравка, кроме точки входа, которая
    // на неё не ссылается.
    let text = vec![0xC3, 0x31, 0xC0, 0xC3]; // entry: ret; orphan: xor eax,eax; ret
    let orphan = ORIGIN + 1;
    let orphan_rva = (orphan - PREFERRED_BASE_32) as u32;
    let file = pe_fixture::x86()
        .with_text(text)
        .with_exports(vec![Export { name: "", rva: orphan_rva }])
        .build();

    let image = Image::open(&file).expect("valid fixture");
    let exports = image.exports();
    assert_eq!(exports.len(), 1, "the nameless AddressOfFunctions slot is dropped");
    assert_eq!(exports[0].addr, orphan);
    assert_eq!(exports[0].ordinal, 1, "Base=1, index=0");
    assert_eq!(exports[0].name, "ord_1");

    let dis = Disassembler::new(image.bits()).expect("32");
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());
    let functions = discover_functions(&image, &dis, &seeds, &[]);
    assert!(
        functions.contains(&orphan),
        "ordinal-only export must be a function seed: {functions:x?}"
    );
}
