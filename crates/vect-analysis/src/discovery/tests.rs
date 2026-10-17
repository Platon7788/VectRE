use super::*;

/// Код исполняем, данные — нет; читаются оба.
struct Memory {
    code: (u64, Vec<u8>),
    data: (u64, Vec<u8>),
}

impl Memory {
    fn slice(region: &(u64, Vec<u8>), addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(region.0)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= region.1.len()).then(|| &region.1[off..end])
    }
}

impl CodeSource for Memory {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        Self::slice(&self.code, addr, len)
            .or_else(|| Self::slice(&self.data, addr, len))
            .map(std::borrow::Cow::Borrowed)
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.code.0..self.code.0 + self.code.1.len() as u64).contains(&addr)
    }

    fn data_ranges(&self) -> Vec<(u64, u64)> {
        vec![(self.data.0, self.data.0 + self.data.1.len() as u64)]
    }
}

const CODE: u64 = 0x40_1000;
const DATA: u64 = 0x40_3000;

fn le32(v: u64) -> [u8; 4] {
    (v as u32).to_le_bytes()
}

fn sane_function_calls() -> usize {
    SANE_FUNCTION_CALLS.with(|c| c.get())
}

#[test]
fn a_function_repeated_in_every_slot_of_a_table_is_checked_once() {
    // `mov eax, offset vtable; ret` — таблица из восьми слотов, и в
    // каждом одна и та же функция f. Без снятия дублей `sane_function`
    // строила бы CFG f восемь раз.
    // mov eax, imm32 (B8 xx xx xx xx); ret; f: mov eax,7; ret.
    let mut code = vec![0xB8];
    code.extend_from_slice(&le32(DATA));
    code.push(0xC3);
    let f = CODE + 6;
    code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
    let mut data = Vec::new();
    for _ in 0..8 {
        data.extend_from_slice(&le32(f));
    }
    data.extend_from_slice(&[0x0A, 0, 0, 0]); // не указатель — конец
    let mem = Memory { code: (CODE, code), data: (DATA, data) };
    let dis = Disassembler::new(32).expect("valid bitness");

    let before = sane_function_calls();
    let found = discover_functions(&mem, &dis, &[CODE], &[]);
    assert_eq!(found, vec![CODE, f], "{found:x?}");
    assert_eq!(sane_function_calls() - before, 1, "one candidate, one CFG");
}

#[test]
fn a_rejected_candidate_is_not_walked_again_from_another_root() {
    // Две функции-затравки берут адрес одних и тех же данных в `.text`:
    // четыре правдоподобные инструкции (их видит `plausible_code`), а
    // за ними `aaa` — `sane_function` отвергает. Второй корень обязан
    // помнить отказ первого.
    // a: mov eax, offset junk; ret   b: mov ecx, offset junk; ret
    // junk: push ebp; mov ebp,esp; push esi; push edi; aaa; ret
    let junk = CODE + 12;
    let mut code = vec![0xB8];
    code.extend_from_slice(&le32(junk));
    code.push(0xC3);
    let b = CODE + 6;
    code.push(0xB9);
    code.extend_from_slice(&le32(junk));
    code.push(0xC3);
    assert_eq!(CODE + code.len() as u64, junk);
    code.extend_from_slice(&[0x55, 0x8B, 0xEC, 0x56, 0x57, 0x37, 0xC3]);
    let mem = Memory { code: (CODE, code), data: (DATA, vec![]) };
    let dis = Disassembler::new(32).expect("valid bitness");

    let before = sane_function_calls();
    let found = discover_functions(&mem, &dis, &[CODE, b], &[]);
    assert_eq!(found, vec![CODE, b], "junk promoted: {found:x?}");
    assert_eq!(sane_function_calls() - before, 1, "rejected once, remembered after");
}

#[test]
fn a_rust_vtable_yields_the_methods_behind_size_and_align() {
    // Слоты `size` и `align` (целые, не адреса) не обрывают обход
    // таблицы: IDA берёт все методы, у нас `pointer_table` обрывался
    // после первого целого. Расклад Rust vtable:
    // `[drop, size=0x78, align=8, m1, m2, 0]`. Код-затравка:
    // `mov eax, offset table; ret`, а drop/m1/m2 — три одинаковые
    // `mov eax, 7; ret`.
    let mut code = vec![0xB8];
    code.extend_from_slice(&le32(DATA));
    code.push(0xC3);
    let f = |k: u32| CODE + 6 + u64::from(k) * 6; // каждая — 6 байт
    for _ in 0..3 {
        code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
    }
    let mut data = Vec::new();
    for v in [f(0), 0x78, 8, f(1), f(2), 0] {
        data.extend_from_slice(&le32(v));
    }
    let mem = Memory { code: (CODE, code), data: (DATA, data) };
    let dis = Disassembler::new(32).expect("valid bitness");

    let found = discover_functions(&mem, &dis, &[CODE], &[]);
    assert!(
        found.contains(&f(1)) && found.contains(&f(2)),
        "методы за size/align не найдены: {found:x?}"
    );
}

/// ANA-10: драйвер x64 живёт в верхней половине (`0xFFFFF800…`), и у
/// указателя в соседний модуль (которого в образе нет) тоже старший бит.
/// Раньше такой слот считался «часовым» и обрывал таблицу — методы за ним
/// не находились. `-2` (scopetable) по-прежнему конец.
#[test]
fn a_kernel_table_goes_past_a_pointer_into_another_module_but_stops_at_minus_two() {
    const KCODE: u64 = 0xFFFF_F800_0000_1000;
    const KDATA: u64 = 0xFFFF_F800_0000_3000;
    const OTHER_MODULE: u64 = 0xFFFF_F802_1234_5678;
    // entry: mov rax, imm64 (KDATA); ret; затем f, g, h: mov eax,7; ret.
    let mut code = vec![0x48, 0xB8];
    code.extend_from_slice(&KDATA.to_le_bytes());
    code.push(0xC3);
    let f = |k: u64| KCODE + 11 + k * 6;
    for _ in 0..3 {
        code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
    }
    let mut data = Vec::new();
    for v in [f(0), OTHER_MODULE, f(1), u64::MAX - 1, f(2)] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    let mem = Memory { code: (KCODE, code), data: (KDATA, data) };
    let dis = Disassembler::new(64).expect("valid bitness");
    let mut walked = ImageHashSet::default();
    let mut out = Vec::new();
    pointer_table(&mem, &dis, 8, KDATA, &mut walked, &mut out);
    assert_eq!(out, vec![f(0), f(1)], "{out:x?}");
    // x64 в нижней половине — правило прежнее: старший бит — конец.
    assert!(is_sentinel_word(0x8000_0000_0000_0000, 8, 0x1_4000_3000));
    // x86: и над 0x8000_0000, и под ним — конец только `-1..-0x10000`.
    assert!(!is_sentinel_word(0x8000_0000, 4, 0x40_3000));
    assert!(!is_sentinel_word(0x8000_0000, 4, 0x8040_3000));
    assert!(is_sentinel_word(0xFFFF_FFFE, 4, 0x8040_3000));
    assert!(is_sentinel_word(0xFFFF_FFFE, 4, 0x40_3000));
}

/// ANA-10: x86-exe на `0x40_0000` в процессе `/LARGEADDRESSAWARE`;
/// таблица указывает и в свой код, и в DLL выше `0x8000_0000` (в образе
/// её нет). Обход идёт дальше такого слота, а `-2` — по-прежнему конец.
#[test]
fn a_large_address_aware_x86_table_goes_past_a_pointer_above_two_gigabytes() {
    const CODE32: u64 = 0x40_1000;
    const DATA32: u64 = 0x40_3000;
    const HIGH_DLL: u64 = 0x9234_5678;
    // entry: mov eax, DATA32; ret; затем f, g, h: mov eax,7; ret.
    let mut code = vec![0xB8];
    code.extend_from_slice(&(DATA32 as u32).to_le_bytes());
    code.push(0xC3);
    let f = |k: u64| CODE32 + 6 + k * 6;
    for _ in 0..3 {
        code.extend_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);
    }
    let mut data = Vec::new();
    for v in [f(0), HIGH_DLL, f(1), 0xFFFF_FFFE, f(2)] {
        data.extend_from_slice(&(v as u32).to_le_bytes());
    }
    let mem = Memory { code: (CODE32, code), data: (DATA32, data) };
    let dis = Disassembler::new(32).expect("valid bitness");
    let mut walked = ImageHashSet::default();
    let mut out = Vec::new();
    pointer_table(&mem, &dis, 4, DATA32, &mut walked, &mut out);
    assert_eq!(out, vec![f(0), f(1)], "{out:x?}");
}

#[test]
fn a_pointer_table_nobody_references_still_seeds_its_functions() {
    // В данных лежит `[g, h]`, а из кода на таблицу никто не ссылается
    // (Rust `&[fn]`, статические `PROTECTABLE_TABLE`-ы). Без прохода
    // по указателям в данных мы бы нашли только `entry` (`CODE`);
    // IDA сеет по data-xref и находит методы. `g`/`h` начинаются с
    // `push ebx` — `starts_with_prologue` их принимает; функции
    // без пролога (например, `mov eax,imm; ret`) отсекаются как
    // потенциально «середина функции» (см. corpus_gate).
    let g = CODE + 5;
    let h = CODE + 10;
    let mut code = vec![0x53, 0x33, 0xC0, 0x5B, 0xC3]; // entry: push ebx; xor eax,eax; pop ebx; ret
    code.extend_from_slice(&[0x53, 0x33, 0xC0, 0x5B, 0xC3]); // g
    code.extend_from_slice(&[0x53, 0x33, 0xC0, 0x5B, 0xC3]); // h
    let mut data = Vec::new();
    for v in [g, h] {
        data.extend_from_slice(&le32(v));
    }
    let mem = Memory { code: (CODE, code), data: (DATA, data) };
    let dis = Disassembler::new(32).expect("valid bitness");
    let found = discover_functions(&mem, &dis, &[CODE], &[]);
    assert_eq!(found, vec![CODE, g, h]);
}
