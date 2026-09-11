mod oracle;

use iced_x86::code_asm::*;
use oracle::Oracle;

#[test]
fn moves_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(ebx, eax)).expect("mov ebx, eax");
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(eax, dword_ptr(esp))).expect("mov eax, [esp]");
}

#[test]
fn arithmetic_agrees_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.add(eax, ecx)).expect("add");
    let mut o = Oracle::new(32);
    o.check(|a| a.sub(eax, ecx)).expect("sub");
    let mut o = Oracle::new(32);
    o.check(|a| a.cmp(eax, ecx)).expect("cmp");
    let mut o = Oracle::new(32);
    o.check(|a| a.xor(eax, ecx)).expect("xor");
}

#[test]
fn the_stack_moves_by_four_not_eight() {
    // Тот же код лифтера, другая ширина указателя. Если бы размер стекового
    // шага был зашит константой, это упало бы здесь.
    //
    // Ловит это первая проверка, и только она: у одиночного `push` сдвиг
    // указателя виден в RSP, который оракул сравнивает. Пара push/pop ниже
    // поймать шаг НЕ может — неверный, но одинаковый шаг сокращается на паре,
    // и указатель с регистром выходят правильными при любой константе. Она
    // здесь ради другого: что положили, то и забрали, и обе половины ходят
    // по одному адресу.
    let mut o = Oracle::new(32);
    o.check(|a| a.push(eax)).expect("push eax");
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.push(eax)?;
        a.pop(ecx)
    })
    .expect("push/pop");
}

#[test]
fn shifts_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.shl(eax, 4u32)).expect("shl");
    let mut o = Oracle::new(32);
    o.check(|a| a.sar(eax, 4u32)).expect("sar");
}

#[test]
fn there_is_no_upper_half_to_zero_in_32_bit_mode() {
    use vect_ir::{FuncIr, Varnode};
    use vect_lift::x86::{X86Lifter, regfile};
    use vect_vir_interp::Machine;

    // Правило «запись 32-битного имени обнуляет старшие 32 бита» — свойство
    // 64-битного режима. Здесь обнулять нечего, и лифтер не должен пытаться.
    //
    // Спрашивают здесь не оракула, и это главное в тесте. Оракул сравнивает
    // регистры, замаскированные шириной режима, — то есть ровно без тех
    // битов, в которых ошибка бы и проявилась. Маска стоит там сознательно:
    // что лежит в несуществующей половине, у нас и у эмулятора решает
    // реализация, и требовать совпадения значило бы подгонять лифтер под
    // чужую внутреннюю кухню. Но у нас самих правило определено — не
    // трогать, — и проверять его надо там, где оно определено: на собственной
    // машине, читая варнод целиком.
    //
    // Первая редакция этого теста звала оракула и потому не могла упасть:
    // и «половина обнулена», и «половина сохранена» давали одинаковый ответ
    // после маскирования. Ревью нашло это, посчитав, какие именно биты
    // доходят до сравнения.
    const UPPER: u64 = 0xAAAA_AAAA_0000_0000;
    let slot_a = Varnode::reg(0, 8);
    let slot_c = Varnode::reg(8, 8);

    // 8b c1 — `mov eax, ecx` в 32-битном режиме, `mov rax, rcx` без REX.W
    // читался бы как `mov eax, ecx` и в 64-битном: одни и те же байты, и
    // разница только в режиме. Именно это и нужно — сравниваются два режима,
    // а не две инструкции.
    let code = [0x8B, 0xC1u8];

    for (bits, expected_upper) in [(32u32, UPPER), (64, 0)] {
        let mut ir = FuncIr::new();
        let lifter = X86Lifter::new(bits);
        lifter.lift_bytes(&code, 0x1000, &mut ir).expect("mov поднимается");

        let mut m = Machine::new(regfile::REG_FILE_BYTES);
        m.write(&slot_a, UPPER | 0x1111_1111).expect("rax");
        m.write(&slot_c, 0x2222_2222).expect("rcx");
        for (_, op) in ir.ops() {
            m.step_op(op).expect("исполняется");
        }

        let got = m.read(&slot_a).expect("rax");
        assert_eq!(
            got & 0xFFFF_FFFF,
            0x2222_2222,
            "{bits} бит: младшая половина обязана принять значение ecx"
        );
        assert_eq!(
            got & 0xFFFF_FFFF_0000_0000,
            expected_upper,
            "{bits} бит: старшая половина не та, что положена режиму"
        );
    }
}

#[test]
fn leave_restores_esp_and_pops_ebp() {
    // Шаг стека — четыре, как у `pop`: если бы `leave` брал ширину указателя
    // из константы, разошёлся бы `esp`.
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.mov(ebp, esp)?;
        a.sub(esp, 0x20i32)?;
        a.leave()
    })
    .expect("leave");
    // 66 c9 — `leavew` и в 32-битном режиме: `esp = ebp`, а в `bp` — два байта.
    o.check(|a| {
        a.mov(ebp, esp)?;
        a.sub(esp, 0x20i32)?;
        a.db(&[0x66, 0xC9])
    })
    .expect("leavew");
}

#[test]
fn the_sign_extension_family_agrees_in_32_bit_mode() {
    // Без `cqo` и `cdqe`: у них нет 32-битной кодировки.
    let mut o = Oracle::new(32);
    o.check(|a| a.cdq()).expect("cdq");
    o.check(|a| a.cwd()).expect("cwd");
    o.check(|a| a.cwde()).expect("cwde");
    o.check(|a| a.cbw()).expect("cbw");
}

#[test]
fn xchg_swaps_registers_and_memory_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.xchg(eax, ecx)).expect("xchg r, r");
    o.check(|a| a.xchg(dword_ptr(esp + 8), ecx)).expect("xchg m, r");
    o.check(|a| a.xchg(al, ah)).expect("xchg al, ah");
    o.check(|a| {
        a.mov(eax, esp)?;
        a.xchg(dword_ptr(eax), eax)
    })
    .expect("xchg [eax], eax");
}

#[test]
fn xadd_adds_and_hands_back_the_old_value_with_flags_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.xadd(eax, ecx)).expect("xadd r, r");
    // Форма с одним регистром в обоих операндах здесь не проверяется: на
    // ней remu64 расходится с процессором, и её сверяет собственный тест в
    // `oracle_mode64.rs` — для обоих режимов сразу.
    o.check(|a| a.xadd(dword_ptr(esp + 8), ecx)).expect("xadd m, r");
    o.check(|a| {
        a.mov(eax, esp)?;
        a.xadd(dword_ptr(eax), eax)
    })
    .expect("xadd [eax], eax");
}

#[test]
fn bswap_reverses_bytes_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.bswap(eax)).expect("bswap r32");
}
