mod oracle;

use iced_x86::code_asm::*;
use oracle::{Oracle, OracleError};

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

#[test]
fn imul_in_all_three_forms_agrees_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.imul_3(eax, ecx, 0x1234i32)).expect("imul r32, r/m32, imm32");
    o.check(|a| a.imul_3(eax, ecx, -3i32)).expect("imul r32, r/m32, imm8");
    o.check(|a| a.imul_3(ax, cx, -3i32)).expect("imul r16, r/m16, imm8");
    o.check(|a| a.imul_3(eax, dword_ptr(esp + 8), 0x1234i32)).expect("imul r, m, imm");
    o.check(|a| a.imul_2(eax, ecx)).expect("imul r, r");
    o.check(|a| a.imul_2(eax, dword_ptr(esp + 8))).expect("imul r, m");
    o.check(|a| a.imul_2(ax, cx)).expect("imul r16, r16");
    o.check(|a| a.imul(ecx)).expect("imul r32");
    o.check(|a| a.imul(cx)).expect("imul r16");
    o.check(|a| a.imul(cl)).expect("imul r8");
}

#[test]
fn mul_fills_edx_eax_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.mul(ecx)).expect("mul r32");
    o.check(|a| a.mul(dword_ptr(esp + 8))).expect("mul m32");
    o.check(|a| a.mul(cx)).expect("mul r16");
    o.check(|a| a.mul(cl)).expect("mul r8 — результат в ax");
}

#[test]
fn division_agrees_in_32_bit_mode_where_the_processor_does_not_fault() {
    // Те же предосторожности, что в 64-битном режиме: старшая часть
    // делимого задана, делитель ненулевой, у знакового — положительный.
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.xor(edx, edx)?;
        a.or(ecx, 1i32)?;
        a.div(ecx)
    })
    .expect("div r32");
    o.check(|a| {
        a.xor(edx, edx)?;
        a.or(ecx, 1i32)?;
        a.mov(dword_ptr(esp + 8), ecx)?;
        a.div(dword_ptr(esp + 8))
    })
    .expect("div m32");
    o.check(|a| {
        a.xor(dx, dx)?;
        a.or(cx, 1i32)?;
        a.div(cx)
    })
    .expect("div r16");
    o.check(|a| {
        a.mov(ah, 0i32)?;
        a.or(cl, 1i32)?;
        a.div(cl)
    })
    .expect("div r8 — ah:al");
    o.check(|a| {
        a.mov(edx, 0i32)?;
        a.mov(eax, 1000i32)?;
        a.mov(ecx, -7i32)?;
        a.idiv(ecx)
    })
    .expect("idiv r32 с известным ответом: -142, остаток 6");
    o.check(|a| {
        a.cdq()?;
        a.shr(ecx, 1u32)?;
        a.or(ecx, 1i32)?;
        a.idiv(ecx)
    })
    .expect("idiv r32");
    o.check(|a| {
        a.cwd()?;
        a.shr(cx, 1u32)?;
        a.or(cx, 1i32)?;
        a.idiv(cx)
    })
    .expect("idiv r16");
    o.check(|a| {
        a.cbw()?;
        a.shr(cl, 1u32)?;
        a.or(cl, 1i32)?;
        a.idiv(cl)
    })
    .expect("idiv r8");
}

#[test]
fn a_division_that_faults_is_not_a_divergence_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    let err = o.check(|a| {
        a.xor(ecx, ecx)?;
        a.div(ecx)
    });
    assert!(!matches!(err, Err(OracleError::Diverged(_))), "{err:?}");
}

#[test]
fn adc_and_sbb_agree_with_the_carry_both_clear_and_set_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.adc(eax, ecx)).expect("adc r, r");
    o.check(|a| a.sbb(eax, ecx)).expect("sbb r, r");
    o.check(|a| a.adc(eax, 1i32)).expect("adc r, imm");
    o.check(|a| a.sbb(dword_ptr(esp + 8), ecx)).expect("sbb m, r");
    o.check(|a| a.adc(eax, dword_ptr(esp + 8))).expect("adc r, m");
    o.check(|a| a.sbb(eax, eax)).expect("sbb eax, eax — идиома «−CF»");
    o.check(|a| a.adc(al, cl)).expect("adc r8");
    o.check(|a| a.sbb(ax, cx)).expect("sbb r16");
    o.check(|a| a.sbb(eax, -1i32)).expect("sbb r, imm8 со знаком");
}

#[test]
fn rotates_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.rol(eax, 1u32)).expect("rol 1 — OF определён");
    o.check(|a| a.ror(eax, 1u32)).expect("ror 1");
    o.check(|a| a.rol(eax, 13u32)).expect("rol 13");
    o.check(|a| a.ror(ax, 20u32)).expect("ror r16 на 20 — счётчик по модулю 16");
    o.check(|a| a.rol(eax, cl)).expect("rol r, cl");
    o.check(|a| a.ror(eax, 32u32)).expect("ror на 32 — маска даёт 0, флаги не тронуты");
    o.check(|a| a.rol(eax, 33u32)).expect("rol r32 на 33 — маска даёт 1, OF определён");
    o.check(|a| a.ror(al, cl)).expect("ror r8, cl — счётчик по модулю 8 после маски 0x1F");
    o.check(|a| a.rol(dword_ptr(esp + 8), cl)).expect("rol m32, cl");
    o.check(|a| a.ror(dword_ptr(esp + 8), 3u32)).expect("ror m32, imm");
}

#[test]
fn rotates_through_carry_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.rcl(eax, 1u32)).expect("rcl 1");
    o.check(|a| a.rcr(eax, 1u32)).expect("rcr 1");
    o.check(|a| a.rcl(eax, cl)).expect("rcl r32, cl");
    o.check(|a| a.rcr(ax, 5u32)).expect("rcr r16");
    o.check(|a| a.rcl(al, cl)).expect("rcl r8, cl — счётчик по модулю 9");
    o.check(|a| a.rcl(ax, 17u32)).expect("rcl r16 на 17 — полный оборот кольца, CF прежний");
    o.check(|a| a.rcr(dword_ptr(esp + 8), 1u32)).expect("rcr m32, 1");
    o.check(|a| a.rcl(dword_ptr(esp + 8), cl)).expect("rcl m32, cl");
}

#[test]
fn every_setcc_agrees_on_both_outcomes_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.sete(al)).expect("sete");
    o.check(|a| a.setne(cl)).expect("setne");
    o.check(|a| a.setb(al)).expect("setb");
    o.check(|a| a.setae(al)).expect("setae");
    o.check(|a| a.setl(al)).expect("setl");
    o.check(|a| a.setge(al)).expect("setge");
    o.check(|a| a.setle(al)).expect("setle");
    o.check(|a| a.setg(al)).expect("setg");
    o.check(|a| a.seta(al)).expect("seta");
    o.check(|a| a.setbe(al)).expect("setbe");
    o.check(|a| a.sets(al)).expect("sets");
    o.check(|a| a.setns(al)).expect("setns");
    o.check(|a| a.seto(al)).expect("seto");
    o.check(|a| a.setno(al)).expect("setno");
    o.check(|a| a.setp(al)).expect("setp");
    o.check(|a| a.setnp(al)).expect("setnp");
    o.check(|a| a.setl(ah)).expect("setl ah");
    o.check(|a| a.setne(byte_ptr(esp + 8))).expect("setne m8");
}

#[test]
fn cmovcc_moves_only_when_the_condition_holds_in_32_bit_mode() {
    // В 32-битном режиме обнулять нечего: `eax` — весь регистр. Тест
    // существует потому, что правило «верх обнуляется» здесь обязано НЕ
    // сработать, а это отдельный путь в `write_register`.
    let mut o = Oracle::new(32);
    o.check(|a| a.cmove(eax, ecx)).expect("cmove");
    o.check(|a| a.cmovne(eax, ecx)).expect("cmovne");
    o.check(|a| a.cmovb(eax, ecx)).expect("cmovb");
    o.check(|a| a.cmovae(eax, ecx)).expect("cmovae");
    o.check(|a| a.cmovl(eax, ecx)).expect("cmovl");
    o.check(|a| a.cmovge(eax, ecx)).expect("cmovge");
    o.check(|a| a.cmovle(eax, ecx)).expect("cmovle");
    o.check(|a| a.cmovg(eax, ecx)).expect("cmovg");
    o.check(|a| a.cmova(eax, ecx)).expect("cmova");
    o.check(|a| a.cmovbe(eax, ecx)).expect("cmovbe");
    o.check(|a| a.cmovs(eax, ecx)).expect("cmovs");
    o.check(|a| a.cmovns(eax, ecx)).expect("cmovns");
    o.check(|a| a.cmovo(eax, ecx)).expect("cmovo");
    o.check(|a| a.cmovno(eax, ecx)).expect("cmovno");
    o.check(|a| a.cmovp(eax, ecx)).expect("cmovp");
    o.check(|a| a.cmovnp(eax, ecx)).expect("cmovnp");
    o.check(|a| a.cmovl(eax, dword_ptr(esp + 8))).expect("cmovl r32, m32");
    o.check(|a| a.cmovns(ax, cx)).expect("cmovns r16");
    o.check(|a| a.cmovs(ax, word_ptr(esp + 8))).expect("cmovs r16, m16");
}
