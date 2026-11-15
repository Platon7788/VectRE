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
fn double_shifts_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.shrd(eax, ecx, 1u32)).expect("shrd eax, ecx, 1");
    o.check(|a| a.shld(eax, ecx, 7u32)).expect("shld eax, ecx, 7");
    o.check(|a| a.shrd(eax, ecx, cl)).expect("shrd eax, ecx, cl");
    o.check(|a| a.shrd(dword_ptr(esp + 8), ecx, 3u32)).expect("shrd m32, r32, imm");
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
fn lea_with_a_16_bit_destination_writes_only_the_low_word_in_32_bit_mode() {
    // В 32-битном режиме адрес и так считается в четырёх байтах — приёмник
    // `eax` не требует обрезания. Но `ax` — по-прежнему обычное шестнадцати-
    // битное имя: пишутся только два байта, верхние два от `eax` не трогаются.
    // Это тот же случай, что и `lea ax, [rcx+rdx]` в 64-битном режиме, но на
    // более узком адресе — проверяется здесь, чтобы обрезание было пином и
    // для 32-битного режима, а не только для 64-битного.
    let mut o = Oracle::new(32);
    o.check(|a| a.lea(ax, word_ptr(ecx + edx))).expect("lea ax, [ecx+edx]");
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
    // `Emulate`, а не «не Diverged»: под второе подошёл бы и `Ok(())`. Что
    // именно возвращает эмулятор на #DE, установлено прогоном, как и в
    // 64-битном близнеце этого теста.
    assert!(matches!(err, Err(OracleError::Emulate(_))), "{err:?}");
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

#[test]
fn full_width_vector_moves_agree_in_32_bit_mode() {
    // Те же шестнадцать байт; регистров восемь, адрес — `esp`.
    let mut o = Oracle::new(32);
    o.check(|a| a.movups(xmm0, xmm1)).expect("movups r, r");
    o.check(|a| a.movups(xmm2, xmmword_ptr(esp + 0x10))).expect("movups r, m");
    o.check(|a| a.movups(xmmword_ptr(esp + 0x20), xmm3)).expect("movups m, r");
    o.check(|a| a.movaps(xmm4, xmm5)).expect("movaps r, r");
    o.check(|a| a.movaps(xmm6, xmmword_ptr(esp + 0x30))).expect("movaps r, m");
    o.check(|a| a.movaps(xmmword_ptr(esp + 0x40), xmm7)).expect("movaps m, r");
    o.check(|a| a.movupd(xmm0, xmm1)).expect("movupd r, r");
    o.check(|a| a.movupd(xmm2, xmmword_ptr(esp + 0x10))).expect("movupd r, m");
    o.check(|a| a.movupd(xmmword_ptr(esp + 0x20), xmm3)).expect("movupd m, r");
    o.check(|a| a.movapd(xmm0, xmm1)).expect("movapd r, r");
    o.check(|a| a.movapd(xmm2, xmmword_ptr(esp + 0x10))).expect("movapd r, m");
    o.check(|a| a.movapd(xmmword_ptr(esp + 0x20), xmm3)).expect("movapd m, r");
    o.check(|a| a.movdqa(xmm0, xmm1)).expect("movdqa r, r");
    o.check(|a| a.movdqa(xmm6, xmmword_ptr(esp + 0x30))).expect("movdqa r, m");
    o.check(|a| a.movdqa(xmmword_ptr(esp + 0x40), xmm7)).expect("movdqa m, r");
    o.check(|a| a.movdqu(xmm0, xmm1)).expect("movdqu r, r");
    o.check(|a| a.movdqu(xmm6, xmmword_ptr(esp + 0x30))).expect("movdqu r, m");
    o.check(|a| a.movdqu(xmmword_ptr(esp + 0x40), xmm7)).expect("movdqu m, r");
}

#[test]
fn partial_vector_moves_touch_only_the_lane_they_name_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.movsd_2(xmm0, xmm1)).expect("movsd r, r — верх приёмника сохраняется");
    o.check(|a| a.movsd_2(xmm0, qword_ptr(esp + 8))).expect("movsd r, m — верх обнуляется");
    o.check(|a| a.movsd_2(qword_ptr(esp + 8), xmm0)).expect("movsd m, r");
    o.check(|a| a.movss(xmm0, xmm1)).expect("movss r, r");
    o.check(|a| a.movss(xmm0, dword_ptr(esp + 8))).expect("movss r, m");
    o.check(|a| a.movss(dword_ptr(esp + 8), xmm0)).expect("movss m, r");
    o.check(|a| a.movlpd(xmm0, qword_ptr(esp + 8))).expect("movlpd r, m");
    // `Movlpd_m64_xmm` — 152 отказа в SysWOW64\wintrust.dll до этой задачи.
    o.check(|a| a.movlpd(qword_ptr(esp + 8), xmm0)).expect("movlpd m, r");
    o.check(|a| a.movlps(xmm0, qword_ptr(esp + 8))).expect("movlps r, m");
    o.check(|a| a.movlps(qword_ptr(esp + 8), xmm0)).expect("movlps m, r");
    o.check(|a| a.movhpd(xmm0, qword_ptr(esp + 8))).expect("movhpd r, m");
    o.check(|a| a.movhpd(qword_ptr(esp + 8), xmm0)).expect("movhpd m, r");
    o.check(|a| a.movhps(xmm0, qword_ptr(esp + 8))).expect("movhps r, m");
    o.check(|a| a.movhps(qword_ptr(esp + 8), xmm0)).expect("movhps m, r");
}

#[test]
fn moves_between_vector_and_scalar_registers_agree_in_32_bit_mode() {
    // `movq xmm, r64` здесь не кодируется; `movq` остаётся с памятью и с
    // регистровой формой xmm-xmm, а у `movd r32` нет верха, который
    // обнулять.
    let mut o = Oracle::new(32);
    o.check(|a| a.movd(xmm0, eax)).expect("movd xmm, r32");
    o.check(|a| a.movd(xmm0, dword_ptr(esp + 8))).expect("movd xmm, m32");
    o.check(|a| a.movd(eax, xmm0)).expect("movd r32, xmm");
    o.check(|a| a.movd(dword_ptr(esp + 8), xmm0)).expect("movd m32, xmm");
    o.check(|a| a.movq(xmm0, qword_ptr(esp + 8))).expect("movq xmm, m64");
    o.check(|a| a.movq(qword_ptr(esp + 8), xmm0)).expect("movq m64, xmm");
    o.check(|a| a.movq(xmm0, xmm1)).expect("movq xmm, xmm — обнуляет верх");
}

#[test]
fn vector_bitwise_ops_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.xorps(xmm0, xmm0)).expect("xorps self");
    o.check(|a| a.xorps(xmm0, xmm1)).expect("xorps");
    o.check(|a| a.xorpd(xmm0, xmm1)).expect("xorpd");
    o.check(|a| a.pxor(xmm0, xmmword_ptr(esp + 0x10))).expect("pxor m");
    o.check(|a| a.andps(xmm0, xmm1)).expect("andps");
    o.check(|a| a.andpd(xmm0, xmm1)).expect("andpd");
    o.check(|a| a.pand(xmm0, xmm1)).expect("pand");
    o.check(|a| a.andnps(xmm0, xmm1)).expect("andnps — NOT a AND b");
    o.check(|a| a.andnpd(xmm0, xmm1)).expect("andnpd");
    o.check(|a| a.pandn(xmm0, xmmword_ptr(esp + 0x10))).expect("pandn m");
    o.check(|a| a.orps(xmm0, xmm1)).expect("orps");
    o.check(|a| a.orpd(xmm0, xmm1)).expect("orpd");
    o.check(|a| a.por(xmm0, xmm1)).expect("por");
}

#[test]
fn an_fs_relative_load_reads_from_the_segment_base_in_32_bit_mode() {
    // Под 32-битным Windows TEB висит на `fs`: `fs:[0x18]` — сам TEB,
    // `fs:[0x30]` — PEB, `fs:[0]` — голова цепочки SEH. База в оракуле —
    // `DATA + 0x100`, и складывать её надо в ширине указателя, четыре
    // байта, а не восемь: сложение варнодов разной ширины интерпретатор
    // не примет.
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(eax, dword_ptr(0x18).fs())).expect("mov eax, fs:[0x18] — TEB");
    o.check(|a| a.mov(ecx, dword_ptr(0x30).fs())).expect("fs:[0x30] — PEB");
    o.check(|a| a.mov(dword_ptr(0).fs(), eax)).expect("запись в fs:[0]");
    o.check(|a| {
        a.mov(ecx, 8)?;
        a.mov(eax, dword_ptr(ecx + 0x18).fs())
    })
    .expect("fs с базой-регистром");
    o.check(|a| a.mov(eax, dword_ptr(0x10).gs())).expect("gs:[0x10]");
    // `ds:` под 32-битным Windows — плоская модель, база ноль.
    o.check(|a| a.mov(eax, dword_ptr(esp + 0x10).ds())).expect("ds:[esp+0x10]");
}

#[test]
fn bit_tests_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.bt(eax, ecx)).expect("bt r, r — бит по модулю 32");
    o.check(|a| a.bt(eax, 37u32)).expect("bt r32, imm за шириной");
    o.check(|a| a.bts(eax, ecx)).expect("bts");
    o.check(|a| a.btr(eax, 3u32)).expect("btr");
    o.check(|a| a.btc(ax, cx)).expect("btc r16");
    o.check(|a| a.bts(dword_ptr(esp + 8), 9u32)).expect("bts m, imm — внутри операнда");
    o.check(|a| a.btr(word_ptr(esp + 8), 20u32)).expect("btr m16, imm — по модулю 16");
    o.check(|a| {
        a.mov(ecx, 100)?;
        a.bt(dword_ptr(esp + 8), ecx)
    })
    .expect("bt m, r — смещение за пределы операнда");
    o.check(|a| {
        a.mov(ecx, -9i32)?;
        a.bts(dword_ptr(esp + 0x20), ecx)
    })
    .expect("bts m, r — отрицательное смещение");
    o.check(|a| {
        a.mov(ecx, -0x2000i32)?;
        a.btc(dword_ptr(esp + 0x10), ecx)
    })
    .expect("btc m, r — далеко назад");
    o.check(|a| {
        a.mov(cx, -9i32)?;
        a.btr(word_ptr(esp + 0x20), cx)
    })
    .expect("btr m16, r16 — знак из шестнадцати бит");
}

#[test]
fn a_lock_prefix_changes_nothing_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.lock().xadd(dword_ptr(esp + 8), ecx)).expect("lock xadd");
    o.check(|a| a.lock().or(dword_ptr(esp + 8), ecx)).expect("lock or");
    o.check(|a| a.lock().inc(dword_ptr(esp + 8))).expect("lock inc");
}

#[test]
fn single_string_ops_step_by_df_in_32_bit_mode() {
    // Форм с `q` здесь нет; `lodsd` пишет `eax`, и обнулять ему нечего.
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.stosd()
    })
    .expect("stosd");
    o.check(|a| {
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.stosb()
    })
    .expect("stosb");
    o.check(|a| {
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.stosw()
    })
    .expect("stosw");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lea(edi, dword_ptr(esp + 0x200))?;
        a.movsd()
    })
    .expect("movsd (string)");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lea(edi, dword_ptr(esp + 0x200))?;
        a.movsb()
    })
    .expect("movsb");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lea(edi, dword_ptr(esp + 0x200))?;
        a.movsw()
    })
    .expect("movsw");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lodsd()
    })
    .expect("lodsd");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lodsb()
    })
    .expect("lodsb");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lodsw()
    })
    .expect("lodsw");
    o.check(|a| {
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.scasb()
    })
    .expect("scasb");
    o.check(|a| {
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.scasw()
    })
    .expect("scasw");
    o.check(|a| {
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.scasd()
    })
    .expect("scasd");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lea(edi, dword_ptr(esp + 0x200))?;
        a.cmpsd()
    })
    .expect("cmpsd");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lea(edi, dword_ptr(esp + 0x200))?;
        a.cmpsb()
    })
    .expect("cmpsb");
    o.check(|a| {
        a.lea(esi, dword_ptr(esp + 0x100))?;
        a.lea(edi, dword_ptr(esp + 0x200))?;
        a.cmpsw()
    })
    .expect("cmpsw");
}

#[test]
fn flag_writers_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.cld()).expect("cld");
    o.check(|a| a.std()).expect("std");
    o.check(|a| a.clc()).expect("clc");
    o.check(|a| a.stc()).expect("stc");
    o.check(|a| a.cmc()).expect("cmc");
    o.check(|a| {
        a.std()?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.stosd()
    })
    .expect("std; stosd");
}

#[test]
fn rep_string_ops_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.and(ecx, 63i32)?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.rep().stosd()
    })
    .expect("rep stosd");
    o.check(|a| {
        a.and(ecx, 63i32)?;
        a.lea(esi, dword_ptr(esp - 0x300))?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.rep().movsd()
    })
    .expect("rep movsd");
    o.check(|a| {
        a.and(ecx, 63i32)?;
        a.lea(esi, dword_ptr(esp - 0x300))?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.repe().cmpsb()
    })
    .expect("repe cmpsb");
    o.check(|a| {
        a.and(ecx, 63i32)?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.repne().scasb()
    })
    .expect("repne scasb");
}

#[test]
fn cmpxchg_agrees_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.cmpxchg(ecx, edx)).expect("cmpxchg r32, r32");
    o.check(|a| a.cmpxchg(dword_ptr(esp + 8), edx)).expect("cmpxchg m32, r32");
    o.check(|a| {
        a.mov(dword_ptr(esp + 8), eax)?;
        a.cmpxchg(dword_ptr(esp + 8), edx)
    })
    .expect("cmpxchg m32 on success");
    // Приёмник — сам аккумулятор: как и в 64-битном режиме, сравнение
    // вырождается в тождество, ZF всегда единица.
    o.check(|a| a.cmpxchg(eax, ecx)).expect("cmpxchg eax, ecx (приёмник — аккумулятор)");
    o.check(|a| a.cmpxchg8b(qword_ptr(esp + 8))).expect("cmpxchg8b");
    o.check(|a| {
        a.mov(dword_ptr(esp + 8), eax)?;
        a.mov(dword_ptr(esp + 12), edx)?;
        a.cmpxchg8b(qword_ptr(esp + 8))
    })
    .expect("cmpxchg8b on success");
}

#[test]
fn pushfd_and_popfd_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.pushfd()).expect("pushfd");
    o.check(|a| {
        a.pushfd()?;
        a.pop(eax)
    })
    .expect("pushfd; pop eax");
    o.check(|a| {
        a.push(ecx)?;
        a.popfd()
    })
    .expect("push ecx; popfd");
}

#[test]
fn loop_and_jecxz_agree_in_32_bit_mode() {
    // check_branch в 32-битном оракуле нет — исход виден по eax.
    let mut o = Oracle::new(32);
    for n in [0i32, 1, 2] {
        o.check(|a| {
            let mut skip = a.create_label();
            a.mov(ecx, n)?;
            a.loop_(skip)?;
            a.mov(eax, 1i32)?;
            a.set_label(&mut skip)?;
            a.nop()
        })
        .unwrap_or_else(|e| panic!("loop, ecx = {n}: {e:?}"));
        o.check(|a| {
            let mut skip = a.create_label();
            a.mov(ecx, n)?;
            a.jecxz(skip)?;
            a.mov(eax, 1i32)?;
            a.set_label(&mut skip)?;
            a.nop()
        })
        .unwrap_or_else(|e| panic!("jecxz, ecx = {n}: {e:?}"));
    }
}

/// x87 moves of doubles (`fld m64` / `fst`/`fstp m64`, `fldz`, `fld1`,
/// `fld st(i)`, `fstp st(i)`, `fxch`, `fchs`, `fabs`): exact in the lifter's
/// eight-byte model, and visible in memory, which the oracle compares with
/// remu64's 80-bit stack.
#[test]
fn x87_double_moves_agree_with_the_80_bit_stack() {
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.fld(qword_ptr(esp + 8))?;
        a.fstp(qword_ptr(esp + 16))
    })
    .expect("fld m64; fstp m64");
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.fldz()?;
        a.fst(qword_ptr(esp))?;
        a.fld1()?;
        a.fstp(qword_ptr(esp + 8))?;
        a.fstp(qword_ptr(esp + 16))
    })
    .expect("fldz; fld1");
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.fld(qword_ptr(esp))?;
        a.fld(qword_ptr(esp + 8))?;
        a.fxch(st0, st1)?;
        a.fstp(qword_ptr(esp + 16))?;
        a.fstp(qword_ptr(esp + 24))
    })
    .expect("fxch");
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.fld(qword_ptr(esp))?;
        a.fld(st0)?;
        a.fld(qword_ptr(esp + 8))?;
        a.fstp(st2)?;
        a.fstp(qword_ptr(esp + 16))?;
        a.fstp(qword_ptr(esp + 24))
    })
    .expect("fld st(i); fstp st(i)");
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.fld(qword_ptr(esp))?;
        a.fchs()?;
        a.fstp(qword_ptr(esp + 8))?;
        a.fld(qword_ptr(esp))?;
        a.fabs()?;
        a.fstp(qword_ptr(esp + 16))
    })
    .expect("fchs; fabs");
}

/// `fld m64` quiets a signalling NaN; a quiet NaN, an infinity and a
/// denormal pass through `fld`/`fstp` unchanged.
#[test]
fn x87_fld_quiets_a_signalling_nan_like_the_hardware() {
    for (lo, hi) in [
        (0x0000_0001u32, 0x7FF0_0000u32), // signalling NaN
        (0x0000_0000, 0x7FF8_0000),       // quiet NaN
        (0xDEAD_BEEF, 0xFFF4_0000),       // negative signalling NaN with payload
        (0x0000_0000, 0x7FF0_0000),       // +infinity
        (0x0000_0001, 0x0000_0000),       // smallest denormal
    ] {
        let mut o = Oracle::new(32);
        o.check(|a| {
            a.mov(dword_ptr(esp + 8), lo)?;
            a.mov(dword_ptr(esp + 12), hi)?;
            a.fld(qword_ptr(esp + 8))?;
            a.fstp(qword_ptr(esp + 16))
        })
        .unwrap_or_else(|e| panic!("{hi:08x}{lo:08x}: {e:?}"));
    }
}
