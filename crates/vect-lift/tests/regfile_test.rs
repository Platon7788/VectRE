use iced_x86::Register as R;
use vect_ir::{Space, Varnode};
use vect_lift::x86::X86Lifter;
use vect_lift::x86::regfile::{self, AF, CF, DF, OF, PF, RIP, SF, ZF};

#[test]
fn the_five_names_of_one_register_are_five_windows() {
    assert_eq!(regfile::varnode_of(R::RAX), Some(Varnode::reg(0, 8)));
    assert_eq!(regfile::varnode_of(R::EAX), Some(Varnode::reg(0, 4)));
    assert_eq!(regfile::varnode_of(R::AX), Some(Varnode::reg(0, 2)));
    assert_eq!(regfile::varnode_of(R::AL), Some(Varnode::reg(0, 1)));
}

#[test]
fn ah_is_the_second_byte_and_nothing_special() {
    // В таблице особых случаев AH обычно занимает отдельную строку. Здесь это
    // просто смещение 1 — и всё, что отсюда следует, следует само.
    let ah = regfile::varnode_of(R::AH).expect("AH");
    assert_eq!(ah, Varnode::reg(1, 1));
    assert!(Varnode::reg(0, 8).contains(&ah));
    assert!(!regfile::varnode_of(R::AL).unwrap().overlaps(&ah));
}

#[test]
fn general_registers_are_laid_out_in_encoding_order() {
    // Смещение = номер регистра * 8. Это то, что позволяет операнду ModRM
    // превращаться в варнод умножением, а не поиском по таблице.
    assert_eq!(regfile::varnode_of(R::RAX), Some(Varnode::reg(0, 8)));
    assert_eq!(regfile::varnode_of(R::RCX), Some(Varnode::reg(8, 8)));
    assert_eq!(regfile::varnode_of(R::RDX), Some(Varnode::reg(16, 8)));
    assert_eq!(regfile::varnode_of(R::RBX), Some(Varnode::reg(24, 8)));
    assert_eq!(regfile::varnode_of(R::RSP), Some(Varnode::reg(32, 8)));
    assert_eq!(regfile::varnode_of(R::RBP), Some(Varnode::reg(40, 8)));
    assert_eq!(regfile::varnode_of(R::RSI), Some(Varnode::reg(48, 8)));
    assert_eq!(regfile::varnode_of(R::RDI), Some(Varnode::reg(56, 8)));
    assert_eq!(regfile::varnode_of(R::R15), Some(Varnode::reg(120, 8)));
}

#[test]
fn the_32_bit_names_of_the_same_file_are_the_same_offsets() {
    // Ровно это делает поддержку x32 и x64 одним кодом: ESP — не другой
    // регистр, а другое окно в тот же.
    assert_eq!(regfile::varnode_of(R::ESP), Some(Varnode::reg(32, 4)));
    assert_eq!(regfile::varnode_of(R::EDI), Some(Varnode::reg(56, 4)));
    assert_eq!(regfile::varnode_of(R::SI), Some(Varnode::reg(48, 2)));
}

#[test]
fn each_flag_is_its_own_one_byte_varnode() {
    for flag in [CF, PF, AF, ZF, SF, OF, DF] {
        assert_eq!(flag.space, Space::Register);
        assert_eq!(flag.size, 1);
    }
    // Флаги не пересекаются друг с другом и не лезут в общие регистры.
    assert!(!CF.overlaps(&ZF));
    assert!(!Varnode::reg(120, 8).overlaps(&CF));
    assert!(!CF.overlaps(&RIP));
}

#[test]
fn a_register_this_stage_does_not_model_has_no_varnode() {
    // Сегментные, MMX и ymm приезжают со своими инструкциями — или не
    // приезжают вовсе. `None` честнее, чем варнод, за которым ничего нет.
    // До задачи 9 в этом списке стоял `XMM0`; теперь у него есть варнод, и
    // список держится на тех, у кого его по-прежнему нет.
    assert_eq!(regfile::varnode_of(R::MM0), None);
    // AVX-512 нумерует xmm до 31; наш файл кончается на пятнадцатом.
    assert_eq!(regfile::varnode_of(R::XMM16), None);
    assert_eq!(regfile::varnode_of(R::YMM0), None);
    assert_eq!(regfile::varnode_of(R::ES), None);
    assert_eq!(regfile::varnode_of(R::None), None);
}

#[test]
fn xmm_registers_are_sixteen_bytes_each_above_everything_scalar() {
    // iced нумерует xmm подряд, и `varnode_of` на это опирается: смещение =
    // `XMM_BASE + n * 16`. Проверяются оба края и то, что раскладка
    // совпадает с `xmm(n)` — единственным именем, которым оракул зовёт
    // эти регистры.
    assert_eq!(regfile::XMM_BASE, 256);
    assert_eq!(regfile::xmm(0), Varnode::reg(256, 16));
    assert_eq!(regfile::xmm(15), Varnode::reg(256 + 15 * 16, 16));
    assert_eq!(regfile::varnode_of(R::XMM0), Some(regfile::xmm(0)));
    assert_eq!(regfile::varnode_of(R::XMM7), Some(regfile::xmm(7)));
    assert_eq!(regfile::varnode_of(R::XMM15), Some(regfile::xmm(15)));
    assert!(regfile::xmm(15).end() <= regfile::REG_FILE_BYTES as u64);
    // Ничего ниже 256 не сдвинулось: xmm легли поверх, а не вместо.
    assert!(!regfile::xmm(0).overlaps(&RIP));
    assert!(!regfile::xmm(0).overlaps(&Varnode::reg(120, 8)));
}

#[test]
fn an_xmm_register_is_not_general_purpose() {
    // Правило «запись 32-битного имени обнуляет старшую половину» — про
    // общие регистры. Четырёхбайтового имени у xmm нет, но `write_register`
    // спрашивает именно это свойство, и ответ обязан быть отрицательным.
    assert!(!regfile::is_general_purpose(R::XMM0));
    assert!(!regfile::is_general_purpose(R::XMM15));
    assert!(regfile::is_general_purpose(R::EAX));
}

#[test]
fn every_modelled_varnode_fits_inside_the_declared_file() {
    for reg in [R::RAX, R::R15, R::AH, R::ESP] {
        let vn = regfile::varnode_of(reg).expect("modelled");
        assert!(vn.end() <= regfile::REG_FILE_BYTES as u64);
    }
    for flag in [CF, PF, AF, ZF, SF, OF, DF] {
        assert!(flag.end() <= regfile::REG_FILE_BYTES as u64);
    }
    assert!(RIP.end() <= regfile::REG_FILE_BYTES as u64);
}

#[test]
fn the_instruction_pointer_narrows_like_every_other_32_bit_name() {
    let rip = regfile::varnode_of(R::RIP).expect("RIP");
    let eip = regfile::varnode_of(R::EIP).expect("EIP");

    assert_eq!(rip.size, 8);
    assert_eq!(eip.size, 4);
    assert_eq!(eip.offset, rip.offset, "EIP — окно в тот же регистр");
}

#[test]
fn no_two_modelled_varnodes_share_a_byte() {
    // Проверка на попадание в границы файла этого не ловит: неверное
    // смещение, всё ещё помещающееся в 256 байт, проходит её насквозь. А
    // дефект таблицы соответствий — это ровно строка, на которую случайно
    // нет теста.
    let mut named: Vec<(&str, Varnode)> = vec![
        ("rax", regfile::varnode_of(R::RAX).expect("RAX")),
        ("rcx", regfile::varnode_of(R::RCX).expect("RCX")),
        ("rdx", regfile::varnode_of(R::RDX).expect("RDX")),
        ("rbx", regfile::varnode_of(R::RBX).expect("RBX")),
        ("rsp", regfile::varnode_of(R::RSP).expect("RSP")),
        ("rbp", regfile::varnode_of(R::RBP).expect("RBP")),
        ("rsi", regfile::varnode_of(R::RSI).expect("RSI")),
        ("rdi", regfile::varnode_of(R::RDI).expect("RDI")),
        ("r8", regfile::varnode_of(R::R8).expect("R8")),
        ("r9", regfile::varnode_of(R::R9).expect("R9")),
        ("r10", regfile::varnode_of(R::R10).expect("R10")),
        ("r11", regfile::varnode_of(R::R11).expect("R11")),
        ("r12", regfile::varnode_of(R::R12).expect("R12")),
        ("r13", regfile::varnode_of(R::R13).expect("R13")),
        ("r14", regfile::varnode_of(R::R14).expect("R14")),
        ("r15", regfile::varnode_of(R::R15).expect("R15")),
    ];
    named.extend([
        ("cf", CF),
        ("pf", PF),
        ("af", AF),
        ("zf", ZF),
        ("sf", SF),
        ("of", OF),
        ("df", DF),
    ]);
    named.push(("rip", RIP));
    let mut named: Vec<(String, Varnode)> =
        named.into_iter().map(|(name, vn)| (name.to_owned(), vn)).collect();
    for n in 0..16u8 {
        named.push((format!("xmm{n}"), regfile::xmm(n)));
    }

    for (i, (a_name, a)) in named.iter().enumerate() {
        assert!(
            a.end() <= regfile::REG_FILE_BYTES as u64,
            "{a_name} уходит за край регистрового файла"
        );
        for (b_name, b) in named.iter().skip(i + 1) {
            assert!(!a.overlaps(b), "{a_name} и {b_name} делят байт");
        }
    }
}

#[test]
fn every_modelled_register_lies_inside_exactly_one_slot() {
    let layout = X86Lifter::new(64).layout();
    for reg in iced_x86::Register::values() {
        if let Some(vn) = regfile::varnode_of(reg) {
            assert!(layout.slot_of(vn).is_some(), "{reg:?} → {vn} вне слотов");
        }
    }
    for f in
        [regfile::CF, regfile::PF, regfile::AF, regfile::ZF, regfile::SF, regfile::OF, regfile::DF]
    {
        assert!(layout.is_flag(f));
    }
    assert!(!layout.is_flag(Varnode::reg(0, 8)));
}

#[test]
fn the_call_model_names_the_same_slots_as_this_register_file() {
    // `vect-vir-interp::clobber` не зависит от `vect-lift` и называет
    // волатильные слоты смещениями. Что это смещения *этого* файла — общие
    // по `n * 8`, флаги по `FLAGS_BASE`, xmm по `XMM_BASE`, — проверяется
    // здесь, по именам iced, а не по числам.
    use vect_vir_interp::clobber::{stack_pointer, volatile_slots};

    let win64 = volatile_slots(64);
    let expect_gp = [R::RAX, R::RCX, R::RDX, R::R8, R::R9, R::R10, R::R11];
    for (slot, reg) in win64.iter().filter(|s| s.size == 8).zip(expect_gp) {
        assert_eq!(*slot, regfile::varnode_of(reg).unwrap(), "{reg:?}");
    }
    let xmm: Vec<Varnode> = win64.iter().filter(|s| s.size == 16).copied().collect();
    assert_eq!(xmm, (0..6).map(regfile::xmm).collect::<Vec<_>>());
    let flags: Vec<Varnode> = win64.iter().filter(|s| s.size == 1).copied().collect();
    assert_eq!(flags, [CF, PF, AF, ZF, SF, OF]);
    assert!(!flags.contains(&DF), "DF по ABI через вызов не меняется");
    assert!(!win64.contains(&regfile::st(0)), "Win64 x87 не использует");
    assert_eq!(win64.len(), 7 + 6 + 6);

    let x86 = volatile_slots(32);
    let expect_gp = [R::RAX, R::RCX, R::RDX];
    for (slot, reg) in x86.iter().filter(|s| s.size == 8).zip(expect_gp) {
        assert_eq!(*slot, regfile::varnode_of(reg).unwrap(), "{reg:?}");
    }
    let xmm: Vec<Varnode> = x86.iter().filter(|s| s.size == 16).copied().collect();
    assert_eq!(xmm, (0..8).map(regfile::xmm).collect::<Vec<_>>());
    assert_eq!(x86.last(), Some(&regfile::st(0)), "ST0 — возврат x87, последним");
    assert_eq!(x86.len(), 3 + 8 + 6 + 1);

    assert_eq!(stack_pointer(64), regfile::varnode_of(R::RSP).unwrap());
    assert_eq!(stack_pointer(32), regfile::varnode_of(R::ESP).unwrap());
    // Каждый волатильный слот — целый слот раскладки.
    let layout = regfile::layout();
    for s in win64.iter().chain(&x86) {
        assert_eq!(layout.slot_of(*s), Some(*s), "{s}");
    }
}

/// LIFT-2: лифтер x86 — только 32- и 64-битный; остальное — отказ.
#[test]
fn the_lifter_accepts_only_32_and_64_bit_modes() {
    assert!(X86Lifter::try_new(32).is_ok());
    assert!(X86Lifter::try_new(64).is_ok());
    assert!(X86Lifter::try_new(16).is_err());
    assert!(X86Lifter::try_new(0).is_err());
    assert!(std::panic::catch_unwind(|| X86Lifter::new(16)).is_err());
}
