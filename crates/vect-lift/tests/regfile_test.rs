use iced_x86::Register as R;
use vect_ir::{Space, Varnode};
use vect_lift::x86::regfile::{self, AF, CF, OF, PF, RIP, SF, ZF};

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
    for flag in [CF, PF, AF, ZF, SF, OF] {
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
    // XMM и сегментные регистры приезжают со своими инструкциями в A2b.
    // `None` честнее, чем варнод, за которым ничего нет.
    assert_eq!(regfile::varnode_of(R::XMM0), None);
    assert_eq!(regfile::varnode_of(R::None), None);
}

#[test]
fn every_modelled_varnode_fits_inside_the_declared_file() {
    for reg in [R::RAX, R::R15, R::AH, R::ESP] {
        let vn = regfile::varnode_of(reg).expect("modelled");
        assert!(vn.end() <= regfile::REG_FILE_BYTES as u64);
    }
    for flag in [CF, PF, AF, ZF, SF, OF] {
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
    named.extend([("cf", CF), ("pf", PF), ("af", AF), ("zf", ZF), ("sf", SF), ("of", OF)]);
    named.push(("rip", RIP));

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
