//! Модель вызова (B0, задача 3): вызов возвращается — волатильные слоты
//! получают синтетику по адресу вызова, неволатильные не тронуты, стек без
//! адреса возврата, исполнение идёт дальше. Оба исполнителя — одно и то же.

use vect_ir::ImageHashMap;
use vect_ir::{
    BlockId, CfgBuilder, FuncIr, Location, Op, OpCode, Operand, Origin, RegisterLayout, SsaBlock,
    SsaFunc, SsaOp, ValueId, Varnode,
};
use vect_vir_interp::clobber::{
    WIN64_VOLATILE_GP, WIN64_VOLATILE_XMM, X86_VOLATILE_GP, X86_VOLATILE_XMM, synthetic,
    volatile_slots,
};
use vect_vir_interp::{Machine, Stop};

/// Полный регистровый файл x86 — как `regfile::REG_FILE_BYTES`: вызов
/// портит и xmm с 256-го байта, и флаги со 128-го.
const REGS: usize = 512;
const RAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };
const RBX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 24, size: 8 };
const RSP: Varnode = Varnode { space: vect_ir::Space::Register, offset: 32, size: 8 };
const XMM0: Varnode = Varnode { space: vect_ir::Space::Register, offset: 256, size: 16 };
const XMM6: Varnode = Varnode { space: vect_ir::Space::Register, offset: 256 + 6 * 16, size: 16 };
const CF: Varnode = Varnode { space: vect_ir::Space::Register, offset: 128, size: 1 };
const DF: Varnode = Varnode { space: vect_ir::Space::Register, offset: 128 + 6, size: 1 };

const CALL_AT: u64 = 0x103;

fn c(v: u64, size: u16) -> Varnode {
    Varnode::constant(v, size)
}

/// `mov rax, 1; call 0x9000; add rax, 2` — один блок, как у функции.
fn low() -> FuncIr {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, RAX, &[c(1, 8)]));
    ir.push(CALL_AT, Op::new(OpCode::Call, &[c(0x9000, 8)]));
    ir.push(0x108, Op::with_output(OpCode::IntAdd, RAX, &[RAX, c(2, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x10C);
    ir.add_block(b0, 0x100, 0x10C, 0..3);
    ir
}

/// Та же функция в SSA — как её строит `build_ssa`: за `Call` — значение
/// `Origin::Call` для `rax`, и `add` читает его, а не версию до вызова.
fn ssa() -> (SsaFunc, ValueId) {
    let layout = RegisterLayout::new(vec![RAX, RBX, RSP, XMM0], vec![]);
    let mut cb = CfgBuilder::new(0x100);
    let b0: BlockId = cb.add_block(0x100, 0x10C);
    let mut f = SsaFunc::new(layout, b0, 0x100, 0x10C);
    let one = f.new_value(Location::Slot(RAX), 8, Origin::Op);
    let returned = f.new_value(Location::Slot(RAX), 8, Origin::Call { at: CALL_AT });
    let sum = f.new_value(Location::Slot(RAX), 8, Origin::Op);
    let op = |code, output, inputs: &[Operand], addr| SsaOp {
        code,
        output,
        inputs: inputs.iter().copied().collect(),
        addr,
    };
    let k = |value, size| Operand::Const { value, size };
    f.add_block(SsaBlock {
        id: b0,
        start: 0x100,
        end: 0x10C,
        phis: vec![],
        ops: vec![
            op(OpCode::Copy, Some(one), &[k(1, 8)], 0x100),
            op(OpCode::Call, None, &[k(0x9000, 8)], CALL_AT),
            op(OpCode::IntAdd, Some(sum), &[Operand::Value(returned), k(2, 8)], 0x108),
        ],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    assert_eq!(f.validate(), Ok(()));
    (f, returned)
}

fn seeded() -> Machine {
    let mut m = Machine::new(REGS);
    m.write(&RBX, 0x77).unwrap();
    m.write(&RSP, 0x2_0800).unwrap();
    m.write_wide(&XMM6, 0x6666).unwrap();
    m.write(&DF, 1).unwrap();
    m
}

#[test]
fn low_walks_past_the_call_with_the_synthetic_result() {
    let mut m = seeded();
    assert_eq!(m.run(&low(), 0x100, 0x10C, 100).unwrap(), Stop::Exit);
    let expected = (synthetic(CALL_AT, &RAX) as u64).wrapping_add(2);
    assert_eq!(m.read(&RAX).unwrap(), expected, "rax — синтетика вызова плюс два");
    assert_eq!(m.read(&RBX).unwrap(), 0x77, "rbx неволатильный");
    assert_eq!(m.read_wide(&XMM6).unwrap(), 0x6666, "xmm6 неволатильный по Win64");
    assert_eq!(m.read(&DF).unwrap(), 1, "DF вызов не трогает");
    assert_eq!(m.read_wide(&XMM0).unwrap(), synthetic(CALL_AT, &XMM0), "xmm0 волатильный");
    assert_eq!(m.read(&CF).unwrap(), synthetic(CALL_AT, &CF) as u64, "CF волатильный");
    // Лифтер кладёт адрес возврата явным `rsp -= 8` перед `Call`; здесь его
    // нет, а вызываемый всё равно снимает слово: стек на восемь выше.
    assert_eq!(m.read(&RSP).unwrap(), 0x2_0808, "вызываемый снял адрес возврата");
}

#[test]
fn ssa_assigns_the_same_synthetic_value_to_the_call_result() {
    let (f, returned) = ssa();
    let mut m = seeded();
    assert_eq!(m.run_ssa(&f, 0x100, 0x10C, 100).unwrap(), Stop::Exit);
    let expected = (synthetic(CALL_AT, &RAX) as u64).wrapping_add(2);
    assert_eq!(m.read(&RAX).unwrap(), expected, "тот же rax, что у Low");
    assert_eq!(m.read(&RBX).unwrap(), 0x77);
    assert_eq!(f.values[returned.index()].origin, Origin::Call { at: CALL_AT });
    // В SSA возврат стека — явная операция построителя; здесь её нет, и
    // машина стек не двигает.
    assert_eq!(m.read(&RSP).unwrap(), 0x2_0800);
}

#[test]
fn two_runs_agree_and_the_address_matters() {
    let mut a = seeded();
    let mut b = seeded();
    a.run(&low(), 0x100, 0x10C, 100).unwrap();
    b.run(&low(), 0x100, 0x10C, 100).unwrap();
    for slot in volatile_slots(64) {
        assert_eq!(a.read_wide(&slot).unwrap(), b.read_wide(&slot).unwrap(), "{slot}");
    }
    assert_ne!(synthetic(CALL_AT, &RAX), synthetic(CALL_AT + 1, &RAX));
    assert_ne!(synthetic(CALL_AT, &RAX), synthetic(CALL_AT, &RBX));
    assert!(synthetic(CALL_AT, &CF) <= 1, "флаг — один бит");
    assert!(synthetic(CALL_AT, &XMM0) >> 64 != 0, "у xmm заполнены обе половины");
}

#[test]
fn the_volatile_lists_follow_the_abi() {
    let win64 = volatile_slots(64);
    // `ST0` стека x87 (160, восемь байт): x86 — последним; Win64 — нет.
    let st0 = Varnode::reg(160, 8);
    assert!(!win64.contains(&st0));
    let gp: Vec<u64> =
        win64.iter().filter(|s| s.size == 8 && s.offset < 128).map(|s| s.offset / 8).collect();
    assert_eq!(gp, WIN64_VOLATILE_GP);
    let xmm: Vec<u8> =
        win64.iter().filter(|s| s.size == 16).map(|s| ((s.offset - 256) / 16) as u8).collect();
    assert_eq!(xmm, WIN64_VOLATILE_XMM.collect::<Vec<_>>());
    let flags: Vec<u64> = win64.iter().filter(|s| s.size == 1).map(|s| s.offset - 128).collect();
    assert_eq!(flags, [0, 1, 2, 3, 4, 5], "CF PF AF ZF SF OF — без DF");
    assert!(!win64.contains(&RBX) && !win64.contains(&RSP));

    let x86 = volatile_slots(32);
    assert_eq!(x86.last(), Some(&st0));
    let gp: Vec<u64> =
        x86.iter().filter(|s| s.size == 8 && s.offset < 128).map(|s| s.offset / 8).collect();
    assert_eq!(gp, X86_VOLATILE_GP);
    let xmm: Vec<u8> =
        x86.iter().filter(|s| s.size == 16).map(|s| ((s.offset - 256) / 16) as u8).collect();
    assert_eq!(xmm, X86_VOLATILE_XMM.collect::<Vec<_>>());
}

#[test]
fn in_32_bit_mode_the_callee_pops_four_bytes_and_clobbers_only_eax_ecx_edx() {
    let mut m = seeded();
    m.set_bits(32);
    m.write(&Varnode::reg(64, 8), 0x88).unwrap(); // r8 — в 32-битном режиме не портится
    assert_eq!(m.run(&low(), 0x100, 0x10C, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&RSP).unwrap(), 0x2_0804, "esp += 4");
    assert_eq!(m.read(&Varnode::reg(64, 8)).unwrap(), 0x88);
    assert_eq!(m.read_wide(&XMM6).unwrap(), synthetic(CALL_AT, &XMM6), "под Win32 xmm6 волатилен");
}

#[test]
fn a_short_register_file_skips_the_slots_it_does_not_have() {
    // Машина тестов с 64 байтами регистров: xmm и флагов у неё нет, и вызов
    // их не пишет — а не отказывает `RegisterOutOfRange`.
    let mut m = Machine::new(64);
    assert_eq!(m.run(&low(), 0x100, 0x10C, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&RAX).unwrap(), (synthetic(CALL_AT, &RAX) as u64).wrapping_add(2));
}

/// B1, задача 3b: таблица снятий — вызываемый по адресу вызова снимает ещё
/// `purge` байт аргументов (`ret N`). С `{CALL_AT: 8}` стек после вызова
/// выше на ширину указателя плюс восемь; вызов с другим адресом таблицы
/// не касается — только адрес возврата.
#[test]
fn the_purge_table_moves_the_stack_past_the_callee_popped_arguments() {
    let mut m = seeded();
    m.set_purges(ImageHashMap::from_iter([(CALL_AT, 8u32)]));
    assert_eq!(m.run(&low(), 0x100, 0x10C, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&RSP).unwrap(), 0x2_0800 + 8 + 8, "rsp += 8 + purge");

    let mut m = seeded();
    m.set_bits(32);
    m.set_purges(ImageHashMap::from_iter([(CALL_AT, 8u32)]));
    assert_eq!(m.run(&low(), 0x100, 0x10C, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&RSP).unwrap(), 0x2_0800 + 4 + 8, "esp += 4 + purge");

    // Чужой адрес в таблице — как без таблицы.
    let mut m = seeded();
    m.set_purges(ImageHashMap::from_iter([(CALL_AT + 1, 8u32)]));
    assert_eq!(m.run(&low(), 0x100, 0x10C, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&RSP).unwrap(), 0x2_0808, "только адрес возврата");
}
