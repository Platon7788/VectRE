//! Что вызов не портит (CS-3): построитель SSA за вызовом из таблицы
//! [`CallKeeps`] не заводит версий сохранённых слотов, значение до вызова
//! живёт сквозь него; Low у оракула 2 портит то же самое. Мутация — SSA со
//! сохранением, исполненная с порчей по ABI, — расходится.

use iced_x86::code_asm::*;
use vect_analysis::oracle2::{Outcome, compare_one};
use vect_analysis::{
    CodeSource, LiftedFunc, build_ssa, build_ssa_with_keeps, lift_function, recover_cfg,
};
use vect_disasm::Disassembler;
use vect_ir::{CallKeeps, ImageHashMap, Location, OpCode, Space, SsaFunc, Varnode};
use vect_lift::x86::X86Lifter;
use vect_vir_interp::clobber::volatile_slots;
use vect_vir_interp::states::{self, DATA};

const ORIGIN: u64 = 0x1_4000_1000;
const RAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 8 };
const RCX: Varnode = Varnode { space: Space::Register, offset: 8, size: 8 };

struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| std::borrow::Cow::Borrowed(&self.bytes[off..end]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

/// `mov rax, 7; call rbx; mov [DATA], rax; mov [DATA+8], rcx; ret` —
/// поднятая и SSA: без таблицы (`keeps = None`) — порча по ABI, с таблицей —
/// вызов сохраняет `keeps` (адрес вызова — его собственный).
fn build(keep: &[Varnode]) -> (LiftedFunc, SsaFunc) {
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.mov(rax, 7i64).unwrap();
    a.call(rbx).unwrap();
    a.mov(qword_ptr(DATA), rax).unwrap();
    a.mov(qword_ptr(DATA + 8), rcx).unwrap();
    a.ret().unwrap();
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(64);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    assert!(lifted.is_complete());
    let plain = build_ssa(&lifted, &cfg, &lifter.layout()).expect("builds");
    let call = plain
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter())
        .find(|op| op.code == OpCode::CallInd)
        .expect("вызов")
        .addr;
    let keeps = CallKeeps::new([(call, keep.to_vec())]);
    let ssa =
        build_ssa_with_keeps(&lifted, &cfg, &lifter.layout(), &ImageHashMap::default(), &keeps)
            .expect("builds");
    ssa.validate().expect("valid SSA");
    (lifted, ssa)
}

fn call_slots(ssa: &SsaFunc) -> Vec<Varnode> {
    ssa.call_results()
        .values()
        .flatten()
        .map(|v| match ssa.values[v.index()].location {
            Location::Slot(s) => s,
            Location::Scratch => panic!("результат вызова без слота"),
        })
        .collect()
}

#[test]
fn a_kept_slot_gets_no_call_version_and_the_others_still_do() {
    let (lifted, ssa) = build(&[RAX]);
    let slots = call_slots(&ssa);
    assert!(!slots.contains(&RAX), "rax сохранён — версии вызова нет:\n{ssa}");
    let mut want = volatile_slots(lifted.bits);
    want.retain(|&s| s != RAX);
    assert_eq!(slots, want, "прочие волатильные — как по ABI");
    assert_eq!(ssa.call_keeps.at(ssa.call_results().keys().copied().next().unwrap()), &[RAX]);
}

#[test]
fn an_empty_table_is_the_abi_build() {
    let (lifted, ssa) = build(&[]);
    assert_eq!(call_slots(&ssa), volatile_slots(lifted.bits));
    assert!(ssa.call_keeps.is_empty());
}

#[test]
fn low_and_ssa_agree_when_both_keep_what_the_table_says() {
    let (lifted, ssa) = build(&[RAX, RCX]);
    for st in &states::states()[..8] {
        let got = compare_one(&lifted, &ssa, 64, st, None, &ImageHashMap::default());
        assert!(matches!(got, Outcome::Same(_)), "{got:?}");
    }
}

#[test]
fn the_oracle_fails_when_the_machine_clobbers_a_kept_slot() {
    // Мутация: SSA построена с сохранением rax, а таблица из неё снята —
    // исполнители портят rax по ABI, SSA читает значение до вызова.
    let (lifted, mut ssa) = build(&[RAX]);
    ssa.call_keeps = CallKeeps::default();
    let diverged = states::states()[..8].iter().any(|st| {
        matches!(
            compare_one(&lifted, &ssa, 64, st, None, &ImageHashMap::default()),
            Outcome::Diverged { .. }
        )
    });
    assert!(diverged, "порча сохранённого слота не видна оракулу");
}

#[test]
fn the_table_merges_and_orders_its_entries() {
    let k = CallKeeps::new([(0x20, vec![RCX]), (0x10, vec![]), (0x20, vec![RAX, RCX])]);
    assert_eq!(k.at(0x20), &[RAX, RCX]);
    assert!(k.at(0x10).is_empty(), "пустой список не запись");
    assert_eq!(k.iter().count(), 1);
    assert!(k.keeps(0x20, RAX) && !k.keeps(0x30, RAX));
}
