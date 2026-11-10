//! F30c: вызов x86-пробы alloca сдвигает `esp` на `eax` —
//! [`apply_call_sp_effects`] ставит `esp = esp - eax` (и выравнивание)
//! перед инструкцией вызова, по её адресу; блоки и прочие операции те же;
//! оракул 2 (Low против SSA) по переписанному Low сходится.

use iced_x86::code_asm::*;
use vect_analysis::oracle2::{Outcome, compare_one};
use vect_analysis::{
    CallSpEffects, CodeSource, LiftedFunc, SpShift, apply_call_sp_effects, build_ssa,
    lift_function, recover_cfg,
};
use vect_disasm::Disassembler;
use vect_ir::{ImageHashMap, OpCode, Space, Varnode};
use vect_lift::x86::X86Lifter;
use vect_vir_interp::states;

const ORIGIN32: u64 = 0x40_1000;
const SLOT: u64 = 0x40_3000;
const ESP: Varnode = Varnode { space: Space::Register, offset: 32, size: 4 };
const EAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 4 };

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

/// Функция с кадром через пробу: `push ebp; mov ebp, esp; mov eax, 0x2000;
/// call <probe>` (или `call [SLOT]`), запись в новый кадр, выход через
/// `ebp`; тело пробы — `ret` за функцией.
fn lifted(through_slot: bool) -> (LiftedFunc, vect_ir::Cfg, X86Lifter) {
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut probe = a.create_label();
    a.push(ebp).unwrap();
    a.mov(ebp, esp).unwrap();
    a.mov(eax, 0x2000u32).unwrap();
    if through_slot {
        a.call(dword_ptr(SLOT as u32)).unwrap();
    } else {
        a.call(probe).unwrap();
    }
    a.mov(dword_ptr(esp + 4), 7u32).unwrap();
    a.mov(eax, dword_ptr(esp + 4)).unwrap();
    a.mov(esp, ebp).unwrap();
    a.pop(ebp).unwrap();
    a.ret().unwrap();
    a.set_label(&mut probe).unwrap();
    a.ret().unwrap();
    let code = Slice { base: ORIGIN32, bytes: a.assemble(ORIGIN32).expect("encodes") };
    let dis = Disassembler::new(32).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN32, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    assert!(low.is_complete());
    (low, cfg, lifter)
}

fn call_target(low: &LiftedFunc) -> u64 {
    low.ir
        .ops()
        .find(|(_, op)| op.code == OpCode::Call)
        .and_then(|(_, op)| op.inputs.first().copied())
        .expect("прямой вызов")
        .offset
}

/// Операции инструкции вызова — по адресу `Call`/`CallInd`.
fn call_insn(low: &LiftedFunc) -> Vec<(OpCode, Option<Varnode>, Vec<Varnode>)> {
    let at = low
        .ir
        .ops()
        .find(|(_, op)| matches!(op.code, OpCode::Call | OpCode::CallInd))
        .map(|(id, _)| low.ir.addr_of(id))
        .expect("вызов");
    low.ir.ops_at(at).map(|(_, op)| (op.code, op.output, op.inputs.to_vec())).collect()
}

fn oracle_agrees(low: &LiftedFunc, cfg: &vect_ir::Cfg, lifter: &X86Lifter) {
    let ssa = build_ssa(low, cfg, &lifter.layout()).expect("builds");
    ssa.validate().expect("valid SSA");
    for st in states::states().iter().take(8) {
        let got = compare_one(low, &ssa, 32, st, None, &ImageHashMap::default());
        assert!(matches!(got, Outcome::Same { .. }), "{got:?}");
    }
}

#[test]
fn no_effects_leave_the_low_untouched() {
    let (low, _, _) = lifted(false);
    let before = low.ir.clone();
    let after = apply_call_sp_effects(low, &CallSpEffects::default());
    assert_eq!(after.ir, before);
}

#[test]
fn a_direct_probe_call_is_preceded_by_esp_minus_eax() {
    let (low, cfg, lifter) = lifted(false);
    let target = call_target(&low);
    let n = low.ir.len();
    let blocks = low.ir.blocks().len();
    let mut effects = CallSpEffects::default();
    effects.direct.insert(target, SpShift { register: 0, align: None });
    let low = apply_call_sp_effects(low, &effects);
    assert_eq!(low.ir.len(), n + 1);
    assert_eq!(low.ir.blocks().len(), blocks);
    let insn = call_insn(&low);
    assert_eq!(insn[0], (OpCode::IntSub, Some(ESP), vec![ESP, EAX]), "{insn:?}");
    assert_ne!(insn[1].0, OpCode::IntAnd, "без выравнивания — без IntAnd: {insn:?}");
    oracle_agrees(&low, &cfg, &lifter);
}

#[test]
fn an_aligned_probe_also_rounds_esp_down() {
    let (low, cfg, lifter) = lifted(false);
    let target = call_target(&low);
    let mut effects = CallSpEffects::default();
    effects.direct.insert(target, SpShift { register: 0, align: Some(16) });
    let low = apply_call_sp_effects(low, &effects);
    let insn = call_insn(&low);
    assert_eq!(insn[0], (OpCode::IntSub, Some(ESP), vec![ESP, EAX]));
    assert_eq!(
        insn[1],
        (OpCode::IntAnd, Some(ESP), vec![ESP, Varnode::constant(0xFFFF_FFF0, 4)]),
        "{insn:?}"
    );
    oracle_agrees(&low, &cfg, &lifter);
}

#[test]
fn a_probe_through_an_import_slot_is_matched_by_its_slot() {
    let (low, cfg, lifter) = lifted(true);
    let mut wrong = CallSpEffects::default();
    wrong.slots.insert(SLOT + 4, SpShift { register: 0, align: None });
    let n = low.ir.len();
    let low = apply_call_sp_effects(low, &wrong);
    assert_eq!(low.ir.len(), n, "чужая ячейка — не та проба");
    let mut effects = CallSpEffects::default();
    effects.slots.insert(SLOT, SpShift { register: 0, align: None });
    let low = apply_call_sp_effects(low, &effects);
    assert_eq!(low.ir.len(), n + 1);
    assert_eq!(call_insn(&low)[0], (OpCode::IntSub, Some(ESP), vec![ESP, EAX]));
    oracle_agrees(&low, &cfg, &lifter);
}
