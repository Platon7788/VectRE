//! Помощник тестов `vect-decomp`: SSA из ассемблера. Повторяет
//! `crates/vect-analysis/tests/ssa_call_test.rs`, но **с прогоном проходов**
//! (`run_passes`): запросы `vect-db` отдают ядрам `vir_ssa` уже после
//! протяжки копий, свёртки условий и DCE, и ядра должны видеть ту же форму,
//! что и в бою, — без временных `Copy`, с уплотнёнными значениями.

#![allow(dead_code)]

use iced_x86::code_asm::{CodeAssembler, IcedError};
use vect_analysis::{CodeSource, build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::{Budget, Profile};
use vect_disasm::Disassembler;
use vect_ir::SsaFunc;
use vect_lift::x86::X86Lifter;

pub const ORIGIN: u64 = 0x1_4000_1000;

pub struct Slice {
    pub base: u64,
    pub bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| &self.bytes[off..end])
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

pub fn build(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    f(&mut a).expect("assembles");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(bits).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(bits);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    assert!(lifted.is_complete(), "{:?}", lifted.refused);
    let mut ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("builds");
    run_passes(&mut ssa);
    ssa.validate().expect("valid SSA");
    ssa
}

pub fn budget() -> Budget {
    Budget::for_profile(Profile::Default)
}
