//! Помощник тестов `vect-decomp`: SSA из ассемблера. Повторяет
//! `crates/vect-analysis/tests/ssa_call_test.rs`, но **с прогоном проходов**
//! (`run_passes`): запросы `vect-db` отдают ядрам `vir_ssa` уже после
//! протяжки копий, свёртки условий и DCE, и ядра должны видеть ту же форму,
//! что и в бою, — без временных `Copy`, с уплотнёнными значениями.

#![allow(dead_code)]

use iced_x86::code_asm::{CodeAssembler, IcedError};
use vect_analysis::{CodeSource, build_ssa_with_purges, lift_function, recover_cfg, run_passes};
use vect_decomp::{Budget, Profile};
use vect_disasm::Disassembler;
use vect_ir::ImageHashMap;
use vect_ir::SsaFunc;
use vect_lift::x86::X86Lifter;

pub const ORIGIN: u64 = 0x1_4000_1000;
/// База 32-битного кода: адреса переходов в 32-битном режиме — четыре
/// байта, и `ORIGIN` в них не помещается.
pub const ORIGIN32: u64 = 0x40_1000;

/// База кода режима `bits`.
pub fn origin(bits: u32) -> u64 {
    if bits == 32 { ORIGIN32 } else { ORIGIN }
}

pub struct Slice {
    pub base: u64,
    pub bytes: Vec<u8>,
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

pub fn build(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    build_with_purges(bits, f, &ImageHashMap::default())
}

/// Как [`build`], но с таблицей снятий по адресу вызова (B1, задача 3b):
/// так `vect-db` строит SSA, когда знает `ret N` вызываемого.
pub fn build_with_purges(
    bits: u32,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    purges: &ImageHashMap<u64, u32>,
) -> SsaFunc {
    build_from(bits, 0, f, purges)
}

/// Как [`build_with_purges`], но вход функции — `origin + entry_off`: код
/// ниже входа тоже в срезе, и прямой `jmp` туда `recover_cfg` проходит.
pub fn build_from(
    bits: u32,
    entry_off: u64,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    purges: &ImageHashMap<u64, u32>,
) -> SsaFunc {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    f(&mut a).expect("assembles");
    let origin = origin(bits);
    let code = Slice { base: origin, bytes: a.assemble(origin).expect("encodes") };
    let dis = Disassembler::new(bits).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, origin + entry_off, None);
    let lifter = X86Lifter::new(bits);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    assert!(lifted.is_complete(), "{:?}", lifted.refused);
    let mut ssa = build_ssa_with_purges(&lifted, &cfg, &lifter.layout(), purges).expect("builds");
    run_passes(&mut ssa);
    ssa.validate().expect("valid SSA");
    ssa
}

pub fn budget() -> Budget {
    Budget::for_profile(Profile::Default)
}
