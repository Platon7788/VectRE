//! Segment bases are explicit environment inputs, not uninitialized C locals.
mod common;
use common::{budget, build, origin};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Frame, Return, Signature, ValueKind, build_high, build_structure, emit_c,
};

#[test]
fn fs_and_gs_inputs_survive_the_entire_x86_and_x64_pipeline() {
    for bits in [32, 64] {
        for is_gs in [false, true] {
            let ssa = build(bits, |a| {
                if bits == 32 {
                    a.mov(eax, if is_gs { dword_ptr(0x30).gs() } else { dword_ptr(0x30).fs() })?;
                } else {
                    a.mov(rax, if is_gs { qword_ptr(0x60).gs() } else { qword_ptr(0x60).fs() })?;
                }
                a.ret()
            });
            let abi = Abi::for_bits(bits);
            let mut sig = Signature::bottom(&abi);
            sig.ret = Some(Return {
                kind: ValueKind::Int,
                size: (bits / 8) as u16,
                confidence: Confidence::Confirmed,
            });
            let high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget());
            assert!(high.done, "{:?}", high.diagnostics);
            let structure = build_structure(&high.value, Some(&ssa), None, budget());
            let c = emit_c(&high.value, &structure.value, &sig, origin(bits), bits, None);
            let helper = if is_gs { "__vect_gs_base" } else { "__vect_fs_base" };
            assert!(c.text.contains(&format!("uint64_t {helper}(void);")), "{}", c.text);
            assert!(c.text.contains(&format!(" = {helper}();")), "{}", c.text);
            assert!(!c.text.contains(if is_gs { "__vect_fs_base" } else { "__vect_gs_base" }));
            assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
        }
    }
}
