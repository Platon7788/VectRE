//! x86: a stack parameter wider than a word (a `double` at `[esp+8]`) covers
//! the next word, which is no parameter of its own — `luaL_checkversion_`
//! and `luaV_flttointns` had a phantom eight-byte parameter there that no
//! caller could place.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{Abi, ParamLoc, analyze_frame, infer_signature};

#[test]
fn a_double_parameter_covers_the_next_stack_word() {
    // f(int a, double d, int b): reads [esp+4], [esp+8] as eight bytes,
    // [esp+16].
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.movsd_2(xmm0, qword_ptr(esp + 8))?;
        a.add(eax, dword_ptr(esp + 16))?;
        a.movsd_2(qword_ptr(0x40_5000), xmm0)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let locs: Vec<(usize, ParamLoc, u16)> =
        sig.params.iter().map(|p| (p.index, p.loc, p.size)).collect();
    assert_eq!(
        locs,
        vec![
            (0, ParamLoc::Stack { offset: 4 }, 4),
            (1, ParamLoc::Stack { offset: 8 }, 8),
            (2, ParamLoc::Stack { offset: 16 }, 4),
        ],
        "{sig:?}"
    );
}
