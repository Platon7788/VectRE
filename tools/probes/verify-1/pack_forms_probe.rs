//! VERIFY-1 probe (not a gate): which pack/unpack encodings `vect-lift`
//! lifts, in both modes, and what the refusal says.
//!
//! Run: copy to `crates/vect-lift/tests/verify1_pack_forms.rs`, then
//! `cargo test -p vect-lift --test verify1_pack_forms -- --nocapture`, then
//! delete the copy. Production code is not touched; the copy is not kept.

use iced_x86::{Decoder, DecoderOptions, Instruction};
use vect_ir::{FuncIr, OpCode};
use vect_lift::Lifter;
use vect_lift::x86::X86Lifter;

const FORMS: &[(&str, &[u8])] = &[
    ("packuswb xmm0,xmm0 (clmods 0x6D9E6589)", &[0x66, 0x0F, 0x67, 0xC0]),
    ("packuswb xmm0,[eax|rax]", &[0x66, 0x0F, 0x67, 0x00]),
    ("packuswb mm0,mm1 (MMX)", &[0x0F, 0x67, 0xC1]),
    ("vpackuswb xmm0,xmm0,xmm1 (VEX.128)", &[0xC5, 0xF9, 0x67, 0xC1]),
    ("vpackuswb ymm0,ymm0,ymm1 (VEX.256)", &[0xC5, 0xFD, 0x67, 0xC1]),
    ("vpackuswb zmm0,zmm0,zmm1 (EVEX.512)", &[0x62, 0xF1, 0x7D, 0x48, 0x67, 0xC1]),
    ("packsswb xmm0,xmm1", &[0x66, 0x0F, 0x63, 0xC1]),
    ("packsswb mm0,mm1 (MMX)", &[0x0F, 0x63, 0xC1]),
    ("packssdw xmm0,xmm1", &[0x66, 0x0F, 0x6B, 0xC1]),
    ("packssdw mm0,mm1 (MMX)", &[0x0F, 0x6B, 0xC1]),
    ("packusdw xmm0,xmm1 (SSE4.1)", &[0x66, 0x0F, 0x38, 0x2B, 0xC1]),
    ("vpackusdw xmm0,xmm0,xmm1 (VEX.128)", &[0xC4, 0xE2, 0x79, 0x2B, 0xC1]),
    ("punpcklbw xmm0,xmm1", &[0x66, 0x0F, 0x60, 0xC1]),
    ("punpcklbw mm0,mm1 (MMX)", &[0x0F, 0x60, 0xC1]),
    ("vpunpcklbw xmm0,xmm0,xmm1 (VEX.128)", &[0xC5, 0xF9, 0x60, 0xC1]),
    ("punpckhbw xmm0,xmm1", &[0x66, 0x0F, 0x68, 0xC1]),
    ("punpcklwd xmm0,xmm1", &[0x66, 0x0F, 0x61, 0xC1]),
    ("punpckldq xmm0,xmm1", &[0x66, 0x0F, 0x62, 0xC1]),
    ("punpcklqdq xmm0,xmm1", &[0x66, 0x0F, 0x6C, 0xC1]),
    ("punpckhqdq xmm0,xmm1", &[0x66, 0x0F, 0x6D, 0xC1]),
    ("pmovzxbw xmm0,xmm1 (SSE4.1)", &[0x66, 0x0F, 0x38, 0x30, 0xC1]),
    ("pmovsxbw xmm0,xmm1 (SSE4.1)", &[0x66, 0x0F, 0x38, 0x20, 0xC1]),
    ("pshufb xmm0,xmm1", &[0x66, 0x0F, 0x38, 0x00, 0xC1]),
    ("pshuflw xmm0,xmm1,0", &[0xF2, 0x0F, 0x70, 0xC1, 0x00]),
    ("pshufhw xmm0,xmm1,0", &[0xF3, 0x0F, 0x70, 0xC1, 0x00]),
    ("unpcklps xmm0,xmm1", &[0x0F, 0x14, 0xC1]),
];

fn lift(bits: u32, code: &[u8]) -> String {
    let mut decoder = Decoder::with_ip(bits, code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    match X86Lifter::new(bits).lift(&insn, &mut ir) {
        Err(e) => format!("REFUSED ({:?}): {e}", insn.mnemonic()),
        Ok(()) if ir.is_empty() => "EMPTY".to_owned(),
        Ok(()) => {
            let n = ir.ops().filter(|(_, op)| matches!(op.code, OpCode::Intrinsic(_))).count();
            if n == 0 { format!("OPS({})", ir.len()) } else { format!("INTRINSIC({n})") }
        }
    }
}

#[test]
fn verify1_pack_forms() {
    for bits in [32, 64] {
        for (name, code) in FORMS {
            println!("VERIFY1\t{bits}\t{name}\t{}", lift(bits, code));
        }
    }
}
