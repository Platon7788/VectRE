//! C parameter positions follow their physical ABI locations, not slot ordinals.
use smallvec::smallvec;
use vect_decomp::high::{AliasClass, ExprKind, HighFunc};
use vect_decomp::{
    Abi, Confidence, Convention, Param, ParamLoc, Region, Return, Signature, Structured, ValueKind,
    emit_c,
};
use vect_ir::OpCode;

fn frame_return(bits: u32, offset: i64, sig: &Signature) -> String {
    let mut h = HighFunc::empty();
    let addr = h.intern(ExprKind::Const { value: 0, size: (bits / 8) as u16 });
    let value = h.intern(ExprKind::Load { addr, size: 1, class: AliasClass::Frame { offset } });
    let mut tree = Structured::empty();
    tree.root = Some(tree.intern(Region::Return { val: Some(value) }));
    emit_c(&h, &tree, sig, 0x401000, bits, None).text
}

#[test]
fn fastcall_first_stack_slot_is_a2_not_a0() {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.convention = Convention::Fastcall;
    for (index, loc) in [
        ParamLoc::Reg(abi.fastcall_args[0]),
        ParamLoc::Reg(abi.fastcall_args[1]),
        ParamLoc::Stack { offset: 4 },
    ]
    .into_iter()
    .enumerate()
    {
        sig.params.push(Param {
            index,
            loc,
            kind: ValueKind::Int,
            size: 1,
            confidence: Confidence::Confirmed,
        });
    }
    sig.ret = Some(Return { kind: ValueKind::Int, size: 1, confidence: Confidence::Confirmed });
    let c = frame_return(32, 4, &sig);
    assert!(c.contains("uint8_t s4 = a2;"), "{c}");
    assert!(!c.contains("s4 = a0"), "{c}");
    assert!(!c.contains("__vect_umulh"), "{c}");
}

#[test]
fn an_unmapped_stack_slot_is_not_initialized_from_a_register_argument() {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Reg(abi.fastcall_args[0]),
        kind: ValueKind::Int,
        size: 1,
        confidence: Confidence::Confirmed,
    });
    let c = frame_return(32, 4, &sig);
    assert!(c.contains("uint8_t s4;"), "{c}");
}

#[test]
fn upper_multiply_keeps_its_required_helper() {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let mut h = HighFunc::empty();
    let x = h.intern(ExprKind::Const { value: u32::MAX as u64, size: 4 });
    let y = h.intern(ExprKind::Const { value: 7, size: 4 });
    let mult = h.intern(ExprKind::Op { code: OpCode::IntMult, args: smallvec![x, y], size: 8 });
    let shift = h.intern(ExprKind::Const { value: 4, size: 4 });
    let upper =
        h.intern(ExprKind::Op { code: OpCode::SubPiece, args: smallvec![mult, shift], size: 4 });
    let mut tree = Structured::empty();
    tree.root = Some(tree.intern(Region::Return { val: Some(upper) }));
    let c = emit_c(&h, &tree, &sig, 0x401000, 32, None).text;
    assert!(c.contains("static uint32_t __vect_umulh"), "{c}");
    assert!(c.matches("__vect_umulh(").count() >= 2, "{c}");
}
