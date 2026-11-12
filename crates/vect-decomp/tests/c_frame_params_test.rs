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
    // Слот только читается — он и есть параметр: без копии `s4 = a2`.
    assert!(c.contains("return a2;"), "{c}");
    assert!(!c.contains("s4"), "{c}");
    assert!(!c.contains("__vect_umulh"), "{c}");
}

#[test]
fn a_written_parameter_slot_keeps_its_copy() {
    use vect_decomp::high::{CallTarget, HighBlock, Stmt};
    use vect_ir::BlockId;
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 1,
        confidence: Confidence::Confirmed,
    });
    let mut h = HighFunc::empty();
    let addr = h.intern(ExprKind::Const { value: 0, size: 4 });
    let seven = h.intern(ExprKind::Const { value: 7, size: 1 });
    let slot = AliasClass::Frame { offset: 4 };
    let value = h.intern(ExprKind::Load { addr, size: 1, class: slot });
    let id = BlockId::after([]);
    h.entry = Some(id);
    h.blocks.push(HighBlock {
        id,
        start: 0x40_1000,
        end: 0x40_1010,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Store { addr, val: seven, size: 1, class: slot, addr_insn: 0x40_1000 },
            Stmt::Call {
                target: CallTarget::Direct(0x40_2000),
                args: vec![value],
                ret: None,
                addr: 0x40_1008,
            },
        ],
    });
    let mut tree = Structured::empty();
    tree.root = Some(tree.intern(Region::Leaf(id)));
    let c = emit_c(&h, &tree, &sig, 0x40_1000, 32, None).text;
    assert!(c.contains("uint8_t s4 = a0;"), "{c}");
    assert!(c.contains("s4 = 7;"), "{c}");
    assert!(c.contains("(s4)"), "{c}");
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
fn byte_backing_initializes_only_the_known_parameter_width() {
    use vect_decomp::high::{TypeHint, VarOrigin};
    use vect_decomp::undefined_reads;
    let abi = Abi::for_bits(32);
    for (formal, access, unknown) in [(1, 4, 3), (4, 1, 0)] {
        let mut sig = Signature::bottom(&abi);
        sig.params.push(Param {
            index: 0,
            loc: ParamLoc::Stack { offset: 4 },
            kind: ValueKind::Int,
            size: formal,
            confidence: Confidence::Confirmed,
        });
        sig.ret =
            Some(Return { kind: ValueKind::Int, size: access, confidence: Confidence::Confirmed });
        let mut high = HighFunc::empty();
        high.intern_var(
            "snapshot".into(),
            TypeHint::Unknown { size: access },
            VarOrigin::Frame { offset: 4 },
        );
        let addr = high.intern(ExprKind::Const { value: 0, size: 4 });
        let value = high.intern(ExprKind::Load {
            addr,
            size: access,
            class: AliasClass::Frame { offset: 4 },
        });
        let mut tree = Structured::empty();
        tree.root = Some(tree.intern(Region::Return { val: Some(value) }));
        let c = emit_c(&high, &tree, &sig, 0x401000, 32, None);
        assert!(c.text.contains("__vect_frame_store1(__vect_frame_s4, 0, a0)"), "{}", c.text);
        assert_eq!(undefined_reads(&c.text).unwrap().len(), unknown, "{}", c.text);
    }
}

#[test]
fn upper_multiply_keeps_its_required_helper() {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let mut h = HighFunc::empty();
    let x = h.intern(ExprKind::Const { value: u32::MAX as u64, size: 4 });
    let y = h.intern(ExprKind::Const { value: 7, size: 4 });
    let x = h.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![x], size: 8 });
    let y = h.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![y], size: 8 });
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
