//! Вывод типов по Load/Store без PDB (стадия C, задача 4).

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, RCX};
use vect_decomp::high::build_high;
use vect_decomp::{
    Confidence, Convention, Frame, Param, ParamLoc, Return, Signature, ValueKind, infer,
};
use vect_types::{Type, TypeId, TypeStore};

fn win64_rcx() -> Signature {
    Signature {
        convention: Convention::Win64,
        convention_confidence: Confidence::Confirmed,
        params: vec![Param {
            index: 0,
            loc: ParamLoc::Reg(RCX),
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        }],
        ret: Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed }),
        purge: 0,
        preserved: vec![],
        noreturn: false,
        out_params: Vec::new(),
        ret_byte_fit: false,
        ret_pending: false,
        ret_width_guessed: false,
        ret_proof: Vec::new(),
        confidence: Confidence::Confirmed,
    }
}

fn high64_sig(
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), iced_x86::IcedError>,
    sig: &Signature,
) -> vect_decomp::HighFunc {
    let ssa = build(64, f);
    let abi = Abi::for_bits(64);
    let p = build_high(&ssa, &Frame::empty(), &abi, sig, &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn ptr_to(store: &TypeStore, sid: TypeId) -> &Type {
    store
        .iter()
        .map(|(_, ty)| ty)
        .find(|ty| matches!(ty, Type::Ptr { pointee, .. } if *pointee == sid))
        .unwrap_or_else(|| panic!("нет Ptr на {sid:?}"))
}

/// `mov eax, [rcx]; ret` → Ptr to struct { f0: i32 }.
#[test]
fn mov_eax_from_rcx_infers_ptr_to_struct_f0_i32() {
    let high = high64_sig(
        |a| {
            a.mov(eax, dword_ptr(rcx))?;
            a.ret()
        },
        &win64_rcx(),
    );
    let store = infer(&high);
    let sid = store.struct_named("T_0").unwrap_or_else(|| {
        panic!(
            "T_0 нет; vars={:?} exprs={:?} stmts={:?}",
            high.vars,
            high.exprs,
            high.blocks.iter().map(|b| &b.stmts).collect::<Vec<_>>()
        )
    });
    let ty = store.get(sid);
    let Type::Struct { size, fields, .. } = ty else { panic!("{ty:?}") };
    assert_eq!(*size, 4, "{ty:?}");
    assert_eq!(fields.len(), 1, "{ty:?}");
    assert_eq!(fields[0].name, "f0");
    assert_eq!(fields[0].offset, 0);
    assert_eq!(store.get(fields[0].ty), &Type::Int { signed: true, size: 4 });
    match ptr_to(&store, sid) {
        Type::Ptr { size, .. } => assert_eq!(*size, 8, "{ty:?}"),
        other => panic!("{other:?}"),
    }
}

/// Целый параметр без Load/Store — не `char *` и не пустая структура.
#[test]
fn a_plain_int_param_is_not_char_star() {
    let high = high64_sig(
        |a| {
            a.mov(eax, ecx)?;
            a.ret()
        },
        &win64_rcx(),
    );
    let store = infer(&high);
    assert!(store.is_empty(), "не выдумывать char*: {store:?}");
}
