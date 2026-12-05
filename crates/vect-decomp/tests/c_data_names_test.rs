//! Имена данных образа в C (`emit_c_full`, `DataSym`): строка — именем её
//! адреса, ячейка — именем ячейки; имена объявлены макросами над теми же
//! адресами, и проверка определённости не принимает их за переменные.

mod common;
use iced_x86::code_asm::{dword_ptr, ecx, esp, qword_ptr};
use vect_decomp::high::{AliasClass, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Budget, CallTarget, CellConstant, DataNames, DataSym, Signature, analyze_frame,
    build_high, build_structure, emit_c_full, infer_signature, undefined_reads,
};
use vect_ir::BlockId;

const STR: u64 = 0x42_D2E8;
const CELL: u64 = 0x44_00A0;

/// `call sub_401000(0x42D2E8); dword = dword + 1; return;` на x86.
fn func() -> HighFunc {
    let mut h = HighFunc::empty();
    let _ = h.intern_var("a0".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Param { index: 0 });
    let s = h.intern(ExprKind::Const { value: STR, size: 4 });
    let cell = h.intern(ExprKind::Const { value: CELL, size: 4 });
    let load =
        h.intern(ExprKind::Load { addr: cell, size: 4, class: AliasClass::Global { addr: CELL } });
    let one = h.intern(ExprKind::Const { value: 1, size: 4 });
    let sum = h.intern(ExprKind::Op {
        code: vect_ir::OpCode::IntAdd,
        args: [load, one].into_iter().collect(),
        size: 4,
    });
    let id = BlockId::after([]);
    h.entry = Some(id);
    h.blocks.push(HighBlock {
        id,
        start: 0x40_1000,
        end: 0x40_1020,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Call {
                target: CallTarget::Direct(0x40_2000),
                args: vec![s],
                ret: None,
                addr: 0x40_1000,
            },
            Stmt::Store {
                addr: cell,
                val: sum,
                size: 4,
                class: AliasClass::Global { addr: CELL },
                addr_insn: 0x40_1008,
            },
            Stmt::Return { val: None, addr: 0x40_1010 },
        ],
    });
    h
}

fn names() -> DataNames {
    [
        (
            STR,
            DataSym {
                name: "aFunctionS".into(),
                string: Some("function '%s'\n".into()),
                cell: None,
                constant: None,
            },
        ),
        (
            CELL,
            DataSym { name: "dword_4400A0".into(), string: None, cell: Some(4), constant: None },
        ),
    ]
    .into()
}

#[test]
fn strings_and_cells_print_by_name_over_their_image_addresses() {
    let h = func();
    let st =
        build_structure(&h, None, None, Budget::deterministic(vect_decomp::Profile::Default)).value;
    let sig = Signature::bottom(&Abi::for_bits(32));
    let data = names();
    let c = emit_c_full(&h, &st, &sig, 0x40_1000, 32, None, None, None, Some(&data));
    assert!(
        c.text.contains("#define aFunctionS 0x42D2E8 /* \"function '%s'\\n\" */"),
        "{}",
        c.text
    );
    assert!(c.text.contains("#define dword_4400A0 (*(uint32_t *)0x4400A0)"), "{}", c.text);
    assert!(c.text.contains("sub_402000(aFunctionS);"), "{}", c.text);
    assert!(c.text.contains("dword_4400A0 = dword_4400A0 + 1;"), "{}", c.text);
    assert!(
        !c.text.contains("4379368") && !c.text.contains("*(uint32_t *)0x4400A0 ="),
        "{}",
        c.text
    );
    // Имена макросов — не переменные: чтение после записи на другом пути
    // не «чтение без определения».
    assert_eq!(undefined_reads(&c.text).expect("parses"), vec![], "{}", c.text);

    // Без имён — прежние адреса.
    let plain = emit_c_full(&h, &st, &sig, 0x40_1000, 32, None, None, None, None);
    assert!(plain.text.contains("sub_402000(0x42D2E8);"), "{}", plain.text);
    assert!(!plain.text.contains("#define"), "{}", plain.text);
}

/// `*p = *p * CELL`, where the cell holds 0.5 in the file.
fn product(name: &str, constant: Option<CellConstant>) -> String {
    let ssa = common::build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.fld(qword_ptr(ecx))?;
        a.fmul(qword_ptr(CELL))?;
        a.fstp(qword_ptr(ecx))?;
        a.ret()
    });
    let (abi, budget) = (Abi::for_bits(32), common::budget);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let cell = (!name.is_empty()).then_some(8);
    let sym = DataSym { name: name.into(), string: None, cell, constant };
    let data: DataNames = [(CELL, sym)].into();
    emit_c_full(&high, &st, &sig, common::ORIGIN32, 32, None, None, None, Some(&data)).text
}

#[test]
fn a_number_that_cannot_change_is_a_literal() {
    let half = |fixed| Some(CellConstant { bits: 0.5f64.to_bits(), size: 8, fixed });
    let t = product("qword_4400A0", half(true));
    assert!(t.contains(" * 0.5;") && !t.contains("4400A0"), "{t}");
    // Code may write where the rights of the section say nothing about data.
    let t = product("", half(false));
    assert!(t.contains(" * *(double *)0x4400A0 /* 0.5 */;"), "{t}");
    let t = product("qword_4400A0", None);
    assert!(t.contains(" * *(double *)&qword_4400A0;") && !t.contains("0.5"), "{t}");
}
