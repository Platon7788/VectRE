//! C-SPAN: печать отдаёт спан на каждое имя символа с адресом — заголовок,
//! прямой вызов, импорт через ячейку IAT. Спан покрывает ровно байты имени,
//! и под пределом печати спана за обрывом нет.

use std::collections::BTreeMap;

use vect_decomp::high::{CallTarget, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, AliasClass, Budget, Decompiled, Profile, Signature, Symbol, build_structure,
    emit_c_capped, emit_c_named,
};
use vect_ir::BlockId;

const ENTRY: u64 = 0x1000;
const CALLEE: u64 = 0x2000;
const SLOT: u64 = 0x1_4000_2000;

/// Вход зовёт `CALLEE` прямо и импорт через `SLOT`, `calls` раз подряд.
fn func(calls: usize) -> HighFunc {
    let mut h = HighFunc::empty();
    let a0 =
        h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
    let arg = h.intern(ExprKind::Var(a0));
    let slot = h.intern(ExprKind::Const { value: SLOT, size: 8 });
    let load =
        h.intern(ExprKind::Load { addr: slot, size: 8, class: AliasClass::Global { addr: SLOT } });
    let id = BlockId::after([]);
    h.entry = Some(id);
    let mut stmts = Vec::new();
    for i in 0..calls as u64 {
        let target = CallTarget::Direct(CALLEE);
        stmts.push(Stmt::Call { target, args: vec![arg], ret: None, addr: ENTRY + i * 8 });
        let target = CallTarget::Indirect(load);
        stmts.push(Stmt::Call { target, args: vec![arg], ret: None, addr: ENTRY + i * 8 + 4 });
    }
    stmts.push(Stmt::Return { val: None, addr: ENTRY + calls as u64 * 8 });
    let end = ENTRY + calls as u64 * 8 + 1;
    h.blocks.push(HighBlock { id, start: ENTRY, end, succs: vec![], preds: vec![], stmts });
    h
}

fn names() -> BTreeMap<u64, String> {
    [(ENTRY, "Foo::bar".to_owned()), (CALLEE, "TArray<int>::Add".to_owned())].into()
}

fn imports() -> BTreeMap<u64, String> {
    [(SLOT, "KERNEL32!CreateFileW".to_owned())].into()
}

/// Текст спана символа.
fn text_of(d: &Decompiled, line: u32, start: u32, end: u32) -> &str {
    let l = d.text.lines().nth(line as usize - 1).unwrap();
    &l[start as usize - 1..end as usize - 1]
}

fn printed(h: &HighFunc, cap: Option<usize>) -> Decompiled {
    let st = build_structure(h, None, None, Budget::deterministic(Profile::Default));
    let sig = Signature::bottom(&Abi::for_bits(64));
    let (names, imports) = (names(), imports());
    match cap {
        None => emit_c_named(h, &st.value, &sig, ENTRY, 64, None, Some(&names), Some(&imports)),
        Some(cap) => {
            emit_c_capped(h, &st.value, &sig, ENTRY, 64, None, Some(&names), Some(&imports), cap)
        }
    }
}

#[test]
fn every_name_with_an_address_has_a_span_over_exactly_its_bytes() {
    let d = printed(&func(1), None);
    let got: Vec<(&str, Symbol)> =
        d.symbols.iter().map(|s| (text_of(&d, s.line, s.col_start, s.col_end), s.symbol)).collect();
    assert_eq!(
        got,
        vec![
            ("Foo::bar", Symbol::Function(ENTRY)),
            ("TArray<int>::Add", Symbol::Function(CALLEE)),
            ("KERNEL32!CreateFileW", Symbol::Import(SLOT)),
        ],
        "{}",
        d.text
    );
}

#[test]
fn no_symbol_span_past_the_print_cap() {
    let full = printed(&func(64), None);
    let cap = full.text.len() / 2;
    let d = printed(&func(64), Some(cap));
    assert!(d.symbols.len() < full.symbols.len(), "{}", d.text);
    for s in &d.symbols {
        let want = match s.symbol {
            Symbol::Function(ENTRY) => "Foo::bar",
            Symbol::Function(_) => "TArray<int>::Add",
            Symbol::Import(_) => "KERNEL32!CreateFileW",
        };
        assert_eq!(text_of(&d, s.line, s.col_start, s.col_end), want);
    }
}

/// `v = *(slot); call v` (x86 `call dword [slot]`): the call prints by the
/// import's name, and the variable that only carried the target is neither
/// declared nor assigned — no dead `v = *(uint64_t *)slot;` line.
#[test]
fn a_variable_that_only_names_an_import_target_is_not_printed() {
    let mut h = HighFunc::empty();
    let a0 =
        h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
    let arg = h.intern(ExprKind::Var(a0));
    let slot = h.intern(ExprKind::Const { value: SLOT, size: 8 });
    let load =
        h.intern(ExprKind::Load { addr: slot, size: 8, class: AliasClass::Global { addr: SLOT } });
    let v = h.intern_var("v1".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let target = h.intern(ExprKind::Var(v));
    let id = BlockId::after([]);
    h.entry = Some(id);
    let stmts = vec![
        Stmt::Assign { dst: v, src: load, addr: ENTRY },
        Stmt::Call {
            target: CallTarget::Indirect(target),
            args: vec![arg],
            ret: None,
            addr: ENTRY + 4,
        },
        Stmt::Return { val: None, addr: ENTRY + 8 },
    ];
    h.blocks.push(HighBlock {
        id,
        start: ENTRY,
        end: ENTRY + 9,
        succs: vec![],
        preds: vec![],
        stmts,
    });
    let d = printed(&h, None);
    assert!(d.text.contains("CreateFileW(a0)"), "{}", d.text);
    assert!(!d.text.contains("v1"), "{}", d.text);
}

/// A call result nobody reads: the call is a statement, no `v = ` and no
/// declaration; a read result keeps both.
#[test]
fn an_unread_call_result_prints_the_call_as_a_statement() {
    let mut h = HighFunc::empty();
    let a0 =
        h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
    let arg = h.intern(ExprKind::Var(a0));
    let unread = h.intern_var("v7".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let read = h.intern_var("v9".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let read_e = h.intern(ExprKind::Var(read));
    let id = BlockId::after([]);
    h.entry = Some(id);
    let call = |ret, addr| Stmt::Call {
        target: CallTarget::Direct(CALLEE),
        args: vec![arg],
        ret: Some(ret),
        addr,
    };
    let stmts = vec![
        call(unread, ENTRY),
        call(read, ENTRY + 4),
        Stmt::Return { val: Some(read_e), addr: ENTRY + 8 },
    ];
    h.blocks.push(HighBlock {
        id,
        start: ENTRY,
        end: ENTRY + 9,
        succs: vec![],
        preds: vec![],
        stmts,
    });
    let d = printed(&h, None);
    assert!(!d.text.contains("v7"), "{}", d.text);
    assert!(d.text.contains("v9 = "), "{}", d.text);
}
