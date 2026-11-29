//! `high` (B2): типы VIR-High и построение деревьев подстановкой однократных
//! значений.

mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, RCX, RDX};
use vect_decomp::high::{ExprKind, HighFunc, Stmt, VarOrigin, build_high};
use vect_decomp::{Confidence, Convention, Frame, Param, ParamLoc, Return, Signature, ValueKind};
use vect_ir::{OpCode, Origin};

#[test]
fn an_empty_high_has_no_blocks_and_equals_another_empty() {
    let a = HighFunc::empty();
    let b = HighFunc::empty();
    assert_eq!(a, b);
    assert!(a.blocks.is_empty());
    assert!(a.vars.is_empty());
}

/// `lea rax, [rcx+8]; add rax, rdx; ret` — однократный `lea` складывается в
/// дерево `add`, отдельного Assign на временную `lea` нет.
#[test]
fn a_single_use_lea_folds_into_the_add_tree() {
    let high = high64(|a| {
        a.lea(rax, ptr(rcx + 8))?;
        a.add(rax, rdx)?;
        a.ret()
    });
    let entry = entry_block(&high);
    let nested = entry
        .stmts
        .iter()
        .filter_map(|s| match s {
            Stmt::Assign { src, .. } if is_lea_plus_add(&high, *src) => Some(*src),
            _ => None,
        })
        .next()
        .expect("Assign на живой rax с деревом lea+add");
    let inner_var = lea_base(&high, nested).expect("внутренняя база lea — переменная");
    for s in &entry.stmts {
        if let Stmt::Assign { src, .. } = s {
            assert!(
                !is_add_var_const(&high, *src, inner_var, 8),
                "промежуточного Assign на результат lea быть не должно: {:?}",
                high.expr(*src)
            );
        }
    }
    assert!(
        entry.stmts.iter().any(|s| matches!(s, Stmt::Return { .. })),
        "в блоке входа есть Return: {:?}",
        entry.stmts
    );
    assert!(
        high.vars
            .iter()
            .all(|v| matches!(v.origin, VarOrigin::Scratch | VarOrigin::LiveOut { .. })),
        "без сигнатуры и кадра — Scratch или LiveOut слота, не Param/Frame: {:?}",
        high.vars
    );
}

/// `mov eax, 1; mov [rcx], eax; ret` — однократное определение складывается
/// в `Store.val`; промежуточного Assign на `SubPiece` нет.
#[test]
fn a_single_use_store_value_folds_and_has_no_subpiece_assign() {
    let high = high64(|a| {
        a.mov(eax, 1u32)?;
        a.mov(dword_ptr(rcx), eax)?;
        a.ret()
    });
    let entry = entry_block(&high);
    let val = entry
        .stmts
        .iter()
        .find_map(|s| match s {
            Stmt::Store { val, .. } => Some(*val),
            _ => None,
        })
        .expect("в блоке есть Store");
    assert!(
        contains_const(&high, val, 1),
        "Store.val — дерево определения (Const 1, как лифтер): {:?}",
        high.expr(val)
    );
    for s in &entry.stmts {
        if let Stmt::Assign { src, .. } = s {
            assert!(
                !matches!(high.expr(*src), ExprKind::Op { code: OpCode::SubPiece, .. }),
                "отдельного Assign на SubPiece под Store быть не должно"
            );
        }
    }
}

/// Два использования результата `lea` — значение остаётся `Var`, дерево не
/// дублируется в Store и в Add.
#[test]
fn two_uses_keep_a_var_instead_of_duplicating_the_tree() {
    let high = high64(|a| {
        a.lea(rax, ptr(rcx + 8))?;
        a.mov(qword_ptr(rdx), rax)?;
        a.add(rbx, rax)?;
        a.ret()
    });
    let entry = entry_block(&high);
    let store_val = entry
        .stmts
        .iter()
        .find_map(|s| match s {
            Stmt::Store { val, .. } => Some(*val),
            _ => None,
        })
        .expect("Store");
    assert!(
        matches!(high.expr(store_val), ExprKind::Var(_)),
        "при uses>1 Store.val — Var, не копия дерева: {:?}",
        high.expr(store_val)
    );
    let add_src = entry
        .stmts
        .iter()
        .find_map(|s| match s {
            Stmt::Assign { src, .. } if is_add_of_var(&high, *src, store_val) => Some(*src),
            _ => None,
        })
        .expect("Add с тем же Var");
    let _ = add_src;
}

/// Форма `two` из `calls-x64-Od`: `return a * b + 1` в регистрах Win64.
/// Журнал задачи 2 — число подстановок и оставшихся линейных Assign.
#[test]
fn two_from_calls_od_counts_substitutions() {
    // Тело `two` в `calls-x64-Od.exe` @ 0x140001350 (MSVC /Od, домашние слоты).
    let ssa = build(64, |a| {
        a.mov(dword_ptr(rsp + 16), edx)?;
        a.mov(dword_ptr(rsp + 8), ecx)?;
        a.mov(eax, dword_ptr(rsp + 8))?;
        a.imul_2(eax, dword_ptr(rsp + 16))?;
        a.inc(eax)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let assigns = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| matches!(s, Stmt::Assign { .. }))
        .count();
    let folded =
        ssa.values.iter().filter(|d| d.origin == Origin::Op).count().saturating_sub(assigns);
    let stmts: usize = high.blocks.iter().map(|b| b.stmts.len()).sum();
    // Журнал leftover High: свёрнутый IntZExt в EAX оставляет Assign
    // (`mov eax, [home]`), поэтому 16 подстановок, 4 Assign, 7 операторов.
    eprintln!("two (calls-x64-Od): assigns={assigns} folded={folded} stmts={stmts}");
    assert_eq!((folded, assigns, stmts), (16, 4, 7));
}

/// `mov rax, rcx; ret` с сигнатурой Confirmed Int rcx: вход — `a0`, не Scratch.
#[test]
fn rcx_as_a_confirmed_param_is_a0_not_scratch() {
    let ssa = build(64, |a| {
        a.mov(rax, rcx)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let sig = Signature {
        convention: Convention::Win64,
        convention_confidence: Confidence::Confirmed,
        params: vec![Param {
            index: 0,
            loc: ParamLoc::Reg(RCX),
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        }],
        ret: Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed }),
        purge: 0,
        preserved: vec![],
        noreturn: false,
        out_params: Vec::new(),
        ret_byte_fit: false,
        ret_pending: false,
        ret_width_guessed: false,
        ret_proof: Vec::new(),
        confidence: Confidence::Confirmed,
    };
    let p = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let high = p.value;
    let a0 = high
        .vars
        .iter()
        .find(|v| v.origin == VarOrigin::Param { index: 0 })
        .expect("параметр 0 есть");
    assert_eq!(a0.name, "a0");
    assert!(
        high.vars.iter().all(|v| v.origin != VarOrigin::Scratch || v.name != "a0"),
        "a0 не Scratch: {:?}",
        high.vars
    );
    let entry = entry_block(&high);
    let uses_a0 = entry.stmts.iter().any(|s| match s {
        Stmt::Assign { src, .. } => is_var_id(&high, *src, a0.id),
        Stmt::Return { val: Some(v), .. } => is_var_id(&high, *v, a0.id),
        _ => false,
    });
    assert!(uses_a0, "Assign.dst live rax src=Var(a0) или Return val=Var(a0): {:?}", entry.stmts);
}

/// Как `call two` в корпусе `calls`: два int-аргумента из rcx/rdx по сигнатуре цели.
#[test]
fn a_direct_call_to_two_places_rcx_and_rdx_args() {
    const TWO: u64 = ORIGIN + 0x1000;
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(ecx, 1)?;
        a.mov(edx, 2)?;
        a.call(TWO)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let sig_two = Signature {
        convention: Convention::Win64,
        convention_confidence: Confidence::Confirmed,
        params: vec![
            Param {
                index: 0,
                loc: ParamLoc::Reg(RCX),
                kind: ValueKind::Int,
                size: 4,
                confidence: Confidence::Confirmed,
            },
            Param {
                index: 1,
                loc: ParamLoc::Reg(RDX),
                kind: ValueKind::Int,
                size: 4,
                confidence: Confidence::Confirmed,
            },
        ],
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
    };
    let p = build_high(
        &ssa,
        &Frame::empty(),
        &abi,
        &Signature::bottom(&abi),
        &[(TWO, sig_two)],
        budget(),
    );
    assert!(p.done, "{:?}", p.diagnostics);
    let high = p.value;
    let entry = entry_block(&high);
    let (args, target) = entry
        .stmts
        .iter()
        .find_map(|s| match s {
            Stmt::Call { target, args, .. } => Some((args, target)),
            _ => None,
        })
        .expect("в блоке есть Call");
    assert_eq!(*target, vect_decomp::CallTarget::Direct(TWO));
    assert_eq!(args.len(), 2, "два int-аргумента: {:?}", args);
    assert!(
        contains_const(&high, args[0], 1),
        "args[0] — значение rcx (1): {:?}",
        high.expr(args[0])
    );
    assert!(
        contains_const(&high, args[1], 2),
        "args[1] — значение rdx (2): {:?}",
        high.expr(args[1])
    );
}

fn high64(f: impl FnOnce(&mut CodeAssembler) -> Result<(), iced_x86::IcedError>) -> HighFunc {
    from_ssa(&build(64, f))
}

fn from_ssa(ssa: &vect_ir::SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn entry_block(high: &HighFunc) -> &vect_decomp::high::HighBlock {
    let id = high.entry.expect("есть вход");
    high.blocks.iter().find(|b| b.id == id).expect("блок входа")
}

fn is_lea_plus_add(high: &HighFunc, e: vect_decomp::ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            (is_add_var_const_any(high, args[0], 8) && is_var(high, args[1]))
                || (is_add_var_const_any(high, args[1], 8) && is_var(high, args[0]))
        }
        _ => false,
    }
}

fn lea_base(high: &HighFunc, nested: vect_decomp::ExprId) -> Option<vect_decomp::VarId> {
    match high.expr(nested) {
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            let inner = if is_add_var_const_any(high, args[0], 8) { args[0] } else { args[1] };
            match high.expr(inner) {
                ExprKind::Op { args, .. } => args.iter().find_map(|&a| match high.expr(a) {
                    ExprKind::Var(v) => Some(*v),
                    _ => None,
                }),
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_add_var_const_any(high: &HighFunc, e: vect_decomp::ExprId, c: u64) -> bool {
    match high.expr(e) {
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            (is_var(high, args[0]) && is_const(high, args[1], c))
                || (is_var(high, args[1]) && is_const(high, args[0], c))
        }
        _ => false,
    }
}

fn is_add_var_const(
    high: &HighFunc,
    e: vect_decomp::ExprId,
    v: vect_decomp::VarId,
    c: u64,
) -> bool {
    match high.expr(e) {
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            (is_var_id(high, args[0], v) && is_const(high, args[1], c))
                || (is_var_id(high, args[1], v) && is_const(high, args[0], c))
        }
        _ => false,
    }
}

fn is_add_of_var(high: &HighFunc, e: vect_decomp::ExprId, v: vect_decomp::ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Op { code: OpCode::IntAdd, args, .. } => args.iter().any(|&a| {
            high.expr(a) == high.expr(v)
                || matches!((high.expr(a), high.expr(v)), (ExprKind::Var(x), ExprKind::Var(y)) if x == y)
        }),
        _ => false,
    }
}

fn is_var(high: &HighFunc, e: vect_decomp::ExprId) -> bool {
    matches!(high.expr(e), ExprKind::Var(_))
}

fn is_var_id(high: &HighFunc, e: vect_decomp::ExprId, v: vect_decomp::VarId) -> bool {
    matches!(high.expr(e), ExprKind::Var(id) if *id == v)
}

fn is_const(high: &HighFunc, e: vect_decomp::ExprId, c: u64) -> bool {
    matches!(high.expr(e), ExprKind::Const { value, .. } if *value == c)
}

fn contains_const(high: &HighFunc, e: vect_decomp::ExprId, c: u64) -> bool {
    match high.expr(e) {
        ExprKind::Const { value, .. } => *value == c,
        ExprKind::Var(_) => false,
        ExprKind::Op { args, .. } => args.iter().any(|&a| contains_const(high, a, c)),
        ExprKind::Load { addr, .. } => contains_const(high, *addr, c),
    }
}
