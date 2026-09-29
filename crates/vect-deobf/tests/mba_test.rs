//! Пакет MBA: каждое тождество — rewrite + eval vs SSA на 8 состояниях.
//! Саботаж ломает. Правила B2 (`mba` / `mul-pow2`) сюда не входят.

use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_analysis::{CodeSource, build_ssa_with_purges, lift_function, recover_cfg, run_passes};
use vect_decomp::high::{ExprKind, HighFunc, Stmt, VarOrigin, build_high};
use vect_decomp::{Abi, Budget, ExprId, Frame, Meter, Profile, Signature, eval_high};
use vect_disasm::Disassembler;
use vect_ir::ImageHashMap;
use vect_ir::{OpCode, SsaFunc, Varnode};
use vect_lift::x86::X86Lifter;
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

const STATES: usize = 8;
const ORIGIN: u64 = 0x1_4000_1000;
const RAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };

struct Slice {
    base: u64,
    bytes: Vec<u8>,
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

fn build(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(64);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    assert!(lifted.is_complete(), "{:?}", lifted.refused);
    let mut ssa = build_ssa_with_purges(&lifted, &cfg, &lifter.layout(), &ImageHashMap::default())
        .expect("builds");
    run_passes(&mut ssa);
    ssa.validate().expect("valid SSA");
    ssa
}

fn budget() -> Budget {
    Budget::deterministic(Profile::Default)
}

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn deobf_ok(high: &mut HighFunc, ssa: &SsaFunc) {
    let mut meter = Meter::new(budget());
    let diags = vect_deobf::deobf(high, ssa, None, &mut meter);
    assert!(diags.is_empty(), "{diags:?}");
}

fn run_pair(
    ssa: &SsaFunc,
    high: &HighFunc,
    st: &vect_vir_interp::states::State,
) -> (Result<Stop, InterpError>, Result<Stop, InterpError>, Machine, Machine) {
    let mut m_ssa = seed_machine(st, 64, None);
    let mut m_high = seed_machine(st, 64, None);
    let ssa_stop = m_ssa.run_ssa(ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
    let high_stop = eval_high(&mut m_high, high, ssa.entry_addr, ssa.end);
    (ssa_stop, high_stop, m_ssa, m_high)
}

fn agree_on_eight(ssa: &SsaFunc, high: &HighFunc) {
    let mut compared = 0;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(ssa, high, st);
        assert_eq!(ssa_stop, high_stop, "состояние #{i}: Stop SSA={ssa_stop:?} High={high_stop:?}");
        let (Ok(_), Ok(_)) = (&ssa_stop, &high_stop) else { continue };
        compared += 1;
        let ssa_rax = m_ssa.read(&RAX).expect("rax ssa");
        let high_rax = m_high.read(&RAX).expect("rax high");
        assert_eq!(ssa_rax, high_rax, "состояние #{i}: RAX SSA {ssa_rax:#x} High {high_rax:#x}");
    }
    // Все состояния кончились ошибкой — регистры не сверены ни разу (RV-F1).
    assert!(compared > 0, "no state ran to the end: nothing compared");
}

fn dump_expr(high: &HighFunc, id: ExprId) -> String {
    match high.expr(id) {
        ExprKind::Const { value, size } => format!("C{value:#x}:{size}"),
        ExprKind::Var(v) => {
            let var = &high.vars[v.index()];
            format!("Var({}/{:?})", var.name, var.origin)
        }
        ExprKind::Op { code, args, size } => {
            let inner: Vec<String> = args.iter().map(|&a| dump_expr(high, a)).collect();
            format!("{code:?}:{size}({})", inner.join(", "))
        }
        ExprKind::Load { addr, size, .. } => format!("Load:{size}({})", dump_expr(high, *addr)),
    }
}

fn assigned_rax_src(high: &HighFunc) -> ExprId {
    high.blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Assign { dst, src, .. }
                if matches!(high.vars[dst.index()].origin, VarOrigin::LiveOut { slot: 0 }) =>
            {
                Some(*src)
            }
            _ => None,
        })
        .expect("Assign на живой rax")
}

fn contains_op(high: &HighFunc, e: ExprId, code: OpCode) -> bool {
    match high.expr(e) {
        ExprKind::Op { code: c, args, .. } => {
            *c == code || args.iter().any(|&a| contains_op(high, a, code))
        }
        ExprKind::Load { addr, .. } => contains_op(high, *addr, code),
        ExprKind::Var(v) => high
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .find_map(|s| match s {
                Stmt::Assign { dst, src, .. } if *dst == *v => Some(*src),
                _ => None,
            })
            .is_some_and(|src| contains_op(high, src, code)),
        _ => false,
    }
}

fn swap_binop(high: &mut HighFunc, id: ExprId) {
    match &mut high.exprs[id.index()] {
        ExprKind::Op { args, .. } if args.len() == 2 => args.swap(0, 1),
        other => panic!("binop, а не {other:?}"),
    }
}

fn peek_op(high: &HighFunc, id: ExprId, code: OpCode) -> &[ExprId] {
    match high.expr(id) {
        ExprKind::Op { code: c, args, .. } if *c == code => args,
        ExprKind::Var(v) => {
            let src = high
                .blocks
                .iter()
                .flat_map(|b| &b.stmts)
                .find_map(|s| match s {
                    Stmt::Assign { dst, src, .. } if *dst == *v => Some(*src),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("нет Assign у {}", dump_expr(high, id)));
            peek_op(high, src, code)
        }
        other => panic!("ожидали {code:?}, а не {other:?}: {}", dump_expr(high, id)),
    }
}

/// `mba-add-andor`: `(x & y) + (x | y) → x + y`; eval = SSA на 8 состояниях.
#[test]
fn mba_and_or_folds_to_add_and_matches_ssa() {
    let ssa = build(|a| {
        a.mov(rax, rcx)?;
        a.and(rax, rdx)?;
        a.mov(r8, rcx)?;
        a.or(r8, rdx)?;
        a.add(rax, r8)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let before = assigned_rax_src(&high);
    assert!(
        contains_op(&high, before, OpCode::IntAnd) && contains_op(&high, before, OpCode::IntOr),
        "MBA до deobf: {}",
        dump_expr(&high, before)
    );
    deobf_ok(&mut high, &ssa);
    let src = assigned_rax_src(&high);
    assert!(contains_op(&high, src, OpCode::IntAdd), "после: {}", dump_expr(&high, src));
    assert!(!contains_op(&high, src, OpCode::IntAnd), "and ушёл: {}", dump_expr(&high, src));
    assert!(!contains_op(&high, src, OpCode::IntOr), "or ушёл: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);

    let mut comm = from_ssa(&ssa);
    let add = assigned_rax_src(&comm);
    swap_binop(&mut comm, add);
    deobf_ok(&mut comm, &ssa);
    let src = assigned_rax_src(&comm);
    assert!(!contains_op(&comm, src, OpCode::IntAnd), "comm and: {}", dump_expr(&comm, src));
    assert!(!contains_op(&comm, src, OpCode::IntOr), "comm or: {}", dump_expr(&comm, src));
    agree_on_eight(&ssa, &comm);
}

/// `mba-xor-orand`: `(x | y) - (x & y) → x ^ y`; eval = SSA на 8 состояниях.
#[test]
fn mba_or_minus_and_folds_to_xor_and_matches_ssa() {
    let ssa = build(|a| {
        a.mov(rax, rcx)?;
        a.or(rax, rdx)?;
        a.mov(r8, rcx)?;
        a.and(r8, rdx)?;
        a.sub(rax, r8)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let before = assigned_rax_src(&high);
    assert!(
        contains_op(&high, before, OpCode::IntOr) && contains_op(&high, before, OpCode::IntAnd),
        "MBA до deobf: {}",
        dump_expr(&high, before)
    );
    deobf_ok(&mut high, &ssa);
    let src = assigned_rax_src(&high);
    assert!(contains_op(&high, src, OpCode::IntXor), "после: {}", dump_expr(&high, src));
    assert!(!contains_op(&high, src, OpCode::IntOr), "or ушёл: {}", dump_expr(&high, src));
    assert!(!contains_op(&high, src, OpCode::IntAnd), "and ушёл: {}", dump_expr(&high, src));
    assert!(!contains_op(&high, src, OpCode::IntSub), "sub ушёл: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);
}

/// `mba-neg`: `~x + 1 → -x`; eval = SSA на 8 состояниях.
#[test]
fn mba_not_plus_one_folds_to_neg_and_matches_ssa() {
    let ssa = build(|a| {
        a.not(rax)?;
        a.add(rax, 1i32)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let before = assigned_rax_src(&high);
    assert!(contains_op(&high, before, OpCode::IntNot), "до: {}", dump_expr(&high, before));
    deobf_ok(&mut high, &ssa);
    let src = assigned_rax_src(&high);
    assert!(contains_op(&high, src, OpCode::IntNegate), "после: {}", dump_expr(&high, src));
    assert!(!contains_op(&high, src, OpCode::IntNot), "not ушёл: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);
}

/// Ложное `(x&y)+(x|y) → x` обязано разойтись с SSA хотя бы на одном состоянии.
#[test]
fn a_wrong_mba_identity_is_caught_by_eval() {
    let ssa = build(|a| {
        a.mov(rax, rcx)?;
        a.and(rax, rdx)?;
        a.mov(r8, rcx)?;
        a.or(r8, rdx)?;
        a.add(rax, r8)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let mut meter = Meter::new(budget());
    vect_deobf::deobf_wrong_mba(&mut high, &mut meter).expect("ложное MBA");
    let mut diverged = false;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, st);
        let ssa_ok = ssa_stop.expect("SSA исполняется");
        let high_ok = high_stop.expect("ложный High тоже исполняется");
        let ssa_rax = m_ssa.read(&RAX).expect("rax ssa");
        let high_rax = m_high.read(&RAX).expect("rax high");
        if ssa_ok != high_ok || ssa_rax != high_rax {
            diverged = true;
            eprintln!(
                "wrong mba: состояние #{i} Stop SSA={ssa_ok:?} High={high_ok:?} RAX {ssa_rax:#x} vs {high_rax:#x}"
            );
            break;
        }
    }
    assert!(diverged, "(x&y)+(x|y) → x обязан разойтись с SSA по RAX");
}

/// Коммутация And внутри `mba-add-andor` тоже сворачивается.
#[test]
fn mba_and_commute_still_folds() {
    let ssa = build(|a| {
        a.mov(rax, rcx)?;
        a.and(rax, rdx)?;
        a.mov(r8, rcx)?;
        a.or(r8, rdx)?;
        a.add(rax, r8)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let add = assigned_rax_src(&high);
    let and_args = peek_op(&high, peek_op(&high, add, OpCode::IntAdd)[0], OpCode::IntAnd);
    let and_id = {
        match high.expr(add) {
            ExprKind::Op { code: OpCode::IntAdd, args, .. } => args[0],
            ExprKind::Var(v) => high
                .blocks
                .iter()
                .flat_map(|b| &b.stmts)
                .find_map(|s| match s {
                    Stmt::Assign { dst, src, .. } if *dst == *v => Some(*src),
                    _ => None,
                })
                .expect("Assign add"),
            other => panic!("{other:?}"),
        }
    };
    let and_node = match high.expr(and_id) {
        ExprKind::Op { code: OpCode::IntAnd, .. } => and_id,
        ExprKind::Var(v) => high
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .find_map(|s| match s {
                Stmt::Assign { dst, src, .. } if *dst == *v => Some(*src),
                _ => None,
            })
            .expect("Assign and"),
        other => panic!("and: {other:?}"),
    };
    assert_eq!(and_args.len(), 2);
    swap_binop(&mut high, and_node);
    deobf_ok(&mut high, &ssa);
    let src = assigned_rax_src(&high);
    assert!(!contains_op(&high, src, OpCode::IntAnd), "and-comm: {}", dump_expr(&high, src));
    assert!(!contains_op(&high, src, OpCode::IntOr), "and-comm or: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);
}
