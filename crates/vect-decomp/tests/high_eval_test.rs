//! `eval_high` (B2): деревья High на той же `Machine`, что `run_ssa`.
//!
//! Оракул 2′ на синтетике: `add eax, 1; ret` — EAX совпадает на 8 состояниях;
//! порча `IntAdd` (+2 вместо +1) обязана разойтись.

mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::high::{ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin, build_high};
use vect_decomp::{Abi, Frame, Signature, eval_high, eval_high_traced};
use vect_ir::{CfgBuilder, OpCode, SsaFunc, Varnode};
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

/// Сколько состояний прогоняет кадр задачи 4 (первые 8 из `states()`).
const STATES: usize = 8;
/// EAX — младшие четыре байта слота `rax`.
const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };
const RAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };

fn add_eax_1() -> (SsaFunc, HighFunc) {
    let ssa = build(64, |a| {
        a.add(eax, 1u32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    (ssa, high)
}

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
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

/// `movzx eax, cl; ret` — свёрнутый IntZExt обязан писать EAX/RAX.
#[test]
fn movzx_eax_cl_ret_matches_ssa_eax_on_eight_states() {
    let ssa = build(64, |a| {
        a.movzx(eax, cl)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    agree_on_eight(&ssa, &high);
    for st in states().iter().take(STATES) {
        let (s, h, ms, mh) = run_pair(&ssa, &high, st);
        assert!(s.is_ok() && h.is_ok(), "{st:?} SSA={s:?} High={h:?}");
        assert_eq!(ms.read(&EAX), mh.read(&EAX), "{st:?}");
        assert_eq!(ms.read(&RAX), mh.read(&RAX), "rax {st:?}");
    }
}

/// `mov al, cl; ret` — Piece ширины 1 в живой EAX.
#[test]
fn mov_al_cl_ret_matches_ssa_eax_on_eight_states() {
    let ssa = build(64, |a| {
        a.mov(al, cl)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    agree_on_eight(&ssa, &high);
    for st in states().iter().take(STATES) {
        let (s, h, ms, mh) = run_pair(&ssa, &high, st);
        assert!(s.is_ok() && h.is_ok(), "{st:?} SSA={s:?} High={h:?}");
        assert_eq!(ms.read(&EAX), mh.read(&EAX), "{st:?}");
        assert_eq!(ms.read(&RAX), mh.read(&RAX), "rax {st:?}");
    }
}

/// `or al, 0x40; ret` — Piece read-modify-write в EAX, как lua_getfield.
#[test]
fn or_al_40_ret_matches_ssa_eax_on_eight_states() {
    let ssa = build(64, |a| {
        a.or(al, 0x40i32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    agree_on_eight(&ssa, &high);
}

/// Свёрнутый Piece в слот EAX, который потом перезаписывают: `live_out` у
/// Piece нет, но Assign остаётся — иначе SSA пишет AL, а High нет.
#[test]
fn folded_piece_to_eax_keeps_assign_when_not_live_out() {
    let ssa = build(64, |a| {
        a.or(al, 0x40i32)?;
        a.add(rbx, rax)?;
        a.mov(eax, 1u32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let piece_assign = high.blocks.iter().flat_map(|b| &b.stmts).any(|s| match s {
        Stmt::Assign { dst, src, .. } => {
            matches!(high.vars[dst.index()].origin, VarOrigin::LiveOut { slot: 0 })
                && matches!(high.expr(*src), ExprKind::Op { code: OpCode::Piece, .. })
        }
        _ => false,
    });
    assert!(
        piece_assign,
        "свёрнутый Piece в EAX оставляет Assign, даже если слот потом перезаписан"
    );
    agree_on_eight(&ssa, &high);
}

/// `add eax, 1; ret` — High и SSA дают один EAX на 8 состояниях.
#[test]
fn add_eax_1_ret_matches_ssa_eax_on_eight_states() {
    let (ssa, high) = add_eax_1();
    let mut stops = Vec::with_capacity(STATES);
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, st);
        let ssa_stop = ssa_stop.unwrap_or_else(|e| panic!("состояние #{i}: SSA отказала: {e}"));
        let high_stop = high_stop.unwrap_or_else(|e| panic!("состояние #{i}: High отказала: {e}"));
        assert_eq!(ssa_stop, high_stop, "состояние #{i}: Stop");
        let ssa_eax = m_ssa.read(&EAX).expect("eax ssa");
        let high_eax = m_high.read(&EAX).expect("eax high");
        assert_eq!(ssa_eax, high_eax, "состояние #{i}: EAX SSA {ssa_eax:#x} High {high_eax:#x}");
        stops.push(ssa_stop);
    }
    // Журнал задачи 4: 8 состояний, Stop каждой — Left с адреса возврата со стека.
    eprintln!("add eax,1; ret: states={STATES} stops={stops:?}");
    assert_eq!(stops.len(), STATES);
    assert!(stops.iter().all(|s| matches!(s, Stop::Left(_))), "{stops:?}");
}

/// Ворота: оракул, неспособный упасть, — не оракул. Константа `+1` в дереве
/// High становится `+2` — EAX обязан разойтись с SSA хотя бы на одном состоянии.
#[test]
fn a_sabotaged_intadd_plus_two_diverges_from_ssa() {
    let (ssa, mut high) = add_eax_1();
    let victim = high
        .exprs
        .iter()
        .find_map(|e| match e {
            ExprKind::Op { code: OpCode::IntAdd, args, .. } => args
                .iter()
                .copied()
                .find(|&a| matches!(high.expr(a), ExprKind::Const { value: 1, .. })),
            _ => None,
        })
        .expect("в дереве add eax,1 есть IntAdd с константой 1");
    match &mut high.exprs[victim.index()] {
        ExprKind::Const { value, .. } => *value = 2,
        other => panic!("жертва — Const, а не {other:?}"),
    }

    let mut diverged = false;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, st);
        let ssa_ok = ssa_stop.expect("SSA на add eax,1 исполняется");
        let high_ok = high_stop.expect("испорченный High тоже исполняется");
        let ssa_eax = m_ssa.read(&EAX).expect("eax ssa");
        let high_eax = m_high.read(&EAX).expect("eax high");
        if ssa_ok != high_ok || ssa_eax != high_eax {
            diverged = true;
            eprintln!(
                "sabotage +2: состояние #{i} Stop SSA={ssa_ok:?} High={high_ok:?} EAX {ssa_eax:#x} vs {high_eax:#x}"
            );
            break;
        }
    }
    assert!(diverged, "IntAdd +2 вместо +1 обязан разойтись с SSA по EAX");
}

/// Счётчик цикла — временная SSA, аргумент φ регистра: live_out слота есть
/// использование, Assign пишет регистр. Иначе φ читает старое значение с
/// машины и цикл не кончается (apply_all, OutOfFuel).
#[test]
fn a_loop_counter_temp_that_feeds_a_phi_writes_the_register() {
    let ssa = build(64, |a| {
        a.xor(ebx, ebx)?;
        let mut loop_top = a.create_label();
        a.set_label(&mut loop_top)?;
        a.add(ebx, 1u32)?;
        a.cmp(ebx, 8u32)?;
        a.jl(loop_top)?;
        a.mov(eax, ebx)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    agree_on_eight(&ssa, &high);
}

/// После Call rcx в машине — синтетика; Param a0 — значение на входе, как
/// Entry в `run_ssa`. Перечитывать a0 с машины после clobber — lua auxgetstr
/// читает L->top по синтетическому rcx.
#[test]
fn a_param_is_not_refreshed_from_the_machine_after_a_call() {
    use vect_decomp::abi::RCX;
    use vect_decomp::{Confidence, Convention, Param, ParamLoc, ValueKind};
    const CALLEE: u64 = 0x1_4000_2000;
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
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
        ret: None,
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
    agree_on_eight(&ssa, &p.value);
}

fn agree_on_eight(ssa: &SsaFunc, high: &HighFunc) {
    let mut compared = 0;
    let names = ["rax", "rcx", "rdx", "rbx", "rsp"];
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(ssa, high, st);
        assert_eq!(ssa_stop, high_stop, "состояние #{i}: Stop SSA={ssa_stop:?} High={high_stop:?}");
        let (Ok(_), Ok(_)) = (&ssa_stop, &high_stop) else { continue };
        compared += 1;
        for (g, name) in names.iter().enumerate() {
            let vn = Varnode::reg(g as u64 * 8, 8);
            let ssa_v = m_ssa.read(&vn).expect(name);
            let high_v = m_high.read(&vn).expect(name);
            assert_eq!(ssa_v, high_v, "состояние #{i}: {name} SSA {ssa_v:#x} High {high_v:#x}");
        }
    }
    // Все состояния кончились ошибкой — регистры не сверены ни разу (RV-F1).
    assert!(compared > 0, "no state ran to the end: nothing compared");
}

const SUCC: u64 = ORIGIN + 0x10;
const EXIT: u64 = ORIGIN + 0x20;

/// Два блока: `JumpInd { Const(succ.start) }` в голове. `with_edge` — дуга
/// b0 → b1, как у SSA `BranchInd` после recover_cfg.
fn two_block_jump(with_edge: bool) -> HighFunc {
    let mut high = HighFunc::empty();
    let v0 = high.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let e_one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let dest = high.intern(ExprKind::Const { value: SUCC, size: 8 });
    let mut cfg = CfgBuilder::new(ORIGIN);
    let entry_id = cfg.add_block(ORIGIN, SUCC);
    let succ_id = cfg.add_block(SUCC, EXIT);
    high.entry = Some(entry_id);
    high.blocks.push(HighBlock {
        id: entry_id,
        start: ORIGIN,
        end: SUCC,
        succs: if with_edge { vec![succ_id] } else { Vec::new() },
        preds: Vec::new(),
        stmts: vec![Stmt::JumpInd { target: dest, addr: ORIGIN }],
    });
    high.blocks.push(HighBlock {
        id: succ_id,
        start: SUCC,
        end: EXIT,
        succs: Vec::new(),
        preds: if with_edge { vec![entry_id] } else { Vec::new() },
        stmts: vec![Stmt::Assign { dst: v0, src: e_one, addr: SUCC }],
    });
    high
}

/// Цель `JumpInd` = начало преемника и он в `succs` — вход в блок, не Left.
#[test]
fn a_jump_target_along_a_cfg_edge_enters_the_successor() {
    let high = two_block_jump(true);
    let mut m = Machine::new(64);
    let stop = eval_high(&mut m, &high, ORIGIN, EXIT).expect("runs");
    assert_eq!(stop, Stop::Exit, "преемник по дуге исполняется до exit");
    assert_eq!(m.read(&EAX).unwrap(), 1, "блок-преемник исполнился");
}

/// Та же цель, дуги нет — Left, преемник не исполняется.
#[test]
fn a_jump_target_that_is_not_a_successor_start_leaves() {
    let high = two_block_jump(false);
    let mut m = Machine::new(64);
    let stop = eval_high(&mut m, &high, ORIGIN, EXIT).expect("runs");
    assert_eq!(stop, Stop::Left(SUCC), "нет дуги — Left(цель)");
    assert_eq!(m.read(&EAX).unwrap(), 0, "преемник не исполняется");
}

/// RV-H (10): журнал вызовов. С входами вызываемой (`CalleeReads`) пишутся
/// значения именно её регистров на момент вызова; без них — значения всех
/// аргументов `Call` (осторожный путь).
#[test]
fn traced_calls_record_callee_live_ins_or_all_arguments() {
    const CALLEE: u64 = ORIGIN + 0x1000;
    let ssa = build(64, |a| {
        a.mov(ecx, 5u32)?;
        a.mov(edx, 7u32)?;
        a.call(CALLEE)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let st = &states()[0];
    let rcx_slot = Varnode::reg(8, 8);
    let run = |callee: &dyn Fn(u64) -> Option<vect_decomp::CalleeReads>| {
        let mut m = seed_machine(st, 64, None);
        let (stop, trace) = eval_high_traced(&mut m, &high, ssa.entry_addr, ssa.end, callee);
        assert!(stop.is_ok(), "{stop:?}");
        assert!(trace.work > 0);
        trace.calls
    };
    let reads = |t: u64| {
        (t == CALLEE).then(|| vect_decomp::CalleeReads { regs: vec![rcx_slot], stack: vec![] })
    };
    assert_eq!(run(&reads), vec![(CALLEE, vec![5])]);
    let all = run(&|_| None);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].0, CALLEE);
    let n_args = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { args, .. } => Some(args.len()),
            _ => None,
        })
        .unwrap_or(0);
    assert_eq!(all[0].1.len(), n_args, "all Call arguments recorded");
    assert!(n_args >= 2, "rcx and rdx are placed arguments: {n_args}");
}

/// An unresolved signature argument is not an operand of the machine CALL.
/// Ordinary execution and physical-input tracing must still match SSA;
/// requesting annotation values without a physical provider must fail honestly.
#[test]
fn unresolved_call_annotations_do_not_change_machine_execution() {
    const CALLEE: u64 = ORIGIN + 0x1000;
    let ssa = build(64, |a| {
        a.mov(ecx, 5u32)?;
        a.call(CALLEE)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let unknown = high.intern_var(
        "unresolved_argument".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::Scratch,
    );
    let unknown_expr = high.intern(ExprKind::Var(unknown));
    let call = high
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.stmts)
        .find(|s| matches!(s, Stmt::Call { .. }))
        .unwrap();
    let Stmt::Call { args, .. } = call else { unreachable!() };
    args.push(unknown_expr);
    let seed = &states()[0];
    let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, seed);
    assert_eq!(high_stop.unwrap(), ssa_stop.unwrap());
    for offset in (0..128).step_by(8) {
        let slot = Varnode::reg(offset, 8);
        assert_eq!(m_high.read(&slot).unwrap(), m_ssa.read(&slot).unwrap(), "slot {offset}");
    }
    assert_eq!(oracle2::observable_overlay(&m_high), oracle2::observable_overlay(&m_ssa));
    let reads = |t| {
        (t == CALLEE)
            .then(|| vect_decomp::CalleeReads { regs: vec![Varnode::reg(8, 8)], stack: vec![] })
    };
    let mut machine = seed_machine(seed, 64, None);
    let (stop, trace) = eval_high_traced(&mut machine, &high, ssa.entry_addr, ssa.end, &reads);
    assert!(stop.is_ok(), "{stop:?}");
    assert_eq!(trace.calls, vec![(CALLEE, vec![5])]);
    let mut machine = seed_machine(seed, 64, None);
    let (stop, trace) = eval_high_traced(&mut machine, &high, ssa.entry_addr, ssa.end, &|_| None);
    assert!(matches!(stop, Err(InterpError::UndefinedValue(id)) if id == unknown.index() as u32));
    assert!(trace.calls.is_empty());
}

#[test]
fn skipping_call_annotations_never_skips_an_indirect_target() {
    let ssa = build(64, |a| {
        a.call(ORIGIN + 0x1000)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let unknown = high.intern_var(
        "unresolved_target".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::Scratch,
    );
    let unknown_expr = high.intern(ExprKind::Var(unknown));
    let call = high
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.stmts)
        .find(|s| matches!(s, Stmt::Call { .. }))
        .unwrap();
    let Stmt::Call { target, .. } = call else { unreachable!() };
    *target = vect_decomp::high::CallTarget::Indirect(unknown_expr);
    let seed = &states()[0];
    let mut machine = seed_machine(seed, 64, None);
    let stop = eval_high(&mut machine, &high, ssa.entry_addr, ssa.end);
    assert!(matches!(stop, Err(InterpError::UndefinedValue(id)) if id == unknown.index() as u32));
    let mut machine = seed_machine(seed, 64, None);
    let (stop, trace) = eval_high_traced(&mut machine, &high, ssa.entry_addr, ssa.end, &|_| {
        Some(vect_decomp::CalleeReads::default())
    });
    assert!(matches!(stop, Err(InterpError::UndefinedValue(id)) if id == unknown.index() as u32));
    assert!(trace.calls.is_empty());
}

/// Цель с двумя параметрами, вызывающий задал только `rcx`; второй
/// параметр — `confidence` (`Confirmed`: цель читает `rdx`).
fn high_with_unset_second_param(
    confidence: vect_decomp::Confidence,
) -> (vect_ir::SsaFunc, vect_decomp::Partial<vect_decomp::HighFunc>) {
    use vect_decomp::{Confidence, Param, ParamLoc, ValueKind};
    const CALLEE: u64 = ORIGIN + 0x1000;
    let ssa = build(64, |a| {
        a.mov(ecx, 5u32)?;
        a.call(CALLEE)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let mut callee = Signature::bottom(&abi);
    for (index, &reg) in abi.int_args.iter().enumerate().take(2) {
        callee.params.push(Param {
            index,
            loc: ParamLoc::Reg(reg),
            size: 8,
            kind: ValueKind::Int,
            confidence: if index == 0 { Confidence::Hypothesis } else { confidence },
        });
    }
    let built = build_high(
        &ssa,
        &Frame::empty(),
        &abi,
        &Signature::bottom(&abi),
        &[(CALLEE, callee)],
        budget(),
    );
    (ssa, built)
}

/// Гипотеза за доказанной арностью (выведена по другим вызывающим), которой
/// этот вызывающий не задал, — не аргумент этого вызова: у вызова один
/// аргумент, ни переменной «без определения», ни присваивания `rdx`.
#[test]
fn an_unset_hypothesis_argument_past_the_proven_arity_is_not_passed() {
    let (ssa, built) = high_with_unset_second_param(vect_decomp::Confidence::Hypothesis);
    assert!(built.done, "{:?}", built.diagnostics);
    let high = built.value;
    let args = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { args, .. } => Some(args.len()),
            _ => None,
        })
        .unwrap();
    assert_eq!(args, 1);
    for seed in states().iter().take(STATES) {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, seed);
        assert_eq!(high_stop.unwrap(), ssa_stop.unwrap());
        assert_eq!(oracle2::observable_overlay(&m_high), oracle2::observable_overlay(&m_ssa));
    }
}

#[test]
fn inferred_missing_register_argument_never_creates_a_machine_assignment() {
    use vect_decomp::{Confidence, DiagnosticKind};
    // Доказанный параметр (цель читает `rdx`), который вызывающий не задал,
    // — настоящий пропуск: неполнота и `UndefinedRead`.
    let (ssa, built) = high_with_unset_second_param(Confidence::Confirmed);
    assert!(!built.done, "the missing argument must remain partial");
    assert!(built.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead));
    let high = built.value;
    let arg = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { args, .. } => Some(args[1]),
            _ => None,
        })
        .unwrap();
    let ExprKind::Var(unknown) = high.expr(arg) else {
        panic!("missing argument became a constant")
    };
    assert_eq!(high.vars[unknown.index()].origin, VarOrigin::Scratch);
    assert!(
        !high.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s,
        Stmt::Assign { src, .. } if *src == arg)),
        "annotation leaked into executable Assign"
    );
    for seed in states().iter().take(STATES) {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, seed);
        assert_eq!(high_stop.unwrap(), ssa_stop.unwrap());
        for offset in (0..128).step_by(8) {
            let slot = Varnode::reg(offset, 8);
            assert_eq!(m_high.read(&slot).unwrap(), m_ssa.read(&slot).unwrap(), "slot {offset}");
        }
        assert_eq!(oracle2::observable_overlay(&m_high), oracle2::observable_overlay(&m_ssa));
    }
    let mut machine = seed_machine(&states()[0], 64, None);
    let (stop, trace) = eval_high_traced(&mut machine, &high, ssa.entry_addr, ssa.end, &|_| None);
    assert!(matches!(stop, Err(InterpError::UndefinedValue(id)) if id == unknown.index() as u32));
    assert!(trace.calls.is_empty());
}

/// Вызывающий передаёт свой вход дальше, не трогая регистр: `call f` с
/// `rcx` как пришёл. Значения `rcx` на входе в SSA нет (его заводит только
/// чтение), а аргумент — параметр `a0` самого вызывающего, не
/// «аргумент без определения»; исполнение High совпадает с SSA.
#[test]
fn a_register_passed_on_untouched_is_the_callers_own_parameter() {
    use vect_decomp::{Confidence, Param, ParamLoc, ValueKind};
    const CALLEE: u64 = ORIGIN + 0x1000;
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let param = Param {
        index: 0,
        loc: ParamLoc::Reg(abi.int_args[0]),
        size: 8,
        kind: ValueKind::Int,
        confidence: Confidence::Confirmed,
    };
    let mut callee = Signature::bottom(&abi);
    callee.params.push(param.clone());
    let mut own = Signature::bottom(&abi);
    own.params.push(param);
    let fr = vect_decomp::analyze_frame(&ssa, &abi, budget()).value;
    let built = build_high(&ssa, &fr, &abi, &own, &[(CALLEE, callee)], budget());
    assert!(built.done, "{:?}", built.diagnostics);
    let high = built.value;
    let arg = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { args, .. } => args.first().copied(),
            _ => None,
        })
        .expect("one argument");
    let ExprKind::Var(v) = high.expr(arg) else { panic!("argument is not a variable") };
    assert_eq!(high.vars[v.index()].origin, VarOrigin::Param { index: 0 });
    assert!(high.entry_values.iter().any(|&(id, _)| id == *v));
    for seed in states().iter().take(STATES) {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, seed);
        assert_eq!(high_stop.unwrap(), ssa_stop.unwrap());
        assert_eq!(oracle2::observable_overlay(&m_high), oracle2::observable_overlay(&m_ssa));
    }
}

/// Пятый аргумент Win64 в `[rsp+20h]`, между его записью и вызовом — запись
/// по чужому указателю (`mov [r8], eax`). Пока адрес кадра не утекал, она
/// слота не касается, и аргумент — записанное значение; утёк (`lea r9,
/// [rsp+20h]`) — аргумент не доказан.
fn fifth_argument(leak: bool) -> vect_decomp::Partial<vect_decomp::HighFunc> {
    use vect_decomp::{Confidence, Param, ParamLoc, ValueKind};
    const CALLEE: u64 = ORIGIN + 0x1000;
    let ssa = build(64, |a| {
        a.sub(rsp, 56)?;
        a.mov(ecx, 1u32)?;
        a.mov(edx, 2u32)?;
        a.mov(r8d, 3u32)?;
        a.mov(r9d, 4u32)?;
        a.mov(qword_ptr(rsp + 0x20), rcx)?;
        if leak {
            a.lea(r9, qword_ptr(rsp + 0x20))?;
        }
        a.mov(dword_ptr(r8), eax)?;
        a.call(CALLEE)?;
        a.add(rsp, 56)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let mut callee = Signature::bottom(&abi);
    for index in 0..5 {
        let loc = match abi.int_args.get(index) {
            Some(&r) => ParamLoc::Reg(r),
            None => ParamLoc::Stack { offset: 40 },
        };
        callee.params.push(Param {
            index,
            loc,
            size: 8,
            kind: ValueKind::Int,
            confidence: Confidence::Confirmed,
        });
    }
    let fr = vect_decomp::analyze_frame(&ssa, &abi, budget()).value;
    build_high(&ssa, &fr, &abi, &Signature::bottom(&abi), &[(CALLEE, callee)], budget())
}

#[test]
fn a_store_through_a_foreign_pointer_does_not_hide_a_stack_argument() {
    let built = fifth_argument(false);
    assert!(built.done, "{:?}", built.diagnostics);
    let leaked = fifth_argument(true);
    assert!(!leaked.done, "a leaked frame address must keep the argument unproven");
    assert!(
        leaked.diagnostics.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::UndefinedRead)
    );
}
