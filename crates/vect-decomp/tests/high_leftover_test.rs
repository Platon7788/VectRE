//! leftover High задача 2: xmm LiveOut и SP-temp write-through.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::abi::{RCX, xmm};
use vect_decomp::high::{HighFunc, Stmt, VarOrigin, build_high};
use vect_decomp::{
    Abi, Confidence, Convention, Frame, Param, ParamLoc, Signature, ValueKind, eval_high,
};
use vect_ir::{Space, SsaFunc, Varnode};
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

const STATES: usize = 8;
const RAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 8 };
const XMM0: Varnode = xmm(0);

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    from_ssa_sig(ssa, &Signature::bottom(&Abi::for_bits(64)))
}

fn from_ssa_sig(ssa: &SsaFunc, sig: &Signature) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, sig, &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn win64_l_and_double() -> Signature {
    Signature {
        convention: Convention::Win64,
        convention_confidence: Confidence::Confirmed,
        params: vec![
            Param {
                index: 0,
                loc: ParamLoc::Reg(RCX),
                kind: ValueKind::Int,
                size: 8,
                confidence: Confidence::Confirmed,
            },
            Param {
                index: 1,
                loc: ParamLoc::Reg(xmm(1)),
                kind: ValueKind::Float,
                size: 8,
                confidence: Confidence::Confirmed,
            },
        ],
        ret: None,
        purge: 0,
        preserved: vec![],
        noreturn: false,
        confidence: Confidence::Confirmed,
    }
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

fn xmm_liveout_assign(high: &HighFunc) -> bool {
    high.blocks.iter().flat_map(|b| &b.stmts).any(|s| match s {
        Stmt::Assign { dst, .. } => {
            matches!(high.vars[dst.index()].origin, VarOrigin::LiveOut { slot } if slot == XMM0.offset)
        }
        _ => false,
    })
}

fn rax_liveout_assign(high: &HighFunc) -> bool {
    high.blocks.iter().flat_map(|b| &b.stmts).any(|s| match s {
        Stmt::Assign { dst, .. } => {
            matches!(high.vars[dst.index()].origin, VarOrigin::LiveOut { slot: 0 })
        }
        _ => false,
    })
}

fn agree_xmm0(ssa: &SsaFunc, high: &HighFunc) {
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (s, h, ms, mh) = run_pair(ssa, high, st);
        assert!(s.is_ok() && h.is_ok(), "#{i} SSA={s:?} High={h:?}");
        let ssa_v = ms.read_wide(&XMM0).expect("xmm0 ssa");
        let high_v = mh.read_wide(&XMM0).expect("xmm0 high");
        assert_eq!(ssa_v, high_v, "#{i} xmm0 SSA {ssa_v:#x} High {high_v:#x}");
    }
}

fn agree_rax(ssa: &SsaFunc, high: &HighFunc) {
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (s, h, ms, mh) = run_pair(ssa, high, st);
        assert!(s.is_ok() && h.is_ok(), "#{i} SSA={s:?} High={h:?}");
        let ssa_v = ms.read(&RAX).expect("rax ssa");
        let high_v = mh.read(&RAX).expect("rax high");
        assert_eq!(ssa_v, high_v, "#{i} rax SSA {ssa_v:#x} High {high_v:#x}");
    }
}

/// `movaps xmm0, xmm1; ret` — свёрнутый Copy в xmm слот пишет 16 байт.
#[test]
fn movaps_xmm0_xmm1_ret_matches_ssa_xmm0_on_eight_states() {
    let ssa = build(64, |a| {
        a.movaps(xmm0, xmm1)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    assert!(xmm_liveout_assign(&high), "свёрнутый Copy в xmm0 оставляет Assign");
    agree_xmm0(&ssa, &high);
}

/// `movsd xmm0, xmm1; ret` — дорожка 8 байт, слот xmm0 всё равно LiveOut.
#[test]
fn movsd_xmm0_xmm1_ret_matches_ssa_xmm0_on_eight_states() {
    let ssa = build(64, |a| {
        a.movsd_2(xmm0, xmm1)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    assert!(xmm_liveout_assign(&high), "свёрнутый Copy/Piece в xmm0 оставляет Assign");
    agree_xmm0(&ssa, &high);
}

/// Как `lua_pushnumber` Od: spill `xmm1` на стек и `movsd xmm0, [rsp+…]`.
/// Param a1 — xmm1, не rdx: иначе High xmm0 = seed(rdx), SSA = seed(xmm1).
#[test]
fn xmm1_param_spill_reload_matches_ssa_xmm0_on_eight_states() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28i32)?;
        a.movsd_2(qword_ptr(rsp + 0x10), xmm1)?;
        a.movsd_2(xmm0, qword_ptr(rsp + 0x10))?;
        a.add(rsp, 0x28i32)?;
        a.ret()
    });
    let high = from_ssa_sig(&ssa, &win64_l_and_double());
    assert!(xmm_liveout_assign(&high), "IntZExt в xmm0 оставляет Assign LiveOut");
    agree_xmm0(&ssa, &high);
}

/// `lea rax, [rsp+8]; ret` — SP-temp в регистр-результат, слот LiveOut.
#[test]
fn lea_rax_rsp8_ret_matches_ssa_rax_on_eight_states() {
    let ssa = build(64, |a| {
        a.lea(rax, ptr(rsp + 8))?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    assert!(rax_liveout_assign(&high), "lea в rax оставляет Assign LiveOut");
    agree_rax(&ssa, &high);
}

/// SP-temp свёрнут в дерево адреса: запись rax не теряется.
#[test]
fn lea_rax_rsp8_store_keeps_rax_write_when_live_out() {
    let ssa = build(64, |a| {
        a.lea(rax, ptr(rsp + 8))?;
        a.mov(qword_ptr(rax), rcx)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    assert!(rax_liveout_assign(&high), "свёрнутый lea в дерево адреса оставляет запись rax");
    agree_rax(&ssa, &high);
}
