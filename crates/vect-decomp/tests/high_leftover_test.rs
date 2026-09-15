//! leftover High: xmm/SP-temp (задача 2) и счётчик цикла (задача 3).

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
const ECX: Varnode = Varnode { space: Space::Register, offset: RCX.offset, size: 4 };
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

/// `xor ecx,ecx; L: inc ecx; cmp ecx, n; jl L; ret` — φ-счётчик пишет ECX
/// каждый оборот. Иначе High крутит FUEL и `OutOfFuel`, SSA `Left`.
#[test]
fn xor_ecx_inc_loop_matches_ssa_ecx_and_both_leave() {
    const N: u32 = 8;
    let ssa = build(64, |a| {
        a.xor(ecx, ecx)?;
        let mut l = a.create_label();
        a.set_label(&mut l)?;
        a.inc(ecx)?;
        a.cmp(ecx, N)?;
        a.jl(l)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    assert!(ecx_liveout_assign(&high), "свёрнутый inc в ecx оставляет Assign LiveOut на latch");
    agree_ecx_and_leave(&ssa, &high);
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (_, _, ms, _) = run_pair(&ssa, &high, st);
        assert_eq!(ms.read(&ECX).expect("ecx"), u64::from(N), "#{i} ecx после {N} оборотов");
    }
}

/// Как `swapexps` Od: `rep stosb` — CBranch проверки rcx не последний в блоке.
/// Latch `rcx -= 1` стоит после него; без fall-through High — OutOfFuel.
#[test]
fn rep_stosb_writes_rcx_latch_and_both_leave() {
    let ssa = build(64, |a| {
        a.and(rcx, 15i32)?;
        a.lea(rdi, ptr(rsp - 0x40))?;
        a.xor(eax, eax)?;
        a.rep().stosb()?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    assert!(ecx_liveout_assign(&high), "dec rcx на latch оставляет Assign LiveOut");
    assert!(cbranch_then_latch(&high), "CBranch витка не последний: latch после него");
    agree_ecx_and_leave(&ssa, &high);
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (s, h, ms, mh) = run_pair(&ssa, &high, st);
        assert!(s.is_ok() && h.is_ok(), "#{i} SSA={s:?} High={h:?}");
        assert_eq!(ms.read(&RCX).expect("rcx ssa"), 0, "#{i} SSA rcx после rep");
        assert_eq!(mh.read(&RCX).expect("rcx high"), 0, "#{i} High rcx после rep");
    }
}

fn ecx_liveout_assign(high: &HighFunc) -> bool {
    high.blocks.iter().flat_map(|b| &b.stmts).any(|s| match s {
        Stmt::Assign { dst, .. } => {
            matches!(high.vars[dst.index()].origin, VarOrigin::LiveOut { slot } if slot == RCX.offset)
        }
        _ => false,
    })
}

fn cbranch_then_latch(high: &HighFunc) -> bool {
    high.blocks.iter().any(|b| {
        let Some(i) = b.stmts.iter().position(|s| matches!(s, Stmt::Branch { cond: Some(_), .. }))
        else {
            return false;
        };
        i + 1 < b.stmts.len()
            && b.stmts[i + 1..].iter().any(|s| match s {
                Stmt::Assign { dst, .. } => {
                    matches!(high.vars[dst.index()].origin, VarOrigin::LiveOut { slot } if slot == RCX.offset)
                }
                _ => false,
            })
    })
}

fn agree_ecx_and_leave(ssa: &SsaFunc, high: &HighFunc) {
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (s, h, ms, mh) = run_pair(ssa, high, st);
        assert!(!matches!(h, Err(InterpError::OutOfFuel { .. })), "#{i} High OutOfFuel, SSA {s:?}");
        assert!(s.is_ok() && h.is_ok(), "#{i} SSA={s:?} High={h:?}");
        assert!(
            matches!((&s, &h), (Ok(Stop::Left(_)), Ok(Stop::Left(_)))),
            "#{i} оба Left, SSA={s:?} High={h:?}"
        );
        let ssa_v = ms.read(&ECX).expect("ecx ssa");
        let high_v = mh.read(&ECX).expect("ecx high");
        assert_eq!(ssa_v, high_v, "#{i} ecx SSA {ssa_v:#x} High {high_v:#x}");
        let ssa_r = ms.read(&RCX).expect("rcx ssa");
        let high_r = mh.read(&RCX).expect("rcx high");
        assert_eq!(ssa_r, high_r, "#{i} rcx SSA {ssa_r:#x} High {high_r:#x}");
    }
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
