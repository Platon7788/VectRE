//! A return is `Confirmed` only where every fact it rests on is proven
//! (`Signature::ret_proof`, `ret_proof_violations`): a callee's or tail
//! target's fact only where that return is `Confirmed` itself; a
//! `Hypothesis`, the fixpoint's bottom, a register restored from its save
//! slot or a value nobody visibly consumes proves nothing (review 3c504270).
//! The regressions of its three findings, and a sweep over their shapes
//! with what each one may prove.
mod common;
use common::{ORIGIN, ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::signature::{ProofRole, ret_proof_violations};
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, HighHalf, ImportRegs, Return, ReturnHints, Signature,
    ValueKind, analyze_frame, caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = ORIGIN + 0x1000;
const G32: u64 = ORIGIN32 + 0x1000;

type Shape = Option<(ValueKind, u16, Confidence)>;

fn shape(r: Option<Return>) -> Shape {
    r.map(|r| (r.kind, r.size, r.confidence))
}

fn first_call(ssa: &SsaFunc, code: OpCode) -> u64 {
    ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == code).expect("exit").addr
}

fn site(ssa: &SsaFunc, bits: u32) -> CallerSite {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    caller_site(ssa, &frame, &abi, first_call(ssa, OpCode::Call)).expect("site")
}

fn infer(
    bits: u32,
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    hints: &ReturnHints,
) -> Signature {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    infer_signature_with(ssa, &frame, &abi, callees, callers, hints, budget()).value
}

fn read() -> ReturnHints {
    ReturnHints { demand: Demand::Read, ..Default::default() }
}

/// A found callee returning `Int:size` of `confidence`.
fn int_callee(bits: u32, size: u16, confidence: Confidence) -> Signature {
    let mut g = Signature::bottom(&Abi::for_bits(bits));
    g.confidence = confidence;
    g.ret = Some(Return { kind: ValueKind::Int, size, confidence });
    g
}

/// `/LTCG` `push edx; call f; add esp, 4; mov ecx, [edx+5]; ..`: a caller
/// keeping a pointer in `edx` across the call.
fn keeper() -> CallerSite {
    let s = site(
        &build(32, |a| {
            a.push(edx)?;
            a.call(G32)?;
            a.add(esp, 4)?;
            a.mov(ecx, dword_ptr(edx + 5))?;
            a.add(eax, ecx)?;
            a.mov(dword_ptr(ebx), eax)?;
            a.xor(eax, eax)?;
            a.ret()
        }),
        32,
    );
    assert_eq!(s.ret_hi, HighHalf::Read, "{s:?}");
    s
}

/// `g`: `push esi; mov esi, ecx; call h; add eax, [esi+4]; pop esi; ret` —
/// `edx` at its `Return` is what the found `int` `h` left there.
fn call_leaf() -> SsaFunc {
    build(32, |a| {
        a.push(esi)?;
        a.mov(esi, ecx)?;
        a.call(G32)?;
        a.add(eax, dword_ptr(esi + 4))?;
        a.pop(esi)?;
        a.ret()
    })
}

/// `f: mov ecx, [ecx+8]; jmp g` (`return g(o->p);`).
fn tail_into() -> SsaFunc {
    build(32, |a| {
        a.mov(ecx, dword_ptr(ecx + 8))?;
        a.jmp(G32)
    })
}

/// `f: push esi; mov esi, ecx; call g; pop esi; ret`.
fn call_into() -> SsaFunc {
    build(32, |a| {
        a.push(esi)?;
        a.mov(esi, ecx)?;
        a.call(G32)?;
        a.pop(esi)?;
        a.ret()
    })
}

/// The tail or the call of `f` into `g`.
fn into(f: &SsaFunc) -> u64 {
    let tail = f.blocks.iter().flat_map(|b| &b.ops).any(|o| o.code == OpCode::Branch);
    first_call(f, if tail { OpCode::Branch } else { OpCode::Call })
}

#[test]
fn x86_a_hypothesis_edx_eax_proves_no_high_half_one_level_up() {
    // review 3c504270 #1: `g` (a call leaf of a found `int` `h`) is `Int:8
    // Hypothesis` by its `/LTCG` readers; `f` = `jmp g` or `call g; ret`
    // with the same readers counted `g`'s guessed eight bytes as a high
    // half no caller keeps: `Int:8 Confirmed`.
    let reads = [keeper()];
    let h = int_callee(32, 4, Confidence::Confirmed);
    let g = call_leaf();
    let g_sig = infer(32, &g, &[(first_call(&g, OpCode::Call), &h)], &reads, &read());
    assert_eq!(shape(g_sig.ret), Some((ValueKind::Int, 8, Confidence::Hypothesis)), "g");
    for f in [tail_into(), call_into()] {
        let at = into(&f);
        let s = infer(32, &f, &[(at, &g_sig)], &reads, &read());
        assert_ne!(s.ret.map(|r| r.confidence), Some(Confidence::Confirmed), "{s:?}");
        // A confirmed `edx:eax` there: its `edx` is the high half.
        let wide = int_callee(32, 8, Confidence::Confirmed);
        let s = infer(32, &f, &[(at, &wide)], &reads, &read());
        assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
        assert!(
            s.ret_proof.iter().any(|p| p.role == ProofRole::EdxNotOwn && p.proven && p.at == at),
            "{s:?}"
        );
        assert!(ret_proof_violations(&s, 32).is_empty(), "{s:?}");
    }
}

#[test]
fn x86_the_fixpoint_s_bottom_may_keep_edx() {
    // review 3c504270 #1, the cycle: a member of the own component still at
    // the fixpoint's bottom, by a call or a tail, counted as computing
    // `edx` (`call_may_keep` false), and the readers of a caller's own
    // `edx` confirmed eight bytes against nothing; from then on each
    // member's eight bytes held the other's.
    let reads = [keeper()];
    for f in [tail_into(), call_into()] {
        let at = into(&f);
        let hints = ReturnHints { recursive: vec![at], ..read() };
        let bottom = Signature::bottom(&Abi::for_bits(32));
        let s = infer(32, &f, &[(at, &bottom)], &reads, &hints);
        assert_ne!(s.ret.map(|r| r.confidence), Some(Confidence::Confirmed), "bottom: {s:?}");
        // The other member's `Int:8 Hypothesis` the next round: still none.
        let other = int_callee(32, 8, Confidence::Hypothesis);
        let s = infer(32, &f, &[(at, &other)], &reads, &hints);
        assert_ne!(s.ret.map(|r| r.confidence), Some(Confidence::Confirmed), "member: {s:?}");
    }
}

/// `int f(S *s)`, `edx` saved and restored: `push edx; mov edx, [esp+8];
/// mov eax, [edx]; pop edx; ret` — or by an `ebp` frame.
fn restores_edx(ebp_frame: bool) -> SsaFunc {
    build(32, |a| {
        if ebp_frame {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.push(edx)?;
            a.mov(edx, dword_ptr(ebp + 8))?;
        } else {
            a.push(edx)?;
            a.mov(edx, dword_ptr(esp + 8))?;
        }
        a.mov(eax, dword_ptr(edx))?;
        a.pop(edx)?;
        if ebp_frame {
            a.pop(ebp)?;
        }
        a.ret()
    })
}

#[test]
fn x86_an_edx_restored_from_its_save_slot_is_the_caller_s_own() {
    // review 3c504270 #3: a Watcom-style callee preserving `edx`; a caller
    // keeping `edx` across it reads its own value: `Int:8 Confirmed` for an
    // `int` whose `edx` is provably preserved.
    let reads = [keeper()];
    for ebp_frame in [false, true] {
        let s = infer(32, &restores_edx(ebp_frame), &[], &reads, &read());
        assert_eq!(
            shape(s.ret),
            Some((ValueKind::Int, 4, Confidence::Hypothesis)),
            "ebp {ebp_frame}: {s:?}"
        );
    }
    // `edx` loaded from the argument: the keeper pushed its own `edx` as
    // that argument, so it may read its own value back (review 01646f1a
    // #1, was `Int:8 Confirmed`).
    let from_arg = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(edx))?;
        a.ret()
    });
    let s = infer(32, &from_arg, &[], &reads, &read());
    assert_ne!(s.ret.map(|r| r.confidence), Some(Confidence::Confirmed), "{s:?}");
    // `edx` loaded from memory the argument points to: the keeper may have
    // stored its own `edx` there (review c9a9b390 #1: only a value the
    // function positively computes is its own).
    let through_arg = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(eax + 4))?;
        a.mov(eax, dword_ptr(eax))?;
        a.ret()
    });
    let s = infer(32, &through_arg, &[], &reads, &read());
    assert_ne!(s.ret.map(|r| r.confidence), Some(Confidence::Confirmed), "{s:?}");
    // `edx` computed from a constant, and left: no caller keeps it across
    // the call, and its reader reads the high half.
    let clobbers = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, 0x10)?;
        a.mov(eax, dword_ptr(eax))?;
        a.ret()
    });
    let s = infer(32, &clobbers, &[], &reads, &read());
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
    assert!(ret_proof_violations(&s, 32).is_empty(), "{s:?}");
}

/// x64 `sub rsp, 28h; call g; <body>; add rsp, 28h; ret` — `body` leaves
/// the result.
fn x64_caller(body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> CallerSite {
    site(
        &build(64, |a| {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
            body(a)?;
            a.add(rsp, 0x28)?;
            a.ret()
        }),
        64,
    )
}

/// `lu_mem traversetable(..)`: `lea eax, [rcx+rdx*2+1]; ret`.
fn lea32() -> SsaFunc {
    build(64, |a| {
        a.lea(eax, dword_ptr(rcx + rdx * 2 + 1))?;
        a.ret()
    })
}

#[test]
fn x64_a_value_nobody_visibly_consumes_proves_no_width() {
    // review 3c504270 #2: `mov rcx, rax; call h` (an SSA call takes no
    // register input) counted as a reader of the low dword: `Int:4
    // Confirmed` for an `lu_mem`; `call f; add rax, 8; ret` (the caller's
    // own 64-bit result) likewise.
    let callee = lea32();
    let passer = x64_caller(|a| {
        a.mov(rcx, rax)?;
        a.call(G + 0x100)?;
        a.xor(eax, eax)
    });
    assert!(!passer.ret_full && !passer.ret_dword, "{passer:?}");
    let s = infer(64, &callee, &[], std::slice::from_ref(&passer), &read());
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 4, Confidence::Hypothesis)), "{s:?}");
    let returns = x64_caller(|a| a.add(rax, 8));
    assert!(returns.ret_full, "{returns:?}");
    let s = infer(64, &callee, &[], std::slice::from_ref(&returns), &read());
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
    assert!(ret_proof_violations(&s, 64).is_empty(), "{s:?}");
    // `lea rax, [rax+8]; ret` and `imul rax, rax, 3; ret` too.
    for body in
        [x64_caller(|a| a.lea(rax, qword_ptr(rax + 8))), x64_caller(|a| a.imul_3(rax, rax, 3))]
    {
        assert!(body.ret_full, "{body:?}");
    }
    // `add eax, 8; ret`: the caller's own `int`, the low dword.
    let returns32 = x64_caller(|a| a.add(eax, 8));
    assert!(!returns32.ret_full && returns32.ret_dword, "{returns32:?}");
    let s = infer(64, &callee, &[], std::slice::from_ref(&returns32), &read());
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)), "{s:?}");
    assert!(ret_proof_violations(&s, 64).is_empty(), "{s:?}");
    // A copy into a callee-saved register handed to the next call, and a
    // dead copy: nothing seen either.
    for unseen in [
        x64_caller(|a| {
            a.mov(rbx, rax)?;
            a.mov(rcx, rbx)?;
            a.call(G + 0x100)?;
            a.xor(eax, eax)
        }),
        x64_caller(|a| {
            a.mov(r9, rax)?;
            a.xor(eax, eax)
        }),
    ] {
        assert!(!unseen.ret_full && !unseen.ret_dword, "{unseen:?}");
    }
}

/// One shape of the sweep: what is inferred from what, and whether its
/// facts leave the result open (`open`: no proof of a width exists).
struct Case {
    name: &'static str,
    bits: u32,
    ssa: SsaFunc,
    callees: Vec<(u64, Signature)>,
    callers: Vec<CallerSite>,
    hints: ReturnHints,
    open: bool,
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    let reads = vec![keeper()];
    let h = int_callee(32, 4, Confidence::Confirmed);
    let g = call_leaf();
    let g_at = first_call(&g, OpCode::Call);
    out.push(Case {
        name: "call leaf of an int",
        bits: 32,
        callees: vec![(g_at, h.clone())],
        ssa: g,
        callers: reads.clone(),
        hints: read(),
        open: true,
    });
    for (form, f) in [("tail", tail_into()), ("call", call_into())] {
        let at = into(&f);
        for (what, sig, open) in [
            ("Int:8 Hypothesis", int_callee(32, 8, Confidence::Hypothesis), true),
            ("Int:8 Confirmed", int_callee(32, 8, Confidence::Confirmed), false),
            ("Int:4 Confirmed", int_callee(32, 4, Confidence::Confirmed), true),
        ] {
            out.push(Case {
                name: Box::leak(format!("{form} into {what}").into_boxed_str()),
                bits: 32,
                ssa: f.clone(),
                callees: vec![(at, sig)],
                callers: reads.clone(),
                hints: read(),
                open,
            });
        }
        out.push(Case {
            name: Box::leak(format!("{form} into the bottom").into_boxed_str()),
            bits: 32,
            ssa: f.clone(),
            callees: vec![(at, Signature::bottom(&Abi::for_bits(32)))],
            callers: reads.clone(),
            hints: ReturnHints { recursive: vec![at], ..read() },
            open: true,
        });
    }
    // A callee's `Hypothesis` width counted as a sure one (the old "a
    // `Hypothesis` lacking only a reader keeps its sure width"): `return
    // g(o);` read as an `int` by `mov [ebx], eax`.
    let eax_reader = site(
        &build(32, |a| {
            a.call(G32)?;
            a.mov(dword_ptr(ebx), eax)?;
            a.xor(eax, eax)?;
            a.ret()
        }),
        32,
    );
    for (what, conf, open) in [
        ("Int:4 Hypothesis", Confidence::Hypothesis, true),
        ("Int:4", Confidence::Confirmed, false),
    ] {
        let f = call_into();
        let at = into(&f);
        out.push(Case {
            name: Box::leak(format!("eax read of {what}").into_boxed_str()),
            bits: 32,
            ssa: f,
            callees: vec![(at, int_callee(32, 4, conf))],
            callers: vec![eax_reader.clone()],
            hints: read(),
            open,
        });
    }
    for ebp_frame in [false, true] {
        out.push(Case {
            name: if ebp_frame { "edx restored, ebp frame" } else { "edx restored" },
            bits: 32,
            ssa: restores_edx(ebp_frame),
            callees: Vec::new(),
            callers: reads.clone(),
            hints: read(),
            open: true,
        });
    }
    let unseen = x64_caller(|a| {
        a.mov(rcx, rax)?;
        a.call(G + 0x100)?;
        a.xor(eax, eax)
    });
    let low = x64_caller(|a| {
        a.mov(dword_ptr(rbx), eax)?;
        a.xor(eax, eax)
    });
    for (what, callers, open) in [
        ("x64 copy into an argument", vec![unseen.clone()], true),
        ("x64 copy beside a dword reader", vec![unseen, low.clone()], true),
        ("x64 dword reader", vec![low], false),
        ("x64 returned + 8", vec![x64_caller(|a| a.add(rax, 8))], false),
    ] {
        out.push(Case {
            name: what,
            bits: 64,
            ssa: lea32(),
            callees: Vec::new(),
            callers,
            hints: read(),
            open,
        });
    }
    out
}

#[test]
fn a_confirmed_return_rests_on_proven_facts_alone() {
    // The sweep: every result's proof record holds the rule
    // (`ret_proof_violations`), and a shape whose facts prove no width
    // (`open`) is never `Confirmed`. Reverting any of the three fixes
    // fails here: a `Hypothesis` or bottom counted as a high half, a
    // restore counted as an own write, a copy nobody consumes counted as a
    // reader of the low dword.
    for c in cases() {
        let callees: Vec<(u64, &Signature)> = c.callees.iter().map(|(a, s)| (*a, s)).collect();
        let s = infer(c.bits, &c.ssa, &callees, &c.callers, &c.hints);
        let bad = ret_proof_violations(&s, c.bits as u8);
        assert!(bad.is_empty(), "{}: {bad:?}: {s:?}", c.name);
        let confirmed = s.ret.is_some_and(|r| r.confidence == Confidence::Confirmed);
        assert!(!(c.open && confirmed), "{}: confirmed without proof: {s:?}", c.name);
        assert!(!c.open || s.ret_proof.is_empty(), "{}: {s:?}", c.name);
        if !c.open {
            assert!(confirmed, "{}: proven, yet {s:?}", c.name);
        }
    }
}

/// Review 0631c4c0 #4, 850a2460 #3: an import's `edx` is its own only
/// when the import is handed nothing that may be the caller's — `edx` at
/// the call among its inputs: one not touching it (`GetLastError`) hands
/// it back; any other call without a signature — an indirect one, whatever
/// its target — may hand back the caller's.
#[test]
fn x86_an_import_s_edx_is_own_only_when_it_is_handed_nothing_of_the_caller_s() {
    let reads = [keeper()];
    // `call [500000h]; ret` — the caller's `ecx` and `edx` reach the
    // import —, the same handing the caller's argument on, and the same
    // with both registers cleared.
    let bare = build(32, |a| {
        a.call(dword_ptr(0x50_0000u32))?;
        a.ret()
    });
    let cleared = build(32, |a| {
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(0x50_0000u32))?;
        a.ret()
    });
    let handed = build(32, |a| {
        a.push(dword_ptr(esp + 4))?;
        a.call(dword_ptr(0x50_0000u32))?;
        a.add(esp, 4)?;
        a.ret()
    });
    let import = |f: &SsaFunc| ReturnHints {
        imports: vec![(first_call(f, OpCode::CallInd), ImportRegs::ANY)],
        ..read()
    };
    let s = infer(32, &cleared, &[], &reads, &import(&cleared));
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
    assert!(ret_proof_violations(&s, 32).is_empty(), "{s:?}");
    let sure = |s: &Signature| s.ret.is_some_and(|r| r.confidence == Confidence::Confirmed);
    let s = infer(32, &bare, &[], &reads, &import(&bare));
    assert!(!sure(&s), "the caller's edx reaches the import: {s:?}");
    // A `__cdecl` import taking no register is still handed `edx`.
    let cdecl = ReturnHints {
        imports: vec![(first_call(&bare, OpCode::CallInd), ImportRegs { ecx: false, edx: true })],
        ..read()
    };
    assert!(!sure(&infer(32, &bare, &[], &reads, &cdecl)), "a cdecl import keeps edx");
    let s = infer(32, &handed, &[], &reads, &import(&handed));
    assert!(!sure(&s), "an import handed the caller's argument: {s:?}");
    // Declared `__int64` (`_time64(t)`): `edx` is the result's high half by
    // the declaration, whatever the import is handed.
    let wide = Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed };
    let at = first_call(&handed, OpCode::CallInd);
    let declared = ReturnHints { declared: vec![(at, wide)], ..import(&handed) };
    let s = infer(32, &handed, &[], &reads, &declared);
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
    for f in [&bare, &handed] {
        let s = infer(32, f, &[], &reads, &read());
        assert!(!sure(&s), "an indirect call: {s:?}");
    }
}
