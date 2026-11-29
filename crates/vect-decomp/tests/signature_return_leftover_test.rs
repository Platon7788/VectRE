//! What a tail or a call leaves behind is no evidence of the result: a tail
//! into a found function whose signature is not known gives a guessed full
//! register, as a call into it does (not the leftover `rax` at the jump);
//! an x86 tail into a wide callee whose width is a guess forwards its word
//! as the call does; a wide callee's `edx` is a high half only at an exit
//! whose `eax` is that call's result; and an import's declaration reaches
//! the `xmm0` leaves and the call leaves of a function without a `Return`.
//! x86 and x64.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::signature::exit_call_leaves;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, Return, ReturnHints, Signature, ValueKind, analyze_frame,
    caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

/// Code before the jump or call of [`forwarder`].
type Pre = fn(&mut CodeAssembler) -> Result<(), IcedError>;

const G: u64 = common::ORIGIN + 0x1000;
const G32: u64 = ORIGIN32 + 0x1000;

fn calls(ssa: &SsaFunc) -> Vec<u64> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .collect()
}

fn site(ssa: &SsaFunc, bits: u32) -> CallerSite {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    caller_site(ssa, &frame, &abi, calls(ssa)[0]).expect("site")
}

fn shape(r: Option<Return>) -> Option<(ValueKind, u16, Confidence)> {
    r.map(|r| (r.kind, r.size, r.confidence))
}

fn sig_with(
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

/// The callers given every call of the function, the result needed.
fn complete() -> ReturnHints {
    ReturnHints { demand: Demand::Read, callers_complete: true, ..Default::default() }
}

/// A caller of `G`/`G32` reading `eax` by `op`: `if (g() <op>) *p = 1;
/// return 0;` — x86 zeroing `edx` too (left as it came, it is handed on).
fn reader(bits: u32, op: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    build(bits, |a| {
        let mut skip = a.create_label();
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
        } else {
            a.call(G32)?;
        }
        op(a)?;
        a.je(skip)?;
        if bits == 64 {
            a.mov(dword_ptr(rbx), 1)?;
        } else {
            a.mov(dword_ptr(ebx), 1)?;
        }
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        if bits == 64 {
            a.add(rsp, 0x28)?;
        } else {
            a.xor(edx, edx)?;
        }
        a.ret()
    })
}

/// `return g(s);` with `g` at `G`/`G32`, by a call or by a tail alone after
/// `pre` (no whole-body jump); the address of the call or jump with it.
fn forwarder(
    bits: u32,
    tail: bool,
    pre: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> (SsaFunc, u64) {
    let ssa = build(bits, |a| {
        pre(a)?;
        match (bits, tail) {
            (64, false) => {
                a.sub(rsp, 0x28)?;
                a.call(G)?;
                a.add(rsp, 0x28)?;
                a.ret()
            }
            (64, true) => a.jmp(G),
            (_, false) => {
                a.call(G32)?;
                a.ret()
            }
            (_, true) => a.jmp(G32),
        }
    });
    let at = if tail {
        let frame = analyze_frame(&ssa, &Abi::for_bits(bits), budget()).value;
        vect_decomp::tail_targets(&ssa, &frame)[0].0
    } else {
        calls(&ssa)[0]
    };
    (ssa, at)
}

#[test]
fn a_tail_into_a_callee_not_known_is_a_guessed_register_as_a_call_into_it() {
    // `g` found but not known (`Signature::bottom`: an excluded region, a
    // refused frame). `h: mov rcx, [rcx]; jmp g` left `rax` as it came: the
    // full register, confirmed by a reader; `lea rax, [rcx+8]; jmp g` left a
    // sure width. Neither is `h`'s: `g` overwrites `rax`. By `call g; ret`
    // the same `h` is a guessed register — and so by the tail now.
    for bits in [64, 32] {
        let abi = Abi::for_bits(bits);
        let g = Signature::bottom(&abi);
        let cmp = [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)];
        let guess = Some((ValueKind::Int, abi.ptr, Confidence::Hypothesis));
        let pres: [Pre; 2] = if bits == 64 {
            [|a| a.mov(rcx, qword_ptr(rcx)), |a| a.lea(rax, qword_ptr(rcx + 8))]
        } else {
            [|a| a.mov(ecx, dword_ptr(ecx)), |a| a.lea(eax, dword_ptr(ecx + 4))]
        };
        for (i, pre) in pres.into_iter().enumerate() {
            for tail in [false, true] {
                let tag = format!("{bits} pre {i} tail {tail}");
                let (h, at) = forwarder(bits, tail, pre);
                let s = sig_with(bits, &h, &[(at, &g)], &cmp, &complete());
                assert_eq!(shape(s.ret), guess, "{tag}: {s:?}");
                assert!(s.ret_width_guessed, "{tag}: {s:?}");
                assert!(!s.ret_byte_fit, "{tag}: {s:?}");
            }
        }
    }
}

/// x86 `g`'s answer: `return (int64_t)s->vt->get(s);` — `edx:eax` whose
/// word only an indirect call guessed (`Int:8 Hypothesis`,
/// `ret_width_guessed`).
fn wide_guessed() -> Signature {
    let mut g = Signature::bottom(&Abi::for_bits(32));
    g.confidence = Confidence::Hypothesis;
    g.ret = Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Hypothesis });
    g.ret_width_guessed = true;
    g
}

#[test]
fn x86_a_wide_guessed_callee_forwards_its_word_by_a_tail_as_by_a_call() {
    // `f: mov ecx, [ecx+4]; jmp g` against the wide guessed `g`: the tail
    // took `g`'s eight bytes as the guess, every caller ignoring `edx`
    // narrowed `f` to the word, and the guess no longer matched — `Int:4
    // Confirmed` on a width only `g`'s indirect call guessed (`call g; ret`:
    // `Hypothesis`). A caller reading `edx` proves no high half either: `g`'s
    // eight bytes are a `Hypothesis`, and `f` may leave the reader's own
    // `edx` kept across the call (review 3c504270 #1; was `Int:8
    // Confirmed`).
    let g = wide_guessed();
    let no_edx = [site(&reader(32, |a| a.cmp(eax, 1000)), 32)];
    let reads_edx = [site(&reader(32, |a| a.test(edx, edx)), 32)];
    for tail in [false, true] {
        let (f, at) = forwarder(32, tail, |a| a.mov(ecx, dword_ptr(ecx + 4)));
        let s = sig_with(32, &f, &[(at, &g)], &no_edx, &complete());
        assert_eq!(
            shape(s.ret),
            Some((ValueKind::Int, 4, Confidence::Hypothesis)),
            "tail {tail}: {s:?}"
        );
        assert!(s.ret_width_guessed, "tail {tail}: {s:?}");
        let s = sig_with(32, &f, &[(at, &g)], &reads_edx, &complete());
        assert_eq!(
            shape(s.ret),
            Some((ValueKind::Int, 8, Confidence::Hypothesis)),
            "tail {tail}: edx read: {s:?}"
        );
    }
}

#[test]
fn x86_a_wide_import_s_edx_beside_an_own_word_is_a_leftover() {
    // `int f(void) { __time64_t t = _time64(0); if (t < 0) return 0;
    // return (int)t; }`: `push 0; call [__imp___time64]; add esp, 4; test
    // edx, edx; jl z; ret; z: xor eax, eax; ret`. At `z` the `edx` is the
    // call's high half beside an own zero — a leftover (a 64-bit `return 0`
    // writes `edx` itself), so `f` is `int`, not `Int:8`.
    let f = build(32, |a| {
        let mut z = a.create_label();
        a.push(0)?;
        a.call(dword_ptr(G32 as u32 + 0x800))?;
        a.add(esp, 4)?;
        a.test(edx, edx)?;
        a.jl(z)?;
        a.ret()?;
        a.set_label(&mut z)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let at = calls(&f)[0];
    let wide = ReturnHints {
        declared: vec![(
            at,
            Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed },
        )],
        ..Default::default()
    };
    let s = sig_with(32, &f, &[], &[], &wide);
    assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Int, 4)), "{s:?}");
    // Every exit handing the call's `edx:eax` on: eight bytes.
    let f = build(32, |a| {
        let mut z = a.create_label();
        a.push(0)?;
        a.call(dword_ptr(G32 as u32 + 0x800))?;
        a.add(esp, 4)?;
        a.test(ecx, ecx)?;
        a.je(z)?;
        a.mov(dword_ptr(ecx), eax)?;
        a.set_label(&mut z)?;
        a.ret()
    });
    let at = calls(&f)[0];
    let wide = ReturnHints { declared: vec![(at, wide.declared[0].1)], ..Default::default() };
    assert_eq!(sig_with(32, &f, &[], &[], &wide).ret.map(|r| r.size), Some(8));
}

/// x64 `return imp(x);` through an import slot, `xmm0` and `rax` left as
/// the call leaves them.
fn import_wrapper() -> SsaFunc {
    build(64, |a| {
        let mut slot = a.create_label();
        a.sub(rsp, 0x28)?;
        a.call(qword_ptr(slot))?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut slot)?;
        a.dq(&[0])
    })
}

#[test]
fn x64_a_declared_import_decides_the_xmm0_it_leaves() {
    // `double f(double x) { return sqrt(x); }` through `call [__imp_sqrt]`:
    // declared `double`, its `xmm0` is the result — no caller needs to ask
    // for a float. Declared `size_t` (`strlen`), its `xmm0` is a clobber
    // even where a caller reads `xmm0` (the integer stays).
    let f = import_wrapper();
    let at = calls(&f)[0];
    let declared = |kind: ValueKind, float_demand: Demand| ReturnHints {
        declared: vec![(at, Return { kind, size: 8, confidence: Confidence::Confirmed })],
        float_demand,
        ..Default::default()
    };
    let s = sig_with(64, &f, &[], &[], &declared(ValueKind::Float, Demand::Unknown));
    assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Float, 8)), "{s:?}");
    let s = sig_with(64, &f, &[], &[], &declared(ValueKind::Int, Demand::Read));
    assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Int, 8)), "{s:?}");
    // Undeclared, nobody asking for a float: the call's `xmm0` is no own
    // evidence, the register's integer a guess.
    let s = sig_with(64, &f, &[], &[], &ReturnHints::default());
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Hypothesis)), "{s:?}");
}

#[test]
fn the_declared_leaves_are_asked_at_xmm0_and_at_the_tails_of_a_function_without_return() {
    let abi = Abi::for_bits(64);
    // `rax` its own, `xmm0` the call's: the call is a leaf of the return.
    let f = build(64, |a| {
        let mut slot = a.create_label();
        a.sub(rsp, 0x28)?;
        a.call(qword_ptr(slot))?;
        a.mov(eax, 1)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut slot)?;
        a.dq(&[0])
    });
    assert_eq!(exit_call_leaves(&f, &abi, &[], &[], &[]), calls(&f));
    // `call [__imp_X]; jmp epilogue` (a shared epilogue out of the
    // function): the tail is the exit, the call's `rax` the result there.
    for bits in [64, 32] {
        let abi = Abi::for_bits(bits);
        let f = build(bits, |a| {
            let mut slot = a.create_label();
            if bits == 64 {
                a.sub(rsp, 0x28)?;
                a.call(qword_ptr(slot))?;
                a.add(rsp, 0x28)?;
                a.jmp(G)?;
            } else {
                a.call(dword_ptr(G32 as u32 + 0x800))?;
                a.jmp(G32)?;
            }
            a.set_label(&mut slot)?;
            a.dq(&[0])
        });
        let frame = analyze_frame(&f, &abi, budget()).value;
        let tails: Vec<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
        assert_eq!(tails.len(), 1, "{bits}: {:?}", frame.tails);
        assert_eq!(exit_call_leaves(&f, &abi, &[], &[], &tails), calls(&f), "{bits}");
        // Without the frame's tails no exit is known.
        assert!(exit_call_leaves(&f, &abi, &[], &[], &[]).is_empty(), "{bits}");
        // Declared at that leaf, the result is the declaration's.
        let at = calls(&f)[0];
        let hints = ReturnHints {
            declared: vec![(
                at,
                Return { kind: ValueKind::Int, size: abi.ptr, confidence: Confidence::Confirmed },
            )],
            ..complete()
        };
        // x64: confirmed by a reader of all of `rax` (the low dword alone
        // confirms no eight bytes).
        let cmp = if bits == 64 {
            [site(&reader(bits, |a| a.cmp(rax, 1000)), bits)]
        } else {
            [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)]
        };
        let s = sig_with(bits, &f, &[], &cmp, &hints);
        assert_eq!(
            shape(s.ret),
            Some((ValueKind::Int, abi.ptr, Confidence::Confirmed)),
            "{bits}: {s:?}"
        );
    }
}
