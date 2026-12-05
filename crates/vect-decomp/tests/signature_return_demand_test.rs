//! The integer return on x64 as on x86: what a caller does with `rax`
//! after a call (`CallerSite::ret_lo`), forwarding left to the caller's own
//! demand, a `void` callee's clobber at an exit, `xmm0` scratch, exits that
//! never return, and a tail exit mirroring its target's return.
mod common;
use common::{ORIGIN, ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Convention, Demand, HighHalf, ReadWidth, Return, ReturnHints, Signature,
    SiteHints, ValueKind, analyze_frame, caller_site, caller_sites_kept, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = ORIGIN + 0x1000;
const H: u64 = ORIGIN + 0x1100;
const G32: u64 = ORIGIN32 + 0x1000;

fn calls(ssa: &SsaFunc) -> Vec<u64> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .collect()
}

fn site(ssa: &SsaFunc, bits: u32, at: u64) -> vect_decomp::CallerSite {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    caller_site(ssa, &frame, &abi, at).expect("site")
}

fn sig(bits: u32, ret: Option<Return>) -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(bits));
    if bits == 32 {
        s.convention = Convention::Cdecl;
    }
    s.convention_confidence = Confidence::Confirmed;
    s.confidence = Confidence::Confirmed;
    s.ret = ret;
    s
}

fn int(size: u16, confidence: Confidence) -> Option<Return> {
    Some(Return { kind: ValueKind::Int, size, confidence })
}

fn ret_of(
    ssa: &SsaFunc,
    bits: u32,
    callees: &[(u64, &Signature)],
    demand: Demand,
) -> Option<Return> {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let hints = ReturnHints { demand, ..Default::default() };
    infer_signature_with(ssa, &frame, &abi, callees, &[], &hints, budget()).value.ret
}

#[test]
fn x64_rax_returned_as_is_is_forwarded_and_an_operation_reads_it() {
    let fwd = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert_eq!(site(&fwd, 64, calls(&fwd)[0]).ret_lo, HighHalf::Forwarded);
    assert_eq!(site(&fwd, 64, calls(&fwd)[0]).ret_used, None);
    let read = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.mov(dword_ptr(rbx), eax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let s = site(&read, 64, calls(&read)[0]);
    assert_eq!((s.ret_lo, s.ret_used), (HighHalf::Read, Some(ValueKind::Int)));
}

#[test]
fn x64_a_rax_phi_of_two_calls_handed_to_the_exit_is_forwarded_not_read() {
    // `if (c) g(); else h(); return;` — the `rax` φ at the join reaches the
    // `Return` unread by any operation; as "read" it made both callees
    // `Int:8 Confirmed` (`lua_callk` and `luaD_call`/`luaD_callnoyield`).
    let ssa = build(64, |a| {
        let (mut other, mut join) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(G)?;
        a.jmp(join)?;
        a.set_label(&mut other)?;
        a.call(H)?;
        a.set_label(&mut join)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    for at in calls(&ssa) {
        let s = site(&ssa, 64, at);
        assert_eq!((s.ret_lo, s.ret_used), (HighHalf::Forwarded, None), "{at:#x}");
    }
}

/// `return c ? g() : 5;` in `bits`.
fn either(bits: u32, g: u64) -> SsaFunc {
    build(bits, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(g)?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        a.mov(eax, 5)?;
        a.set_label(&mut exit)?;
        a.ret()
    })
}

#[test]
fn returned_beside_an_own_integer_is_forwarded_not_read() {
    // The own `5` may be scratch left in `eax` by a `void` caller: whether
    // `g`'s result is needed is the caller's demand (`ret_demand`), not a
    // read here (`lua_callk` beside `luaD_call` made it `Int Confirmed`).
    for (bits, g) in [(32, G32), (64, G)] {
        let ssa = either(bits, g);
        assert_eq!(site(&ssa, bits, calls(&ssa)[0]).ret_lo, HighHalf::Forwarded, "{bits}");
    }
}

#[test]
fn a_grounded_void_callee_clobber_beside_a_leftover_makes_an_unknown_demand_void() {
    // An integer function cannot return a clobber on one path: the load the
    // function also stores is scratch — where the callee's `void` is
    // grounded (`ReturnHints::void_grounded`).
    for (bits, g) in [(32, G32), (64, G)] {
        let ssa = build(bits, |a| {
            let (mut other, mut exit) = (a.create_label(), a.create_label());
            a.test(ecx, ecx)?;
            a.je(other)?;
            a.call(g)?;
            a.jmp(exit)?;
            a.set_label(&mut other)?;
            if bits == 32 {
                a.mov(eax, dword_ptr(edx))?;
                a.mov(dword_ptr(ecx), eax)?;
            } else {
                a.mov(eax, dword_ptr(rdx))?;
                a.mov(dword_ptr(rcx), eax)?;
            }
            a.set_label(&mut exit)?;
            a.ret()
        });
        let at = calls(&ssa)[0];
        let void = sig(bits, None);
        let abi = Abi::for_bits(bits);
        let frame = analyze_frame(&ssa, &abi, budget()).value;
        let with = |hints: &ReturnHints, callee: &Signature| {
            infer_signature_with(&ssa, &frame, &abi, &[(at, callee)], &[], hints, budget())
                .value
                .ret
        };
        let grounded =
            ReturnHints { demand: Demand::Unknown, void_grounded: vec![at], ..Default::default() };
        assert_eq!(with(&grounded, &void), None, "{bits}");
        // An integer callee there: an integer.
        let int_g = sig(bits, int(4, Confidence::Hypothesis));
        assert_eq!(with(&grounded, &int_g).map(|r| r.kind), Some(ValueKind::Int), "{bits}");
        // A reading caller still confirms it (on x64 one seen to read the
        // low dword: no reader seen proves no width).
        let read = ReturnHints {
            demand: Demand::Read,
            read_width: ReadWidth::Dword,
            void_grounded: vec![at],
            ..Default::default()
        };
        let r = with(&read, &void).expect("read");
        assert_eq!((r.kind, r.confidence), (ValueKind::Int, Confidence::Confirmed), "{bits}");
    }
}

#[test]
fn a_callee_nothing_is_known_about_is_no_void_evidence() {
    // `Signature::bottom` (`Confidence::Unknown`): a callee in an excluded
    // region, one whose SSA was refused, or a Salsa cycle head on its first
    // iteration. Its `ret: None` is not `void`; the own `5` stays an integer.
    for (bits, g) in [(32, G32), (64, G)] {
        let ssa = either(bits, g);
        let at = calls(&ssa)[0];
        let bottom = Signature::bottom(&Abi::for_bits(bits));
        let r = ret_of(&ssa, bits, &[(at, &bottom)], Demand::Unknown).expect("not void");
        assert_eq!(r.kind, ValueKind::Int, "{bits}");
        // The only leaf a bottom callee: still no `void` evidence.
        let only = build(bits, |a| {
            a.call(g)?;
            a.ret()
        });
        let at = calls(&only)[0];
        let r = ret_of(&only, bits, &[(at, &bottom)], Demand::Unknown).expect("unknown callee");
        assert_eq!(r.kind, ValueKind::Int, "{bits}");
        // Its `xmm0` is no `double` though: no rule erases a float for a
        // `void` callee, and counted, the cycle head's first iteration made
        // every recursive function's leftover `xmm0` a `double`.
        assert_eq!(ret_of(&only, bits, &[(at, &bottom)], Demand::Unused), None, "{bits}");
    }
}

#[test]
fn x64_a_void_callee_xmm0_at_the_exit_is_no_double() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let at = calls(&ssa)[0];
    let void = sig(64, None);
    assert_eq!(ret_of(&ssa, 64, &[(at, &void)], Demand::Unknown), None);
    let dbl = sig(
        64,
        Some(Return { kind: ValueKind::Float, size: 8, confidence: Confidence::Confirmed }),
    );
    let r = ret_of(&ssa, 64, &[(at, &dbl)], Demand::Unknown).expect("a double callee passed on");
    assert_eq!(r.kind, ValueKind::Float);
}

#[test]
fn x64_a_sixteen_byte_xmm0_block_is_no_double() {
    // `movups xmm0, [rdx]; movups [rcx], xmm0` — a 16-byte copy, not a
    // `double` result, whatever the demand.
    let copy = build(64, |a| {
        a.movups(xmm0, xmmword_ptr(rdx))?;
        a.movups(xmmword_ptr(rcx), xmm0)?;
        a.ret()
    });
    // `xorps xmm0, xmm0; movups [rcx], xmm0` — zeroing a struct.
    let zero = build(64, |a| {
        a.xorps(xmm0, xmm0)?;
        a.movups(xmmword_ptr(rcx), xmm0)?;
        a.ret()
    });
    // A loaded block only copied into another register, never stored.
    let load = build(64, |a| {
        a.movups(xmm1, xmmword_ptr(rdx))?;
        a.movaps(xmm0, xmm1)?;
        a.ret()
    });
    for (name, ssa) in [("copy", &copy), ("zero", &zero), ("load", &load)] {
        for demand in [Demand::Unused, Demand::Unknown] {
            assert_eq!(ret_of(ssa, 64, &[], demand), None, "{name} {demand:?}");
        }
    }
    // A packed operation's lanes: `movq xmm0, rax; punpcklqdq xmm0, xmm0`
    // (`luaT_adjustvarargs` broadcasting a pointer pair).
    let packed = build(64, |a| {
        a.movq(xmm0, rax)?;
        a.punpcklqdq(xmm0, xmm0)?;
        a.ret()
    });
    for demand in [Demand::Unused, Demand::Unknown] {
        assert_eq!(ret_of(&packed, 64, &[], demand), None, "packed {demand:?}");
    }
    // An 8-byte `movsd` lane is a `double`.
    let lane = build(64, |a| {
        a.movsd_2(xmm0, qword_ptr(rdx))?;
        a.ret()
    });
    let r = ret_of(&lane, 64, &[], Demand::Unknown).expect("movsd");
    assert_eq!((r.kind, r.size), (ValueKind::Float, 8));
}

#[test]
fn x64_an_xmm0_value_the_function_reads_itself_is_no_double() {
    // `luaH_newkey` x64-Od: `movsd xmm0, [key]; ucomisd xmm0, xmm0` — the
    // NaN check of a float key — survives to `ret`: computed for the
    // compare, not for the exit. No caller known to need a float: no
    // `double`.
    let nan_check = build(64, |a| {
        a.movsd_2(xmm0, qword_ptr(rdx))?;
        let mut nan = a.create_label();
        a.ucomisd(xmm0, xmm0)?;
        a.jp(nan)?;
        a.mov(qword_ptr(r8), 0)?;
        a.set_label(&mut nan)?;
        a.ret()
    });
    // The same read through a φ: the value merges with another path's load
    // and the merge is compared.
    let merged = build(64, |a| {
        let mut other = a.create_label();
        let mut join = a.create_label();
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.movsd_2(xmm0, qword_ptr(rdx))?;
        a.jmp(join)?;
        a.set_label(&mut other)?;
        a.movsd_2(xmm0, qword_ptr(r8))?;
        a.set_label(&mut join)?;
        let mut nan = a.create_label();
        a.ucomisd(xmm0, xmm1)?;
        a.jp(nan)?;
        a.mov(qword_ptr(r9), 0)?;
        a.set_label(&mut nan)?;
        a.ret()
    });
    for (name, ssa) in [("nan_check", &nan_check), ("merged", &merged)] {
        for float_demand in [Demand::Unknown, Demand::Read] {
            let hints = ReturnHints { demand: Demand::Unused, float_demand, ..Default::default() };
            assert_eq!(ret_with(ssa, &[], &hints), None, "{name} {float_demand:?}");
        }
    }
    // A compare on another register leaves the reloaded `xmm0` a result.
    let result = build(64, |a| {
        a.movsd_2(xmm1, qword_ptr(rdx))?;
        a.ucomisd(xmm1, xmm1)?;
        a.movsd_2(xmm0, qword_ptr(r8))?;
        a.ret()
    });
    let hints =
        ReturnHints { demand: Demand::Unused, float_demand: Demand::Unknown, ..Default::default() };
    let r = ret_with(&result, &[], &hints).expect("reloaded result");
    assert_eq!((r.kind, r.size), (ValueKind::Float, 8));
}

fn dbl(confidence: Confidence) -> Signature {
    let mut s = sig(64, Some(Return { kind: ValueKind::Float, size: 8, confidence }));
    s.confidence = confidence;
    s
}

fn ret_with(ssa: &SsaFunc, callees: &[(u64, &Signature)], hints: &ReturnHints) -> Option<Return> {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    infer_signature_with(ssa, &frame, &abi, callees, &[], hints, budget()).value.ret
}

#[test]
fn x64_only_the_xmm0_demand_erases_a_double() {
    // `double wrap(double x) { return half(x); }` as `call half; ret` and as
    // `jmp half`, and an own `double`: no caller reads `rax` (`demand`
    // `Unused` is the integer's), and the `double` stays unless the walk
    // over `xmm0` (`float_demand`) is `Unused` too.
    let call = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let jump = build(64, |a| a.jmp(G));
    let own = build(64, |a| {
        a.mulsd(xmm0, qword_ptr(rcx))?;
        a.ret()
    });
    let half = dbl(Confidence::Hypothesis);
    let cases =
        [("call", &call, calls(&call)[0]), ("jump", &jump, tail_at(&jump)), ("own", &own, 0)];
    for (name, ssa, at) in cases {
        let callees = [(at, &half)];
        for float_demand in [Demand::Unknown, Demand::Read] {
            let hints = ReturnHints { demand: Demand::Unused, float_demand, ..Default::default() };
            let r = ret_with(ssa, &callees, &hints).unwrap_or_else(|| panic!("{name}"));
            assert_eq!((r.kind, r.size), (ValueKind::Float, 8), "{name} {float_demand:?}");
        }
        let unused = ReturnHints {
            demand: Demand::Unused,
            float_demand: Demand::Unused,
            ..Default::default()
        };
        assert_eq!(ret_with(ssa, &callees, &unused), None, "{name}");
    }
}

#[test]
fn x64_an_indirect_callee_xmm0_is_a_double_only_for_a_float_demand() {
    // `(*g->frealloc)(..)` last in `void luaM_free_`: the unknown callee's
    // `xmm0` passed through is no own evidence (as `ST0` on x86), unless a
    // caller is known to need a float.
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(qword_ptr(rcx))?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    for float_demand in [Demand::Unknown, Demand::Unused] {
        let hints = ReturnHints { demand: Demand::Unused, float_demand, ..Default::default() };
        assert_eq!(ret_with(&ssa, &[], &hints), None, "{float_demand:?}");
    }
    let read =
        ReturnHints { demand: Demand::Unused, float_demand: Demand::Read, ..Default::default() };
    assert_eq!(ret_with(&ssa, &[], &read).map(|r| r.kind), Some(ValueKind::Float));
}

#[test]
fn x64_xmm0_after_a_call_read_forwarded_or_left_for_the_next_call() {
    // Handed to the caller's own exit: forwarded.
    let fwd = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert_eq!(site(&fwd, 64, calls(&fwd)[0]).ret_xmm, HighHalf::Forwarded);
    // Read by an operation.
    let read = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.movsd_2(qword_ptr(rbx), xmm0)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert_eq!(site(&read, 64, calls(&read)[0]).ret_xmm, HighHalf::Read);
    // `use(half(x))`: straight into the next call, whose first argument is
    // not an `rcx` the caller wrote — possibly its float argument.
    let passed = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.call(H)?;
        a.xorps(xmm0, xmm0)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert_eq!(site(&passed, 64, calls(&passed)[0]).ret_xmm, HighHalf::Read);
    // Unless `h` is declared without a float first argument (an import's
    // prototype: `clock(void)`).
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&passed, &abi, budget()).value;
    let at = calls(&passed);
    let hints = SiteHints { no_float_first: &at[1..], ..Default::default() };
    let declared = caller_sites_kept(&passed, &frame, &abi, &at, &hints);
    assert_eq!(declared[0].clone().expect("site").ret_xmm, HighHalf::Unused);
    // `g(); h(p);` — the first argument is `rcx`: `xmm0` is a clobber there.
    let int_first = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.mov(rcx, rbx)?;
        a.call(H)?;
        a.xorps(xmm0, xmm0)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert_eq!(site(&int_first, 64, calls(&int_first)[0]).ret_xmm, HighHalf::Unused);
    // x86 has no `xmm0` return.
    let x86 = either(32, G32);
    assert_eq!(site(&x86, 32, calls(&x86)[0]).ret_xmm, HighHalf::Unused);
}

#[test]
fn x64_cvtsi2sd_does_not_read_the_old_xmm0() {
    // `g(); *p = (double)c;` — `cvtsi2sd` names `xmm0` as an input only
    // because its upper lane survives (`luaV_execute` x64-Od "read" a
    // `double` from every call before such a convert).
    let ssa = build(64, |a| {
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;
        a.mov(rbx, rdx)?;
        a.call(G)?;
        a.cvtsi2sd(xmm0, esi)?;
        a.movsd_2(qword_ptr(rbx), xmm0)?;
        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()
    });
    assert_eq!(site(&ssa, 64, calls(&ssa)[0]).ret_used, None);
    // `addsd` does read it.
    let adds = build(64, |a| {
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;
        a.mov(rbx, rdx)?;
        a.call(G)?;
        a.addsd(xmm0, xmm1)?;
        a.movsd_2(qword_ptr(rbx), xmm0)?;
        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()
    });
    assert_eq!(site(&adds, 64, calls(&adds)[0]).ret_used, Some(ValueKind::Float));
}

#[test]
fn a_call_keeping_rax_is_no_reader_of_its_own_result() {
    // `return g();` with the /GS cookie check between: the check keeps
    // `rax`, so what reaches the exit through it is `g`'s, and the check's
    // own "result" is demanded by nobody (`__security_check_cookie` came
    // out `Int:8 Confirmed`).
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.call(H)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let at = calls(&ssa);
    let sites = caller_sites_kept(
        &ssa,
        &frame,
        &abi,
        &at,
        &SiteHints { kept: &at[1..], ..Default::default() },
    );
    let lo: Vec<HighHalf> = sites.iter().map(|s| s.clone().expect("site").ret_lo).collect();
    assert_eq!(lo, [HighHalf::Forwarded, HighHalf::Unused]);
    let unkept = caller_sites_kept(&ssa, &frame, &abi, &at, &SiteHints::default());
    assert_eq!(unkept[1].clone().expect("site").ret_lo, HighHalf::Forwarded);
}

/// `mov rax, [rcx]; jmp g` — a tail exit with an own value left in `rax`.
fn tail_with_leftover() -> SsaFunc {
    build(64, |a| {
        a.mov(rax, qword_ptr(rcx))?;
        a.jmp(G)
    })
}

fn tail_at(ssa: &SsaFunc) -> u64 {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let tails = vect_decomp::tail_targets(ssa, &frame);
    assert_eq!(tails.len(), 1, "{:?}", frame.tails);
    tails[0].0
}

#[test]
fn a_tail_exit_mirrors_a_hypothesis_target() {
    // `return g(..)` returns what `g` does; the `rax` before the jump is
    // overwritten by `g` — no evidence (`lua_getfield` → `auxgetstr` came
    // out `Int:8` from the leftover while `auxgetstr` is `Int:4`).
    let ssa = tail_with_leftover();
    let at = tail_at(&ssa);
    let g = {
        let mut s = sig(64, int(4, Confidence::Hypothesis));
        s.confidence = Confidence::Hypothesis;
        s
    };
    let r = ret_of(&ssa, 64, &[(at, &g)], Demand::Unknown).expect("mirrored");
    assert_eq!((r.kind, r.size), (ValueKind::Int, 4));
    // A `void` target mirrors as `void`, whatever `rax` held.
    let void = {
        let mut s = sig(64, None);
        s.confidence = Confidence::Hypothesis;
        s
    };
    assert_eq!(ret_of(&ssa, 64, &[(at, &void)], Demand::Unknown), None);
    // A target nothing is known about (the cycle's bottom) mirrors nothing.
    let bottom = Signature::bottom(&Abi::for_bits(64));
    let r = ret_of(&ssa, 64, &[(at, &bottom)], Demand::Unknown).expect("local evidence");
    assert_eq!((r.kind, r.size), (ValueKind::Int, 8));
}

#[test]
fn exits_that_never_return_carry_no_result_even_for_a_reader() {
    // `return luaL_error(..)` → `jmp lua_error`, which never returns: a
    // caller "reading" the result reads dead code.
    let ssa = tail_with_leftover();
    let at = tail_at(&ssa);
    let never = {
        let mut s = sig(64, int(4, Confidence::Confirmed));
        s.noreturn = true;
        s
    };
    assert_eq!(ret_of(&ssa, 64, &[(at, &never)], Demand::Read), None);
}
