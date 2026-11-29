//! Own evidence of a return at the exits, where no caller reads it: an
//! integer computed for the exit (strong) against a leftover the function
//! reads (weak), a grounded `void` callee against a guessed one, a tail
//! into a `void` target, the width of a merged result, and `xmm0` values —
//! a packed convert's low lane, a computed `double` the function also
//! reads, a loaded one.
mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Convention, Demand, ReadWidth, Return, ReturnHints, Signature, ValueKind,
    analyze_frame, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = ORIGIN + 0x1000;
const H: u64 = ORIGIN + 0x1100;

fn calls(ssa: &SsaFunc) -> Vec<u64> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .collect()
}

fn sig(ret: Option<Return>, confidence: Confidence) -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(64));
    s.convention = Convention::Win64;
    s.convention_confidence = Confidence::Confirmed;
    s.confidence = confidence;
    s.ret = ret;
    s
}

fn int(size: u16, confidence: Confidence) -> Option<Return> {
    Some(Return { kind: ValueKind::Int, size, confidence })
}

fn ret_with(ssa: &SsaFunc, callees: &[(u64, &Signature)], hints: &ReturnHints) -> Option<Return> {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    infer_signature_with(ssa, &frame, &abi, callees, &[], hints, budget()).value.ret
}

/// The demand; a reader of the low dword seen behind it where it is `Read`
/// (x64: no reader seen proves no width).
fn demand(demand: Demand) -> ReturnHints {
    let read_width = if demand == Demand::Read { ReadWidth::Dword } else { ReadWidth::None };
    ReturnHints { demand, read_width, ..Default::default() }
}

fn kind_size(r: Option<Return>) -> Option<(ValueKind, u16, Confidence)> {
    r.map(|r| (r.kind, r.size, r.confidence))
}

#[test]
fn an_integer_computed_for_the_exit_survives_an_unused_demand() {
    // `lua_atpanic`: `old = g->panic; g->panic = f; return old;` — the load
    // left in `rax` is read by nothing: computed for the exit. Nobody in the
    // image reads it, the source returns it: a `Hypothesis`.
    let old = build(64, |a| {
        a.mov(rax, qword_ptr(rcx))?;
        a.mov(qword_ptr(rcx), rdx)?;
        a.ret()
    });
    // `return 1;`
    let one = build(64, |a| {
        a.mov(eax, 1)?;
        a.ret()
    });
    let hyp = Confidence::Hypothesis;
    let unused = demand(Demand::Unused);
    assert_eq!(kind_size(ret_with(&old, &[], &unused)), Some((ValueKind::Int, 8, hyp)));
    assert_eq!(kind_size(ret_with(&one, &[], &unused)), Some((ValueKind::Int, 4, hyp)));
    // `lua_pushnil`: `rax` is the address the store goes through (copy
    // propagation leaves the use on the load) — a leftover, `void`.
    let address = build(64, |a| {
        a.mov(rax, qword_ptr(rcx + 0x10))?;
        a.mov(dword_ptr(rax + 8), 0)?;
        a.ret()
    });
    assert_eq!(ret_with(&address, &[], &unused), None);
    // A `dec` there for its flags (`switch` cascades): its value only
    // survives to `ret`.
    let flags = build(64, |a| {
        let mut skip = a.create_label();
        a.mov(eax, ecx)?;
        a.dec(eax)?;
        a.jne(skip)?;
        a.mov(dword_ptr(rdx), 0)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    assert_eq!(ret_with(&flags, &[], &unused), None);
}

#[test]
fn an_unused_integer_needs_every_leaf_an_integer() {
    // `luaK_codek`: `return g(..)` handed on unread beside `p` kept across
    // a call — every leaf an integer, one of them strong.
    let codek = build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(G)?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        a.call(G)?;
        a.mov(ebx, eax)?;
        a.call(H)?;
        a.mov(eax, ebx)?;
        a.set_label(&mut exit)?;
        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()
    });
    let [g1, g2, h] = calls(&codek)[..] else { panic!("{:?}", calls(&codek)) };
    let g = sig(int(4, Confidence::Confirmed), Confidence::Confirmed);
    let void = sig(None, Confidence::Confirmed);
    let callees = [(g1, &g), (g2, &g), (h, &void)];
    let r = ret_with(&codek, &callees, &demand(Demand::Unused));
    assert_eq!(kind_size(r), Some((ValueKind::Int, 4, Confidence::Hypothesis)));
    // `__scrt_release_startup_lock`: the `xchg` leftover beside a call
    // result the function tests — not every leaf an integer: `void`.
    let tested = build(64, |a| {
        let mut done = a.create_label();
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.test(eax, eax)?;
        a.je(done)?;
        a.xor(eax, eax)?;
        a.xchg(dword_ptr(rdx), eax)?;
        a.set_label(&mut done)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let at = calls(&tested)[0];
    assert_eq!(ret_with(&tested, &[(at, &g)], &demand(Demand::Unused)), None);
}

#[test]
fn a_tail_into_a_void_target_beside_returns_is_an_exit_without_a_result() {
    // `luaK_exp2val`: `jmp luaK_dischargevars` (`void`) beside a merged
    // body that returns an integer it computed.
    let ssa = build(64, |a| {
        let mut other = a.create_label();
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.mov(eax, 7)?;
        a.ret()?;
        a.set_label(&mut other)?;
        a.jmp(G)
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let tails = vect_decomp::tail_targets(&ssa, &frame);
    assert_eq!(tails.len(), 1, "{:?}", frame.tails);
    let at = tails[0].0;
    let void = sig(None, Confidence::Hypothesis);
    assert_eq!(ret_with(&ssa, &[(at, &void)], &demand(Demand::Unused)), None);
    let g = sig(int(4, Confidence::Confirmed), Confidence::Confirmed);
    let r = ret_with(&ssa, &[(at, &g)], &demand(Demand::Unused));
    assert_eq!(kind_size(r), Some((ValueKind::Int, 4, Confidence::Hypothesis)));
}

/// `return c ? g() : *p;` with the load also stored — a leftover beside
/// `g`'s clobber; `g` called directly or (`indirect`) through memory, as an
/// import through its IAT slot.
fn leftover_beside_call(indirect: bool) -> SsaFunc {
    build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        if indirect {
            a.call(qword_ptr(rbx))?;
        } else {
            a.call(G)?;
        }
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        a.mov(rax, qword_ptr(rdx))?;
        a.mov(qword_ptr(r8), rax)?;
        a.set_label(&mut exit)?;
        a.add(rsp, 0x28)?;
        a.ret()
    })
}

#[test]
fn only_a_grounded_void_callee_is_void_evidence() {
    let ssa = leftover_beside_call(false);
    let at = calls(&ssa)[0];
    let void = sig(None, Confidence::Hypothesis);
    // Grounded: the leftover is scratch — `void`.
    let grounded = ReturnHints { void_grounded: vec![at], ..demand(Demand::Unknown) };
    assert_eq!(ret_with(&ssa, &[(at, &void)], &grounded), None);
    // A `void` only by the callee's own inference: no evidence either way —
    // the leftover decides, as an integer `Hypothesis`.
    let guessed = demand(Demand::Unknown);
    let r = ret_with(&ssa, &[(at, &void)], &guessed).expect("own leftover");
    assert_eq!((r.kind, r.confidence), (ValueKind::Int, Confidence::Hypothesis));
    // An import declared `void` (`free`): no signature among the callees,
    // grounded by its declaration; without that, a callee not known is an
    // integer for all anyone knows.
    let import = leftover_beside_call(true);
    let at = calls(&import)[0];
    let grounded = ReturnHints { void_grounded: vec![at], ..demand(Demand::Unknown) };
    assert_eq!(ret_with(&import, &[], &grounded), None);
    let r = ret_with(&import, &[], &demand(Demand::Unknown)).expect("unknown callee");
    assert_eq!(r.kind, ValueKind::Int);
    // A strong own integer outweighs a grounded `void`: `return c ? g() :
    // 5;`.
    let five = build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(G)?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        a.mov(eax, 5)?;
        a.set_label(&mut exit)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let at = calls(&five)[0];
    let grounded = ReturnHints { void_grounded: vec![at], ..demand(Demand::Unknown) };
    let r = ret_with(&five, &[(at, &void)], &grounded).expect("strong");
    assert_eq!((r.kind, r.size), (ValueKind::Int, 4));
}

#[test]
fn a_merged_integer_is_as_wide_as_its_leaves() {
    // `-Od` `luaK_codek`: one `Return` for `return g(..)` (an `int` callee)
    // and the reload of a 4-byte local — `int`, not the slot's 8 bytes.
    let ssa = build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x38)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(G)?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        a.mov(eax, dword_ptr(rsp + 0x20))?;
        a.set_label(&mut exit)?;
        a.add(rsp, 0x38)?;
        a.ret()
    });
    let at = calls(&ssa)[0];
    let g = sig(int(4, Confidence::Confirmed), Confidence::Confirmed);
    let r = ret_with(&ssa, &[(at, &g)], &demand(Demand::Read)).expect("read");
    assert_eq!((r.kind, r.size, r.confidence), (ValueKind::Int, 4, Confidence::Confirmed));
    let wide = sig(int(8, Confidence::Confirmed), Confidence::Confirmed);
    let r = ret_with(&ssa, &[(at, &wide)], &demand(Demand::Read)).expect("read");
    assert_eq!(r.size, 8);
}

#[test]
fn x64_a_packed_convert_low_lane_is_a_double() {
    // MSVC's `double f(int i) { return i; }`: `movd xmm0, ecx; cvtdq2pd
    // xmm0, xmm0` — the low lane is the scalar convert, no 16-byte block.
    let from_int = build(64, |a| {
        a.movd(xmm0, ecx)?;
        a.cvtdq2pd(xmm0, xmm0)?;
        a.ret()
    });
    // `(double)f`: `cvtps2pd`.
    let from_float = build(64, |a| {
        a.cvtps2pd(xmm0, xmm1)?;
        a.ret()
    });
    // `unpcklpd xmm0, xmm1`: the low lane is `xmm0`'s own.
    let unpack = build(64, |a| {
        a.mulsd(xmm0, xmm2)?;
        a.unpcklpd(xmm0, xmm1)?;
        a.ret()
    });
    for (name, ssa) in [("cvtdq2pd", &from_int), ("cvtps2pd", &from_float), ("unpcklpd", &unpack)] {
        let r = ret_with(ssa, &[], &demand(Demand::Unknown)).unwrap_or_else(|| panic!("{name}"));
        assert_eq!((r.kind, r.size), (ValueKind::Float, 8), "{name}");
    }
}

#[test]
fn x64_a_computed_double_the_function_also_reads_is_returned() {
    let unused_int = ReturnHints { float_demand: Demand::Unknown, ..demand(Demand::Unused) };
    // `x = a * b; g_total = x; return x;` — stored only, the same code as
    // `*o = a * b;` in a `void` function: no own evidence; a caller reading
    // `xmm0` decides.
    let stored = build(64, |a| {
        a.mulsd(xmm0, xmm1)?;
        a.movsd_2(qword_ptr(rcx), xmm0)?;
        a.ret()
    });
    assert_eq!(ret_with(&stored, &[], &unused_int), None);
    // `d = sqrt(v); if (d > *max) *max = d; return d;`
    let compared = build(64, |a| {
        let mut skip = a.create_label();
        a.sqrtsd(xmm0, xmm0)?;
        a.comisd(xmm0, qword_ptr(rdx))?;
        a.jbe(skip)?;
        a.movsd_2(qword_ptr(rdx), xmm0)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    let r = ret_with(&compared, &[], &unused_int).expect("compared");
    assert_eq!((r.kind, r.size), (ValueKind::Float, 8));
    // The same compared root on one path only, the other exit leaving
    // `xmm0` as it came: a leftover on its path (`luaH_newkey`), no
    // `double`.
    let one_path = build(64, |a| {
        let (mut other, mut skip) = (a.create_label(), a.create_label());
        a.test(r8d, r8d)?;
        a.je(other)?;
        a.sqrtsd(xmm0, xmm0)?;
        a.comisd(xmm0, qword_ptr(rdx))?;
        a.jbe(skip)?;
        a.movsd_2(qword_ptr(rdx), xmm0)?;
        a.set_label(&mut skip)?;
        a.ret()?;
        a.set_label(&mut other)?;
        a.mov(dword_ptr(rcx), 0)?;
        a.ret()
    });
    assert_eq!(ret_with(&one_path, &[], &unused_int), None);
    // A loaded `double` moved through `xmm0` for a store (`-Od`
    // `lua_pushnumber` reloading its argument): no `double`.
    let moved = build(64, |a| {
        a.movsd_2(xmm0, qword_ptr(rdx))?;
        a.movsd_2(qword_ptr(rcx), xmm0)?;
        a.ret()
    });
    assert_eq!(ret_with(&moved, &[], &unused_int), None);
}
