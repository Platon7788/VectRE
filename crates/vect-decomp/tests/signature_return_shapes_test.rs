//! The shape of a value at an exit, beyond "an operation computed it":
//! halves and memory exchanges that are no strong own integer, the flags
//! of an `add` itself against a compare of its operand, the width of a
//! narrow write over a zeroed register and of a lone zero, the widths a
//! guessed callee and a kept call give, and `xmm0` values that are no own
//! evidence — stored only, reloaded through a register move, left for a
//! tail, a packed sum of whole blocks.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Demand, ReadWidth, Return, ReturnHints, Signature, ValueKind, analyze_frame,
    infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = common::ORIGIN + 0x1000;

fn calls(ssa: &SsaFunc) -> Vec<u64> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .collect()
}

fn sig(bits: u32, ret: Option<Return>, confidence: Confidence) -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(bits));
    s.confidence = confidence;
    s.ret = ret;
    s
}

fn int(size: u16, confidence: Confidence) -> Option<Return> {
    Some(Return { kind: ValueKind::Int, size, confidence })
}

fn ret_with(
    bits: u32,
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    hints: &ReturnHints,
) -> Option<Return> {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    infer_signature_with(ssa, &frame, &abi, callees, &[], hints, budget()).value.ret
}

/// The demand; a reader of the low dword seen behind it where it is `Read`
/// (x64: no reader seen proves no width).
fn demand(demand: Demand) -> ReturnHints {
    let read_width = if demand == Demand::Read { ReadWidth::Dword } else { ReadWidth::None };
    ReturnHints { demand, read_width, ..Default::default() }
}

fn shape(r: Option<Return>) -> Option<(ValueKind, u16, Confidence)> {
    r.map(|r| (r.kind, r.size, r.confidence))
}

#[test]
fn a_half_whose_other_half_is_read_is_no_strong_integer() {
    let unused = demand(Demand::Unused);
    // MSVC's `*q = x / 10;` (unsigned): `mul` for the high half, `eax`
    // only a byproduct — on x64 and x86.
    let mul64 = build(64, |a| {
        a.mov(eax, 0xCCCC_CCCDu32)?;
        a.mul(ecx)?;
        a.shr(edx, 3)?;
        a.mov(dword_ptr(r8), edx)?;
        a.ret()
    });
    let mul32 = build(32, |a| {
        a.mov(eax, 0xCCCC_CCCDu32)?;
        a.mul(ecx)?;
        a.shr(edx, 3)?;
        a.mov(dword_ptr(ebx), edx)?;
        a.ret()
    });
    // `*r = x % y;`: the quotient left in `eax`.
    let div64 = build(64, |a| {
        a.mov(eax, ecx)?;
        a.xor(edx, edx)?;
        a.div(r9d)?;
        a.mov(dword_ptr(r8), edx)?;
        a.ret()
    });
    let div32 = build(32, |a| {
        a.mov(eax, ecx)?;
        a.cdq()?;
        a.idiv(ebx)?;
        a.mov(dword_ptr(esi), edx)?;
        a.ret()
    });
    for (name, bits, ssa) in
        [("mul64", 64, &mul64), ("mul32", 32, &mul32), ("div64", 64, &div64), ("div32", 32, &div32)]
    {
        assert_eq!(ret_with(bits, ssa, &[], &unused), None, "{name}");
    }
    // The low half or the quotient returned, `edx` read by nobody: strong.
    let product = build(64, |a| {
        a.mov(eax, ecx)?;
        a.mul(edx)?;
        a.ret()
    });
    let quotient = build(64, |a| {
        a.mov(eax, ecx)?;
        a.xor(edx, edx)?;
        a.div(r9d)?;
        a.ret()
    });
    for (name, ssa) in [("product", &product), ("quotient", &quotient)] {
        let r = ret_with(64, ssa, &[], &unused);
        assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Hypothesis)), "{name}");
    }
    // x86 inline 64-bit product (`mul; add edx, ecx; ret`): `edx` is read
    // by the `add`, but that feeds the `edx` returned — both halves are the
    // return, not byproducts.
    let wide = build(32, |a| {
        a.mov(eax, ecx)?;
        a.mul(edx)?;
        a.add(edx, ecx)?;
        a.ret()
    });
    // Nobody reads it: `edx:eax` of own evidence alone, a `Hypothesis`.
    let r = ret_with(32, &wide, &[], &unused);
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Hypothesis)));
    // A shift of the high half is no high word (MSVC's division by a
    // constant leaves its quotient so): a word.
    let shifted = build(32, |a| {
        a.mov(eax, ecx)?;
        a.mul(edx)?;
        a.shr(edx, 3)?;
        a.ret()
    });
    let r = ret_with(32, &shifted, &[], &unused);
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Hypothesis)));
    // Accepted trade-off: `*r = a % b; return a / b;` is the code of `div32`
    // above (the remainder stored, the quotient in `eax`) and loses its
    // strength — only where nobody reads the result; a reader decides.
    let r = ret_with(32, &div32, &[], &demand(Demand::Read));
    assert_eq!(r.map(|r| r.kind), Some(ValueKind::Int));
}

#[test]
fn a_memory_exchange_result_is_no_strong_integer() {
    let unused = demand(Demand::Unused);
    // `InterlockedExchange(p, 0);` with its result ignored.
    let xchg64 = build(64, |a| {
        a.xor(eax, eax)?;
        a.xchg(dword_ptr(rcx), eax)?;
        a.ret()
    });
    let xchg32 = build(32, |a| {
        a.xor(eax, eax)?;
        a.xchg(dword_ptr(ecx), eax)?;
        a.ret()
    });
    // `if (InterlockedCompareExchange(p, v, c) == c) *done = 1;` — only
    // `ZF` used, the accumulator left as it is.
    let cmpxchg64 = build(64, |a| {
        let mut skip = a.create_label();
        a.mov(eax, r8d)?;
        a.lock().cmpxchg(dword_ptr(rcx), edx)?;
        a.jne(skip)?;
        a.mov(dword_ptr(r9), 1)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    let cmpxchg32 = build(32, |a| {
        let mut skip = a.create_label();
        a.mov(eax, esi)?;
        a.lock().cmpxchg(dword_ptr(ecx), edx)?;
        a.jne(skip)?;
        a.mov(dword_ptr(edi), 1)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    // Accepted trade-off: `return InterlockedExchangeAdd(p, v);` is this
    // code too (`lock xadd [m], eax; ret`), and loses its strength.
    let xadd64 = build(64, |a| {
        a.mov(eax, edx)?;
        a.lock().xadd(dword_ptr(rcx), eax)?;
        a.ret()
    });
    for (name, bits, ssa) in [
        ("xchg64", 64, &xchg64),
        ("xchg32", 32, &xchg32),
        ("cmpxchg64", 64, &cmpxchg64),
        ("cmpxchg32", 32, &cmpxchg32),
        ("xadd64", 64, &xadd64),
    ] {
        assert_eq!(ret_with(bits, ssa, &[], &unused), None, "{name}");
        // Only where nobody reads the result: a reader decides.
        let r = ret_with(bits, ssa, &[], &demand(Demand::Read));
        assert_eq!(r.map(|r| r.kind), Some(ValueKind::Int), "{name} read");
    }
    // The old value loaded, the store a later instruction (`lua_atpanic`
    // on x86): strong.
    let swap = build(32, |a| {
        a.mov(eax, dword_ptr(ecx))?;
        a.mov(dword_ptr(ecx), edx)?;
        a.ret()
    });
    assert_eq!(ret_with(32, &swap, &[], &unused).map(|r| r.kind), Some(ValueKind::Int));
}

#[test]
fn only_the_add_own_flags_make_it_scratch() {
    // `if (!n) return -1; return n - 1;` on a 64-bit `n`: the compare reads
    // `n` in another block — `n - 1` was computed for the exit.
    let ssa = build(64, |a| {
        let mut zero = a.create_label();
        a.cmp(rcx, 0)?;
        a.je(zero)?;
        a.lea(rax, qword_ptr(rcx - 1))?;
        a.ret()?;
        a.set_label(&mut zero)?;
        a.or(rax, -1)?;
        a.ret()
    });
    let r = ret_with(64, &ssa, &[], &demand(Demand::Unused));
    assert_eq!(shape(r), Some((ValueKind::Int, 8, Confidence::Hypothesis)));
    // `sub eax, 9; je ..; dec eax; jne ..` of a `switch`: the folded flags
    // of the `dec` itself — its value only survives.
    let switch = build(64, |a| {
        let mut out = a.create_label();
        a.mov(eax, ecx)?;
        a.sub(eax, 9)?;
        a.je(out)?;
        a.dec(eax)?;
        a.jne(out)?;
        a.mov(dword_ptr(rdx), 0)?;
        a.set_label(&mut out)?;
        a.ret()
    });
    assert_eq!(ret_with(64, &switch, &[], &demand(Demand::Unused)), None);
}

#[test]
fn a_narrow_write_over_a_zeroed_register_is_full_width() {
    let read = demand(Demand::Read);
    // MSVC's `return a != b;`: `xor eax, eax; cmp; setne al`.
    for bits in [64, 32] {
        let ssa = build(bits, |a| {
            a.xor(eax, eax)?;
            a.cmp(ecx, edx)?;
            a.setne(al)?;
            a.ret()
        });
        let r = ret_with(bits, &ssa, &[], &read);
        assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)), "{bits}");
    }
    // `setne al` over whatever `eax` held: a byte.
    let byte = build(64, |a| {
        a.cmp(ecx, edx)?;
        a.setne(al)?;
        a.ret()
    });
    assert_eq!(ret_with(64, &byte, &[], &read).map(|r| r.size), Some(1));
}

/// `return c ? g() : <leaf>;` with `g` a callee of signature `g`.
fn beside_call(zero: bool) -> SsaFunc {
    build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(G)?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        if zero {
            a.xor(eax, eax)?;
        } else {
            a.mov(eax, dword_ptr(rdx))?;
        }
        a.set_label(&mut exit)?;
        a.add(rsp, 0x28)?;
        a.ret()
    })
}

#[test]
fn a_lone_zero_beside_a_skipped_leaf_is_a_full_register() {
    let read = demand(Demand::Read);
    // `return p ? g(p) : NULL;` where `g`'s `void` is only inferred: the
    // zero says nothing of the width.
    let ssa = beside_call(true);
    let at = calls(&ssa)[0];
    let void = sig(64, None, Confidence::Hypothesis);
    assert_eq!(ret_with(64, &ssa, &[(at, &void)], &read).map(|r| r.size), Some(8));
    // `return 0;` alone: an `int`.
    let zero = build(64, |a| {
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_eq!(ret_with(64, &zero, &[], &read).map(|r| r.size), Some(4));
}

#[test]
fn a_confirmed_callee_return_gives_a_confirmed_width() {
    let read = demand(Demand::Read);
    let ssa = beside_call(false);
    let at = calls(&ssa)[0];
    let sure = sig(64, int(4, Confidence::Confirmed), Confidence::Confirmed);
    let r = ret_with(64, &ssa, &[(at, &sure)], &read);
    assert_eq!(shape(r), Some((ValueKind::Int, 4, Confidence::Confirmed)));
}

#[test]
fn widths_follow_a_kept_call_and_skip_a_grounded_void() {
    let read = demand(Demand::Read);
    // `/GS`: `mov eax, 1; call __security_check_cookie; ret` — the width
    // is the value's before the call.
    let kept = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.mov(eax, 1)?;
        a.call(G)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let at = calls(&kept)[0];
    let void = sig(64, None, Confidence::Confirmed);
    let hints = ReturnHints { kept: vec![at], ..read.clone() };
    assert_eq!(ret_with(64, &kept, &[(at, &void)], &hints).map(|r| r.size), Some(4));
    // `return c ? (free(p), x) : 5;` through the IAT: the grounded `void`
    // gives no width.
    let import = build(64, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(qword_ptr(rbx))?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        a.mov(eax, 5)?;
        a.set_label(&mut exit)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let at = calls(&import)[0];
    let hints = ReturnHints { void_grounded: vec![at], ..read };
    assert_eq!(ret_with(64, &import, &[], &hints).map(|r| r.size), Some(4));
}

#[test]
fn a_float_over_a_zeroed_xmm_register_is_a_float() {
    let hints =
        ReturnHints { demand: Demand::Unused, float_demand: Demand::Unknown, ..Default::default() };
    // MSVC's `float f(int i) { return (float)i; }`: `xorps` only breaks the
    // dependency on the old `xmm0`; the result is the four-byte lane.
    let cvtsi = build(64, |a| {
        a.xorps(xmm0, xmm0)?;
        a.cvtsi2ss(xmm0, ecx)?;
        a.ret()
    });
    let cvtsd = build(64, |a| {
        a.xorps(xmm0, xmm0)?;
        a.cvtsd2ss(xmm0, xmm1)?;
        a.ret()
    });
    let sqrt = build(64, |a| {
        a.xorps(xmm0, xmm0)?;
        a.sqrtss(xmm0, xmm1)?;
        a.ret()
    });
    for (name, ssa) in [("cvtsi2ss", &cvtsi), ("cvtsd2ss", &cvtsd), ("sqrtss", &sqrt)] {
        let r = ret_with(64, ssa, &[], &hints);
        assert_eq!(r.map(|r| (r.kind, r.size)), Some((ValueKind::Float, 4)), "{name}");
    }
    // `return (double)i;` over a zeroed register: the eight-byte lane.
    let cvt_double = build(64, |a| {
        a.xorps(xmm0, xmm0)?;
        a.cvtsi2sd(xmm0, ecx)?;
        a.ret()
    });
    let r = ret_with(64, &cvt_double, &[], &hints);
    assert_eq!(r.map(|r| (r.kind, r.size)), Some((ValueKind::Float, 8)));
}

#[test]
fn a_high_lane_load_is_no_load_of_the_low_lane() {
    let hints =
        ReturnHints { demand: Demand::Unused, float_demand: Demand::Unknown, ..Default::default() };
    // `movhpd xmm0, [m]` over a computed product, the pair then read by a
    // packed sum: the low lane is still the product, computed and read —
    // not a loaded value (the load is the high lane).
    let ssa = build(64, |a| {
        a.mulsd(xmm0, xmm1)?;
        a.movhpd(xmm0, qword_ptr(rcx))?;
        a.movapd(xmm3, xmm0)?;
        a.addpd(xmm3, xmm2)?;
        a.movupd(xmmword_ptr(rdx), xmm3)?;
        a.ret()
    });
    let r = ret_with(64, &ssa, &[], &hints);
    assert_eq!(r.map(|r| (r.kind, r.size)), Some((ValueKind::Float, 8)));
    // A high-byte write (`ah`, as `fnstsw ax; test ah, 44h` of a float
    // compare) is still the written value: tested, it was computed for the
    // test, and nobody reading the result leaves no integer.
    let high_byte = build(32, |a| {
        let mut skip = a.create_label();
        a.mov(ah, byte_ptr(ecx))?;
        a.test(ah, 0x44)?;
        a.jne(skip)?;
        a.mov(dword_ptr(edx), 0)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    assert_eq!(ret_with(32, &high_byte, &[], &demand(Demand::Unused)), None);
}

/// `if (x != y) *p = 0;` by `lahf; test ah, 44h`: the passes answer the test
/// from `x` and `y`, and the byte of the flags is left in `ah` unread.
#[test]
fn the_flags_in_ah_are_no_result() {
    let ssa = build(32, |a| {
        let mut skip = a.create_label();
        a.ucomisd(xmm1, xmm2)?;
        a.lahf()?;
        a.test(ah, 0x44)?;
        a.jnp(skip)?;
        a.mov(dword_ptr(edx), 0)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    assert_eq!(ret_with(32, &ssa, &[], &demand(Demand::Unused)), None);
}

#[test]
fn x64_xmm0_values_that_are_no_own_evidence() {
    let hints =
        ReturnHints { demand: Demand::Unused, float_demand: Demand::Unknown, ..Default::default() };
    // `void f(double x, double *o) { *o = x * x; }`: stored only.
    let stored = build(64, |a| {
        a.mulsd(xmm0, xmm0)?;
        a.movsd_2(qword_ptr(rdx), xmm0)?;
        a.ret()
    });
    // A loaded `double` moved into `xmm0` by a register move, then
    // compared (the NaN check of `luaH_newkey` through `xmm1`).
    let moved = build(64, |a| {
        let mut skip = a.create_label();
        a.movsd_2(xmm1, qword_ptr(rdx))?;
        a.movsd_2(xmm0, xmm1)?;
        a.ucomisd(xmm0, xmm0)?;
        a.jp(skip)?;
        a.mov(dword_ptr(rcx), 0)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    // `jmp g` with `g`'s signature not known: the product is `g`'s first
    // float argument as likely as a result.
    let tail = build(64, |a| {
        a.mulsd(xmm0, xmm1)?;
        a.jmp(G)
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&tail, &abi, budget()).value;
    let at = vect_decomp::tail_targets(&tail, &frame)[0].0;
    let unknown = Signature::bottom(&abi);
    // An `__m128d` sum of two whole blocks.
    let packed = build(64, |a| {
        a.movapd(xmm0, xmmword_ptr(rcx))?;
        a.addpd(xmm0, xmmword_ptr(rdx))?;
        a.ret()
    });
    for (name, ssa, callees) in [
        ("stored", &stored, &[][..]),
        ("moved", &moved, &[][..]),
        ("tail", &tail, &[(at, &unknown)][..]),
        ("packed", &packed, &[][..]),
    ] {
        assert_eq!(ret_with(64, ssa, callees, &hints), None, "{name}");
    }
    // A packed sum over a scalar lane (`movsd` loads eight bytes): the
    // low lane is the `double`.
    let scalar = build(64, |a| {
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.addpd(xmm0, xmm1)?;
        a.ret()
    });
    let r = ret_with(64, &scalar, &[], &hints).expect("scalar lane");
    assert_eq!((r.kind, r.size), (ValueKind::Float, 8));
}

#[test]
fn a_high_word_moved_through_registers_or_less_a_word_is_still_a_high_word() {
    let read = demand(Demand::Read);
    let size = |ssa: &SsaFunc| ret_with(32, ssa, &[], &read).map(|r| r.size);
    // `mul; mov ecx, edx; ..; mov edx, ecx`: the high word parked in `ecx`
    // while `edx` serves something else, then put back — read by its low
    // word from `ecx`'s slot, it is the word `mul` wrote.
    let parked = build(32, |a| {
        a.mov(eax, ecx)?;
        a.mul(edx)?;
        a.mov(ecx, edx)?;
        a.mov(edx, dword_ptr(esp + 4))?;
        a.add(eax, dword_ptr(edx))?;
        a.mov(edx, ecx)?;
        a.ret()
    });
    assert_eq!(size(&parked), Some(8), "parked");
    // `mul; sub edx, esi`: the high word of a wider difference.
    let less = build(32, |a| {
        a.mov(eax, ecx)?;
        a.mul(edx)?;
        a.sub(edx, esi)?;
        a.ret()
    });
    assert_eq!(size(&less), Some(8), "sub");
    // The walk is a few steps deep: three register moves are followed, a
    // fourth is past the cap and no evidence of a high word.
    let hops = |n: usize| {
        build(32, move |a| {
            a.mov(eax, ecx)?;
            a.mul(edx)?;
            let regs = [ecx, esi, edi, ebx];
            let mut from = edx;
            for &r in &regs[..n - 1] {
                a.mov(r, from)?;
                from = r;
            }
            a.mov(edx, from)?;
            a.ret()
        })
    };
    assert_eq!(size(&hops(3)), Some(8), "three moves");
    assert_eq!(size(&hops(4)), Some(4), "four moves");
}
