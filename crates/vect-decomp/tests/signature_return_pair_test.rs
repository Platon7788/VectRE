//! The width of a return beyond a product's upper word: x86 `edx:eax`
//! computed as one 64-bit value by a double-word operation (a carry chain,
//! a double shift, adjacent loads); a register write that reads nothing
//! (`or eax, -1`); and on x64 the width the callers take of `rax` — all of
//! it, or the low dword alone.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, HighHalf, ReadWidth, Return, ReturnHints, ValueKind,
    analyze_frame, caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = common::ORIGIN + 0x1000;
const G32: u64 = ORIGIN32 + 0x1000;

type Shape = Option<(ValueKind, u16, Confidence)>;

fn shape(r: Option<Return>) -> Shape {
    r.map(|r| (r.kind, r.size, r.confidence))
}

fn site(ssa: &SsaFunc, bits: u32) -> CallerSite {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let at = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    caller_site(ssa, &frame, &abi, at).expect("site")
}

fn sig_with(bits: u32, ssa: &SsaFunc, callers: &[CallerSite], hints: &ReturnHints) -> Shape {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    shape(infer_signature_with(ssa, &frame, &abi, &[], callers, hints, budget()).value.ret)
}

/// A caller of `G`/`G32` reading the result by `op`: `if (g() <op>) *p =
/// 1; return 0;`.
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

/// Some callers seen (an exported function), the result needed.
fn some_callers() -> ReturnHints {
    ReturnHints { demand: Demand::Read, ..Default::default() }
}

/// A visible reader of `eax` alone.
fn eax_reader() -> [CallerSite; 1] {
    [site(&reader(32, |a| a.cmp(eax, 1000)), 32)]
}

#[test]
fn x86_a_double_word_operation_writes_the_high_half() {
    // Without the rule each came out `Int:4 Confirmed` by a reader of `eax`
    // alone; `edx:eax` computed is eight bytes, a guess until a reader of
    // `edx`.
    let wide = Some((ValueKind::Int, 8, Confidence::Hypothesis));
    let reads = eax_reader();
    // `__aullshr`: `shrd eax, edx, cl; shr edx, cl` beside `mov eax, edx;
    // xor edx, edx` and `xor eax, eax; xor edx, edx`.
    let aullshr = build(32, |a| {
        let (mut zero, mut more) = (a.create_label(), a.create_label());
        a.cmp(cl, 64)?;
        a.jae(zero)?;
        a.cmp(cl, 32)?;
        a.jae(more)?;
        a.shrd(eax, edx, cl)?;
        a.shr(edx, cl)?;
        a.ret()?;
        a.set_label(&mut more)?;
        a.mov(eax, edx)?;
        a.xor(edx, edx)?;
        a.and(cl, 31)?;
        a.shr(eax, cl)?;
        a.ret()?;
        a.set_label(&mut zero)?;
        a.xor(eax, eax)?;
        a.xor(edx, edx)?;
        a.ret()
    });
    assert_eq!(sig_with(32, &aullshr, &reads, &some_callers()), wide, "__aullshr");
    // `__int64 sub(__int64 a, __int64 b) { return a - b; }`: `sub; sbb`.
    let sub = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.sub(eax, dword_ptr(esp + 0x0C))?;
        a.sbb(edx, dword_ptr(esp + 0x10))?;
        a.ret()
    });
    assert_eq!(sig_with(32, &sub, &reads, &some_callers()), wide, "sub sbb");
    // `__aullrem`'s tail: `neg edx; neg eax; sbb edx, 0`.
    let neg = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.neg(edx)?;
        a.neg(eax)?;
        a.sbb(edx, 0)?;
        a.ret()
    });
    assert_eq!(sig_with(32, &neg, &reads, &some_callers()), wide, "neg neg sbb");
    // `luaV_idiv`'s `return intop(-, 0, m)`: negated in `esi:edi`, moved.
    let moved = build(32, |a| {
        a.push(esi)?;
        a.push(edi)?;
        a.mov(edi, dword_ptr(esp + 0x0C))?;
        a.mov(esi, dword_ptr(esp + 0x10))?;
        a.neg(edi)?;
        a.adc(esi, 0)?;
        a.neg(esi)?;
        a.mov(eax, edi)?;
        a.mov(edx, esi)?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.ret()
    });
    assert_eq!(sig_with(32, &moved, &reads, &some_callers()), wide, "neg adc neg, moved");
    // `-Od` `return j;` of a 64-bit local: `mov eax, [ebp-8]; mov edx,
    // [ebp-4]` (`hash_search`).
    let local = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 8)?;
        a.mov(eax, dword_ptr(ebp - 8))?;
        a.mov(edx, dword_ptr(ebp - 4))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    assert_eq!(sig_with(32, &local, &reads, &some_callers()), wide, "adjacent loads");
}

#[test]
fn x86_an_edx_not_paired_with_eax_is_no_high_half() {
    // Each half on its own: shifts of two words (no bits cross), a borrow
    // from a register `eax` is not computed from, a load not above `eax`'s.
    let word = Some((ValueKind::Int, 4, Confidence::Confirmed));
    let reads = eax_reader();
    let shifts = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.shr(eax, cl)?;
        a.shr(edx, cl)?;
        a.ret()
    });
    assert_eq!(sig_with(32, &shifts, &reads, &some_callers()), word, "two shifts");
    let borrow = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.cmp(ecx, 5)?;
        a.sbb(edx, edx)?;
        a.ret()
    });
    assert_eq!(sig_with(32, &borrow, &reads, &some_callers()), word, "foreign borrow");
    // review a84fc72a #1: the borrow of an instruction that does not compute
    // `eax`'s own word — a bare `cmp` of the register `eax` copies (`edx =
    // -(ecx < 5)`), a `sub` on the register `eax` is computed from.
    let copied = build(32, |a| {
        a.mov(eax, ecx)?;
        a.cmp(ecx, 5)?;
        a.sbb(edx, edx)?;
        a.ret()
    });
    assert_eq!(sig_with(32, &copied, &reads, &some_callers()), word, "cmp of a copied register");
    let beside = build(32, |a| {
        a.lea(eax, dword_ptr(ecx + 1))?;
        a.sub(ecx, ebx)?;
        a.sbb(edx, edx)?;
        a.ret()
    });
    assert_eq!(sig_with(32, &beside, &reads, &some_callers()), word, "sub beside eax's lea");
    let apart = build(32, |a| {
        a.mov(eax, dword_ptr(ecx))?;
        a.mov(edx, dword_ptr(ecx + 8))?;
        a.ret()
    });
    assert_eq!(sig_with(32, &apart, &reads, &some_callers()), word, "loads apart");
}

#[test]
fn x86_a_pair_walk_past_its_budget_proves_nothing() {
    // review a84fc72a #3: a `-Od` switch of `arms` cases, each loading
    // `eax` and `edx` of its own (`mov eax, [ebp-8]; mov edx, [ebp-14h]`,
    // not the word above): K-argument φs at the epilogue, the low half
    // walked once for the exit, no more than its budget. Walked whole, the
    // loads are apart — the word; past the budget the walk proves nothing
    // either way — a high half not confirmed, never the word confirmed.
    let reads = eax_reader();
    let switch = |arms: u32| {
        build(32, |a| {
            let mut out = a.create_label();
            let mut labels: Vec<CodeLabel> = (0..arms).map(|_| a.create_label()).collect();
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.sub(esp, 0x20)?;
            for (i, l) in labels.iter().enumerate() {
                a.cmp(ecx, i as i32)?;
                a.je(*l)?;
            }
            a.xor(eax, eax)?;
            a.xor(edx, edx)?;
            a.jmp(out)?;
            for l in &mut labels {
                a.set_label(l)?;
                a.mov(eax, dword_ptr(ebp - 8))?;
                a.mov(edx, dword_ptr(ebp - 0x14))?;
                a.jmp(out)?;
            }
            a.set_label(&mut out)?;
            a.mov(esp, ebp)?;
            a.pop(ebp)?;
            a.ret()
        })
    };
    let word = Some((ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(sig_with(32, &switch(8), &reads, &some_callers()), word, "8 arms");
    let r = sig_with(32, &switch(300), &reads, &some_callers());
    assert_eq!(r, Some((ValueKind::Int, 8, Confidence::Hypothesis)), "300 arms");
}

#[test]
fn a_register_write_that_reads_nothing_reads_no_result() {
    // `call lua_xmove; or eax, -1; ret` (`return -1;` after a `void` call)
    // and `call luaF_getlocalname; ..; or edx, -1`: MSVC's short `mov r, -1`
    // read the callee's `eax`/`edx` — `Int:1 Confirmed` for a `void`,
    // `Int:8 Confirmed` for a pointer. `and r, 0` likewise; `or eax, 1`
    // reads it.
    for bits in [32, 64] {
        let lo = |op: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
            site(
                &build(bits, |a| {
                    if bits == 64 {
                        a.sub(rsp, 0x28)?;
                        a.call(G)?;
                        op(a)?;
                        a.add(rsp, 0x28)?;
                    } else {
                        a.call(G32)?;
                        op(a)?;
                    }
                    a.ret()
                }),
                bits,
            )
        };
        let all_ones = lo(|a| a.or(eax, -1));
        assert_eq!(all_ones.ret_lo, HighHalf::Unused, "{bits}: {all_ones:?}");
        assert_eq!(all_ones.ret_used, None, "{bits}: {all_ones:?}");
        let zero = lo(|a| a.and(eax, 0));
        assert_eq!(zero.ret_used, None, "{bits}: {zero:?}");
        let one = lo(|a| a.or(eax, 1));
        assert_eq!(one.ret_used, Some(ValueKind::Int), "{bits}: {one:?}");
    }
    let hi = site(
        &build(32, |a| {
            a.call(G32)?;
            a.mov(dword_ptr(ebx), eax)?;
            a.or(edx, -1)?;
            a.mov(dword_ptr(ebx + 4), edx)?;
            a.xor(eax, eax)?;
            a.ret()
        }),
        32,
    );
    assert_eq!(hi.ret_hi, HighHalf::Unused, "{hi:?}");
    assert_eq!(hi.ret_lo, HighHalf::Read, "{hi:?}");
}

#[test]
fn x64_the_callers_width_of_rax_decides_eight_bytes() {
    // `lu_mem traversetable(..) { return 1 + h->alimit + 2 * size; }`: a
    // 32-bit `lea` zero-extends, and the caller adds all of `rax` (`add rsi,
    // rax`, through the φ beside `xor eax, eax`) — eight bytes, not the
    // `Int:4 Confirmed` of the own write.
    let lea = build(64, |a| {
        a.lea(eax, dword_ptr(rcx + rdx * 2 + 1))?;
        a.ret()
    });
    let adds = build(64, |a| {
        let (mut z, mut join) = (a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(z)?;
        a.call(G)?;
        a.jmp(join)?;
        a.set_label(&mut z)?;
        a.xor(eax, eax)?;
        a.set_label(&mut join)?;
        a.add(rsi, rax)?;
        a.mov(qword_ptr(rbx), rsi)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let whole = site(&adds, 64);
    assert!(whole.ret_full && !whole.ret_dword, "{whole:?}");
    let cmp32 = site(&reader(64, |a| a.cmp(eax, 1000)), 64);
    assert!(!cmp32.ret_full && cmp32.ret_dword, "{cmp32:?}");
    // `lea ecx, [rax+1]` adds in 64 bits and keeps the low dword: four bytes.
    let lea_reader = site(
        &reader(64, |a| {
            a.lea(ecx, dword_ptr(rax + 1))?;
            a.test(ecx, ecx)
        }),
        64,
    );
    assert!(!lea_reader.ret_full && lea_reader.ret_dword, "{lea_reader:?}");
    // `lea ebp, [rdi+rax]` (an `IntMult(rax, 1)` under the sum) likewise.
    let lea_sum = site(
        &reader(64, |a| {
            a.lea(ebp, dword_ptr(rdi + rax))?;
            a.test(ebp, ebp)
        }),
        64,
    );
    assert!(!lea_sum.ret_full && lea_sum.ret_dword, "{lea_sum:?}");
    // `mov rcx, rax; call h`: all of `rax` handed on to a call, which takes
    // no register input in SSA — no evidence of eight bytes: Win64 leaves a
    // 32-bit argument's upper half undefined (review a84fc72a #8: was
    // `ret_full`, `Int:8 Confirmed` for an `int`); nor of four: a 64-bit
    // argument takes all of it (review 3c504270 #2: was `ret_dword`).
    let passer = site(
        &build(64, |a| {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
            a.mov(rcx, rax)?;
            a.call(G + 0x100)?;
            a.xor(eax, eax)?;
            a.add(rsp, 0x28)?;
            a.ret()
        }),
        64,
    );
    assert!(!passer.ret_full && !passer.ret_dword, "{passer:?}");
    let eight = Some((ValueKind::Int, 8, Confidence::Confirmed));
    assert_eq!(sig_with(64, &lea, std::slice::from_ref(&whole), &some_callers()), eight);
    let word = Some((ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(sig_with(64, &lea, std::slice::from_ref(&cmp32), &some_callers()), word);
    // `int lua_gettop(L) { return cast_int(L->top - (L->ci->func + 1)); }`:
    // computed in 64-bit registers and left whole in `rax`; its readers take
    // `eax` — eight bytes they do not confirm (was `Int:8 Confirmed`). A
    // reader of all of `rax` does.
    let gettop = build(64, |a| {
        a.mov(rdx, qword_ptr(rcx + 0x20))?;
        a.mov(rax, qword_ptr(rcx + 0x10))?;
        a.sub(rax, qword_ptr(rdx))?;
        a.sub(rax, 0x10)?;
        a.sar(rax, 4)?;
        a.ret()
    });
    let guess = Some((ValueKind::Int, 8, Confidence::Hypothesis));
    assert_eq!(sig_with(64, &gettop, std::slice::from_ref(&cmp32), &some_callers()), guess);
    let cmp64 = site(&reader(64, |a| a.cmp(rax, 1000)), 64);
    assert_eq!(sig_with(64, &gettop, &[cmp32.clone(), cmp64], &some_callers()), eight);
    // A reader handing all of `rax` on confirms no eight bytes beside the
    // low dword of another, nor alone.
    assert_eq!(passer.ret_lo, HighHalf::Read, "{passer:?}");
    assert_eq!(sig_with(64, &gettop, &[cmp32, passer.clone()], &some_callers()), guess);
    assert_eq!(sig_with(64, &gettop, std::slice::from_ref(&passer), &some_callers()), guess);
    // The `lu_mem` `lea eax, ..` read only so: no width proven (review
    // 3c504270 #2: was `Int:4 Confirmed`).
    let unproven = Some((ValueKind::Int, 4, Confidence::Hypothesis));
    assert_eq!(sig_with(64, &lea, std::slice::from_ref(&passer), &some_callers()), unproven);
    // Beside a reader of the low dword: still a reader nobody sees the take
    // of — no four bytes proven either.
    let cmp32 = site(&reader(64, |a| a.cmp(eax, 1000)), 64);
    assert_eq!(sig_with(64, &lea, &[cmp32.clone(), passer], &some_callers()), unproven);
    // `size_t g(o) { return f(o) + 8; }`: `call f; add rax, 8; ret` — the
    // caller's own 64-bit result, all of `rax` read (was `ret_dword`, `Int:4
    // Confirmed` for the `lea eax` callee).
    let adds = site(
        &build(64, |a| {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
            a.add(rax, 8)?;
            a.add(rsp, 0x28)?;
            a.ret()
        }),
        64,
    );
    assert!(adds.ret_full && !adds.ret_dword, "{adds:?}");
    assert_eq!(sig_with(64, &lea, std::slice::from_ref(&adds), &some_callers()), eight);
    // `return f(o) + 8;` of an `int`: `add eax, 8` — the low dword.
    let adds32 = site(
        &build(64, |a| {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
            a.add(eax, 8)?;
            a.add(rsp, 0x28)?;
            a.ret()
        }),
        64,
    );
    assert!(!adds32.ret_full && adds32.ret_dword, "{adds32:?}");
    assert_eq!(sig_with(64, &lea, &[adds32, cmp32], &some_callers()), word);
}

#[test]
fn x86_an_edx_handed_on_through_a_phi_is_forwarded() {
    // `-Od` `luaH_getn`: `return hash_search(t, j);` beside `xor edx, edx;
    // mov eax, [ebp-4]` of the other `return`s, both into one epilogue: the
    // callee's `edx` reaches the `Return` behind the φ — handed on, not
    // ignored (every caller "ignoring" `edx` narrowed the callee's
    // `lua_Unsigned` to `Int:4 Confirmed`).
    let f = build(32, |a| {
        let (mut z, mut out) = (a.create_label(), a.create_label());
        a.test(ecx, ecx)?;
        a.je(z)?;
        a.call(G32)?;
        a.jmp(out)?;
        a.set_label(&mut z)?;
        a.xor(eax, eax)?;
        a.xor(edx, edx)?;
        a.set_label(&mut out)?;
        a.ret()
    });
    let s = site(&f, 32);
    assert_eq!((s.ret_lo, s.ret_hi), (HighHalf::Forwarded, HighHalf::Forwarded), "{s:?}");
}

#[test]
fn x86_a_callee_keeping_edx_returns_no_high_half() {
    // `/LTCG` `static GCObject **getgclist(GCObject *o)` leaves `edx` alone,
    // and its callers keep a pointer there across the call (`push edx; call
    // getgclist; mov esi, eax; add esp, 4; mov al, [edx+5]`): reading their
    // own `edx` made the pointer `Int:8 Confirmed`.
    let caller = build(32, |a| {
        a.push(edx)?;
        a.call(G32)?;
        a.add(esp, 4)?;
        a.mov(ecx, dword_ptr(edx + 5))?;
        a.add(eax, ecx)?;
        a.mov(dword_ptr(ebx), eax)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let reads = [site(&caller, 32)];
    assert_eq!(reads[0].ret_hi, HighHalf::Read, "{:?}", reads[0]);
    let keeps = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.add(eax, 8)?;
        a.ret()
    });
    // The word — a guess: the reader's `edx` may as well be a high half
    // passed through in `edx` (`kept_edx`, review a84fc72a #6).
    let word = Some((ValueKind::Int, 4, Confidence::Hypothesis));
    assert_eq!(sig_with(32, &keeps, &reads, &some_callers()), word);
    // A callee writing `edx`: the reader's `edx` is the high half.
    let writes = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, 5)?;
        a.ret()
    });
    let wide = Some((ValueKind::Int, 8, Confidence::Confirmed));
    assert_eq!(sig_with(32, &writes, &reads, &some_callers()), wide);
}

#[test]
fn x64_the_readers_behind_a_forwarder_decide_eight_bytes_too() {
    // `-Od` `propagatemark`: `return traversetable(g, h);` — no caller of
    // `traversetable` reads `rax`; the readers behind the forwarder add all
    // of it ([`ReturnHints::read_width`]): eight bytes, not the own `mov
    // eax, ..` (`Int:4 Confirmed`).
    let lea = build(64, |a| {
        a.lea(eax, dword_ptr(rcx + rdx * 2 + 1))?;
        a.ret()
    });
    let behind = |read_width| ReturnHints { read_width, ..some_callers() };
    let eight = Some((ValueKind::Int, 8, Confidence::Confirmed));
    assert_eq!(sig_with(64, &lea, &[], &behind(ReadWidth::Full)), eight);
    let word = Some((ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(sig_with(64, &lea, &[], &behind(ReadWidth::Dword)), word);
    // An own 64-bit `int` the readers behind take the low dword of: eight
    // bytes not confirmed.
    let gettop = build(64, |a| {
        a.mov(rax, qword_ptr(rcx + 0x10))?;
        a.sub(rax, qword_ptr(rcx + 0x18))?;
        a.sar(rax, 4)?;
        a.ret()
    });
    let guess = Some((ValueKind::Int, 8, Confidence::Hypothesis));
    assert_eq!(sig_with(64, &gettop, &[], &behind(ReadWidth::Dword)), guess);
}
