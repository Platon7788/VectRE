//! Review b936bcd4: a `Confirmed` return rests only on proven facts, and the
//! default is the unseen. x64: a call's `rax` counts as read by the low
//! dword alone only where every use is proven to take no more — handed
//! also to the caller's own exit, to a call's argument register (through a
//! copy, a φ, a callee-saved register), or to a tail, it proves no width.
//! x86: an exit's `edx` is computed by the function only where value
//! numbering proves it is not the entry `edx` — brought back through
//! another register, or from a save slot the frame cannot place, it may be
//! the caller's own.
mod common;
use common::{ORIGIN, ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::signature::ret_proof_violations;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, HighHalf, Param, ParamLoc, ReadWidth, Return, ReturnHints,
    Signature, SiteHints, ValueKind, analyze_frame, caller_site, caller_sites_kept,
    infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = ORIGIN + 0x1000;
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

fn infer(bits: u32, ssa: &SsaFunc, callers: &[CallerSite], hints: &ReturnHints) -> Signature {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    infer_signature_with(ssa, &frame, &abi, &[], callers, hints, budget()).value
}

fn read() -> ReturnHints {
    ReturnHints { demand: Demand::Read, ..Default::default() }
}

/// `lu_mem traversetable(..)`: `lea eax, [rcx+rdx*2+1]; ret`.
fn lea32() -> SsaFunc {
    build(64, |a| {
        a.lea(eax, dword_ptr(rcx + rdx * 2 + 1))?;
        a.ret()
    })
}

/// x64 `sub rsp, 28h; call g; <body>; add rsp, 28h; <end>`.
fn x64_caller(
    body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    tail: bool,
) -> CallerSite {
    site(
        &build(64, |a| {
            a.sub(rsp, 0x28)?;
            a.call(G)?;
            body(a)?;
            a.add(rsp, 0x28)?;
            if tail { a.jmp(G + 0x200) } else { a.ret() }
        }),
        64,
    )
}

const INT4_HYPOTHESIS: Shape = Some((ValueKind::Int, 4, Confidence::Hypothesis));

/// The callee `lea32` with `callers` alone (no walk beyond them).
fn lea_with(callers: &[CallerSite], hints: &ReturnHints) -> Signature {
    let s = infer(64, &lea32(), callers, hints);
    assert!(ret_proof_violations(&s, 64).is_empty(), "{s:?}");
    s
}

#[test]
fn x64_a_dword_reader_also_handing_rax_to_the_exit_proves_no_width_by_itself() {
    // Scenario A: `size_t g(T *o) { size_t n = f(o); o->cnt = (int)n;
    // return n; }` — `call f; mov [rbx], eax; ret`: one dword cut by `g`
    // itself, and the value handed whole to `g`'s own caller (review
    // b936bcd4: was `f` `Int:4 Confirmed`). The own read is the dword
    // (`ret_dword`); what is handed on, only the walk over `g`'s callers
    // proves (review 01646f1a #6).
    let a = x64_caller(|a| a.mov(dword_ptr(rbx), eax), false);
    assert_eq!(a.ret_lo, HighHalf::Read, "{a:?}");
    assert!(a.ret_dword && !a.ret_full && a.ret_handed, "{a:?}");
    assert_eq!(shape(lea_with(std::slice::from_ref(&a), &read()).ret), INT4_HYPOTHESIS);
    // The walk proving the dword above `g` (every reader up there takes
    // the low dword alone): four bytes, proven; one unseen up there: none.
    let walked = |w: ReadWidth| ReturnHints { read_width: w, ..read() };
    let s = lea_with(std::slice::from_ref(&a), &walked(ReadWidth::Dword));
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)), "{s:?}");
    let s = lea_with(std::slice::from_ref(&a), &walked(ReadWidth::Unproven));
    assert_eq!(shape(s.ret), INT4_HYPOTHESIS, "{s:?}");
    // The same through a φ at the exit: `if (c) { n = f(); o->cnt = n; }
    // else n = 0; return n;`.
    let phi = site(
        &build(64, |a| {
            let (mut other, mut exit) = (a.create_label(), a.create_label());
            a.sub(rsp, 0x28)?;
            a.test(edx, edx)?;
            a.je(other)?;
            a.call(G)?;
            a.mov(dword_ptr(rbx), eax)?;
            a.jmp(exit)?;
            a.set_label(&mut other)?;
            a.xor(eax, eax)?;
            a.set_label(&mut exit)?;
            a.add(rsp, 0x28)?;
            a.ret()
        }),
        64,
    );
    assert!(phi.ret_dword && !phi.ret_full && phi.ret_handed, "{phi:?}");
    assert_eq!(shape(lea_with(std::slice::from_ref(&phi), &read()).ret), INT4_HYPOTHESIS);
    // `g`'s own readers seen to add all of `rax` (the walk behind the
    // handing reader: `ReadWidth::Full`): eight bytes, proven.
    let full = ReturnHints { read_width: ReadWidth::Full, ..read() };
    let s = lea_with(std::slice::from_ref(&a), &full);
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
    // Read alone, the dword stands proven.
    let low = x64_caller(
        |a| {
            a.mov(dword_ptr(rbx), eax)?;
            a.xor(eax, eax)
        },
        false,
    );
    assert!(low.ret_dword && !low.ret_handed, "{low:?}");
    let s = lea_with(std::slice::from_ref(&low), &read());
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 4, Confidence::Confirmed)), "{s:?}");
}

#[test]
fn x64_a_dword_reader_also_handing_rax_to_an_argument_proves_no_width() {
    // Scenario B: `call f; mov rcx, rax; mov [rbx], ecx; call h` — the copy
    // read as a dword, and handed whole to `h`, which may read all of
    // `rcx` (a `size_t` argument).
    let b = x64_caller(
        |a| {
            a.mov(rcx, rax)?;
            a.mov(dword_ptr(rbx), ecx)?;
            a.call(G + 0x100)?;
            a.xor(eax, eax)
        },
        false,
    );
    assert!(!b.ret_dword && !b.ret_full, "{b:?}");
    assert_eq!(shape(lea_with(std::slice::from_ref(&b), &read()).ret), INT4_HYPOTHESIS);
    // Every argument register, a callee-saved copy handed on later, the
    // value itself beside a copy of it, and a tail.
    // A φ of the call's `rax` in `rcx`, cut to its low dword and live in
    // `rcx` at `h` (a plain copy is folded away and left unused).
    let phi = site(
        &build(64, |a| {
            let (mut zero, mut join) = (a.create_label(), a.create_label());
            a.sub(rsp, 0x28)?;
            a.test(edi, edi)?;
            a.je(zero)?;
            a.call(G)?;
            a.mov(rcx, rax)?;
            a.jmp(join)?;
            a.set_label(&mut zero)?;
            a.xor(ecx, ecx)?;
            a.set_label(&mut join)?;
            a.mov(dword_ptr(rbx), ecx)?;
            a.call(G + 0x100)?;
            a.xor(eax, eax)?;
            a.add(rsp, 0x28)?;
            a.ret()
        }),
        64,
    );
    let variants: Vec<(&str, CallerSite)> = vec![
        ("a phi into rcx", phi),
        (
            "lea rcx, [rax+8]",
            x64_caller(
                |a| {
                    a.lea(rcx, qword_ptr(rax + 8))?;
                    a.mov(dword_ptr(rbx), ecx)?;
                    a.call(G + 0x100)?;
                    a.xor(eax, eax)
                },
                false,
            ),
        ),
        (
            "rdx",
            x64_caller(
                |a| {
                    a.mov(rdx, rax)?;
                    a.mov(dword_ptr(rbx), eax)?;
                    a.call(G + 0x100)?;
                    a.xor(eax, eax)
                },
                false,
            ),
        ),
        (
            "r8",
            x64_caller(
                |a| {
                    a.mov(r8, rax)?;
                    a.mov(dword_ptr(rbx), r8d)?;
                    a.call(G + 0x100)?;
                    a.xor(eax, eax)
                },
                false,
            ),
        ),
        (
            "r9 through rsi",
            x64_caller(
                |a| {
                    a.mov(rsi, rax)?;
                    a.mov(dword_ptr(rbx), esi)?;
                    a.call(G + 0x100)?;
                    a.mov(r9, rsi)?;
                    a.call(G + 0x180)?;
                    a.xor(eax, eax)
                },
                false,
            ),
        ),
        (
            "rcx to a tail",
            x64_caller(
                |a| {
                    a.mov(rcx, rax)?;
                    a.mov(dword_ptr(rbx), eax)
                },
                true,
            ),
        ),
    ];
    for (what, s) in variants {
        assert!(!s.ret_dword && !s.ret_full, "{what}: {s:?}");
        assert_eq!(
            shape(lea_with(std::slice::from_ref(&s), &read()).ret),
            INT4_HYPOTHESIS,
            "{what}"
        );
    }
    // A 32-bit copy into the argument (`mov ecx, eax` zero-extends): the
    // callee gets four bytes of `rax`, no more.
    let arg32 = x64_caller(
        |a| {
            a.mov(ecx, eax)?;
            a.call(G + 0x100)?;
            a.xor(eax, eax)
        },
        false,
    );
    assert!(arg32.ret_dword, "{arg32:?}");
}

#[test]
fn x64_a_slot_rebuild_hands_the_old_bytes_on() {
    // `mov al, 1` keeps bytes 1..7 of the call's `rax` (Intel SDM / AMD APM:
    // an 8-bit write leaves the rest of the register): what takes the new
    // `rax` takes them. Stored whole — all of `rax`; returned — handed on,
    // nothing proven; cut to its low dword — the low dword.
    let stored = x64_caller(
        |a| {
            a.mov(dword_ptr(rsi), eax)?;
            a.mov(al, 1)?;
            a.mov(qword_ptr(rbx), rax)?;
            a.xor(eax, eax)
        },
        false,
    );
    assert!(stored.ret_full, "{stored:?}");
    let returned = x64_caller(
        |a| {
            a.mov(dword_ptr(rsi), eax)?;
            a.mov(al, 1)
        },
        false,
    );
    // Returned: bytes 1..7 handed to the caller's own callers — the own
    // read a dword, the rest for the walk above to prove.
    assert!(returned.ret_dword && returned.ret_handed && !returned.ret_full, "{returned:?}");
    assert_eq!(
        shape(lea_with(std::slice::from_ref(&returned), &read()).ret),
        INT4_HYPOTHESIS,
        "{returned:?}"
    );
    let cut = x64_caller(
        |a| {
            a.mov(dword_ptr(rsi), eax)?;
            a.mov(al, 1)?;
            a.mov(dword_ptr(rbx), eax)?;
            a.xor(eax, eax)
        },
        false,
    );
    assert!(cut.ret_dword && !cut.ret_handed, "{cut:?}");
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

fn x86(ssa: &SsaFunc) -> Signature {
    let s = infer(32, ssa, &[keeper()], &read());
    assert!(ret_proof_violations(&s, 32).is_empty(), "{s:?}");
    s
}

fn not_confirmed(what: &str, s: &Signature) {
    assert_ne!(s.ret.map(|r| r.confidence), Some(Confidence::Confirmed), "{what}: {s:?}");
}

#[test]
fn x86_an_edx_brought_back_through_another_register_is_the_caller_s() {
    // Finding 2: `int f(S*)` preserving `edx` through `esi` (Watcom-style):
    // `push esi; mov esi, edx; mov edx, [esp+8]; mov eax, [edx]; mov edx,
    // esi; pop esi; ret`. The rebuild `Piece(SubPiece(rdx0, 4),
    // SubPiece(rdx0, 0))` counted as an own write: `Int:8 Confirmed`.
    let through_esi = build(32, |a| {
        a.push(esi)?;
        a.mov(esi, edx)?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.mov(eax, dword_ptr(edx))?;
        a.mov(edx, esi)?;
        a.pop(esi)?;
        a.ret()
    });
    let s = x86(&through_esi);
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 4, Confidence::Hypothesis)), "{s:?}");
    // Through two registers, and through `ecx` on one path of two.
    let through_two = build(32, |a| {
        a.mov(ecx, edx)?;
        a.mov(eax, ecx)?;
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(edx, eax)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    not_confirmed("two registers", &x86(&through_two));
    let one_path = build(32, |a| {
        let mut done = a.create_label();
        a.mov(ecx, edx)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.test(eax, eax)?;
        a.je(done)?;
        a.mov(edx, dword_ptr(eax))?;
        a.mov(edx, ecx)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    not_confirmed("one path", &x86(&one_path));
    // A value that may be the identity of the entry `edx` (`add edx, 0`,
    // `lea edx, [edx]`): no proof it is not the caller's.
    for (what, ssa) in [
        (
            "add edx, 0",
            build(32, |a| {
                a.mov(eax, dword_ptr(esp + 4))?;
                a.add(edx, 0)?;
                a.ret()
            }),
        ),
        (
            // The high half of a product of the entry `edx` (the upper half
            // of a computed eight-byte value is no slot's leftover).
            "mul of edx",
            build(32, |a| {
                a.mov(eax, edx)?;
                a.mul(dword_ptr(esp + 4))?;
                a.ret()
            }),
        ),
        (
            "xor edx, ecx twice",
            build(32, |a| {
                a.mov(eax, dword_ptr(esp + 4))?;
                a.xor(edx, ecx)?;
                a.xor(edx, ecx)?;
                a.ret()
            }),
        ),
    ] {
        not_confirmed(what, &x86(&ssa));
    }
}

#[test]
fn x86_an_edx_from_a_slot_the_frame_cannot_place_may_be_the_caller_s() {
    // `push ebp; mov ebp, esp; and esp, -8; push edx; ..; pop edx; mov esp,
    // ebp; pop ebp; ret` — the slot is under the realigned SP.
    let aligned = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.and(esp, -8)?;
        a.push(edx)?;
        a.mov(edx, dword_ptr(ebp + 8))?;
        a.mov(eax, dword_ptr(edx))?;
        a.pop(edx)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    not_confirmed("realigned", &x86(&aligned));
    // A slot by an address the frame does not know (`[ecx]`): stored there
    // and loaded back, it may be the entry `edx`.
    let anywhere = build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(ecx), edx)?;
        a.mov(eax, dword_ptr(ecx + 4))?;
        a.mov(edx, dword_ptr(ecx))?;
        a.ret()
    });
    not_confirmed("unplaced slot", &x86(&anywhere));
    // Loaded from the incoming argument: the keeper pushed its own `edx`
    // as that argument (review 01646f1a #1: `Int:8 Confirmed` by a caller
    // reading its own `edx` back) — also with `edx` saved first, and by an
    // `ebp` frame.
    let from_arg = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(edx))?;
        a.ret()
    });
    not_confirmed("loaded from the argument", &x86(&from_arg));
    let saved_then_arg = build(32, |a| {
        a.push(edx)?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.mov(eax, dword_ptr(edx))?;
        a.add(esp, 4)?;
        a.ret()
    });
    not_confirmed("saved, then the argument", &x86(&saved_then_arg));
    let ebp_arg = build(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.mov(edx, dword_ptr(ebp + 8))?;
        a.mov(eax, dword_ptr(edx))?;
        a.pop(ebp)?;
        a.ret()
    });
    not_confirmed("the argument by ebp", &x86(&ebp_arg));
    // Computed from the argument (`lea edx, [ecx+1]` of a `__fastcall`'s
    // `ecx`): it depends on what the caller handed in.
    let from_ecx = build(32, |a| {
        a.lea(edx, dword_ptr(ecx + 1))?;
        a.mov(eax, dword_ptr(ecx))?;
        a.ret()
    });
    not_confirmed("computed from ecx", &x86(&from_ecx));
    // Loaded from memory the argument points to: the keeper may have
    // stored its own `edx` there (review c9a9b390 #1).
    let through_arg = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(eax + 4))?;
        a.mov(eax, dword_ptr(eax))?;
        a.ret()
    });
    not_confirmed("through the argument", &x86(&through_arg));
    // A computed `edx` stays the high half: a constant.
    let clobbers = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, 0x10)?;
        a.mov(eax, dword_ptr(eax))?;
        a.ret()
    });
    let s = x86(&clobbers);
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
    // `push edx` saved, a placed local elsewhere loaded into `edx`: no
    // alias. (Memory an unplaced address reaches may be the save slot.)
    let saved_elsewhere = build(32, |a| {
        a.push(edx)?;
        a.push(7)?;
        a.mov(edx, dword_ptr(esp))?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.mov(eax, dword_ptr(eax))?;
        a.add(esp, 8)?;
        a.ret()
    });
    let s = x86(&saved_elsewhere);
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
    // A local holding a constant, the entry `ecx` stored through the
    // argument pointer: no frame address escapes, so no pointer reaches the
    // local (below the escape floor nothing aliases a free address).
    let stored_through_pointer = build(32, |a| {
        a.push(7)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.mov(dword_ptr(eax), ecx)?;
        a.mov(edx, dword_ptr(esp))?;
        a.mov(eax, dword_ptr(eax + 4))?;
        a.add(esp, 4)?;
        a.ret()
    });
    let s = x86(&stored_through_pointer);
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
    // The save slot's address escaping (`lea ecx, [esp]` passed on): a
    // pointer may reach it.
    let escaped = build(32, |a| {
        a.push(edx)?;
        a.mov(ecx, esp)?;
        a.mov(dword_ptr(ebx), ecx)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.mov(edx, dword_ptr(eax + 4))?;
        a.mov(eax, dword_ptr(eax))?;
        a.add(esp, 4)?;
        a.ret()
    });
    not_confirmed("the save slot's address escaped", &x86(&escaped));
}

/// `int __fastcall g(int x)`: a found callee reading `ecx` (`reads_ecx`), its
/// `int` confirmed.
fn fastcall_int(reads_ecx: bool) -> Signature {
    let abi = Abi::for_bits(32);
    let mut g = Signature::bottom(&abi);
    g.confidence = Confidence::Confirmed;
    g.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    if reads_ecx {
        g.params.push(Param {
            index: 0,
            loc: ParamLoc::Reg(abi.fastcall_args[0]),
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
    }
    g
}

/// The return of `ssa` read by [`keeper`], its one call to `callee`
/// (`None`: an import, no signature).
fn x86_calling(ssa: &SsaFunc, callee: Option<&Signature>) -> Signature {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let at = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    let callees: Vec<(u64, &Signature)> = callee.map(|g| (at, g)).into_iter().collect();
    let s = infer_signature_with(ssa, &frame, &abi, &callees, &[keeper()], &read(), budget()).value;
    assert!(ret_proof_violations(&s, 32).is_empty(), "{s:?}");
    s
}

#[test]
fn x86_an_edx_through_a_found_callee_s_result_may_be_the_caller_s() {
    // Review 01646f1a #2: `mov ecx, edx; call g; mov edx, eax; ret` — `g`
    // (`int __fastcall g(int x) { return x; }`) may hand the caller's
    // `edx` back in `eax`: `Int:8 Confirmed` by a keeper reading its own
    // `edx`.
    let handed_in = |first: bool| {
        build(32, move |a| {
            if first {
                a.mov(ecx, edx)?;
            } else {
                a.mov(ecx, 5)?;
            }
            a.call(G32 + 0x100)?;
            a.mov(edx, eax)?;
            a.ret()
        })
    };
    not_confirmed("ecx = edx", &x86_calling(&handed_in(true), Some(&fastcall_int(true))));
    // The same through the stack: `push edx; call g` of a `g` taking a
    // stack argument.
    let pushed = build(32, |a| {
        a.push(edx)?;
        a.call(G32 + 0x100)?;
        a.add(esp, 4)?;
        a.mov(edx, eax)?;
        a.ret()
    });
    let mut stack_g = fastcall_int(false);
    stack_g.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    not_confirmed("pushed edx", &x86_calling(&pushed, Some(&stack_g)));
    // Nothing of the caller's handed in — a constant in `ecx`, or a callee
    // taking no parameter: a found callee may still read what the caller
    // left in memory (a global, review c9a9b390 #2), its result is no own
    // value. Nor is that of code not found as a function, whatever it is
    // (review 0631c4c0 #4: only an import's, `edx_calls`).
    not_confirmed("ecx = 5", &x86_calling(&handed_in(false), Some(&fastcall_int(true))));
    not_confirmed("no parameter", &x86_calling(&handed_in(true), Some(&fastcall_int(false))));
    not_confirmed("not found", &x86_calling(&handed_in(true), None));
}

#[test]
fn x64_rax_live_at_a_tail_proves_no_width() {
    // Review 01646f1a #3: `call f; mov [rbx], eax; add rsp, 28h; jmp h` —
    // `h` may keep `rax`, handing it to the caller's own callers: the
    // dword store proves no width (was `ret_dword`, `f` `Int:4 Confirmed`).
    let tail = x64_caller(|a| a.mov(dword_ptr(rbx), eax), true);
    assert_eq!(tail.ret_lo, HighHalf::Read, "{tail:?}");
    assert!(!tail.ret_dword && !tail.ret_full, "{tail:?}");
    let walked = ReturnHints { read_width: ReadWidth::Dword, ..read() };
    assert_eq!(shape(lea_with(std::slice::from_ref(&tail), &walked).ret), INT4_HYPOTHESIS);
    // `h` proven to write `rax` (`SiteHints::clobbering_tails`): `rax` left
    // for it is no one's — the dword store alone.
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.call(G)?;
        a.mov(dword_ptr(rbx), eax)?;
        a.add(rsp, 0x28)?;
        a.jmp(G + 0x200)
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let ops = || ssa.blocks.iter().flat_map(|b| &b.ops);
    let call = ops().find(|o| o.code == OpCode::Call).unwrap().addr;
    let jmp = ops().rfind(|o| o.code == OpCode::Branch).unwrap().addr;
    let hints = SiteHints { clobbering_tails: &[jmp], ..Default::default() };
    let s = caller_sites_kept(&ssa, &frame, &abi, &[call], &hints)[0].clone().expect("site");
    assert!(s.ret_dword && !s.ret_handed, "{s:?}");
    // `rax` written before the tail: the dword read alone.
    let cleared = x64_caller(
        |a| {
            a.mov(dword_ptr(rbx), eax)?;
            a.xor(eax, eax)
        },
        true,
    );
    assert!(cleared.ret_dword && !cleared.ret_handed, "{cleared:?}");
}

#[test]
fn x64_a_copy_returned_is_handed_on_not_computed() {
    // Review 01646f1a #4: `call f; mov rbx, rax; call h; mov rax, rbx; ret`
    // — the caller returns `f`'s `rax` through a callee-saved copy: a copy
    // at the `Return` is no own 64-bit result (was `ret_full`: `f` `Int:8
    // Confirmed`).
    let ssa = build(64, |a| {
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;
        a.call(G)?;
        a.mov(dword_ptr(rsi), eax)?;
        a.mov(rbx, rax)?;
        a.call(G + 0x100)?;
        a.mov(rax, rbx)?;
        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()
    });
    // The copy survives to the `Return` (`Copy(call rax)` in `rax`, the
    // `rbx` one left unused by copy propagation).
    let copies = ssa.blocks.iter().flat_map(|b| &b.ops).filter(|o| o.code == OpCode::Copy);
    assert!(copies.count() >= 2);
    let s = site(&ssa, 64);
    assert!(!s.ret_full && s.ret_handed, "{s:?}");
    let s =
        lea_with(std::slice::from_ref(&s), &ReturnHints { read_width: ReadWidth::Dword, ..read() });
    assert_ne!(s.ret.map(|r| r.size), Some(8), "{s:?}");
    // `add rax, 8; ret` stays the caller's own 64-bit result: all of `rax`.
    let added = x64_caller(|a| a.add(rax, 8), false);
    assert!(added.ret_full, "{added:?}");
}
