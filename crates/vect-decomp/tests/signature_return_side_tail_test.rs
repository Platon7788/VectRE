//! A tail jump is an exit of the result beside the `Return`s too, and an
//! indirect tail (`jmp [__imp_X]`, `jmp [rax+18h]`) is an exit at all: the
//! result there is the target's — a found target's signature, an import's
//! declaration (by the jump's address) — or a guessed full register. x86
//! and x64.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, CallerSite, Confidence, Demand, Return, ReturnHints, Signature, ValueKind, analyze_frame,
    caller_site, infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = common::ORIGIN + 0x1000;
const G32: u64 = ORIGIN32 + 0x1000;

type Shape = Option<(ValueKind, u16, Confidence)>;

fn shape(r: Option<Return>) -> Shape {
    r.map(|r| (r.kind, r.size, r.confidence))
}

fn int(size: u16, confidence: Confidence) -> Return {
    Return { kind: ValueKind::Int, size, confidence }
}

fn site(ssa: &SsaFunc, bits: u32) -> CallerSite {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let at = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    caller_site(ssa, &frame, &abi, at).expect("site")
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

/// The callers given every call of the function, the result needed.
fn complete() -> ReturnHints {
    ReturnHints { demand: Demand::Read, callers_complete: true, ..Default::default() }
}

/// The tail jumps the frame takes, by address.
fn tails(ssa: &SsaFunc, bits: u32) -> Vec<u64> {
    let frame = analyze_frame(ssa, &Abi::for_bits(bits), budget()).value;
    frame.tails.iter().map(|&(at, _)| at).collect()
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

/// A found callee's signature returning `ret`.
fn returning(bits: u32, ret: Return) -> Signature {
    let mut g = Signature::bottom(&Abi::for_bits(bits));
    g.confidence = Confidence::Confirmed;
    g.ret = Some(ret);
    g
}

/// `if (!p) return 0; return g(p);`: `test p; je z; jmp g; z: <zero>; ret`,
/// or `jne g` (`cond`) falling into the zero; x86 zeroing `edx` too when
/// `wide`. The tail's address with it.
fn null_or_tail(bits: u32, cond: bool, wide: bool) -> (SsaFunc, u64) {
    let target = if bits == 64 { G } else { G32 };
    let ssa = build(bits, |a| {
        let mut z = a.create_label();
        if bits == 64 {
            a.test(rcx, rcx)?;
        } else {
            a.test(ecx, ecx)?;
        }
        if cond {
            a.jne(target)?;
        } else {
            a.je(z)?;
            a.jmp(target)?;
            a.set_label(&mut z)?;
        }
        a.xor(eax, eax)?;
        if wide {
            a.xor(edx, edx)?;
        }
        a.ret()
    });
    let at = tails(&ssa, bits);
    assert_eq!(at.len(), 1, "{bits} cond {cond}: {at:?}");
    (ssa, at[0])
}

#[test]
fn a_tail_beside_a_return_hands_on_its_target_s_width() {
    // x64 `void *f(T *p) { if (!p) return NULL; return g(p); }` with `g`
    // returning a pointer: read from the `Return` alone, the lone own zero
    // (`xor eax, eax`, four bytes) was a sure `Int:4 Confirmed` by a reader.
    let reads = [site(&reader(64, |a| a.test(rax, rax)), 64)];
    let g = returning(64, int(8, Confidence::Confirmed));
    for cond in [false, true] {
        let (f, at) = null_or_tail(64, cond, false);
        let s = sig_with(64, &f, &[(at, &g)], &reads, &complete());
        assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{cond}: {s:?}");
    }
    // x86 `__int64 f(T *p) { if (!p) return 0; return g(p); }`: the zero
    // writes both halves, `g` returns `edx:eax`.
    let reads = [site(&reader(32, |a| a.test(edx, edx)), 32)];
    let g = returning(32, int(8, Confidence::Confirmed));
    for cond in [false, true] {
        let (f, at) = null_or_tail(32, cond, true);
        let s = sig_with(32, &f, &[(at, &g)], &reads, &complete());
        assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{cond}: {s:?}");
    }
}

#[test]
fn a_tail_beside_a_return_into_a_target_not_known_is_a_guess() {
    // `if (!p) return 0; return h(p);` with `h` found but not known (an
    // excluded region, a refused frame): the result is `h`'s, a full
    // register of a width nobody knows — the reader confirms the kind, not
    // the zero's width (was `Int:4 Confirmed`).
    for bits in [64, 32] {
        let abi = Abi::for_bits(bits);
        let h = Signature::bottom(&abi);
        let reads = [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)];
        for cond in [false, true] {
            let (f, at) = null_or_tail(bits, cond, false);
            let s = sig_with(bits, &f, &[(at, &h)], &reads, &complete());
            assert_eq!(
                shape(s.ret),
                Some((ValueKind::Int, abi.ptr, Confidence::Hypothesis)),
                "{bits} {cond}: {s:?}"
            );
            assert!(!s.ret_byte_fit, "{bits} {cond}: {s:?}");
            assert!(s.ret_width_guessed, "{bits} {cond}: {s:?}");
            // The readers unseen: the guess alone decides (x64: a reader of
            // the low dword makes eight bytes a guess by itself).
            let s = sig_with(bits, &f, &[(at, &h)], &[], &complete());
            assert_eq!(
                shape(s.ret),
                Some((ValueKind::Int, abi.ptr, Confidence::Hypothesis)),
                "{bits} {cond}: unseen: {s:?}"
            );
        }
    }
}

/// `return imp(a, b, 16);` by `jmp [__imp_X]` after an own register write
/// (no thunk), `beside` a `Return` of an own zero (`if (!a) return 0;`).
/// The jump's address with it.
fn import_tail(bits: u32, beside: bool) -> (SsaFunc, u64) {
    let ssa = build(bits, |a| {
        let mut slot = a.create_label();
        let mut z = a.create_label();
        if bits == 64 {
            if beside {
                a.test(rcx, rcx)?;
                a.je(z)?;
            }
            a.mov(r8d, 0x10)?;
            a.jmp(qword_ptr(slot))?;
        } else {
            if beside {
                a.test(ecx, ecx)?;
                a.je(z)?;
            }
            a.mov(ecx, 0x0A)?;
            a.jmp(dword_ptr(G32 as u32 + 0x800))?;
        }
        a.set_label(&mut z)?;
        a.xor(eax, eax)?;
        a.ret()?;
        a.set_label(&mut slot)?;
        a.dq(&[0])
    });
    let at = tails(&ssa, bits);
    assert_eq!(at.len(), 1, "{bits}: {at:?}");
    (ssa, at[0])
}

fn declared(at: u64, ret: Return) -> ReturnHints {
    ReturnHints { declared: vec![(at, ret)], ..complete() }
}

#[test]
fn an_import_tail_returns_the_declared_result() {
    // `int cmp(const void *a, const void *b) { return memcmp(a, b, 16); }`:
    // `mov r8d, 10h; jmp [__imp_memcmp]`. No exit had any evidence, and a
    // reader confirmed a full register (`Int:8 Confirmed` against `int`).
    for bits in [64, 32] {
        let ptr = Abi::for_bits(bits).ptr;
        let reads = [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)];
        // x64: eight bytes a reader of all of `rax` confirms, not one of
        // its low dword (`return (int)strlen(s);` reads `eax` too).
        let whole = if bits == 64 {
            [site(&reader(bits, |a| a.cmp(rax, 1000)), bits)]
        } else {
            reads.clone()
        };
        for beside in [false, true] {
            let tag = format!("{bits} beside {beside}");
            let (f, at) = import_tail(bits, beside);
            let s = sig_with(bits, &f, &[], &reads, &declared(at, int(4, Confidence::Confirmed)));
            assert_eq!(
                shape(s.ret),
                Some((ValueKind::Int, 4, Confidence::Confirmed)),
                "{tag}: {s:?}"
            );
            // Declared a pointer (`strchr`) or `size_t` (`strlen`).
            let s = sig_with(bits, &f, &[], &whole, &declared(at, int(ptr, Confidence::Confirmed)));
            assert_eq!(
                shape(s.ret),
                Some((ValueKind::Int, ptr, Confidence::Confirmed)),
                "{tag}: {s:?}"
            );
            // Undeclared: a register of a width nobody knows — a guess.
            let s = sig_with(bits, &f, &[], &reads, &complete());
            assert_eq!(
                shape(s.ret),
                Some((ValueKind::Int, ptr, Confidence::Hypothesis)),
                "{tag}: undeclared: {s:?}"
            );
            assert!(s.ret_width_guessed, "{tag}: {s:?}");
        }
    }
    // x86 `__time64_t f(void) { return _time64(0); }`-like: declared
    // `edx:eax`, read by a caller of `edx`.
    let reads = [site(&reader(32, |a| a.test(edx, edx)), 32)];
    let (f, at) = import_tail(32, false);
    let s = sig_with(32, &f, &[], &reads, &declared(at, int(8, Confidence::Confirmed)));
    assert_eq!(shape(s.ret), Some((ValueKind::Int, 8, Confidence::Confirmed)), "{s:?}");
}

#[test]
fn an_import_tail_returns_a_declared_double_or_nothing() {
    // `double f(double x) { return floor(x * 2); }` by `jmp [__imp_floor]`:
    // declared `double` — x64 `xmm0`, x86 `ST0` — with no caller asking.
    let double = Return { kind: ValueKind::Float, size: 8, confidence: Confidence::Confirmed };
    for bits in [64, 32] {
        let (f, at) = import_tail(bits, false);
        let hints = ReturnHints { declared: vec![(at, double)], ..Default::default() };
        let s = sig_with(bits, &f, &[], &[], &hints);
        assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Float, 8)), "{bits}: {s:?}");
        // Declared `void` (`free`), nobody reading: no result.
        let hints =
            ReturnHints { demand: Demand::Unknown, void_grounded: vec![at], ..Default::default() };
        let s = sig_with(bits, &f, &[], &[], &hints);
        assert_eq!(s.ret, None, "{bits}: {s:?}");
    }
}

#[test]
fn a_vtable_tail_is_a_guess() {
    // `return s->vt->get(s);` by `mov rax, [rcx]; jmp [rax+18h]`: nothing is
    // known of the target — a reader confirms the kind, not the width.
    for bits in [64, 32] {
        let ptr = Abi::for_bits(bits).ptr;
        let f = build(bits, |a| {
            if bits == 64 {
                a.mov(rax, qword_ptr(rcx))?;
                a.jmp(qword_ptr(rax + 0x18))
            } else {
                a.mov(eax, dword_ptr(ecx))?;
                a.jmp(dword_ptr(eax + 0x0C))
            }
        });
        assert_eq!(tails(&f, bits).len(), 1, "{bits}");
        let reads = [site(&reader(bits, |a| a.cmp(eax, 1000)), bits)];
        let s = sig_with(bits, &f, &[], &reads, &complete());
        assert_eq!(
            shape(s.ret),
            Some((ValueKind::Int, ptr, Confidence::Hypothesis)),
            "{bits}: {s:?}"
        );
        assert!(s.ret_width_guessed, "{bits}: {s:?}");
        let s = sig_with(bits, &f, &[], &[], &complete());
        assert_eq!(
            shape(s.ret),
            Some((ValueKind::Int, ptr, Confidence::Hypothesis)),
            "{bits}: unseen: {s:?}"
        );
    }
}

#[test]
fn x86_a_tail_into_an_inferred_word_beside_an_own_high_half_keeps_it() {
    // lua-x86-O2 `luaV_shiftl`: `xor eax, eax; xor edx, edx; ret` beside
    // `jmp __aullshr`, whose word only its own inference and a reader of
    // `eax` gave (`Int:4`, inferred or `Confirmed`): the compiler tail-jumps
    // only into a result of the same type, so the own `edx` decides —
    // `Int:8` (a guess: no caller is known to read `edx`), not `Int:4
    // Confirmed` by the target's word and a reader of `eax`. Every caller
    // known and none reading `edx`: the word — a guess against the own high
    // half (X86R: the callers prove only that the image needs the word).
    let reads = [site(&reader(32, |a| a.cmp(eax, 1000)), 32)];
    let some_callers = ReturnHints { demand: Demand::Read, ..Default::default() };
    let (f, at) = null_or_tail(32, false, true);
    for confidence in [Confidence::Hypothesis, Confidence::Confirmed] {
        let g = returning(32, int(4, confidence));
        let s = sig_with(32, &f, &[(at, &g)], &reads, &some_callers);
        assert_eq!(
            shape(s.ret),
            Some((ValueKind::Int, 8, Confidence::Hypothesis)),
            "{confidence:?}: {s:?}"
        );
        let s = sig_with(32, &f, &[(at, &g)], &reads, &complete());
        assert_eq!(
            shape(s.ret),
            Some((ValueKind::Int, 4, Confidence::Hypothesis)),
            "{confidence:?}: {s:?}"
        );
    }
    // No own high half anywhere — beside a word `return 0;`, or the tail
    // alone: the inferred word stays the word.
    let g = returning(32, int(4, Confidence::Hypothesis));
    let (f, at) = null_or_tail(32, false, false);
    let s = sig_with(32, &f, &[(at, &g)], &reads, &some_callers);
    assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Int, 4)), "{s:?}");
    let f = build(32, |a| {
        a.mov(ecx, dword_ptr(ecx + 4))?;
        a.jmp(G32)
    });
    let at = tails(&f, 32)[0];
    let s = sig_with(32, &f, &[(at, &g)], &reads, &some_callers);
    assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Int, 4)), "tail alone: {s:?}");
}

/// The target of a side tail beside an own wide `Return` ([`wide_or_tail`]).
#[derive(Clone, Copy, Debug)]
enum Tail {
    /// `jmp [eax+8]` / `jmp [rax+10h]`: a vtable slot, no declaration.
    Indirect,
    /// `jmp G`: a found target nothing is known of.
    Direct,
}

/// `__int64 f(Obj *o, int x) { if (o->vt) return o->vt->wide(o); return
/// (__int64)x * 1000; }`: x86 `mov eax, [ecx]; test eax, eax; je z; <tail>;
/// z: mov eax, [esp+8]; mov ecx, 1000; imul ecx; ret` — `edx` the product's
/// high word. x64 the same shape with a word product (`imul eax, edx, 1000`).
/// The tail's address with it.
fn wide_or_tail(bits: u32, tail: Tail) -> (SsaFunc, u64) {
    let ssa = build(bits, |a| {
        let mut z = a.create_label();
        if bits == 64 {
            a.mov(rax, qword_ptr(rcx))?;
            a.test(rax, rax)?;
            a.je(z)?;
            match tail {
                Tail::Indirect => a.jmp(qword_ptr(rax + 0x10))?,
                Tail::Direct => a.jmp(G)?,
            }
            a.set_label(&mut z)?;
            a.imul_3(eax, edx, 1000)?;
        } else {
            a.mov(ecx, dword_ptr(esp + 4))?;
            a.mov(eax, dword_ptr(ecx))?;
            a.test(eax, eax)?;
            a.je(z)?;
            match tail {
                Tail::Indirect => a.jmp(dword_ptr(eax + 8))?,
                Tail::Direct => a.jmp(G32)?,
            }
            a.set_label(&mut z)?;
            a.mov(eax, dword_ptr(esp + 8))?;
            a.mov(ecx, 1000)?;
            a.imul(ecx)?;
        }
        a.ret()
    });
    let at = tails(&ssa, bits);
    assert_eq!(at.len(), 1, "{bits} {tail:?}: {at:?}");
    (ssa, at[0])
}

#[test]
fn x86_a_side_tail_into_a_target_not_known_keeps_an_own_high_half() {
    // review 9e336178 #1: beside `imul ecx; ret` (`edx:eax` computed for the
    // exit), a tail into a vtable slot, a found target not known (an
    // excluded region, a refused frame: `Signature::bottom`), the own
    // component at the fixpoint's bottom, or a target only inferred `void`
    // cleared the own high half: `Int:4 Confirmed` by a visible reader of
    // `eax`, where only a reader of `edx` may decide the width. The tail is
    // no evidence against it: `Int:8`, a guess.
    let reads = [site(&reader(32, |a| a.cmp(eax, 1000)), 32)];
    let some_callers = ReturnHints { demand: Demand::Read, ..Default::default() };
    let wide_guess = Some((ValueKind::Int, 8, Confidence::Hypothesis));
    let abi = Abi::for_bits(32);
    let unknown = Signature::bottom(&abi);
    let mut inferred_void = Signature::bottom(&abi);
    inferred_void.confidence = Confidence::Hypothesis;
    inferred_void.ret = None;

    let (f, _) = wide_or_tail(32, Tail::Indirect);
    let s = sig_with(32, &f, &[], &reads, &some_callers);
    assert_eq!(shape(s.ret), wide_guess, "indirect: {s:?}");
    // Every caller known, none reading `edx`: the word.
    let s = sig_with(32, &f, &[], &reads, &complete());
    assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Int, 4)), "indirect: {s:?}");

    let (f, at) = wide_or_tail(32, Tail::Direct);
    let s = sig_with(32, &f, &[(at, &unknown)], &reads, &some_callers);
    assert_eq!(shape(s.ret), wide_guess, "not known: {s:?}");
    let pending = ReturnHints { recursive: vec![at], ..some_callers.clone() };
    let s = sig_with(32, &f, &[(at, &unknown)], &reads, &pending);
    assert_eq!(shape(s.ret), wide_guess, "bottom: {s:?}");
    let s = sig_with(32, &f, &[(at, &inferred_void)], &reads, &some_callers);
    assert_eq!(shape(s.ret), wide_guess, "inferred void: {s:?}");
}

#[test]
fn x64_a_side_tail_into_a_target_not_known_is_a_guess_beside_an_own_word() {
    // The x64 counterpart: beside an own word (`imul eax, edx, 1000; ret`),
    // a tail into a vtable slot or a found target not known is a full
    // register of a width nobody knows — a guess, never the word confirmed
    // by a reader of `eax`.
    let reads = [site(&reader(64, |a| a.cmp(eax, 1000)), 64)];
    let some_callers = ReturnHints { demand: Demand::Read, ..Default::default() };
    let guess = Some((ValueKind::Int, 8, Confidence::Hypothesis));
    let unknown = Signature::bottom(&Abi::for_bits(64));
    let (f, _) = wide_or_tail(64, Tail::Indirect);
    let s = sig_with(64, &f, &[], &reads, &some_callers);
    assert_eq!(shape(s.ret), guess, "indirect: {s:?}");
    assert!(s.ret_width_guessed, "indirect: {s:?}");
    // The readers unseen: the guess alone decides — a reader of the low
    // dword makes eight bytes a guess by itself (review a84fc72a #11).
    let s = sig_with(64, &f, &[], &[], &some_callers);
    assert_eq!(shape(s.ret), guess, "indirect, unseen: {s:?}");
    let (f, at) = wide_or_tail(64, Tail::Direct);
    let s = sig_with(64, &f, &[(at, &unknown)], &reads, &some_callers);
    assert_eq!(shape(s.ret), guess, "not known: {s:?}");
    assert!(s.ret_width_guessed, "not known: {s:?}");
    let s = sig_with(64, &f, &[(at, &unknown)], &[], &some_callers);
    assert_eq!(shape(s.ret), guess, "not known, unseen: {s:?}");
}
