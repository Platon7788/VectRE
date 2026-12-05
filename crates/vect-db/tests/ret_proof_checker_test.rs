//! The independent check of a `Confirmed` return (`common::ret_proof`) on
//! synthetic images holding the shapes of reviews b936bcd4 and 01646f1a:
//! each shape's callee is no `Confirmed` return, and the check finds no
//! breach. With a fix reverted the callee comes out `Confirmed`, and the
//! check — recomputing the readers' take and the own `edx` itself — names
//! the breach (`checker_*` tests); the oracles are asked directly too, on
//! the bad shapes (`oracle_*` tests), so an oracle that proves everything
//! turns them red.

mod common;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;
use iced_x86::code_asm::*;

use common::ret_oracle_x64::{SiteCache, Take, Width, width};
use common::ret_oracle_x86::own_edx_fact;
use vect_db::queries::{Function, functions, vir_ssa};
use vect_db::{Database, ImageInput, signature};
use vect_decomp::{Confidence, Return, ValueKind};

const ENTRY: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;
const ENTRY32: u64 = pe_fixture::PREFERRED_BASE_32 + pe_fixture::TEXT_RVA as u64;

type Body = fn(&mut CodeAssembler, &[u64]) -> Result<(), IcedError>;

/// An image of `bits`: function `i` at `base + 0x40 * i` (the first is the
/// entry point), x64 with its `.pdata` entry, the rest of `.text` `int3`.
fn image(bits: u32, bodies: &[Body]) -> (Database, ImageInput, Vec<u64>) {
    let base = if bits == 64 { ENTRY } else { ENTRY32 };
    let at: Vec<u64> = (0..bodies.len() as u64).map(|i| base + 0x40 * i).collect();
    let mut text: Vec<u8> = Vec::new();
    let mut pdata = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let mut a = CodeAssembler::new(bits).unwrap();
        body(&mut a, &at).unwrap();
        let code = a.assemble(at[i]).unwrap();
        let off = 0x40 * i;
        assert!(text.len() <= off && code.len() <= 0x40, "function {i} does not fit");
        text.resize(off, 0xCC);
        text.extend(code);
        let begin_rva = pe_fixture::TEXT_RVA + off as u32;
        let end_rva = pe_fixture::TEXT_RVA + text.len() as u32;
        pdata.push(pe_fixture::RuntimeFunction { begin_rva, end_rva });
    }
    let pe = if bits == 64 {
        pe_fixture::x64().with_text(text).with_pdata(pdata).build()
    } else {
        pe_fixture::x86().with_text(text).build()
    };
    let (db, img) = vect_db::open(&pe).unwrap();
    for a in &at[..] {
        assert!(functions(&db, img).contains(a), "{a:#x} not found");
    }
    (db, img, at)
}

fn ret(db: &Database, img: ImageInput, addr: u64) -> Option<Return> {
    signature(db, img, Function::new(db, addr)).value.ret
}

fn breaches(db: &Database, img: ImageInput, bits: u8) -> Vec<String> {
    common::ret_proof::check_image(db, img, bits).violations
}

/// `lu_mem f(..)`: `lea eax, [rcx+rdx*2+1]; ret`.
fn lea32(a: &mut CodeAssembler, _: &[u64]) -> Result<(), IcedError> {
    a.lea(eax, dword_ptr(rcx + rdx * 2 + 1))?;
    a.ret()
}

/// Shape A: `g` = `size_t g(T *o) { size_t n = f(o); o->cnt = (int)n;
/// return n; }` (`f` at `f[2]`), the entry reading `g`'s result by `top`
/// (`f[3]`: a `void h()` for it to call).
fn shape_a(top: Body) -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            top,
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[2])?;
                a.mov(dword_ptr(rbx), eax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            lea32,
            |a, _| a.ret(),
        ],
    )
}

/// The entry of shape A reading `g`'s low dword alone.
fn top_dword(a: &mut CodeAssembler, f: &[u64]) -> Result<(), IcedError> {
    a.sub(rsp, 0x28)?;
    a.call(f[1])?;
    a.mov(dword_ptr(rsi), eax)?;
    a.xor(eax, eax)?;
    a.add(rsp, 0x28)?;
    a.ret()
}

/// The entry of shape A adding all of `g`'s `rax`.
fn top_full(a: &mut CodeAssembler, f: &[u64]) -> Result<(), IcedError> {
    a.sub(rsp, 0x28)?;
    a.call(f[1])?;
    a.add(rsi, rax)?;
    a.mov(qword_ptr(rbx), rsi)?;
    a.xor(eax, eax)?;
    a.add(rsp, 0x28)?;
    a.ret()
}

/// The entry of shape A handing `g`'s `rax` whole to `h` (`size_t`
/// argument): a take nobody sees.
fn top_unseen(a: &mut CodeAssembler, f: &[u64]) -> Result<(), IcedError> {
    a.sub(rsp, 0x28)?;
    a.call(f[1])?;
    a.mov(rcx, rax)?;
    a.call(f[3])?;
    a.xor(eax, eax)?;
    a.add(rsp, 0x28)?;
    a.ret()
}

/// Review 01646f1a #3: the entry reads `f`'s low dword and tails into `h`
/// with `f`'s `rax` still live (`h` keeps it).
fn rax_at_a_tail() -> (Database, ImageInput, Vec<u64>) {
    image(64, &[tail_reader, lea32, |a, _| a.ret()])
}

/// [`rax_at_a_tail`] with `h` writing `rax` (`xor eax, eax; ret`).
fn rax_at_a_clobbering_tail() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[tail_reader, lea32, |a, _| {
            a.xor(eax, eax)?;
            a.ret()
        }],
    )
}

/// `call f; mov [rbx], eax; add rsp, 28h; jmp h` (`f`, `h` at `f[1]`,
/// `f[2]`).
fn tail_reader(a: &mut CodeAssembler, f: &[u64]) -> Result<(), IcedError> {
    a.sub(rsp, 0x28)?;
    a.call(f[1])?;
    a.mov(dword_ptr(rbx), eax)?;
    a.add(rsp, 0x28)?;
    a.jmp(f[2])
}

/// Review 01646f1a #1: the `/LTCG` keeper of `edx` across `f`, pushing its
/// `edx` as `f`'s argument, and `f` loading that argument into `edx`.
fn edx_from_the_argument() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[keeper32, |a, _| {
            a.mov(edx, dword_ptr(esp + 4))?;
            a.mov(eax, dword_ptr(edx))?;
            a.ret()
        }],
    )
}

/// Review 01646f1a #2: `f` hands the keeper's `edx` to `g` in `ecx`
/// (`int __fastcall g(int x) { return x; }`) and returns `g`'s `eax` in
/// `edx`.
fn edx_through_a_callee() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[
            keeper32,
            |a, f| {
                a.mov(ecx, edx)?;
                a.call(f[2])?;
                a.mov(edx, eax)?;
                a.ret()
            },
            |a, _| {
                a.mov(eax, ecx)?;
                a.ret()
            },
        ],
    )
}

/// The `/LTCG` keeper: `push edx; call f; add esp, 4; mov ecx, [edx+5];
/// ..` (`f` at `f[1]`).
fn keeper32(a: &mut CodeAssembler, f: &[u64]) -> Result<(), IcedError> {
    a.push(edx)?;
    a.call(f[1])?;
    a.add(esp, 4)?;
    a.mov(ecx, dword_ptr(edx + 5))?;
    a.add(eax, ecx)?;
    a.mov(dword_ptr(ebx), eax)?;
    a.xor(eax, eax)?;
    a.xor(edx, edx)?;
    a.ret()
}

/// Shape B: `rcx = c ? f(..) : 0; o->cnt = (int)rcx; h(rcx);` — the
/// argument (a φ of the call's `rax`) read as a dword and handed whole to
/// `h`, which may read all of `rcx`.
fn shape_b() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            |a, f| {
                let (mut zero, mut join) = (a.create_label(), a.create_label());
                a.sub(rsp, 0x28)?;
                a.test(edi, edi)?;
                a.je(zero)?;
                a.call(f[1])?;
                a.mov(rcx, rax)?;
                a.jmp(join)?;
                a.set_label(&mut zero)?;
                a.xor(ecx, ecx)?;
                a.set_label(&mut join)?;
                a.mov(dword_ptr(rbx), ecx)?;
                a.call(f[2])?;
                a.xor(eax, eax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            lea32,
            |a, _| a.ret(),
        ],
    )
}

/// Finding 3: `f` read by `A` (the low dword) and by `B`, whose SSA is
/// refused (`enter`), adding all of `rax`.
fn refused_caller() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[1])?;
                a.call(f[2])?;
                a.xor(eax, eax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[3])?;
                a.mov(dword_ptr(rbx), eax)?;
                a.xor(eax, eax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[3])?;
                a.db(&[0xC8, 0x00, 0x00, 0x00])?;
                a.add(rsi, rax)?;
                a.mov(qword_ptr(rbx), rsi)?;
                a.xor(eax, eax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            lea32,
        ],
    )
}

/// Finding 3, the forwarder: `f` read by the entry (the low dword) and
/// jumped onto by `t` (`return f(..)` as a tail), whom nobody calls — its
/// readers are past the graph.
fn uncalled_forwarder() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[2])?;
                a.mov(dword_ptr(rbx), eax)?;
                a.xor(eax, eax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            |a, f| a.jmp(f[2]),
            lea32,
        ],
    )
}

/// Finding 2: the `/LTCG` keeper of `edx` across `f`, and `f` keeping
/// `edx` through `esi`.
fn edx_through_esi() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[keeper32, |a, _| {
            a.push(esi)?;
            a.mov(esi, edx)?;
            a.mov(edx, dword_ptr(esp + 8))?;
            a.mov(eax, dword_ptr(edx))?;
            a.mov(edx, esi)?;
            a.pop(esi)?;
            a.ret()
        }],
    )
}

/// The control: `f` read by the low dword alone, `Int:4 Confirmed`, and an
/// x86 `edx` the function computes (a constant), `Int:8 Confirmed`, both
/// proven. (Loaded through the argument it may be the keeper's own:
/// review c9a9b390 #1.)
#[test]
fn proven_returns_pass_the_check() {
    let (db, img, f) = image(
        64,
        &[
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[1])?;
                a.mov(dword_ptr(rsi), eax)?;
                a.xor(eax, eax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            lea32,
        ],
    );
    let r = ret(&db, img, f[1]).expect("int");
    assert_eq!((r.kind, r.size, r.confidence), (ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
    let (db, img, f) = image(
        32,
        &[keeper32, |a, _| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mov(edx, 0x10)?;
            a.mov(eax, dword_ptr(eax))?;
            a.ret()
        }],
    );
    let r = ret(&db, img, f[1]).expect("int");
    assert_eq!((r.kind, r.size, r.confidence), (ValueKind::Int, 8, Confidence::Confirmed));
    assert_eq!(breaches(&db, img, 32), Vec::<String>::new());
}

fn not_confirmed(what: &str, r: Option<Return>) {
    assert_ne!(r.map(|r| r.confidence), Some(Confidence::Confirmed), "{what}: {r:?}");
}

#[test]
fn the_review_shapes_are_no_confirmed_return() {
    let (db, img, f) = shape_a(top_unseen);
    not_confirmed("shape A", ret(&db, img, f[2]));
    let (db, img, f) = rax_at_a_tail();
    not_confirmed("rax at a tail", ret(&db, img, f[1]));
    let (db, img, f) = edx_from_the_argument();
    not_confirmed("edx from the argument", ret(&db, img, f[1]));
    let (db, img, f) = edx_through_a_callee();
    not_confirmed("edx through a callee", ret(&db, img, f[1]));
    let (db, img, f) = shape_b();
    not_confirmed("shape B", ret(&db, img, f[1]));
    let (db, img, f) = refused_caller();
    not_confirmed("refused caller", ret(&db, img, f[3]));
    let (db, img, f) = uncalled_forwarder();
    not_confirmed("uncalled forwarder", ret(&db, img, f[2]));
    let (db, img, f) = edx_through_esi();
    not_confirmed("edx through esi", ret(&db, img, f[1]));
}

/// Review 01646f1a #5/#6: `g` reads the low dword itself and hands `rax`
/// to its exit — what its own caller takes decides `f`: the low dword alone
/// (four bytes, proven), all of `rax` (eight, proven), unseen (none).
#[test]
fn shape_a_is_decided_by_the_readers_above_g() {
    let int = |size| Some((ValueKind::Int, size, Confidence::Confirmed));
    let shape = |r: Option<Return>| r.map(|r| (r.kind, r.size, r.confidence));
    let (db, img, f) = shape_a(top_dword);
    assert_eq!(shape(ret(&db, img, f[2])), int(4));
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
    let (db, img, f) = shape_a(top_full);
    assert_eq!(shape(ret(&db, img, f[2])), int(8));
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
    let (db, img, f) = shape_a(top_unseen);
    not_confirmed("unseen above g", ret(&db, img, f[2]));
}

#[test]
fn checker_shape_a() {
    for top in [top_dword as Body, top_full, top_unseen] {
        let (db, img, _) = shape_a(top);
        assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
    }
}

#[test]
fn checker_rax_at_a_tail() {
    let (db, img, _) = rax_at_a_tail();
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
    // A target proven to write `rax`: the dword read alone, proven.
    let (db, img, f) = rax_at_a_clobbering_tail();
    let r = ret(&db, img, f[1]).expect("int");
    assert_eq!((r.kind, r.size, r.confidence), (ValueKind::Int, 4, Confidence::Confirmed));
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
}

#[test]
fn checker_edx_from_the_argument_or_through_a_callee() {
    let (db, img, _) = edx_from_the_argument();
    assert_eq!(breaches(&db, img, 32), Vec::<String>::new());
    let (db, img, _) = edx_through_a_callee();
    assert_eq!(breaches(&db, img, 32), Vec::<String>::new());
}

/// The x64 oracle on the bad shapes: the width above shape A's `g` as the
/// entry takes it, shape B's site and the tail's open.
#[test]
fn oracle_x64_names_the_unseen() {
    let mut cache = SiteCache::default();
    let (db, img, f) = shape_a(top_unseen);
    assert!(matches!(width(&db, img, f[2], &mut cache), Width::Unseen(_)), "shape A unseen");
    let mut cache = SiteCache::default();
    let (db, img, f) = shape_a(top_dword);
    assert_eq!(width(&db, img, f[2], &mut cache), Width::Low);
    let mut cache = SiteCache::default();
    let (db, img, f) = shape_a(top_full);
    assert_eq!(width(&db, img, f[2], &mut cache), Width::Full);
    let mut cache = SiteCache::default();
    let (db, img, f) = shape_b();
    let views = cache.sites(&db, img, f[0], f[1]).expect("SSA");
    assert!(views.iter().all(|(_, v)| v.read && v.take == Take::Open), "{views:?}");
    let mut cache = SiteCache::default();
    let (db, img, f) = rax_at_a_tail();
    let views = cache.sites(&db, img, f[0], f[1]).expect("SSA");
    assert!(views.iter().all(|(_, v)| v.read && v.take == Take::Open), "{views:?}");
    assert!(matches!(width(&db, img, f[1], &mut cache), Width::Unseen(_)));
}

/// Every address of `f` (its SSA operations'), for the x86 oracle.
fn addresses(db: &Database, img: ImageInput, f: u64) -> Vec<u64> {
    let ssa = vir_ssa(db, img, Function::new(db, f)).as_ref().expect("SSA");
    let mut out: Vec<u64> = ssa.blocks.iter().flat_map(|b| &b.ops).map(|o| o.addr).collect();
    out.dedup();
    out
}

/// The x86 oracle on the bad shapes: no address of `f` proves its own
/// `edx` — brought back through `esi`, loaded from the argument the keeper
/// pushed its `edx` as, or a callee's result built from the keeper's `edx`
/// —, and the computed control does at its write.
#[test]
fn oracle_x86_names_the_caller_s_edx() {
    for (what, (db, img, f)) in [
        ("through esi", edx_through_esi()),
        ("from the argument", edx_from_the_argument()),
        ("through a callee", edx_through_a_callee()),
    ] {
        for at in addresses(&db, img, f[1]) {
            assert!(own_edx_fact(&db, img, f[1], at).is_err(), "{what}: {at:#x} proven");
        }
    }
    let (db, img, f) = image(
        32,
        &[keeper32, |a, _| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mov(edx, 0x10)?;
            a.mov(eax, dword_ptr(eax))?;
            a.ret()
        }],
    );
    let proven = addresses(&db, img, f[1])
        .into_iter()
        .filter(|&at| own_edx_fact(&db, img, f[1], at).is_ok());
    assert_eq!(proven.count(), 1, "the write of edx");
}

#[test]
fn checker_shape_b() {
    let (db, img, _) = shape_b();
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
}

#[test]
fn checker_refused_caller() {
    let (db, img, _) = refused_caller();
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
}

#[test]
fn checker_uncalled_forwarder() {
    let (db, img, _) = uncalled_forwarder();
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
}

#[test]
fn checker_edx_through_esi() {
    let (db, img, _) = edx_through_esi();
    assert_eq!(breaches(&db, img, 32), Vec::<String>::new());
}
