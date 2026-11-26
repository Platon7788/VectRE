//! A recursion closed by a tail jump — the `/INCREMENTAL` ILT stub `t: jmp
//! f` that `f` calls itself through, a forwarder `g: ...; jmp f` — is one
//! component of the fixed point (`call_sccs` has the tail edges `signature`
//! follows): the answer is the same whichever member is asked first, and
//! the same as the direct `call f` form's. x86 and x64; and the local
//! signature reads an import's declaration as the full one does. A
//! forwarder laid out right before its target (`jmp $+2`, `jmp $+5`) is
//! such a tail edge too.

mod common;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;
use common::corpus::corpus_dir;
use iced_x86::code_asm::*;

use vect_db::queries::{Function, functions};
use vect_db::{
    call_sccs, jump_callers, jump_sites, local_signature, plain_function_name, signature,
};
use vect_decomp::{Confidence, Partial, Signature, ValueKind};

const ENTRY: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;
const ENTRY32: u64 = pe_fixture::PREFERRED_BASE_32 + pe_fixture::TEXT_RVA as u64;
const OFFSETS: [u32; 3] = [0, 0x40, 0x80];

type Body = fn(&mut CodeAssembler, u32, &[u64]) -> Result<(), IcedError>;

/// An image of `bits`: function `i` at `.text + OFFSETS[i]` (the first is
/// the entry point), x64 with its `.pdata` entries.
fn image(bits: u32, bodies: &[Body]) -> (Vec<u8>, Vec<u64>) {
    image_at(bits, &OFFSETS, bodies)
}

/// [`image`] with function `i` at `.text + offsets[i]`, ascending.
fn image_at(bits: u32, offsets: &[u32], bodies: &[Body]) -> (Vec<u8>, Vec<u64>) {
    let entry = if bits == 64 { ENTRY } else { ENTRY32 };
    let funcs: Vec<u64> = offsets.iter().map(|&o| entry + u64::from(o)).collect();
    let (mut text, mut pdata) = (Vec::new(), Vec::new());
    for (i, body) in bodies.iter().enumerate() {
        let mut a = CodeAssembler::new(bits).unwrap();
        body(&mut a, bits, &funcs).unwrap();
        let code = a.assemble(funcs[i]).unwrap();
        let off = offsets[i] as usize;
        assert!(text.len() <= off, "function {i} overlaps the previous one");
        text.resize(off, 0xCC);
        text.extend(code);
        let begin_rva = pe_fixture::TEXT_RVA + offsets[i];
        let end_rva = pe_fixture::TEXT_RVA + text.len() as u32;
        pdata.push(pe_fixture::RuntimeFunction { begin_rva, end_rva });
    }
    let pe = if bits == 64 {
        pe_fixture::x64().with_text(text).with_pdata(pdata).build()
    } else {
        pe_fixture::x86().with_text(text).build()
    };
    (pe, funcs)
}

/// The entry point: `if (f1(p)) *q = 1; return 0;` — x64 testing `eax`,
/// x86 its low byte (`test al, al`), `edx` zeroed.
fn reader(a: &mut CodeAssembler, bits: u32, f: &[u64]) -> Result<(), IcedError> {
    let mut skip = a.create_label();
    if bits == 64 {
        a.sub(rsp, 0x28)?;
        a.call(f[1])?;
        a.test(eax, eax)?;
        a.je(skip)?;
        a.mov(dword_ptr(rbx), 1)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
    } else {
        a.call(f[1])?;
        a.test(al, al)?;
        a.je(skip)?;
        a.mov(dword_ptr(ebx), 1)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.xor(edx, edx)?;
    }
    a.ret()
}

/// `int f(node *n) { if (!n) return 0; return f2(n->next); }` — `f2` the
/// stub or forwarder back to `f`, or `f` itself (`direct`).
fn find_by(a: &mut CodeAssembler, bits: u32, target: u64) -> Result<(), IcedError> {
    let mut base = a.create_label();
    if bits == 64 {
        a.sub(rsp, 0x28)?;
        a.test(rcx, rcx)?;
        a.je(base)?;
        a.mov(rcx, qword_ptr(rcx))?;
        a.call(target)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut base)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
    } else {
        a.test(ecx, ecx)?;
        a.je(base)?;
        a.mov(ecx, dword_ptr(ecx))?;
        a.call(target)?;
        a.ret()?;
        a.set_label(&mut base)?;
        a.xor(eax, eax)?;
    }
    a.ret()
}

/// `f1` and `f2`'s answers on a fresh database of `pe`, `first` asked first.
fn by_order(pe: &[u8], f: &[u64], first: usize) -> (Partial<Signature>, Partial<Signature>) {
    let (db, img) = vect_db::open(pe).unwrap();
    for &g in &f[1..] {
        assert!(functions(&db, img).contains(&g), "{g:#x} not found");
    }
    let second = if first == 1 { 2 } else { 1 };
    let a = signature(&db, img, Function::new(&db, f[first])).clone();
    let b = signature(&db, img, Function::new(&db, f[second])).clone();
    if first == 1 { (a, b) } else { (b, a) }
}

#[test]
fn a_recursion_closed_by_a_tail_does_not_depend_on_the_query_order() {
    // Not one component, the stub saw `f`'s bottom as a callee not known
    // and its entry `rax` as a full register its reader confirmed: asked
    // first, `f` read that as a sure `Int:8 Confirmed` (x86: the stub's
    // `Confirmed` no-byte made `f` no byte); asked second, a guess.
    let stub: Body = |a, _, f| a.jmp(f[1]);
    let forwarder: Body = |a, bits, f| {
        if bits == 64 {
            a.mov(rcx, qword_ptr(rcx + 8))?;
        } else {
            a.mov(ecx, dword_ptr(ecx + 4))?;
        }
        a.jmp(f[1])
    };
    let find: Body = |a, bits, f| find_by(a, bits, f[2]);
    let direct: Body = |a, bits, f| find_by(a, bits, f[1]);
    for bits in [64, 32] {
        // The same function calling itself directly: the answer the tail
        // forms must give.
        let (pe, f) = image(bits, &[reader, direct]);
        let (db, img) = vect_db::open(&pe).unwrap();
        let want = signature(&db, img, Function::new(&db, f[1])).value.clone();
        let r = want.ret.expect("int");
        assert_eq!((r.kind, r.size), (ValueKind::Int, 4), "{bits} direct: {want:?}");
        for (name, closing) in [("stub", stub), ("forwarder", forwarder)] {
            let tag = format!("{bits} {name}");
            let (pe, f) = image(bits, &[reader, find, closing]);
            let (f_first, t_first) = (by_order(&pe, &f, 1), by_order(&pe, &f, 2));
            assert_eq!(f_first, t_first, "{tag}");
            let s = &f_first.0.value;
            assert_eq!(s.ret, want.ret, "{tag}: {s:?}");
            assert_eq!(s.ret_byte_fit, want.ret_byte_fit, "{tag}: {s:?}");
            assert!(!s.ret_pending && !f_first.1.value.ret_pending, "{tag}: {f_first:?}");
        }
    }
}

#[test]
fn the_local_signature_reads_an_import_declaration() {
    // `-Od` CRT wrappers (`struct tm *gmtime(const time_t *t) { return
    // _gmtime64(t); }`, x86 `time_t time(time_t *t) { return _time64(t);
    // }`): read locally — a member of a component over `SCC_MAX`, of
    // another depth band — the result is the declaration's, not a guessed
    // register (x86 `_time64`: `edx:eax` by the declaration, the call's
    // `edx` a clobber without it).
    let cases: [(&str, [(&str, u16); 2]); 2] = [
        ("lua-x64-Od", [("gmtime", 8), ("time", 8)]),
        ("lua-x86-Od", [("gmtime", 4), ("time", 8)]),
    ];
    for (stem, wrappers) in cases {
        let exe = corpus_dir().join("build").join(format!("{stem}.exe"));
        if !exe.is_file() {
            vect_image::test_input::missing(format_args!("{}: not built", exe.display()));
            continue;
        }
        let (db, img) = vect_db::open_path_with_sidecar(&exe, &vect_image::Cancel::none()).unwrap();
        for (name, size) in wrappers {
            let addr = functions(&db, img)
                .iter()
                .copied()
                .find(|&a| plain_function_name(&db, img, a) == name)
                .unwrap_or_else(|| panic!("no {name} in {stem}"));
            let s = &local_signature(&db, img, Function::new(&db, addr)).value;
            let r = s.ret.expect("int");
            assert_eq!((r.kind, r.size), (ValueKind::Int, size), "{stem} {name}: {s:?}");
            assert!(!s.ret_width_guessed, "{stem} {name}: {s:?}");
            assert_ne!(r.confidence, Confidence::Unknown, "{stem} {name}");
        }
    }
}

/// The forwarder `g: mov rcx, [rcx+8]; jmp f` (x86 `ecx`, `+4`) by a short
/// (`EB 00`) or near (`E9 00000000`) jump to the next instruction — `f`
/// laid out right after it; its length in bytes.
fn adjacent_forwarder(a: &mut CodeAssembler, bits: u32, short: bool) -> Result<u32, IcedError> {
    if bits == 64 {
        a.mov(rcx, qword_ptr(rcx + 8))?;
    } else {
        a.mov(ecx, dword_ptr(ecx + 4))?;
    }
    if short {
        a.db(&[0xEB, 0x00])?;
    } else {
        a.db(&[0xE9, 0, 0, 0, 0])?;
    }
    Ok(if bits == 64 { 4 } else { 3 } + if short { 2 } else { 5 })
}

/// Where an [`adjacent_forwarder`] starts, its target at `target`.
fn before(bits: u32, short: bool, target: u32) -> u32 {
    let mut a = CodeAssembler::new(bits).unwrap();
    target - adjacent_forwarder(&mut a, bits, short).unwrap()
}

const SHORT: Body = |a, bits, _| adjacent_forwarder(a, bits, true).map(|_| ());
const NEAR: Body = |a, bits, _| adjacent_forwarder(a, bits, false).map(|_| ());

#[test]
fn a_forwarder_right_before_its_target_closes_the_cycle_by_a_tail() {
    // `f: ...; call g` and `g: mov rcx, [rcx+8]; jmp f` with `f` right after
    // `g`: the jump's target is its next instruction. The CFG stops at `f`
    // and the frame takes the jump for a tail, but the jump was no tail
    // edge (a target at the next address was dropped): `f` and `g` sat in
    // two components, and the answer depended on who was asked first.
    // The same answer as the direct form's, whichever is asked first.
    let reader_f: Body = |a, bits, f| reader(a, bits, &[f[0], f[2]]);
    let find: Body = |a, bits, f| find_by(a, bits, f[1]);
    let direct: Body = |a, bits, f| find_by(a, bits, f[1]);
    for bits in [64, 32] {
        let (pe, f) = image(bits, &[reader, direct]);
        let (db, img) = vect_db::open(&pe).unwrap();
        let want = signature(&db, img, Function::new(&db, f[1])).value.clone();
        for (name, closing, short) in [("short", SHORT, true), ("near", NEAR, false)] {
            let tag = format!("{bits} {name}");
            // The reader, the forwarder `g`, `f` right after it.
            let offsets = [0, before(bits, short, 0x80), 0x80];
            let (pe, at) = image_at(bits, &offsets, &[reader_f, closing, find]);
            let (g, ff) = (at[1], at[2]);
            let ask = |first: u64, second: u64| {
                let (db, img) = vect_db::open(&pe).unwrap();
                assert!(functions(&db, img).contains(&g), "{tag}: {g:#x} not found");
                let a = signature(&db, img, Function::new(&db, first)).clone();
                let b = signature(&db, img, Function::new(&db, second)).clone();
                (a, b)
            };
            let (f_first, g_second) = ask(ff, g);
            let (g_first, f_second) = ask(g, ff);
            assert_eq!((&f_first, &g_second), (&f_second, &g_first), "{tag}: query order");
            let s = &f_first.value;
            assert_eq!(s.ret, want.ret, "{tag}: {s:?}");
            assert_eq!(s.ret_byte_fit, want.ret_byte_fit, "{tag}: {s:?}");
            let (db, img) = vect_db::open(&pe).unwrap();
            let jumps = jump_sites(&db, img, Function::new(&db, g)).clone();
            assert_eq!(jumps.iter().map(|&(_, t)| t).collect::<Vec<_>>(), vec![ff], "{tag}");
            assert_eq!(jump_callers(&db, img).get(&ff), Some(&vec![g]), "{tag}");
            let sccs = call_sccs(&db, img);
            assert_eq!(sccs.scc_of(g).unwrap().id, sccs.scc_of(ff).unwrap().id, "{tag}");
        }
    }
}

#[test]
fn the_callers_of_a_forwarder_right_before_its_target_are_its_callers() {
    // `g` returns `edx:eax` (x86 `mov eax, [ecx]; cdq`) or a pointer (x64
    // `lea rax, [rcx+8]`); its only direct caller `d` ignores the high half
    // (x64: the whole result); the entry point reads the forwarder `w: ...;
    // jmp g`'s whole result. With `w` right before `g` the jump was not in
    // `jump_callers`: `g`'s callers looked complete — x86 `Int:4
    // Confirmed`, x64 `void`. The answer is the one of `w` placed apart.
    let entry: Body = |a, bits, f| {
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.call(f[2])?;
            a.mov(qword_ptr(rbx), rax)?;
            a.call(f[1])?;
            a.xor(eax, eax)?;
            a.add(rsp, 0x28)?;
        } else {
            a.call(f[2])?;
            a.mov(dword_ptr(ebx), eax)?;
            a.mov(dword_ptr(ebx + 4), edx)?;
            a.call(f[1])?;
            a.xor(eax, eax)?;
            a.xor(edx, edx)?;
        }
        a.ret()
    };
    let direct: Body = |a, bits, f| {
        if bits == 64 {
            a.sub(rsp, 0x28)?;
            a.call(f[3])?;
            a.xor(eax, eax)?;
            a.add(rsp, 0x28)?;
        } else {
            a.call(f[3])?;
            a.mov(dword_ptr(ebx), eax)?;
            a.xor(eax, eax)?;
            a.xor(edx, edx)?;
        }
        a.ret()
    };
    let wide: Body = |a, bits, _| {
        if bits == 64 {
            a.lea(rax, qword_ptr(rcx + 8))?;
        } else {
            a.mov(eax, dword_ptr(ecx))?;
            a.cdq()?;
        }
        a.ret()
    };
    let apart: Body = |a, bits, f| {
        if bits == 64 {
            a.mov(rcx, qword_ptr(rcx + 8))?;
        } else {
            a.mov(ecx, dword_ptr(ecx + 4))?;
        }
        a.jmp(f[3])
    };
    for bits in [64, 32] {
        let answers = |pe: &[u8], at: &[u64]| {
            let (db, img) = vect_db::open(pe).unwrap();
            let g = signature(&db, img, Function::new(&db, at[3])).value.clone();
            let w = signature(&db, img, Function::new(&db, at[2])).value.clone();
            let callers = jump_callers(&db, img).get(&at[3]).cloned().unwrap_or_default();
            (g, w, callers)
        };
        let (pe, at) = image_at(bits, &[0, 0x40, 0x80, 0xC0], &[entry, direct, apart, wide]);
        let (want_g, want_w, callers) = answers(&pe, &at);
        assert_eq!(callers, vec![at[2]], "{bits} apart");
        let r = want_g.ret.expect("an integer");
        assert_eq!((r.kind, r.size), (ValueKind::Int, 8), "{bits} apart: {want_g:?}");
        for (name, closing, short) in [("short", SHORT, true), ("near", NEAR, false)] {
            let tag = format!("{bits} {name}");
            let offsets = [0, 0x40, before(bits, short, 0xC0), 0xC0];
            let (pe, at) = image_at(bits, &offsets, &[entry, direct, closing, wide]);
            let (g, w, callers) = answers(&pe, &at);
            assert_eq!(callers, vec![at[2]], "{tag}");
            assert_eq!(g.ret, want_g.ret, "{tag}: {g:?}");
            assert_eq!(w.ret, want_w.ret, "{tag}: {w:?}");
        }
    }
}
