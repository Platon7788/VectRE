//! A recursion closed by a tail jump — the `/INCREMENTAL` ILT stub `t: jmp
//! f` that `f` calls itself through, a forwarder `g: ...; jmp f` — is one
//! component of the fixed point (`call_sccs` has the tail edges `signature`
//! follows): the answer is the same whichever member is asked first, and
//! the same as the direct `call f` form's. x86 and x64; and the local
//! signature reads an import's declaration as the full one does.

mod common;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;
use common::corpus::corpus_dir;
use iced_x86::code_asm::*;

use vect_db::queries::{Function, functions};
use vect_db::{local_signature, plain_function_name, signature};
use vect_decomp::{Confidence, Partial, Signature, ValueKind};

const ENTRY: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;
const ENTRY32: u64 = pe_fixture::PREFERRED_BASE_32 + pe_fixture::TEXT_RVA as u64;
const OFFSETS: [u32; 3] = [0, 0x40, 0x80];

type Body = fn(&mut CodeAssembler, u32, &[u64]) -> Result<(), IcedError>;

/// An image of `bits`: function `i` at `.text + OFFSETS[i]` (the first is
/// the entry point), x64 with its `.pdata` entries.
fn image(bits: u32, bodies: &[Body]) -> (Vec<u8>, Vec<u64>) {
    let entry = if bits == 64 { ENTRY } else { ENTRY32 };
    let funcs: Vec<u64> = OFFSETS.iter().map(|&o| entry + u64::from(o)).collect();
    let (mut text, mut pdata) = (Vec::new(), Vec::new());
    for (i, body) in bodies.iter().enumerate() {
        let mut a = CodeAssembler::new(bits).unwrap();
        body(&mut a, bits, &funcs).unwrap();
        let code = a.assemble(funcs[i]).unwrap();
        let off = OFFSETS[i] as usize;
        assert!(text.len() <= off, "function {i} overlaps the previous one");
        text.resize(off, 0xCC);
        text.extend(code);
        let begin_rva = pe_fixture::TEXT_RVA + OFFSETS[i];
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
