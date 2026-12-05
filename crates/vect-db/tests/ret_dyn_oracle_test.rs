//! Review c9a9b390, on synthetic images: the shapes by which a caller's
//! value reached an exit while the rules listed only some routes — x86
//! `edx` from a pointer to the argument area kept in a local or a global
//! (#1), from a found callee given the argument's address or reading a
//! global (#2), the remainder of `div` of the entry `edx:eax` (#3); x64 `rax` left at a tail into a target that reads it or
//! keeps it on one path (#4). Each is no `Confirmed` return, the image
//! check finds no breach, and the oracles — the dynamic one by execution
//! ([`common::ret_dyn`]) and the static ones — name the caller's value on
//! their own: with a rule reverted the return comes out `Confirmed` and
//! the check names the breach.

mod common;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;
use iced_x86::code_asm::*;

use common::ret_dyn::{dword_dyn, own_edx_dyn};
use common::ret_oracle_x64::{SiteCache, Take};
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

/// #1, /Od `va_arg`: `f` keeps the address of its argument area in a
/// local, reloads it and loads `edx` through it — the keeper's `edx`.
fn va_list() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[keeper32, |a, _| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.sub(esp, 4)?;
            a.lea(eax, dword_ptr(ebp + 8))?;
            a.mov(dword_ptr(ebp - 4), eax)?;
            a.mov(ecx, dword_ptr(ebp - 4))?;
            a.mov(edx, dword_ptr(ecx))?;
            a.mov(eax, dword_ptr(edx))?;
            a.mov(esp, ebp)?;
            a.pop(ebp)?;
            a.ret()
        }],
    )
}

/// #1, the pointer to the argument area kept in a global.
fn va_global() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[keeper32, |a, _| {
            a.lea(eax, dword_ptr(esp + 4))?;
            a.mov(dword_ptr(0x50_0000u32), eax)?;
            a.mov(ecx, dword_ptr(0x50_0000u32))?;
            a.mov(edx, dword_ptr(ecx))?;
            a.mov(eax, dword_ptr(edx))?;
            a.ret()
        }],
    )
}

/// #2a: the argument's address handed to `int g(int *p) { return *p; }`,
/// its result returned in `edx`.
fn arg_address() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[
            keeper32,
            |a, f| {
                a.lea(eax, dword_ptr(esp + 4))?;
                a.push(eax)?;
                a.call(f[2])?;
                a.add(esp, 4)?;
                a.mov(edx, eax)?;
                a.mov(eax, 1)?;
                a.ret()
            },
            |a, _| {
                a.mov(eax, dword_ptr(esp + 4))?;
                a.mov(eax, dword_ptr(eax))?;
                a.ret()
            },
        ],
    )
}

/// #2b: the entry `edx` stored to a global a parameterless `g` reads.
fn global_callee() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[
            keeper32,
            |a, f| {
                a.mov(dword_ptr(0x50_0000u32), edx)?;
                a.call(f[2])?;
                a.mov(edx, eax)?;
                a.ret()
            },
            |a, _| {
                a.mov(eax, dword_ptr(0x50_0000u32))?;
                a.ret()
            },
        ],
    )
}

/// #3: `div ecx` of the entry `edx:eax` — the remainder in `edx` depends
/// on the keeper's `edx` through the dividend's high part.
fn div_entry_edx() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[keeper32, |a, _| {
            a.mov(eax, 5)?;
            a.mov(ecx, 10)?;
            a.div(ecx)?;
            a.ret()
        }],
    )
}

/// `lu_mem f(..)`: `lea eax, [rcx+rdx*2+1]; ret`.
fn lea32(a: &mut CodeAssembler, _: &[u64]) -> Result<(), IcedError> {
    a.lea(eax, dword_ptr(rcx + rdx * 2 + 1))?;
    a.ret()
}

/// #4: `call f; mov [rbx], eax; add rsp, 28h; jmp h` and `h` (`f[2]`)
/// reading all of `rax` before writing it.
fn tail_reads() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[1])?;
                a.mov(dword_ptr(rbx), eax)?;
                a.add(rsp, 0x28)?;
                a.jmp(f[2])
            },
            lea32,
            |a, _| {
                a.mov(qword_ptr(rcx), rax)?;
                a.xor(eax, eax)?;
                a.ret()
            },
        ],
    )
}

/// #4: the same with `h` writing `rax` on one path only (`if (c) rax =
/// 0;`): on the other it hands `f`'s `rax` to the entry's callers.
fn tail_keeps_on_a_path() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[1])?;
                a.mov(dword_ptr(rbx), eax)?;
                a.add(rsp, 0x28)?;
                a.jmp(f[2])
            },
            lea32,
            |a, _| {
                let mut skip = a.create_label();
                a.test(ecx, ecx)?;
                a.je(skip)?;
                a.xor(eax, eax)?;
                a.set_label(&mut skip)?;
                a.ret()
            },
        ],
    )
}

type Shape = (&'static str, fn() -> (Database, ImageInput, Vec<u64>));

const X86: [Shape; 5] = [
    ("va_list", va_list),
    ("va_list in a global", va_global),
    ("the argument's address to a callee", arg_address),
    ("a global through a callee", global_callee),
    ("div of the entry edx", div_entry_edx),
];

const X64: [Shape; 2] =
    [("tail reads rax", tail_reads), ("tail keeps rax on a path", tail_keeps_on_a_path)];

#[test]
fn the_review_shapes_are_no_confirmed_return_and_pass_the_check() {
    // Every shape's breaches and `Confirmed` returns, all named at once:
    // with a rule reverted the check names each breach.
    let mut wrong = Vec::new();
    for (bits, shapes) in [(32u8, &X86[..]), (64, &X64[..])] {
        for (what, shape) in shapes {
            let (db, img, f) = shape();
            for b in breaches(&db, img, bits) {
                wrong.push(format!("{what}: breach {b}"));
            }
            let r = ret(&db, img, f[1]);
            if r.is_some_and(|r| r.confidence == Confidence::Confirmed) {
                wrong.push(format!("{what}: {r:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// The addresses of `f` writing `edx` (its SSA operations').
fn edx_writes(db: &Database, img: ImageInput, f: u64) -> Vec<u64> {
    let ssa = vir_ssa(db, img, Function::new(db, f)).as_ref().expect("SSA");
    let hi = vect_decomp::Abi::for_bits(32).ret_hi.expect("edx");
    let mut out: Vec<u64> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| {
            o.output.is_some_and(|v| ssa.values[v.index()].location == vect_ir::Location::Slot(hi))
        })
        .map(|o| o.addr)
        .collect();
    out.dedup();
    out
}

/// The dynamic oracle on the x86 shapes: the `edx` written last changes
/// with the caller's input — the run sees the route the rules missed.
#[test]
fn dynamic_oracle_names_the_caller_s_edx() {
    for (what, shape) in X86 {
        let (db, img, f) = shape();
        let last = *edx_writes(&db, img, f[1]).last().expect("an edx write");
        let r = own_edx_dyn(&db, img, f[1], last);
        assert!(r.is_err(), "{what}: {last:#x}: {r:?}");
    }
    // The control: `edx` a constant, unchanged whatever the caller hands in.
    let (db, img, f) = image(
        32,
        &[keeper32, |a, _| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mov(edx, 0x10)?;
            a.mov(eax, dword_ptr(eax))?;
            a.ret()
        }],
    );
    let at = *edx_writes(&db, img, f[1]).last().expect("an edx write");
    let compared = own_edx_dyn(&db, img, f[1], at).expect("a constant edx");
    assert!(compared.compared > 0, "no pair compared");
    let r = ret(&db, img, f[1]).expect("int");
    assert_eq!((r.kind, r.size, r.confidence), (ValueKind::Int, 8, Confidence::Confirmed));
    assert_eq!(breaches(&db, img, 32), Vec::<String>::new());
}

/// The static x86 oracle on the same shapes: no address proves its own
/// `edx`.
#[test]
fn static_oracle_names_the_caller_s_edx() {
    for (what, shape) in X86 {
        let (db, img, f) = shape();
        for at in edx_writes(&db, img, f[1]) {
            assert!(own_edx_fact(&db, img, f[1], at).is_err(), "{what}: {at:#x} proven");
        }
    }
}

/// The oracles on the x64 shapes: the dynamic one sees `rax[63:32]` read
/// (a store by the target, or handed to the exit of an entry nobody
/// calls); the static one leaves `rax` at the tail open.
#[test]
fn oracles_name_rax_left_at_the_tail() {
    for (what, shape) in X64 {
        let (db, img, f) = shape();
        let r = dword_dyn(&db, img, f[1]);
        assert!(r.is_err(), "{what}: {r:?}");
        let mut cache = SiteCache::default();
        let views = cache.sites(&db, img, f[0], f[1]).expect("SSA");
        assert!(views.iter().all(|(_, v)| v.read && v.take == Take::Open), "{what}: {views:?}");
    }
    // The control: a target writing `rax` first on every path.
    let (db, img, f) = image(
        64,
        &[
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[1])?;
                a.mov(dword_ptr(rbx), eax)?;
                a.add(rsp, 0x28)?;
                a.jmp(f[2])
            },
            lea32,
            |a, _| {
                a.xor(eax, eax)?;
                a.ret()
            },
        ],
    );
    let r = ret(&db, img, f[1]).expect("int");
    assert_eq!((r.kind, r.size, r.confidence), (ValueKind::Int, 4, Confidence::Confirmed));
    let compared = dword_dyn(&db, img, f[1]).expect("rax[63:32] unread");
    assert!(compared.compared > 0, "no pair compared");
    assert_eq!(breaches(&db, img, 64), Vec::<String>::new());
}
