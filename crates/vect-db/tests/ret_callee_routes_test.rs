//! Review 0631c4c0, on synthetic images: routes by which a caller's value
//! came back while the rules proved it did not.
//!
//! - x64 `rax` through a tail target that writes it on one path and asks a
//!   callee keeping it on the other — a φ of the two in one exit (#1a), a
//!   `Return` beside a tail (#1b) — and through a memory round trip in the
//!   target (#2: a spill and a reload, `push`/`pop`, a reload on one path).
//! - x86 `edx` a found callee writes into the caller's frame without any
//!   escaped address: its own stack parameter (#3a), below the caller's SP
//!   (#3b); and an indirect call into the image handing the argument back
//!   (#4).
//! - The dynamic oracle's blind spot: a caller saving all of `rax` in
//!   `xmm0` (#5).
//!
//! Each is no `Confirmed` return and the image check finds no breach; the
//! oracles — the dynamic one by execution and the static ones — name the
//! caller's value on their own.
//!
//! Review 850a2460, on the same images: x64 `rax` handed on through `rcx`
//! into a callee that returns it (#1); x86 imports taking the caller's
//! value in `ecx` — C++ `__thiscall`/`__fastcall`, an undecorated or
//! unknown convention — or in `edx`, which an import not touching it hands
//! back (#2/#3), beside the controls handed nothing of the caller's.

mod common;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;
use iced_x86::code_asm::*;

use common::ret_dyn::{dword_dyn, own_edx_dyn};
use common::ret_oracle_x64::{SiteCache, Take};
use common::ret_oracle_x86::own_edx_fact;
use vect_db::queries::{Function, functions, vir_ssa};
use vect_db::{Database, ImageInput, signature, summary};
use vect_decomp::{Confidence, Return};

const ENTRY: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;
const ENTRY32: u64 = pe_fixture::PREFERRED_BASE_32 + pe_fixture::TEXT_RVA as u64;

type Body = fn(&mut CodeAssembler, &[u64]) -> Result<(), IcedError>;

/// An image of `bits`: function `i` at `base + 0x40 * i` (the first is the
/// entry point), x64 with its `.pdata` entry, the rest of `.text` `int3`.
fn image(bits: u32, bodies: &[Body]) -> (Database, ImageInput, Vec<u64>) {
    image_importing(bits, bodies, None)
}

/// [`image`] with an x86 import directory in `.edata` (RVA 0x3000): one
/// DLL, its names by hint at the IAT slots [`iat`]`(k)`.
fn image_importing(
    bits: u32,
    bodies: &[Body],
    imports: Option<(&str, &[&str])>,
) -> (Database, ImageInput, Vec<u64>) {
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
    let mut pe = if bits == 64 {
        pe_fixture::x64().with_text(text).with_pdata(pdata).build()
    } else {
        pe_fixture::x86().with_text(text).build()
    };
    if let Some((dll, names)) = imports {
        add_imports(&mut pe, dll, names);
    }
    let (db, img) = vect_db::open(&pe).unwrap();
    for a in &at[..] {
        assert!(functions(&db, img).contains(a), "{a:#x} not found");
    }
    (db, img, at)
}

/// The x86 IAT slot of import `k` ([`image_importing`]).
fn iat(k: u32) -> u32 {
    pe_fixture::PREFERRED_BASE_32 as u32 + 0x3080 + 4 * k
}

/// An import directory of `dll` importing `names` by hint, in the x86
/// fixture's `.edata` section: the descriptor at RVA 0x3000, the lookup
/// table at 0x3040, the IAT at 0x3080, the DLL name at 0x3100, the hints
/// from 0x3120.
fn add_imports(pe: &mut [u8], dll: &str, names: &[&str]) {
    let raw = (pe_fixture::SIZE_OF_HEADERS + 2 * pe_fixture::FILE_ALIGNMENT) as usize;
    let rva0 = pe_fixture::EDATA_RVA;
    let at = |rva: u32| raw + (rva - rva0) as usize;
    let dirs = 0x80 + 4 + 20 + 0x60;
    pe_fixture::write32(pe, dirs + 8, rva0);
    pe_fixture::write32(pe, dirs + 8 + 4, 40);
    pe_fixture::write32(pe, dirs + 12 * 8, rva0 + 0x80);
    pe_fixture::write32(pe, dirs + 12 * 8 + 4, 4 * (names.len() as u32 + 1));
    pe_fixture::write32(pe, at(rva0), rva0 + 0x40);
    pe_fixture::write32(pe, at(rva0) + 12, rva0 + 0x100);
    pe_fixture::write32(pe, at(rva0) + 16, rva0 + 0x80);
    pe[at(rva0 + 0x100)..at(rva0 + 0x100) + dll.len()].copy_from_slice(dll.as_bytes());
    let mut hint = rva0 + 0x120;
    for (k, n) in names.iter().enumerate() {
        pe_fixture::write32(pe, at(rva0 + 0x40) + 4 * k, hint);
        pe_fixture::write32(pe, at(rva0 + 0x80) + 4 * k, hint);
        let b = n.as_bytes();
        pe[at(hint) + 2..at(hint) + 2 + b.len()].copy_from_slice(b);
        hint += (2 + b.len() as u32 + 1 + 1) & !1;
    }
}

fn ret(db: &Database, img: ImageInput, addr: u64) -> Option<Return> {
    signature(db, img, Function::new(db, addr)).value.ret
}

/// The `/LTCG` keeper: `push edx; call f; ..; mov ecx, [edx+5]; ..` (`f`
/// at `f[1]`).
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

/// #3a: `g` writes its own stack parameter — the slot `f` pushed — and
/// `f` reads it back into `edx`.
fn callee_writes_its_param() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[
            keeper32,
            |a, f| {
                a.mov(dword_ptr(0x50_0000u32), edx)?;
                a.push(0)?;
                a.call(f[2])?;
                a.mov(edx, dword_ptr(esp))?;
                a.add(esp, 4)?;
                a.mov(eax, 1)?;
                a.ret()
            },
            |a, _| {
                a.mov(eax, dword_ptr(0x50_0000u32))?;
                a.mov(dword_ptr(esp + 4), eax)?;
                a.ret()
            },
        ],
    )
}

/// #3b: `g` leaves the caller's `edx` below `f`'s SP; `f` reads it there.
fn below_sp_after_a_call() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[
            keeper32,
            |a, f| {
                a.mov(dword_ptr(0x50_0000u32), edx)?;
                a.call(f[2])?;
                a.mov(edx, dword_ptr(esp - 8))?;
                a.mov(eax, 1)?;
                a.ret()
            },
            |a, _| {
                a.push(dword_ptr(0x50_0000u32))?;
                a.pop(eax)?;
                a.xor(eax, eax)?;
                a.ret()
            },
        ],
    )
}

/// #4: an indirect call through a global holding `g`, which returns its
/// argument — the caller's.
fn indirect_identity() -> (Database, ImageInput, Vec<u64>) {
    image(
        32,
        &[
            keeper32,
            |a, f| {
                a.mov(dword_ptr(0x50_0000u32), f[2] as u32)?;
                a.push(dword_ptr(esp + 4))?;
                a.call(dword_ptr(0x50_0000u32))?;
                a.add(esp, 4)?;
                a.mov(edx, eax)?;
                a.ret()
            },
            |a, _| {
                a.mov(eax, dword_ptr(esp + 4))?;
                a.ret()
            },
        ],
    )
}

/// `lu_mem f(..)`: `lea eax, [rcx+rdx*2+1]; ret`.
fn lea32(a: &mut CodeAssembler, _: &[u64]) -> Result<(), IcedError> {
    a.lea(eax, dword_ptr(rcx + rdx * 2 + 1))?;
    a.ret()
}

/// `call f; mov [rbx], eax; add rsp, 28h; jmp h` (`f` at `f[1]`, `h` at
/// `f[2]`).
fn tail_caller(a: &mut CodeAssembler, f: &[u64]) -> Result<(), IcedError> {
    a.sub(rsp, 0x28)?;
    a.call(f[1])?;
    a.mov(dword_ptr(rbx), eax)?;
    a.add(rsp, 0x28)?;
    a.jmp(f[2])
}

/// #1a: `h` writes `rax` on one path and calls `g` (`ret`: keeps it) on
/// the other; both meet at one `ret`.
fn phi_own_and_keeping_call() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            tail_caller,
            lea32,
            |a, f| {
                let (mut skip, mut join) = (a.create_label(), a.create_label());
                a.sub(rsp, 0x28)?;
                a.test(ecx, ecx)?;
                a.je(skip)?;
                a.xor(eax, eax)?;
                a.jmp(join)?;
                a.set_label(&mut skip)?;
                a.call(f[3])?;
                a.set_label(&mut join)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            |a, _| a.ret(),
        ],
    )
}

/// #1b: `h` writes `rax` and returns on one path, tails into `g` (`ret`)
/// on the other.
fn own_or_tail_into_a_keeper() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            tail_caller,
            lea32,
            |a, f| {
                let mut skip = a.create_label();
                a.test(ecx, ecx)?;
                a.je(skip)?;
                a.xor(eax, eax)?;
                a.ret()?;
                a.set_label(&mut skip)?;
                a.jmp(f[3])
            },
            |a, _| a.ret(),
        ],
    )
}

/// #2: `h` spills `rax`, clears it and reloads it.
fn spill_and_reload() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[tail_caller, lea32, |a, _| {
            a.mov(qword_ptr(rsp + 8), rax)?;
            a.xor(eax, eax)?;
            a.mov(rax, qword_ptr(rsp + 8))?;
            a.ret()
        }],
    )
}

/// #2: `push rax; xor eax, eax; pop rax`.
fn push_and_pop() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[tail_caller, lea32, |a, _| {
            a.push(rax)?;
            a.xor(eax, eax)?;
            a.pop(rax)?;
            a.ret()
        }],
    )
}

/// #2: a φ of an own write and a reload.
fn reload_on_a_path() -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[tail_caller, lea32, |a, _| {
            let (mut l, mut r) = (a.create_label(), a.create_label());
            a.mov(qword_ptr(rsp + 8), rax)?;
            a.test(ecx, ecx)?;
            a.jne(l)?;
            a.mov(rax, qword_ptr(rsp + 8))?;
            a.jmp(r)?;
            a.set_label(&mut l)?;
            a.xor(eax, eax)?;
            a.set_label(&mut r)?;
            a.ret()
        }],
    )
}

type Shape = (&'static str, fn() -> (Database, ImageInput, Vec<u64>));

const X86: [Shape; 3] = [
    ("a callee writes its parameter", callee_writes_its_param),
    ("below SP after a call", below_sp_after_a_call),
    ("an indirect identity", indirect_identity),
];

const X64: [Shape; 5] = [
    ("phi of own and a keeping call", phi_own_and_keeping_call),
    ("own or a tail into a keeper", own_or_tail_into_a_keeper),
    ("spill and reload", spill_and_reload),
    ("push and pop", push_and_pop),
    ("reload on a path", reload_on_a_path),
];

#[test]
fn the_review_shapes_are_no_confirmed_return_and_pass_the_check() {
    // Every shape's breaches and `Confirmed` returns, all named at once.
    let mut wrong = Vec::new();
    for (bits, shapes) in [(32u8, &X86[..]), (64, &X64[..])] {
        for (what, shape) in shapes {
            let (db, img, f) = shape();
            for b in common::ret_proof::check_image(&db, img, bits).violations {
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

/// Both x86 oracles on their own: the run sees the `edx` written last
/// change with the caller's input, the static rule proves no write own.
#[test]
fn the_oracles_name_the_caller_s_edx() {
    for (what, shape) in X86 {
        let (db, img, f) = shape();
        let writes = edx_writes(&db, img, f[1]);
        let last = *writes.last().expect("an edx write");
        let r = own_edx_dyn(&db, img, f[1], last);
        assert!(r.is_err(), "{what}: {last:#x}: {r:?}");
        for at in writes {
            assert!(own_edx_fact(&db, img, f[1], at).is_err(), "{what}: {at:#x} proven");
        }
    }
}

/// The x64 oracles on their own: the run sees `rax[63:32]` handed to the
/// exit of an entry nobody calls; the static walk leaves `rax` at the tail
/// open.
#[test]
fn the_oracles_name_rax_left_at_the_tail() {
    for (what, shape) in X64 {
        let (db, img, f) = shape();
        let r = dword_dyn(&db, img, f[1]);
        assert!(r.is_err(), "{what}: {r:?}");
        let mut cache = SiteCache::default();
        let views = cache.sites(&db, img, f[0], f[1]).expect("SSA");
        assert!(views.iter().all(|(_, v)| v.read && v.take == Take::Open), "{what}: {views:?}");
    }
}

/// #5: the caller `c` returns all of `rax` in `xmm0` and clears `rax`;
/// the run compares `xmm0` too.
#[test]
fn the_dynamic_oracle_compares_xmm0() {
    let (db, img, f) = image(
        64,
        &[
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[1])?;
                a.movq(xmm0, rax)?;
                a.xor(eax, eax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            lea32,
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[0])?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
        ],
    );
    let r = dword_dyn(&db, img, f[1]);
    assert!(r.is_err(), "{r:?}");
}

/// Review 850a2460 #1: `d` reads all of `rax` of `f0`, which calls `f1`
/// (`lea32`), stores its `eax` and tails into `h` — `h` hands its incoming
/// `rax` on through `rcx` into `g` (`mov rax, rcx; ret`), by a tail (a) or
/// a call (b): `f1`'s `rax` reaches `d` whole. The control `h` writes it.
fn through_rcx(h: Body) -> (Database, ImageInput, Vec<u64>) {
    image(
        64,
        &[
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[1])?;
                a.mov(qword_ptr(rbx), rax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            |a, f| {
                a.sub(rsp, 0x28)?;
                a.call(f[2])?;
                a.mov(dword_ptr(rbx), eax)?;
                a.add(rsp, 0x28)?;
                a.jmp(f[3])
            },
            lea32,
            h,
            |a, _| {
                a.mov(rax, rcx)?;
                a.ret()
            },
        ],
    )
}

#[test]
fn rax_handed_on_through_another_register_is_no_output() {
    let tail: Body = |a, f| {
        a.mov(rcx, rax)?;
        a.jmp(f[4])
    };
    let call: Body = |a, f| {
        a.sub(rsp, 0x28)?;
        a.mov(rcx, rax)?;
        a.call(f[4])?;
        a.add(rsp, 0x28)?;
        a.ret()
    };
    let slot = vect_decomp::Abi::for_bits(64).ret_int;
    for (what, h) in [("a tail", tail), ("a call", call)] {
        let (db, img, f) = through_rcx(h);
        let s = &summary(&db, img, Function::new(&db, f[3])).value;
        assert!(!s.outputs.contains(&slot) && !s.ignores.contains(&slot), "{what}: {s:?}");
        let r = ret(&db, img, f[2]);
        assert!(r.is_none_or(|r| r.confidence != Confidence::Confirmed), "{what}: {r:?}");
        assert_eq!(common::ret_proof::check_image(&db, img, 64).violations, Vec::<String>::new());
        assert!(dword_dyn(&db, img, f[2]).is_err(), "{what}: the run sees rax[63:32] come back");
    }
    // The control: `h` writes `eax` — `f1` keeps its proven width.
    let (db, img, f) = through_rcx(|a, _| {
        a.xor(eax, eax)?;
        a.ret()
    });
    let r = ret(&db, img, f[2]);
    assert!(r.is_some_and(|r| r.confidence == Confidence::Confirmed && r.size == 4), "{r:?}");
    let t = common::ret_proof::check_image(&db, img, 64);
    assert_eq!(t.violations, Vec::<String>::new());
}

/// Review 850a2460 #2/#3: `f` (`f[1]`, read by [`keeper32`]) ends in a call
/// through the IAT slot of `dll!name`. Its `edx` is the caller's unless
/// every input the import may take is `f`'s own.
fn importing(dll: &str, name: &str, body: Body) -> (Database, ImageInput, Vec<u64>) {
    image_importing(32, &[keeper32, body], Some((dll, &[name])))
}

type ImportShape = (&'static str, &'static str, &'static str, Body);

/// The caller's value reaches the import: in `ecx` of a C++ `__thiscall`
/// or `__fastcall` (`?..`), of an undecorated or ordinal import whose
/// convention nobody knows (ntoskrnl exports `InterlockedExchange`, a
/// `__fastcall`, undecorated), in `edx` of any import — one that leaves
/// `edx` alone (`GetLastError`) returns the caller's —, or through a
/// local whose address it is handed.
const FED: [ImportShape; 7] = [
    ("C++ fastcall, the caller's argument in ecx", "lib.dll", "?get@@YIHH@Z", |a, _| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(iat(0)))?;
        a.ret()
    }),
    ("C++ thiscall, the caller's ecx", "lib.dll", "?get@C@@QAEHXZ", |a, _| {
        a.xor(edx, edx)?;
        a.call(dword_ptr(iat(0)))?;
        a.ret()
    }),
    ("C++ thiscall, the caller's argument in ecx", "lib.dll", "?get@C@@QAEHXZ", |a, _| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(iat(0)))?;
        a.ret()
    }),
    ("undecorated, the caller's argument in ecx", "ntoskrnl.exe", "InterlockedExchange", |a, _| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(iat(0)))?;
        a.ret()
    }),
    ("undecorated, the caller's edx", "ntoskrnl.exe", "InterlockedExchange", |a, _| {
        a.mov(ecx, 0x50_0000u32)?;
        a.call(dword_ptr(iat(0)))?;
        a.ret()
    }),
    ("a stdcall API, the caller's edx", "kernel32.dll", "GetLastError", |a, _| {
        a.xor(ecx, ecx)?;
        a.call(dword_ptr(iat(0)))?;
        a.ret()
    }),
    ("a local holding the caller's argument, by address", "lib.dll", "Get", |a, _| {
        a.sub(esp, 8)?;
        a.mov(ecx, dword_ptr(esp + 12))?;
        a.mov(dword_ptr(esp), ecx)?;
        a.lea(eax, dword_ptr(esp))?;
        a.push(eax)?;
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(iat(0)))?;
        a.add(esp, 8)?;
        a.ret()
    }),
];

/// Handed nothing of the caller's — every register the import may take is
/// cleared —, or declared `__int64` (`_time64`: `edx` is its own high
/// half, whatever it is handed).
const OWN: [ImportShape; 3] = [
    ("a stdcall API handed nothing", "kernel32.dll", "GetLastError", |a, _| {
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(iat(0)))?;
        a.ret()
    }),
    ("C++ thiscall handed a constant", "lib.dll", "?get@C@@QAEHXZ", |a, _| {
        a.mov(ecx, 0x50_0000u32)?;
        a.xor(edx, edx)?;
        a.call(dword_ptr(iat(0)))?;
        a.ret()
    }),
    ("declared __int64, the caller's edx", "msvcrt.dll", "_time64", |a, _| {
        a.push(0)?;
        a.call(dword_ptr(iat(0)))?;
        a.add(esp, 4)?;
        a.ret()
    }),
];

/// The address of the call through the IAT slot in `f`.
fn import_call(db: &Database, img: ImageInput, f: u64) -> u64 {
    let ssa = vir_ssa(db, img, Function::new(db, f)).as_ref().expect("SSA");
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| o.code == vect_ir::OpCode::CallInd)
        .expect("an import call")
        .addr
}

#[test]
fn an_import_s_edx_is_own_only_when_no_input_of_it_may_be_the_caller_s() {
    let mut wrong = Vec::new();
    for (fed, shapes) in [(true, &FED[..]), (false, &OWN[..])] {
        for (what, dll, name, body) in shapes {
            let (db, img, f) = importing(dll, name, *body);
            for b in common::ret_proof::check_image(&db, img, 32).violations {
                wrong.push(format!("{what}: breach {b}"));
            }
            let r = ret(&db, img, f[1]);
            let confirmed = r.is_some_and(|r| r.confidence == Confidence::Confirmed);
            if confirmed == fed {
                wrong.push(format!("{what} ({name}): {r:?}"));
            }
            // The static oracle, by its own reading of the import's inputs.
            let fact = own_edx_fact(&db, img, f[1], import_call(&db, img, f[1]));
            if fact.is_ok() == fed {
                wrong.push(format!("{what} ({name}): the static oracle: {fact:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}
