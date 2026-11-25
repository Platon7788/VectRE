//! A direct indexed frame access touches an unknown element of its array
//! (F2/F3 of the frame audit).
//!
//! `buf[i] = x` (`mov [esp+ecx*4], eax`) used to be recorded at the array's
//! base only: a known-offset scalar above it printed as a separate C
//! variable the indexed store missed, and elements read only by index after
//! a call looked like the call's outgoing arguments, their stores dropped.
//! The emitted C, compiled with /Od and /O2 and run, must compute what the
//! machine does for indices that hit the array, the scalars above it, and
//! the elements stored by known offsets — x86 FPO (/O2 shape), x86 EBP
//! (/Od shape), x64, and functions MSVC itself compiled at /Od and /O2.
//!
//! An x86 slot pushed for a call is a proven argument only by the callee's
//! `ret N` (`__stdcall`): those witnesses run with `__stdcall` callees, and
//! their `cdecl` twins — whose caller cleanup proves nothing — must refuse.
use super::*;

/// Decompile `pe` at `entries` (the last one runs), compile the C at /Od and
/// /O2 and compare with the machine on `(i, x)` inputs.
fn witness(name: &str, bits: u32, pe: &[u8], entries: &[u64], inputs: &[(u32, u32)]) {
    let (db, img) = open(pe).unwrap();
    let mut c = String::new();
    let mut sig = None;
    for &entry in entries {
        let function = Function::new(&db, entry);
        let s = signature(&db, img, function);
        assert!(s.done, "{name} {entry:#x}: {:?}", s.diagnostics);
        let query = decompile(&db, img, function);
        assert!(query.done, "{name} {entry:#x}: {:?}\n{}", query.diagnostics, query.value.text);
        c.push_str(&query.value.text);
        c.push('\n');
        sig = Some(s.value.clone());
    }
    let (sig, entry) = (sig.unwrap(), *entries.last().unwrap());
    for opt in ["/Od", "/O2"] {
        let coff = load_coff(
            &compile_opt(&c, bits, opt).unwrap_or_else(|e| panic!("{name} {opt}: {e}\n{c}")),
        )
        .unwrap();
        let at = coff.symbol(&emit_c_fn_name(entry)).unwrap();
        for &(i, x) in inputs {
            let mut seed = states()[0].clone();
            seed.gp[1] = u64::from(i);
            seed.gp[2] = u64::from(x);
            let original = run_pe_function(pe, entry, bits, &seed)
                .unwrap_or_else(|e| panic!("{name}: original i={i} x={x:#x}: {e}"));
            let compiled = oracle3::physical::run_coff_signature(&coff, at, bits, &seed, &sig)
                .unwrap_or_else(|e| panic!("{name} {opt} i={i} x={x:#x}: {e}\n{c}"));
            assert_eq!(compiled.0 as u32, original.0 as u32, "{name} {opt} i={i} x={x:#x}\n{c}");
        }
    }
}

/// `pe` decompiled at `entries` (the callees first): the last one refuses
/// for an indexed access whose object the frame cannot place.
fn refuses_index(name: &str, pe: &[u8], entries: &[u64]) {
    let (db, img) = open(pe).unwrap();
    for &entry in entries {
        let _ = signature(&db, img, Function::new(&db, entry));
    }
    let entry = *entries.last().unwrap();
    let query = decompile(&db, img, Function::new(&db, entry));
    let refused = query
        .diagnostics
        .iter()
        .any(|d| d.kind == DiagnosticKind::Refusal && d.message.contains("неизвестным индексом"));
    assert!(refused, "{name} {entry:#x}: {:?}\n{}", query.diagnostics, query.value.text);
}

fn pe32(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(32).unwrap();
    f(&mut a).unwrap();
    pe_fixture::x86().with_text(a.assemble(ENTRY32).unwrap()).build()
}

const X: u32 = 0x5A5A_0101;

/// x86 FPO: `a = 7` at `esp+16` above `buf[4]`; `buf[i] = x; return a +
/// buf[2]`. `i == 4` overwrites `a` on the machine.
#[test]
fn x86_o2_an_indexed_store_reaches_the_scalar_above_its_array() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("indexed frame witness requires MSVC x86"));
        return;
    }
    let pe = pe32(|a| {
        a.sub(esp, 20)?;
        a.mov(dword_ptr(esp + 16), 7)?;
        a.mov(dword_ptr(esp), 1)?;
        a.mov(dword_ptr(esp + 8), 3)?;
        a.mov(ecx, dword_ptr(esp + 24))?;
        a.mov(eax, dword_ptr(esp + 28))?;
        a.mov(dword_ptr(esp + ecx * 4), eax)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.add(eax, dword_ptr(esp + 8))?;
        a.add(esp, 20)?;
        a.ret()
    });
    let inputs: Vec<(u32, u32)> = (0..5).map(|i| (i, X)).collect();
    witness("x86 O2 store", 32, &pe, &[ENTRY32], &inputs);
}

/// x86 FPO, the audit's F3 shape: `buf[0..4] = {1, 2, 3, 4}; g(0); return
/// buf[i];` — the call's argument window covers `buf[1..4]`, read only by
/// index. `g` is `__stdcall` (`ret 4` proves the push its argument) or
/// `cdecl` (`add esp, 4`: the push, unproven, lies below the SP of the read
/// — no byte of the array either way).
#[test]
fn x86_o2_elements_read_by_index_after_a_call_keep_their_stores() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("indexed frame witness requires MSVC x86"));
        return;
    }
    let callee = ENTRY32 + 0x100;
    let pe = |stdcall: bool| {
        let mut a = CodeAssembler::new(32).unwrap();
        a.sub(esp, 16).unwrap();
        for (k, v) in [(0, 1), (4, 2), (8, 3), (12, 4)] {
            a.mov(dword_ptr(esp + k), v).unwrap();
        }
        a.push(0).unwrap();
        a.call(callee).unwrap();
        if !stdcall {
            a.add(esp, 4).unwrap();
        }
        a.mov(eax, dword_ptr(esp + 20)).unwrap();
        a.mov(eax, dword_ptr(esp + eax * 4)).unwrap();
        a.add(esp, 16).unwrap();
        a.ret().unwrap();
        let mut text = a.assemble(ENTRY32).unwrap();
        text.resize(0x100, 0xCC);
        let mut g = CodeAssembler::new(32).unwrap();
        g.xor(eax, eax).unwrap();
        if stdcall {
            g.ret_1(4).unwrap();
        } else {
            g.ret().unwrap();
        }
        text.extend(g.assemble(callee).unwrap());
        pe_fixture::x86().with_text(text).build()
    };
    let inputs: Vec<(u32, u32)> = (0..4).map(|i| (i, 0)).collect();
    witness("x86 O2 F3", 32, &pe(true), &[callee, ENTRY32], &inputs);
    witness("x86 O2 F3 cdecl", 32, &pe(false), &[callee, ENTRY32], &inputs);
}

/// x86 EBP frame: `buf[4]` at `ebp-24` (below the frame pointer the C
/// spells the address from), `b = 9` at `ebp-8`, `a = 7` at `ebp-4`; only
/// `buf[0]` and `buf[2]` are written by known offsets. `i == 4` overwrites
/// `b`, `i == 5` overwrites `a`.
#[test]
fn x86_od_an_indexed_store_below_the_frame_pointer_reaches_the_scalars() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("indexed frame witness requires MSVC x86"));
        return;
    }
    let pe = pe32(|a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 24)?;
        a.mov(dword_ptr(ebp - 4), 7)?;
        a.mov(dword_ptr(ebp - 8), 9)?;
        a.mov(dword_ptr(ebp - 24), 1)?;
        a.mov(dword_ptr(ebp - 16), 3)?;
        a.mov(ecx, dword_ptr(ebp + 8))?;
        a.mov(edx, dword_ptr(ebp + 12))?;
        a.mov(dword_ptr(ebp + ecx * 4 - 24), edx)?;
        a.mov(eax, dword_ptr(ebp - 4))?;
        a.add(eax, dword_ptr(ebp - 8))?;
        a.add(eax, dword_ptr(ebp - 16))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let inputs: Vec<(u32, u32)> = (0..6).map(|i| (i, X)).collect();
    witness("x86 Od store", 32, &pe, &[ENTRY32], &inputs);
}

/// x64: `buf` at `rsp+8`, `buf[2]` stored by offset, `a = 7` at `rsp+32`;
/// `buf[i] = x; return a + buf[2]` with `i == 6` overwriting `a`.
#[test]
fn x64_an_indexed_store_reaches_the_scalar_above_its_array() {
    if !has_compiler() {
        return;
    }
    let pe = machine(|a| {
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.mov(dword_ptr(rsp + 8), 1)?;
        a.mov(dword_ptr(rsp + 16), 3)?;
        a.movsxd(rcx, ecx)?;
        a.mov(dword_ptr(rsp + rcx * 4 + 8), edx)?;
        a.mov(eax, dword_ptr(rsp + 32))?;
        a.add(eax, dword_ptr(rsp + 16))?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let inputs: Vec<(u32, u32)> = [0, 1, 2, 3, 6, 7].iter().map(|&i| (i, X)).collect();
    witness("x64 store", 64, &pe, &[ENTRY], &inputs);
}

/// A local array indexed by a parameter between scalar locals, compiled by
/// MSVC itself at /Od and /O2 (x86 and x64): decompiled, the C must compute
/// the same for every index in bounds.
#[test]
fn msvc_compiled_local_arrays_indexed_by_a_parameter() {
    const SRC: &str = "int f(int i, int x) {\n    volatile int a = 7;\n    int buf[6];\n    \
                       volatile int b = 9;\n    buf[0] = x + 1; buf[1] = i * 5; buf[2] = 11;\n    \
                       buf[3] = x ^ 3; buf[4] = 13; buf[5] = i + 2;\n    buf[i] = x;\n    \
                       return a + b + buf[2] + buf[i ^ 1];\n}\n";
    for bits in [32, 64] {
        if find_msvc(bits).is_none() {
            vect_image::test_input::missing(format_args!("indexed frame witness requires MSVC"));
            return;
        }
        for opt in ["/Od", "/O2"] {
            let coff = load_coff(&compile_opt(SRC, bits, opt).unwrap()).unwrap();
            let text = coff.text_bytes().unwrap();
            let base = coff.sections.iter().find(|s| s.name.starts_with(".text")).unwrap().va;
            let offset = coff.symbol("f").unwrap() - base;
            let (pe, entry) = if bits == 32 {
                (pe_fixture::x86().with_text(text).build(), ENTRY32 + offset)
            } else {
                (pe_fixture::x64().with_text(text).build(), ENTRY + offset)
            };
            let inputs: Vec<(u32, u32)> = (0..6).map(|i| (i, X)).collect();
            witness(&format!("MSVC {bits} {opt}"), bits, &pe, &[entry], &inputs);
        }
    }
}

/// MSVC x86 /O2 compiles this to `sub esp, 1Ch; push esi; push edi`: the
/// callee-saved saves lie below the locals, and `buf[i-3]` (`buf` at
/// `esp+0Ch`) folds its negative displacement into `[esp+edi*4]`, based at
/// the save of `edi`, under that of `esi`. The object runs through the
/// saves to `buf` and the frame top; ending it at the save of `esi` read
/// `buf[i-3]` out of a four-byte array (wrong for every `i`).
#[test]
fn msvc_x86_o2_saves_below_the_locals_under_a_folded_negative_index() {
    const SRC: &str = "int f(int i, int x) {\n    int buf[6];\n    volatile int a = 7;\n    \
                       int p = x * 3, q = x ^ i, r = i * 5;\n    buf[0] = p; buf[1] = q; \
                       buf[2] = r; buf[3] = x; buf[4] = i + 2; buf[5] = 13;\n    \
                       return a + p * q + r + buf[i - 3] + buf[2] + (p ^ r) * q;\n}\n";
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("indexed frame witness requires MSVC x86"));
        return;
    }
    let coff = load_coff(&compile_opt(SRC, 32, "/O2").unwrap()).unwrap();
    let text = coff.text_bytes().unwrap();
    let base = coff.sections.iter().find(|s| s.name.starts_with(".text")).unwrap().va;
    let offset = coff.symbol("f").unwrap() - base;
    // The shape this witnesses: a push after `sub esp`, before the first
    // indexed `esp` access.
    let mut decoder = iced_x86::Decoder::with_ip(32, &text[offset as usize..], 0, 0);
    let (mut sub, mut pushed) = (false, false);
    for ins in decoder.iter().take(64) {
        use iced_x86::{Mnemonic, Register};
        match ins.mnemonic() {
            Mnemonic::Sub if ins.op0_register() == Register::ESP => sub = true,
            Mnemonic::Push if sub => pushed = true,
            _ if ins.memory_base() == Register::ESP && ins.memory_index() != Register::None => {
                break;
            }
            _ => {}
        }
    }
    assert!(sub && pushed, "MSVC no longer pushes the saves after `sub esp`");
    let pe = pe_fixture::x86().with_text(text).build();
    let inputs: Vec<(u32, u32)> = (3..8).map(|i| (i, X)).collect();
    witness("MSVC 32 /O2 saves below locals", 32, &pe, &[ENTRY32 + offset], &inputs);
}

/// `f` and `g` of `src` compiled by MSVC x86 /O2 into one text
/// ([`functions`]): `(text, f's offset, g's offset)`.
fn f_and_g(src: &str) -> (Vec<u8>, u64, u64) {
    let (text, at) = functions(src, &["f", "g"]);
    (text, at[0], at[1])
}

/// The functions `names` of `src` compiled by MSVC x86 /O2 into one text,
/// the first at its own offset: each callee gets a code section of its own,
/// a page above the caller's — it is moved after the caller from 0x100 on
/// (the fixture's `.text` holds 512 bytes) and the caller's calls
/// retargeted. `(text, the offset of each)`.
fn functions(src: &str, names: &[&str]) -> (Vec<u8>, Vec<u64>) {
    let coff = load_coff(&compile_opt(src, 32, "/O2").unwrap()).unwrap();
    let text_of = |name: &str| {
        let at = coff.symbol(name).unwrap();
        let s = coff.sections.iter().find(|s| s.va <= at && at < s.va + s.bytes.len() as u64);
        (s.unwrap(), at)
    };
    let (f_text, f_va) = text_of(names[0]);
    let mut text = f_text.bytes.clone();
    let mut offsets = vec![f_va - f_text.va];
    let mut moved = Vec::new();
    for name in &names[1..] {
        let (g_text, g_va) = text_of(name);
        text.resize(text.len().max(0x100).next_multiple_of(16), 0xCC);
        let g = text.len() as u64 + (g_va - g_text.va);
        text.extend_from_slice(&g_text.bytes);
        offsets.push(g);
        moved.push((g_va, g));
    }
    let mut decoder = iced_x86::Decoder::with_ip(32, &f_text.bytes, f_text.va, 0);
    for ins in decoder.iter() {
        let target = ins.near_branch_target();
        let Some(&(_, g)) = moved.iter().find(|&&(va, _)| va == target) else { continue };
        if ins.mnemonic() == iced_x86::Mnemonic::Call {
            let at = (ins.ip() - f_text.va) as usize;
            assert_eq!(text[at], 0xE8, "a direct `call rel32`");
            let rel = (g as i64 - (at as i64 + 5)) as i32;
            text[at + 1..at + 5].copy_from_slice(&rel.to_le_bytes());
        }
    }
    (text, offsets)
}

/// MSVC x86 /O2 compiles `g(buf[i - 4], v)` (`v` volatile) to `push ebx;
/// push esi; push edi` after `sub esp`, the push of `v`, then the indexed
/// `push [esp+ecx*4]` of `buf[i-4]`: its base is the pushed argument, under
/// the saves. The pushed argument, proven by `__stdcall` `g`'s `ret 8`, is
/// no data of the array — the object runs through it and the saves to
/// `buf`; ending it at the first save left `buf`'s stores dead and read the
/// argument area for `buf[i-4]`. A `cdecl` `g` proves nothing: refused.
#[test]
fn msvc_x86_o2_a_pushed_argument_between_a_folded_index_and_the_saves() {
    const SRC: &str = "__declspec(noinline) int CONV g(int a, int b) { return (a - b) ^ 7; }\n\
                       int f(int i, int x) {\n    int buf[4];\n    volatile int v = x ^ 5;\n    \
                       int p = x * 3, q = x ^ i, r = i * 5;\n    buf[0] = p; buf[1] = q; \
                       buf[2] = r; buf[3] = x + 1;\n    \
                       return g(buf[i - 4], v) + p * q + (p ^ r) * q;\n}\n";
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("indexed frame witness requires MSVC x86"));
        return;
    }
    let (text, f, g) = f_and_g(&SRC.replace("CONV", ""));
    let pe = pe_fixture::x86().with_text(text).build();
    refuses_index("MSVC 32 /O2 pushed argument cdecl", &pe, &[ENTRY32 + g, ENTRY32 + f]);
    // `__stdcall` decorates `g` as `_g@8`.
    let (text, at) = functions(&SRC.replace("CONV", "__stdcall"), &["f", "g@8"]);
    let (f, g) = (at[0], at[1]);
    // The shape this witnesses: a callee-saved register and then an
    // argument pushed before the indexed `esp` read.
    let mut decoder = iced_x86::Decoder::with_ip(32, &text[f as usize..], 0, 0);
    let (mut saves, mut args) = (0, 0);
    for ins in decoder.iter().take(96) {
        use iced_x86::{Mnemonic, OpKind, Register};
        if ins.memory_base() == Register::ESP && ins.memory_index() != Register::None {
            break;
        }
        if ins.mnemonic() == Mnemonic::Push && ins.op_kind(0) == OpKind::Register {
            match ins.op0_register() {
                Register::EBX | Register::ESI | Register::EDI | Register::EBP => saves += 1,
                _ if saves > 0 => args += 1,
                _ => {}
            }
        }
    }
    assert!(saves > 0 && args > 0, "MSVC no longer pushes an argument after the saves");
    let pe = pe_fixture::x86().with_text(text).build();
    let inputs: Vec<(u32, u32)> = (4..8).map(|i| (i, X)).collect();
    witness("MSVC 32 /O2 pushed argument", 32, &pe, &[ENTRY32 + g, ENTRY32 + f], &inputs);
}

/// MSVC x86 /O2 compiles `g(h(x) & 1 ? buf[i - 4] : 0, k(v))` (`v`
/// volatile) to the saves after `sub esp`, the push of `h`'s argument before
/// the branch of the conditional, `buf[i-4]` folded into `[esp+edi*4]` on
/// one arm (based at the lowest save), and in the join block `push; call
/// k`, `push eax; push edi; call g`. The signed index reaches below its base
/// the slot all three pushes write — `h`'s argument in one block, `k`'s and
/// `g`'s in another. With `__stdcall` callees each is proven an argument by
/// its callee's `ret N`; with `cdecl` ones (a deferred cleanup, `add esp,
/// 0Ch` after `g`) none is, but each lies below the SP of the read — popped
/// before it or pushed after it — and is no byte of the array either. Both
/// are printed, and every call keeps its argument.
#[test]
fn msvc_x86_o2_one_slot_pushed_for_calls_in_two_blocks() {
    const SRC: &str = "__declspec(noinline) int CONV g(int a, int b) { return (a - b) ^ 7; }\n\
                       __declspec(noinline) int CONV h(int a) { return a + 0x31; }\n\
                       __declspec(noinline) int CONV k(int a) { return a ^ 0x55; }\n\
                       int f(int i, int x) {\n    int buf[4];\n    volatile int v = x ^ 5;\n    \
                       int p = x * 3, q = x ^ i, r = i * 5;\n    buf[0] = p; buf[1] = q; \
                       buf[2] = r; buf[3] = x + 1;\n    \
                       return g(h(x) & 1 ? buf[i - 4] : 0, k(v)) + p * q + (p ^ r) * q;\n}\n";
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("indexed frame witness requires MSVC x86"));
        return;
    }
    let inputs: Vec<(u32, u32)> = (4..8).flat_map(|i| [(i, X), (i, X ^ 1)]).collect();
    let (text, at) = functions(&SRC.replace("CONV", ""), &["f", "g", "h", "k"]);
    let pe = pe_fixture::x86().with_text(text).build();
    let entries = [ENTRY32 + at[1], ENTRY32 + at[2], ENTRY32 + at[3], ENTRY32 + at[0]];
    witness("MSVC 32 /O2 pushes in two blocks cdecl", 32, &pe, &entries, &inputs);
    let (text, at) = functions(&SRC.replace("CONV", "__stdcall"), &["f", "g@8", "h@4", "k@4"]);
    let f = at[0];
    // The shape this witnesses: a push before the conditional branch, and
    // after it a call followed by a push — no cleanup between.
    let mut decoder = iced_x86::Decoder::with_ip(32, &text[f as usize..], 0, 0);
    let (mut pushed, mut branch, mut deferred, mut call) = (false, false, false, false);
    for ins in decoder.iter().take(96) {
        use iced_x86::{FlowControl, Mnemonic};
        match ins.mnemonic() {
            Mnemonic::Push if branch && call => deferred = true,
            Mnemonic::Push => pushed = true,
            Mnemonic::Call => call = branch,
            _ if ins.flow_control() == FlowControl::ConditionalBranch => branch = pushed,
            _ => call = false,
        }
        if deferred {
            break;
        }
    }
    assert!(deferred, "MSVC no longer pushes across the branch, then for two calls");
    let pe = pe_fixture::x86().with_text(text).build();
    let entries = [ENTRY32 + at[1], ENTRY32 + at[2], ENTRY32 + at[3], ENTRY32 + f];
    witness("MSVC 32 /O2 pushes in two blocks", 32, &pe, &entries, &inputs);
}
