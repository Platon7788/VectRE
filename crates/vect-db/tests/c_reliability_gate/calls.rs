//! Values that cross a call in the printed C: 64-bit and floating results and
//! arguments, between functions compiled apart. Without a declaration above
//! the caller, C assumes `int f()` and the values change silently.
use super::*;
use oracle3::machine::{Callee, link_to_image};
use oracle3::run_coff_with_pe;

const CALLEE32: u64 = ENTRY32 + 0x100;

type Asm = fn(&mut CodeAssembler) -> Result<(), IcedError>;

struct Case {
    name: &'static str,
    bits: u32,
    caller: Asm,
    callee: Asm,
    /// The callee's own C is marked: no C convention takes its arguments.
    marked: bool,
}

impl Case {
    const fn x64(name: &'static str, caller: Asm, callee: Asm) -> Case {
        Case { name, bits: 64, caller, callee, marked: false }
    }

    const fn x86(name: &'static str, caller: Asm, callee: Asm) -> Case {
        Case { name, bits: 32, caller, callee, marked: false }
    }
}

/// Every function stores what it got through a pointer, so the data page
/// shows each bit of it.
const CASES: &[Case] = &[
    Case::x64("64-bit result", store_rax, load_rax),
    Case::x64("double result", store_sd, load_sd),
    Case::x64("float result", store_ss, load_ss),
    Case::x64(
        "double argument",
        |a| {
            a.movsd_2(xmm0, qword_ptr(rcx))?;
            a.mov(rdx, rcx)?;
            a.sub(rsp, 40)?;
            a.call(CALLEE)?;
            a.add(rsp, 40)?;
            a.ret()
        },
        |a| {
            a.movsd_2(qword_ptr(rdx + 8), xmm0)?;
            a.ret()
        },
    ),
    Case::x64(
        "double argument of a recursive call",
        // f(double x, double *out, int n)
        |a| {
            let mut done = a.create_label();
            a.movsd_2(qword_ptr(rdx), xmm0)?;
            a.test(r8d, r8d)?;
            a.jle(done)?;
            a.sub(rsp, 40)?;
            a.addsd(xmm0, qword_ptr(rdx + 8))?;
            a.add(rdx, 16)?;
            a.dec(r8d)?;
            a.call(ENTRY)?;
            a.add(rsp, 40)?;
            a.set_label(&mut done)?;
            a.xor(eax, eax)?;
            a.ret()
        },
        |a| a.ret(),
    ),
    Case::x64(
        "64-bit result of a tail call",
        |a| {
            a.add(rcx, 16)?;
            a.jmp(CALLEE)
        },
        load_rax,
    ),
    Case::x86("64-bit result in edx:eax", store_edx_eax, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(ecx))?;
        a.mov(edx, dword_ptr(ecx + 4))?;
        a.ret()
    }),
    Case::x86("8-byte argument before another", pass_eight_bytes, store_eight_bytes),
    Case::x86(
        "8-byte argument of two pushes",
        |a| {
            a.mov(ecx, dword_ptr(esp + 4))?;
            a.push(dword_ptr(ecx + 16))?;
            a.push(dword_ptr(ecx + 4))?;
            a.push(dword_ptr(ecx))?;
            a.push(ecx)?;
            a.call(CALLEE32)?;
            a.add(esp, 16)?;
            a.ret()
        },
        store_eight_bytes,
    ),
    Case {
        marked: true,
        // `_aullshr`: the value in edx:eax, the count in cl.
        ..Case::x86(
            "argument in eax",
            |a| {
                a.push(esi)?;
                a.mov(esi, dword_ptr(esp + 8))?;
                a.mov(eax, dword_ptr(esi))?;
                a.mov(edx, dword_ptr(esi + 4))?;
                a.mov(ecx, dword_ptr(esp + 16))?;
                a.call(CALLEE32)?;
                a.mov(dword_ptr(esi + 8), eax)?;
                a.mov(dword_ptr(esi + 12), edx)?;
                a.pop(esi)?;
                a.ret()
            },
            |a| {
                a.shrd(eax, edx, cl)?;
                a.shr(edx, cl)?;
                a.ret()
            },
        )
    },
    Case::x86(
        "stdcall",
        |a| {
            a.push(esi)?;
            a.mov(esi, dword_ptr(esp + 8))?;
            a.push(7)?;
            a.push(esi)?;
            a.call(CALLEE32)?;
            a.mov(dword_ptr(esi + 8), eax)?;
            a.pop(esi)?;
            a.ret()
        },
        |a| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mov(eax, dword_ptr(eax))?;
            a.add(eax, dword_ptr(esp + 8))?;
            a.ret_1(8)
        },
    ),
    Case::x86(
        "fastcall",
        |a| {
            a.push(esi)?;
            a.mov(esi, dword_ptr(esp + 8))?;
            a.mov(ecx, dword_ptr(esi))?;
            a.mov(edx, dword_ptr(esi + 4))?;
            a.push(dword_ptr(esi + 16))?;
            a.call(CALLEE32)?;
            a.mov(dword_ptr(esi + 8), eax)?;
            a.pop(esi)?;
            a.ret()
        },
        |a| {
            a.lea(eax, dword_ptr(ecx + edx * 2))?;
            a.sub(eax, dword_ptr(esp + 4))?;
            a.ret_1(4)
        },
    ),
    Case::x86(
        "thiscall",
        |a| {
            a.push(esi)?;
            a.mov(esi, dword_ptr(esp + 8))?;
            a.mov(ecx, esi)?;
            a.push(dword_ptr(esi + 16))?;
            a.push(5)?;
            a.call(CALLEE32)?;
            a.mov(dword_ptr(esi + 8), eax)?;
            a.pop(esi)?;
            a.ret()
        },
        |a| {
            a.mov(eax, dword_ptr(ecx))?;
            a.sub(eax, dword_ptr(esp + 4))?;
            a.xor(eax, dword_ptr(esp + 8))?;
            a.ret_1(8)
        },
    ),
    Case::x86(
        "stdcall through a pointer",
        |a| {
            a.push(esi)?;
            a.mov(esi, dword_ptr(esp + 8))?;
            a.mov(eax, CALLEE32 as u32)?;
            a.mov(dword_ptr(esi + 32), eax)?;
            a.push(7)?;
            a.push(esi)?;
            a.call(dword_ptr(esi + 32))?;
            a.mov(dword_ptr(esi + 8), eax)?;
            a.mov(eax, dword_ptr(esi + 8))?;
            a.pop(esi)?;
            a.ret()
        },
        |a| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mov(eax, dword_ptr(eax))?;
            a.add(eax, dword_ptr(esp + 8))?;
            a.ret_1(8)
        },
    ),
];

fn store_edx_eax(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.push(esi)?;
    a.mov(esi, dword_ptr(esp + 8))?;
    a.push(esi)?;
    a.call(CALLEE32)?;
    a.add(esp, 4)?;
    a.mov(dword_ptr(esi + 8), eax)?;
    a.mov(dword_ptr(esi + 12), edx)?;
    a.pop(esi)?;
    a.ret()
}

/// `g(uint64_t *from, uint64_t x, uint32_t y)`: `x` takes two words.
fn pass_eight_bytes(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(ecx, dword_ptr(esp + 4))?;
    a.push(dword_ptr(ecx + 16))?;
    a.movsd_2(xmm0, qword_ptr(ecx))?;
    a.sub(esp, 8)?;
    a.movsd_2(qword_ptr(esp), xmm0)?;
    a.push(ecx)?;
    a.call(CALLEE32)?;
    a.add(esp, 16)?;
    a.ret()
}

fn store_eight_bytes(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(ecx, dword_ptr(esp + 4))?;
    a.movsd_2(xmm0, qword_ptr(esp + 8))?;
    a.movsd_2(qword_ptr(ecx + 24), xmm0)?;
    a.mov(eax, dword_ptr(esp + 16))?;
    a.mov(dword_ptr(ecx + 32), eax)?;
    a.ret()
}

fn load_rax(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(rax, qword_ptr(rcx))?;
    a.ret()
}

fn load_sd(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.movsd_2(xmm0, qword_ptr(rcx))?;
    a.ret()
}

fn load_ss(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.movss(xmm0, dword_ptr(rcx))?;
    a.ret()
}

fn keep_pointer(
    a: &mut CodeAssembler,
    store: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Result<(), IcedError> {
    a.push(rbx)?;
    a.sub(rsp, 32)?;
    a.mov(rbx, rcx)?;
    a.call(CALLEE)?;
    store(a)?;
    a.add(rsp, 32)?;
    a.pop(rbx)?;
    a.ret()
}

fn store_rax(a: &mut CodeAssembler) -> Result<(), IcedError> {
    keep_pointer(a, |a| a.mov(qword_ptr(rbx + 8), rax))
}

fn store_sd(a: &mut CodeAssembler) -> Result<(), IcedError> {
    keep_pointer(a, |a| a.movsd_2(qword_ptr(rbx + 8), xmm0))
}

fn store_ss(a: &mut CodeAssembler) -> Result<(), IcedError> {
    keep_pointer(a, |a| a.movss(dword_ptr(rbx + 8), xmm0))
}

fn assemble(case: &Case) -> (Vec<u8>, u64, u64) {
    let (entry, callee) = if case.bits == 64 { (ENTRY, CALLEE) } else { (ENTRY32, CALLEE32) };
    let code = |f: Asm, at: u64| {
        let mut a = CodeAssembler::new(case.bits).unwrap();
        f(&mut a).unwrap();
        a.assemble(at).unwrap()
    };
    let mut text = code(case.caller, entry);
    text.resize(0x100, 0xCC);
    text.extend(code(case.callee, callee));
    let pe = if case.bits == 64 { pe_fixture::x64() } else { pe_fixture::x86() };
    (pe.with_text(text).build(), entry, callee)
}

/// Pointers into the data page, and doubles C's conversions would change:
/// a fraction, a negative zero, a NaN with a payload, a value beyond 2^63.
fn inputs() -> Vec<State> {
    let values =
        [1.25f64.to_bits(), (-0.0f64).to_bits(), 0x7FF8_0000_0000_1234, 0x8123_4567_89AB_CDEF];
    let mut out = Vec::new();
    for value in values {
        let mut seed = states()[0].clone();
        for (k, word) in seed.page.chunks_mut(8).enumerate() {
            word.copy_from_slice(&value.wrapping_add(k as u64 / 2).to_le_bytes());
        }
        seed.gp[1] = DATA + 0x40;
        seed.gp[2] = DATA + 0x80;
        seed.gp[8] = 3;
        seed.xmm[0] = u128::from(value);
        out.push(seed);
    }
    out
}

/// The harness refuses what C11 only warns about: the missing declaration is
/// the defect these cases are about.
#[test]
fn an_undeclared_callee_does_not_compile() {
    if !has_compiler() {
        return;
    }
    let call = "int f(void) { return g(1); }";
    assert!(oracle3::compile_opt(call, 64, "/Od").is_err());
    assert!(oracle3::compile_opt(&format!("int g(int);\n{call}"), 64, "/Od").is_ok());
}

/// `mov esp, ebp` hides who frees the arguments of a call through a pointer.
#[test]
fn a_guessed_convention_is_marked() {
    let case = Case::x86(
        "",
        |a| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.mov(eax, dword_ptr(ebp + 8))?;
            a.push(7)?;
            a.push(eax)?;
            a.call(dword_ptr(eax + 32))?;
            a.mov(esp, ebp)?;
            a.pop(ebp)?;
            a.ret()
        },
        |a| a.ret(),
    );
    let (pe, entry, _) = assemble(&case);
    let (db, img) = open(&pe).unwrap();
    let c = decompile(&db, img, Function::new(&db, entry));
    let marked = c.diagnostics.iter().any(|d| d.message.contains("who frees the arguments"));
    assert!(
        marked && !c.done,
        "{:?}
{}",
        c.diagnostics,
        c.value.text
    );
}

/// The caller reads `rax` of an unknown function; `xmm0` behind it is no
/// `double` for the next one.
#[test]
fn a_leftover_register_is_no_argument() {
    let case = Case::x64(
        "",
        |a| {
            a.push(rbx)?;
            a.sub(rsp, 32)?;
            a.mov(rbx, rcx)?;
            a.call(qword_ptr(rbx))?;
            a.mov(qword_ptr(rbx + 8), rax)?;
            a.call(qword_ptr(rbx + 16))?;
            a.mov(qword_ptr(rbx + 24), rax)?;
            a.add(rsp, 32)?;
            a.pop(rbx)?;
            a.ret()
        },
        |a| a.ret(),
    );
    let (pe, entry, _) = assemble(&case);
    let (db, img) = open(&pe).unwrap();
    let c = decompile(&db, img, Function::new(&db, entry));
    assert!(!c.value.text.contains("double"), "{}", c.value.text);
}

/// Two functions the symbols call `helper`: one returns an integer, the other
/// a `double`.
#[test]
fn functions_with_one_name_are_two_functions() {
    if !has_compiler() {
        return;
    }
    let case = Case::x64(
        "",
        |a| {
            a.push(rbx)?;
            a.sub(rsp, 32)?;
            a.mov(rbx, rcx)?;
            a.call(CALLEE)?;
            a.mov(qword_ptr(rbx + 8), rax)?;
            a.mov(rcx, rbx)?;
            a.call(CALLEE + 16)?;
            a.movsd_2(qword_ptr(rbx + 16), xmm0)?;
            a.add(rsp, 32)?;
            a.pop(rbx)?;
            a.ret()
        },
        |a| {
            load_rax(a)?;
            a.nops_with_size(12)?;
            load_sd(a)
        },
    );
    let (pe, entry, callee) = assemble(&case);
    let (db, img) = open(&pe).unwrap();
    let other = callee + 16;
    let names = [callee, other].map(|at| (at, "helper".to_owned()));
    let names = std::collections::BTreeMap::from(names);
    let f = Function::new(&db, entry);
    let c = vect_db::decompile_with_names(&db, img, f, Some(&names));
    let text = &c.value.text;
    assert!(
        c.done,
        "{:?}
{text}",
        c.diagnostics
    );
    let object = compile_opt(text, 64, "/O2").unwrap_or_else(|e| {
        panic!(
            "{e}
{text}"
        )
    });
    let second = format!("helper_{other:X}");
    let function = |name: &str| match name {
        "helper" => Some(Callee::Function(callee)),
        _ => (name == second).then_some(Callee::Function(other)),
    };
    let coff = link_to_image(&object, 64, &function).unwrap();
    let start = coff.symbol(&emit_c_fn_name(entry)).unwrap();
    for seed in inputs() {
        let original = run_pe_function(&pe, entry, 64, &seed).unwrap();
        let compiled = run_coff_with_pe(&coff, start, 64, &seed, &pe).unwrap();
        assert!(compiled.1 == original.1, "{text}");
    }
}

/// Each function alone against the machine, with the functions it calls left
/// as machine code.
#[test]
fn values_cross_a_call_unchanged() {
    if !has_compiler() || find_msvc(32).is_none() {
        return;
    }
    let mut wrong = Vec::new();
    for case in CASES {
        let (pe, entry, callee) = assemble(case);
        for at in [entry, callee] {
            wrong.extend(differs(case.name, &pe, at, case.bits, case.marked && at == callee));
        }
    }
    assert!(
        wrong.is_empty(),
        "{}",
        wrong.join(
            "
"
        )
    );
}

/// What is wrong in the C of the function at `at` of `pe`: its mark is not as
/// `marked` says, or the compiled text does not do what the machine code does.
pub(crate) fn differs(name: &str, pe: &[u8], at: u64, bits: u32, marked: bool) -> Option<String> {
    let (db, img) = open(pe).unwrap();
    let f = Function::new(&db, at);
    let c = decompile(&db, img, f);
    let text = &c.value.text;
    if c.done == marked {
        return Some(format!(
            "{name} {at:#x} done={}: {:?}
{text}",
            c.done, c.diagnostics
        ));
    }
    if !c.done {
        return None;
    }
    let ret = signature(&db, img, f).value.ret;
    let whole = ret.is_some_and(|r| r.kind == ValueKind::Int && r.size == 8) && bits == 64;
    for opt in ["/Od", "/O2"] {
        let object = compile_opt(text, bits, opt).unwrap_or_else(|e| {
            panic!(
                "{e}
{text}"
            )
        });
        let function = |name: &str| {
            let at = u64::from_str_radix(name.strip_prefix("sub_")?, 16).ok()?;
            Some(Callee::Function(at))
        };
        let coff = link_to_image(&object, bits, &function).unwrap();
        let start = coff.symbol(&emit_c_fn_name(at)).unwrap();
        for (index, seed) in inputs().iter().enumerate() {
            let original = run_pe_function(pe, at, bits, seed).unwrap();
            let compiled = run_coff_with_pe(&coff, start, bits, seed, pe);
            let same =
                compiled.as_ref().is_ok_and(|c| c.1 == original.1 && (!whole || c.0 == original.0));
            if !same {
                return Some(format!(
                    "{name} {opt} #{index} {:?}
{text}",
                    compiled.err()
                ));
            }
        }
    }
    None
}
