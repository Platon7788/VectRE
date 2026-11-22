//! A parameter's C name means its entry value (O1/F1 of the out-of-SSA and
//! frame audits).
//!
//! MSVC x86 /O2 keeps a stack parameter in a register, makes that register
//! the loop variable and re-reads the parameter from its slot afterwards
//! (`int f(int n) { int i = n; while (i < 100) i += k; return i + n; }`):
//! the loop class printed as `a0` and the re-read as `a0` too, so the C
//! returned `2 * i`. It also spills into the dead argument slot and reloads
//! the spill while the parameter lives on in a register: both printed `a0`.
//! The emitted C, compiled and run, must compute what the machine does.
use super::*;

fn witness(
    name: &str,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    model: fn(u32) -> u32,
) {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("{name} witness requires MSVC x86"));
        return;
    }
    let mut a = CodeAssembler::new(32).unwrap();
    f(&mut a).unwrap();
    let pe = pe_fixture::x86().with_text(a.assemble(ENTRY32).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let function = Function::new(&db, ENTRY32);
    let sig = signature(&db, img, function);
    assert!(sig.done, "{name}: {:?}", sig.diagnostics);
    let query = decompile(&db, img, function);
    assert!(query.done, "{name}: {:?}\n{}", query.diagnostics, query.value.text);
    let c = &query.value.text;
    let writes = vect_decomp::parameter_writes(c).unwrap();
    assert!(writes.is_empty(), "{name}: {writes:?}\n{c}");
    for opt in ["/Od", "/O2"] {
        let coff =
            load_coff(&compile_opt(c, 32, opt).unwrap_or_else(|e| panic!("{opt}: {e}\n{c}")))
                .unwrap();
        let entry = coff.symbol(&emit_c_fn_name(ENTRY32)).unwrap();
        for n in [0u32, 5, 99, 100, 250, 0xFFFF_FFFB, 0x7FFF_FFF0] {
            let mut seed = states()[0].clone();
            seed.gp[1] = u64::from(n);
            let original = run_pe_function(&pe, ENTRY32, 32, &seed).unwrap();
            assert_eq!(original.0 as u32, model(n), "{name}: original n={n:#x}");
            let compiled =
                oracle3::physical::run_coff_signature(&coff, entry, 32, &seed, &sig.value)
                    .unwrap_or_else(|e| panic!("{name} {opt} n={n:#x}: {e}\n{c}"));
            assert_eq!(compiled.0 as u32, model(n), "{name} {opt} n={n:#x}\n{c}");
        }
    }
}

/// `i = n; k = 1 << n; while (i < 100) i += k; return i + n;`, with `n`
/// in ecx and re-read from `[esp+8]`.
#[test]
fn x86_a_loop_over_a_loaded_stack_parameter_keeps_the_parameter() {
    witness(
        "O1",
        |a| {
            let mut top = a.create_label();
            let mut done = a.create_label();
            a.push(esi)?;
            a.mov(ecx, dword_ptr(esp + 8))?;
            a.mov(esi, 1u32)?;
            a.shl(esi, cl)?;
            a.set_label(&mut top)?;
            a.cmp(ecx, 100)?;
            a.jge(done)?;
            a.add(ecx, esi)?;
            a.jmp(top)?;
            a.set_label(&mut done)?;
            a.mov(eax, dword_ptr(esp + 8))?;
            a.add(eax, ecx)?;
            a.pop(esi)?;
            a.ret()
        },
        |n| {
            let k = 1u32 << (n & 31);
            let mut i = n;
            while (i as i32) < 100 {
                i = i.wrapping_add(k);
            }
            i.wrapping_add(n)
        },
    );
}

/// `k = 1 << n` spilled into `n`'s own slot and reloaded while `n` stays in
/// edx: `return (n << k) + k + n`.
#[test]
fn x86_a_reload_of_a_spill_into_the_argument_slot_is_the_spill() {
    witness(
        "F1",
        |a| {
            a.push(esi)?;
            a.mov(edx, dword_ptr(esp + 8))?;
            a.mov(ecx, edx)?;
            a.mov(esi, 1u32)?;
            a.shl(esi, cl)?;
            a.mov(dword_ptr(esp + 8), esi)?;
            a.mov(ecx, dword_ptr(esp + 8))?;
            a.mov(eax, edx)?;
            a.shl(eax, cl)?;
            a.add(eax, ecx)?;
            a.add(eax, edx)?;
            a.pop(esi)?;
            a.ret()
        },
        |n| {
            let k = 1u32 << (n & 31);
            (n << (k & 31)).wrapping_add(k).wrapping_add(n)
        },
    );
}
