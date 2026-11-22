//! A division whose results nobody reads still traps on the machine.
//!
//! `xor edx, edx; div ecx; mov ecx, eax; mov eax, 1; ret`: the quotient
//! goes to a register no one reads, the remainder stays in `edx`, which an
//! x86 return does not read. The function returns 1 — or raises `#DE` on a
//! zero divisor. The emitted C must keep the division (out of SSA keeps the
//! first of the two dead twins, printing the other one would duplicate the
//! trap). Only `/Od` keeps a dead C division: the optimizer may drop it, a
//! division by zero being undefined in C — the witness is the emitted text
//! plus its unoptimized build.
use super::*;

#[test]
fn x86_a_division_nobody_reads_still_traps() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("division trap witness requires MSVC x86"));
        return;
    }
    let mut a = CodeAssembler::new(32).unwrap();
    a.mov(eax, dword_ptr(esp + 4)).unwrap();
    a.mov(ecx, dword_ptr(esp + 8)).unwrap();
    a.xor(edx, edx).unwrap();
    a.div(ecx).unwrap();
    a.mov(ecx, eax).unwrap();
    a.mov(eax, 1u32).unwrap();
    a.ret().unwrap();
    let pe = pe_fixture::x86().with_text(a.assemble(ENTRY32).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let function = Function::new(&db, ENTRY32);
    let sig = signature(&db, img, function);
    let query = decompile(&db, img, function);
    assert!(query.done, "{:?}\n{}", query.diagnostics, query.value.text);
    let c = &query.value.text;
    let divisions = c.matches(" / ").count() + c.matches(" % ").count();
    assert_eq!(divisions, 1, "one division, not its dead twin too:\n{c}");
    let coff =
        load_coff(&compile_opt(c, 32, "/Od").unwrap_or_else(|e| panic!("{e}\n{c}"))).unwrap();
    let entry = coff.symbol(&emit_c_fn_name(ENTRY32)).unwrap();
    for (dividend, divisor) in [(7u32, 0u32), (0, 0), (7, 3), (u32::MAX, 1)] {
        let mut seed = states()[0].clone();
        seed.gp[1] = u64::from(dividend);
        seed.gp[2] = u64::from(divisor);
        let original = run_pe_function(&pe, ENTRY32, 32, &seed);
        let compiled = oracle3::physical::run_coff_signature(&coff, entry, 32, &seed, &sig.value);
        if divisor == 0 {
            assert!(original.is_err(), "the machine traps on {dividend} / 0: {original:?}");
            assert!(compiled.is_err(), "the C must trap on {dividend} / 0: {compiled:?}\n{c}");
        } else {
            let (original, compiled) = (original.unwrap(), compiled.unwrap());
            assert_eq!(original.0 as u32, 1);
            assert_eq!(compiled.0 as u32, 1, "{dividend} / {divisor}\n{c}");
        }
    }
}

/// A division by the constant 3 traps too, when the upper word is junk:
/// `div ecx` divides `EDX:EAX`, and `EDX ≥ 3` overflows the quotient
/// (`#DE`). The results die (`mov ecx, eax; mov eax, 1`), so only the trap
/// is observable: the decompiler either keeps the division, and the C
/// traps exactly when the machine does, or refuses the function.
#[test]
fn x86_a_constant_divisor_over_a_junk_upper_word_still_traps() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("division trap witness requires MSVC x86"));
        return;
    }
    let mut a = CodeAssembler::new(32).unwrap();
    a.mov(eax, dword_ptr(esp + 4)).unwrap();
    a.mov(edx, dword_ptr(esp + 8)).unwrap();
    a.mov(ecx, 3u32).unwrap();
    a.div(ecx).unwrap();
    a.mov(ecx, eax).unwrap();
    a.mov(eax, 1u32).unwrap();
    a.ret().unwrap();
    let pe = pe_fixture::x86().with_text(a.assemble(ENTRY32).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let function = Function::new(&db, ENTRY32);
    let sig = signature(&db, img, function);
    let query = decompile(&db, img, function);
    let c = &query.value.text;
    let cases = [(7u32, 5u32), (7, 3), (7, 2), (7, 0), (u32::MAX, 0)];
    let mut traps = 0;
    for (dividend, upper) in cases {
        let mut seed = states()[0].clone();
        seed.gp[1] = u64::from(dividend);
        seed.gp[2] = u64::from(upper);
        traps += usize::from(run_pe_function(&pe, ENTRY32, 32, &seed).is_err());
    }
    assert_eq!(traps, 2, "the machine traps exactly when edx >= 3");
    if !query.done {
        // An honest refusal: the 64-by-32 division has no C form.
        assert!(!query.diagnostics.is_empty(), "{c}");
        return;
    }
    let coff =
        load_coff(&compile_opt(c, 32, "/Od").unwrap_or_else(|e| panic!("{e}\n{c}"))).unwrap();
    let entry = coff.symbol(&emit_c_fn_name(ENTRY32)).unwrap();
    for (dividend, upper) in cases {
        let mut seed = states()[0].clone();
        seed.gp[1] = u64::from(dividend);
        seed.gp[2] = u64::from(upper);
        let original = run_pe_function(&pe, ENTRY32, 32, &seed);
        let compiled = oracle3::physical::run_coff_signature(&coff, entry, 32, &seed, &sig.value);
        assert_eq!(
            original.is_err(),
            compiled.is_err(),
            "{dividend:#x} with edx {upper}: machine {original:?}, C {compiled:?}\n{c}"
        );
    }
}
