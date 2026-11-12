//! x86 EDX:EAX return composed into one `uint64_t`: machine code through the
//! whole pipeline (signature, High, C), compiled by `cl` and run; both halves
//! compared with independent 64-bit arithmetic.
use super::oracle3::{compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff_edx_eax};
use super::{ENTRY32, pe_fixture};
use iced_x86::code_asm::*;
use vect_db::queries::Function;
use vect_db::{decompile, open, signature};
use vect_decomp::ValueKind;
use vect_vir_interp::states::states;

fn witness(
    name: &str,
    body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    expected: impl Fn(u32, u32) -> u64,
) {
    let mut a = CodeAssembler::new(32).unwrap();
    body(&mut a).unwrap();
    let pe = pe_fixture::x86().with_text(a.assemble(ENTRY32).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let function = Function::new(&db, ENTRY32);
    let sig = signature(&db, img, function);
    let ret = sig.value.ret.expect("an integer return");
    assert_eq!((ret.kind, ret.size), (ValueKind::Int, 8), "{name}: {:?}", sig.value);
    let query = decompile(&db, img, function);
    let c = &query.value.text;
    assert!(query.done, "{name}: {:?}\n{c}", query.diagnostics);
    assert!(c.contains("uint64_t sub_"), "{name}:\n{c}");
    for opt in ["/Od", "/O2"] {
        let obj = compile_opt(c, 32, opt).unwrap_or_else(|e| panic!("{name} {opt}: {e}\n{c}"));
        let coff = load_coff(&obj).unwrap();
        let entry = coff.symbol(&emit_c_fn_name(ENTRY32)).unwrap();
        for x in [0u32, 1, 7, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFE, u32::MAX, 0x1234_5678] {
            for y in [0u32, 1, 3, 0x8000_0000, u32::MAX, 0x9ABC_DEF0] {
                let mut seed = states()[0].clone();
                seed.gp[1] = u64::from(x);
                seed.gp[2] = u64::from(y);
                let (actual, page) = run_coff_edx_eax(&coff, entry, &seed)
                    .unwrap_or_else(|e| panic!("{name} {opt} ({x:#x}, {y:#x}): {e}\n{c}"));
                assert_eq!(actual, expected(x, y), "{name} {opt} ({x:#x}, {y:#x})\n{c}");
                assert_eq!(page, seed.page, "{name} {opt}: DATA changed");
            }
        }
    }
}

#[test]
fn x86_edx_eax_returns_compose_into_uint64_and_match_independent_arithmetic() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("EDX:EAX return witness requires MSVC x86"));
        return;
    }
    witness(
        "mul",
        |a| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mul(dword_ptr(esp + 8))?;
            a.ret()
        },
        |x, y| u64::from(x) * u64::from(y),
    );
    witness(
        "imul",
        |a| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.imul(dword_ptr(esp + 8))?;
            a.ret()
        },
        |x, y| (i64::from(x as i32) * i64::from(y as i32)) as u64,
    );
    // Two exits, each defining both halves: `(int64_t)x`.
    witness(
        "sign-extend",
        |a| {
            let mut negative = a.create_label();
            a.mov(eax, dword_ptr(esp + 4))?;
            a.test(eax, eax)?;
            a.js(negative)?;
            a.xor(edx, edx)?;
            a.ret()?;
            a.set_label(&mut negative)?;
            a.mov(edx, 0xFFFF_FFFFu32)?;
            a.ret()
        },
        |x, _| i64::from(x as i32) as u64,
    );
}
