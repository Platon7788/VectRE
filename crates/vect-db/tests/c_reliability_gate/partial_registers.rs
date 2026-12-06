//! Native and recompiled PE32-width partial-register memory effects.

#[path = "../../../vect-decomp/tests/common/x86_materialized_byte.rs"]
mod specimen;

use super::oracle3::{compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff, run_text};
use specimen::{ENTRY, MEMORY, Observe, materialized, native};
use vect_decomp::emit_c;
use vect_decomp::high::{AliasClass, ExprKind, Stmt, TypeHint};
use vect_vir_interp::states::{DATA, states};

fn has_x86_compiler() -> bool {
    if find_msvc(32).is_some() {
        return true;
    }
    vect_image::test_input::missing(format_args!("partial-register witness requires MSVC x86"));
    false
}

fn assert_page(actual: &[u8], expected: &[u8], context: &str) {
    assert_eq!(actual.len(), expected.len(), "{context}: DATA page length");
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        panic!("{context}: DATA+{i:#x}: got {:#04x}, expected {:#04x}", actual[i], expected[i]);
    }
}

fn compare(case: &str, observe: Observe, machine: &[u8], text: &str, preserve_high: bool) {
    let m = usize::try_from(MEMORY - DATA).unwrap();
    let mut seed = states().remove(0);
    for opt in ["/Od", "/O2"] {
        let object =
            compile_opt(text, 32, opt).unwrap_or_else(|e| panic!("{case} {opt}: {e}\n{text}"));
        let image = load_coff(&object).unwrap_or_else(|e| panic!("{case} {opt}: {e}"));
        let entry = image.symbol(&emit_c_fn_name(ENTRY)).unwrap();
        for ecx in [0x00ab_cdee_u32, 0x1234_5678, u32::MAX] {
            seed.gp[1] = u64::from(ecx);
            for byte in [0u8, 1, 0x7f, 0xfe, 0xff] {
                seed.page.fill(0x5a);
                seed.page[m - 1..m + 5].copy_from_slice(&[0x31, byte, 0x82, 0x63, 0x44, 0xc5]);
                let upper = if preserve_high { ecx & !0xff } else { 0 };
                let sum = (upper | u32::from(byte)).wrapping_add(1);
                let mut expected = seed.page.clone();
                match observe {
                    Observe::Al => expected[m] = sum as u8,
                    Observe::Ah => expected[m] = (sum >> 8) as u8,
                    Observe::Eax => expected[m..m + 4].copy_from_slice(&sum.to_le_bytes()),
                }
                let context = format!("{case} {opt} ECX={ecx:#x}, byte={byte:#x}");
                // Both bounded O3 runs require RunStop::Until before they
                // return any data. This leaf is void: ignore its EAX value.
                let (_, original) = run_text(machine, 32, &seed)
                    .unwrap_or_else(|e| panic!("native {context}: {e}"));
                let (_, compiled) = run_coff(&image, entry, 32, &seed)
                    .unwrap_or_else(|e| panic!("compiled {context}: {e}\n{text}"));
                assert_page(&original, &expected, &format!("native {context}"));
                assert_page(&compiled, &expected, &format!("compiled {context}"));
            }
        }
    }
}

#[test]
fn x86_materialized_partial_register_stores_match_native() {
    if !has_x86_compiler() {
        return;
    }
    for observe in [Observe::Al, Observe::Ah, Observe::Eax] {
        let (high, st, sig) = materialized(observe);
        assert!(sig.params.is_empty() && sig.ret.is_none());
        let c = emit_c(&high, &st, &sig, ENTRY, 32, None);
        assert!(c.diagnostics.is_empty(), "{observe:?}: {:?}\n{}", c.diagnostics, c.text);
        // The pre-projection C can still read redundant entry ECX. This
        // differential checks semantics, not that structural simplification.
        compare(&format!("store {observe:?}"), observe, &native(observe), &c.text, true);
    }
}

#[test]
fn x86_materialized_partial_register_zero_upper_uses_unsigned_byte() {
    if !has_x86_compiler() {
        return;
    }
    let (mut high, st, sig) = materialized(Observe::Eax);
    let [Stmt::Assign { dst, .. }, Stmt::Assign { src, .. }, ..] = high.blocks[0].stmts[..] else {
        unreachable!("fixture must capture the byte and assign ECX");
    };
    high.vars[dst.index()].hint = TypeHint::Signed { size: 1 };
    let hi = high.intern(ExprKind::Const { value: 0, size: 7 });
    let ExprKind::Op { args, .. } = &mut high.exprs[src.index()] else { unreachable!() };
    args[0] = hi;
    // Replace MOV CL,[m] with MOVZX ECX,byte ptr [m], leaving all observers
    // unchanged. The full dword store must not sign-extend 0xFE or 0xFF.
    let mut machine = native(Observe::Eax);
    drop(machine.splice(..2, [0x0f, 0xb6, 0x0d]));
    let c = emit_c(&high, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(c.text.lines().any(|line| line.trim() == "int8_t byte_at_entry;"), "{}", c.text);
    compare("zero-filled ECX from signed byte", Observe::Eax, &machine, &c.text, false);
}

#[test]
fn x86_materialized_partial_register_load_precedes_an_aliasing_store() {
    if !has_x86_compiler() {
        return;
    }
    const OVERWRITE: u8 = 0xe7;
    let (mut high, st, sig) = materialized(Observe::Al);
    let Stmt::Store { addr, addr_insn: store_at, .. } = high.blocks[0].stmts[3] else {
        unreachable!("materialized fixture has its result store after LEA");
    };

    // mov byte ptr [m],0xe7, between LEA and the original mov [m],al.
    let mut write = vec![0xc6, 0x05];
    write.extend_from_slice(&(MEMORY as u32).to_le_bytes());
    write.push(OVERWRITE);
    let mut machine = native(Observe::Al);
    let insert = usize::try_from(store_at - ENTRY).unwrap();
    drop(machine.splice(insert..insert, write.iter().copied()));

    let value = high.intern(ExprKind::Const { value: u64::from(OVERWRITE), size: 1 });
    let block = &mut high.blocks[0];
    let extra_len = write.len() as u64;
    block.end += extra_len;
    let Stmt::Store { addr_insn, .. } = &mut block.stmts[3] else { unreachable!() };
    *addr_insn += extra_len;
    let Stmt::Return { addr: ret, .. } = &mut block.stmts[4] else { unreachable!() };
    *ret += extra_len;
    block.stmts.insert(
        3,
        Stmt::Store { addr, val: value, size: 1, class: AliasClass::Unknown, addr_insn: store_at },
    );

    assert!(sig.params.is_empty() && sig.ret.is_none());
    let c = emit_c(&high, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    // A replay of the captured load now increments 0xe7, not the input byte.
    compare("store AL with interposed alias write", Observe::Al, &machine, &c.text, true);
}
