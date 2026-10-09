//! Physical return-PC and caller-clobbered values must not masquerade as C values.
mod common;
use common::{budget, build, origin};
use iced_x86::code_asm::*;
use vect_decomp::{Abi, DiagnosticKind, Frame, Signature, build_high, build_structure, emit_c};

fn save_c(tag: &str, bits: u32, text: &str) {
    if let Some(dir) = std::env::var_os("VECTRE_C_QUALITY_ARTIFACTS") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{tag}-{bits}.c")), text).unwrap();
    }
}

#[test]
fn void_machine_ret_never_returns_the_machine_control_target() {
    for bits in [32, 64] {
        let ssa = build(bits, |a| {
            a.xor(eax, eax)?;
            a.ret()
        });
        let abi = Abi::for_bits(bits);
        let sig = Signature::bottom(&abi);
        let high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget());
        assert!(high.done, "{:?}", high.diagnostics);
        let tree = build_structure(&high.value, None, None, budget());
        let c = emit_c(&high.value, &tree.value, &sig, origin(bits), bits, None);
        save_c("void-return", bits, &c.text);
        assert!(c.text.contains("return;"), "{}", c.text);
        assert!(!c.text.contains("return "), "void RET used its control target: {}", c.text);
    }
}

#[test]
fn a_direct_read_of_a_call_clobbered_value_is_not_complete_c() {
    let ssa = build(64, |a| {
        a.call(origin(64) + 0x10000)?;
        a.call(r11)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let sig = Signature::bottom(&abi);
    let high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget());
    let tree = build_structure(&high.value, None, None, budget());
    let c = emit_c(&high.value, &tree.value, &sig, origin(64), 64, None);
    assert!(
        c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::OutOfSsa),
        "{:?}",
        c.diagnostics
    );
}

#[test]
fn native_jump_addresses_are_not_used_as_gnu_c_label_addresses() {
    for bits in [32, 64] {
        let ssa = build(bits, |a| a.jmp(origin(bits) + 0x10000));
        let abi = Abi::for_bits(bits);
        let sig = Signature::bottom(&abi);
        let high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget());
        let tree = build_structure(&high.value, Some(&ssa), None, budget());
        let c = emit_c(&high.value, &tree.value, &sig, origin(bits), bits, None);
        save_c("native-transfer", bits, &c.text);
        assert!(!c.text.contains("goto *("), "native address is not a C label: {}", c.text);
        assert!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::IndirectUnresolved),
            "{:?}",
            c.diagnostics
        );
    }
}

#[test]
fn a_missing_return_definition_with_a_nonvoid_signature_is_explicitly_partial() {
    for bits in [32, 64] {
        let ssa = build(bits, |a| a.ret());
        let abi = Abi::for_bits(bits);
        let mut sig = Signature::bottom(&abi);
        sig.ret = Some(vect_decomp::Return {
            kind: vect_decomp::ValueKind::Int,
            size: 4,
            confidence: vect_decomp::Confidence::Confirmed,
        });
        let high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget());
        let tree = build_structure(&high.value, Some(&ssa), None, budget());
        let c = emit_c(&high.value, &tree.value, &sig, origin(bits), bits, None);
        save_c("missing-return", bits, &c.text);
        assert!(!c.text.contains("return;"), "nonvoid C has no return value: {}", c.text);
        assert!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::OutOfSsa),
            "{:?}",
            c.diagnostics
        );
        assert!(c.text.contains("__vect_unknown_return_"), "{}", c.text);
    }
}

#[test]
fn an_unmodelled_x86_float_return_is_not_the_machine_return_pc() {
    let bits = 32;
    for (size, ty) in [(4, "float"), (8, "double")] {
        let ssa = build(bits, |a| a.ret());
        let abi = Abi::for_bits(bits);
        let mut sig = Signature::bottom(&abi);
        sig.ret = Some(vect_decomp::Return {
            kind: vect_decomp::ValueKind::Float,
            size,
            confidence: vect_decomp::Confidence::Confirmed,
        });
        let high = build_high(&ssa, &Frame::empty(), &abi, &sig, &[], budget());
        let tree = build_structure(&high.value, Some(&ssa), None, budget());
        let c = emit_c(&high.value, &tree.value, &sig, origin(bits), bits, None);
        save_c(&format!("missing-{ty}-return"), bits, &c.text);
        assert!(c.text.contains("__vect_unknown_return_"), "{}", c.text);
        assert!(c.text.contains(&format!("{ty} sub_")), "{}", c.text);
        assert!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::OutOfSsa),
            "{:?}",
            c.diagnostics
        );
    }
}
