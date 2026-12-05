//! Exact-width vector clearing, coherent frame bytes and negative controls.
mod common;

use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, Return, Signature, ValueKind, analyze_frame, build_high,
    build_structure, emit_c, undefined_reads,
};

#[test]
fn vector_zero_stores_keep_all_sixteen_bytes_and_neighboring_scalars() {
    vector_zero_stores(false);
}

#[test]
fn retained_zero_variables_keep_all_sixteen_bytes_and_neighboring_scalars() {
    vector_zero_stores(true);
}

fn vector_zero_stores(retained: bool) {
    for bits in [32, 64] {
        for kind in 0..3 {
            let ssa = build(bits, |a| {
                if bits == 64 {
                    a.sub(rsp, 32)?;
                    a.mov(dword_ptr(rsp), 0x12345678u32)?;
                    a.mov(dword_ptr(rsp + 20), 0x76543210u32)?;
                } else {
                    a.sub(esp, 32)?;
                    a.mov(dword_ptr(esp), 0x12345678u32)?;
                    a.mov(dword_ptr(esp + 20), 0x76543210u32)?;
                }
                match kind {
                    0 => a.xorps(xmm0, xmm0)?,
                    1 => a.xorpd(xmm0, xmm0)?,
                    _ => a.pxor(xmm0, xmm0)?,
                }
                if bits == 64 {
                    a.movups(xmmword_ptr(rsp + 4), xmm0)?;
                    a.mov(eax, dword_ptr(rsp))?;
                    a.add(eax, dword_ptr(rsp + 20))?;
                    for offset in [4, 8, 12, 16] {
                        a.add(eax, dword_ptr(rsp + offset))?;
                    }
                    a.add(rsp, 32)?;
                } else {
                    a.movups(xmmword_ptr(esp + 4), xmm0)?;
                    a.mov(eax, dword_ptr(esp))?;
                    a.add(eax, dword_ptr(esp + 20))?;
                    for offset in [4, 8, 12, 16] {
                        a.add(eax, dword_ptr(esp + offset))?;
                    }
                    a.add(esp, 32)?;
                }
                a.ret()
            });
            let abi = Abi::for_bits(bits);
            let frame = analyze_frame(&ssa, &abi, budget());
            assert!(frame.done, "{:?}", frame.diagnostics);
            let mut sig = Signature::bottom(&abi);
            sig.ret =
                Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
            let mut high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
            assert!(high.done, "{:?}", high.diagnostics);
            if retained {
                use vect_decomp::high::{ExprKind, Stmt, TypeHint, VarOrigin};
                let h = &mut high.value;
                let v = h.intern_var(
                    "retained_zero".into(),
                    TypeHint::Unknown { size: 16 },
                    VarOrigin::Scratch,
                );
                let e = h.intern(ExprKind::Var(v));
                let mut count = 0;
                for block in &mut h.blocks {
                    let mut stmts = Vec::new();
                    for mut stmt in std::mem::take(&mut block.stmts) {
                        if let Stmt::Store { val, size: 16, addr_insn, .. } = &mut stmt {
                            assert!(matches!(
                                h.exprs[val.index()],
                                ExprKind::Const { value: 0, size: 16 }
                            ));
                            stmts.push(Stmt::Assign { dst: v, src: *val, addr: *addr_insn });
                            *val = e;
                            count += 1;
                        }
                        stmts.push(stmt);
                    }
                    block.stmts = stmts;
                }
                assert_eq!(count, 1);
            }
            let tree = build_structure(&high.value, Some(&ssa), None, budget());
            let c = emit_c(&high.value, &tree.value, &sig, ssa.entry_addr, bits, None);
            assert!(c.text.contains("memset(__vect_frame_"), "{}", c.text);
            assert!(c.text.contains(", 0, 16)"), "{}", c.text);
            if retained {
                assert!(c.diagnostics.iter().all(|d| d.kind == DiagnosticKind::Refusal));
            } else {
                assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
            }
            assert!(undefined_reads(&c.text).unwrap().is_empty(), "{}", c.text);
            if let Some(dir) = std::env::var_os("VECTRE_C_QUALITY_ARTIFACTS") {
                let dir = std::path::PathBuf::from(dir);
                std::fs::create_dir_all(&dir).unwrap();
                let prefix = if retained { "retained-zero" } else { "vector-zero" };
                std::fs::write(dir.join(format!("{prefix}-{bits}-{kind}.c")), c.text).unwrap();
            }
        }
    }
}

#[test]
fn unknown_wide_frame_store_still_has_an_explicit_representation_boundary() {
    let ssa = build(64, |a| {
        a.sub(rsp, 24)?;
        a.movups(xmmword_ptr(rsp), xmm0)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.add(rsp, 24)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget());
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
    let tree = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &tree.value, &sig, ssa.entry_addr, 64, None);
    assert!(!c.text.contains("memset(__vect_frame_"), "{}", c.text);
    assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal));
}
