//! Mixed-width frame access keeps coherent bytes and loaded-value snapshots.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, Return, Signature, ValueKind, analyze_frame, build_high,
    build_structure, emit_c, undefined_reads,
};

fn printed(name: &str, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Decompiled {
    let ssa = build(64, f);
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let tree = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &tree.value, &sig, ssa.entry_addr, 64, None);
    if let Some(dir) = std::env::var_os("VECTRE_C_QUALITY_ARTIFACTS") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("frame-{name}.c")), &c.text).unwrap();
    }
    c
}

/// A preserved load must be read after the write, without redefining it.
/// The independent compiled-C gate checks the resulting numeric value.
fn assert_snapshot_before_patch(c: &Decompiled, patch: &str) {
    let lines: Vec<&str> = c.text.lines().collect();
    let at = lines.iter().position(|line| line.contains(patch)).expect("patch store");
    let snapshot = lines[..at]
        .iter()
        .find_map(|line| {
            let (dst, src) = line.trim().split_once(" = ")?;
            (!dst.contains(' ') && dst != "s_m8" && src.contains("s_m8")).then_some(dst)
        })
        .unwrap_or_else(|| {
            panic!("no independent loaded-value snapshot before patch:\n{}", c.text)
        });
    let mentions = |expr: &str| {
        expr.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|word| word == snapshot)
    };
    let mut read = false;
    for line in &lines[at + 1..] {
        if let Some((dst, src)) = line.trim().split_once(" = ") {
            assert_ne!(dst, snapshot, "snapshot overwritten before its read:\n{}", c.text);
            if mentions(src) {
                read = true;
                break;
            }
        } else if line.trim().starts_with("return ") && mentions(line) {
            read = true;
            break;
        }
    }
    assert!(read, "snapshot never read after patch:\n{}", c.text);
}

#[test]
fn a_byte_store_preserves_the_other_bytes_at_the_same_offset() {
    let c = printed("same-offset", |a| {
        a.sub(rsp, 8)?;
        a.mov(dword_ptr(rsp), 0x11223344)?;
        a.mov(byte_ptr(rsp), 0xAA)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.add(rsp, 8)?;
        a.ret()
    });
    assert!(c.text.contains("__vect_frame_store4(__vect_frame_s_m8, 0, "), "{}", c.text);
    assert!(c.text.contains("__vect_frame_store1(__vect_frame_s_m8, 0, "), "{}", c.text);
    assert!(c.text.contains("__vect_frame_load4(__vect_frame_s_m8, 0)"), "{}", c.text);
    assert!(undefined_reads(&c.text).unwrap().is_empty(), "{}", c.text);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
}

#[test]
fn a_store_at_the_next_byte_shares_the_same_storage() {
    let c = printed("offset-one", |a| {
        a.sub(rsp, 8)?;
        a.mov(dword_ptr(rsp), 0x11223344)?;
        a.mov(byte_ptr(rsp + 1), 0xAA)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.add(rsp, 8)?;
        a.ret()
    });
    assert!(c.text.contains("__vect_frame_store1(__vect_frame_s_m8, 1, "), "{}", c.text);
    assert!(!c.text.contains("s_m7 = "), "{}", c.text);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
}

#[test]
fn an_old_load_remains_a_snapshot_after_an_overlapping_store() {
    let c = printed("snapshot", |a| {
        a.sub(rsp, 8)?;
        a.mov(dword_ptr(rsp), 0x11223344)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.mov(byte_ptr(rsp + 1), 0xAA)?;
        a.add(eax, dword_ptr(rsp))?;
        a.add(rsp, 8)?;
        a.ret()
    });
    assert_snapshot_before_patch(&c, ", 1, 170);");
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
}

#[test]
fn an_old_load_remains_a_snapshot_after_a_same_width_store() {
    let c = printed("snapshot-same-width", |a| {
        a.sub(rsp, 8)?;
        a.mov(dword_ptr(rsp), 0x11223344)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.mov(dword_ptr(rsp), 7)?;
        a.add(eax, dword_ptr(rsp))?;
        a.add(rsp, 8)?;
        a.ret()
    });
    assert_snapshot_before_patch(&c, " = 7;");
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
}

#[test]
fn a_partial_byte_definition_does_not_define_a_wide_read() {
    let c = printed("undefined-bytes", |a| {
        a.sub(rsp, 8)?;
        a.mov(byte_ptr(rsp), 0xAA)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.add(rsp, 8)?;
        a.ret()
    });
    let reads = undefined_reads(&c.text).unwrap();
    assert_eq!(reads.len(), 3, "{reads:?}\n{}", c.text);
    assert!(!c.diagnostics.is_empty());
}
