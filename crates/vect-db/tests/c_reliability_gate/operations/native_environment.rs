//! Native32 segment addresses versus independent wrapping-address expectations.
//! Poisoned upper provider bits exercise VIR's ptr4 contract, not remu's
//! separate segment implementation, which adds the base after masking offset.
use super::super::oracle3::{compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff};
use vect_decomp::abi::{FS_BASE, GS_BASE};
use vect_decomp::high::{AliasClass, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, HighFunc, Region, Return, Signature, Structured, ValueKind, emit_c,
};
use vect_ir::{CfgBuilder, OpCode};
use vect_vir_interp::states::{DATA, states};

const ADDRESS: u64 = 0x407000;

#[test]
fn x86_segment_providers_keep_u64_abi_but_native_addresses_wrap32_and_read_once() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("segment environment gate requires MSVC x86"));
        return;
    }
    for is_gs in [false, true] {
        for wrap in [false, true] {
            let slot = if is_gs { GS_BASE.offset } else { FS_BASE.offset };
            let helper = if is_gs { "__vect_gs_base" } else { "__vect_fs_base" };
            let base = if wrap { 0xFFFF_FF00u32 } else { DATA as u32 - 0x30 };
            let offset = if wrap { DATA as u32 + 0x100 } else { 0x30 };
            assert_eq!(base.wrapping_add(offset), DATA as u32);
            let provided = 0xDEAD_BEEF_0000_0000u64 | u64::from(base);
            let mut high = HighFunc::empty();
            let entry = high.intern_var(
                "segment".into(),
                TypeHint::Unknown { size: 8 },
                VarOrigin::LiveOut { slot },
            );
            high.entry_values.push((entry, slot));
            let read = high.intern(ExprKind::Var(entry));
            let displacement = high.intern(ExprKind::Const { value: u64::from(offset), size: 4 });
            let addr = high.intern(ExprKind::Op {
                code: OpCode::IntAdd,
                args: [displacement, read].into_iter().collect(),
                size: 4,
            });
            let load = high.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
            let output = high.intern_var(
                "result".into(),
                TypeHint::Unknown { size: 8 },
                VarOrigin::LiveOut { slot: 0 },
            );
            let mut cfg = CfgBuilder::new(ADDRESS);
            let block = cfg.add_block(ADDRESS, ADDRESS + 2);
            high.entry = Some(block);
            high.blocks.push(HighBlock {
                id: block,
                start: ADDRESS,
                end: ADDRESS + 2,
                preds: vec![],
                succs: vec![],
                stmts: vec![
                    Stmt::Assign { dst: output, src: load, addr: ADDRESS },
                    Stmt::Return { val: None, addr: ADDRESS + 1 },
                ],
            });
            let mut st = Structured::empty();
            let leaf = st.intern(Region::Leaf(block));
            let ret = st.intern(Region::Return { val: None });
            st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
            let mut sig = Signature::bottom(&Abi::for_bits(32));
            sig.ret =
                Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
            let original = high.clone();
            let c = emit_c(&high, &st, &sig, ADDRESS, 32, None);
            assert_eq!(high, original);
            assert!(c.diagnostics.is_empty(), "gs={is_gs} wrap={wrap}: {c:?}");
            assert!(c.text.contains(&format!("uint64_t {helper}(void);")), "{}", c.text);
            assert_eq!(c.text.matches(&format!(" = {helper}();")).count(), 1, "{}", c.text);
            let line = c.text.lines().find(|l| l.contains(" = *(uint32_t *)(")).unwrap();
            let (_, rhs) = line.split_once(" = ").unwrap();
            let address = rhs.strip_prefix("*(uint32_t *)(").unwrap().strip_suffix(");").unwrap();
            let instrumented = c.text.replace(
                line,
                &format!("{} = observed_input({address});", line.split_once(" = ").unwrap().0),
            );
            let prefix = format!(
                "#include <stdint.h>\nstatic uint32_t observed_input(uint32_t a) {{ volatile uint8_t *c = (volatile uint8_t *){}; *c = (uint8_t)(*c + 1); return *(uint32_t *)a; }}\n",
                DATA + 9
            );
            let provider = format!(
                "\nuint64_t {helper}(void) {{ volatile uint8_t *c = (volatile uint8_t *){}; *c = (uint8_t)(*c + 1); return {provided}ULL; }}\n",
                DATA + 8
            );
            let text = prefix + &instrumented + &provider;
            for opt in ["/Od", "/O2"] {
                let coff = load_coff(&compile_opt(&text, 32, opt).unwrap()).unwrap();
                let entry = coff.symbol(&emit_c_fn_name(ADDRESS)).unwrap();
                for value in [0u32, 1, 0x12345678, 0x80000000, u32::MAX] {
                    let mut seed = states()[0].clone();
                    seed.page[..4].copy_from_slice(&value.to_le_bytes());
                    seed.page[8] = 0;
                    seed.page[9] = 0;
                    let actual = run_coff(&coff, entry, 32, &seed).unwrap();
                    assert_eq!(actual.0 as u32, value, "gs={is_gs} wrap={wrap} {opt}: {text}");
                    let mut expected = seed.page.clone();
                    expected[8] = 1;
                    expected[9] = 1;
                    assert_eq!(actual.1, expected, "provider/input replay or unintended write");
                }
            }
        }
    }
}
