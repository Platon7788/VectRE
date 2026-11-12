//! x86 narrow shift helpers close without CRT and evaluate operands once.
use super::super::oracle3::{compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff};
use vect_decomp::high::{AliasClass, ExprKind, HighFunc};
use vect_decomp::{Abi, Confidence, Region, Return, Signature, Structured, ValueKind, emit_c};
use vect_ir::OpCode;
use vect_vir_interp::states::{DATA, states};

fn source(code: OpCode, width: u16, address: u64) -> String {
    let mut high = HighFunc::empty();
    let value_addr = high.intern(ExprKind::Const { value: DATA, size: 4 });
    let count_addr = high.intern(ExprKind::Const { value: DATA + 4, size: 4 });
    let value =
        high.intern(ExprKind::Load { addr: value_addr, size: width, class: AliasClass::Unknown });
    // Count width is independent of value width, including counts > 255.
    let count =
        high.intern(ExprKind::Load { addr: count_addr, size: 4, class: AliasClass::Unknown });
    let result =
        high.intern(ExprKind::Op { code, args: [value, count].into_iter().collect(), size: width });
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(result) }));
    let c = emit_c(&high, &st, &sig, address, 32, None);
    assert!(c.diagnostics.is_empty(), "{code:?} {width}: {:?}\n{}", c.diagnostics, c.text);
    assert!(!c.text.contains("uint64_t x"), "narrow helper widened its value:\n{}", c.text);
    let value_load = format!("*(uint{}_t *){DATA:#x}", width * 8);
    let count_load = format!("*(uint32_t *){:#x}", DATA + 4);
    assert_eq!(c.text.matches(&value_load).count(), 1, "{}", c.text);
    assert_eq!(c.text.matches(&count_load).count(), 1, "{}", c.text);
    // Instrument only the operands, preserving their loaded values and widths.
    // Volatile counters make duplication observable at both optimization levels.
    let getters = format!(
        r#"
#include <stdint.h>
__declspec(noinline) static uint32_t value_{address:X}(void) {{
    volatile uint8_t *calls = (volatile uint8_t *){value_counter};
    *calls = (uint8_t)(*calls + 1);
    return *(uint{bits}_t *){DATA};
}}
__declspec(noinline) static uint32_t count_{address:X}(void) {{
    volatile uint8_t *calls = (volatile uint8_t *){count_counter};
    *calls = (uint8_t)(*calls + 1);
    return *(uint32_t *){count_data};
}}
"#,
        bits = width * 8,
        value_counter = DATA + 8,
        count_counter = DATA + 9,
        count_data = DATA + 4
    );
    getters
        + &c.text
            .replace(&value_load, &format!("value_{address:X}()"))
            .replace(&count_load, &format!("count_{address:X}()"))
}

#[test]
fn x86_narrow_shifts_keep_wide_counts_and_evaluate_each_operand_once() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("narrow shift gate requires MSVC x86"));
        return;
    }
    let mut functions = Vec::new();
    for width in [1, 2, 4] {
        for code in [OpCode::IntLeft, OpCode::IntRight, OpCode::IntSRight] {
            let address = 0x402000 + functions.len() as u64 * 0x100;
            functions.push((address, code, width));
        }
    }
    for opt in ["/Od", "/O2"] {
        // Each /O2 getter occupies a COMDAT section. Keep each object within
        // the real loader's fixed mapping budget without relaxing that guard.
        for group in functions.chunks(3) {
            let text = group
                .iter()
                .map(|&(address, code, width)| source(code, width, address))
                .collect::<Vec<_>>()
                .join("\n");
            // In particular, closure rejects __allshl/__aullshr/__allshr imports.
            let coff = load_coff(
                &compile_opt(&text, 32, opt).unwrap_or_else(|e| panic!("{opt}: {e}\n{text}")),
            )
            .unwrap_or_else(|e| panic!("{opt}: {e}\n{text}"));
            for &(address, code, width) in group {
                let entry = coff.symbol(&emit_c_fn_name(address)).unwrap();
                let bits = u32::from(width) * 8;
                let sign = 1u32 << (bits - 1);
                for value in [0u32, 1, sign - 1, sign, u32::MAX] {
                    for count in [0u32, bits - 1, bits, bits + 1, 256, u32::MAX] {
                        let mut seed = states()[0].clone();
                        seed.page[..4].copy_from_slice(&value.to_le_bytes());
                        seed.page[4..8].copy_from_slice(&count.to_le_bytes());
                        seed.page[8] = 0;
                        seed.page[9] = 0;
                        let actual = run_coff(&coff, entry, 32, &seed).unwrap_or_else(|e| {
                            panic!("{opt} {width} {code:?} ({value:#x}, {count}): {e}\n{text}")
                        });
                        let expected =
                            super::expected(code, width, u64::from(value), u64::from(count));
                        assert_eq!(
                            actual.0 as u32, expected as u32,
                            "{opt} {width} {code:?} ({value:#x}, {count})"
                        );
                        let mut expected_page = seed.page.clone();
                        expected_page[8] = 1;
                        expected_page[9] = 1;
                        assert_eq!(
                            actual.1, expected_page,
                            "{opt} {width} {code:?}: duplicated operands or unintended writes"
                        );
                    }
                }
            }
        }
    }
}
