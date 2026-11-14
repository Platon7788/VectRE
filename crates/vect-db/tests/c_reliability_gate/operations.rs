//! Compiled emitted-operation helpers versus independent integer arithmetic.
mod narrow_shifts;
mod native_environment;
mod sign_word;
mod upper_product;
mod upper_snapshot;

use super::oracle3::{compile_opt, emit_c_fn_name, load_coff, run_coff};
use vect_decomp::high::{ExprKind, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, HighFunc, Param, ParamLoc, Region, Return, Signature, Structured, ValueKind,
    emit_c,
};
use vect_ir::OpCode;
use vect_vir_interp::states::states;

const OPS: [OpCode; 7] = [
    OpCode::IntCarry,
    OpCode::IntSCarry,
    OpCode::IntSBorrow,
    OpCode::IntLeft,
    OpCode::IntRight,
    OpCode::IntSRight,
    OpCode::IntMult,
];

fn predicate(code: OpCode) -> bool {
    matches!(
        code,
        OpCode::IntCarry
            | OpCode::IntSCarry
            | OpCode::IntSBorrow
            | OpCode::IntLess
            | OpCode::IntLessEqual
    )
}

fn shift(code: OpCode) -> bool {
    matches!(code, OpCode::IntLeft | OpCode::IntRight | OpCode::IntSRight)
}

fn emitted(code: OpCode, width: u16, address: u64, signed_inputs: bool) -> String {
    let abi = Abi::for_bits(64);
    let mut high = HighFunc::empty();
    let mut sig = Signature::bottom(&abi);
    let mut args = Vec::new();
    for (index, size) in [width, if shift(code) { 8 } else { width }].into_iter().enumerate() {
        let var = high.intern_var(
            format!("input{index}"),
            if signed_inputs { TypeHint::Signed { size } } else { TypeHint::Unsigned { size } },
            VarOrigin::Param { index },
        );
        args.push(high.intern(ExprKind::Var(var)));
        sig.params.push(Param {
            index,
            loc: ParamLoc::Reg(abi.int_args[index]),
            kind: ValueKind::Int,
            size,
            confidence: Confidence::Confirmed,
        });
    }
    let result = if predicate(code) { 1 } else { width };
    sig.ret =
        Some(Return { kind: ValueKind::Int, size: result, confidence: Confidence::Confirmed });
    let value = high.intern(ExprKind::Op { code, args: args.into_iter().collect(), size: result });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(value) }));
    let c = emit_c(&high, &st, &sig, address, 64, None);
    assert!(c.diagnostics.is_empty(), "{width} {code:?}: {:?}\n{}", c.diagnostics, c.text);
    c.text
}

fn signed(value: u64, bits: u32) -> i128 {
    let mask = (1u128 << bits) - 1;
    let value = u128::from(value) & mask;
    if value & (1u128 << (bits - 1)) == 0 { value as i128 } else { value as i128 - (1i128 << bits) }
}

/// This oracle uses wider arithmetic, not the emitted helper's bit formulas.
fn expected(code: OpCode, width: u16, x: u64, y: u64) -> u64 {
    let bits = u32::from(width) * 8;
    let mask = (1u128 << bits) - 1;
    let x = u128::from(x) & mask;
    let rhs = u128::from(y) & mask;
    let min = -(1i128 << (bits - 1));
    let max = (1i128 << (bits - 1)) - 1;
    match code {
        OpCode::IntCarry => u64::from(x + rhs > mask),
        OpCode::IntSCarry => {
            let sum = signed(x as u64, bits) + signed(rhs as u64, bits);
            u64::from(sum < min || sum > max)
        }
        OpCode::IntSBorrow => {
            let difference = signed(x as u64, bits) - signed(rhs as u64, bits);
            u64::from(difference < min || difference > max)
        }
        OpCode::IntMult => ((x * rhs) & mask) as u64,
        OpCode::IntLess => u64::from(x < rhs),
        OpCode::IntLessEqual => u64::from(x <= rhs),
        OpCode::IntLeft => {
            if y >= u64::from(bits) {
                0
            } else {
                ((x << y) & mask) as u64
            }
        }
        OpCode::IntRight => {
            if y >= u64::from(bits) {
                0
            } else {
                (x >> y) as u64
            }
        }
        OpCode::IntSRight => {
            let x = signed(x as u64, bits);
            let value = if y >= u64::from(bits) { if x < 0 { -1 } else { 0 } } else { x >> y };
            (value as u128 & mask) as u64
        }
        _ => unreachable!(),
    }
}

fn cases(code: OpCode, width: u16) -> Vec<(u64, u64)> {
    let bits = u32::from(width) * 8;
    let mask = ((1u128 << bits) - 1) as u64;
    let sign = 1u64 << (bits - 1);
    if shift(code) {
        return [0, 1, sign - 1, sign, mask]
            .into_iter()
            .flat_map(|x| {
                [0, u64::from(bits - 1), u64::from(bits), u64::from(bits + 1), 256]
                    .into_iter()
                    .map(move |y| (x, y))
            })
            .collect();
    }
    vec![
        (0, 0),
        (0, 1),
        (1, 0),
        (mask, 1),
        (mask, mask),
        (sign - 1, 1),
        (sign, 1),
        (sign, mask),
        (0, sign),
        (sign - 1, sign),
        (sign, sign),
        (0xFFFF, 0xFFFF),
    ]
}

#[test]
fn compiled_operations_match_wider_arithmetic_at_all_supported_widths() {
    if !super::has_compiler() {
        return;
    }
    for width in [1, 2, 4, 8] {
        let mut functions = Vec::new();
        for (index, code) in OPS.into_iter().enumerate() {
            let address = super::ENTRY + 0x1000 + index as u64 * 0x100;
            functions.push((code, address, false));
        }
        // Unsigned opcodes retain machine interpretation even when variable
        // hints choose signed C declarations, including comparison operands.
        for (index, code) in
            [OpCode::IntMult, OpCode::IntLess, OpCode::IntLessEqual].into_iter().enumerate()
        {
            let address = super::ENTRY + 0x2000 + index as u64 * 0x100;
            functions.push((code, address, true));
        }
        // Each /O2 function/helper can occupy a separately mapped COFF
        // section. Keep complete closures below the harness CODE/DATA bound.
        for batch in functions.chunks(5) {
            let mut source = String::new();
            for &(code, address, signed_inputs) in batch {
                source.push_str(&emitted(code, width, address, signed_inputs));
                source.push('\n');
            }
            for opt in ["/Od", "/O2"] {
                let coff = load_coff(
                    &compile_opt(&source, 64, opt)
                        .unwrap_or_else(|e| panic!("width {width} {opt}: {e}\n{source}")),
                )
                .unwrap();
                for &(code, address, _) in batch {
                    let entry = coff.symbol(&emit_c_fn_name(address)).unwrap();
                    let result_bits = if predicate(code) { 8 } else { u32::from(width) * 8 };
                    let result_mask = ((1u128 << result_bits) - 1) as u64;
                    for (x, y) in cases(code, width) {
                        let mut seed = states()[0].clone();
                        seed.gp[1] = x;
                        seed.gp[2] = y;
                        let actual = run_coff(&coff, entry, 64, &seed).unwrap_or_else(|e| {
                            panic!("{opt} {width} {code:?} ({x:#x}, {y:#x}): {e}\n{source}")
                        });
                        assert_eq!(
                            actual.0 & result_mask,
                            expected(code, width, x, y),
                            "{opt} {width} {code:?} ({x:#x}, {y:#x})\n{source}"
                        );
                        assert_eq!(actual.1, seed.page, "{opt} {width} {code:?}: DATA changed");
                    }
                }
            }
        }
    }
    assert_eq!(expected(OpCode::IntMult, 2, 65535, 65535), 1);
}

/// A manually constructed High expression models the x86 IMUL low product.
/// This checks the printer, not lifting: projection preserves wrapping bits.
#[test]
fn x86_low_extended_product_matches_wrapping_u32_at_both_optimizations() {
    if super::oracle3::find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("x86 low product gate requires MSVC x86"));
        return;
    }
    let abi = Abi::for_bits(32);
    let mut source = String::new();
    let mut functions = Vec::new();
    for (index, (left_ext, right_ext)) in [
        (OpCode::IntSExt, OpCode::IntSExt),
        (OpCode::IntZExt, OpCode::IntZExt),
        (OpCode::IntSExt, OpCode::IntZExt),
    ]
    .into_iter()
    .enumerate()
    {
        let address = 0x401000 + index as u64 * 0x100;
        let mut high = HighFunc::empty();
        let mut sig = Signature::bottom(&abi);
        let mut factors = Vec::new();
        for (index, code) in [left_ext, right_ext].into_iter().enumerate() {
            let var = high.intern_var(
                format!("input{index}"),
                TypeHint::Signed { size: 4 },
                VarOrigin::Param { index },
            );
            let arg = high.intern(ExprKind::Var(var));
            factors.push(high.intern(ExprKind::Op {
                code,
                args: [arg].into_iter().collect(),
                size: 8,
            }));
            sig.params.push(Param {
                index,
                loc: ParamLoc::Stack { offset: 4 + index as i64 * 4 },
                kind: ValueKind::Int,
                size: 4,
                confidence: Confidence::Confirmed,
            });
        }
        sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
        let product = high.intern(ExprKind::Op {
            code: OpCode::IntMult,
            args: factors.into_iter().collect(),
            size: 8,
        });
        let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
        let value = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [product, zero].into_iter().collect(),
            size: 4,
        });
        let mut st = Structured::empty();
        st.root = Some(st.intern(Region::Return { val: Some(value) }));
        let c = emit_c(&high, &st, &sig, address, 32, None);
        assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
        assert!(c.text.contains("(uint32_t)a0 * (uint32_t)a1"), "{}", c.text);
        source.push_str(&c.text);
        source.push('\n');
        functions.push(address);
    }
    for opt in ["/Od", "/O2"] {
        let coff = load_coff(
            &compile_opt(&source, 32, opt).unwrap_or_else(|e| panic!("{opt}: {e}\n{source}")),
        )
        .unwrap();
        for address in &functions {
            let entry = coff.symbol(&emit_c_fn_name(*address)).unwrap();
            for (x, y) in [
                (0u32, u32::MAX),
                (1, u32::MAX),
                (u32::MAX, u32::MAX),
                (i32::MAX as u32, i32::MAX as u32),
                (i32::MIN as u32, u32::MAX),
                (i32::MIN as u32, i32::MIN as u32),
                (0x12345678, 0xFEDCBA98),
            ] {
                let mut seed = states()[0].clone();
                seed.gp[1] = u64::from(x);
                seed.gp[2] = u64::from(y);
                let actual = run_coff(&coff, entry, 32, &seed)
                    .unwrap_or_else(|e| panic!("{opt} ({x:#x}, {y:#x}): {e}\n{source}"));
                assert_eq!(
                    actual.0 as u32,
                    x.wrapping_mul(y),
                    "{opt} {address:#x} ({x:#x}, {y:#x})\n{source}"
                );
                assert_eq!(actual.1, seed.page, "{opt} {address:#x}: DATA changed");
            }
        }
    }
}

fn nested_signed_comparison(inner: OpCode, cmp: OpCode, width: u16, address: u64) -> String {
    let abi = Abi::for_bits(64);
    let mut high = HighFunc::empty();
    let mut sig = Signature::bottom(&abi);
    let mut inputs = Vec::new();
    for (index, size) in
        [if inner == OpCode::IntSExt { width / 2 } else { width }, width].into_iter().enumerate()
    {
        let var = high.intern_var(
            format!("input{index}"),
            TypeHint::Signed { size },
            VarOrigin::Param { index },
        );
        inputs.push(high.intern(ExprKind::Var(var)));
        sig.params.push(Param {
            index,
            loc: ParamLoc::Reg(abi.int_args[index]),
            kind: ValueKind::Int,
            size,
            confidence: Confidence::Confirmed,
        });
    }
    let mut args = vec![inputs[0]];
    if inner != OpCode::IntSExt {
        let value = if inner == OpCode::IntSRight { 1 } else { 3 };
        args.push(high.intern(ExprKind::Const { value, size: width }));
    }
    let nested =
        high.intern(ExprKind::Op { code: inner, args: args.into_iter().collect(), size: width });
    let result = high.intern(ExprKind::Op {
        code: cmp,
        args: [nested, inputs[1]].into_iter().collect(),
        size: 1,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: 1, confidence: Confidence::Confirmed });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(result) }));
    let c = emit_c(&high, &st, &sig, address, 64, None);
    assert!(c.diagnostics.is_empty(), "{inner:?} {cmp:?}: {:?}\n{}", c.diagnostics, c.text);
    c.text
}

#[test]
fn unsigned_comparisons_reinterpret_nested_signed_expression_bits() {
    if !super::has_compiler() {
        return;
    }
    let inner_ops = [OpCode::IntSExt, OpCode::IntSDiv, OpCode::IntSRem, OpCode::IntSRight];
    // The narrow case also catches signed C integer promotion: a uint16_t
    // comparison operand promotes to int, so the nested result needs its cast.
    for width in [2u16, 4, 8] {
        let bits = u32::from(width) * 8;
        let mask = (1u128 << bits) - 1;
        let specs: Vec<_> = inner_ops
            .into_iter()
            .flat_map(|inner| [OpCode::IntLess, OpCode::IntLessEqual].map(|cmp| (inner, cmp)))
            .enumerate()
            .map(|(index, (inner, cmp))| (inner, cmp, super::ENTRY + 0x3000 + index as u64 * 0x100))
            .collect();
        for batch in specs.chunks(5) {
            let source = batch
                .iter()
                .map(|&(inner, cmp, address)| nested_signed_comparison(inner, cmp, width, address))
                .collect::<Vec<_>>()
                .join("\n");
            for opt in ["/Od", "/O2"] {
                let coff = load_coff(&compile_opt(&source, 64, opt).unwrap()).unwrap();
                for &(inner, cmp, address) in batch {
                    let input_bits = if inner == OpCode::IntSExt { bits / 2 } else { bits };
                    let sign = 1u64 << (input_bits - 1);
                    let input_mask = ((1u128 << input_bits) - 1) as u64;
                    for x in [0, 1, sign - 1, sign, input_mask - 1, input_mask] {
                        let value = signed(x, input_bits);
                        // Fixed nonzero divisor excludes divide faults and
                        // signed overflow; Rust i128 supplies independent bits.
                        let value = match inner {
                            OpCode::IntSExt => value,
                            OpCode::IntSDiv => value / 3,
                            OpCode::IntSRem => value % 3,
                            OpCode::IntSRight => value >> 1,
                            _ => unreachable!(),
                        };
                        let unsigned = (value as u128 & mask) as u64;
                        for y in [0, 1, 1u64 << (bits - 1), mask as u64, unsigned] {
                            let expected = if cmp == OpCode::IntLess {
                                u64::from(unsigned < y)
                            } else {
                                u64::from(unsigned <= y)
                            };
                            let mut seed = states()[0].clone();
                            seed.gp[1] = x;
                            seed.gp[2] = y;
                            let entry = coff.symbol(&emit_c_fn_name(address)).unwrap();
                            let actual = run_coff(&coff, entry, 64, &seed).unwrap();
                            assert_eq!(
                                actual.0 as u8 as u64, expected,
                                "{opt} width={width} {inner:?} {cmp:?} x={x:#x} y={y:#x}\n{source}"
                            );
                            assert_eq!(actual.1, seed.page);
                        }
                    }
                }
            }
        }
    }
}

/// Canonical ABI operands feed byte-sized structural slices. Seven-byte
/// temporaries are expressions, not unsupported seven-byte C declarations.
fn structural_bits_source(high_bytes: Option<u16>, address: u64) -> String {
    let abi = Abi::for_bits(64);
    let mut high = HighFunc::empty();
    let mut sig = Signature::bottom(&abi);
    let mut inputs = Vec::new();
    for (index, &reg) in
        abi.int_args.iter().enumerate().take(if high_bytes.is_some() { 2 } else { 1 })
    {
        let var = high.intern_var(
            format!("input{index}"),
            TypeHint::Signed { size: 8 },
            VarOrigin::Param { index },
        );
        inputs.push(high.intern(ExprKind::Var(var)));
        sig.params.push(Param {
            index,
            loc: ParamLoc::Reg(reg),
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        });
    }
    let offset = high.intern(ExprKind::Const { value: u64::from(high_bytes.is_none()), size: 1 });
    let result = if let Some(high_size) = high_bytes {
        let hi = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [inputs[0], offset].into_iter().collect(),
            size: high_size,
        });
        let lo = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [inputs[1], offset].into_iter().collect(),
            size: 8 - high_size,
        });
        high.intern(ExprKind::Op {
            code: OpCode::Piece,
            args: [hi, lo].into_iter().collect(),
            size: 8,
        })
    } else {
        high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [inputs[0], offset].into_iter().collect(),
            size: 3,
        })
    };
    // Three-byte extraction returns through a canonical four-byte ABI type;
    // its expression must already have masked away the fourth byte.
    let size = if high_bytes.is_some() { 8 } else { 4 };
    sig.ret = Some(Return { kind: ValueKind::Int, size, confidence: Confidence::Confirmed });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(result) }));
    let c = emit_c(&high, &st, &sig, address, 64, None);
    assert!(c.diagnostics.is_empty(), "{high_bytes:?}: {:?}\n{}", c.diagnostics, c.text);
    c.text
}

#[test]
fn structural_piece_and_subpiece_preserve_noncanonical_byte_slices() {
    if !super::has_compiler() {
        return;
    }
    let specs = [
        (Some(7), super::ENTRY + 0x4000),
        (Some(1), super::ENTRY + 0x4100),
        (None, super::ENTRY + 0x4200),
    ];
    let source = specs
        .iter()
        .map(|&(size, address)| structural_bits_source(size, address))
        .collect::<Vec<_>>()
        .join("\n");
    for opt in ["/Od", "/O2"] {
        let coff = load_coff(&compile_opt(&source, 64, opt).unwrap()).unwrap();
        for &(size, address) in &specs {
            let entry = coff.symbol(&emit_c_fn_name(address)).unwrap();
            for x in [
                0u64,
                1,
                0x80,
                0x0080000000000000,
                0x8000000000000000,
                0xFEDCBA9876543210,
                u64::MAX,
            ] {
                for y in [0u64, 0x81, 0x00FEDCBA98765432, u64::MAX] {
                    let expected = if let Some(high_bytes) = size {
                        let low_bits = u32::from(8 - high_bytes) * 8;
                        let high_mask = (1u128 << (u32::from(high_bytes) * 8)) - 1;
                        let low_mask = (1u128 << low_bits) - 1;
                        (((u128::from(x) & high_mask) << low_bits) | (u128::from(y) & low_mask))
                            as u64
                    } else {
                        (x >> 8) & 0xFFFFFF
                    };
                    let mut seed = states()[0].clone();
                    seed.gp[1] = x;
                    seed.gp[2] = y;
                    let actual = run_coff(&coff, entry, 64, &seed).unwrap();
                    let result = if size.is_none() { u64::from(actual.0 as u32) } else { actual.0 };
                    assert_eq!(
                        result, expected,
                        "{opt} Piecehigh={size:?} x={x:#x} y={y:#x}\n{source}"
                    );
                    assert_eq!(actual.1, seed.page);
                }
            }
        }
    }
}
