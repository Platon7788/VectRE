//! x86 `cdq; idiv r32` and `xor edx, edx; div r32` divide `EDX:EAX` (eight
//! bytes) by a 32-bit divisor. When the dividend is the sign (zero)
//! extension of a 4-byte value, the 8-byte division is the 4-byte C `/` or
//! `%`: the instruction traps exactly when that C operation is undefined
//! (`/ 0`, signed `INT_MIN / -1`). A dividend with a real upper word stays
//! refused.
mod common;
use common::budget;
use iced_x86::code_asm::*;
use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, HighFunc, Meter, Region, Return, Signature, Structured, ValueKind,
    analyze_frame, build_high, build_structure, emit_c, infer_signature, simplify,
};
use vect_ir::{CfgBuilder, OpCode};

const REFUSAL: &str = "x86 64-bit division";

/// C of a 32-bit function without calls.
fn c_of(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> (String, Vec<String>) {
    let ssa = common::build(32, f);
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, ssa.entry_addr, 32, None);
    (c.text, c.diagnostics.iter().map(|d| d.message.clone()).collect())
}

fn assert_printed(text: &str, diags: &[String], op: char) {
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown"), "{text}");
    let line =
        text.lines().find(|l| l.contains(&format!(" {op} "))).unwrap_or_else(|| panic!("{text}"));
    // A 4-byte operation: no 64-bit cast on its line.
    assert!(!line.contains("64_t)"), "{text}");
    // The dead twin (the other of quotient and remainder) is not printed:
    // the kept one raises the same trap.
    assert_eq!(text.matches(" / ").count() + text.matches(" % ").count(), 1, "{text}");
}

/// `return a / b;` (signed): `cdq; idiv ecx`, quotient in `eax`.
#[test]
fn a_signed_64_by_32_quotient_is_the_4_byte_quotient() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.cdq()?;
        a.idiv(ecx)?;
        a.ret()
    });
    assert_printed(&text, &diags, '/');
}

/// `return a % b;` (signed): the remainder is `edx`.
#[test]
fn a_signed_64_by_32_remainder_is_the_4_byte_remainder() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.cdq()?;
        a.idiv(ecx)?;
        a.mov(eax, edx)?;
        a.ret()
    });
    assert_printed(&text, &diags, '%');
}

/// `return a / b;` (unsigned): `xor edx, edx; div ecx`.
#[test]
fn an_unsigned_64_by_32_quotient_is_the_4_byte_quotient() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.xor(edx, edx)?;
        a.div(ecx)?;
        a.ret()
    });
    assert_printed(&text, &diags, '/');
}

/// `return a % b;` (unsigned).
#[test]
fn an_unsigned_64_by_32_remainder_is_the_4_byte_remainder() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.xor(edx, edx)?;
        a.div(ecx)?;
        a.mov(eax, edx)?;
        a.ret()
    });
    assert_printed(&text, &diags, '%');
}

/// The divisor read from memory: `cdq; idiv dword ptr [esp+8]`.
#[test]
fn a_memory_divisor_divides_as_4_bytes() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.cdq()?;
        a.idiv(dword_ptr(esp + 8))?;
        a.ret()
    });
    assert_printed(&text, &diags, '/');
}

/// Quotient and remainder of one unsigned division both stored through a
/// pointer, from a memory divisor.
#[test]
fn an_unsigned_division_stores_both_results() {
    let (text, diags) = c_of(|a| {
        a.mov(ecx, dword_ptr(esp + 12))?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.xor(edx, edx)?;
        a.div(dword_ptr(esp + 8))?;
        a.mov(dword_ptr(ecx), eax)?;
        a.mov(dword_ptr(ecx + 4), edx)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown"), "{text}");
    assert!(text.contains(" / ") && text.contains(" % "), "{text}");
}

/// `div` of a dividend whose upper word is a real value (`edx` an argument)
/// may overflow the quotient and trap: not a C division — refused.
#[test]
fn a_division_with_a_real_upper_word_stays_refused() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.div(dword_ptr(esp + 12))?;
        a.ret()
    });
    assert!(diags.iter().any(|d| d.contains(REFUSAL)), "{diags:?}\n{text}");
}

/// `idiv` after a zeroed `edx` (not the sign of `eax`): a negative `eax`
/// makes the dividend positive and large — not the 4-byte signed division.
#[test]
fn a_signed_division_of_a_zero_extended_dividend_stays_refused() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.xor(edx, edx)?;
        a.idiv(dword_ptr(esp + 8))?;
        a.ret()
    });
    assert!(diags.iter().any(|d| d.contains(REFUSAL)), "{diags:?}\n{text}");
}

/// `div` after `cdq` (the sign of `eax`, not zero): refused for the same
/// reason the other way round.
#[test]
fn an_unsigned_division_of_a_sign_extended_dividend_stays_refused() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.cdq()?;
        a.div(dword_ptr(esp + 8))?;
        a.ret()
    });
    assert!(diags.iter().any(|d| d.contains(REFUSAL)), "{diags:?}\n{text}");
}

/// `sar edx, 31` after `mov edx, eax` is the sign as much as `cdq`.
#[test]
fn a_sign_made_by_an_arithmetic_shift_divides_as_4_bytes() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, eax)?;
        a.sar(edx, 31)?;
        a.idiv(dword_ptr(esp + 8))?;
        a.ret()
    });
    assert_printed(&text, &diags, '/');
}

/// `mov edx, [esp+4]` after the division (`setminordebt`): `edx`'s
/// eight-byte slot keeps the remainder in a lane nobody reads, and the
/// quotient, assigned before, raises the same trap.
#[test]
fn a_register_reused_after_a_division_drops_its_remainder() {
    let (text, diags) = c_of(|a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(ecx + 8))?;
        a.add(eax, dword_ptr(ecx + 12))?;
        a.xor(edx, edx)?;
        a.mov(ecx, 100)?;
        a.div(ecx)?;
        a.mov(edx, dword_ptr(esp + 4))?;
        a.movzx(ecx, byte_ptr(edx + 0x50))?;
        a.imul_2(eax, ecx)?;
        a.neg(eax)?;
        a.ret()
    });
    assert_printed(&text, &diags, '/');
}

/// C of one block: `scratch` assignments (each to a fresh variable, in
/// order — `make` gets their variables), then `eax` (an x86 eight-byte
/// register slot) assigned the last expression.
fn c_of_high(
    scratch: usize,
    make: impl FnOnce(&mut HighFunc, &[ExprId]) -> Vec<ExprId>,
) -> (String, Vec<String>) {
    let mut high = HighFunc::empty();
    let vars: Vec<_> = (0..scratch)
        .map(|i| {
            high.intern_var(format!("t{i}"), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch)
        })
        .collect();
    let slot = high.intern_var(
        "eax".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let reads: Vec<_> = vars.iter().map(|&v| high.intern(ExprKind::Var(v))).collect();
    let srcs = make(&mut high, &reads);
    assert_eq!(srcs.len(), scratch + 1);
    let mut stmts: Vec<_> = vars
        .iter()
        .chain([&slot])
        .zip(&srcs)
        .enumerate()
        .map(|(i, (&dst, &src))| Stmt::Assign { dst, src, addr: 0x401000 + i as u64 })
        .collect();
    stmts.push(Stmt::Return { val: None, addr: 0x401010 });
    let block = CfgBuilder::new(0x401000).add_block(0x401000, 0x401011);
    high.entry = Some(block);
    high.blocks.push(HighBlock {
        id: block,
        start: 0x401000,
        end: 0x401011,
        preds: vec![],
        succs: vec![],
        stmts,
    });
    let mut st = Structured::empty();
    let leaf = st.intern(Region::Leaf(block));
    let ret = st.intern(Region::Return { val: None });
    st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
    (c.text, c.diagnostics.iter().map(|d| d.message.clone()).collect())
}

fn op(high: &mut HighFunc, code: OpCode, args: &[ExprId], size: u16) -> ExprId {
    high.intern(ExprKind::Op { code, args: args.iter().copied().collect(), size })
}

fn konst(high: &mut HighFunc, value: u64, size: u16) -> ExprId {
    high.intern(ExprKind::Const { value, size })
}

fn load(high: &mut HighFunc, at: u64) -> ExprId {
    let addr = konst(high, at, 4);
    high.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown })
}

/// `SubPiece(IntSExt(x), 0)` is `x`, not its sign: refused.
#[test]
fn the_low_half_of_an_extension_is_not_a_sign() {
    let (text, diags) = c_of_high(0, |h, _| {
        let (x, y) = (load(h, 0x500000), load(h, 0x500004));
        let wide = op(h, OpCode::IntSExt, &[x], 8);
        let zero = konst(h, 0, 1);
        let hi = op(h, OpCode::SubPiece, &[wide, zero], 4);
        let dividend = op(h, OpCode::Piece, &[hi, x], 8);
        let divisor = op(h, OpCode::IntSExt, &[y], 8);
        vec![op(h, OpCode::IntSDiv, &[dividend, divisor], 8)]
    });
    assert!(
        diags.iter().any(|d| d.contains(REFUSAL)),
        "{diags:?}
{text}"
    );
}

/// The sign held by a variable whose definition read memory: the dividend
/// reads that memory again later, so the two may differ — refused.
#[test]
fn a_sign_computed_from_an_earlier_load_is_not_trusted() {
    let (text, diags) = c_of_high(1, |h, t| {
        let x = load(h, 0x500000);
        let wide = op(h, OpCode::IntSExt, &[x], 8);
        let four = konst(h, 4, 1);
        let sign = op(h, OpCode::SubPiece, &[wide, four], 4);
        let y = load(h, 0x500004);
        let dividend = op(h, OpCode::Piece, &[t[0], x], 8);
        let divisor = op(h, OpCode::IntSExt, &[y], 8);
        vec![sign, op(h, OpCode::IntSDiv, &[dividend, divisor], 8)]
    });
    assert!(
        diags.iter().any(|d| d.contains(REFUSAL)),
        "{diags:?}
{text}"
    );
}

/// An eight-byte constant dividend narrows when it is the extension of its
/// low four bytes: `-100` for a signed division, `0xFFFFFF9C` for an
/// unsigned one. `0xFFFFFF9C` as a signed dividend is not `(int32_t)-100`.
#[test]
fn a_constant_dividend_narrows_only_as_an_extension() {
    for (code, value, ext, narrows) in [
        (OpCode::IntSDiv, (-100i64) as u64, OpCode::IntSExt, true),
        (OpCode::IntDiv, 0xFFFF_FF9C, OpCode::IntZExt, true),
        (OpCode::IntSDiv, 0xFFFF_FF9C, OpCode::IntSExt, false),
        (OpCode::IntDiv, (-100i64) as u64, OpCode::IntZExt, false),
    ] {
        let (text, diags) = c_of_high(0, |h, _| {
            let x = konst(h, value, 8);
            let y = load(h, 0x500004);
            let divisor = op(h, ext, &[y], 8);
            vec![op(h, code, &[x, divisor], 8)]
        });
        let refused = diags.iter().any(|d| d.contains(REFUSAL));
        assert_eq!(
            refused, !narrows,
            "{code:?} {value:#x}: {diags:?}
{text}"
        );
    }
}

/// `eax`'s slot keeps a quotient in its upper lane and the remainder in its
/// low one: the quotient may go only when the remainder divides the same
/// operands with the same signedness, unconditionally (not on the right of
/// `&&`, which may not run).
#[test]
fn a_dropped_division_must_trap_like_the_kept_one() {
    for (upper, same_divisor, guarded, droppable) in [
        (OpCode::IntDiv, true, false, true),
        (OpCode::IntSDiv, true, false, false),
        (OpCode::IntDiv, false, false, false),
        (OpCode::IntDiv, true, true, false),
    ] {
        let (text, diags) = c_of_high(0, |h, _| {
            let (x, y, z) = (load(h, 0x500000), load(h, 0x500004), load(h, 0x500008));
            let q = op(h, upper, &[x, y], 4);
            let mut r = op(h, OpCode::IntRem, &[x, if same_divisor { y } else { z }], 4);
            if guarded {
                let zero = konst(h, 0, 4);
                let first = op(h, OpCode::IntNotEqual, &[z, zero], 1);
                let second = op(h, OpCode::IntNotEqual, &[r, zero], 1);
                let both = op(h, OpCode::BoolAnd, &[first, second], 1);
                r = op(h, OpCode::IntZExt, &[both], 4);
            }
            vec![op(h, OpCode::Piece, &[q, r], 8)]
        });
        assert!(
            diags.is_empty(),
            "{diags:?}
{text}"
        );
        let case = format!("{upper:?} {same_divisor} {guarded}");
        assert_eq!(
            !text.contains(" / "),
            droppable,
            "{case}
{text}"
        );
    }
}

/// A division of an earlier statement covers a dropped one only when its
/// operands read no memory (a store between may change it). The earlier
/// statement then stays even when nobody reads its variable: out of SSA
/// keeps a dead assignment whose division no kept one covers.
#[test]
fn an_earlier_division_covers_only_when_it_reads_no_memory_and_then_stays() {
    for (loads, read, droppable) in
        [(false, true, true), (true, true, false), (false, false, true), (true, false, false)]
    {
        let (text, diags) = c_of_high(3, |h, t| {
            let (x, y) = if loads { (load(h, 0x500000), load(h, 0x500004)) } else { (t[0], t[1]) };
            let q = op(h, OpCode::IntDiv, &[x, y], 4);
            let r = op(h, OpCode::IntRem, &[x, y], 4);
            let upper = konst(h, 0x55, 4);
            let lanes = op(h, OpCode::Piece, &[upper, r], 8);
            let four = konst(h, 4, 1);
            let dropped = op(h, OpCode::SubPiece, &[lanes, four], 4);
            let one = konst(h, 1, 4);
            let low = if read { op(h, OpCode::IntAdd, &[t[2], one], 4) } else { one };
            vec![load(h, 0x500000), load(h, 0x500004), q, op(h, OpCode::Piece, &[dropped, low], 8)]
        });
        assert!(diags.is_empty(), "{diags:?}\n{text}");
        let case = format!("loads {loads} read {read}");
        assert_eq!(!text.contains(" % "), droppable, "{case}\n{text}");
        assert!(text.contains(" / "), "{case}: the earlier division stays\n{text}");
    }
}

/// `div ecx; mov ecx, eax; mov eax, 1`: neither quotient nor remainder is
/// read, but the division traps on a zero divisor. Out of SSA keeps the
/// first dead twin (the remainder, `edx`) and drops the second (`ecx`'s
/// quotient), which the first covers.
#[test]
fn a_division_nobody_reads_is_kept_once() {
    let (text, diags) = c_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.xor(edx, edx)?;
        a.div(ecx)?;
        a.mov(ecx, eax)?;
        a.mov(eax, 1u32)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    let divisions = text.matches(" / ").count() + text.matches(" % ").count();
    assert_eq!(divisions, 1, "{text}");
}

/// A division by a constant that cannot trap (non-zero, not `-1` when
/// signed) of a dividend that extends its low half is pure: dead, it goes.
/// A zero divisor, `-1` for a signed division, or a dividend that may hold
/// an upper word of its own (a variable may be x86's `EDX:EAX`: junk in
/// `EDX` overflows the quotient) may trap: it stays.
#[test]
fn only_a_division_that_may_trap_outlives_its_readers() {
    for (code, divisor, extended, kept) in [
        (OpCode::IntDiv, 3u64, true, false),
        (OpCode::IntDiv, 3, false, true),
        (OpCode::IntDiv, 0, true, true),
        (OpCode::IntSDiv, u64::MAX, true, true),
        (OpCode::IntDiv, 0xFFFF_FFFF, true, false),
        (OpCode::IntSRem, 7, true, false),
        (OpCode::IntSRem, 7, false, true),
    ] {
        let (text, diags) = c_of_high(2, |h, t| {
            let one = konst(h, 1, 4);
            let division = if extended {
                let ext = if code.division_signedness() == Some(true) {
                    OpCode::IntSExt
                } else {
                    OpCode::IntZExt
                };
                let wide = op(h, ext, &[t[0]], 8);
                let d = konst(h, divisor, 8);
                op(h, code, &[wide, d], 8)
            } else {
                let d = konst(h, divisor, 4);
                op(h, code, &[t[0], d], 4)
            };
            vec![load(h, 0x500000), division, one]
        });
        let printed = text.contains(" / ") || text.contains(" % ");
        let refused = diags.iter().any(|d| d.contains(REFUSAL));
        assert!(refused || diags.is_empty(), "{diags:?}\n{text}");
        assert_eq!(printed || refused, kept, "{code:?} {divisor:#x} {extended}\n{text}");
    }
}
