//! A division that may trap (`#DE`: a zero divisor, signed `MIN / -1`) is
//! no pure expression. No pass drops or moves it as one: the e-graph
//! simplifier re-evaluates a division a rule dropped, SSA and out-of-SSA
//! dead-code removal keep one of two dead twins (quotient and remainder of
//! one `div`), and a dead twin goes only when an equal division stays at
//! the same point of the effects.
mod common;
use common::budget;
use iced_x86::code_asm::*;
use vect_decomp::high::{AliasClass, CallTarget, ExprId, ExprKind, HighBlock, Stmt, TypeHint};
use vect_decomp::high::{VarId, VarOrigin};
use vect_decomp::{
    Abi, Confidence, HighFunc, Meter, Region, Return, Signature, Structured, ValueKind,
    analyze_frame, build_high, build_structure, emit_c, infer_signature, simplify,
};
use vect_ir::{CfgBuilder, OpCode};

const REFUSAL: &str = "x86 64-bit division";

/// C of a function without calls.
fn c_of_bits(
    bits: u32,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> (String, Vec<String>) {
    let ssa = common::build(bits, f);
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, ssa.entry_addr, bits, None);
    (c.text, c.diagnostics.iter().map(|d| d.message.clone()).collect())
}

/// Divisions in the printed C.
fn divisions(text: &str) -> usize {
    text.matches(" / ").count() + text.matches(" % ").count()
}

/// C of one block built by `make` from scratch variables of the given
/// widths (their reads) and `eax` (an x86 eight-byte register slot), then
/// `return`; `simplified` runs the e-graph simplifier first.
fn c_of_block(
    widths: &[u16],
    simplified: bool,
    make: impl FnOnce(&mut HighFunc, &[VarId], &[ExprId], VarId) -> Vec<Stmt>,
) -> (String, Vec<String>) {
    let (high, st) = block_high(widths, simplified, make);
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
    (c.text, c.diagnostics.iter().map(|d| d.message.clone()).collect())
}

/// The High and structure [`c_of_block`] prints.
fn block_high(
    widths: &[u16],
    simplified: bool,
    make: impl FnOnce(&mut HighFunc, &[VarId], &[ExprId], VarId) -> Vec<Stmt>,
) -> (HighFunc, Structured) {
    let mut high = HighFunc::empty();
    let vars: Vec<_> = widths
        .iter()
        .enumerate()
        .map(|(i, &size)| {
            high.intern_var(format!("t{i}"), TypeHint::Unknown { size }, VarOrigin::Scratch)
        })
        .collect();
    let slot = high.intern_var(
        "eax".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let reads: Vec<_> = vars.iter().map(|&v| high.intern(ExprKind::Var(v))).collect();
    let mut stmts = make(&mut high, &vars, &reads, slot);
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
    if simplified {
        simplify(&mut high, &mut Meter::new(budget())).unwrap();
    }
    let mut st = Structured::empty();
    let leaf = st.intern(Region::Leaf(block));
    let ret = st.intern(Region::Return { val: None });
    st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
    (high, st)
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

fn assign(dst: VarId, src: ExprId, at: u64) -> Stmt {
    Stmt::Assign { dst, src, addr: 0x401000 + at }
}

/// `Piece(SubPiece(Piece(0x55, dropped), 4), 1)`: `dropped` rides
/// in a lane printing drops.
fn upper_lane(h: &mut HighFunc, dropped: ExprId) -> ExprId {
    let upper = konst(h, 0x55, 4);
    let lanes = op(h, OpCode::Piece, &[upper, dropped], 8);
    let four = konst(h, 4, 1);
    let lane = op(h, OpCode::SubPiece, &[lanes, four], 4);
    let one = konst(h, 1, 4);
    op(h, OpCode::Piece, &[lane, one], 8)
}

/// `div r8` whose quotient and remainder are both overwritten before the
/// return (x64: a 32-bit write zeroes the upper half, it reads nothing):
/// SSA dead-code removal keeps the division (the first of the two), and
/// out of SSA prints it once.
#[test]
fn a_division_whose_results_are_overwritten_still_traps() {
    let (text, diags) = c_of_bits(64, |a| {
        a.mov(rax, rcx)?;
        a.xor(edx, edx)?;
        a.div(r8)?;
        a.mov(eax, 1u32)?;
        a.mov(edx, 0u32)?;
        a.ret()
    });
    assert_eq!(divisions(&text), 1, "{diags:?}\n{text}");
}

/// A quotient riding only in the upper lane a low read drops (the
/// e-graph's `subpiece-piece-low`): the simplifier evaluates the division
/// again before the statement, and out of SSA keeps it (nothing else
/// divides).
#[test]
fn a_division_the_simplifier_drops_is_evaluated_again() {
    let (text, diags) = c_of_block(&[4, 4], true, |h, v, t, slot| {
        let (x, y) = (load(h, 0x500000), load(h, 0x500004));
        let q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
        let lanes = op(h, OpCode::Piece, &[q, t[0]], 8);
        let zero = konst(h, 0, 1);
        let low = op(h, OpCode::SubPiece, &[lanes, zero], 4);
        let wide = op(h, OpCode::IntZExt, &[low], 8);
        vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(slot, wide, 2)]
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert_eq!(divisions(&text), 1, "{text}");
}

/// A division the simplifier would drop from under `&&` (it may not run)
/// cannot be evaluated unconditionally instead: the root stays as it was.
#[test]
fn a_conditional_division_keeps_its_root_unsimplified() {
    let (text, _) = c_of_block(&[4, 4], true, |h, v, t, slot| {
        let (x, y) = (load(h, 0x500000), load(h, 0x500004));
        let zero = konst(h, 0, 4);
        let q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
        let first = op(h, OpCode::IntNotEqual, &[t[1], zero], 1);
        let second = op(h, OpCode::IntNotEqual, &[q, zero], 1);
        let both = op(h, OpCode::BoolAnd, &[first, second], 1);
        let guarded = op(h, OpCode::IntZExt, &[both], 4);
        let lanes = op(h, OpCode::Piece, &[guarded, t[0]], 8);
        let zero1 = konst(h, 0, 1);
        let low = op(h, OpCode::SubPiece, &[lanes, zero1], 4);
        let wide = op(h, OpCode::IntZExt, &[low], 8);
        vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(slot, wide, 2)]
    });
    let line = text.lines().find(|l| l.contains(" / ")).unwrap_or("");
    assert!(!line.contains("_div ="), "evaluated unconditionally:\n{text}");
}

/// A dead remainder before the live quotient goes only when nothing with
/// an effect stands between them and the quotient's statement reads
/// nothing that may fault: a store between, or a read outside the frame in
/// that statement, keeps it; a frame read (the function's own stack) does
/// not, and a call passing the quotient covers it by its argument.
#[test]
fn a_later_twin_covers_only_without_an_effect_between() {
    for (between, kept) in
        [("", false), ("store", true), ("frame", false), ("global", true), ("call", false)]
    {
        let (text, diags) = c_of_block(&[4, 4, 4], false, |h, v, t, slot| {
            let (x, y) = (load(h, 0x500000), load(h, 0x500004));
            let r = op(h, OpCode::IntRem, &[t[0], t[1]], 4);
            let mut q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
            let mut s = vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(v[2], r, 2)];
            match between {
                "store" => {
                    let (addr, five) = (konst(h, 0x500010, 4), konst(h, 5, 4));
                    s.push(Stmt::Store {
                        addr,
                        val: five,
                        size: 4,
                        class: AliasClass::Unknown,
                        addr_insn: 0x401003,
                    });
                }
                "frame" | "global" => {
                    let addr = konst(h, 0x500010, 4);
                    let class = if between == "frame" {
                        AliasClass::Frame { offset: -8 }
                    } else {
                        AliasClass::Unknown
                    };
                    let read = h.intern(ExprKind::Load { addr, size: 4, class });
                    q = op(h, OpCode::IntAdd, &[q, read], 4);
                }
                _ => {}
            }
            if between == "call" {
                // A call evaluates its argument, the quotient, before it runs.
                s.push(Stmt::Call {
                    target: CallTarget::Direct(0x402000),
                    args: vec![q],
                    ret: None,
                    addr: 0x401004,
                });
            } else {
                let wide = op(h, OpCode::IntZExt, &[q], 8);
                s.push(assign(slot, wide, 4));
            }
            s
        });
        // The frame slot is never written here, and after the call the
        // return register is the callee's: undefined reads, named.
        let undefined = matches!(between, "frame" | "call");
        assert!(undefined || diags.is_empty(), "{diags:?}\n{text}");
        assert_eq!(text.contains(" % "), kept, "{between:?}\n{text}");
    }
}

/// An earlier kept division covers a later dead one only while its
/// operands hold the same values: a call between, or a write of an
/// operand, keeps the later one.
#[test]
fn an_earlier_twin_covers_only_across_no_call_and_no_operand_write() {
    for between in ["", "call", "write"] {
        let (text, diags) = c_of_block(&[4, 4, 4], false, |h, v, t, slot| {
            let (x, y) = (load(h, 0x500000), load(h, 0x500004));
            let q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
            let r = op(h, OpCode::IntRem, &[t[0], t[1]], 4);
            let wide = op(h, OpCode::IntZExt, &[q], 8);
            let mut s = vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(slot, wide, 2)];
            match between {
                "call" => s.push(Stmt::Call {
                    target: CallTarget::Direct(0x402000),
                    args: vec![],
                    ret: None,
                    addr: 0x401003,
                }),
                "write" => {
                    let z = load(h, 0x500008);
                    s.push(assign(v[0], z, 3));
                }
                _ => {}
            }
            s.push(assign(v[2], r, 4));
            s
        });
        assert!(!diags.iter().any(|d| d.contains(REFUSAL)), "{diags:?}\n{text}");
        assert_eq!(text.contains(" % "), !between.is_empty(), "{between:?}\n{text}");
    }
}

/// Printing drops a lane division covered by an earlier statement only
/// when no call and no write of an operand stands between (`Earlier`).
#[test]
fn an_earlier_division_covers_a_dropped_lane_only_without_a_call_or_write() {
    for between in ["", "call", "write"] {
        let (text, diags) = c_of_block(&[4, 4, 4], false, |h, v, t, slot| {
            let (x, y) = (load(h, 0x500000), load(h, 0x500004));
            let q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
            let r = op(h, OpCode::IntRem, &[t[0], t[1]], 4);
            let mut s = vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(v[2], q, 2)];
            match between {
                "call" => s.push(Stmt::Call {
                    target: CallTarget::Direct(0x402000),
                    args: vec![],
                    ret: None,
                    addr: 0x401003,
                }),
                "write" => {
                    let z = load(h, 0x500008);
                    s.push(assign(v[0], z, 3));
                }
                _ => {}
            }
            let lanes = upper_lane(h, r);
            s.push(assign(slot, lanes, 4));
            s
        });
        let _ = diags;
        assert_eq!(text.contains(" % "), !between.is_empty(), "{between:?}\n{text}");
    }
}

/// The sign word of a signed division is the sign of the dividend's own
/// width: an `IntSExt` or `IntSRight` of a narrower value read through a
/// variable is not it.
#[test]
fn a_sign_of_another_width_is_not_the_dividends_sign() {
    for shift in [false, true] {
        let (text, diags) = c_of_block(&[4, 2], false, |h, v, t, slot| {
            let x = load(h, 0x500000);
            let y = load(h, 0x500004);
            let sign = if shift {
                let k = konst(h, 31, 1);
                op(h, OpCode::IntSRight, &[t[1], k], 4)
            } else {
                let wide = op(h, OpCode::IntSExt, &[t[1]], 8);
                let four = konst(h, 4, 1);
                op(h, OpCode::SubPiece, &[wide, four], 4)
            };
            let dividend = op(h, OpCode::Piece, &[sign, t[0]], 8);
            let divisor = op(h, OpCode::IntSExt, &[y], 8);
            let q = op(h, OpCode::IntSDiv, &[dividend, divisor], 8);
            // `t1` (two bytes) is `t0` (four): its sign is not `t0`'s.
            vec![assign(v[0], x, 0), assign(v[1], t[0], 1), assign(slot, q, 2)]
        });
        assert!(diags.iter().any(|d| d.contains(REFUSAL)), "shift {shift}: {diags:?}\n{text}");
    }
}

/// A zero upper word may be copied (`Copy(0)`) or absorbed (`t & 0` of a
/// defined `t`); `load & 0` is not proven (the load is an effect).
#[test]
fn a_copied_or_absorbed_zero_is_a_zero_upper_word() {
    for (shape, narrows) in [("copy", true), ("and", true), ("load", false)] {
        let (text, diags) = c_of_block(&[4, 4], false, |h, v, t, slot| {
            let (x, y) = (load(h, 0x500000), load(h, 0x500004));
            let zero = konst(h, 0, 4);
            let hi = match shape {
                "copy" => op(h, OpCode::Copy, &[zero], 4),
                "and" => op(h, OpCode::IntAnd, &[t[1], zero], 4),
                _ => {
                    let z = load(h, 0x500008);
                    op(h, OpCode::IntAnd, &[z, zero], 4)
                }
            };
            let dividend = op(h, OpCode::Piece, &[hi, t[0]], 8);
            let inner = op(h, OpCode::IntZExt, &[t[1]], 8);
            let divisor = op(h, OpCode::Copy, &[inner], 8);
            let q = op(h, OpCode::IntDiv, &[dividend, divisor], 8);
            vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(slot, q, 2)]
        });
        let refused = diags.iter().any(|d| d.contains(REFUSAL));
        assert_eq!(refused, !narrows, "{shape}: {diags:?}\n{text}");
    }
}

/// An earlier kept division covers a later dead twin only while no write
/// of an operand stands between — a removed one too: High, the reference,
/// runs it. `t1 = t2` dies with the twin that reads it, yet the twin
/// divides by the new `t1`.
#[test]
fn a_removed_write_between_ends_an_earlier_cover() {
    let (text, diags) = c_of_block(&[4, 4, 4, 4], false, |h, v, t, slot| {
        let (x, y, z) = (load(h, 0x500000), load(h, 0x500004), load(h, 0x500008));
        let q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
        let r = op(h, OpCode::IntRem, &[t[0], t[1]], 4);
        let wide = op(h, OpCode::IntZExt, &[q], 8);
        vec![
            assign(v[0], x, 0),
            assign(v[1], y, 1),
            assign(v[2], z, 2),
            assign(slot, wide, 3),
            assign(v[1], t[2], 4),
            assign(v[3], r, 5),
        ]
    });
    assert!(!diags.iter().any(|d| d.contains(REFUSAL)), "{diags:?}\n{text}");
    assert!(text.contains(" % "), "the twin divides by the new t1:\n{text}");
}

/// Twenty dead divisions with nothing to cover them: out of SSA keeps all
/// of them in one ordered pass, not one per liveness round.
#[test]
fn uncovered_divisions_are_pinned_in_a_bounded_number_of_rounds() {
    const N: usize = 20;
    let widths = vec![4u16; N + 2];
    let (high, st) = block_high(&widths, false, |h, v, t, _| {
        let (x, y) = (load(h, 0x500000), load(h, 0x500004));
        let mut s = vec![assign(v[0], x, 0), assign(v[1], y, 1)];
        for i in 0..N {
            let k = konst(h, i as u64 + 1, 4);
            let dividend = op(h, OpCode::IntAdd, &[t[0], k], 4);
            let d = op(h, OpCode::IntDiv, &[dividend, t[1]], 4);
            s.push(assign(v[i + 2], d, 2));
        }
        s
    });
    let abi = Abi::for_bits(32);
    let o = vect_decomp::out_of_ssa::out_of_ssa(&high, &st, &abi, None, 0x401000);
    assert!(o.stats.dce_rounds <= 4, "{} liveness rounds", o.stats.dce_rounds);
    let (text, _) = c_of_block(&widths, false, |h, v, t, _| {
        let (x, y) = (load(h, 0x500000), load(h, 0x500004));
        let mut s = vec![assign(v[0], x, 0), assign(v[1], y, 1)];
        for i in 0..N {
            let k = konst(h, i as u64 + 1, 4);
            let dividend = op(h, OpCode::IntAdd, &[t[0], k], 4);
            let d = op(h, OpCode::IntDiv, &[dividend, t[1]], 4);
            s.push(assign(v[i + 2], d, 2));
        }
        s
    });
    assert_eq!(divisions(&text), N, "{text}");
}

/// An assignment of the stack pointer is not printed: its division is no
/// earlier evaluation a dropped lane may count on (`Earlier`).
#[test]
fn a_stack_pointer_assignment_evaluates_no_division() {
    for stack in [false, true] {
        let (text, _) = c_of_block(&[4, 4, 4], false, |h, v, t, slot| {
            let (x, y) = (load(h, 0x500000), load(h, 0x500004));
            let q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
            let r = op(h, OpCode::IntRem, &[t[0], t[1]], 4);
            let dst = if stack {
                let at = Abi::for_bits(32).sp.offset;
                h.intern_var(
                    "esp".into(),
                    TypeHint::Unknown { size: 4 },
                    VarOrigin::LiveOut { slot: at },
                )
            } else {
                v[2]
            };
            let lanes = upper_lane(h, r);
            vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(dst, q, 2), assign(slot, lanes, 4)]
        });
        assert!(divisions(&text) >= 1, "stack {stack}: the trap is lost:\n{text}");
    }
}

/// A store folded into a tail call's argument is not printed — unless its
/// value divides: the division's trap must stay where it was.
#[test]
fn a_tail_argument_store_that_divides_is_printed() {
    let (text, _) = c_of_block(&[4, 4], false, |h, v, t, _| {
        let (x, y) = (load(h, 0x500000), load(h, 0x500004));
        let q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
        let addr = konst(h, 0x500010, 4);
        h.tail_arg_stores = vec![0x401003];
        vec![
            assign(v[0], x, 0),
            assign(v[1], y, 1),
            Stmt::Store { addr, val: q, size: 4, class: AliasClass::Unknown, addr_insn: 0x401003 },
            Stmt::Call {
                target: CallTarget::Direct(0x402000),
                args: vec![],
                ret: None,
                addr: 0x401004,
            },
        ]
    });
    assert!(text.contains(" / "), "{text}");
}

/// `IntDiv(Piece(hi, lo), 3)` whose result dies: a zero upper word (`xor
/// edx, edx`) makes the quotient fit, so it may go; an upper word of its
/// own may overflow the quotient (`#DE`), so it stays.
#[test]
fn a_constant_divisor_is_safe_only_over_a_zero_upper_word() {
    for zero in [true, false] {
        let (text, diags) = c_of_block(&[4, 4, 8], false, |h, v, t, _| {
            let (x, y) = (load(h, 0x500000), load(h, 0x500004));
            let hi = if zero { konst(h, 0, 4) } else { t[1] };
            let dividend = op(h, OpCode::Piece, &[hi, t[0]], 8);
            let three = konst(h, 3, 8);
            let q = op(h, OpCode::IntDiv, &[dividend, three], 8);
            vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(v[2], q, 2)]
        });
        let kept = text.contains(" / ") || diags.iter().any(|d| d.contains(REFUSAL));
        assert_eq!(kept, !zero, "zero {zero}: {diags:?}\n{text}");
    }
}

/// C of [`block_high`]'s block for a `bits`-bit target.
fn c_of_block_bits(
    bits: u32,
    widths: &[u16],
    make: impl FnOnce(&mut HighFunc, &[VarId], &[ExprId], VarId) -> Vec<Stmt>,
) -> (String, Vec<String>) {
    let (high, st) = block_high(widths, false, make);
    let mut sig = Signature::bottom(&Abi::for_bits(bits));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let c = emit_c(&high, &st, &sig, 0x401000, bits, None);
    (c.text, c.diagnostics.iter().map(|d| d.message.clone()).collect())
}

/// The lifter's double-width division by a constant over an extended
/// dividend, read through its low part (`SubPiece(q, 0)`): x86 `xor edx,
/// edx; div` by 3, x64 `cqo; idiv` by 7. Printing narrows it to the
/// single-width C operation, which cannot trap; the low part becomes a
/// copy of it, still known narrow — dead, quotient and remainder go.
#[test]
fn a_dead_narrowed_division_by_a_constant_goes() {
    for (bits, code) in
        [(32, OpCode::IntDiv), (32, OpCode::IntRem), (64, OpCode::IntSDiv), (64, OpCode::IntSRem)]
    {
        let w: u16 = if bits == 32 { 4 } else { 8 };
        let (text, diags) = c_of_block_bits(bits, &[w, w], |h, v, t, slot| {
            let addr = konst(h, 0x500000, 4);
            let x = h.intern(ExprKind::Load { addr, size: w, class: AliasClass::Unknown });
            let (hi, divisor) = if bits == 32 {
                let three = konst(h, 3, 4);
                (konst(h, 0, 4), op(h, OpCode::IntZExt, &[three], 8))
            } else {
                let shift = konst(h, 63, 4);
                let seven = konst(h, 7, 8);
                (op(h, OpCode::IntSRight, &[t[0], shift], 8), op(h, OpCode::IntSExt, &[seven], 16))
            };
            let dividend = op(h, OpCode::Piece, &[hi, t[0]], w * 2);
            let q = op(h, code, &[dividend, divisor], w * 2);
            let zero = konst(h, 0, 1);
            let low = op(h, OpCode::SubPiece, &[q, zero], w);
            let one = konst(h, 1, 8);
            vec![assign(v[0], x, 0), assign(v[1], low, 1), assign(slot, one, 2)]
        });
        assert!(diags.is_empty(), "{bits} {code:?}: {diags:?}\n{text}");
        assert_eq!(
            divisions(&text),
            0,
            "{bits} {code:?}: a dead division that cannot trap\n{text}"
        );
    }
}

/// A division that may trap evaluated only by an assignment of the stack
/// pointer (which is not printed) still reaches the C, before it; one
/// under `&&` there cannot move, and printing refuses.
#[test]
fn a_division_in_a_stack_pointer_assignment_still_traps() {
    for guarded in [false, true] {
        let (text, diags) = c_of_block(&[4, 4], false, |h, v, t, slot| {
            let (x, y) = (load(h, 0x500000), load(h, 0x500004));
            let at = Abi::for_bits(32).sp.offset;
            let stack = h.intern_var(
                "esp".into(),
                TypeHint::Unknown { size: 4 },
                VarOrigin::LiveOut { slot: at },
            );
            let q = op(h, OpCode::IntDiv, &[t[0], t[1]], 4);
            let src = if guarded {
                let zero = konst(h, 0, 4);
                let nonzero = op(h, OpCode::IntNotEqual, &[q, zero], 1);
                let both = op(h, OpCode::BoolAnd, &[t[1], nonzero], 1);
                op(h, OpCode::IntZExt, &[both], 4)
            } else {
                q
            };
            vec![assign(v[0], x, 0), assign(v[1], y, 1), assign(stack, src, 2), assign(slot, x, 3)]
        });
        if guarded {
            assert!(diags.iter().any(|d| d.contains("stack-pointer")), "{diags:?}\n{text}");
        } else {
            assert!(diags.is_empty(), "{diags:?}\n{text}");
            assert_eq!(divisions(&text), 1, "the trap is lost:\n{text}");
        }
    }
}
