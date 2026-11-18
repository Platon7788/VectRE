//! A 16-byte value that is only moved (`movups`/`movaps`/`movdqu` copies,
//! inlined `memcpy`) prints as two 8-byte halves, on x86 and x64.
mod common;
use common::budget;
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Meter, analyze_frame, build_high, build_structure, emit_c, infer_signature, simplify,
    undefined_reads,
};

/// C and diagnostics of a function without calls.
fn c_of(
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

/// Printed cleanly: no diagnostic, no unknown helper, every read defined.
fn assert_clean(text: &str, diags: &[String]) {
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown"), "{text}");
    assert_eq!(undefined_reads(text), Ok(Vec::new()), "{text}");
}

/// 8-byte stores through a pointer.
fn qword_stores(text: &str) -> usize {
    text.matches("*(uint64_t *)").count()
}

/// `movups xmm0, [ecx]; mov dword [ecx], 0; movups [edx], xmm0` (x86
/// `luaX_next`: the store between keeps the load a variable): the copy is
/// two 8-byte loads and two 8-byte stores.
#[test]
fn a_vector_copy_through_a_register_is_two_halves_on_x86() {
    let (text, diags) = c_of(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.movups(xmm0, xmmword_ptr(ecx))?;
        a.mov(dword_ptr(ecx), 0)?;
        a.movups(xmmword_ptr(edx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_clean(&text, &diags);
    assert!(qword_stores(&text) >= 4, "{text}");
    assert!(text.contains("+ 8"), "{text}");
}

/// The same on x64 with `movdqu`.
#[test]
fn a_vector_copy_through_a_register_is_two_halves_on_x64() {
    let (text, diags) = c_of(64, |a| {
        a.movdqu(xmm0, xmmword_ptr(rcx))?;
        a.mov(dword_ptr(rcx), 0)?;
        a.movdqu(xmmword_ptr(rdx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_clean(&text, &diags);
    assert!(qword_stores(&text) >= 4, "{text}");
    assert!(text.contains("+ 8"), "{text}");
}

/// `movups xmm0, [ecx+16]; movups [ecx], xmm0`, then `xmm0` overwritten:
/// a store of a load with no variable. The first 8-byte store misses the
/// source's high half, so the halves copy directly.
#[test]
fn an_inline_vector_copy_with_disjoint_halves_copies_directly() {
    let (text, diags) = c_of(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.movups(xmm0, xmmword_ptr(ecx + 16))?;
        a.movups(xmmword_ptr(ecx), xmm0)?;
        a.xorps(xmm0, xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_clean(&text, &diags);
    assert!(!text.contains("move") && !text.contains("_hi"), "{text}");
    assert!(text.contains("+ 24"), "{text}");
}

/// `movups xmm0, [ecx]; movups [ecx+8], xmm0`, `xmm0` overwritten: the
/// first 8-byte store overwrites the source's high half, so both halves
/// load into temporaries first. With unrelated pointers (`[rcx]` to
/// `[rdx]`) nothing is proven either. Kept in a register (no overwrite),
/// the halves of the variable load first as well.
#[test]
fn a_vector_copy_that_may_overlap_loads_both_halves_first() {
    for (bits, kill) in [(32, true), (64, true), (32, false), (64, false)] {
        let (text, diags) = c_of(bits, |a| {
            if bits == 32 {
                a.mov(ecx, dword_ptr(esp + 4))?;
                a.movups(xmm0, xmmword_ptr(ecx))?;
                a.movups(xmmword_ptr(ecx + 8), xmm0)?;
            } else {
                a.movups(xmm0, xmmword_ptr(rcx))?;
                a.movups(xmmword_ptr(rdx), xmm0)?;
            }
            if kill {
                a.xorps(xmm0, xmm0)?;
            }
            a.xor(eax, eax)?;
            a.ret()
        });
        assert_clean(&text, &diags);
        assert_loads_first(&text);
        assert_eq!(text.contains("move"), kill, "{text}");
    }
}

/// Both 8-byte loads come before the first 8-byte store.
fn assert_loads_first(text: &str) {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let loads: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains(" = *(uint64_t *)") && !lines[i].starts_with('*'))
        .collect();
    let first_store = lines.iter().position(|l| l.starts_with("*(uint64_t *)"));
    assert!(loads.len() >= 2, "{text}");
    assert!(first_store.is_some_and(|s| loads.iter().all(|&l| l < s)), "{text}");
}

/// `createlabel`: in a loop, `xmm0` is a φ of a load before the loop and a
/// load in its body, stored each iteration — the φ and both loads split
/// together.
#[test]
fn a_vector_copy_group_joined_by_a_loop_phi_splits_together() {
    let (text, diags) = c_of(32, |a| {
        let mut top = a.create_label();
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.movups(xmm0, xmmword_ptr(edx))?;
        a.set_label(&mut top)?;
        a.movups(xmmword_ptr(ecx), xmm0)?;
        a.movups(xmm0, xmmword_ptr(ecx + 16))?;
        a.add(ecx, 16)?;
        a.dec(edx)?;
        a.jnz(top)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_clean(&text, &diags);
    assert!(text.contains("_hi"), "{text}");
}

/// The x64 `createlabel` shape: the loaded value is stored, and the loop
/// φ of `xmm0` it feeds is read by nobody. The loop header is the entry
/// block, but that φ does not reach High (nothing reads it): the load is
/// one Scratch variable, no φ goes to out of SSA's slot model, and the
/// value splits.
#[test]
fn a_vector_copy_feeding_a_dead_loop_phi_splits_on_x64() {
    let (text, diags) = c_of(64, |a| {
        let mut top = a.create_label();
        a.set_label(&mut top)?;
        a.movups(xmm0, xmmword_ptr(rcx + 16))?;
        a.mov(dword_ptr(rcx + 16), 0)?;
        a.movups(xmmword_ptr(rcx), xmm0)?;
        a.add(rcx, 16)?;
        a.dec(rdx)?;
        a.jnz(top)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_clean(&text, &diags);
}

/// A loaded value also added lane-wise (`paddd`): the group is not only
/// moved, and C still refuses the 16-byte value.
#[test]
fn a_vector_value_read_by_arithmetic_stays_whole() {
    let (text, diags) = c_of(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.movups(xmm0, xmmword_ptr(ecx))?;
        a.mov(dword_ptr(ecx), 0)?;
        a.movups(xmmword_ptr(edx), xmm0)?;
        a.paddd(xmm0, xmm0)?;
        a.movups(xmmword_ptr(ecx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.iter().any(|d| d.contains("width 16")), "{diags:?}\n{text}");
}

/// The upper lane stored on its own (`movhps [eax], xmm0`: a slice at
/// offset 8) reads the high half.
#[test]
fn a_high_lane_slice_of_a_moved_value_is_its_high_half() {
    let (text, diags) = c_of(64, |a| {
        a.movups(xmm0, xmmword_ptr(rcx))?;
        a.mov(dword_ptr(rcx), 0)?;
        a.movups(xmmword_ptr(rdx), xmm0)?;
        a.movhps(qword_ptr(r8), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_clean(&text, &diags);
    // `movhps [r8], xmm0` (the third parameter) stores the high half.
    let lane = text.lines().map(str::trim).find(|l| l.starts_with("*(uint64_t *)a2 = "));
    assert!(lane.is_some_and(|l| l.ends_with("_hi;")), "{text}");
}

/// A zeroed register stored to two frame slots and the frame passed on:
/// the 16-byte zero keeps its `memset`.
#[test]
fn a_zeroed_vector_stored_to_the_frame_keeps_its_memset() {
    let (text, _) = c_of(64, |a| {
        a.sub(rsp, 0x48)?;
        a.xorps(xmm0, xmm0)?;
        a.movups(xmmword_ptr(rsp + 0x20), xmm0)?;
        a.movups(xmmword_ptr(rsp + 0x30), xmm0)?;
        a.lea(rax, qword_ptr(rsp + 0x20))?;
        a.mov(qword_ptr(rcx), rax)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x48)?;
        a.ret()
    });
    assert_eq!(text.matches(", 0, 16)").count(), 2, "{text}");
    assert!(!text.contains("_hi"), "{text}");
}

/// `movups [rax], xmm0` where `rax = [rcx]`: the destination reads memory
/// the first 8-byte store may change (`[rcx]` pointing at itself), so it is
/// evaluated once, before both stores.
#[test]
fn a_destination_that_reads_memory_is_evaluated_once() {
    let (text, diags) = c_of(64, |a| {
        a.movups(xmm0, xmmword_ptr(rdx))?;
        a.mov(dword_ptr(rdx), 0)?;
        a.mov(rax, qword_ptr(rcx))?;
        a.movups(xmmword_ptr(rax), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_clean(&text, &diags);
    assert_eq!(text.matches("*(uint64_t *)a0").count(), 1, "{text}");
}

/// x64: a φ of a zeroed register and a load, stored to the frame and to
/// `[rdx]`: the frame store's value is a φ, not a copied zero `memset`
/// prints, so the group splits.
#[test]
fn a_phi_of_zero_and_a_load_stored_to_the_frame_splits() {
    let (text, diags) = c_of(64, |a| {
        let mut skip = a.create_label();
        a.sub(rsp, 0x38)?;
        a.xorps(xmm0, xmm0)?;
        a.test(r8, r8)?;
        a.je(skip)?;
        a.movups(xmm0, xmmword_ptr(rcx))?;
        a.set_label(&mut skip)?;
        a.movups(xmmword_ptr(rsp + 0x20), xmm0)?;
        a.movups(xmmword_ptr(rdx), xmm0)?;
        a.lea(rax, qword_ptr(rsp + 0x20))?;
        a.mov(qword_ptr(r9), rax)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x38)?;
        a.ret()
    });
    assert_clean(&text, &diags);
    assert!(text.contains("_hi") && !text.contains("memset("), "{text}");
}

/// A zero defined in one block and stored to the frame in another:
/// `zero16` proves nothing across blocks, so the zero splits.
#[test]
fn a_zero_stored_to_the_frame_in_another_block_splits() {
    let (text, diags) = c_of(64, |a| {
        let mut join = a.create_label();
        a.sub(rsp, 0x48)?;
        a.xorps(xmm0, xmm0)?;
        a.test(rcx, rcx)?;
        a.je(join)?;
        a.mov(dword_ptr(rdx), 0)?;
        a.set_label(&mut join)?;
        a.movups(xmmword_ptr(rsp + 0x20), xmm0)?;
        a.mov(rax, qword_ptr(rsp + 0x28))?;
        a.add(rsp, 0x48)?;
        a.ret()
    });
    assert!(!diags.iter().any(|d| d.contains("width 16")), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && !text.contains("memset("), "{text}");
}

mod hand_built {
    //! Non-SSA High (recovered rewrite, hand-built): a variable assigned
    //! twice.
    use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
    use vect_decomp::{Abi, Decompiled, HighFunc, Region, Signature, Structured, emit_c};
    use vect_ir::{CfgBuilder, OpCode};

    fn print(mut high: HighFunc, stmts: Vec<Stmt>) -> Decompiled {
        let mut cfg = CfgBuilder::new(0x1000);
        let id = cfg.add_block(0x1000, 0x100F);
        high.blocks.push(HighBlock {
            id,
            start: 0x1000,
            end: 0x100F,
            preds: Vec::new(),
            succs: Vec::new(),
            stmts,
        });
        high.entry = Some(id);
        let mut tree = Structured::empty();
        let leaf = tree.intern(Region::Leaf(id));
        tree.root = Some(tree.intern(Region::Seq(vec![leaf])));
        emit_c(&high, &tree, &Signature::bottom(&Abi::for_bits(64)), 0x1000, 64, None)
    }

    fn konst(high: &mut HighFunc, value: u64, size: u16) -> ExprId {
        high.intern(ExprKind::Const { value, size })
    }

    fn load16(high: &mut HighFunc, at: u64) -> ExprId {
        let addr = konst(high, at, 8);
        high.intern(ExprKind::Load { addr, size: 16, class: AliasClass::Global { addr: at } })
    }

    fn slice(high: &mut HighFunc, e: ExprId, off: u64, size: u16) -> ExprId {
        let k = konst(high, off, 4);
        high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [e, k].into_iter().collect(),
            size,
        })
    }

    /// `x = [0x100]:16; x = Piece(lo(x), 5); [0x200] = x`: the new high half
    /// is the old low half, read before the low half is written.
    #[test]
    fn a_high_half_reading_the_redefined_variable_reads_its_old_value() {
        let mut high = HighFunc::empty();
        let x = high.intern_var("x".into(), TypeHint::Unknown { size: 16 }, VarOrigin::Scratch);
        let ex = high.intern(ExprKind::Var(x));
        let load = load16(&mut high, 0x100);
        let low = slice(&mut high, ex, 0, 8);
        let five = konst(&mut high, 5, 8);
        let piece = high.intern(ExprKind::Op {
            code: OpCode::Piece,
            args: [low, five].into_iter().collect(),
            size: 16,
        });
        let dst = konst(&mut high, 0x200, 8);
        let stmts = vec![
            Stmt::Assign { dst: x, src: load, addr: 0x1000 },
            Stmt::Assign { dst: x, src: piece, addr: 0x1004 },
            Stmt::Store {
                addr: dst,
                val: ex,
                size: 16,
                class: AliasClass::Global { addr: 0x200 },
                addr_insn: 0x1008,
            },
        ];
        let c = print(high, stmts);
        let lines: Vec<&str> = c.text.lines().map(str::trim).collect();
        let saved = lines.iter().position(|l| l.ends_with("_hi = x;"));
        let low = lines.iter().position(|l| *l == "x = 5;");
        assert!(saved.zip(low).is_some_and(|(s, l)| s < l), "{}", c.text);
    }

    /// `[[p]] = [[p]+16]:16` with one shared `[p]` node: the pointer is read
    /// once, before the stores, and a base that reads memory proves no
    /// disjointness — both halves load first.
    #[test]
    fn an_inline_copy_through_a_loaded_pointer_reads_it_once() {
        let mut high = HighFunc::empty();
        let p = high.intern_var("p".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
        let ep = high.intern(ExprKind::Var(p));
        let base = high.intern(ExprKind::Load { addr: ep, size: 8, class: AliasClass::Unknown });
        let k = konst(&mut high, 16, 8);
        let src = high.intern(ExprKind::Op {
            code: OpCode::IntAdd,
            args: [base, k].into_iter().collect(),
            size: 8,
        });
        let val = high.intern(ExprKind::Load { addr: src, size: 16, class: AliasClass::Unknown });
        let zero = konst(&mut high, 0, 8);
        let stmts = vec![
            Stmt::Assign { dst: p, src: zero, addr: 0x1000 },
            Stmt::Store {
                addr: base,
                val,
                size: 16,
                class: AliasClass::Unknown,
                addr_insn: 0x1004,
            },
        ];
        let c = print(high, stmts);
        // Both addresses read `[p]` before the first store, as the machine.
        let lines: Vec<&str> = c.text.lines().map(str::trim).collect();
        let reads: Vec<usize> =
            (0..lines.len()).filter(|&i| lines[i].contains("*(uint64_t *)p")).collect();
        let first_store = lines.iter().position(|l| l.starts_with("*(uint64_t *)"));
        assert!(!reads.is_empty(), "{}", c.text);
        assert!(first_store.is_some_and(|s| reads.iter().all(|&r| r < s)), "{}", c.text);
        assert!(c.text.contains("move"), "{}", c.text);
        assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    }

    /// An impure assignment nobody reads (`d = [x[4..12]]`) straddles the
    /// halves: kept whole, not remapped into an unresolved slice.
    #[test]
    fn a_dead_impure_read_straddling_the_halves_keeps_the_value_whole() {
        let mut high = HighFunc::empty();
        let x = high.intern_var("x".into(), TypeHint::Unknown { size: 16 }, VarOrigin::Scratch);
        let d = high.intern_var("d".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
        let ex = high.intern(ExprKind::Var(x));
        let load = load16(&mut high, 0x100);
        let mid = slice(&mut high, ex, 4, 8);
        let read = high.intern(ExprKind::Load { addr: mid, size: 8, class: AliasClass::Unknown });
        let dst = konst(&mut high, 0x200, 8);
        let stmts = vec![
            Stmt::Assign { dst: x, src: load, addr: 0x1000 },
            Stmt::Assign { dst: d, src: read, addr: 0x1004 },
            Stmt::Store {
                addr: dst,
                val: ex,
                size: 16,
                class: AliasClass::Global { addr: 0x200 },
                addr_insn: 0x1008,
            },
        ];
        let c = print(high, stmts);
        assert!(!c.text.contains("x_hi"), "{}", c.text);
    }

    /// A φ of two loads whose incoming edges run through empty blocks that
    /// are not printed: out of SSA lifts both copies into the branching
    /// block, one point with two values, and lowers the φ by the slot
    /// model. Its group is kept whole (the projection runs again), so the
    /// 16-byte store stays an explicit refusal rather than halves the slot
    /// model would merge inconsistently.
    #[test]
    fn a_group_whose_phi_out_of_ssa_lowers_by_the_slot_model_stays_whole() {
        let mut high = HighFunc::empty();
        let xmm0 = VarOrigin::LiveOut { slot: 256 };
        let wide = TypeHint::Unknown { size: 16 };
        let x1 = high.intern_var("x1".into(), wide, xmm0);
        let x2 = high.intern_var("x2".into(), wide, xmm0);
        let p = high.intern_var("p".into(), wide, xmm0);
        high.phi[p.index()] = true;
        let ep = high.intern(ExprKind::Var(p));
        let l1 = load16(&mut high, 0x100);
        let l2 = load16(&mut high, 0x200);
        let flag = konst(&mut high, 0x300, 8);
        let cond = high.intern(ExprKind::Load {
            addr: flag,
            size: 1,
            class: AliasClass::Global { addr: 0x300 },
        });
        let dst = konst(&mut high, 0x400, 8);
        let mut cfg = CfgBuilder::new(0x1000);
        let ids: Vec<_> =
            (0..4u64).map(|i| cfg.add_block(0x1000 + i * 16, 0x100F + i * 16)).collect();
        let branch =
            |taken, fall, addr| Stmt::Branch { cond: None, taken, fall, leave: None, addr };
        let bodies = vec![
            vec![
                Stmt::Assign { dst: x1, src: l1, addr: 0x1000 },
                Stmt::Assign { dst: x2, src: l2, addr: 0x1004 },
                Stmt::Branch {
                    cond: Some(cond),
                    taken: ids[1],
                    fall: Some(ids[2]),
                    leave: None,
                    addr: 0x1008,
                },
            ],
            vec![branch(ids[3], None, 0x1010)],
            vec![branch(ids[3], None, 0x1020)],
            vec![
                Stmt::Store {
                    addr: dst,
                    val: ep,
                    size: 16,
                    class: AliasClass::Global { addr: 0x400 },
                    addr_insn: 0x1030,
                },
                Stmt::Return { val: None, addr: 0x1034 },
            ],
        ];
        let edges: [(Vec<usize>, Vec<usize>); 4] =
            [(vec![], vec![1, 2]), (vec![0], vec![3]), (vec![0], vec![3]), (vec![1, 2], vec![])];
        for (i, stmts) in bodies.into_iter().enumerate() {
            high.blocks.push(HighBlock {
                id: ids[i],
                start: 0x1000 + i as u64 * 16,
                end: 0x100F + i as u64 * 16,
                preds: edges[i].0.iter().map(|&j| ids[j]).collect(),
                succs: edges[i].1.iter().map(|&j| ids[j]).collect(),
                stmts,
            });
        }
        high.entry = Some(ids[0]);
        high.phi_blocks.push((p, ids[3]));
        high.phi_args.extend([(p, ids[1], x1), (p, ids[2], x2)]);
        let mut tree = Structured::empty();
        let first = tree.intern(Region::Leaf(ids[0]));
        let last = tree.intern(Region::Leaf(ids[3]));
        tree.root = Some(tree.intern(Region::Seq(vec![first, last])));
        let c = emit_c(&high, &tree, &Signature::bottom(&Abi::for_bits(64)), 0x1000, 64, None);
        assert!(!c.text.contains("_hi"), "{}", c.text);
        let messages: Vec<&str> = c.diagnostics.iter().map(|d| d.message.as_str()).collect();
        assert!(messages.iter().any(|m| m.contains("width 16")), "{messages:?}\n{}", c.text);
    }

    /// Win64 `xorps xmm6, xmm6; call f; movups [rsp+20h], xmm6` with the
    /// zero in a register variable: `zero16` forgets register facts at a
    /// call and prints no `memset` there, so the zero splits into halves
    /// instead of staying a 16-byte refusal. (From machine code the
    /// constant reaches the store itself, and `memset` proves it.)
    #[test]
    fn a_register_zero_kept_across_a_call_and_stored_to_the_frame_splits() {
        let mut high = HighFunc::empty();
        let wide = TypeHint::Unknown { size: 16 };
        let x = high.intern_var("x".into(), wide, VarOrigin::LiveOut { slot: 256 + 6 * 16 });
        let ex = high.intern(ExprKind::Var(x));
        let zero = konst(&mut high, 0, 16);
        let addr = konst(&mut high, 0, 8);
        let stmts = vec![
            Stmt::Assign { dst: x, src: zero, addr: 0x1000 },
            Stmt::Call {
                target: vect_decomp::high::CallTarget::Direct(0x2000),
                args: vec![],
                ret: None,
                addr: 0x1004,
            },
            Stmt::Store {
                addr,
                val: ex,
                size: 16,
                class: AliasClass::Frame { offset: -32 },
                addr_insn: 0x1008,
            },
        ];
        let c = print(high, stmts);
        let messages: Vec<&str> = c.diagnostics.iter().map(|d| d.message.as_str()).collect();
        assert!(!messages.iter().any(|m| m.contains("width 16")), "{messages:?}\n{}", c.text);
        assert!(c.text.contains("x_hi") && !c.text.contains("memset("), "{}", c.text);
    }

    /// A 16-byte variable of a slot outside the xmm layout: its `slot + 8`
    /// would be another register, so it is not split.
    #[test]
    fn a_wide_variable_outside_the_xmm_registers_is_not_split() {
        let mut high = HighFunc::empty();
        let wide = TypeHint::Unknown { size: 16 };
        let x = high.intern_var("x".into(), wide, VarOrigin::LiveOut { slot: 0 });
        let ex = high.intern(ExprKind::Var(x));
        let load = load16(&mut high, 0x100);
        let dst = konst(&mut high, 0x200, 8);
        let stmts = vec![
            Stmt::Assign { dst: x, src: load, addr: 0x1000 },
            Stmt::Store {
                addr: dst,
                val: ex,
                size: 16,
                class: AliasClass::Global { addr: 0x200 },
                addr_insn: 0x1004,
            },
        ];
        let c = print(high, stmts);
        assert!(!c.text.contains("x_hi"), "{}", c.text);
    }
}
