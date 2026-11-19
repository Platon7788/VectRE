//! A Win64 register parameter's home slot keeps the parameter's declared
//! struct type only while every write of it stores a pointer to that same
//! struct: the parameter itself or a link field read through it
//! (`p = p->next`). Anything else — another value, a link of another base or
//! another struct, a partial write, the slot's address leaving, a computed
//! stack store — forgets the hint, and the reload prints as plain bytes.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, Param, ParamLoc, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c, types_for_func,
};
use vect_types::{Field, Prototype, Type, TypeId, TypeStore};

/// `struct node { struct node *next; int v; }`, or with `next` pointing to
/// `struct other`, or with an `int tag` sharing `next`'s bytes (a flattened
/// anonymous union), or `Wide`: `{ struct node *next; int v; struct node
/// *prev; }`.
#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Node,
    OtherLink,
    UnionOverLink,
    Wide,
}

fn store(shape: Shape) -> (TypeStore, TypeId, TypeId) {
    let mut s = TypeStore::new();
    let int = s.intern(Type::Int { signed: true, size: 4 });
    // Arena ids are assigned in order: the node struct is the next one.
    let node_id = TypeId(s.len() as u32 + if shape == Shape::OtherLink { 2 } else { 1 });
    let next_ty = if shape == Shape::OtherLink {
        let other = s.intern(Type::Struct {
            name: "other".into(),
            size: 8,
            fields: vec![Field { name: "w".into(), offset: 0, ty: int }],
        });
        s.intern(Type::Ptr { pointee: other, size: 8 })
    } else {
        s.intern(Type::Ptr { pointee: node_id, size: 8 })
    };
    let mut fields = vec![
        Field { name: "next".into(), offset: 0, ty: next_ty },
        Field { name: "v".into(), offset: 8, ty: int },
    ];
    if shape == Shape::UnionOverLink {
        fields.insert(1, Field { name: "tag".into(), offset: 0, ty: int });
    }
    let size = if shape == Shape::Wide {
        fields.push(Field { name: "prev".into(), offset: 16, ty: next_ty });
        24
    } else {
        16
    };
    let node = s.intern(Type::Struct { name: "node".into(), size, fields });
    assert_eq!(node, node_id, "node id prediction");
    let node_ptr = s.intern(Type::Ptr { pointee: node, size: 8 });
    (s, node_ptr, int)
}

fn printed(
    shape: Shape,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Decompiled {
    let ssa = build(64, f);
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Reg(abi.int_args[0]),
        kind: ValueKind::Int,
        size: 8,
        confidence: Confidence::Confirmed,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig.confidence = Confidence::Confirmed;
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    let st = build_structure(&high, Some(&ssa), None, budget());
    let (s, node_ptr, int) = store(shape);
    let proto = Prototype { params: vec![node_ptr], ret: Some(int), ..Prototype::default() };
    let types = types_for_func(&high, &s, Some(&proto));
    emit_c(&high, &st.value, &sig, ssa.entry_addr, 64, Some(&types))
}

/// The `/Od` list walk `while (p) { s += p->v; p = p->next; }` with `p` in
/// its home slot `[rsp+32]` (entry + 8); `write` is the statement that
/// rewrites the slot at the end of the body (`p = p->next` in the real one).
fn list_walk(
    shape: Shape,
    write: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Decompiled {
    printed(shape, |a| {
        let mut top = a.create_label();
        let mut end = a.create_label();
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.sub(rsp, 24)?;
        a.mov(dword_ptr(rsp), 0)?;
        a.set_label(&mut top)?;
        a.cmp(qword_ptr(rsp + 32), 0)?;
        a.je(end)?;
        a.mov(rax, qword_ptr(rsp + 32))?;
        a.mov(ecx, dword_ptr(rax + 8))?;
        a.mov(eax, dword_ptr(rsp))?;
        a.add(eax, ecx)?;
        a.mov(dword_ptr(rsp), eax)?;
        write(a)?;
        a.jmp(top)?;
        a.set_label(&mut end)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.add(rsp, 24)?;
        a.ret()
    })
}

const TYPED: &str = "((struct node *)(s8))->v";

fn next_link(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(rax, qword_ptr(rsp + 32))?;
    a.mov(rax, qword_ptr(rax))?;
    a.mov(qword_ptr(rsp + 32), rax)
}

#[test]
fn a_home_slot_rewritten_with_its_own_link_keeps_the_struct() {
    let c = list_walk(Shape::Node, next_link);
    assert!(c.text.contains(TYPED), "{}", c.text);
}

fn forgets(shape: Shape, write: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) {
    let c = list_walk(shape, write);
    // Neither by name nor through a frame array (`((struct node
    // *)(__vect_frame_load8(...)))->v` when the slot's address escapes).
    assert!(!c.text.contains("((struct node *)("), "{}", c.text);
}

#[test]
fn a_constant_stored_forgets_the_struct() {
    forgets(Shape::Node, |a| a.mov(qword_ptr(rsp + 32), 0));
}

#[test]
fn a_non_link_field_stored_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        a.mov(rax, qword_ptr(rsp + 32))?;
        a.mov(rax, qword_ptr(rax + 8))?;
        a.mov(qword_ptr(rsp + 32), rax)
    });
}

#[test]
fn another_register_stored_forgets_the_struct() {
    forgets(Shape::Node, |a| a.mov(qword_ptr(rsp + 32), rdx));
}

#[test]
fn a_link_read_through_another_base_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        a.mov(rax, qword_ptr(rdx))?;
        a.mov(qword_ptr(rsp + 32), rax)
    });
}

#[test]
fn a_link_to_another_struct_forgets_the_struct() {
    forgets(Shape::OtherLink, next_link);
}

#[test]
fn a_link_sharing_its_bytes_with_a_union_member_forgets_the_struct() {
    forgets(Shape::UnionOverLink, next_link);
}

#[test]
fn a_four_byte_store_at_the_home_slot_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        next_link(a)?;
        a.mov(dword_ptr(rsp + 32), eax)
    });
}

#[test]
fn a_four_byte_store_in_the_upper_half_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        next_link(a)?;
        a.mov(dword_ptr(rsp + 36), 0)
    });
}

#[test]
fn the_home_address_passed_to_a_call_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        next_link(a)?;
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.call(0x1_4000_3000)
    });
}

#[test]
fn an_indexed_stack_store_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        next_link(a)?;
        a.mov(qword_ptr(rsp + rdx * 8 + 8), rax)
    });
}

#[test]
fn a_frame_address_stored_to_memory_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        next_link(a)?;
        a.lea(rax, qword_ptr(rsp + 32))?;
        a.mov(qword_ptr(rdx), rax)
    });
}

/// The parameter register itself walks the list (`p = p->next` in `rcx`)
/// after its spill: the spilled value is the entry one, but the parameter no
/// longer is, and the home reload after the loop is no proof of either.
#[test]
fn a_reassigned_parameter_forgets_the_struct() {
    let c = printed(Shape::Node, |a| {
        let mut top = a.create_label();
        let mut end = a.create_label();
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.sub(rsp, 24)?;
        a.set_label(&mut top)?;
        a.test(rcx, rcx)?;
        a.je(end)?;
        a.mov(rcx, qword_ptr(rcx))?;
        a.mov(qword_ptr(rsp + 32), rcx)?;
        a.jmp(top)?;
        a.set_label(&mut end)?;
        a.mov(rax, qword_ptr(rsp + 32))?;
        a.mov(eax, dword_ptr(rax + 8))?;
        a.add(rsp, 24)?;
        a.ret()
    });
    assert!(!c.text.contains("((struct node *)("), "{}", c.text);
}

/// Positive control: a link field at a nonzero offset (`p = p->prev`, `+16`)
/// that no other member overlaps keeps the struct.
#[test]
fn a_link_at_an_offset_no_member_overlaps_keeps_the_struct() {
    let c = list_walk(Shape::Wide, |a| {
        a.mov(rax, qword_ptr(rsp + 32))?;
        a.mov(rax, qword_ptr(rax + 16))?;
        a.mov(qword_ptr(rsp + 32), rax)
    });
    assert!(c.text.contains(TYPED), "{}", c.text);
}

/// Positive control: the first link (`next`) of a struct with two links.
#[test]
fn the_first_of_two_links_keeps_the_struct() {
    let c = list_walk(Shape::Wide, next_link);
    assert!(c.text.contains(TYPED), "{}", c.text);
}

/// Positive control: a local's address goes to a call. Its object ends at
/// the return address, below the home area, so the home slot keeps the
/// struct.
#[test]
fn a_local_address_passed_to_a_call_keeps_the_struct() {
    let c = list_walk(Shape::Node, |a| {
        a.lea(rcx, qword_ptr(rsp + 8))?;
        a.call(0x1_4000_3000)?;
        next_link(a)
    });
    assert!(c.text.contains(TYPED), "{}", c.text);
}

/// The home slot's address selected by `cmov` (`g(c ? &p : q)`) and passed
/// to a call: the callee may write the slot through it, whatever carried it.
#[test]
fn the_home_address_selected_by_cmov_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.test(rdx, rdx)?;
        a.cmove(rcx, rdx)?;
        a.call(0x1_4000_3000)?;
        next_link(a)
    });
}

/// A store through the home slot's address moved by a register (`lea rcx,
/// [rsp+32]; add rcx, rdx; mov [rcx], 0`): its slot is not known, so it may
/// overwrite the home slot with anything. The link itself is stored once,
/// read straight from the list (a link the store's own check accepts). The
/// address is kept in a variable, so it is an escape with no proven offset.
#[test]
fn a_store_through_a_computed_home_address_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.add(rcx, rdx)?;
        a.mov(qword_ptr(rcx), 0)?;
        next_link(a)
    });
}

/// The same store with the address computed in the instruction (`mov
/// [rsp+rdx+32], 0`): no variable holds it and nothing escapes, so only the
/// check of stores to a computed frame address sees it.
#[test]
fn an_inline_computed_home_store_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        a.mov(qword_ptr(rsp + rdx + 32), 0)?;
        next_link(a)
    });
}

/// A store through a `cmov` select of the home slot's address and another
/// pointer (`*(c ? &p : q) = 0`): it may write the home slot. High keeps the
/// selected address in a variable, so the select is an escape of `&p`
/// whose object holds the slot; an inline one is a store to a computed
/// frame address.
#[test]
fn a_store_through_a_selected_home_address_forgets_the_struct() {
    forgets(Shape::Node, |a| {
        a.lea(rcx, qword_ptr(rsp + 32))?;
        a.test(r8, r8)?;
        a.cmove(rcx, rdx)?;
        a.mov(qword_ptr(rcx), 0)?;
        next_link(a)
    });
}

/// x86 `int f(struct node *p)` (PDB) with `p` on the stack at `[esp+4]`:
/// `p->v` read, then `g(arg)` and `p->v` read again from the reloaded slot.
/// `arg` is `p` itself (`escape` false) or the slot's address `&p` — then
/// `g` may rewrite the slot: the parameter keeps no struct type.
fn x86_stack_struct(escape: bool) -> Decompiled {
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(ecx, dword_ptr(eax + 4))?;
        if escape {
            a.lea(edx, dword_ptr(esp + 4))?;
            a.push(edx)?;
        } else {
            a.push(eax)?;
        }
        a.call(0x40_2000)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(eax + 4))?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig.confidence = Confidence::Confirmed;
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    let st = build_structure(&high, Some(&ssa), None, budget());
    let mut s = TypeStore::new();
    let int = s.intern(Type::Int { signed: true, size: 4 });
    let node_id = TypeId(s.len() as u32 + 1);
    let next = s.intern(Type::Ptr { pointee: node_id, size: 4 });
    let node = s.intern(Type::Struct {
        name: "node".into(),
        size: 8,
        fields: vec![
            Field { name: "next".into(), offset: 0, ty: next },
            Field { name: "v".into(), offset: 4, ty: int },
        ],
    });
    assert_eq!(node, node_id, "node id prediction");
    let node_ptr = s.intern(Type::Ptr { pointee: node, size: 4 });
    let proto = Prototype { params: vec![node_ptr], ret: Some(int), ..Prototype::default() };
    let types = types_for_func(&high, &s, Some(&proto));
    emit_c(&high, &st.value, &sig, ssa.entry_addr, 32, Some(&types))
}

#[test]
fn x86_a_stack_parameter_slot_reached_by_an_escape_keeps_no_struct_type() {
    let c = x86_stack_struct(false);
    assert!(c.text.contains("struct node * a0"), "{}", c.text);
    let c = x86_stack_struct(true);
    assert!(!c.text.contains("struct node * a0"), "{}", c.text);
    assert!(!c.text.contains("->v"), "{}", c.text);
}
