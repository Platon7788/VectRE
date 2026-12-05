//! A PDB prototype argument binds the decompiler parameter at the place the
//! PDB's calling convention puts it — register or stack offset — not the
//! one at the same position: a hidden return buffer, a `double` on the x86
//! stack, `this` in `ecx` or fastcall registers all move the places. Where
//! the place is not certain, the prototype binds nothing.
use vect_decomp::abi::{RCX, RDX, xmm};
use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, Convention, Decompiled, HighFunc, Param, ParamLoc, Region, Return, Signature,
    Structured, ValueKind, emit_c, infer, types_for_func,
};
use vect_ir::{CfgBuilder, OpCode, Varnode};
use vect_types::{CallConv, Field, Prototype, ThisArg, Type, TypeId, TypeStore};

const ENTRY: u64 = 0x40_1000;

/// Types: `point { int x; int y; }`, `obj { int a, b, c; }`, `big` of 16
/// bytes and `pair` of 8, with pointers of width `ptr` to the first two.
struct Types {
    store: TypeStore,
    point_ptr: TypeId,
    obj_ptr: TypeId,
    double: TypeId,
    int: TypeId,
    big: TypeId,
    pair: TypeId,
    void: TypeId,
}

fn types(ptr: u16) -> Types {
    types_in(TypeStore::new(), ptr)
}

/// [`types`] added to `s` (the types inferred from a body, `T_N`).
fn types_in(mut s: TypeStore, ptr: u16) -> Types {
    let int = s.intern(Type::Int { signed: true, size: 4 });
    let field = |name: &str, offset| Field { name: name.into(), offset, ty: int };
    let point = s.intern(Type::Struct {
        name: "point".into(),
        size: 8,
        fields: vec![field("x", 0), field("y", 4)],
    });
    let obj = s.intern(Type::Struct {
        name: "obj".into(),
        size: 12,
        fields: vec![field("a", 0), field("b", 4), field("c", 8)],
    });
    let big = s.intern(Type::Struct {
        name: "big".into(),
        size: 16,
        fields: vec![field("p", 0), field("q", 8)],
    });
    let pair = s.intern(Type::Struct {
        name: "pair".into(),
        size: 8,
        fields: vec![field("first", 0), field("second", 4)],
    });
    let double = s.intern(Type::Float { size: 8 });
    let point_ptr = s.intern(Type::Ptr { pointee: point, size: ptr });
    let obj_ptr = s.intern(Type::Ptr { pointee: obj, size: ptr });
    let void = s.intern(Type::Void);
    Types { store: s, point_ptr, obj_ptr, double, int, big, pair, void }
}

/// A `void` function with nothing else declared.
fn void_fn(t: &Types) -> Prototype {
    Prototype { ret: Some(t.void), ..Prototype::default() }
}

fn int(loc: ParamLoc, size: u16) -> (ParamLoc, ValueKind, u16) {
    (loc, ValueKind::Int, size)
}

fn reg(v: Varnode) -> ParamLoc {
    ParamLoc::Reg(v)
}

fn stack(offset: i64) -> ParamLoc {
    ParamLoc::Stack { offset }
}

fn signature(
    bits: u32,
    convention: Convention,
    params: &[(ParamLoc, ValueKind, u16)],
) -> Signature {
    let mut sig = Signature::bottom(&Abi::for_bits(bits));
    sig.convention = convention;
    if matches!(convention, Convention::Fastcall | Convention::Thiscall) {
        let stack = params.iter().filter(|p| matches!(p.0, ParamLoc::Stack { .. }));
        sig.purge = stack.map(|p| u32::from(p.2)).sum();
    }
    for (index, &(loc, kind, size)) in params.iter().enumerate() {
        sig.params.push(Param { index, loc, kind, size, confidence: Confidence::Confirmed });
    }
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig.confidence = Confidence::Confirmed;
    sig
}

/// High with one variable per parameter and `return` of the sum of the
/// 4-byte reads `*(param + offset)`; `reassign` first does `param += 8`.
fn high(
    bits: u32,
    params: &[(ParamLoc, ValueKind, u16)],
    reads: &[(usize, u64)],
    reassign: Option<usize>,
) -> (HighFunc, Structured) {
    let ptr = (bits / 8) as u16;
    let mut h = HighFunc::empty();
    let vars: Vec<_> = params
        .iter()
        .enumerate()
        .map(|(index, &(_, kind, size))| {
            let hint = match kind {
                ValueKind::Int => TypeHint::Pointer { size },
                ValueKind::Float => TypeHint::Unknown { size },
            };
            h.intern_var(format!("p{index}"), hint, VarOrigin::Param { index })
        })
        .collect();
    let mut sum: Option<ExprId> = None;
    for &(index, offset) in reads {
        let base = h.intern(ExprKind::Var(vars[index]));
        let off = h.intern(ExprKind::Const { value: offset, size: ptr });
        let addr =
            h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [base, off].into(), size: ptr });
        let load = h.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
        sum = Some(match sum {
            None => load,
            Some(prev) => {
                h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [prev, load].into(), size: 4 })
            }
        });
    }
    let mut st = Structured::empty();
    let ret = st.intern(Region::Return { val: sum });
    let Some(index) = reassign else {
        st.root = Some(ret);
        return (h, st);
    };
    let mut cfg = CfgBuilder::new(ENTRY);
    let block = cfg.add_block(ENTRY, ENTRY + 4);
    let base = h.intern(ExprKind::Var(vars[index]));
    let eight = h.intern(ExprKind::Const { value: 8, size: ptr });
    let step =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [base, eight].into(), size: ptr });
    h.entry = Some(block);
    h.blocks.push(HighBlock {
        id: block,
        start: ENTRY,
        end: ENTRY + 4,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Assign { dst: vars[index], src: step, addr: ENTRY },
            Stmt::Return { val: sum, addr: ENTRY + 3 },
        ],
    });
    let leaf = st.intern(Region::Leaf(block));
    st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
    (h, st)
}

fn decompile(
    bits: u32,
    convention: Convention,
    params: &[(ParamLoc, ValueKind, u16)],
    reads: &[(usize, u64)],
    store: &TypeStore,
    proto: &Prototype,
) -> Decompiled {
    let (h, st) = high(bits, params, reads, None);
    let sliced = types_for_func(&h, store, Some(proto));
    emit_c(&h, &st, &signature(bits, convention, params), ENTRY, bits, Some(&sliced))
}

/// [`decompile`] with the body's inferred `T_N` in the arena, as the
/// database merges them; the prototype is built over that arena.
fn decompile_inferred(
    bits: u32,
    convention: Convention,
    params: &[(ParamLoc, ValueKind, u16)],
    reads: &[(usize, u64)],
    proto: impl Fn(&Types) -> Prototype,
) -> Decompiled {
    let (h, st) = high(bits, params, reads, None);
    let t = types_in(infer(&h), (bits / 8) as u16);
    let sliced = types_for_func(&h, &t.store, Some(&proto(&t)));
    emit_c(&h, &st, &signature(bits, convention, params), ENTRY, bits, Some(&sliced))
}

fn has(c: &Decompiled, text: &str) -> bool {
    c.text.contains(text)
}

/// x64 `struct big f(struct point *p)`: the buffer pointer is `rcx`, so
/// `p` is `rdx` — `a1`, not `a0`.
#[test]
fn a_hidden_return_buffer_moves_the_first_argument_to_the_second_register() {
    let t = types(8);
    let proto = Prototype { params: vec![t.point_ptr], ret: Some(t.big), ..Prototype::default() };
    let params = [int(reg(RCX), 8), int(reg(RDX), 8)];
    let c = decompile(64, Convention::Win64, &params, &[(0, 4), (1, 4)], &t.store, &proto);
    assert!(has(&c, "struct point * a1"), "{}", c.text);
    assert!(has(&c, "a1->y"), "{}", c.text);
    assert!(!has(&c, "struct point * a0"), "{}", c.text);
    // An 8-byte C aggregate comes back in `rax`: no buffer, `p` is `rcx`.
    let small = Prototype { ret: Some(t.pair), ret_pod: true, ..proto.clone() };
    let c = decompile(64, Convention::Win64, &params, &[(0, 4), (1, 4)], &t.store, &small);
    assert!(has(&c, "struct point * a0"), "{}", c.text);
    assert!(!has(&c, "struct point * a1"), "{}", c.text);
    // `cxxreturnudt`: through the buffer whatever the size.
    let cxx = Prototype { cxx_return_udt: true, ..small };
    let c = decompile(64, Convention::Win64, &params, &[(0, 4), (1, 4)], &t.store, &cxx);
    assert!(has(&c, "struct point * a1"), "{}", c.text);
    assert!(!has(&c, "struct point * a0"), "{}", c.text);
}

/// x64 member `struct big obj::f(struct point *)`: `this` in `rcx`, the
/// buffer in `rdx`, the argument in `r8`. A member's 8-byte aggregate
/// return is not certain: nothing is bound.
#[test]
fn a_member_function_puts_the_return_buffer_after_this() {
    let t = types(8);
    let proto = Prototype {
        params: vec![t.obj_ptr, t.point_ptr],
        ret: Some(t.big),
        this: ThisArg::Plain,
        ..Prototype::default()
    };
    let r8 = Abi::for_bits(64).int_args[2];
    let params = [int(reg(RCX), 8), int(reg(RDX), 8), int(reg(r8), 8)];
    let reads = [(0, 4), (1, 4), (2, 4)];
    let c = decompile(64, Convention::Win64, &params, &reads, &t.store, &proto);
    assert!(has(&c, "struct obj * a0"), "{}", c.text);
    assert!(has(&c, "struct point * a2"), "{}", c.text);
    assert!(!has(&c, "struct point * a1"), "{}", c.text);
    let unsure = Prototype { ret: Some(t.pair), ..proto };
    let c = decompile(64, Convention::Win64, &params, &reads, &t.store, &unsure);
    assert!(!has(&c, "struct obj"), "{}", c.text);
    assert!(!has(&c, "struct point"), "{}", c.text);
}

/// x86 stdcall `f(struct point *, double, struct point *)`: the double
/// takes the words at +8 and +12, so the second pointer is at +16 —
/// whichever index the decompiler gave that slot.
#[test]
fn an_x86_stdcall_pointer_after_a_double_binds_by_its_stack_offset() {
    let t = types(4);
    let proto = Prototype {
        params: vec![t.point_ptr, t.double, t.point_ptr],
        convention: CallConv::NearStd,
        ..void_fn(&t)
    };
    // The double as one 8-byte parameter: the pointer is `a2`.
    let params = [int(stack(4), 4), (stack(8), ValueKind::Float, 8), int(stack(16), 4)];
    let c = decompile(32, Convention::Stdcall, &params, &[(0, 4), (2, 4)], &t.store, &proto);
    assert!(has(&c, "struct point * a0"), "{}", c.text);
    assert!(has(&c, "struct point * a2"), "{}", c.text);
    assert!(has(&c, "a2->y"), "{}", c.text);
    // The double as two words: the pointer is `a3`, and the word at +12 is
    // no pointer.
    let params = [int(stack(4), 4), int(stack(8), 4), int(stack(12), 4), int(stack(16), 4)];
    let reads = [(0, 4), (2, 4), (3, 4)];
    let c = decompile(32, Convention::Stdcall, &params, &reads, &t.store, &proto);
    assert!(has(&c, "struct point * a0"), "{}", c.text);
    assert!(has(&c, "struct point * a3"), "{}", c.text);
    assert!(has(&c, "a3->y"), "{}", c.text);
    assert!(!has(&c, "struct point * a2"), "{}", c.text);
    assert!(!has(&c, "a2->"), "{}", c.text);
}

/// x86 thiscall `obj::f(struct point *)`: `this` in `ecx`, the argument at
/// +4.
#[test]
fn an_x86_thiscall_binds_this_in_ecx_and_the_argument_at_plus_four() {
    let t = types(4);
    let proto = Prototype {
        params: vec![t.obj_ptr, t.point_ptr],
        convention: CallConv::ThisCall,
        this: ThisArg::Plain,
        ..void_fn(&t)
    };
    let params = [int(reg(RCX), 4), int(stack(4), 4)];
    let c = decompile(32, Convention::Thiscall, &params, &[(0, 8), (1, 4)], &t.store, &proto);
    assert!(has(&c, "struct obj * a0, uint32_t edx, struct point * a1"), "{}", c.text);
    assert!(has(&c, "a0->c"), "{}", c.text);
    assert!(has(&c, "a1->y"), "{}", c.text);
}

/// x86 fastcall `f(double, struct point *, struct point *)`: the double
/// goes to the stack, the pointers to `ecx` and `edx`.
#[test]
fn an_x86_fastcall_puts_the_first_two_words_in_ecx_and_edx() {
    let t = types(4);
    let proto = Prototype {
        params: vec![t.double, t.point_ptr, t.point_ptr],
        convention: CallConv::NearFast,
        ..void_fn(&t)
    };
    let params = [int(reg(RCX), 4), int(reg(RDX), 4), (stack(4), ValueKind::Float, 8)];
    let c = decompile(32, Convention::Fastcall, &params, &[(0, 4), (1, 0)], &t.store, &proto);
    assert!(has(&c, "struct point * a0, struct point * a1"), "{}", c.text);
    assert!(has(&c, "a0->y"), "{}", c.text);
    assert!(has(&c, "a1->x"), "{}", c.text);
    // `int` is a word too: `f(int, struct point *, struct point *)` — the
    // first pointer in `edx`, the second at +4.
    let proto = Prototype { params: vec![t.int, t.point_ptr, t.point_ptr], ..proto };
    let params = [int(reg(RCX), 4), int(reg(RDX), 4), int(stack(4), 4)];
    let c = decompile(32, Convention::Fastcall, &params, &[(1, 4), (2, 4)], &t.store, &proto);
    assert!(has(&c, "struct point * a1, struct point * a2"), "{}", c.text);
}

/// A convention the binding does not model (here `__vectorcall`, or a raw
/// `CV_call_e` such as clrcall) binds nothing from the prototype; the
/// parameters it leaves unplaced may still take `T_N` from their accesses.
#[test]
fn an_unhandled_convention_binds_nothing_from_the_prototype() {
    for convention in [CallConv::Vector, CallConv::Other(0x16)] {
        let params = [int(stack(4), 4), int(stack(8), 4)];
        let c = decompile_inferred(32, Convention::Cdecl, &params, &[(0, 4), (1, 4)], |t| {
            Prototype { params: vec![t.point_ptr, t.point_ptr], convention, ..void_fn(t) }
        });
        assert!(!has(&c, "struct point"), "{convention:?}: {}", c.text);
        assert!(has(&c, "struct T_0 * a0"), "{convention:?}: {}", c.text);
    }
}

/// A prototype that places only some parameters leaves the others to
/// `T_N`: a variadic `f(struct point *, ...)` speaks for `a0` alone.
#[test]
fn parameters_past_the_prototype_still_take_inferred_types() {
    let params = [int(reg(RCX), 8), int(reg(RDX), 8)];
    let c = decompile_inferred(64, Convention::Win64, &params, &[(0, 4), (1, 8)], |t| Prototype {
        params: vec![t.point_ptr],
        variadic: true,
        ..void_fn(t)
    });
    assert!(has(&c, "struct point * a0, struct T_1 * a1"), "{}", c.text);
}

/// A shifted `this` (`this_adjustment != 0`) points into the object, not
/// at the start of the declared class: it gets no class type; the other
/// argument still binds.
#[test]
fn an_adjusted_this_is_not_bound() {
    let t = types(8);
    let proto =
        Prototype { params: vec![t.obj_ptr, t.point_ptr], this: ThisArg::Adjusted, ..void_fn(&t) };
    let params = [int(reg(RCX), 8), int(reg(RDX), 8)];
    let c = decompile(64, Convention::Win64, &params, &[(0, 8), (1, 4)], &t.store, &proto);
    assert!(!has(&c, "struct obj"), "{}", c.text);
    assert!(!has(&c, "struct T_0"), "{}", c.text);
    assert!(has(&c, "struct point * a1"), "{}", c.text);
    let plain = Prototype { this: ThisArg::Plain, ..proto };
    let c = decompile(64, Convention::Win64, &params, &[(0, 8), (1, 4)], &t.store, &plain);
    assert!(has(&c, "struct obj * a0"), "{}", c.text);
}

/// A floating decompiler parameter at the pointer's place is not that
/// pointer.
#[test]
fn a_float_parameter_never_takes_a_struct_pointer() {
    let t = types(4);
    let proto = Prototype { params: vec![t.point_ptr], ..void_fn(&t) };
    let params = [(stack(4), ValueKind::Float, 4)];
    let c = decompile(32, Convention::Cdecl, &params, &[], &t.store, &proto);
    assert!(!has(&c, "struct point"), "{}", c.text);
    let x64 = types(8);
    let proto = Prototype { params: vec![x64.point_ptr], ..void_fn(&x64) };
    let params = [(reg(xmm(0)), ValueKind::Float, 8)];
    let c = decompile(64, Convention::Win64, &params, &[], &x64.store, &proto);
    assert!(!has(&c, "struct point"), "{}", c.text);
}

/// `p += 8` in the body: the C parameter is never assigned (a name means the
/// entry value). The reassigned class is an integer local initialised from
/// it, so `a0` keeps the struct pointer type and the local takes `+ 8`.
#[test]
fn a_reassigned_parameter_is_an_integer_local() {
    let t = types(8);
    let proto = Prototype { params: vec![t.point_ptr], ..void_fn(&t) };
    let params = [int(reg(RCX), 8)];
    let (h, st) = high(64, &params, &[(0, 4)], Some(0));
    let sliced = types_for_func(&h, &t.store, Some(&proto));
    let sig = signature(64, Convention::Win64, &params);
    let c = emit_c(&h, &st, &sig, ENTRY, 64, Some(&sliced));
    assert!(!has(&c, "a0 = "), "{}", c.text);
    let copy = c.text.lines().map(str::trim).find(|l| l.ends_with(" = (uint64_t)a0;"));
    let local = copy.and_then(|l| l.split(" = ").next()).expect(&c.text);
    assert!(has(&c, &format!("uint64_t {local};")), "{}", c.text);
    assert!(has(&c, &format!("{local} = {local} + 8;")), "{}", c.text);
    assert!(!has(&c, "a0->"), "{}", c.text);
    // Not reassigned: the same parameter is bound.
    let (h, st) = high(64, &params, &[(0, 4)], None);
    let sliced = types_for_func(&h, &t.store, Some(&proto));
    let c = emit_c(&h, &st, &sig, ENTRY, 64, Some(&sliced));
    assert!(has(&c, "struct point * a0"), "{}", c.text);
}

/// `__m128`: a 16-byte intrinsic union that MSVC returns in `xmm0` and the
/// x86 conventions pass in `xmm0`-`xmm2`.
fn m128(t: &mut Types) -> TypeId {
    let lane = t.store.intern(Type::Int { signed: false, size: 8 });
    let field = |name: &str, offset| Field { name: name.into(), offset, ty: lane };
    t.store.intern(Type::Union {
        name: "__m128".into(),
        size: 16,
        fields: vec![field("m128_u64", 0), field("m128_u64_hi", 8)],
    })
}

/// `__m128 f(struct point *)` comes back in `xmm0`, not through a buffer:
/// rather than guess, nothing is bound (x64 and x86).
#[test]
fn a_vector_return_binds_nothing() {
    let mut t = types(8);
    let ret = m128(&mut t);
    let proto = Prototype { params: vec![t.point_ptr], ret: Some(ret), ..void_fn(&t) };
    let params = [int(reg(RCX), 8), int(reg(RDX), 8)];
    let c = decompile(64, Convention::Win64, &params, &[(0, 4), (1, 4)], &t.store, &proto);
    assert!(!has(&c, "struct point"), "{}", c.text);
    let mut t = types(4);
    let ret = m128(&mut t);
    let proto = Prototype { params: vec![t.point_ptr], ret: Some(ret), ..void_fn(&t) };
    let params = [int(stack(4), 4), int(stack(8), 4)];
    let c = decompile(32, Convention::Cdecl, &params, &[(0, 4), (1, 4)], &t.store, &proto);
    assert!(!has(&c, "struct point"), "{}", c.text);
}

/// x86 `f(__m128, struct point *)`: the vector is in `xmm0`, not 16 bytes
/// of stack, so the place of the pointer is not known: it is not bound.
#[test]
fn an_x86_vector_argument_leaves_the_later_ones_unplaced() {
    let mut t = types(4);
    let v = m128(&mut t);
    let proto = Prototype { params: vec![v, t.point_ptr], ..void_fn(&t) };
    let params = [int(stack(4), 4), int(stack(20), 4)];
    let c = decompile(32, Convention::Cdecl, &params, &[(0, 4), (1, 4)], &t.store, &proto);
    assert!(!has(&c, "struct point"), "{}", c.text);
}

/// A return type of unknown size (an unresolved forward declaration) or an
/// unrecorded one (`T_NOTYPE`) may or may not take a buffer slot: nothing
/// is bound.
#[test]
fn an_unsized_or_unrecorded_return_binds_nothing() {
    let mut t = types(8);
    let fwd = t.store.intern(Type::Struct { name: "fwd".into(), size: 0, fields: vec![] });
    let params = [int(reg(RCX), 8), int(reg(RDX), 8)];
    for ret in [Some(fwd), None] {
        let proto = Prototype { params: vec![t.point_ptr], ret, ..Prototype::default() };
        let c = decompile(64, Convention::Win64, &params, &[(0, 4), (1, 4)], &t.store, &proto);
        assert!(!has(&c, "struct point"), "{ret:?}: {}", c.text);
    }
}

/// An 8-byte aggregate return that is not C-like (`LF_CLASS`, a
/// constructor, a base class: `Prototype::ret_pod` false) goes through the
/// buffer under MSVC but may come back in `rax` under clang-cl: nothing is
/// bound. A plain C record binds as in `rax`.
#[test]
fn a_small_non_pod_return_binds_nothing() {
    let t = types(8);
    let proto = Prototype { params: vec![t.point_ptr], ret: Some(t.pair), ..void_fn(&t) };
    let params = [int(reg(RCX), 8), int(reg(RDX), 8)];
    let c = decompile(64, Convention::Win64, &params, &[(0, 4), (1, 4)], &t.store, &proto);
    assert!(!has(&c, "struct point"), "{}", c.text);
    let pod = Prototype { ret_pod: true, ..proto };
    let c = decompile(64, Convention::Win64, &params, &[(0, 4), (1, 4)], &t.store, &pod);
    assert!(has(&c, "struct point * a0"), "{}", c.text);
}

/// x86 fastcall `f(<unknown>, struct point *, struct point *)`: the first
/// argument may take `ecx`, so neither pointer has a known place.
#[test]
fn a_fastcall_argument_of_unknown_type_leaves_the_registers_unknown() {
    let mut t = types(4);
    let unknown = t.store.intern(Type::Unknown { size: 4 });
    let proto = Prototype {
        params: vec![unknown, t.point_ptr, t.point_ptr],
        convention: CallConv::NearFast,
        ..void_fn(&t)
    };
    let params = [int(reg(RCX), 4), int(reg(RDX), 4), int(stack(4), 4)];
    let reads = [(0, 4), (1, 4), (2, 4)];
    let c = decompile(32, Convention::Fastcall, &params, &reads, &t.store, &proto);
    assert!(!has(&c, "struct point"), "{}", c.text);
}

/// x86 stdcall member `struct big obj::f(struct point *)`: `this` at +4,
/// the buffer pointer at +8, the argument at +12.
#[test]
fn an_x86_stdcall_member_puts_the_buffer_after_this_on_the_stack() {
    let t = types(4);
    let proto = Prototype {
        params: vec![t.obj_ptr, t.point_ptr],
        ret: Some(t.big),
        convention: CallConv::NearStd,
        this: ThisArg::Plain,
        ..Prototype::default()
    };
    let params = [int(stack(4), 4), int(stack(8), 4), int(stack(12), 4)];
    let reads = [(0, 8), (1, 4), (2, 4)];
    let c = decompile(32, Convention::Stdcall, &params, &reads, &t.store, &proto);
    assert!(has(&c, "struct obj * a0"), "{}", c.text);
    assert!(has(&c, "struct point * a2"), "{}", c.text);
    assert!(has(&c, "a2->y"), "{}", c.text);
    assert!(!has(&c, "struct point * a1"), "{}", c.text);
}

/// One block: `stmts`, then a global gets `*(uint32_t *)(base + 4)`.
fn body(h: &mut HighFunc, base: ExprId, mut stmts: Vec<Stmt>, ptr: u16) -> Structured {
    let off = h.intern(ExprKind::Const { value: 4, size: ptr });
    let addr = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [base, off].into(), size: ptr });
    let load = h.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
    let global = h.intern(ExprKind::Const { value: 0x50_0000, size: ptr });
    let class = AliasClass::Unknown;
    stmts.push(Stmt::Store { addr: global, val: load, size: 4, class, addr_insn: ENTRY + 4 });
    let mut cfg = CfgBuilder::new(ENTRY);
    let block = cfg.add_block(ENTRY, ENTRY + 8);
    h.entry = Some(block);
    h.blocks.push(HighBlock {
        id: block,
        start: ENTRY,
        end: ENTRY + 8,
        succs: vec![],
        preds: vec![],
        stmts,
    });
    let mut st = Structured::empty();
    let leaf = st.intern(Region::Leaf(block));
    let ret = st.intern(Region::Return { val: None });
    st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
    st
}

fn store_to_frame(h: &mut HighFunc, offset: i64, val: ExprId, size: u16) -> Stmt {
    let addr = h.intern(ExprKind::Const { value: 0, size: 8 });
    Stmt::Store { addr, val, size, class: AliasClass::Frame { offset }, addr_insn: ENTRY + 1 }
}

/// x86 cdecl `f(struct point *p)` whose body writes the argument slot of
/// `p` (`/O2` reusing a dead slot, `/Od` `p += 8` through `[ebp+8]`): every
/// read of the slot is named `a0`, so a struct type or `a0->y` may name a
/// value that is not `p`; the parameter keeps its integer type.
#[test]
fn a_write_to_a_stack_parameter_slot_drops_its_struct_type() {
    let t = types(4);
    let proto = Prototype { params: vec![t.point_ptr], ..void_fn(&t) };
    let params = [int(stack(4), 4)];
    let sig = signature(32, Convention::Cdecl, &params);
    for write in [true, false] {
        let mut h = HighFunc::empty();
        let hint = TypeHint::Pointer { size: 4 };
        let p0 = h.intern_var("p0".into(), hint, VarOrigin::Param { index: 0 });
        let base = h.intern(ExprKind::Var(p0));
        let spill = h.intern(ExprKind::Const { value: 7, size: 4 });
        let stmts = if write { vec![store_to_frame(&mut h, 4, spill, 4)] } else { vec![] };
        let st = body(&mut h, base, stmts, 4);
        let sliced = types_for_func(&h, &t.store, Some(&proto));
        let c = emit_c(&h, &st, &sig, ENTRY, 32, Some(&sliced));
        assert_eq!(has(&c, "struct point * a0"), !write, "{}", c.text);
        assert_eq!(has(&c, "a0->y"), !write, "{}", c.text);
    }
}

/// x64 `f(struct point *p)`: `p` stays in `rcx`, but its home slot
/// `[rsp+8]` is written with something else; a later read of the slot is
/// not `p`, so no field is named through it. Spilling `p` itself there
/// keeps the name.
#[test]
fn a_foreign_write_to_a_home_slot_names_no_field_through_its_reload() {
    let t = types(8);
    let proto = Prototype { params: vec![t.point_ptr], ..void_fn(&t) };
    let params = [int(reg(RCX), 8)];
    let sig = signature(64, Convention::Win64, &params);
    for foreign in [true, false] {
        let mut h = HighFunc::empty();
        let hint = TypeHint::Pointer { size: 8 };
        let p0 = h.intern_var("p0".into(), hint, VarOrigin::Param { index: 0 });
        let val = if foreign {
            h.intern(ExprKind::Const { value: 7, size: 8 })
        } else {
            h.intern(ExprKind::Var(p0))
        };
        let spill = store_to_frame(&mut h, 8, val, 8);
        let slot = h.intern(ExprKind::Const { value: 0, size: 8 });
        let class = AliasClass::Frame { offset: 8 };
        let reload = h.intern(ExprKind::Load { addr: slot, size: 8, class });
        let st = body(&mut h, reload, vec![spill], 8);
        let sliced = types_for_func(&h, &t.store, Some(&proto));
        let c = emit_c(&h, &st, &sig, ENTRY, 64, Some(&sliced));
        assert!(has(&c, "struct point * a0"), "{}", c.text);
        assert_eq!(has(&c, "->y"), !foreign, "{}", c.text);
    }
}

/// x64 `f(struct point *p)` with a local `v = p` read as `*(v + 4)`. Only a
/// local whose every definition copies `p` is `p`: a loop stride
/// (`v = v + 8`), a conditional reassignment (`v = g`) or a call result
/// stored into it means some reads of `v` are not `p`, so no field is named.
#[test]
fn a_local_with_another_definition_besides_the_parameter_copy_names_no_field() {
    let t = types(8);
    let proto = Prototype { params: vec![t.point_ptr], ..void_fn(&t) };
    let params = [int(reg(RCX), 8)];
    let sig = signature(64, Convention::Win64, &params);
    for case in ["single", "stride", "reassign", "call"] {
        let mut h = HighFunc::empty();
        let hint = TypeHint::Pointer { size: 8 };
        let p0 = h.intern_var("p0".into(), hint, VarOrigin::Param { index: 0 });
        let v = h.intern_var("v".into(), hint, VarOrigin::Scratch);
        let param = h.intern(ExprKind::Var(p0));
        let base = h.intern(ExprKind::Var(v));
        let mut stmts = vec![Stmt::Assign { dst: v, src: param, addr: ENTRY }];
        match case {
            "stride" => {
                let eight = h.intern(ExprKind::Const { value: 8, size: 8 });
                let step = h.intern(ExprKind::Op {
                    code: OpCode::IntAdd,
                    args: [base, eight].into(),
                    size: 8,
                });
                stmts.push(Stmt::Assign { dst: v, src: step, addr: ENTRY + 1 });
            }
            "reassign" => {
                let g = h.intern(ExprKind::Const { value: 0x50_1000, size: 8 });
                stmts.push(Stmt::Assign { dst: v, src: g, addr: ENTRY + 1 });
            }
            "call" => {
                let target = vect_decomp::high::CallTarget::Direct(0x40_2000);
                stmts.push(Stmt::Call { target, args: vec![], ret: Some(v), addr: ENTRY + 1 });
            }
            _ => {}
        }
        // `p` stays live, so `v` is not printed as `p` itself.
        let keep = h.intern(ExprKind::Const { value: 0x50_0008, size: 8 });
        let class = AliasClass::Unknown;
        stmts.push(Stmt::Store { addr: keep, val: param, size: 8, class, addr_insn: ENTRY + 2 });
        let st = body(&mut h, base, stmts, 8);
        let sliced = types_for_func(&h, &t.store, Some(&proto));
        let c = emit_c(&h, &st, &sig, ENTRY, 64, Some(&sliced));
        assert_eq!(has(&c, "->y"), case == "single", "{case}: {}", c.text);
    }
}

/// [`a_foreign_write_to_a_home_slot_names_no_field_through_its_reload`] with
/// the home slot read as a frame variable (`VarOrigin::Frame`), not a load.
#[test]
fn a_foreign_write_to_a_home_slot_names_no_field_through_its_frame_variable() {
    let t = types(8);
    let proto = Prototype { params: vec![t.point_ptr], ..void_fn(&t) };
    let params = [int(reg(RCX), 8)];
    let sig = signature(64, Convention::Win64, &params);
    for foreign in [true, false] {
        let mut h = HighFunc::empty();
        let hint = TypeHint::Pointer { size: 8 };
        let p0 = h.intern_var("p0".into(), hint, VarOrigin::Param { index: 0 });
        let home = h.intern_var("s8".into(), hint, VarOrigin::Frame { offset: 8 });
        let val = if foreign {
            h.intern(ExprKind::Const { value: 7, size: 8 })
        } else {
            h.intern(ExprKind::Var(p0))
        };
        let spill = store_to_frame(&mut h, 8, val, 8);
        let slot = h.intern(ExprKind::Const { value: 0, size: 8 });
        let class = AliasClass::Frame { offset: 8 };
        let reload = h.intern(ExprKind::Load { addr: slot, size: 8, class });
        let fill = Stmt::Assign { dst: home, src: reload, addr: ENTRY + 2 };
        let base = h.intern(ExprKind::Var(home));
        let st = body(&mut h, base, vec![spill, fill], 8);
        let sliced = types_for_func(&h, &t.store, Some(&proto));
        let c = emit_c(&h, &st, &sig, ENTRY, 64, Some(&sliced));
        assert_eq!(has(&c, "->y"), !foreign, "{}", c.text);
    }
}

/// A local printed as the struct-typed parameter (x86 `v = [esp+4]`, the
/// argument slot of `p`, elided) in plain arithmetic is the parameter's
/// address as an integer, as `a0` is.
#[test]
fn an_elided_copy_of_a_struct_parameter_in_arithmetic_is_byte_arithmetic() {
    let t = types(4);
    let proto = Prototype { params: vec![t.point_ptr], ..void_fn(&t) };
    let params = [int(stack(4), 4)];
    let sig = signature(32, Convention::Cdecl, &params);
    let mut h = HighFunc::empty();
    let hint = TypeHint::Pointer { size: 4 };
    h.intern_var("p0".into(), hint, VarOrigin::Param { index: 0 });
    // An integer local: only the parameter's struct type calls for the cast.
    let v = h.intern_var("v".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Scratch);
    let slot = h.intern(ExprKind::Const { value: 0, size: 4 });
    let class = AliasClass::Frame { offset: 4 };
    let reload = h.intern(ExprKind::Load { addr: slot, size: 4, class });
    let copy = Stmt::Assign { dst: v, src: reload, addr: ENTRY };
    let local = h.intern(ExprKind::Var(v));
    let twelve = h.intern(ExprKind::Const { value: 12, size: 4 });
    let sum =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [local, twelve].into(), size: 4 });
    let out = h.intern(ExprKind::Const { value: 0x50_0008, size: 4 });
    let class = AliasClass::Unknown;
    let keep = Stmt::Store { addr: out, val: sum, size: 4, class, addr_insn: ENTRY + 1 };
    let st = body(&mut h, local, vec![copy, keep], 4);
    let sliced = types_for_func(&h, &t.store, Some(&proto));
    let c = emit_c(&h, &st, &sig, ENTRY, 32, Some(&sliced));
    assert!(has(&c, "struct point * a0"), "{}", c.text);
    assert!(!has(&c, "v = "), "the copy is elided: {}", c.text);
    assert!(has(&c, "(uint32_t)a0 + 12"), "{}", c.text);
}
