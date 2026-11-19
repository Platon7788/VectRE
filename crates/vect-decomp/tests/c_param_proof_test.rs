//! A parameter gets a struct type only when it is proven: the PDB's own
//! prototype for the function, or `T_N` inferred from that parameter's own
//! accesses. A PDB aggregate whose fields merely line up with the accessed
//! offsets is not proof — lua `auxgetstr(lua_State *L, …)` used to print as
//! `struct NodeKey * a0` that way.
use std::path::PathBuf;

use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighFunc, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, Decompiled, Param, ParamLoc, Region, Return, Signature, Structured, ValueKind,
    emit_c, types_for_func,
};
use vect_ir::OpCode;
use vect_types::{Field, Prototype, Type, TypeId, TypeStore};

fn corpus_pdb(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("corpus")
        .join("build")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e} — run `cargo xtask corpus`", path.display()))
}

fn sig(bits: u32, params: usize) -> Signature {
    let ptr = (bits / 8) as u16;
    let mut sig = Signature::bottom(&Abi::for_bits(bits));
    for index in 0..params {
        sig.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: i64::from(ptr) * (index as i64 + 1) },
            kind: ValueKind::Int,
            size: ptr,
            confidence: Confidence::Confirmed,
        });
    }
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig.confidence = Confidence::Confirmed;
    sig
}

/// `return *(param + offset)` summed over `(param, offset, size)` reads.
fn reads(bits: u32, params: usize, accesses: &[(usize, u64, u16)]) -> (HighFunc, Structured) {
    let ptr = (bits / 8) as u16;
    let mut h = HighFunc::empty();
    let vars: Vec<_> = (0..params)
        .map(|index| {
            h.intern_var(
                format!("p{index}"),
                TypeHint::Pointer { size: ptr },
                VarOrigin::Param { index },
            )
        })
        .collect();
    let mut sum: Option<ExprId> = None;
    for &(index, offset, size) in accesses {
        let base = h.intern(ExprKind::Var(vars[index]));
        let off = h.intern(ExprKind::Const { value: offset, size: ptr });
        let addr =
            h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [base, off].into(), size: ptr });
        let load = h.intern(ExprKind::Load { addr, size, class: AliasClass::Unknown });
        let wide = h.intern(ExprKind::Op {
            code: OpCode::IntZExt,
            args: [load].into_iter().collect(),
            size: 4,
        });
        sum = Some(match sum {
            None => wide,
            Some(prev) => {
                h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [prev, wide].into(), size: 4 })
            }
        });
    }
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: sum }));
    (h, st)
}

fn decompile(
    bits: u32,
    params: usize,
    accesses: &[(usize, u64, u16)],
    store: &TypeStore,
    proto: Option<&Prototype>,
) -> Decompiled {
    let (h, st) = reads(bits, params, accesses);
    let sliced = types_for_func(&h, store, proto);
    emit_c(&h, &st, &sig(bits, params), 0x40_1000, bits, Some(&sliced))
}

fn prototype_where(store: &TypeStore, ok: impl Fn(&[TypeId]) -> bool) -> Prototype {
    store
        .prototypes()
        .find(|(_, p)| ok(&p.params))
        .map(|(_, p)| p.clone())
        .expect("no such prototype in the PDB")
}

fn points_to(store: &TypeStore, id: TypeId, name: &str) -> bool {
    matches!(store.get(id), Type::Ptr { pointee, .. }
        if store.get(*pointee).aggregate().is_some_and(|a| a.name == name))
}

/// The structs PDB has `struct point { int x; int y; }`; reads at 0 and 4
/// match its shape exactly. Without the function's prototype that is no
/// proof: raw offsets, no `struct point`, no `->x`.
#[test]
fn a_matching_pdb_shape_without_a_prototype_is_not_a_param_type() {
    let store = TypeStore::from_pdb(&corpus_pdb("structs-x64-Od.pdb")).unwrap();
    let c = decompile(64, 2, &[(0, 0, 4), (1, 4, 4)], &store, None);
    assert!(!c.text.contains("struct point"), "{}", c.text);
    assert!(!c.text.contains("->"), "{}", c.text);
    assert!(c.text.contains("(void * a0, void * a1)"), "{}", c.text);
    assert!(c.text.contains("(a1 + (uint64_t)4)"), "{}", c.text);
}

/// lua x64: `auxgetstr(lua_State *L, const TValue *t, const char *k)` reads
/// `L->top` (+16, 8 bytes) and `t->tt_` (+8, 1 byte). Those offsets also fit
/// `struct NodeKey`; the prototype says `lua_State` and `TValue`.
#[test]
fn the_pdb_prototype_names_lua_state_not_a_struct_of_matching_shape() {
    let store = TypeStore::from_pdb(&corpus_pdb("lua-x64-O2.pdb")).unwrap();
    let accesses = [(0, 16, 8), (1, 8, 1)];
    let c = decompile(64, 3, &accesses, &store, None);
    assert!(!c.text.contains("NodeKey"), "{}", c.text);
    assert!(!c.text.contains("->"), "{}", c.text);
    let proto = prototype_where(&store, |p| {
        p.len() == 3
            && points_to(&store, p[0], "lua_State")
            && points_to(&store, p[1], "TValue")
            && matches!(store.get(p[2]), Type::Ptr { pointee, .. }
                if store.get(*pointee) == &Type::Int { signed: true, size: 1 })
    });
    let c = decompile(64, 3, &accesses, &store, Some(&proto));
    assert!(
        c.text.contains("(struct lua_State * a0, struct TValue * a1, void * a2)"),
        "{}",
        c.text
    );
    // `NodeKey` is still defined (lua_State reaches it through `Table`), but
    // no parameter is one.
    assert!(!c.text.contains("struct NodeKey * a"), "{}", c.text);
    assert!(c.text.contains("a1->tt_"), "{}", c.text);
    // `top` is a union (`StkIdRel`): no scalar member to name, the offset stays.
    assert!(c.text.contains("*(uint64_t *)((uint8_t *)a0 + 16)"), "{}", c.text);
    assert!(
        !c.diagnostics.iter().any(|d| d.message.contains("not representable")),
        "{:?}",
        c.diagnostics
    );
}

/// A prototype that declares a parameter as something other than a pointer
/// to an aggregate gives it no struct, even when an aggregate of matching
/// shape exists and the other parameter is bound.
#[test]
fn a_prototype_scalar_parameter_never_takes_a_struct() {
    let mut s = TypeStore::new();
    let int = s.intern(Type::Int { signed: true, size: 4 });
    let point = s.intern(Type::Struct {
        name: "point".into(),
        size: 8,
        fields: vec![
            Field { name: "x".into(), offset: 0, ty: int },
            Field { name: "y".into(), offset: 4, ty: int },
        ],
    });
    let ch = s.intern(Type::Int { signed: true, size: 1 });
    let text = s.intern(Type::Ptr { pointee: ch, size: 8 });
    let point_ptr = s.intern(Type::Ptr { pointee: point, size: 8 });
    let void = s.intern(Type::Void);
    let proto =
        Prototype { params: vec![text, point_ptr], ret: Some(void), ..Prototype::default() };
    let c = decompile(64, 2, &[(0, 0, 4), (0, 4, 4), (1, 4, 4)], &s, Some(&proto));
    assert!(c.text.contains("(void * a0, struct point * a1)"), "{}", c.text);
    assert!(c.text.contains("a1->y"), "{}", c.text);
    assert!(!c.text.contains("a0->"), "{}", c.text);
    assert!(!c.text.contains("struct T_0"), "{}", c.text);
}

/// x86: a `double` before the pointer covers two stack words (+8, +12), so
/// the PDB position is not the decompiler's index: the second pointer is at
/// +16, `a3`, and binds there by its stack offset — never `a2`.
#[test]
fn an_x86_prototype_binds_past_a_wider_than_word_argument_by_stack_offset() {
    let mut s = TypeStore::new();
    let int = s.intern(Type::Int { signed: true, size: 4 });
    let point = s.intern(Type::Struct {
        name: "point".into(),
        size: 8,
        fields: vec![
            Field { name: "x".into(), offset: 0, ty: int },
            Field { name: "y".into(), offset: 4, ty: int },
        ],
    });
    let double = s.intern(Type::Float { size: 8 });
    let point_ptr = s.intern(Type::Ptr { pointee: point, size: 4 });
    let void = s.intern(Type::Void);
    let shifted = Prototype {
        params: vec![point_ptr, double, point_ptr],
        ret: Some(void),
        ..Prototype::default()
    };
    let c = decompile(32, 4, &[(0, 4, 4), (2, 4, 4), (3, 4, 4)], &s, Some(&shifted));
    assert!(c.text.contains("struct point * a0"), "{}", c.text);
    assert!(c.text.contains("a0->y"), "{}", c.text);
    assert!(c.text.contains("struct point * a3"), "{}", c.text);
    assert!(c.text.contains("a3->y"), "{}", c.text);
    assert!(!c.text.contains("struct point * a2"), "{}", c.text);
    assert!(!c.text.contains("a2->"), "{}", c.text);
}

/// x86 lua: the same prototype truth as x64, at 4-byte pointers.
#[test]
fn the_x86_pdb_prototype_binds_lua_state_and_tvalue() {
    let store = TypeStore::from_pdb(&corpus_pdb("lua-x86-O2.pdb")).unwrap();
    let proto = prototype_where(&store, |p| {
        p.len() == 3 && points_to(&store, p[0], "lua_State") && points_to(&store, p[1], "TValue")
    });
    let c = decompile(32, 3, &[(1, 8, 1)], &store, Some(&proto));
    assert!(c.text.contains("struct lua_State * a0, struct TValue * a1"), "{}", c.text);
    assert!(c.text.contains("a1->tt_"), "{}", c.text);
    assert!(
        !c.diagnostics.iter().any(|d| d.message.contains("not representable")),
        "{:?}",
        c.diagnostics
    );
}

/// A struct-typed parameter in plain arithmetic is its address as an integer:
/// `a0 + 12` on `struct point *` would scale by `sizeof(struct point)`.
#[test]
fn a_struct_parameter_in_arithmetic_is_byte_arithmetic() {
    let mut s = TypeStore::new();
    let int = s.intern(Type::Int { signed: true, size: 4 });
    let point = s.intern(Type::Struct {
        name: "point".into(),
        size: 8,
        fields: vec![Field { name: "x".into(), offset: 0, ty: int }],
    });
    let point_ptr = s.intern(Type::Ptr { pointee: point, size: 8 });
    let void = s.intern(Type::Void);
    let proto = Prototype { params: vec![point_ptr], ret: Some(void), ..Prototype::default() };
    let mut h = HighFunc::empty();
    let p0 =
        h.intern_var("p0".into(), TypeHint::Pointer { size: 8 }, VarOrigin::Param { index: 0 });
    let base = h.intern(ExprKind::Var(p0));
    let twelve = h.intern(ExprKind::Const { value: 12, size: 8 });
    let sum = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: [base, twelve].into(), size: 8 });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(sum) }));
    let mut sig = sig(64, 1);
    sig.ret = Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed });
    let sliced = types_for_func(&h, &s, Some(&proto));
    let c = emit_c(&h, &st, &sig, 0x40_1000, 64, Some(&sliced));
    assert!(c.text.contains("struct point * a0"), "{}", c.text);
    assert!(c.text.contains("(uint64_t)a0 + 12"), "{}", c.text);
}

/// Two parameters with inferred struct types: `T_0` (parameter 0) is
/// declared before `T_1` — even with `T_1` first in the arena — and the
/// text is the same on every run.
#[test]
fn inferred_struct_types_are_declared_in_parameter_order() {
    let mut store = TypeStore::new();
    let int = store.intern(Type::Int { signed: true, size: 4 });
    let long = store.intern(Type::Int { signed: true, size: 8 });
    store.intern(Type::Struct {
        name: "T_1".into(),
        size: 16,
        fields: vec![
            Field { name: "f0".into(), offset: 0, ty: long },
            Field { name: "f8".into(), offset: 8, ty: int },
        ],
    });
    store.intern(Type::Struct {
        name: "T_0".into(),
        size: 8,
        fields: vec![
            Field { name: "f0".into(), offset: 0, ty: int },
            Field { name: "f4".into(), offset: 4, ty: int },
        ],
    });
    let accesses = [(1, 0, 8), (1, 8, 4), (0, 0, 4), (0, 4, 4)];
    let c = decompile(64, 2, &accesses, &store, None);
    let t = &c.text;
    let first = t.find("struct T_0").unwrap_or_else(|| {
        panic!(
            "no T_0:
{t}"
        )
    });
    let second = t.find("struct T_1").unwrap_or_else(|| {
        panic!(
            "no T_1:
{t}"
        )
    });
    assert!(first < second, "{t}");
    for _ in 0..4 {
        assert_eq!(decompile(64, 2, &accesses, &store, None).text, *t);
    }
}
