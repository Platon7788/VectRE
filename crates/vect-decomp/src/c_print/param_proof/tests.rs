use super::*;

/// A store with `int`, `int64`, `double`, a 12-byte struct, a pointer to it
/// and an unknown 8-byte type.
struct Types {
    store: TypeStore,
    int: TypeId,
    int64: TypeId,
    double: TypeId,
    big: TypeId,
    ptr: TypeId,
    unknown8: TypeId,
}

fn types(ptr: u16) -> Types {
    let mut store = TypeStore::new();
    let int = store.intern(Type::Int { signed: true, size: 4 });
    let int64 = store.intern(Type::Int { signed: true, size: 8 });
    let double = store.intern(Type::Float { size: 8 });
    let fields = (0..3).map(|i| Field { name: format!("f{i}"), offset: 4 * i, ty: int }).collect();
    let big = store.intern(Type::Struct { name: "big".into(), size: 12, fields });
    let ptr = store.intern(Type::Ptr { pointee: big, size: ptr });
    let unknown8 = store.intern(Type::Unknown { size: 8 });
    Types { store, int, int64, double, big, ptr, unknown8 }
}

fn variadic(params: Vec<TypeId>, ret: Option<TypeId>) -> Prototype {
    Prototype { params, variadic: true, ret, ..Prototype::default() }
}

/// x86: every argument pushed, rounded up to words, from `+4`: a struct by
/// value takes its size, `int64` and `double` two words each.
#[test]
fn x86_counts_each_argument_by_its_size() {
    let t = types(4);
    let p = variadic(vec![t.int, t.big], Some(t.int));
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4 + 12);
    let p = variadic(vec![t.int64, t.double], Some(t.int));
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 8 + 8);
}

/// Win64: one 8-byte slot per argument, an aggregate by reference.
#[test]
fn x64_counts_one_slot_per_argument() {
    let t = types(8);
    let p = variadic(vec![t.int, t.big, t.double], Some(t.int));
    assert_eq!(named_args_end(&t.store, &p, 8), 8 + 3 * 8);
}

/// `this` is the first of the params, a word like any pointer.
#[test]
fn this_is_counted_as_a_parameter() {
    let t = types(4);
    let p = Prototype { this: ThisArg::Plain, ..variadic(vec![t.ptr, t.int], Some(t.int)) };
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4 + 4);
}

/// A certain hidden return buffer (a 12-byte aggregate) takes one slot; an
/// unsure one (a member function's 8-byte aggregate) none — lower, never
/// higher than the real end.
#[test]
fn a_hidden_return_buffer_counts_only_when_certain() {
    let t = types(4);
    let p = variadic(vec![t.int], Some(t.big));
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4 + 4);
    let t8 = types(8);
    let p = variadic(vec![t8.int], Some(t8.big));
    assert_eq!(named_args_end(&t8.store, &p, 8), 8 + 8 + 8);
    let mut store = t.store;
    let fields = vec![Field { name: "a".into(), offset: 0, ty: t.int64 }];
    let small = store.intern(Type::Struct { name: "small".into(), size: 8, fields });
    let p = Prototype { this: ThisArg::Plain, ..variadic(vec![t.ptr, t.int], Some(small)) };
    assert_eq!(hidden_return(&store, &p), None);
    assert_eq!(named_args_end(&store, &p, 4), 4 + 4 + 4);
}

/// An unknown type of a known size takes its size; of size 0 a word.
#[test]
fn an_unknown_type_counts_by_its_size() {
    let mut t = types(4);
    let p = variadic(vec![t.unknown8, t.int], Some(t.int));
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 8 + 4);
    let unsized_ = t.store.intern(Type::Unknown { size: 0 });
    let p = variadic(vec![unsized_], Some(t.int));
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4);
}

/// The upper bound of a cdecl prototype without `...`: x86 each stack
/// argument by its word-rounded size, Win64 one slot each; an unsure hidden
/// return buffer counts (over, never under), a certainly absent one does not.
#[test]
fn the_upper_bound_counts_every_cdecl_stack_argument_and_an_unsure_buffer() {
    let t = types(4);
    let plain = |params, ret| Prototype { params, ret, ..Prototype::default() };
    let p = plain(vec![t.int, t.big, t.double], Some(t.int));
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 4 + 12 + 8));
    let t8 = types(8);
    let p = plain(vec![t8.int, t8.big, t8.double], Some(t8.int));
    assert_eq!(named_args_upper_end(&t8.store, &p, 8), Some(8 + 3 * 8));
    let mut store = t.store;
    let fields = vec![Field { name: "a".into(), offset: 0, ty: t.int64 }];
    let small = store.intern(Type::Struct { name: "small".into(), size: 8, fields });
    let p = Prototype { this: ThisArg::Plain, ..plain(vec![t.ptr, t.int], Some(small)) };
    assert_eq!(hidden_return(&store, &p), None);
    assert_eq!(named_args_upper_end(&store, &p, 4), Some(4 + 4 + 4 + 4));
}

/// An argument of unknown size gives no upper bound at all.
#[test]
fn an_argument_of_unknown_size_gives_no_upper_bound() {
    let mut t = types(4);
    let unsized_ = t.store.intern(Type::Unknown { size: 0 });
    let p = Prototype { params: vec![t.int, unsized_], ret: Some(t.int), ..Prototype::default() };
    assert_eq!(named_args_upper_end(&t.store, &p, 4), None);
    let p = Prototype { params: vec![t.unknown8], ret: Some(t.int), ..Prototype::default() };
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 8));
}

/// Win64: an argument of unknown size still takes one 8-byte slot, so the
/// bound stays.
#[test]
fn a_win64_argument_of_unknown_size_takes_one_slot() {
    let mut t = types(8);
    let unsized_ = t.store.intern(Type::Unknown { size: 0 });
    let p = Prototype { params: vec![t.int, unsized_], ret: Some(t.int), ..Prototype::default() };
    assert_eq!(named_args_upper_end(&t.store, &p, 8), Some(8 + 2 * 8));
}

/// x86 fastcall `f(int a, int b, int c)`: `a`, `b` in `ecx`, `edx`, only
/// `c` pushed — both bounds end at `+8`, not `+16`; an `int64` goes on the
/// stack while the registers remain and leaves them to the words after it.
#[test]
fn fastcall_register_arguments_take_no_stack_bytes() {
    let t = types(4);
    let fast = |params| Prototype {
        params,
        ret: Some(t.int),
        convention: CallConv::NearFast,
        ..Prototype::default()
    };
    let p = fast(vec![t.int, t.int, t.int]);
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4);
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 4));
    let p = fast(vec![t.int64, t.int, t.int, t.int]);
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 8 + 4);
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 8 + 4));
    // An aggregate while the registers remain may have taken one: every
    // later word counts as pushed above, none below.
    let p = fast(vec![t.big, t.int]);
    assert_eq!(named_args_end(&t.store, &p, 4), 4);
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 12 + 4));
    // An unsure buffer pointer may take `ecx`: one register left above.
    let p = Prototype { ret: None, ..fast(vec![t.int, t.int, t.int]) };
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4);
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 4 + 4 + 4));
}

/// x86 thiscall `C::f(int a)`: `this` in `ecx`, only `a` pushed — both
/// bounds end at `+8`, not `+12`.
#[test]
fn thiscall_this_takes_no_stack_bytes() {
    let t = types(4);
    let p = Prototype {
        params: vec![t.ptr, t.int],
        ret: Some(t.int),
        convention: CallConv::ThisCall,
        this: ThisArg::Plain,
        ..Prototype::default()
    };
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4);
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 4));
    // The same as a cdecl member: `this` pushed.
    let p = Prototype { convention: CallConv::NearC, ..p };
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 8);
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 8));
}

/// A variadic x86 thiscall `C::log(const char *fmt, ...)`: MSVC makes it
/// cdecl, `this` pushed — `fmt` at `+8`, the `...` from `+12`; `fmt` is
/// placed on the stack, not `this` in `ecx`.
#[test]
fn a_variadic_thiscall_pushes_this() {
    let t = types(4);
    let p = Prototype {
        convention: CallConv::ThisCall,
        this: ThisArg::Plain,
        ..variadic(vec![t.ptr, t.ptr], Some(t.int))
    };
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4 + 4);
    let locs = arg_locations(&t.store, &p, 4).expect("cdecl places every argument");
    assert_eq!(locs, vec![Some(ArgLoc::Stack(4)), Some(ArgLoc::Stack(8))]);
}

/// x86 `void f(__m128 v, const char *fmt, ...)`: `v` in `xmm0`, `fmt` at
/// `+4` — the lower bound counts no stack bytes for `v`, the upper bound
/// (of the same prototype without `...`) its 16.
#[test]
fn an_x86_vector_argument_takes_no_stack_bytes_in_the_lower_bound() {
    let mut t = types(4);
    let fields =
        (0..4).map(|i| Field { name: format!("m{i}"), offset: 4 * i, ty: t.int }).collect();
    let m128 = t.store.intern(Type::Struct { name: "__m128".into(), size: 16, fields });
    let p = variadic(vec![m128, t.ptr], None);
    assert_eq!(named_args_end(&t.store, &p, 4), 4 + 4);
    let p = Prototype { variadic: false, ret: Some(t.int), ..p };
    assert_eq!(named_args_upper_end(&t.store, &p, 4), Some(4 + 16 + 4));
}
