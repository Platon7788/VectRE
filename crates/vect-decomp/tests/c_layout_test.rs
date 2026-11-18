//! Byte layout and unsafe type evidence, independent of printer golden text.
use vect_decomp::high::{AliasClass, ExprKind, HighFunc, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, Param, ParamLoc, Region, Return, Signature, Structured,
    ValueKind, emit_c,
};
use vect_ir::OpCode;
use vect_types::{Field, Type, TypeId, TypeStore};

fn field(name: &str, offset: u32, ty: TypeId) -> Field {
    Field { name: name.into(), offset, ty }
}

fn read(store: &TypeStore, offset: u32, size: u16, bits: u32) -> vect_decomp::Decompiled {
    let ptr = (bits / 8) as u16;
    let mut high = HighFunc::empty();
    let p =
        high.intern_var("p".into(), TypeHint::Pointer { size: ptr }, VarOrigin::Param { index: 0 });
    let base = high.intern(ExprKind::Var(p));
    let off = high.intern(ExprKind::Const { value: u64::from(offset), size: ptr });
    let addr =
        high.intern(ExprKind::Op { code: OpCode::IntAdd, args: [base, off].into(), size: ptr });
    let val = high.intern(ExprKind::Load { addr, size, class: AliasClass::Unknown });
    let widened = high.intern(ExprKind::Op {
        code: OpCode::IntZExt,
        args: [val].into_iter().collect(),
        size: ptr,
    });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(widened) }));
    let mut sig = Signature::bottom(&Abi::for_bits(bits));
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: i64::from(ptr) },
        kind: ValueKind::Int,
        size: ptr,
        confidence: Confidence::Confirmed,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: ptr, confidence: Confidence::Confirmed });
    emit_c(&high, &st, &sig, 0x401000, bits, Some(store))
}

fn artifact(name: &str, c: &vect_decomp::Decompiled) {
    if let Some(root) = std::env::var_os("VECTRE_C_QUALITY_ARTIFACTS") {
        let root = std::path::PathBuf::from(root).join("layouts");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(format!("{name}.c")), &c.text).unwrap();
        std::fs::write(root.join(format!("{name}.diagnostics")), format!("{:?}", c.diagnostics))
            .unwrap();
    }
}

#[test]
fn signed_members_preserve_load_bits_before_zero_extension() {
    for bits in [32, 64] {
        for size in [1, 2, 4] {
            let mut s = TypeStore::new();
            let int = s.intern(Type::Int { signed: true, size });
            s.intern(Type::Struct {
                name: "T_0".into(),
                size: u32::from(size),
                fields: vec![field("value", 0, int)],
            });
            let c = read(&s, 0, size, bits);
            assert!(c.text.contains(&format!("(uint{}_t)(a0->value)", size * 8)), "{}", c.text);
            assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
            artifact(&format!("signed-{bits}-{size}"), &c);
        }
    }
}

#[test]
fn a_union_selects_the_member_matching_the_access_width() {
    let mut s = TypeStore::new();
    let byte = s.intern(Type::Int { signed: true, size: 1 });
    let word = s.intern(Type::Int { signed: true, size: 4 });
    s.intern(Type::Union {
        name: "T_0".into(),
        size: 4,
        fields: vec![field("byte", 0, byte), field("word", 0, word)],
    });
    let c = read(&s, 0, 4, 64);
    assert!(c.text.contains("union T_0"), "{}", c.text);
    assert!(c.text.contains("a0->word"), "{}", c.text);
    assert!(!c.text.contains("a0->byte"), "{}", c.text);
    assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
    artifact("union-width", &c);
}

#[test]
fn anonymous_unions_are_distinct_and_defined_before_the_packed_parent() {
    let mut s = TypeStore::new();
    let byte = s.intern(Type::Int { signed: false, size: 1 });
    let word = s.intern(Type::Int { signed: false, size: 4 });
    let quad = s.intern(Type::Int { signed: false, size: 8 });
    let parent = s.intern(Type::Unknown { size: 0 });
    let imm = s.intern(Type::Union {
        name: "<unnamed-tag>".into(),
        size: 8,
        fields: vec![field("imm8", 0, byte), field("imm64", 0, quad)],
    });
    let disp = s.intern(Type::Union {
        name: "<unnamed-tag>".into(),
        size: 4,
        fields: vec![field("disp8", 0, byte), field("disp32", 0, word)],
    });
    s.set(
        parent,
        Type::Struct {
            name: "T_0".into(),
            size: 37,
            fields: vec![
                field("len", 0, byte),
                field("imm", 21, imm),
                field("disp", 29, disp),
                field("flags", 33, word),
            ],
        },
    );
    let c = read(&s, 33, 4, 64);
    assert!(!c.text.contains("<unnamed-tag>"), "{}", c.text);
    for id in [imm, disp] {
        let pos = c.text.find(&format!("union __vect_type_{} {{", id.0)).unwrap();
        assert!(pos < c.text.find("struct T_0 {").unwrap());
    }
    assert!(c.text.contains("sizeof(struct T_0) == 37"), "{}", c.text);
    assert!(c.text.contains("offsetof(struct T_0, imm) == 21"), "{}", c.text);
    assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
    artifact("packed-anonymous", &c);
}

#[test]
fn pointer_cycles_arrays_and_opaque_pointees_have_valid_declarators() {
    for bits in [32, 64] {
        let mut s = TypeStore::new();
        let word = s.intern(Type::Int { signed: false, size: 4 });
        let parent = s.intern(Type::Unknown { size: 0 });
        let node_ptr = s.intern(Type::Ptr { pointee: parent, size: (bits / 8) as u16 });
        let array = s.intern(Type::Array { elem: word, count: Some(3) });
        let array_ptr = s.intern(Type::Ptr { pointee: array, size: (bits / 8) as u16 });
        let opaque = s.intern(Type::Unknown { size: 7 });
        let opaque_ptr = s.intern(Type::Ptr { pointee: opaque, size: (bits / 8) as u16 });
        let ptr = bits / 8;
        s.set(
            parent,
            Type::Struct {
                name: "T_0".into(),
                size: 4 + ptr * 3,
                fields: vec![
                    field("value", 0, word),
                    field("next", 4, node_ptr),
                    field("array", 4 + ptr, array_ptr),
                    field("opaque", 4 + ptr * 2, opaque_ptr),
                ],
            },
        );
        let c = read(&s, 0, 4, bits);
        assert!(c.text.contains("uint32_t (*array)[3]"), "{}", c.text);
        assert!(c.text.contains("uint8_t (*opaque)[7]"), "{}", c.text);
        assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
        artifact(&format!("declarators-{bits}"), &c);
    }
}

#[test]
fn illegal_and_duplicate_member_names_are_safe_and_deterministic() {
    let mut s = TypeStore::new();
    let word = s.intern(Type::Int { signed: false, size: 4 });
    s.intern(Type::Struct {
        name: "T_0".into(),
        size: 16,
        fields: vec![
            field("int", 0, word),
            field("same", 4, word),
            field("same", 8, word),
            field("__vect_pad_0", 12, word),
        ],
    });
    let c = read(&s, 0, 4, 64);
    for i in 0..4 {
        assert!(c.text.contains(&format!("uint32_t __vect_field_{i};")), "{}", c.text);
    }
    assert_eq!(c.text, read(&s, 0, 4, 64).text);
    artifact("member-names", &c);
}

#[test]
fn invalid_layouts_keep_raw_accesses_with_a_diagnostic() {
    for scenario in ["overlap", "out-of-bounds", "cycle", "unknown", "union-offset"] {
        let mut s = TypeStore::new();
        let word = s.intern(Type::Int { signed: false, size: 4 });
        let parent = s.intern(Type::Unknown { size: 0 });
        let other = match scenario {
            "cycle" => parent,
            "unknown" => s.intern(Type::Unknown { size: 0 }),
            _ => word,
        };
        let fields = vec![
            field("value", 0, word),
            field("other", if scenario == "overlap" { 2 } else { 4 }, other),
        ];
        let ty = if scenario == "union-offset" {
            Type::Union { name: "T_0".into(), size: 8, fields }
        } else {
            Type::Struct {
                name: "T_0".into(),
                size: if scenario == "out-of-bounds" { 6 } else { 8 },
                fields,
            }
        };
        s.set(parent, ty);
        let c = read(&s, 0, 4, 64);
        assert!(!c.text.contains("a0->value"), "{}", c.text);
        assert!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::PdbTypes),
            "{scenario}: {}",
            c.text
        );
        assert!(c.text.contains("uint8_t __vect_storage["), "{}", c.text);
        artifact(&format!("invalid-{scenario}"), &c);
    }
}

#[test]
fn an_x86_wide_integer_signature_is_an_explicit_partial_boundary() {
    let mut high = HighFunc::empty();
    let value = high.intern(ExprKind::Const { value: 0x1234_5678_ABCD_EF01, size: 8 });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(value) }));
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed });
    let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
    assert!(
        c.diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::Refusal && d.message.contains("wide integer")),
        "{}",
        c.text
    );
    artifact("partial-x86-wide-return", &c);
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 8,
        confidence: Confidence::Confirmed,
    });
    // An eight-byte stack parameter is ABI-exact as `uint64_t`: cdecl lays it
    // out in the same two stack slots.
    let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
    assert!(!c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
    assert!(c.text.contains("uint64_t a0"), "{}", c.text);
}

#[test]
fn inferred_wide_x86_contracts_remain_partial_until_native_width_is_selected() {
    let mut high = HighFunc::empty();
    let value = high.intern(ExprKind::Const { value: 17, size: 4 });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(value) }));
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Hypothesis });
    let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
    // Hypothesis is not evidence for a complete EDX:EAX return contract.
    // Selecting an EAX-only observation must be explicit at the caller.
    assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
    assert!(c.diagnostics.is_empty(), "{c:?}");
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Reg(Abi::for_bits(32).fastcall_args[0]),
        kind: ValueKind::Int,
        size: 8,
        confidence: Confidence::Hypothesis,
    });
    let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
    assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
    sig.params[0].size = 4;
    let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
    assert!(c.diagnostics.is_empty(), "{c:?}");
}

/// `luaL_Reg { const char *name; lua_CFunction func; }`: TPI gives a function
/// pointer as a pointer to `Unknown { size: 0 }` (`LF_PROCEDURE`). It is still
/// a pointer-sized field — `void *func` — and the layout stays representable.
#[test]
fn a_function_pointer_field_is_a_void_pointer_and_keeps_the_layout() {
    for bits in [32, 64] {
        let ptr = (bits / 8) as u16;
        let mut s = TypeStore::new();
        let ch = s.intern(Type::Int { signed: true, size: 1 });
        let name = s.intern(Type::Ptr { pointee: ch, size: ptr });
        let function = s.intern(Type::Unknown { size: 0 });
        let func = s.intern(Type::Ptr { pointee: function, size: ptr });
        let func_ptr = s.intern(Type::Ptr { pointee: func, size: ptr });
        s.intern(Type::Struct {
            name: "T_0".into(),
            size: u32::from(ptr) * 3,
            fields: vec![
                field("name", 0, name),
                field("func", u32::from(ptr), func),
                field("table", u32::from(ptr) * 2, func_ptr),
            ],
        });
        let c = read(&s, 0, ptr, bits);
        assert!(c.text.contains("    void *func;\n"), "{}", c.text);
        assert!(c.text.contains("    void **table;\n"), "{}", c.text);
        assert!(c.text.contains("int8_t *name;"), "{}", c.text);
        assert!(c.text.contains("a0->name"), "{}", c.text);
        assert!(!c.text.contains("__vect_storage"), "{}", c.text);
        assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
        artifact(&format!("function-pointer-{bits}"), &c);
    }
}

/// `union Value { GCObject *gc; void *p; lua_CFunction f; ... }` inside
/// `TValue`: the function-pointer member no longer makes the union — and every
/// aggregate holding it — byte storage.
#[test]
fn a_union_with_a_function_pointer_member_and_its_parent_are_representable() {
    let mut s = TypeStore::new();
    let byte = s.intern(Type::Int { signed: false, size: 1 });
    let quad = s.intern(Type::Int { signed: true, size: 8 });
    let double = s.intern(Type::Float { size: 8 });
    let void = s.intern(Type::Void);
    let p = s.intern(Type::Ptr { pointee: void, size: 8 });
    let function = s.intern(Type::Unknown { size: 0 });
    let f = s.intern(Type::Ptr { pointee: function, size: 8 });
    let value = s.intern(Type::Union {
        name: "Value".into(),
        size: 8,
        fields: vec![
            field("p", 0, p),
            field("f", 0, f),
            field("i", 0, quad),
            field("n", 0, double),
            field("ub", 0, byte),
        ],
    });
    s.intern(Type::Struct {
        name: "T_0".into(),
        size: 16,
        fields: vec![field("value_", 0, value), field("tt_", 8, byte)],
    });
    let c = read(&s, 8, 1, 64);
    assert!(c.text.contains("union Value {\n    void *p;\n    void *f;\n"), "{}", c.text);
    assert!(c.text.contains("union Value value_;"), "{}", c.text);
    assert!(c.text.contains("a0->tt_"), "{}", c.text);
    assert!(c.text.contains("offsetof(struct T_0, tt_) == 8"), "{}", c.text);
    assert!(!c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::PdbTypes), "{}", c.text);
    artifact("union-function-pointer", &c);
}
