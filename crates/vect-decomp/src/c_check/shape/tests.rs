use super::*;

fn corpus(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/src").join(name);
    std::fs::read_to_string(path).unwrap()
}

fn counters(s: &CShape) -> [usize; 8] {
    [
        s.logical_and,
        s.logical_or,
        s.ternary,
        s.for_loops,
        s.while_loops,
        s.do_loops,
        s.if_depth,
        s.gotos,
    ]
}

#[test]
fn corpus_manual_control_oracles_distinguish_every_count() {
    for (file, names, expected) in [
        (
            "cond.c",
            ["classify", "both_or_neither", "nested"],
            [[0, 0, 0, 0, 0, 0, 3, 0], [2, 1, 0, 0, 0, 0, 1, 0], [0, 0, 0, 0, 0, 0, 2, 0]],
        ),
        (
            "loops.c",
            ["count_down", "collatz", "grid"],
            [[0, 0, 0, 0, 0, 1, 0, 0], [1, 0, 0, 0, 1, 0, 1, 0], [0, 0, 0, 2, 0, 0, 1, 0]],
        ),
        (
            "goto.c",
            ["with_cleanup", "find_pair", "retry"],
            [[0, 0, 0, 0, 0, 0, 1, 2], [0, 0, 0, 2, 0, 0, 1, 1], [1, 0, 0, 0, 0, 0, 1, 1]],
        ),
    ] {
        let text = corpus(file);
        let got = c_function_shapes(&text, &names).unwrap();
        for (name, want) in names.into_iter().zip(expected) {
            assert_eq!(counters(&got[name]), want, "{file}:{name}");
        }
    }
}

#[test]
fn dangling_else_and_do_while_tail_are_bound_to_their_own_statement() {
    let text = "
int f(int a, int b, int c) {
    if (a) if (b) do hit(); while (b && c); else if (c) goto end;
    while (c) { if (a) break; }
end:
    return a ? b : c;
}";
    let shape = c_function_shapes(text, &["f"]).unwrap()["f"];
    assert_eq!(counters(&shape), [1, 0, 1, 0, 1, 1, 3, 1]);
}

#[test]
fn comments_literals_directives_and_non_functions_do_not_contribute() {
    let text = r#"
#pragma message("if (?) goto &&")
#define NOISE if (q) \
    while (1)
static int f(int);
struct Data { int a; };
struct Data item = { 0 };
static int other(int x) { if (x) return f(x); return 0; }
static int
f(int n)
{
    const char *s = "if \" /* && ?: // for { }";
    char c = '\'';
    /* do while && */
    // if goto ||
    n &= (c == '?' ? n : 0);
    return n || *s;
}
"#;
    let shape = c_function_shapes(text, &["f"]).unwrap()["f"];
    assert_eq!(counters(&shape), [0, 1, 1, 0, 0, 0, 0, 0]);
    assert!(matches!(c_function_shapes(text, &["item"]), Err(CShapeError::MissingFunction(_))));
}

#[test]
fn nested_case_ternary_does_not_consume_the_label_colon() {
    let text = "int f(int a) { switch(a) { case 1 ? 2 : 3: if(a) goto end; default: a++; } end: return a; }";
    let shape = c_function_shapes(text, &["f"]).unwrap()["f"];
    assert_eq!(counters(&shape), [0, 0, 1, 0, 0, 0, 1, 1]);
}

#[test]
fn missing_ambiguous_and_unfinished_bodies_are_not_zero_shapes() {
    assert_eq!(
        c_function_shapes("int f(void);", &["f"]),
        Err(CShapeError::MissingFunction("f".into()))
    );
    assert_eq!(
        c_function_shapes("int f(void) { return 0; } int f(void) { return 1; }", &["f"]),
        Err(CShapeError::DuplicateFunction("f".into())),
    );
    assert!(matches!(
        c_function_shapes("int f(void) { if (1) return 0;", &["f"]),
        Err(CShapeError::Syntax { .. })
    ));
}

#[test]
fn printed_readability_counts_only_main_body_objects_casts_and_plain_copies() {
    let text = "
typedef unsigned long Mword;
static int helper(int v) { int z = (int)v; return z; }
uint32_t sub_401000(uint64_t a0) {
    struct Pair *p = (struct Pair *)a0;
    uint64_t x = a0;
    uint32_t y;
    uint8_t frame[32];
    Mword z;
    y = (uint32_t)(x & 1);
    y = x;
    if (y) { uint64_t inner = x; y = (Mword)a0; }
    return ((uint32_t (__cdecl *)(uint64_t))x)(a0);
}";
    let got = c_printed_shape(text, "sub_401000").unwrap();
    assert_eq!(got.readability, CReadability { casts: 4, locals: 6, copies: 3 });
    assert_eq!(got.shape, c_function_shapes(text, &["sub_401000"]).unwrap()["sub_401000"]);
}

#[test]
fn printed_grouping_and_type_queries_are_not_casts_or_copies() {
    let text = "
uint64_t f(uint64_t a0) {
    uint64_t v;
    struct Word { uint32_t lo; } s = {0};
    v = (a0);
    v = s.lo;
    return sizeof(uint64_t) + _Alignof(uint64_t) + (v != 0 ? 1 : 0);
}";
    let got = c_printed_shape(text, "f").unwrap();
    assert_eq!(got.readability, CReadability { casts: 0, locals: 2, copies: 1 });
    assert_eq!(got.shape.ternary, 1);
}

#[test]
fn printed_for_binding_leaves_scope_even_with_an_unbraced_body() {
    let text = "
typedef int T;
void f(int a) {
    T v = a;
    for (int T = a; a; --a) if (a) a = T;
    v = (T)a;
}";
    let got = c_printed_shape(text, "f").unwrap();
    assert_eq!(got.readability, CReadability { casts: 1, locals: 2, copies: 3 });
}

#[test]
fn printed_object_name_binds_after_its_own_declarator() {
    let prefix = "typedef uint32_t T; uint32_t f(uint32_t a) ";
    for body in ["{ uint32_t v = (T)a, T = 0; return v; }", "{ uint32_t T[(T)a]; return 0; }"] {
        let c = format!("{prefix}{body}");
        assert_eq!(c_printed_shape(&c, "f").unwrap().readability.casts, 1, "{c}");
    }
}
