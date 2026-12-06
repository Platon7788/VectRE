use super::*;

#[test]
fn pe32_bit_transfer_checks_the_value_at_the_address() {
    let c = "double f(int flag, uint64_t a2) {
    double v1;
    if (flag) {
        v1 = 0.0;
    }
    return __vect_pe32_raw_IAB(a2, __vect_pe32_bits_at(&v1));
}
";
    assert_eq!(undefined_reads(c), Ok(vec![UndefinedRead { name: "v1".into(), line: 6 }]));
    let initialized = c.replace("double v1;", "double v1 = 0.0;");
    assert_eq!(undefined_reads(&initialized), Ok(vec![]));
    for other in ["take_address", "not__vect_pe32_bits_at"] {
        let address_only = c.replace("__vect_pe32_bits_at", other);
        assert_eq!(undefined_reads(&address_only), Ok(vec![]));
    }
}

#[test]
fn exact_vector_zero_fill_defines_only_its_bounded_byte_range_on_all_paths() {
    let c = "uint32_t f(void) {
    uint8_t __vect_frame_s_m32[24];
    memset(__vect_frame_s_m32 + 4, 0, 16);
    return __vect_frame_load4(__vect_frame_s_m32, 4);
}
";
    assert!(names(c).is_empty());
    for offset in [0, 20] {
        let outside = c.replace(
            "load4(__vect_frame_s_m32, 4)",
            &format!("load4(__vect_frame_s_m32, {offset})"),
        );
        assert_eq!(names(&outside).len(), 4);
    }
    let conditional = c.replace("f(void)", "f(uint32_t a0)").replace(
        "    memset(__vect_frame_s_m32 + 4, 0, 16);",
        "    if (a0) {\n        memset(__vect_frame_s_m32 + 4, 0, 16);\n    }",
    );
    assert_eq!(names(&conditional).len(), 4);
    for wrong in ["+ 9, 0, 16", "+ 18446744073709551615, 0, 16", "+ 4, 0, a0", "+ 4, a0, 16"] {
        let malformed = c.replace("+ 4, 0, 16", wrong);
        assert!(matches!(undefined_reads(&malformed), Err(CheckSkip::Unparsed { .. })));
    }
}

#[test]
fn frame_reads_require_each_byte_to_be_defined_on_every_path() {
    let c = "uint32_t f(uint32_t a0) {
    uint8_t __vect_frame_s_m8[4];
    __vect_frame_store1(__vect_frame_s_m8, 0, 170);
    if (a0) {
        __vect_frame_store2(__vect_frame_s_m8, 1, 0);
    }
    return __vect_frame_load4(__vect_frame_s_m8, 0);
}
";
    let reads = names(c);
    assert_eq!(reads, ["__vect_frame_s_m8[1]", "__vect_frame_s_m8[2]", "__vect_frame_s_m8[3]"]);
    let defined = c.replace(
        "    __vect_frame_store1(__vect_frame_s_m8, 0, 170);",
        "    __vect_frame_store4(__vect_frame_s_m8, 0, 0);\n    __vect_frame_store1(__vect_frame_s_m8, 0, 170);",
    );
    assert!(names(&defined).is_empty());
}

#[test]
fn frame_store_reads_its_value_before_defining_destination_bytes() {
    let c = "uint32_t f(void) {
    uint8_t __vect_frame_s_m8[4];
    __vect_frame_store4(__vect_frame_s_m8, 0, __vect_frame_load4(__vect_frame_s_m8, 0));
    return __vect_frame_load4(__vect_frame_s_m8, 0);
}
";
    assert_eq!(names(c).len(), 4);
}

fn names(text: &str) -> Vec<String> {
    undefined_reads(text).expect("checked").into_iter().map(|r| r.name).collect()
}

/// reborn `0x10001A32` до CS-0 (VERIFY-1 RED): `v26 = v24` на NULL-пути.
const RED_A32: &str = "#include <stdint.h>
uint32_t sub_10001A32(uint32_t a0, uint32_t a1, uint32_t a2) {
    uint32_t v24;
    uint32_t v26;
    uint32_t v31;
    uint32_t v42;
    uint32_t s_m8;
    uint32_t s4 = a2;
    s_m8 = (uint32_t)(a0);
    if ((uint8_t)(s4 == 0)) {
        s_m8 = 0;
        v26 = v24;
    } else {
        v26 = (uint32_t)(s4);
        v31 = (uint32_t)(*(uint32_t *)((uint32_t)((uint32_t)(v26) + (uint32_t)28)));
        s_m8 = (uint32_t)(v31);
    }
    v42 = (uint32_t)(s_m8);
    return v42;
}
";

#[test]
fn red_a32_reads_entry_eax() {
    let r = undefined_reads(RED_A32).unwrap();
    assert_eq!(r, vec![UndefinedRead { name: "v24".into(), line: 12 }]);
}

#[test]
fn both_arms_define() {
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    if (a0) {
        v1 = 1;
    } else {
        v1 = 2;
    }
    return v1;
}
";
    assert!(names(t).is_empty());
}

#[test]
fn one_arm_defines() {
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    if (a0) {
        v1 = 1;
    }
    return v1;
}
";
    assert_eq!(names(t), ["v1"]);
}

#[test]
fn loop_body_may_not_run() {
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    while ((a0 != 0)) {
        v1 = a0;
        a0 = (a0 - 1);
    }
    return v1;
}
";
    assert_eq!(names(t), ["v1"]);
}

#[test]
fn do_while_runs_once_and_break_exits() {
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    uint32_t v2;
    do {
        v1 = a0;
        if (a0) {
            break;
        }
        v2 = v1;
    } while (v2);
    return v1;
}
";
    assert!(names(t).is_empty());
}

#[test]
fn goto_back_and_labels() {
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    goto L_2;
L_1:
    return v1;
L_2:
    v1 = a0;
    goto L_1;
}
";
    assert!(names(t).is_empty());
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    if (a0) {
        goto L_1;
    }
    v1 = a0;
L_1:
    return v1;
}
";
    assert_eq!(names(t), ["v1"]);
}

#[test]
fn switch_without_default_skips_the_body() {
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    switch (a0) {
        case 0:
            v1 = 1;
            break;
        case 1:
            v1 = 2;
            break;
    }
    return v1;
}
";
    assert_eq!(names(t), ["v1"]);
    let with_default = t.replace("        case 1:\n", "        default:\n");
    assert!(names(&with_default).is_empty());
}

#[test]
fn undeclared_slot_is_undefined_even_when_written() {
    let t = "void f(uint32_t a0) {
    s0 = 268998608;
    return;
}
";
    assert_eq!(names(t), ["s0"]);
}

#[test]
fn initialized_declarations_fields_and_unreachable() {
    let t = "#include <stdint.h>
uint64_t __vect_fs_base(void);
struct T { uint32_t v9; };
uint32_t f(struct T *a0) {
    uint64_t v7 = __vect_fs_base();
    uint32_t s4 = a0;
    uint32_t v9;
    v9 = (a0->v9 + s4 + v7);
    return v9;
    v9 = v3;
}
";
    assert!(names(t).is_empty());
}

#[test]
fn for_step_and_comments() {
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    uint32_t v2;
    v1 = 0;
    for (v1; (v1 < a0); v2) {
        v2 = (v1 + 1);
    }
    /* tail ABI arguments unresolved */ return ((uint32_t (*)(void))v1)();
}
";
    assert!(names(t).is_empty());
}

#[test]
fn unknown_line_is_not_a_pass() {
    let t = "uint32_t f(uint32_t a0) {
    weird stuff here
}
";
    assert!(matches!(undefined_reads(t), Err(CheckSkip::Unparsed { line: 2, .. })));
    assert_eq!(undefined_reads("#include <stdint.h>\n/* empty */\n"), Err(CheckSkip::NoFunction));
}

#[test]
fn constant_conditions() {
    // `while (16)` — выход только по `break`.
    let t = "uint64_t f(uint64_t a0) {
    uint64_t v15;
    while (16) {
        v15 = a0;
        if ((uint8_t)(a0 == 0)) {
            break;
        }
    }
    return v15;
}
";
    assert!(names(t).is_empty());
    let t = "uint64_t f(uint64_t a0) {
    uint64_t v1;
    do {
        v1 = a0;
    } while (0);
    if ((uint8_t)(0)) {
        return a0;
    }
    return v1;
}
";
    assert!(names(t).is_empty());
}

/// Унарный `&` — адрес слота, не чтение его значения; бинарный `&` — чтение.
#[test]
fn address_of_is_not_a_read() {
    let t = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    uint32_t s_m16;
    sub_1((uint32_t)&s_m16);
    v1 = (uint32_t)(a0 & s_m16);
    return v1;
}
";
    assert_eq!(names(t), vec!["s_m16".to_owned()]);
    let t = "uint32_t f(uint32_t a0) {
    uint32_t s_m16;
    sub_1((uint32_t)&s_m16);
    return a0;
}
";
    assert!(names(t).is_empty());
}

/// A frame array whose address `&a[d]` is a call argument (the printer's
/// note) and whose declaration names the frame top it reaches has bytes
/// `[d, top)` defined after that call statement, on the paths through it.
#[test]
fn an_array_passed_to_a_call_is_defined_after_the_call_on_paths_through_it() {
    let c = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    uint8_t __vect_frame_s_m40[8];
    uint8_t __vect_frame_s_m24[24]; /* frame top: 0 */
    v1 = g((uint64_t)&__vect_frame_s_m24[4] /* may be written by callee */);
    return __vect_frame_load4(__vect_frame_s_m24, 4) + __vect_frame_load4(__vect_frame_s_m24, 20);
}
";
    assert!(names(c).is_empty(), "{:?}", names(c));
    // Below the escaped byte: not reached through the pointer.
    let below = c.replace("load4(__vect_frame_s_m24, 4)", "load4(__vect_frame_s_m24, 0)");
    assert_eq!(names(&below).len(), 4);
    // No declared top, or a top past the array: nothing defined.
    for decl in
        ["uint8_t __vect_frame_s_m24[24];", "uint8_t __vect_frame_s_m24[24]; /* frame top: 8 */"]
    {
        let unbounded = c.replace("uint8_t __vect_frame_s_m24[24]; /* frame top: 0 */", decl);
        assert_eq!(names(&unbounded).len(), 8, "{decl}");
    }
    // A top below the escaped byte defines nothing either.
    let low = c.replace("/* frame top: 0 */", "/* frame top: -24 */");
    assert_eq!(names(&low).len(), 8);
    // Not a call argument (no note): an assigned address defines nothing.
    let stored = c.replace(" /* may be written by callee */", "");
    assert_eq!(names(&stored).len(), 8);
    // The read in the same statement precedes the callee.
    let same = c.replace(
        "/* may be written by callee */);",
        "/* may be written by callee */, __vect_frame_load4(__vect_frame_s_m24, 4));",
    );
    assert_eq!(names(&same).len(), 4);
    // The neighbouring array and a byte past the extent stay undefined.
    let other = c.replace("load4(__vect_frame_s_m24, 4)", "load4(__vect_frame_s_m40, 0)");
    assert_eq!(names(&other).len(), 4);
    let past = c.replace("load4(__vect_frame_s_m24, 20)", "load4(__vect_frame_s_m24, 22)");
    assert_eq!(names(&past), ["__vect_frame_s_m24"]);
    // In a branch or a loop body that may not run: undefined after it.
    for (open, close) in [("if (a0) {", "}"), ("while (a0) {", "}")] {
        let guarded = c.replace("    v1 = g(", &format!("    {open}\n        v1 = g("));
        let guarded = guarded.replacen("callee */);\n", &format!("callee */);\n    {close}\n"), 1);
        assert_eq!(names(&guarded).len(), 8, "{guarded}");
    }
    // Read inside the loop after the call: defined there.
    let in_loop = "uint32_t f(uint32_t a0) {
    uint32_t v1;
    uint8_t __vect_frame_s_m24[24]; /* frame top: 0 */
    while (a0) {
        v1 = g((uint64_t)&__vect_frame_s_m24[0] /* may be written by callee */);
        a0 = __vect_frame_load4(__vect_frame_s_m24, 0);
    }
    return a0;
}
";
    assert!(names(in_loop).is_empty(), "{:?}", names(in_loop));
}

/// Only a call that is the whole statement defines the bytes behind
/// `&a[d]`: under `&&`, `||` or `?:` it may not run, nested in another call
/// or expression it is no statement-level call — the bytes stay undefined.
/// The same holds for an explicit `written by callee: N bytes` note.
#[test]
fn an_array_passed_to_a_call_that_may_not_run_stays_undefined() {
    let decl = "    uint8_t __vect_frame_s_m24[24]; /* frame top: 0 */";
    let reads =
        "__vect_frame_load4(__vect_frame_s_m24, 4) + __vect_frame_load4(__vect_frame_s_m24, 20)";
    let with = |stmt: &str| {
        format!(
            "uint32_t f(uint32_t a0) {{\n    uint32_t v1;\n{decl}\n    {stmt}\n    return {reads};\n}}\n"
        )
    };
    for note in ["/* may be written by callee */", "/* written by callee: 4 bytes */"] {
        let arg = format!("(uint64_t)&__vect_frame_s_m24[4] {note}");
        // The statement-level call: defined (positive control).
        let whole = with(&format!("v1 = g({arg});"));
        assert!(names(&whole).is_empty(), "{whole}\n{:?}", names(&whole));
        let plain = with(&format!("g(a0, {arg});"));
        assert!(names(&plain).is_empty(), "{plain}\n{:?}", names(&plain));
        for stmt in [
            format!("v1 = a0 && g({arg});"),
            format!("v1 = a0 || g({arg});"),
            format!("v1 = a0 ? g({arg}) : 0;"),
            format!("v1 = a0 ? 0 : g({arg});"),
            format!("v1 = h(g({arg}));"),
            format!("v1 = g({arg}) + 1;"),
            format!("v1 = g(a0 ? {arg} : 0);"),
        ] {
            let c = with(&stmt);
            assert_eq!(names(&c).len(), 8, "{c}");
        }
    }
}

#[test]
fn a_parameter_assigned_anywhere_in_the_body_is_reported() {
    let c = "uint32_t f(uint32_t a0, uint32_t a1) {
    uint32_t v3;
    uint32_t s8 = a1;
    v3 = a0;
    while (1) {
        if (v3 < 100) {
            a0 = v3 + 1;
        }
        break;
    }
    s8 = a0;
    return s8;
}
";
    let writes = parameter_writes(c).unwrap();
    assert_eq!(writes, [ParameterWrite { name: "a0".into(), line: 7 }]);
    // A local copy of a parameter, a slot initialised from one and reads are
    // no writes.
    assert!(parameter_writes(&c.replace("            a0 = v3 + 1;\n", "")).unwrap().is_empty());
    assert!(matches!(parameter_writes("/* empty */\n"), Err(CheckSkip::NoFunction)));
}

/// A `double aN_f` parameter is read through the `uint64_t aN` its entry
/// declaration makes: that declaration is no write, a later `aN = …` is.
#[test]
fn a_float_parameter_assigned_after_its_entry_bits_is_reported() {
    let c = "uint64_t f(double a0_f, uint64_t a1) {
    uint64_t a0 = __vect_f64_to_bits(a0_f);
    uint64_t v3;
    v3 = a0 + a1;
    a0 = v3;
    return a0;
}
";
    let writes = parameter_writes(c).unwrap();
    assert_eq!(writes, [ParameterWrite { name: "a0".into(), line: 5 }]);
    // The entry declaration alone assigns nothing.
    assert!(parameter_writes(&c.replace("    a0 = v3;\n", "")).unwrap().is_empty());
    // A local initialised the same way from no header `double` is no
    // parameter: `a2_f` is not in the header.
    let local = c.replace("    a0 = v3;\n", "").replace(
        "    uint64_t v3;\n",
        "    uint64_t v3;\n    uint64_t a2 = __vect_f64_to_bits(a2_f);\n    a2 = v3;\n",
    );
    assert!(parameter_writes(&local).unwrap().is_empty());
}

/// A frame of 30 KB whose address thousands of calls are given
/// (`Engine.dll` 0x20705690: 39 s).
#[test]
fn a_call_defines_a_large_array_at_once() {
    let call = "    f((uint32_t)&__vect_frame_s_m30000[8] /* may be written by callee */);\n";
    let array = "    uint8_t __vect_frame_s_m30000[30000]; /* frame top: 0 */\n";
    let load = "    h(__vect_frame_load4(__vect_frame_s_m30000, 6));\n";
    let text = format!("void g() {{\n{array}{}{load}}}\n", call.repeat(8000));
    let started = std::time::Instant::now();
    assert_eq!(names(&text), ["__vect_frame_s_m30000[6]", "__vect_frame_s_m30000[7]"]);
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}
