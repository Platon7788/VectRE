use super::*;

#[test]
fn rows_are_sorted_and_body_bytes_and_diagnostics_are_kept() {
    let export = concat!(
        "//@ 0x42 done=false\n",
        "//@ 0x9 done=true\n",
        "#include <stdint.h>\n",
        "\n",
        "int f(void) { \n",
        "\tput(\"//! not a frame\");\n",
        "}\n",
        "//! Refusal 0x9: warning \n",
        "  continuation inside an exporter diagnostic\n",
        "\n",
        "//! PdbTypes 0x0: \n",
        "last continuation\n",
        "//@ 0xa done=false\n",
        "//! BudgetExhausted 0xa: no text\n",
    );
    let rows = parse_export(export).unwrap();
    assert_eq!(rows, parse_export(&export.replace('\n', "\r\n")).unwrap());
    assert_eq!(rows.keys().copied().collect::<Vec<_>>(), [0x9, 0xa, 0x42]);
    assert_eq!(
        rows[&0x9],
        FunctionText {
            done: true,
            body: ["#include <stdint.h>", "", "int f(void) { ", "\tput(\"//! not a frame\");", "}"]
                .map(str::to_owned)
                .to_vec(),
            diagnostics: [
                "//! Refusal 0x9: warning ",
                "  continuation inside an exporter diagnostic",
                "",
                "//! PdbTypes 0x0: ",
                "last continuation",
            ]
            .map(str::to_owned)
            .to_vec(),
        }
    );
    assert!(!rows[&0x42].done);
    assert!(rows[&0x42].body.is_empty() && rows[&0x42].diagnostics.is_empty());
    assert!(rows[&0xa].body.is_empty());
    assert_eq!(rows[&0xa].diagnostics, ["//! BudgetExhausted 0xa: no text"]);
}

#[test]
fn preserves_an_empty_line_as_distinct_from_an_empty_body() {
    let rows = parse_export("//@ 0x0 done=false\n//@ 0x1 done=false\n\n").unwrap();
    assert!(rows[&0].body.is_empty());
    assert_eq!(rows[&1].body, [""]);
    assert_eq!(rows[&1].diagnostics, [] as [&str; 0]);
}

#[test]
fn rejects_missing_or_incomplete_framing() {
    for (input, message) in [
        ("", "no function frames"),
        ("old heading\n//@ 0x9 done=false\n", "line 1"),
        ("//! Refusal 0x9: orphan\n", "line 1"),
        ("//@ 0x1 done=true", "final newline"),
        ("//@ 0x1 done=true\nbody", "final newline"),
        ("//@ 0x1 done=true\n//! Refusal 0x1: unfinished", "final newline"),
        ("//@ 0x1 done=true\n//@ 0x1 done=false\n", "duplicate function"),
        ("//@ 0x1 done=true\n//@\n", "line 2"),
        ("//@ 0x1 done=true\n//!\n", "line 2"),
        ("//@ 0x1 done=true\n//! Refusal no-addr: what\n", "line 2"),
        ("//@ 0x1 done=true\n//! Refusal 0x1:\n", "line 2"),
        ("//@ 0x1 done=true\nx\ry\n", "line 2"),
        ("//@ 0x1 done=true\nx\0y\n", "line 2"),
    ] {
        let error = parse_export(input).expect_err(input);
        assert!(error.contains(message), "{error:?} lacks {message:?} for {input:?}");
    }
}

#[test]
fn rejects_noncanonical_addresses_and_done_flags() {
    for frame in [
        "//@ 0X1 done=true\n",
        "//@ 0x done=true\n",
        "//@ 0x001 done=true\n",
        "//@ 0xA done=true\n",
        "//@ 0x+1 done=true\n",
        "//@ 0x10000000000000000 done=true\n",
        "//@ 0x1 done=True\n",
        "//@ 0x1 done=\n",
        "//@ 0x1 done=1\n",
        "//@ 0x1 done=true extra\n",
        "//@ 0x1  done=true\n",
        "//@\t0x1 done=true\n",
    ] {
        assert!(parse_export(frame).is_err(), "accepted noncanonical frame {frame:?}");
    }
    assert!(parse_export("//@ 0xffffffffffffffff done=false\n").unwrap().contains_key(&u64::MAX));
}
