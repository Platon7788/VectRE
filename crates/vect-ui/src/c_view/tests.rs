use super::*;
use crate::view::{CSpan, XrefRow};

fn kinds(line: &str, in_block: bool) -> Vec<(&str, CTok)> {
    let mut v = Vec::new();
    tokenize(line, in_block, &mut v);
    v.into_iter().map(|(s, e, k)| (&line[s..e], k)).collect()
}

#[test]
fn tokens_cover_the_line_and_classify_c() {
    use CTok::*;
    let line = "    if (v1 == 0x10) return sub_140001000(\"a\\\"b\", 'c'); // done";
    let toks = kinds(line, false);
    let joined: String = toks.iter().map(|(t, _)| *t).collect();
    assert_eq!(joined, line, "no gaps, no overlaps");
    for want in [
        ("if", Keyword),
        ("v1", Ident),
        ("0x10", Number),
        ("return", Keyword),
        ("sub_140001000", Ident),
        ("\"a\\\"b\"", Str),
        ("'c'", Str),
        ("(", Punct),
    ] {
        assert!(toks.contains(&want), "{want:?} in {toks:?}");
    }
    assert_eq!(toks.last(), Some(&("// done", Comment)));
    let t = kinds("uint32_t x = KERNEL32.dll!GetProcAddress(a0);", false);
    assert_eq!(t[0], ("uint32_t", Type));
    assert!(t.contains(&("KERNEL32.dll!GetProcAddress", Import)), "{t:?}");
    assert_eq!(kinds("#include <stdint.h>", false), vec![("#include <stdint.h>", Preproc)]);
    assert!(kinds("Foo::Bar(x)", false).contains(&("Foo::Bar", Ident)));
    assert_eq!(kinds("Привет", false).iter().map(|(t, _)| *t).collect::<String>(), "Привет");
}

#[test]
fn block_comments_carry_across_lines() {
    assert!(block_state_after("x = 1; /* open", false));
    assert!(!block_state_after("still */ y = 2;", true));
    assert!(!block_state_after("s = \"/*\";", false), "inside a string");
    assert!(!block_state_after("// /*", false));
    let t = kinds("still */ y", true);
    assert_eq!(t[0], ("still */", CTok::Comment));
}

fn snap() -> FunctionSnapshot {
    let c = "a.exe: 64-bit, decompile of 0x1000 (partial)\n\
                 void f(void) {\n\
                 \x20   g(); /* a\n\
                 \x20   b */\n\
                 }\n\
                 \x20 diagnostics: none\n"
        .to_owned();
    FunctionSnapshot {
        c,
        c_header_lines: 1,
        spans: vec![
            CSpan { line: 2, addrs: vec![0x1010, 0x1005] },
            CSpan { line: 4, addrs: vec![0x1020] },
        ],
        xrefs_to: vec![XrefRow { addr: 0x2000, rva: 0x1000, name: "g".into() }],
        ..FunctionSnapshot::default()
    }
}

#[test]
fn the_model_indexes_lines_addresses_and_states() {
    let m = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &snap(), 0x1000, "f");
    let s = snap();
    assert_eq!(m.line_count(), 5);
    assert!(m.partial, "banner says partial");
    assert_eq!(m.line(&s.c, 0), Some(("void f(void) {", false)));
    assert_eq!(m.line(&s.c, 2), Some(("    b */", true)), "inside the block comment");
    assert_eq!(m.line(&s.c, 4), Some(("  diagnostics: none", false)));
    assert_eq!(m.diag_from, Some(4));
    assert_eq!(m.line_addr(1), Some(0x1005), "the lower span address");
    assert_eq!(m.line_addr(0), None);
    assert_eq!(m.line_of_addr(0x1010), Some(1));
    assert_eq!(m.line_of_addr(0x1012), Some(1), "inside the instruction");
    assert_eq!(m.line_of_addr(0x1020), Some(3));
    assert_eq!(m.line_of_addr(0x4000), None, "outside the function");
    assert_eq!(m.name_addr("g"), Some(0x2000));
    assert_eq!(m.name_addr("f"), Some(0x1000));
}

#[test]
fn lines_link_callees_and_auto_names_and_the_version_moves() {
    let s = snap();
    let m = CModel::new(CKey { image_id: 1, rva: 0, seq: 1 }, &s, 0x1000, "f");
    let xrefs = XrefCache::new();
    let mut comments = BTreeMap::new();
    comments.insert(0x1005u64, "note".to_owned());
    let src = CSource {
        c: &s.c,
        model: &m,
        data_names: None,
        comments: Some(&comments),
        xrefs: &xrefs,
        highlighted: &[2],
        names_version: 1,
        comments_version: 1,
        functions: &[],
        names: crate::listing_source::NameTips::default(),
    };
    let mut line = egui_listing::Line::default();
    src.build_line(1, &mut LineBuilder::new(&mut line));
    let g = line.operands.iter().find(|t| t.text == "g").expect("callee token");
    assert_eq!(g.symbol, Some(SymbolId(0x2000)));
    assert_eq!(line.address, Some(0x1005));
    assert_eq!(line.comment.as_ref().map(|c| c.text.as_str()), Some("note"));
    assert!(src.line_mark(1).is_some() && src.line_mark(0).is_none());
    assert_eq!(src.resolve_symbol("dword_1400A000"), Some(0x1400_A000));
    let v = src.version();
    let renamed = CSource { names_version: 2, ..src };
    assert_ne!(renamed.version(), v, "a rename moves the version");
    let commented = CSource { comments_version: 2, ..renamed };
    assert_ne!(commented.version(), renamed.version(), "a comment moves the version");
}

#[test]
fn the_print_limit_cuts_at_a_line_and_says_so() {
    let mut c = "header\n".to_owned() + &"line of c\n".repeat(100);
    let t = truncate_c(&mut c, 105).expect("over the limit");
    assert_eq!(t.total_lines, 101);
    assert!(t.shown_lines < 101 && c.contains("output truncated"));
    assert!(c.ends_with("*/\n"));
    let mut small = "a\nb\n".to_owned();
    assert_eq!(truncate_c(&mut small, 100), None);
}
