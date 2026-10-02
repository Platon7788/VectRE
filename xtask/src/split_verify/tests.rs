use super::*;

fn src(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files.iter().map(|(p, t)| ((*p).to_owned(), (*t).to_owned())).collect()
}

const BASE: &str = r#"
//! The module.
use std::fmt;

/// A thing.
pub struct Thing { a: u32 }

impl Thing {
    /// Makes one.
    pub fn new() -> Self { Self { a: 1 } }

    fn helper(&self) -> u32 { self.a + 1 }
}

impl fmt::Debug for Thing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "T") }
}

#[cfg(test)]
fn only_in_tests() {}

/// Unit tests.
#[cfg(test)]
mod tests {
    //! Tests of the thing.
    use super::*;

    fn fixture() -> Thing { Thing::new() }

    #[test]
    fn it_works() { assert_eq!(fixture().helper(), 2); }
}
"#;

#[test]
fn a_move_between_files_is_identical() {
    let root = r#"
//! The module.
use std::fmt;
mod part;
/// Unit tests.
#[cfg(test)]
mod tests;

/// A thing.
pub struct Thing { a: u32 }

impl Thing {
    /// Makes one.
    pub fn new() -> Self { Self { a: 1 } }
}

#[cfg(test)]
fn only_in_tests() {}
"#;
    let part = r#"
//! Helpers and Debug.
use super::*;

impl Thing {
    fn helper(&self) -> u32 {
        self.a + 1
    }
}

impl fmt::Debug for Thing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "T")
    }
}
"#;
    let tests = r#"
//! Tests of the thing.
use super::*;

fn fixture() -> Thing { Thing::new() }

#[test]
fn it_works() { assert_eq!(fixture().helper(), 2); }
"#;
    let r = compare(
        &src(&[("a.rs", BASE)]),
        &src(&[("a.rs", root), ("a/part.rs", part), ("a/tests.rs", tests)]),
    )
    .unwrap();
    assert!(r.is_pure_move(), "{r:?}");
    // struct, new, helper, Debug impl + its fmt, only_in_tests, fixture, it_works.
    assert_eq!(r.identical, 8);
    assert!(r.visibility.is_empty());
    assert_eq!(r.new_docs, ["a/part.rs: «Helpers and Debug.»"]);
}

#[test]
fn a_body_change_is_removed_plus_added() {
    let changed = BASE.replace("self.a + 1", "self.a + 2");
    let r = compare(&src(&[("a.rs", BASE)]), &src(&[("a.rs", &changed)])).unwrap();
    assert!(!r.is_pure_move());
    assert_eq!(r.removed, ["fn <impl Thing>::helper (a.rs)"]);
    assert_eq!(r.added, ["fn <impl Thing>::helper (a.rs)"]);
}

#[test]
fn a_doc_change_is_a_change() {
    let changed = BASE.replace("/// Makes one.", "/// Makes two.");
    let r = compare(&src(&[("a.rs", BASE)]), &src(&[("a.rs", &changed)])).unwrap();
    assert_eq!(r.removed, ["fn <impl Thing>::new (a.rs)"]);
}

#[test]
fn a_visibility_change_is_listed_but_identical() {
    let changed = BASE.replace("fn helper(&self)", "pub(super) fn helper(&self)");
    let r = compare(&src(&[("a.rs", BASE)]), &src(&[("b.rs", &changed)])).unwrap();
    assert!(r.is_pure_move(), "{r:?}");
    assert_eq!(r.visibility, ["fn <impl Thing>::helper: private -> pub (super) (a.rs -> b.rs)"]);
}

#[test]
fn a_cfg_is_part_of_the_key() {
    let changed = BASE.replace("#[cfg(test)]\nfn only_in_tests", "fn only_in_tests");
    let r = compare(&src(&[("a.rs", BASE)]), &src(&[("a.rs", &changed)])).unwrap();
    assert_eq!(r.removed, ["fn only_in_tests [cfg (test)] (a.rs)"]);
    assert_eq!(r.added, ["fn only_in_tests (a.rs)"]);
}

#[test]
fn a_lost_module_doc_or_item_is_removed() {
    let changed = BASE
        .replace("    //! Tests of the thing.\n", "")
        .replace("    fn fixture", "    fn _x() {}\n    fn fixture");
    let r = compare(&src(&[("a.rs", BASE)]), &src(&[("a.rs", &changed)])).unwrap();
    assert_eq!(r.removed, ["module doc «Tests of the thing.» (a.rs)"]);
    assert_eq!(r.added, ["fn _x (a.rs)"]);
}

#[test]
fn a_duplicated_item_is_added() {
    let dup = r#"
impl Thing {
    fn helper(&self) -> u32 { self.a + 1 }
}
"#;
    let r = compare(&src(&[("a.rs", BASE)]), &src(&[("a.rs", BASE), ("b.rs", dup)])).unwrap();
    assert_eq!(r.added, ["fn <impl Thing>::helper (b.rs)"]);
    assert!(r.removed.is_empty());
}

#[test]
fn a_source_that_does_not_parse_is_an_error() {
    let err = compare(&src(&[("a.rs", "fn (")]), &src(&[])).unwrap_err();
    assert!(err.to_string().contains("parse a.rs"), "{err}");
}

#[test]
fn an_include_path_is_resolved_from_its_file() {
    let base = "const F: &str = include_str!(\"../tests/f.json\");\n";
    let moved = "const F: &str = include_str!(\"../../tests/f.json\");\n";
    let r = compare(&src(&[("x/src/g.rs", base)]), &src(&[("x/src/g/tests.rs", moved)])).unwrap();
    assert!(r.is_pure_move(), "{r:?}");
    assert_eq!(r.identical, 1);
    // The same literal from the new place is another file.
    let r = compare(&src(&[("x/src/g.rs", base)]), &src(&[("x/src/g/tests.rs", base)])).unwrap();
    assert_eq!(r.removed, ["const F (x/src/g.rs)"]);
    assert_eq!(r.added, ["const F (x/src/g/tests.rs)"]);
}

#[test]
fn a_trailing_comma_from_rustfmt_is_not_a_change() {
    let flat =
        "fn f<T: Clone>(a: u32, b: T) -> Vec<(u32, T)> where T: Copy { g(a, b); vec![(a, b)] }\n";
    let wrapped = "fn f<T: Clone,>(\n    a: u32,\n    b: T,\n) -> Vec<(u32, T,)>\nwhere\n    T: Copy,\n{\n    g(\n        a,\n        b,\n    );\n    vec![(a, b),]\n}\n";
    let r = compare(&src(&[("a.rs", flat)]), &src(&[("b.rs", wrapped)])).unwrap();
    assert!(r.is_pure_move(), "{r:?}");
    let one = "fn f(a: u32) { g(a) }\n";
    let one_wrapped = "fn f(\n    a: u32,\n) {\n    g(\n        a,\n    )\n}\n";
    let r = compare(&src(&[("a.rs", one)]), &src(&[("b.rs", one_wrapped)])).unwrap();
    assert!(r.is_pure_move(), "{r:?}");
}

#[test]
fn a_one_element_tuple_keeps_its_comma() {
    let tuple = "const T: (u32,) = (1,);\nfn f() { let (x,) = (1,); }\n";
    let paren = "const T: (u32) = (1);\nfn f() { let (x) = (1); }\n";
    let r = compare(&src(&[("a.rs", tuple)]), &src(&[("a.rs", paren)])).unwrap();
    assert_eq!(r.removed, ["const T (a.rs)", "fn f (a.rs)"]);
}
