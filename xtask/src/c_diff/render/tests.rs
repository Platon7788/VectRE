use super::*;
use crate::c_diff::snapshot;

fn image(id: u8, pdb: u8, src: &str) -> ImageDump {
    ImageDump {
        pe_sha256: [id; 32],
        pdb_sha256: [pdb; 32],
        rows: snapshot::parse_export(src).unwrap(),
    }
}

fn one(image: ImageDump) -> BTreeMap<String, ImageDump> {
    BTreeMap::from([("own-x86-Od".into(), image)])
}

fn emit(old: &BTreeMap<String, ImageDump>, new: &BTreeMap<String, ImageDump>) -> String {
    let mut out = Vec::new();
    write_diff(old, new, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn diff_empty_if_all_exported_data_unchanged() {
    let frames =
        "//@ 0x10 done=true\nint a;\n//@ 0x20 done=false\n//! Deferred 0x20: body absent\n";
    assert!(emit(&one(image(1, 2, frames)), &one(image(1, 2, frames))).is_empty());
}

#[test]
fn diff_sorted_changed_functions_and_exact_lines() {
    let old = "//@ 0x30 done=true\nint a;\n//@ 0x10 done=true\nreturn a + b;\n";
    let new = "//@ 0x10 done=true\nreturn (a + b);\n//@ 0x30 done=false\nint a;\n//! Deferred 0x30: no result\n";
    let out = emit(&one(image(1, 2, old)), &one(image(1, 2, new)));
    assert!(out.find("0x10").unwrap() < out.find("0x30").unwrap(), "{out}");
    assert!(out.contains("[parens]"), "{out}");
    assert!(out.contains("-return a + b;\n+return (a + b);"), "{out}");
    assert!(out.contains("-done=true\n+done=false"), "{out}");
    assert!(out.contains("+//! Deferred 0x30: no result"), "{out}");
}

#[test]
fn diff_never_treats_replaced_pe_address_as_same_function() {
    let frames = "//@ 0x10 done=true\nint a;\n";
    let replacement = emit(&one(image(1, 2, frames)), &one(image(3, 2, frames)));
    assert!(replacement.contains("fixture replaced"), "{replacement}");
    assert!(replacement.contains("function removed own-x86-Od 0x10"), "{replacement}");
    assert!(replacement.contains("function added own-x86-Od 0x10"), "{replacement}");
    let sidecar = emit(&one(image(1, 2, frames)), &one(image(1, 3, frames)));
    assert!(sidecar.contains("PDB differs for own-x86-Od"), "{sidecar}");
    assert!(
        !sidecar.contains("function added") && !sidecar.contains("function removed"),
        "{sidecar}"
    );
}
