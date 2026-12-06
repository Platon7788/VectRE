use std::path::PathBuf;

use super::*;

fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("inventory-{}-{name}", std::process::id()));
    fs::create_dir(&root).unwrap();
    root
}

fn pair(root: &Path) -> PathBuf {
    let build = root.join("corpus/build");
    fs::create_dir_all(&build).unwrap();
    fs::write(build.join("owned-test_1.exe"), b"abc").unwrap();
    fs::write(build.join("owned-test_1.pdb"), b"hello").unwrap();
    build
}

fn hex(text: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
fn exact_pairs_bind_both_bytes_and_ignore_unrelated_build_outputs() {
    let source = scratch("pairs");
    let build = pair(&source);
    fs::write(build.join("unrelated.obj"), b"").unwrap();
    let pairs = fixtures(&source).unwrap();
    let expected = Fixture {
        pe_sha256: hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        pdb_sha256: hex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"),
    };
    assert_eq!(pairs, BTreeMap::from([("owned-test_1".to_owned(), expected)]));
    fs::write(build.join("owned-test_1.pdb"), b"HELLO").unwrap();
    assert_ne!(pairs, fixtures(&source).unwrap());
}

#[test]
fn missing_mates_wrong_case_and_nonregular_selection_fail() {
    let source = scratch("inventory_errors");
    let build = pair(&source);
    fs::write(build.join("stray.pdb"), b"orphan").unwrap();
    assert!(fixtures(&source).unwrap_err().contains("unpaired"));
    fs::remove_file(build.join("stray.pdb")).unwrap();
    fs::write(build.join("extra.EXE"), b"wrong case").unwrap();
    assert!(fixtures(&source).unwrap_err().contains("extension"));
    fs::remove_file(build.join("extra.EXE")).unwrap();
    fs::create_dir(build.join("directory.pdb")).unwrap();
    assert!(fixtures(&source).unwrap_err().contains("regular file"));
    assert!(fixtures(Path::new("relative")).unwrap_err().contains("absolute"));
}

#[test]
fn plain_capture_and_report_must_cover_the_same_nonempty_fixture_set() {
    let root = scratch("capture");
    let _build = pair(&root);
    let expected = fixtures(&root).unwrap();
    let texts = root.join("text");
    fs::create_dir(&texts).unwrap();
    let one = texts.join("owned-test_1.c");
    let report = "образ функций с C done\nowned-test_1.exe 1 1 1\nитого 1 1 1\n";
    assert!(read_capture(&expected, &texts, report).err().unwrap().contains("missing"));
    fs::write(&one, "//@ 0x401000 done=true\nint f(void) { return 1; }\n").unwrap();
    let rows = read_capture(&expected, &texts, report).unwrap();
    let image = &rows["owned-test_1"];
    assert_eq!(image.pe_sha256, expected["owned-test_1"].pe_sha256);
    assert_eq!(image.pdb_sha256, expected["owned-test_1"].pdb_sha256);
    assert!(image.rows[&0x401000].done);
    assert!(read_capture(&BTreeMap::new(), &texts, report).is_err());
    assert!(read_capture(&expected, &texts, "performance log only\n").is_err());
    let counts = "образ функций\nowned-test_1.exe 2 2 2\nитого 2 2 2\n";
    assert!(read_capture(&expected, &texts, counts).err().unwrap().contains("coverage"));
    assert!(read_capture(&expected, &texts, &report.replace("owned-test_1", "extra")).is_err());
    fs::write(texts.join("extra.c"), b"stale").unwrap();
    assert!(read_capture(&expected, &texts, report).err().unwrap().contains("extra"));
    fs::remove_file(texts.join("extra.c")).unwrap();
    fs::write(&one, "//@ 0x401000 done=true\nint f(void) { return 1; }").unwrap();
    assert!(read_capture(&expected, &texts, report).err().unwrap().contains("final newline"));
}

#[test]
fn bounded_file_reader_rejects_empty_or_larger_than_limit() {
    let root = scratch("size");
    let p = root.join("output");
    fs::write(&p, b"abc").unwrap();
    assert_eq!(read_bounded(&p, 3).unwrap(), b"abc");
    assert!(read_bounded(&p, 2).unwrap_err().contains("size"));
    fs::write(&p, b"").unwrap();
    assert!(read_bounded(&p, 2).unwrap_err().contains("size"));
}
