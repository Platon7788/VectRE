use super::*;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn entry(mode: &str, path: &str) -> String {
    format!("{mode} blob {SHA}\t{path}\0")
}

#[test]
fn exact_git_modes_and_manifest_inventory() {
    let git = entry("100644", "a/.cargo/config.toml") + &entry("100755", "src/a.rs");
    let actual = tree_paths(git.as_bytes()).unwrap();
    assert_eq!(actual.len(), 2);
    assert_eq!(actual[0], std::path::Path::new("a/.cargo/config.toml"));
    assert_eq!(actual[1], std::path::Path::new("src/a.rs"));
}

#[test]
fn rejects_empty_or_incomplete_trees() {
    assert!(tree_paths(b"").is_err());
    let git = entry("100644", "src/a.rs");
    assert!(tree_paths(&git.as_bytes()[..git.len() - 1]).is_err());
    assert!(tree_paths("garbage\tname\0".as_bytes()).is_err());
    assert!(tree_paths(b"100644 blob x\tsrc/a.rs\0").is_err());
}

#[test]
fn rejects_every_mode_except_tracked_files() {
    for mode in ["120000", "160000", "040000", "100666"] {
        assert!(tree_paths(entry(mode, "src/a.rs").as_bytes()).is_err(), "{mode}");
    }
}

#[test]
fn rejects_nonportable_archive_paths() {
    for name in [
        "",
        "/abs",
        "../escape",
        "./probe",
        "a/../escape",
        "a//b",
        "a/",
        "a\\b",
        "C:/local",
        "data.txt:stream",
        "a/AUX.rs",
        "COM1",
        "a/PrN.Doc",
        "a/NUL .txt",
        "a/CLOCK$.txt",
        "a/file. ",
        "a/tab\tfile",
        "a/.git/x",
        "a/GIT~1/x",
        "a/COM¹.txt",
        "a/Café.rs",
    ] {
        assert!(tree_paths(entry("100644", name).as_bytes()).is_err(), "{name:?}");
    }
}

#[test]
fn refuses_aliases_even_in_ancestor_components() {
    for (a, b) in [
        ("a.rs", "A.rs"),
        ("I/left.rs", "i/right.rs"),
        ("a", "a/child"),
        ("a/child", "a"),
        ("a.rs", "a.rs"),
    ] {
        let git = entry("100644", a) + &entry("100644", b);
        assert!(tree_paths(git.as_bytes()).is_err(), "{a:?} {b:?}");
    }
}

#[test]
fn rev_and_exact_object_name() {
    for bad in ["", "-h", "--", "HEAD x", "HEAD\n", "HEAD\0"] {
        assert!(rev_arg(bad).is_err(), "{bad:?}");
    }
    assert_eq!(rev_arg("HEAD~1").unwrap(), "HEAD~1^{commit}");
    assert_eq!(rev_arg("refs/heads/master").unwrap(), "refs/heads/master^{commit}");
    assert_eq!(parse_oid(format!("{SHA}\n").as_bytes()).unwrap(), SHA);
    assert_eq!(parse_oid(format!("{:064x}\r\n", 1).as_bytes()).unwrap().len(), 64);
    for bad in ["", "HEAD\n", "0101\n", "\n\n"] {
        assert!(parse_oid(bad.as_bytes()).is_err(), "{bad:?}");
    }
    assert!(parse_oid(format!(" {SHA}\n").as_bytes()).is_err());
    assert!(parse_oid(format!("{SHA}\n{SHA}\n").as_bytes()).is_err());
}
