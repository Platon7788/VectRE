use super::*;

fn files(rows: &[(&str, usize)]) -> Vec<(String, usize)> {
    rows.iter().map(|(p, n)| ((*p).to_owned(), *n)).collect()
}

fn allow(rows: &[(&str, usize)]) -> BTreeMap<String, usize> {
    rows.iter().map(|(p, n)| ((*p).to_owned(), *n)).collect()
}

#[test]
fn a_file_at_the_limit_passes_and_one_line_more_must_be_split() {
    let v = check(&files(&[("a.rs", 1000), ("b.rs", 1001), ("c.rs", 10)]), &allow(&[]));
    assert_eq!(v, vec![Violation::Unlisted { path: "b.rs".into(), lines: 1001 }]);
    assert!(v[0].to_string().contains("split it"));
}

#[test]
fn a_listed_file_at_its_cap_passes() {
    assert!(check(&files(&[("a.rs", 1200)]), &allow(&[("a.rs", 1200)])).is_empty());
}

#[test]
fn a_listed_file_past_its_cap_grew() {
    let v = check(&files(&[("a.rs", 1201)]), &allow(&[("a.rs", 1200)]));
    assert_eq!(v, vec![Violation::Grew { path: "a.rs".into(), lines: 1201, cap: 1200 }]);
    assert!(v[0].to_string().contains("grew past its cap"));
}

#[test]
fn a_listed_file_below_its_cap_must_tighten() {
    let v = check(&files(&[("a.rs", 1199)]), &allow(&[("a.rs", 1200)]));
    assert_eq!(v, vec![Violation::Tighten { path: "a.rs".into(), lines: 1199, cap: 1200 }]);
    assert!(v[0].to_string().contains("--tighten"));
}

#[test]
fn a_listed_file_within_the_limit_leaves_the_list() {
    let v = check(&files(&[("a.rs", 900)]), &allow(&[("a.rs", 1200)]));
    assert_eq!(v, vec![Violation::Remove { path: "a.rs".into(), lines: 900 }]);
    let v = check(&files(&[("a.rs", 1000)]), &allow(&[("a.rs", 1200)]));
    assert_eq!(v, vec![Violation::Remove { path: "a.rs".into(), lines: 1000 }]);
}

#[test]
fn a_listed_file_that_is_gone_is_a_stale_entry() {
    let v = check(&files(&[]), &allow(&[("gone.rs", 1200)]));
    assert_eq!(v, vec![Violation::Stale { path: "gone.rs".into() }]);
}

#[test]
fn violations_come_sorted_by_path() {
    let v = check(&files(&[("z.rs", 2000), ("a.rs", 1100)]), &allow(&[("m.rs", 1500)]));
    let paths: Vec<&str> = v.iter().map(key).collect();
    assert_eq!(paths, ["a.rs", "m.rs", "z.rs"]);
}

#[test]
fn the_allowlist_parses_comments_blanks_and_spaces() {
    let text = "# header\n\n  crates/a.rs   1200  # trailing\ncrates/b.rs 1001\n   \n";
    assert_eq!(parse_allow(text), Ok(allow(&[("crates/a.rs", 1200), ("crates/b.rs", 1001)])));
}

#[test]
fn the_allowlist_rejects_duplicates_and_malformed_lines() {
    let dup = parse_allow("a.rs 1200\nb.rs 1100\na.rs 1300\n").unwrap_err();
    assert!(dup.contains(":3:") && dup.contains("duplicate path a.rs"), "{dup}");
    assert!(parse_allow("a.rs\n").unwrap_err().contains("expected"));
    assert!(parse_allow("a.rs 12 13\n").unwrap_err().contains("expected"));
    assert!(parse_allow("a.rs many\n").unwrap_err().contains("max"));
}

#[test]
fn the_rendered_allowlist_parses_back() {
    let a = allow(&[("crates/a.rs", 1200), ("crates/b.rs", 4000)]);
    let text = render_allow(&a);
    assert_eq!(parse_allow(&text), Ok(a));
    let first = text.lines().find(|l| !l.starts_with('#')).unwrap();
    assert_eq!(first, "crates/b.rs 4000", "largest first");
}

#[test]
fn the_walk_skips_target_and_hidden_dirs() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let root =
        std::env::temp_dir().join(format!("vectre-size-guard-{}-{nanos}", std::process::id()));
    let long = "x\n".repeat(2000);
    let put = |rel: &str, text: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    put("crates/k/src/lib.rs", "a\nb\nc");
    put("crates/k/target/x.rs", &long);
    put("crates/k/fuzz/target/y.rs", &long);
    put("crates/k/.hidden/z.rs", &long);
    put("crates/k/fuzz/fuzz_targets/f.rs", "a\n");
    put("crates/k/src/notes.txt", &long);
    put("xtask/src/main.rs", "a\r\nb\r\n");
    put("other/w.rs", &long);
    let got = rust_files(&root);
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(
        got.unwrap(),
        files(&[
            ("crates/k/fuzz/fuzz_targets/f.rs", 1),
            ("crates/k/src/lib.rs", 3),
            ("xtask/src/main.rs", 2),
        ])
    );
}

#[test]
fn path_inside_the_crate_is_refused_outside_or_in_tests_is_allowed() {
    let src = "#[path = \"app_agent.rs\"]\nmod agent;\n";
    assert_eq!(path_violations("crates/u/src/app.rs", src), vec![(1, "app_agent.rs".into())]);
    // Two levels up from `src/` is still the crate.
    let up = "  #[path = \"../../x.rs\"]\nmod x;\n";
    assert_eq!(path_violations("crates/u/src/a/b.rs", up), vec![(1, "../../x.rs".into())]);
    // Another crate's shared fixture.
    let fixture = "#[path = \"../../vect-db/tests/helpers/pe_fixture.rs\"]\nmod pe_fixture;\n";
    assert!(path_violations("crates/vect-ui/src/lib.rs", fixture).is_empty());
    // The fuzz crate borrowing its parent's test helper.
    let fuzz = "#[path = \"../../tests/common/minidump.rs\"]\nmod minidump;\n";
    assert!(path_violations("crates/vect-image/fuzz/src/lib.rs", fuzz).is_empty());
    // Integration tests: any path.
    assert!(
        path_violations("crates/u/tests/t/main.rs", "#[path = \"../common/mod.rs\"]").is_empty()
    );
    // Comments and other attributes are not `#[path]`.
    let other = "// #[path = \"x.rs\"]\n#[pathx = \"y.rs\"]\n#[cfg(test)]\n";
    assert!(path_violations("crates/u/src/lib.rs", other).is_empty());
}

#[test]
fn the_grandfathered_paths_are_sorted_and_unique() {
    let mut sorted = PATH_GRANDFATHERED.to_vec();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, PATH_GRANDFATHERED);
}

/// Боевой тест: дерево репозитория против храповика и правила `#[path]`.
/// Идёт в шаге `tests` `cargo xtask check` (xtask — член воркспейса).
#[test]
fn no_rs_file_over_the_limit() {
    let root = repo_root();
    let files = rust_files(&root).expect("walk crates/ and xtask/");
    assert!(files.len() > 100, "the walk found only {} files", files.len());
    let allow = read_allow(&root).expect("xtask/size_allow.txt");
    let mut errors: Vec<String> = check(&files, &allow).iter().map(ToString::to_string).collect();
    errors.extend(path_check(&root, &files).expect("read sources"));
    assert!(errors.is_empty(), "size guard:\n{}", errors.join("\n"));
}
