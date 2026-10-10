//! `vectre search` на строках и байтах корпуса.

use std::path::{Path, PathBuf};

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("corpus")
        .join("build")
        .join(name)
}

fn addr_of(exe: &Path, name: &str) -> u64 {
    let image = vect_image::Image::open(&std::fs::read(exe).unwrap()).unwrap();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    vect_symbols::pdb_functions(&pdb, image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name} is not in the pdb of {}", exe.display()))
        .addr
}

fn run(args: &[String]) -> (String, String, bool) {
    let out =
        vect_perf::app_dir::test_command(env!("CARGO_BIN_EXE_vectre")).args(args).output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

#[test]
fn search_string_and_hex_find_hello_world() {
    let exe = corpus("strings-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let path = exe.display().to_string();
    let (stdout, stderr, ok) = run(&[
        "search".into(),
        path.clone(),
        "--mode".into(),
        "string".into(),
        "hello, world".into(),
    ]);
    assert!(ok, "string search: {stderr}");
    assert!(stdout.contains("hits (string \"hello, world\")"), "{stdout}");
    assert!(stdout.contains("ascii  hello, world"), "{stdout}");
    let addr = stdout
        .lines()
        .find_map(|l| {
            let l = l.trim_start();
            if !l.contains("hello, world") {
                return None;
            }
            u64::from_str_radix(l.trim_start_matches("0x").split_whitespace().next()?, 16).ok()
        })
        .unwrap_or_else(|| panic!("addr of hello, world:\n{stdout}"));

    let hex = "68656c6c6f2c20776f726c64";
    let (stdout, stderr, ok) =
        run(&["search".into(), path.clone(), "--mode".into(), "hex".into(), hex.into()]);
    assert!(ok, "hex search: {stderr}");
    assert!(stdout.contains(&format!("{addr:#018x}")), "hex hit {addr:#x}:\n{stdout}");

    let (stdout, stderr, ok) =
        run(&["search".into(), path, "--mode".into(), "pattern".into(), "68 65 ?? 6c 6f".into()]);
    assert!(ok, "pattern search: {stderr}");
    assert!(stdout.contains(&format!("{addr:#018x}")), "pattern hit {addr:#x}:\n{stdout}");
}

#[test]
fn search_name_and_insn_of_my_strlen() {
    let exe = corpus("strings-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let path = exe.display().to_string();
    let strlen = addr_of(&exe, "my_strlen");
    let (stdout, stderr, ok) =
        run(&["search".into(), path.clone(), "--mode".into(), "name".into(), "my_strlen".into()]);
    assert!(ok, "name search: {stderr}");
    assert!(stdout.contains(&format!("{strlen:#018x}")), "name:\n{stdout}");

    let (stdout, stderr, ok) = run(&[
        "search".into(),
        path.clone(),
        "--mode".into(),
        "insn".into(),
        "ret".into(),
        "--addr".into(),
        format!("{strlen:#x}"),
    ]);
    assert!(ok, "insn search: {stderr}");
    assert!(stdout.contains("hits (insn \"ret\")"), "{stdout}");
    assert!(stdout.contains("ret"), "{stdout}");

    let (stdout, stderr, ok) = run(&[
        "search".into(),
        path,
        "--mode".into(),
        "insn".into(),
        "ret".into(),
        "--addr".into(),
        format!("{:#x}", vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap().base()),
    ]);
    assert!(!ok, "base is not a function:\n{stdout}");
    assert!(stderr.contains("is not a function in"), "{stderr}");
}

#[test]
fn search_comment_does_not_invent_d_comments() {
    let exe = corpus("strings-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let (stdout, stderr, ok) = run(&[
        "search".into(),
        exe.display().to_string(),
        "--mode".into(),
        "comment".into(),
        "hello".into(),
    ]);
    assert!(ok, "comment search: {stderr}");
    assert!(stdout.contains("0 hits (comment \"hello\")"), "{stdout}");
}
