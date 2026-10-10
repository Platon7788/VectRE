//! `vectre xrefs` на функции корпуса, у которой есть прямой `call`.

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
fn xrefs_of_busy_lists_callers_and_callees() {
    let exe = corpus("calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let busy = addr_of(&exe, "busy");
    let one = addr_of(&exe, "one");
    let two = addr_of(&exe, "two");
    let four = addr_of(&exe, "four");
    let main = addr_of(&exe, "main");
    let (stdout, stderr, ok) =
        run(&["xrefs".into(), exe.display().to_string(), format!("{busy:#x}")]);
    assert!(ok, "exit failure: {stderr}");
    assert!(stdout.starts_with(&format!("code xrefs of {busy:#x}\n")), "{stdout}");
    assert!(stdout.contains("  from ("), "{stdout}");
    assert!(stdout.contains("  to ("), "{stdout}");
    assert!(stdout.contains(&format!("{one:#018x}")), "to one:\n{stdout}");
    assert!(stdout.contains(&format!("{two:#018x}")), "to two:\n{stdout}");
    assert!(stdout.contains(&format!("{four:#018x}")), "to four:\n{stdout}");
    assert!(stdout.contains(&format!("{main:#018x}")), "from main:\n{stdout}");
}

#[test]
fn xrefs_of_a_non_function_is_an_error() {
    let exe = corpus("calls-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let image = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
    let base = image.base();
    let (stdout, stderr, ok) =
        run(&["xrefs".into(), exe.display().to_string(), format!("{base:#x}")]);
    assert!(!ok, "base is not a function:\n{stdout}");
    assert!(stderr.contains(&format!("{base:#x} is not a function in")), "{stderr}");
}
