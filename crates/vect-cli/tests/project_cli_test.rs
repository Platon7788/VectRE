//! `vectre project` и overlay имён в `functions`/`decompile`.
//!
//! Pin стадии D: rename `sign` → новое имя видно в тексте обеих подкоманд,
//! когда проект открыт через `--project`. Без проекта CLI как раньше.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name)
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

fn temp_vectre(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("vect-cli-{}-{n}-{tag}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

struct Guard<'a>(&'a Path);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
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
fn rename_sign_then_functions_and_decompile_show_the_overlay_name() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let pdb = exe.with_extension("pdb");
    let addr = addr_of(&exe, "sign");
    let vectre = temp_vectre("overlay");
    let _g = Guard(&vectre);
    let exe_s = exe.display().to_string();
    let pdb_s = pdb.display().to_string();
    let proj = vectre.display().to_string();
    let hex = format!("{addr:#x}");

    let (stdout, stderr, ok) = run(&["project".into(), "new".into(), proj.clone()]);
    assert!(ok, "project new: {stderr}{stdout}");

    let (stdout, stderr, ok) =
        run(&["project".into(), "add".into(), proj.clone(), exe_s.clone(), "--pdb".into(), pdb_s]);
    assert!(ok, "project add: {stderr}{stdout}");

    let (stdout, stderr, ok) = run(&[
        "project".into(),
        "rename".into(),
        proj.clone(),
        "1".into(),
        hex.clone(),
        "parse_header".into(),
    ]);
    assert!(ok, "project rename: {stderr}{stdout}");

    {
        let image = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
        let rva = vect_project::annotation_key(addr, image.base());
        let stored = vect_project::Project::open(&vectre).unwrap();
        assert_eq!(stored.name_of(1, rva).unwrap().as_deref(), Some("parse_header"));
        assert_eq!(stored.name_of(1, addr).unwrap(), None, "overlay key is RVA, not PDB VA");
    }

    let (stdout, stderr, ok) =
        run(&["functions".into(), exe_s.clone(), "--project".into(), proj.clone()]);
    assert!(ok, "functions --project: {stderr}");
    assert!(stdout.contains("parse_header"), "functions overlay missing:\n{stdout}");

    let (stdout, stderr, ok) = run(&["decompile".into(), exe_s, hex, "--project".into(), proj]);
    assert!(ok, "decompile --project: {stderr}");
    assert!(stdout.contains("parse_header"), "decompile overlay missing:\n{stdout}");
}
