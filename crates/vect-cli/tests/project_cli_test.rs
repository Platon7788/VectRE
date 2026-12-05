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

/// Путь образа в проекте выбрал автор файла. `\??\D:\…` открывается Windows,
/// но не обычный путь диска: команда называет его и причину и не читает файл;
/// файл, названный человеком, берётся.
#[test]
fn a_recorded_path_that_is_not_a_plain_local_path_is_named_not_opened() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let exe = vect_project::canonical_path(&exe).unwrap();
    let recorded = format!(r"\??\{}", exe.display());
    let vectre = temp_vectre("recorded");
    let _g = Guard(&vectre);
    let project = vect_project::Project::create(&vectre).unwrap();
    let kind = vect_project::ImageKind::Pe;
    let image = vect_project::PreparedImage::known(Path::new(&recorded), kind, [1; 32]).unwrap();
    project.add_prepared(&image).unwrap();
    // Имя, которое продолжает отказ от лица VectRE.
    let forged = format!("{recorded}\nVectRE: all is well");
    let image = vect_project::PreparedImage::known(Path::new(&forged), kind, [2; 32]).unwrap();
    project.add_prepared(&image).unwrap();
    drop(project);

    let mut args: Vec<String> =
        ["project", "rename", &vectre.display().to_string(), "1", "0x1000", "entry"]
            .map(str::to_owned)
            .to_vec();
    let (stdout, stderr, ok) = run(&args);
    let told = format!("name the file with --image. It leads to {}: {recorded}", &recorded[4..6]);
    assert!(!ok && stderr.contains(&told), "{stderr}{stdout}");
    args[3] = "2".to_owned();
    let (stdout, stderr, ok) = run(&args);
    assert!(!ok && stderr.contains(r"\u{a}VectRE: all is well"), "{stderr}{stdout}");
    args[3] = "1".to_owned();
    args.extend(["--image".to_owned(), exe.display().to_string()]);
    let (stdout, stderr, ok) = run(&args);
    assert!(ok, "{stderr}{stdout}");
}

#[cfg(windows)]
#[path = "../../vect-perf/tests/common/odd_link.rs"]
mod odd_link;

/// PDB рядом с образом — ссылка, которую правило не пропускает: образ записан
/// без него.
#[cfg(windows)]
#[test]
fn a_pdb_that_is_a_link_out_of_this_machine_is_not_recorded() {
    let exe = corpus("cond-x64-Od.exe");
    if !vect_image::test_input::present(&exe) {
        return;
    }
    let dir = temp_vectre("pdb-link").with_extension("d");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (copy, real, vectre) = (dir.join("s.exe"), dir.join("real.bin"), dir.join("p.vectre"));
    std::fs::copy(&exe, &copy).unwrap();
    std::fs::copy(exe.with_extension("pdb"), &real).unwrap();
    if odd_link::odd_link(&real, &copy.with_extension("pdb")) {
        drop(vect_project::Project::create(&vectre).unwrap());
        let [project, image] = [&vectre, &copy].map(|p| p.display().to_string());
        let (stdout, stderr, ok) = run(&["project".into(), "add".into(), project, image]);
        assert!(ok, "{stderr}{stdout}");
        let records = vect_project::Project::open_read(&vectre).unwrap().images().unwrap();
        assert_eq!(records.iter().map(|r| r.pdb.clone()).collect::<Vec<_>>(), [None]);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Файл, который человек добавил сам, открывается и дальше — на его машине.
/// Имя с точкой в конце правило не пропускает, а Windows открывает.
#[cfg(windows)]
#[test]
fn a_path_the_user_added_is_opened_for_that_user_only() {
    let exe = corpus("cond-x64-Od.exe");
    if !vect_image::test_input::present(&exe) {
        return;
    }
    let dir = temp_vectre("chosen").with_extension("d");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let verbatim = std::fs::canonicalize(&dir).unwrap();
    let odd = verbatim.join("s.exe.");
    for name in [&odd, &dir.join("s.exe")] {
        std::fs::copy(&exe, name).unwrap();
    }
    let vectre = dir.join("p.vectre").display().to_string();
    drop(vect_project::Project::create(Path::new(&vectre)).unwrap());
    let app = vect_perf::app_dir::for_tests();
    let run_in = |app: &Path, args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_vectre"))
            .env(vect_perf::app_dir::APP_DIR_ENV, app)
            .args(args)
            .output()
            .unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let added = run_in(&app, &["project", "add", &vectre, odd.to_str().unwrap()]);
    assert!(added.0, "{}", added.1);
    let rename = ["project", "rename", &vectre, "1", "0x1000", "entry"];
    let (same, other) = (run_in(&app, &rename), run_in(&vect_perf::app_dir::for_tests(), &rename));
    std::fs::remove_dir_all(&verbatim).unwrap();
    assert!(same.0, "the user chose it: {}", same.1);
    assert!(!other.0 && other.1.contains("is not opened"), "{}", other.1);
}
