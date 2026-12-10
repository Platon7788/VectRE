//! W1: `vectre triage` печатает те же строки, что MCP `triage`
//! (`vect_image::triage::rows::render`).

use std::path::Path;

fn corpus(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

#[test]
fn the_cli_prints_the_shared_rows() {
    let path = corpus("calls-x64-O2.exe");
    let out = vect_perf::app_dir::test_command(env!("CARGO_BIN_EXE_vectre"))
        .args(["triage", &path])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let image = vect_image::Image::open_path(Path::new(&path)).unwrap();
    let rows = vect_image::triage::of_file(&image, Path::new(&path)).unwrap().rows();
    let want =
        format!("{path}: triage of the file on disk\n{}", vect_image::triage::rows::render(&rows));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), want);
}
