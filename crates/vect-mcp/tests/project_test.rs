//! Overlay имён: `project_open` + rename `sign` → `functions`/`decompile`
//! содержат новое имя.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use common::{call, open, start, text};
use vect_project::Project;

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
        std::env::temp_dir().join(format!("vect-mcp-{}-{n}-{tag}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

struct Guard<'a>(&'a Path);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_sign_then_functions_and_decompile_show_the_overlay_name() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        eprintln!("skipping: {} is not built", exe.display());
        return;
    }
    let pdb = exe.with_extension("pdb");
    let addr = addr_of(&exe, "sign");
    let vectre = temp_vectre("overlay");
    let _g = Guard(&vectre);
    {
        let project = Project::create(&vectre).unwrap();
        let image_id = project.add_image(&exe, Some(&pdb)).unwrap();
        project.rename_function(image_id, addr, "parse_header").unwrap();
    }

    let live = start().await;
    let opened =
        call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() }))
            .await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));

    let image = open(&live, &exe.display().to_string()).await;
    let funcs =
        call(&live, "functions", serde_json::json!({ "image": image, "limit": 100_000 })).await;
    let printed = text(&funcs);
    assert!(printed.contains("parse_header"), "functions overlay missing:\n{printed}");

    let got = call(&live, "decompile", serde_json::json!({ "image": image, "addr": addr })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    let printed = text(&got);
    assert!(printed.contains("parse_header"), "decompile overlay missing:\n{printed}");
}
