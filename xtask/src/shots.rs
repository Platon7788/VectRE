//! `cargo xtask shots [--batch <имя>] [<сцена>...]` — снимки экрана UI без
//! окна (`vect_ui::shots`) в `target/shots/<имя>/<сцена>.png`.
//!
//! Имя по умолчанию — текущая ветка git. Сцены по умолчанию — все
//! (`vect_ui::shots::SCENES`). Сборка debug: снимок не мера скорости.
//! `TMP`/`TEMP` прогона — `target/tmp`, каталог приложения — свой
//! (`app_dir`): ни C:, ни `%LOCALAPPDATA%\VectRE` снимки не трогают.
//! `VECTRE_SHOTS_SOFTWARE=1` — рисовать программным адаптером (WARP).

use std::process::Command;

use anyhow::{Context, bail};

use crate::corpus::repo_root;

pub fn shots(args: &[String]) -> anyhow::Result<()> {
    let root = repo_root();
    let mut batch: Option<String> = None;
    let mut scenes: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--batch" {
            batch = Some(it.next().context("--batch needs a name")?.clone());
        } else if a.starts_with('-') {
            bail!("unknown option {a:?}; usage: cargo xtask shots [--batch <name>] [<scene>...]");
        } else {
            scenes.push(a.clone());
        }
    }
    let batch = match batch {
        Some(b) => b,
        None => current_branch(&root)?,
    };
    if batch.is_empty() || batch.contains(['/', '\\', ':']) || batch.contains("..") {
        bail!("--batch {batch:?}: a plain directory name, please");
    }
    let out = root.join("target").join("shots").join(&batch);
    let tmp = root.join("target").join("tmp");
    std::fs::create_dir_all(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    let app_dir = crate::app_dir::RunAppDir::new();
    let status = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(&root)
        .args(["test", "-p", "vect-ui", "--test", "shots", "--", "--ignored", "--nocapture"])
        .env("VECTRE_SHOTS_OUT", &out)
        .env("VECTRE_SHOTS_SCENES", scenes.join(","))
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .env(crate::app_dir::ENV, app_dir.path())
        .status()
        .context("run cargo test")?;
    if !status.success() {
        bail!("shots failed ({status})");
    }
    println!("shots: {}", out.display());
    Ok(())
}

fn current_branch(root: &std::path::Path) -> anyhow::Result<String> {
    let out = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .context("git rev-parse")?;
    if !out.status.success() {
        bail!("git rev-parse failed; pass --batch <name>");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().replace('/', "-"))
}
