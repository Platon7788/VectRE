//! Тест-таргеты членов воркспейса — по файлам, как их находит cargo
//! (`tests/*.rs`, `tests/*/main.rs`; явных `[[test]]` и `autotests` у нас
//! нет, и это проверяется).
//!
//! Нужны `check` (TGT-1): шаг `tests` — один `cargo test --workspace` с
//! явным списком `--test` (всё, кроме ворот и замеров), а не по `-p` на
//! крейт. Объединение фич cargo зависит от выбранных пакетов: у каждого
//! `-p` свой набор фич общих зависимостей (`serde/rc`, `smallvec/serde`,
//! `prof-core/*` …), а значит свой хэш почти каждого юнита графа — четыре
//! шага `tests-*` пересобирали граф четыре раза (место в `target` и минуты).
//! Ограда списков (RV-A) тоже стоит на этом списке.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, bail};

/// Крейт (имя каталога = имя пакета) → его тест-таргеты.
pub fn by_crate(root: &Path) -> anyhow::Result<BTreeMap<String, BTreeSet<String>>> {
    let mut dirs: Vec<_> = fs::read_dir(root.join("crates"))
        .context("crates/")?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("Cargo.toml").is_file())
        .collect();
    dirs.push(root.join("xtask"));
    let mut out = BTreeMap::new();
    for dir in dirs {
        let name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let manifest = fs::read_to_string(dir.join("Cargo.toml"))
            .with_context(|| format!("{}", dir.join("Cargo.toml").display()))?;
        if !manifest.contains(&format!("name = \"{name}\"")) {
            bail!("{}: package name differs from the directory", dir.display());
        }
        if manifest.contains("[[test]]") || manifest.contains("autotests") {
            bail!("{name}: explicit test targets — teach xtask/src/test_targets.rs about them");
        }
        let mut targets = BTreeSet::new();
        if let Ok(entries) = fs::read_dir(dir.join("tests")) {
            for p in entries.flatten().map(|e| e.path()) {
                let Some(stem) = p.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
                    continue;
                };
                if p.extension().is_some_and(|e| e == "rs")
                    || (p.is_dir() && p.join("main.rs").is_file())
                {
                    targets.insert(stem);
                }
            }
        }
        out.insert(name, targets);
    }
    Ok(out)
}

/// Имена всех тест-таргетов воркспейса (одно имя бывает у двух крейтов —
/// `--test <имя>` при `--workspace` берёт оба).
pub fn names(root: &Path) -> anyhow::Result<BTreeSet<String>> {
    Ok(by_crate(root)?.into_values().flatten().collect())
}
