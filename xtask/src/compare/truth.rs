//! Правда о функциях из PDB (процедуры, публичные символы, модули корпуса).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use vect_symbols::{PdbFunction, pdb_functions, pdb_modules, pdb_public_functions};

use crate::corpus::repo_root;

// ── правда из PDB ──────────────────────────────────────────────────────────

/// Что известно о функциях из PDB.
pub struct Truth {
    /// Все процедуры; у бинаря не из корпуса — вместе с публичными
    /// символами-функциями (PDB с сервера символов Microsoft почти целиком из
    /// них: у notepad64 49 процедур против 467 публичных символов).
    pub all: Vec<PdbFunction>,
    /// Только модули корпуса (`cond.obj`, `l*.obj` lua, ловушки), если бинарь
    /// из корпуса; иначе `None`.
    pub corpus: Option<Vec<PdbFunction>>,
    /// Сколько из `all` пришло из публичных символов (без длин).
    pub publics: usize,
}

impl Truth {
    pub fn read(exe: &Path, pdb: &Path, base: u64) -> anyhow::Result<Truth> {
        let bytes = fs::read(pdb).with_context(|| pdb.display().to_string())?;
        let mut all = pdb_functions(&bytes, base)?;
        let corpus_objects = corpus_objects(exe);
        let mut publics = 0;
        if corpus_objects.is_none() {
            let known: BTreeSet<u64> = all.iter().map(|f| f.addr).collect();
            let extra: Vec<PdbFunction> = pdb_public_functions(&bytes, base)?
                .into_iter()
                .filter(|f| !known.contains(&f.addr))
                .collect();
            publics = extra.len();
            all.extend(extra);
            all.sort_by_key(|f| f.addr);
        }
        let corpus = corpus_objects.map(|objects| {
            let mut v: Vec<PdbFunction> = pdb_modules(&bytes, base)
                .unwrap_or_default()
                .into_iter()
                .filter(|m| objects.contains(&module_file(&m.name)))
                .flat_map(|m| m.functions)
                .collect();
            v.sort_by_key(|f| f.addr);
            v.dedup_by_key(|f| f.addr);
            v
        });
        Ok(Truth { all, corpus, publics })
    }

    pub fn all_addrs(&self) -> BTreeSet<u64> {
        self.all.iter().map(|f| f.addr).collect()
    }

    pub fn corpus_addrs(&self) -> Option<BTreeSet<u64>> {
        self.corpus.as_ref().map(|v| v.iter().map(|f| f.addr).collect())
    }

    pub fn name_of(&self, addr: u64) -> Option<&str> {
        self.all.iter().find(|f| f.addr == addr).map(|f| f.name.as_str())
    }
}

/// Имена `.obj` корпуса для `<name>-<arch>-<opt>.exe` — как в
/// `crates/vect-db/tests/corpus_gate.rs`; `None`, если это не бинарь корпуса.
pub fn corpus_objects(exe: &Path) -> Option<BTreeSet<String>> {
    let stem = exe.file_stem()?.to_str()?;
    let mut parts = stem.split('-');
    let name = parts.next()?;
    let arch = parts.next()?;
    if !matches!(arch, "x64" | "x86") {
        return None;
    }
    let root = repo_root();
    let objects_of = |dir: PathBuf| -> Option<BTreeSet<String>> {
        let set: BTreeSet<String> = fs::read_dir(dir)
            .ok()?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("c"))
            .filter_map(|p| Some(format!("{}.obj", p.file_stem()?.to_str()?).to_lowercase()))
            .collect();
        Some(set)
    };
    match name {
        "lua" => objects_of(root.join("corpus").join("src").join("lua-5.4.7").join("src")),
        "traps" => objects_of(root.join("corpus").join("traps")),
        _ => {
            let src = root.join("corpus").join("src").join(format!("{name}.c"));
            src.is_file().then(|| BTreeSet::from([format!("{name}.obj")]))
        }
    }
}

fn module_file(name: &str) -> String {
    name.rsplit(['\\', '/']).next().unwrap_or(name).to_lowercase()
}
