//! План релиза: все проверки сразу, все отказы списком (сухой прогон
//! показывает всё, а не первый отказ).

use std::path::Path;

use anyhow::Context;

use super::allow::PathList;
use super::deps::{self, DepCheck};
use super::exceptions::Exceptions;
use super::scan::{self, Finding};
use super::tree;
use super::{Config, TAG_PREFIX};

/// Файлы списков в дереве источника.
const ALLOW_FILE: &str = "xtask/publish/allow.txt";
const BINARY_ALLOW_FILE: &str = "xtask/publish/binary_allow.txt";
const SCAN_ALLOW_FILE: &str = "xtask/publish/scan_allow.txt";
/// Имя файла своих шаблонов владельца в git-игнорируемой папке.
const LOCAL_PATTERNS: [&str; 2] = ["local-notes", "publish-patterns.txt"];

#[derive(Debug)]
pub struct Plan {
    pub source_sha: String,
    pub tree: String,
    pub parent: Option<String>,
    pub kept: usize,
    pub excluded: Vec<String>,
    pub binaries: Vec<String>,
    pub findings: Vec<Finding>,
    pub stale_exceptions: Vec<String>,
    pub local_rules: usize,
    pub dep: DepCheck,
    pub identity: Vec<String>,
    pub trailers: Vec<(String, String)>,
    pub next_tag: u32,
    pub warnings: Vec<String>,
    pub refusals: Vec<String>,
}

pub fn make_plan(cfg: &Config) -> anyhow::Result<Plan> {
    let git = cfg.git();
    let mut refusals = Vec::new();
    let mut warnings = Vec::new();

    // 1. Источник: проверен и в приватном remote.
    if let Err(e) = git.out(&["fetch", "--quiet", &cfg.private_remote, "master"]) {
        refusals.push(format!("cannot fetch {}: {e:#}", cfg.private_remote));
    }
    let source_sha = git
        .commit_sha(&cfg.source)
        .with_context(|| format!("source {:?} is not a commit", cfg.source))?;
    let private_ref = format!("refs/remotes/{}/master", cfg.private_remote);
    match git.commit_sha(&private_ref) {
        Some(p) if p == source_sha => {}
        Some(p) => refusals.push(format!(
            "source {source_sha} is not {}/master ({p}): push it to {} first",
            cfg.private_remote, cfg.private_remote
        )),
        None => refusals.push(format!("{private_ref} is unknown")),
    }
    let stamp = crate::check_stamp::read(&cfg.repo);
    match &stamp {
        Some(s) if s.sha == source_sha => {}
        Some(s) => refusals.push(format!(
            "check stamp is for {} ({}), not for {source_sha}: run a full `cargo xtask check` on it",
            s.sha, s.utc
        )),
        None => refusals.push(format!(
            "no check stamp ({}): run a full `cargo xtask check` on a clean {source_sha}",
            crate::check_stamp::path(&cfg.repo).display()
        )),
    }

    // 2. Курированное дерево по спискам из самого источника.
    let list = |file: &str| -> anyhow::Result<String> {
        git.out(&["show", &format!("{source_sha}:{file}")])
            .with_context(|| format!("{file} in {source_sha}"))
    };
    let allow = PathList::parse(&list(ALLOW_FILE)?).context(ALLOW_FILE)?;
    let binary_allow = PathList::parse(&list(BINARY_ALLOW_FILE)?).context(BINARY_ALLOW_FILE)?;
    let exceptions = match list(SCAN_ALLOW_FILE) {
        Ok(text) => Exceptions::parse(&text).context(SCAN_ALLOW_FILE)?,
        Err(_) => Exceptions::default(),
    };
    let index = cfg.tmp().join(format!("publish-{}.index", std::process::id()));
    let export = tree::export(&git, &source_sha, &allow, &index)?;

    // 3. Сканер.
    let mut rules = scan::builtin_rules();
    let local_path = local_patterns_path(&cfg.repo);
    let local_count = match std::fs::read_to_string(&local_path) {
        Ok(text) => {
            let local =
                scan::local_rules(&text).with_context(|| local_path.display().to_string())?;
            let n = local.len();
            rules.extend(local);
            n
        }
        Err(_) => 0,
    };
    let (all_findings, binaries, refused_binaries) =
        scan_tree(&git, &export.kept, &rules, &binary_allow, &mut refusals)?;
    let stale_exceptions = exceptions
        .unused(&all_findings)
        .into_iter()
        .map(|(p, r, h)| format!("{p} {r} {h}"))
        .collect();
    let mut findings: Vec<Finding> =
        all_findings.into_iter().filter(|f| !exceptions.covers(f)).collect();
    for b in refused_binaries {
        refusals.push(format!("binary {b} is not in {BINARY_ALLOW_FILE}"));
    }
    if let Some(m) = &cfg.message {
        findings.extend(scan::scan_text(&rules, "<message>", m.as_bytes()));
    }
    // Имя и почта автора и коммитера тоже уходят в публичный коммит.
    let mut identity = Vec::new();
    for var in ["GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"] {
        match git.out(&["var", var]) {
            Ok(id) => {
                let id = id.rsplitn(3, ' ').nth(2).unwrap_or(&id).to_owned();
                findings.extend(scan::scan_text(&rules, &format!("<{var}>"), id.as_bytes()));
                identity.push(id);
            }
            Err(e) => refusals.push(format!("cannot read {var}: {e:#}")),
        }
    }
    if !findings.is_empty() {
        refusals.push(format!("{} leak finding(s)", findings.len()));
    }

    // 4. Публичный родитель.
    if let Err(e) = git.out(&["fetch", "--quiet", &cfg.public_remote, "master"]) {
        refusals.push(format!("cannot fetch {} master: {e:#}", cfg.public_remote));
    }
    let parent = git.commit_sha(&format!("refs/remotes/{}/master", cfg.public_remote));
    match &parent {
        Some(p) => {
            if git.out(&["rev-parse", &format!("{p}^{{tree}}")]).ok().as_deref()
                == Some(export.tree.as_str())
            {
                refusals.push(format!(
                    "nothing to publish: the tree equals {}/master",
                    cfg.public_remote
                ));
            }
        }
        None => refusals.push(format!("{}/master is unknown", cfg.public_remote)),
    }

    // 5. Зависимость.
    let dep = deps::check(&git, &git.at(&cfg.remu_dir), &cfg.remu_url);
    refusals.extend(dep.hard.iter().cloned());
    if let Some(s) = stamp.as_ref().filter(|s| s.sha == source_sha)
        && s.remu64 != dep.remu_trailer()
    {
        refusals.push(format!(
            "the check ran against ../remu64 {:?}, it is now {}: run the full check again",
            s.remu64,
            dep.remu_trailer()
        ));
    }
    if cfg.allow_unpublished_deps {
        warnings.extend(
            dep.unpublished.iter().map(|w| format!("{w} (allowed by --allow-unpublished-deps)")),
        );
    } else {
        refusals.extend(
            dep.unpublished.iter().map(|w| format!("{w} (override: --allow-unpublished-deps)")),
        );
    }

    // 6. Номер тега и трейлеры.
    let next_tag = match git.out(&[
        "ls-remote",
        "--tags",
        &cfg.public_remote,
        &format!("refs/tags/{TAG_PREFIX}*"),
    ]) {
        Ok(ls) => {
            let names: Vec<String> = ls
                .lines()
                .filter_map(|l| l.split_once('\t')?.1.strip_prefix("refs/tags/"))
                .map(|n| n.trim_end_matches("^{}").to_owned())
                .collect();
            deps::next_tag_number(names.iter().map(String::as_str), TAG_PREFIX)
        }
        Err(e) => {
            refusals
                .push(format!("cannot list {TAG_PREFIX}* tags on {}: {e:#}", cfg.public_remote));
            0
        }
    };
    let trailers = vec![
        ("Source-Commit".to_owned(), source_sha.clone()),
        ("Remu64-Source-Commit".to_owned(), dep.remu_trailer()),
        ("Remu64-Release".to_owned(), dep.release_trailer()),
        ("Facts-Version".to_owned(), dep.facts.map_or("unknown".to_owned(), |f| f.to_string())),
    ];
    if cfg.push && cfg.message.as_deref().is_none_or(|m| m.trim().is_empty()) {
        refusals.push("--push needs --message <text>".to_owned());
    }

    Ok(Plan {
        source_sha,
        tree: export.tree,
        parent,
        kept: export.kept.len(),
        excluded: export.excluded,
        binaries,
        findings,
        stale_exceptions,
        local_rules: local_count,
        dep,
        identity,
        trailers,
        next_tag,
        warnings,
        refusals,
    })
}

/// Скан блобов дерева: находки (до исключений), разрешённые двоичные и
/// неразрешённые двоичные.
fn scan_tree(
    git: &super::git::Git,
    kept: &[super::git::TreeEntry],
    rules: &[scan::Rule],
    binary_allow: &PathList,
    refusals: &mut Vec<String>,
) -> anyhow::Result<(Vec<Finding>, Vec<String>, Vec<String>)> {
    let mut findings = Vec::new();
    let mut blobs = Vec::new();
    for e in kept {
        // Само имя пути — тоже текст (локальный файл правил, попавший в дерево).
        scan::scan_line(rules, &e.path, 0, e.path.as_bytes(), &mut findings);
        if e.kind == "blob" {
            blobs.push(e);
        } else {
            refusals.push(format!("{} is a {} ({}), not a file", e.path, e.kind, e.mode));
        }
    }
    let shas: Vec<String> = blobs.iter().map(|e| e.sha.clone()).collect();
    let (mut ok, mut refused) = (Vec::new(), Vec::new());
    git.each_blob(&shas, |i, data| {
        let path = &blobs[i].path;
        if scan::is_binary(data) {
            if binary_allow.matches(path) {
                ok.push(path.clone())
            } else {
                refused.push(path.clone())
            }
        } else {
            findings.extend(scan::scan_text(rules, path, data));
        }
        Ok(())
    })?;
    Ok((findings, ok, refused))
}

impl Plan {
    pub fn print(&self, cfg: &Config) {
        println!("source:   {} ({})", self.source_sha, cfg.source);
        println!(
            "tree:     {} ({} files kept, {} excluded)",
            self.tree,
            self.kept,
            self.excluded.len()
        );
        println!(
            "parent:   {} ({}/master)",
            self.parent.as_deref().unwrap_or("?"),
            cfg.public_remote
        );
        println!("tag:      {TAG_PREFIX}{}", self.next_tag);
        for id in &self.identity {
            println!("identity: {id}");
        }
        println!("\nexcluded paths by folder:");
        for (dir, names) in tree::group_by_folder(&self.excluded) {
            println!("  {dir} ({})", names.len());
            for n in names {
                println!("    {n}");
            }
        }
        println!("\nbinary files ({}, all in {BINARY_ALLOW_FILE}):", self.binaries.len());
        for (dir, names) in tree::group_by_folder(&self.binaries) {
            println!("  {dir} {}", names.len());
        }
        print_dep(&self.dep);
        println!("\nrelease trailers:");
        for (k, v) in &self.trailers {
            println!("  {k}: {v}");
        }
        println!(
            "\nscanner: {} built-in rules + {} private pattern(s) from {}",
            scan::builtin_rules().len(),
            self.local_rules,
            LOCAL_PATTERNS.join("/")
        );
        if !self.findings.is_empty() {
            println!("\nfindings (path:line rule-id masked-match):");
            for f in &self.findings {
                println!("  {}:{} {} {}", f.path, f.line, f.rule, scan::mask(&f.text));
            }
            println!("\n  after review, exceptions for {SCAN_ALLOW_FILE} (path rule hash):");
            for f in self.findings.iter().filter(|f| !f.path.starts_with('<')) {
                println!("  {} {} {}", f.path, f.rule, f.hash);
            }
        }
        if !self.stale_exceptions.is_empty() {
            println!(
                "\nstale exceptions in {SCAN_ALLOW_FILE} (line changed or gone; delete them):"
            );
            for s in &self.stale_exceptions {
                println!("  {s}");
            }
        }
        for w in &self.warnings {
            println!("\nwarning: {w}");
        }
        if !self.refusals.is_empty() {
            println!("\nREFUSED:");
            for r in &self.refusals {
                println!("  - {r}");
            }
        }
    }
}

fn print_dep(dep: &DepCheck) {
    println!("\n../remu64: {}{}", dep.remu_sha, if dep.dirty { " (tracked changes)" } else { "" });
    match &dep.release {
        Some(r) => println!(
            "  public r-emu release {} {}",
            r.commit,
            r.tag.as_deref().unwrap_or("(untagged)")
        ),
        None => println!("  not a public r-emu release source"),
    }
}

/// Путь файла своих шаблонов владельца.
fn local_patterns_path(repo: &Path) -> std::path::PathBuf {
    LOCAL_PATTERNS.iter().fold(repo.to_path_buf(), |p, s| p.join(s))
}
