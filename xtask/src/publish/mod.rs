//! `cargo xtask publish` — релиз в публичный репозиторий.
//!
//! Приватный remote — рабочий; публичный получает только релизы: каждый —
//! один новый коммит поверх публичного `master`, дерево которого —
//! курированный экспорт проверенного приватного `master`. История не
//! переписывается, `--force` не бывает.
//!
//! По умолчанию — сухой прогон: план и находки, ничего не отправляется.
//! Порядок проверок:
//! 1. источник равен `<private>/master` (после `fetch`) и несёт штамп
//!    зелёного полного `cargo xtask check` (`check_stamp.rs`);
//! 2. дерево — только пути из `xtask/publish/allow.txt` (списки берутся из
//!    самого коммита-источника), исключённые печатаются по папкам;
//! 3. сканер утечек по каждому блобу (`scan.rs`), двоичные файлы — только
//!    по `xtask/publish/binary_allow.txt`, исключения —
//!    `xtask/publish/scan_allow.txt`, свои шаблоны владельца — файл
//!    `publish-patterns.txt` в git-игнорируемой папке `local-notes`;
//! 4. `../remu64` — ровно `Source-Commit` публичного релиза r-emu (`deps.rs`);
//! 5. `--push`: `commit-tree` поверх `origin/master`, трейлеры, `push
//!    --atomic` ветки и тега `vectre-vN`.

mod allow;
mod deps;
mod exceptions;
mod git;
mod plan;
mod scan;
mod tree;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use anyhow::bail;

pub use plan::{Plan, make_plan};

/// Публичный r-emu: релизы зависимости.
const REMU_PUBLIC_URL: &str = "https://github.com/Platon7788/r-emu.git";
/// Remote рабочего (приватного) репозитория.
const PRIVATE_REMOTE: &str = "private";
/// Remote публичного репозитория.
const PUBLIC_REMOTE: &str = "origin";
/// Префикс релизных тегов VectRE.
const TAG_PREFIX: &str = "vectre-v";

/// Всё, что нужно плану: пути, remote-ы и флаги. Тест подставляет свои
/// временные репозитории.
#[derive(Clone, Debug)]
pub struct Config {
    pub repo: PathBuf,
    pub remu_dir: PathBuf,
    pub remu_url: String,
    pub private_remote: String,
    pub public_remote: String,
    pub source: String,
    pub message: Option<String>,
    pub push: bool,
    pub allow_unpublished_deps: bool,
    pub git_env: Vec<(String, String)>,
}

impl Config {
    fn parse(args: &[String]) -> anyhow::Result<Self> {
        let repo = crate::corpus::repo_root();
        let mut cfg = Self {
            remu_dir: repo.join("..").join("remu64"),
            repo,
            remu_url: REMU_PUBLIC_URL.to_owned(),
            private_remote: PRIVATE_REMOTE.to_owned(),
            public_remote: PUBLIC_REMOTE.to_owned(),
            source: "master".to_owned(),
            message: None,
            push: false,
            allow_unpublished_deps: false,
            git_env: Vec::new(),
        };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--push" => cfg.push = true,
                "--allow-unpublished-deps" => cfg.allow_unpublished_deps = true,
                "--source" => match it.next() {
                    Some(v) => cfg.source = v.clone(),
                    None => bail!("--source needs a ref"),
                },
                "--message" | "-m" => match it.next() {
                    Some(v) => cfg.message = Some(v.clone()),
                    None => bail!("--message needs a text"),
                },
                other => bail!(
                    "unknown publish argument {other:?}; usage: cargo xtask publish [--source <ref>] [--message <text>] [--push] [--allow-unpublished-deps]"
                ),
            }
        }
        Ok(cfg)
    }

    fn git(&self) -> git::Git {
        git::Git::new(&self.repo, &self.git_env)
    }

    /// Каталог временных файлов (индекс экспорта).
    fn tmp(&self) -> PathBuf {
        self.repo.join("target").join("tmp")
    }
}

pub fn publish(args: &[String]) -> anyhow::Result<()> {
    let cfg = Config::parse(args)?;
    let plan = make_plan(&cfg)?;
    plan.print(&cfg);
    if !plan.refusals.is_empty() {
        bail!("publish refused ({} reason(s) above)", plan.refusals.len());
    }
    if !cfg.push {
        println!("\ndry run: nothing pushed. Release with --push --message <text>.");
        return Ok(());
    }
    let (commit, tag) = push(&cfg, &plan)?;
    println!("\npublished {commit} as {tag} to {}/master", cfg.public_remote);
    Ok(())
}

/// Сообщение релиза с трейлерами.
pub fn release_message(message: &str, trailers: &[(String, String)]) -> String {
    let mut text = message.trim_end().to_owned();
    text.push_str("\n\n");
    for (k, v) in trailers {
        text.push_str(&format!("{k}: {v}\n"));
    }
    text
}

/// Коммит релиза и атомарный push ветки и тега (без `--force`).
fn push(cfg: &Config, plan: &Plan) -> anyhow::Result<(String, String)> {
    let Some(message) = &cfg.message else { bail!("--push needs --message") };
    let Some(parent) = &plan.parent else { bail!("no public parent commit") };
    let git = cfg.git();
    let text = release_message(message, &plan.trailers);
    let commit = git.with_stdin(
        &["commit-tree", &plan.tree, "-p", parent, "-F", "-"],
        &[],
        text.as_bytes(),
    )?;
    let tag = format!("{TAG_PREFIX}{}", plan.next_tag);
    git.out(&[
        "push",
        "--atomic",
        &cfg.public_remote,
        &format!("{commit}:refs/heads/master"),
        &format!("{commit}:refs/tags/{tag}"),
    ])?;
    Ok((commit, tag))
}
