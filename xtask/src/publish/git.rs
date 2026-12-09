//! Тонкая обёртка над `git`: каталог, окружение, вывод строкой.
//!
//! Каждый вызов получает каталог репозитория явно — тест подставляет свои
//! временные репозитории и изолированный конфиг (`GIT_CONFIG_GLOBAL`).

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};

/// Репозиторий и окружение, с которыми зовётся `git`.
#[derive(Clone, Debug)]
pub struct Git {
    pub dir: PathBuf,
    pub env: Vec<(String, String)>,
}

impl Git {
    pub fn new(dir: impl Into<PathBuf>, env: &[(String, String)]) -> Self {
        Self { dir: dir.into(), env: env.to_vec() }
    }

    /// Та же среда, другой каталог.
    pub fn at(&self, dir: &Path) -> Self {
        Self { dir: dir.to_path_buf(), env: self.env.clone() }
    }

    pub fn cmd(&self) -> Command {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(&self.dir);
        // Чтение не должно трогать чужой индекс (`../remu64`).
        cmd.arg("--no-optional-locks");
        cmd.envs(self.env.iter().map(|(k, v)| (k, v)));
        cmd
    }

    /// Вывод успешной команды, без хвостовых пробелов.
    pub fn out(&self, args: &[&str]) -> anyhow::Result<String> {
        self.out_env(args, &[])
    }

    pub fn out_env(&self, args: &[&str], env: &[(&str, &Path)]) -> anyhow::Result<String> {
        let mut cmd = self.cmd();
        cmd.args(args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let o = cmd.output().with_context(|| format!("cannot run git {}", args.join(" ")))?;
        if !o.status.success() {
            bail!(
                "git {} in {}: {}",
                args.join(" "),
                self.dir.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout).trim_end().to_owned())
    }

    /// Команда со входом в stdin.
    pub fn with_stdin(
        &self,
        args: &[&str],
        env: &[(&str, &Path)],
        input: &[u8],
    ) -> anyhow::Result<String> {
        let mut cmd = self.cmd();
        cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child =
            cmd.spawn().with_context(|| format!("cannot run git {}", args.join(" ")))?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let data = input.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&data));
        let o = child.wait_with_output()?;
        writer.join().expect("stdin writer")?;
        if !o.status.success() {
            bail!("git {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&o.stdout).trim_end().to_owned())
    }

    /// Полный sha коммита по ссылке или `None`, если её нет.
    pub fn commit_sha(&self, rev: &str) -> Option<String> {
        self.out(&["rev-parse", "--verify", "--quiet", &format!("{rev}^{{commit}}")]).ok()
    }

    /// Записи дерева рекурсивно: `(mode, тип, sha, путь)`.
    pub fn ls_tree(&self, tree: &str) -> anyhow::Result<Vec<TreeEntry>> {
        let mut cmd = self.cmd();
        let o = cmd.args(["ls-tree", "-r", "-z", tree]).output()?;
        if !o.status.success() {
            bail!("git ls-tree {tree}: {}", String::from_utf8_lossy(&o.stderr).trim());
        }
        let mut entries = Vec::new();
        for rec in o.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let rec = String::from_utf8_lossy(rec);
            let (meta, path) = rec.split_once('\t').context("ls-tree record without a tab")?;
            let mut parts = meta.split(' ');
            let (Some(mode), Some(kind), Some(sha)) = (parts.next(), parts.next(), parts.next())
            else {
                bail!("bad ls-tree record {rec:?}");
            };
            entries.push(TreeEntry {
                mode: mode.to_owned(),
                kind: kind.to_owned(),
                sha: sha.to_owned(),
                path: path.to_owned(),
            });
        }
        Ok(entries)
    }

    /// Содержимое блобов одним процессом `cat-file --batch`; `visit`
    /// получает индекс в `shas` и байты блоба.
    pub fn each_blob(
        &self,
        shas: &[String],
        mut visit: impl FnMut(usize, &[u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let mut cmd = self.cmd();
        cmd.args(["cat-file", "--batch"]).stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = cmd.spawn().context("cannot run git cat-file --batch")?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let input: String = shas.iter().map(|s| format!("{s}\n")).collect();
        let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
        let mut out = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut header = String::new();
        let mut buf = Vec::new();
        for i in 0..shas.len() {
            header.clear();
            out.read_line(&mut header)?;
            let size: usize = header
                .trim_end()
                .rsplit(' ')
                .next()
                .and_then(|s| s.parse().ok())
                .with_context(|| format!("cat-file header {header:?}"))?;
            buf.resize(size + 1, 0); // + перевод строки после блоба
            out.read_exact(&mut buf)?;
            visit(i, &buf[..size])?;
        }
        writer.join().expect("stdin writer")?;
        anyhow::ensure!(child.wait()?.success(), "git cat-file --batch failed");
        Ok(())
    }
}

/// Одна запись `ls-tree -r`.
#[derive(Clone, Debug)]
pub struct TreeEntry {
    pub mode: String,
    pub kind: String,
    pub sha: String,
    pub path: String,
}
