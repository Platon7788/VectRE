//! Сквозной тест на крошечных временных репозиториях под `target/tmp`:
//! приватный и публичный remote — голые репозитории, r-emu — локальные
//! репозитории с релизным трейлером. Конфиг git изолирован, личность —
//! синтетическая `noreply`.

use std::path::{Path, PathBuf};

use super::git::Git;
use super::*;

struct Sandbox {
    base: PathBuf,
    env: Vec<(String, String)>,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let base = crate::corpus::repo_root()
            .join("target")
            .join("tmp")
            .join(format!("publish-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let config = base.join("gitconfig");
        std::fs::write(&config, "").unwrap();
        let mail = ["noreply", "@", "example.invalid"].concat();
        let env = [
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", config.to_str().unwrap()),
            ("GIT_AUTHOR_NAME", "Test"),
            ("GIT_AUTHOR_EMAIL", mail.as_str()),
            ("GIT_COMMITTER_NAME", "Test"),
            ("GIT_COMMITTER_EMAIL", mail.as_str()),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        Self { base, env }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.base.join(name)
    }

    /// Путь как URL для git (прямые слэши).
    fn url(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().replace('\\', "/")
    }

    fn git(&self, name: &str) -> Git {
        Git::new(self.path(name), &self.env)
    }

    fn init(&self, name: &str, branch: &str, bare: bool) -> Git {
        let top = Git::new(&self.base, &self.env);
        let mut args = vec!["init", "-q", "-b", branch];
        if bare {
            args.push("--bare");
        }
        args.push(name);
        top.out(&args).unwrap();
        self.git(name)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn write(dir: &Path, rel: &str, text: &str) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn commit_all(g: &Git, msg: &str) -> String {
    g.out(&["add", "-A"]).unwrap();
    g.out(&["commit", "-q", "-m", msg]).unwrap();
    g.out(&["rev-parse", "HEAD"]).unwrap()
}

/// Штамп проверки `sha` против текущего HEAD r-emu `remu`.
fn stamp(repo: &Path, sha: &str, remu: &Git) {
    let remu = remu.out(&["rev-parse", "HEAD"]).unwrap();
    let text = format!("sha={sha}\nremu64={remu}\nutc=2026-01-01T00:00:00Z\n");
    write(repo, "target/xtask-check-pass.txt", &text);
}

/// Всё окружение релиза: r-emu (приватный и публичный), remote-ы VectRE,
/// рабочий репозиторий с одним коммитом в `private/master`.
struct World {
    sb: Sandbox,
    work: Git,
    remu: Git,
    seed_sha: String,
    remu_sha: String,
}

impl World {
    fn new(name: &str) -> Self {
        let sb = Sandbox::new(name);
        // Приватный r-emu и его публичный релиз.
        let remu = sb.init("remu", "main", false);
        write(&remu.dir, "rdex/src/facts.rs", "pub const FACTS_VERSION: u32 = 3;\n");
        let remu_sha = commit_all(&remu, "facts");
        let public = sb.init("remu-public", "main", false);
        write(&public.dir, "README.md", "r-emu\n");
        public.add_release(&remu_sha);
        write(&public.dir, "NOTES.md", "after\n");
        commit_all(&public, "a commit without trailers");

        // Публичный VectRE с прошлой историей.
        sb.init("origin.git", "master", true);
        let seed = sb.init("seed", "master", false);
        write(&seed.dir, "README.md", "old public\n");
        let seed_sha = commit_all(&seed, "old public history");
        seed.out(&["push", "-q", &sb.url("origin.git"), "master"]).unwrap();

        // Рабочий репозиторий и приватный remote.
        sb.init("private.git", "master", true);
        let work = sb.init("work", "master", false);
        write(&work.dir, ".gitignore", "/target\n");
        write(&work.dir, "README.md", "VectRE\n");
        write(&work.dir, "src/lib.rs", "pub fn f() {}\n");
        write(&work.dir, "docs/handoff/secret.md", "internal\n");
        write(
            &work.dir,
            "xtask/publish/allow.txt",
            "# test\n.gitignore\nREADME.md\nsrc/\nxtask/\n",
        );
        write(&work.dir, "xtask/publish/binary_allow.txt", "src/*.bin\n");
        write(&work.dir, "xtask/publish/scan_allow.txt", "");
        work.out(&["remote", "add", "private", &sb.url("private.git")]).unwrap();
        work.out(&["remote", "add", "origin", &sb.url("origin.git")]).unwrap();
        let w = Self { sb, work, remu, seed_sha, remu_sha };
        w.checked_commit("first");
        w
    }

    /// Коммит, push в приватный remote и штамп проверки.
    fn checked_commit(&self, msg: &str) -> String {
        let sha = commit_all(&self.work, msg);
        self.work.out(&["push", "-q", "private", "master"]).unwrap();
        stamp(&self.work.dir, &sha, &self.remu);
        sha
    }

    fn cfg(&self) -> Config {
        Config {
            repo: self.work.dir.clone(),
            remu_dir: self.remu.dir.clone(),
            remu_url: self.sb.url("remu-public"),
            private_remote: "private".into(),
            public_remote: "origin".into(),
            source: "master".into(),
            message: None,
            push: false,
            allow_unpublished_deps: false,
            git_env: self.sb.env.clone(),
        }
    }
}

trait ReleaseExt {
    fn add_release(&self, source: &str);
}

impl ReleaseExt for Git {
    /// Релизный коммит r-emu с трейлерами и тегом `r-emu-v1`.
    fn add_release(&self, source: &str) {
        self.out(&["add", "-A"]).unwrap();
        let trailers = format!("Source-Commit: {source}\nFacts-Version: 3");
        self.out(&["commit", "-q", "-m", "r-emu release", "-m", &trailers]).unwrap();
        self.out(&["tag", "r-emu-v1"]).unwrap();
    }
}

fn refusals(p: &Plan) -> String {
    p.refusals.join("\n")
}

fn trailer<'a>(p: &'a Plan, key: &str) -> &'a str {
    &p.trailers.iter().find(|(k, _)| k == key).unwrap().1
}

#[test]
fn release_flow_end_to_end() {
    let w = World::new("flow");
    let source = w.work.out(&["rev-parse", "HEAD"]).unwrap();

    // Сухой прогон: дерево без исключённых путей, отказов нет.
    let plan = make_plan(&w.cfg()).unwrap();
    assert!(plan.refusals.is_empty(), "{}", refusals(&plan));
    assert_eq!(plan.excluded, ["docs/handoff/secret.md"]);
    let files = w.work.out(&["ls-tree", "-r", "--name-only", &plan.tree]).unwrap();
    assert!(!files.contains("docs/handoff"), "{files}");
    assert!(files.contains("src/lib.rs"));
    assert_eq!(plan.parent.as_deref(), Some(w.seed_sha.as_str()));
    assert_eq!(trailer(&plan, "Source-Commit"), source);
    assert_eq!(trailer(&plan, "Remu64-Source-Commit"), w.remu_sha);
    assert_eq!(trailer(&plan, "Remu64-Release"), "r-emu-v1");
    assert_eq!(trailer(&plan, "Facts-Version"), "3");
    assert_eq!(plan.next_tag, 1);
    // Рабочее дерево и обычный индекс не тронуты.
    assert_eq!(w.work.out(&["status", "--porcelain"]).unwrap(), "");

    // --push: один коммит поверх публичного master и тег.
    let mut cfg = w.cfg();
    cfg.push = true;
    let no_message = make_plan(&cfg).unwrap();
    assert!(refusals(&no_message).contains("--message"));
    cfg.message = Some("Release one".into());
    let plan = make_plan(&cfg).unwrap();
    assert!(plan.refusals.is_empty(), "{}", refusals(&plan));
    let (commit, tag) = push(&cfg, &plan).unwrap();
    assert_eq!(tag, "vectre-v1");
    let origin = w.sb.git("origin.git");
    assert_eq!(origin.out(&["rev-parse", "master"]).unwrap(), commit);
    assert_eq!(origin.out(&["rev-parse", "vectre-v1^{commit}"]).unwrap(), commit);
    assert_eq!(origin.out(&["log", "-1", "--format=%P", "master"]).unwrap(), w.seed_sha);
    assert!(origin.out(&["show", "master:docs/handoff/secret.md"]).is_err());
    let body = origin.out(&["log", "-1", "--format=%B", "master"]).unwrap();
    assert!(body.contains(&format!("Source-Commit: {source}")), "{body}");
    assert!(body.contains("Remu64-Release: r-emu-v1"), "{body}");

    // Тот же источник ещё раз — публиковать нечего; следующий тег — 2.
    let again = make_plan(&w.cfg()).unwrap();
    assert!(refusals(&again).contains("nothing to publish"), "{}", refusals(&again));
    assert_eq!(again.next_tag, 2);
}

#[test]
fn planted_leak_and_unlisted_binary_are_refused() {
    let w = World::new("leak");
    let leak = format!("// contact {}@{}.org\n", "jane.doe", "example");
    write(&w.work.dir, "src/leak.rs", &leak);
    write(&w.work.dir, "src/blob.dat", "MZ\0\0binary");
    write(&w.work.dir, "src/ok.bin", "MZ\0\0binary");
    w.checked_commit("leak");
    let plan = make_plan(&w.cfg()).unwrap();
    let f: Vec<_> =
        plan.findings.iter().map(|f| (f.path.as_str(), f.line, f.rule.as_str())).collect();
    assert_eq!(f, [("src/leak.rs", 1, "email")]);
    let text = refusals(&plan);
    assert!(text.contains("1 leak finding"), "{text}");
    assert!(text.contains("binary src/blob.dat"), "{text}");
    assert!(!text.contains("src/ok.bin"), "{text}");
    assert_eq!(plan.binaries, ["src/ok.bin"]);

    // Просмотренное исключение с хэшем строки снимает находку.
    let hash = super::exceptions::line_hash(leak.trim_end().as_bytes());
    write(&w.work.dir, "xtask/publish/scan_allow.txt", &format!("src/leak.rs email {hash}\n"));
    write(&w.work.dir, "xtask/publish/binary_allow.txt", "src/*.bin\nsrc/*.dat\n");
    w.checked_commit("review");
    let plan = make_plan(&w.cfg()).unwrap();
    assert!(plan.findings.is_empty(), "{:?}", plan.findings);
    assert!(plan.refusals.is_empty(), "{}", refusals(&plan));
}

#[test]
fn unchecked_or_unpushed_source_is_refused() {
    let w = World::new("source");
    let first = w.work.out(&["rev-parse", "HEAD"]).unwrap();
    write(&w.work.dir, "src/lib.rs", "pub fn g() {}\n");
    let second = commit_all(&w.work, "not pushed");
    let text = refusals(&make_plan(&w.cfg()).unwrap());
    assert!(text.contains("is not private/master"), "{text}");
    assert!(text.contains(&format!("check stamp is for {first}")), "{text}");

    w.work.out(&["push", "-q", "private", "master"]).unwrap();
    stamp(&w.work.dir, &second, &w.remu);
    assert!(make_plan(&w.cfg()).unwrap().refusals.is_empty());
    std::fs::remove_file(crate::check_stamp::path(&w.work.dir)).unwrap();
    assert!(refusals(&make_plan(&w.cfg()).unwrap()).contains("no check stamp"));
}

#[test]
fn unpublished_remu64_needs_the_override() {
    let w = World::new("deps");
    write(&w.remu.dir, "rdex/src/more.rs", "// private work\n");
    let private = commit_all(&w.remu, "private work");
    let text = refusals(&make_plan(&w.cfg()).unwrap());
    assert!(text.contains(&private), "{text}");
    assert!(text.contains(&w.remu_sha), "names the released source too: {text}");
    assert!(text.contains("--allow-unpublished-deps"), "{text}");
    // The stamp was written against the released r-emu: the moved HEAD
    // needs a fresh check, which the override does not lift.
    assert!(text.contains("run the full check again"), "{text}");
    let mut cfg = w.cfg();
    cfg.allow_unpublished_deps = true;
    assert!(refusals(&make_plan(&cfg).unwrap()).contains("run the full check again"));
    let source = w.work.out(&["rev-parse", "HEAD"]).unwrap();
    stamp(&w.work.dir, &source, &w.remu);

    let mut cfg = w.cfg();
    cfg.allow_unpublished_deps = true;
    let plan = make_plan(&cfg).unwrap();
    assert!(plan.refusals.is_empty(), "{}", refusals(&plan));
    assert_eq!(trailer(&plan, "Remu64-Release"), "unpublished");
    assert_eq!(trailer(&plan, "Facts-Version"), "3");

    // Изменённый отслеживаемый файл: тоже отказ, sha с пометкой `-dirty`.
    write(&w.remu.dir, "rdex/src/more.rs", "// edited\n");
    let plan = make_plan(&cfg).unwrap();
    assert!(trailer(&plan, "Remu64-Source-Commit").ends_with("-dirty"));
}

#[test]
fn message_gets_trailers_after_a_blank_line() {
    let t = [
        ("Source-Commit".to_owned(), "abc".to_owned()),
        ("Facts-Version".to_owned(), "3".to_owned()),
    ];
    assert_eq!(
        release_message("Release\n\n", &t),
        "Release\n\nSource-Commit: abc\nFacts-Version: 3\n"
    );
}

#[test]
fn arguments() {
    let a = |s: &[&str]| Config::parse(&s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
    let c = a(&["--source", "v1", "--push", "-m", "msg", "--allow-unpublished-deps"]).unwrap();
    assert_eq!((c.source.as_str(), c.push, c.allow_unpublished_deps), ("v1", true, true));
    assert_eq!(c.message.as_deref(), Some("msg"));
    let d = a(&[]).unwrap();
    assert!(!d.push && d.source == "master");
    assert!(a(&["--force"]).is_err());
    assert!(a(&["--message"]).is_err());
}
