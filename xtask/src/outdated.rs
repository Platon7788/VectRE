//! `cargo xtask outdated` — какие зависимости отстали от crates.io (DEP-1).
//!
//! `cargo-outdated` копирует воркспейс во временный каталог и ломается на
//! соседних path-зависимостях (`../remu64`, `../egui-custom-mods`,
//! `../useful-lib`), поэтому здесь всё на месте и без новых крейтов:
//!
//! 1. `cargo update --dry-run` освежает кэш sparse-индекса crates.io для
//!    всего графа (Cargo.lock не трогает). Без сети — предупреждение, дальше
//!    по тому кэшу, что есть; `--offline` этот шаг пропускает.
//! 2. `cargo metadata --filter-platform <host>` — граф: прямые зависимости
//!    членов воркспейса с их требованиями и кто кого тянет.
//! 3. Последняя стабильная невыдернутая версия каждого крейта — из кэша
//!    индекса в `$CARGO_HOME/registry/index/index.crates.io-*/.cache`.
//!
//! Печатает две таблицы: прямые зависимости (кто объявил и с каким
//! требованием) и отставшие транзитивные крейты (кто их держит и каким
//! требованием). Колонка `update` говорит, что нужно, чтобы догнать:
//! `cargo update` (требования уже пускают), `manifest` (поднять строку в
//! Cargo.toml), `pinned` (строка с `=`), `held` (держит апстрим).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use serde_json::Value;

use crate::corpus::repo_root;

/// Сколько держателей печатать в строке, остальные — `+N`.
const MAX_HOLDERS: usize = 3;

pub fn outdated(args: &[String]) -> anyhow::Result<()> {
    let mut offline = false;
    for a in args {
        match a.as_str() {
            "--offline" => offline = true,
            other => bail!("usage: cargo xtask outdated [--offline] (got {other:?})"),
        }
    }
    let root = repo_root();
    if offline {
        eprintln!("outdated: --offline, crates.io index cache is used as is");
    } else {
        eprintln!("outdated: refreshing the crates.io index (cargo update --dry-run)...");
        let ok = Command::new("cargo")
            .current_dir(&root)
            .args(["update", "--dry-run"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            eprintln!(
                "outdated: WARNING: index refresh failed (offline?); \"latest\" is as of the last successful cargo fetch"
            );
        }
    }

    let host = host_triple()?;
    let out = Command::new("cargo")
        .current_dir(&root)
        .args(["metadata", "--format-version", "1", "--filter-platform", &host])
        .stderr(Stdio::inherit())
        .output()
        .context("running cargo metadata")?;
    anyhow::ensure!(out.status.success(), "cargo metadata failed");
    let meta: Value = serde_json::from_slice(&out.stdout).context("parsing cargo metadata")?;
    let graph = Graph::from_metadata(&meta)?;

    let index = find_index_dir();
    if index.is_none() {
        eprintln!("outdated: WARNING: no crates.io index cache under $CARGO_HOME/registry/index");
    }
    let mut cache: HashMap<String, Option<Version>> = HashMap::new();
    let mut latest = |name: &str| -> Option<Version> {
        cache
            .entry(name.to_string())
            .or_insert_with(|| {
                let dir = index.as_deref()?;
                let bytes = std::fs::read(dir.join(".cache").join(cache_rel_path(name))).ok()?;
                latest_in_cache(&bytes)
            })
            .clone()
    };
    let report = Report::build(&graph, &mut latest);
    print!("{}", report.render());
    Ok(())
}

/// `host:` из `rustc -vV` — граф печатается для платформы сборки.
fn host_triple() -> anyhow::Result<String> {
    let out = Command::new("rustc").arg("-vV").output().context("running rustc -vV")?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("host: ").map(str::to_string))
        .context("no host line in rustc -vV")
}

/// `$CARGO_HOME/registry/index/index.crates.io-*` с самым свежим кэшем.
fn find_index_dir() -> Option<PathBuf> {
    let home = std::env::var_os("CARGO_HOME").map(PathBuf::from).or_else(|| {
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(|h| PathBuf::from(h).join(".cargo"))
    })?;
    std::fs::read_dir(home.join("registry").join("index"))
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("index.crates.io-"))
        .map(|e| e.path())
        .filter(|p| p.join(".cache").is_dir())
        .max_by_key(|p| std::fs::metadata(p.join(".cache")).and_then(|m| m.modified()).ok())
}

/// Путь файла крейта внутри индекса (`1/a`, `2/ab`, `3/a/abc`, `ab/cd/abcd…`).
fn cache_rel_path(name: &str) -> PathBuf {
    let n = name.to_ascii_lowercase();
    match n.len() {
        1 => Path::new("1").join(&n),
        2 => Path::new("2").join(&n),
        3 => Path::new("3").join(&n[..1]).join(&n),
        _ => Path::new(&n[..2]).join(&n[2..4]).join(&n),
    }
}

/// Последняя стабильная невыдернутая версия из файла кэша индекса.
///
/// Формат кэша cargo: заголовок (версия кэша, версия индекса, etag), затем
/// пары «версия \0 строка JSON индекса \0». Берём только поля, начинающиеся
/// с `{`: так разбор не зависит от раскладки заголовка.
fn latest_in_cache(bytes: &[u8]) -> Option<Version> {
    bytes
        .split(|&b| b == 0)
        .filter(|f| f.first() == Some(&b'{'))
        .filter_map(|f| serde_json::from_slice::<Value>(f).ok())
        .filter(|v| !v["yanked"].as_bool().unwrap_or(false))
        .filter_map(|v| Version::parse(v["vers"].as_str()?))
        .filter(|v| v.pre.is_empty())
        .max()
}

/// Версия semver: хватает сравнения и проверки требований cargo.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    /// Пре-релиз без `-`; сборочные метаданные (`+…`) отброшены.
    pre: String,
}

impl Version {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim().split('+').next()?;
        let (core, pre) = s.split_once('-').unwrap_or((s, ""));
        let mut it = core.split('.');
        let v = Version {
            major: it.next()?.parse().ok()?,
            minor: it.next()?.parse().ok()?,
            patch: it.next()?.parse().ok()?,
            pre: pre.to_string(),
        };
        it.next().is_none().then_some(v)
    }

    fn triple(&self) -> (u64, u64, u64) {
        (self.major, self.minor, self.patch)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.triple().cmp(&other.triple()).then_with(|| {
            match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre)?;
        }
        Ok(())
    }
}

/// Пускает ли требование cargo (`^1.2`, `=3.4.1`, `>=0.5, <0.7`, `~0.3`, `*`)
/// версию `v`. Пре-релизы не рассматриваются: сравнивается `major.minor.patch`.
/// Непонятное требование — `false` (строка тогда уходит в `manifest`/`held`).
fn req_matches(req: &str, v: &Version) -> bool {
    let v = v.triple();
    req.split(',').all(|c| comparator_matches(c.trim(), v).unwrap_or(false))
}

fn comparator_matches(c: &str, v: (u64, u64, u64)) -> Option<bool> {
    if c.is_empty() || c == "*" {
        return Some(true);
    }
    let (op, rest) = [">=", "<=", ">", "<", "=", "^", "~"]
        .iter()
        .find_map(|op| c.strip_prefix(op).map(|r| (*op, r.trim())))
        .unwrap_or(("^", c));
    let rest = rest.split(['-', '+']).next()?;
    let parts: Vec<Option<u64>> = rest
        .split('.')
        .map(|p| if p == "*" || p == "x" || p == "X" { None } else { p.parse().ok() })
        .collect();
    let major = (*parts.first()?)?;
    let minor = parts.get(1).copied().flatten();
    let patch = if minor.is_some() { parts.get(2).copied().flatten() } else { None };
    let lower = (major, minor.unwrap_or(0), patch.unwrap_or(0));
    // Верхняя граница диапазона, который задаёт неполная версия (`1.2` ≡ `1.2.*`).
    let partial_upper = match (minor, patch) {
        (None, _) => (major + 1, 0, 0),
        (Some(mi), None) => (major, mi + 1, 0),
        (Some(mi), Some(pa)) => (major, mi, pa + 1),
    };
    Some(match op {
        "^" => {
            let upper = match (major, minor, patch) {
                (0, Some(0), Some(pa)) => (0, 0, pa + 1),
                (0, Some(mi), _) => (0, mi + 1, 0),
                _ => (major + 1, 0, 0),
            };
            v >= lower && v < upper
        }
        "~" => {
            let upper = match minor {
                Some(mi) => (major, mi + 1, 0),
                None => (major + 1, 0, 0),
            };
            v >= lower && v < upper
        }
        "=" => v >= lower && v < partial_upper,
        ">=" => v >= lower,
        ">" => v >= partial_upper,
        "<" => v < lower,
        "<=" => v < partial_upper,
        _ => return None,
    })
}

/// Пакет из `cargo metadata`.
#[derive(Debug)]
struct Pkg {
    name: String,
    version: Version,
    /// Из crates.io (не path, не git).
    registry: bool,
    member: bool,
    /// Объявленные зависимости: имя пакета → требования (по всем видам).
    reqs: BTreeMap<String, BTreeSet<String>>,
}

/// Граф `cargo metadata`: пакеты и рёбра разрешённого графа.
#[derive(Debug)]
struct Graph {
    pkgs: BTreeMap<String, Pkg>,
    /// id → id зависимостей (после `--filter-platform`).
    edges: BTreeMap<String, Vec<String>>,
}

impl Graph {
    fn from_metadata(meta: &Value) -> anyhow::Result<Self> {
        let members: BTreeSet<&str> = meta["workspace_members"]
            .as_array()
            .context("no workspace_members")?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let mut pkgs = BTreeMap::new();
        for p in meta["packages"].as_array().context("no packages")? {
            let id = p["id"].as_str().context("package without id")?;
            let mut reqs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for d in p["dependencies"].as_array().into_iter().flatten() {
                if let (Some(n), Some(r)) = (d["name"].as_str(), d["req"].as_str()) {
                    reqs.entry(n.to_string()).or_default().insert(r.to_string());
                }
            }
            let version = p["version"].as_str().and_then(Version::parse);
            let version = version.with_context(|| format!("bad version of {id}"))?;
            pkgs.insert(
                id.to_string(),
                Pkg {
                    name: p["name"].as_str().unwrap_or_default().to_string(),
                    version,
                    registry: p["source"]
                        .as_str()
                        .is_some_and(|s| s.contains("crates.io-index") || s.starts_with("sparse+")),
                    member: members.contains(id),
                    reqs,
                },
            );
        }
        let mut edges = BTreeMap::new();
        for n in
            meta["resolve"]["nodes"].as_array().context("no resolve (cargo metadata --no-deps?)")?
        {
            let id = n["id"].as_str().context("node without id")?;
            let deps = n["deps"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|d| d["pkg"].as_str().map(str::to_string))
                .collect();
            edges.insert(id.to_string(), deps);
        }
        Ok(Graph { pkgs, edges })
    }
}

/// Что нужно, чтобы догнать последнюю версию.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Update {
    /// Требования уже пускают — хватит `cargo update`.
    Lock,
    /// Поднять требование в своём Cargo.toml.
    Manifest,
    /// Своё требование с `=` — отдельное решение.
    Pinned,
    /// Держит апстрим.
    Held,
}

impl Update {
    fn label(self) -> &'static str {
        match self {
            Update::Lock => "cargo update",
            Update::Manifest => "manifest",
            Update::Pinned => "pinned",
            Update::Held => "held",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Row {
    name: String,
    current: String,
    latest: String,
    update: Option<Update>,
    /// `крейт (требование)` — кто объявил (прямые) или кто держит.
    holders: Vec<String>,
}

#[derive(Debug, Default)]
struct Report {
    direct: Vec<Row>,
    transitive: Vec<Row>,
    /// Крейты crates.io без записи в кэше индекса.
    unknown: Vec<String>,
}

impl Report {
    fn build(g: &Graph, latest: &mut dyn FnMut(&str) -> Option<Version>) -> Self {
        let mut report = Report::default();
        // (имя, версия) прямой зависимости → «член (требование)».
        let mut direct: BTreeMap<(String, String), (BTreeSet<String>, BTreeSet<String>)> =
            BTreeMap::new();
        let mut direct_ids = BTreeSet::new();
        for (id, m) in g.pkgs.iter().filter(|(_, p)| p.member) {
            for dep_id in g.edges.get(id).into_iter().flatten() {
                let Some(d) = g.pkgs.get(dep_id).filter(|d| d.registry) else { continue };
                let Some(reqs) = m.reqs.get(&d.name) else { continue };
                direct_ids.insert(dep_id.clone());
                let e = direct.entry((d.name.clone(), dep_id.clone())).or_default();
                for r in reqs {
                    e.0.insert(format!("{} ({r})", m.name));
                    e.1.insert(r.clone());
                }
            }
        }
        for ((name, id), (holders, reqs)) in direct {
            let cur = &g.pkgs[&id].version;
            let Some(new) = latest(&name) else {
                report.unknown.push(name.clone());
                continue;
            };
            if new <= *cur {
                continue;
            }
            let update = if reqs.iter().any(|r| r.trim_start().starts_with('=')) {
                Update::Pinned
            } else if reqs.iter().all(|r| req_matches(r, &new)) {
                Update::Lock
            } else {
                Update::Manifest
            };
            report.direct.push(Row {
                name,
                current: cur.to_string(),
                latest: new.to_string(),
                update: Some(update),
                holders: holders.into_iter().collect(),
            });
        }

        for (id, p) in g.pkgs.iter().filter(|(id, p)| p.registry && !direct_ids.contains(*id)) {
            let Some(new) = latest(&p.name) else {
                report.unknown.push(p.name.clone());
                continue;
            };
            if new <= p.version {
                continue;
            }
            let mut holders = BTreeSet::new();
            let mut all_allow = true;
            for (hid, deps) in &g.edges {
                if !deps.contains(id) {
                    continue;
                }
                let h = &g.pkgs[hid];
                let reqs: Vec<&String> = h.reqs.get(&p.name).into_iter().flatten().collect();
                // Несколько строк на одно имя (обычная и dev) — показываем ту,
                // что пускает нынешнюю версию.
                let req = reqs.iter().find(|r| req_matches(r, &p.version)).or(reqs.first());
                if let Some(r) = req {
                    all_allow &= req_matches(r, &new);
                }
                let tag = if h.registry { String::new() } else { " path".to_string() };
                holders.insert(format!(
                    "{} {}{tag} ({})",
                    h.name,
                    h.version,
                    req.map_or("?", |r| r.as_str())
                ));
            }
            report.transitive.push(Row {
                name: p.name.clone(),
                current: p.version.to_string(),
                latest: new.to_string(),
                update: Some(if all_allow { Update::Lock } else { Update::Held }),
                holders: holders.into_iter().collect(),
            });
        }
        report.unknown.sort();
        report.unknown.dedup();
        report
    }

    fn render(&self) -> String {
        let mut s = String::new();
        s.push_str("direct dependencies (workspace manifests)\n");
        if self.direct.is_empty() {
            s.push_str("  all at the latest crates.io version\n");
        } else {
            s.push_str(&table(
                &["name", "current", "latest", "update", "declared by"],
                &self.direct,
            ));
        }
        s.push_str("\ntransitive crates behind crates.io\n");
        if self.transitive.is_empty() {
            s.push_str("  none\n");
        } else {
            s.push_str(&table(
                &["name", "current", "latest", "update", "held by"],
                &self.transitive,
            ));
        }
        if !self.unknown.is_empty() {
            s.push_str(&format!(
                "\nno index data for {} crate(s): {}\n",
                self.unknown.len(),
                self.unknown.join(", ")
            ));
        }
        s
    }
}

/// Таблица с выравниванием по ширине колонок; держатели сверх
/// [`MAX_HOLDERS`] сворачиваются в `+N`.
fn table(head: &[&str; 5], rows: &[Row]) -> String {
    let cells: Vec<[String; 5]> = rows
        .iter()
        .map(|r| {
            let mut who =
                r.holders.iter().take(MAX_HOLDERS).cloned().collect::<Vec<_>>().join(", ");
            if r.holders.len() > MAX_HOLDERS {
                who.push_str(&format!(", +{}", r.holders.len() - MAX_HOLDERS));
            }
            [
                r.name.clone(),
                r.current.clone(),
                r.latest.clone(),
                r.update.map_or("", Update::label).to_string(),
                who,
            ]
        })
        .collect();
    let mut width = head.map(str::len);
    for c in &cells {
        for (w, cell) in width.iter_mut().zip(c) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let line = |c: [&str; 5]| {
        let mut l = String::from("  ");
        for (i, cell) in c.iter().enumerate() {
            if i + 1 == c.len() {
                l.push_str(cell);
            } else {
                l.push_str(&format!("{cell:<w$}  ", w = width[i]));
            }
        }
        l.trim_end().to_string() + "\n"
    };
    let mut s = line(*head);
    for c in &cells {
        s.push_str(&line([&c[0], &c[1], &c[2], &c[3], &c[4]]));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn cache_paths_follow_the_index_layout() {
        assert_eq!(cache_rel_path("a"), Path::new("1/a"));
        assert_eq!(cache_rel_path("cc"), Path::new("2/cc"));
        assert_eq!(cache_rel_path("syn"), Path::new("3/s/syn"));
        assert_eq!(cache_rel_path("WinReg"), Path::new("wi/nr/winreg"));
    }

    #[test]
    fn cache_yields_latest_stable_unyanked() {
        let mut b = vec![3u8, 2, 0, 0, 0];
        b.extend_from_slice(b"etag: \"x\"\0");
        for (ver, yanked) in
            [("0.55.0", false), ("0.56.0", false), ("0.57.0", true), ("0.58.0-rc.1", false)]
        {
            b.extend_from_slice(ver.as_bytes());
            b.push(0);
            b.extend_from_slice(
                format!(r#"{{"name":"winreg","vers":"{ver}","deps":[],"yanked":{yanked}}}"#)
                    .as_bytes(),
            );
            b.push(0);
        }
        assert_eq!(latest_in_cache(&b), Some(v("0.56.0")));
        assert_eq!(latest_in_cache(b"\x03\x02\0\0\0etag\0"), None);
    }

    #[test]
    fn versions_order_like_semver() {
        assert!(v("1.0.0") > v("1.0.0-rc.1"));
        assert!(v("0.10.0") > v("0.9.9"));
        assert_eq!(v("1.2.3+build"), v("1.2.3"));
        assert_eq!(Version::parse("1.2"), None);
    }

    #[test]
    fn requirements_follow_cargo_rules() {
        let yes = |r: &str, s: &str| assert!(req_matches(r, &v(s)), "{r} should allow {s}");
        let no = |r: &str, s: &str| assert!(!req_matches(r, &v(s)), "{r} should reject {s}");
        yes("^0.44", "0.44.9");
        no("^0.44", "0.47.0");
        yes("^1.2", "1.9.0");
        no("^1.2", "2.0.0");
        yes("1.53", "1.60.0");
        yes("^0.0.3", "0.0.3");
        no("^0.0.3", "0.0.4");
        yes("=3.4.1", "3.4.1");
        no("=3.4.1", "3.4.2");
        yes("=0.8", "0.8.6");
        yes("~0.3.1", "0.3.9");
        no("~0.3.1", "0.4.0");
        yes(">=0.5, <0.7", "0.6.2");
        no(">=0.5, <0.7", "0.7.0");
        yes("*", "9.9.9");
        yes("0.8.*", "0.8.6");
        no("^8", "9.0.0");
        no("nonsense", "1.0.0");
    }

    /// Мини-граф: член `app` → `foo ^1.0` (1.2.0), `bar =0.3.0`, `up ^2`;
    /// `foo` → `baz ^0.1` (0.1.5); `up` (path) → `old ^0.4` (0.4.0).
    fn fixture() -> Value {
        let reg = "registry+https://github.com/rust-lang/crates.io-index";
        serde_json::json!({
            "workspace_members": ["app"],
            "packages": [
                {"id": "app", "name": "app", "version": "0.1.0", "source": null, "dependencies": [
                    {"name": "foo", "req": "^1.0"}, {"name": "bar", "req": "=0.3.0"},
                    {"name": "same", "req": "^2"}, {"name": "up", "req": "*"}]},
                {"id": "foo", "name": "foo", "version": "1.2.0", "source": reg, "dependencies": [
                    {"name": "baz", "req": "^0.1"}]},
                {"id": "bar", "name": "bar", "version": "0.3.0", "source": reg, "dependencies": []},
                {"id": "same", "name": "same", "version": "2.0.0", "source": reg, "dependencies": []},
                {"id": "baz", "name": "baz", "version": "0.1.5", "source": reg, "dependencies": []},
                {"id": "up", "name": "up", "version": "0.1.0", "source": null, "dependencies": [
                    {"name": "old", "req": "^0.4"}]},
                {"id": "old", "name": "old", "version": "0.4.0", "source": reg, "dependencies": []}
            ],
            "resolve": {"nodes": [
                {"id": "app", "deps": [{"pkg": "foo"}, {"pkg": "bar"}, {"pkg": "same"}, {"pkg": "up"}]},
                {"id": "foo", "deps": [{"pkg": "baz"}]},
                {"id": "bar", "deps": []}, {"id": "same", "deps": []}, {"id": "baz", "deps": []},
                {"id": "up", "deps": [{"pkg": "old"}]}, {"id": "old", "deps": []}
            ]}
        })
    }

    #[test]
    fn report_classifies_direct_and_held_crates() {
        let g = Graph::from_metadata(&fixture()).unwrap();
        let latest: HashMap<&str, &str> = [
            ("foo", "1.4.0"),
            ("bar", "0.3.1"),
            ("same", "2.0.0"),
            ("baz", "0.2.0"),
            ("old", "0.4.2"),
        ]
        .into();
        let r = Report::build(&g, &mut |n: &str| latest.get(n).map(|s| v(s)));
        let direct: Vec<_> =
            r.direct.iter().map(|r| (r.name.as_str(), r.update.unwrap())).collect();
        assert_eq!(direct, [("bar", Update::Pinned), ("foo", Update::Lock)]);
        assert_eq!(r.direct[1].holders, ["app (^1.0)"]);
        let trans: Vec<_> =
            r.transitive.iter().map(|r| (r.name.as_str(), r.update.unwrap())).collect();
        assert_eq!(trans, [("baz", Update::Held), ("old", Update::Lock)]);
        assert_eq!(r.transitive[0].holders, ["foo 1.2.0 (^0.1)"]);
        assert_eq!(r.transitive[1].holders, ["up 0.1.0 path (^0.4)"]);
        assert!(r.unknown.is_empty());

        let text = r.render();
        assert!(text.contains("  name  current  latest  update        declared by\n"), "{text}");
        assert!(text.contains("  foo   1.2.0    1.4.0   cargo update  app (^1.0)\n"), "{text}");
        assert!(
            text.contains("  baz   0.1.5    0.2.0   held          foo 1.2.0 (^0.1)\n"),
            "{text}"
        );
    }

    #[test]
    fn missing_index_data_is_listed_not_fatal() {
        let g = Graph::from_metadata(&fixture()).unwrap();
        let r = Report::build(&g, &mut |_: &str| None);
        assert!(r.direct.is_empty() && r.transitive.is_empty());
        assert_eq!(r.unknown, ["bar", "baz", "foo", "old", "same"]);
        let text = r.render();
        assert!(text.contains("all at the latest"));
        assert!(text.contains("no index data for 5 crate(s): bar, baz, foo, old, same"));
    }

    #[test]
    fn long_holder_lists_fold() {
        let row = Row {
            name: "x".into(),
            current: "1.0.0".into(),
            latest: "2.0.0".into(),
            update: Some(Update::Held),
            holders: (0..5).map(|i| format!("h{i}")).collect(),
        };
        let t = table(&["name", "current", "latest", "update", "held by"], &[row]);
        assert!(t.ends_with("h0, h1, h2, +2\n"), "{t}");
    }
}
