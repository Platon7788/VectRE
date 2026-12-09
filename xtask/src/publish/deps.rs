//! Зависимость `../remu64`: релиз VectRE собирается только из публичного
//! r-emu.
//!
//! Публичные релизы r-emu — тоже отдельные курированные коммиты, поэтому
//! приватный sha никогда не предок публичного `main`. Каждый релизный
//! коммит r-emu несёт трейлеры `Source-Commit: <приватный sha>` и
//! `Facts-Version: N` и тег `r-emu-vN`. Проверка: HEAD `../remu64` в
//! точности равен одному из `Source-Commit`, и дерево чистое.

use std::collections::BTreeMap;

use super::git::Git;

/// Временная ссылка в репозитории VectRE для истории r-emu: без `remote`,
/// без тегов в `refs/tags`; удаляется после чтения.
const TEMP_REF: &str = "refs/xtask-publish/r-emu-main";

/// Префикс релизных тегов r-emu.
pub const REMU_TAG_PREFIX: &str = "r-emu-v";

/// Один релизный коммит публичного r-emu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub commit: String,
    pub sources: Vec<String>,
    pub facts: Option<u32>,
    pub tag: Option<String>,
}

/// Итог проверки зависимости.
#[derive(Debug, Default)]
pub struct DepCheck {
    pub remu_sha: String,
    pub dirty: bool,
    pub release: Option<Release>,
    pub facts: Option<u32>,
    /// Отказы, которые снимает `--allow-unpublished-deps`.
    pub unpublished: Vec<String>,
    /// Отказы, которые флагом не снимаются.
    pub hard: Vec<String>,
}

impl DepCheck {
    /// Значение трейлера `Remu64-Source-Commit`.
    pub fn remu_trailer(&self) -> String {
        if self.dirty { format!("{}-dirty", self.remu_sha) } else { self.remu_sha.clone() }
    }

    /// Значение трейлера `Remu64-Release`.
    pub fn release_trailer(&self) -> String {
        match &self.release {
            Some(Release { tag: Some(t), .. }) => t.clone(),
            Some(r) => format!("untagged {}", r.commit),
            None => "unpublished".to_owned(),
        }
    }
}

/// Формат `git log`, который разбирает [`parse_releases`]: поля через
/// `\x1f`, записи через `\x1e` — коммит без трейлера не сдвигает разбор.
pub const LOG_FORMAT: &str = "--format=%H%x1f%(trailers:key=Source-Commit,valueonly)%x1f%(trailers:key=Facts-Version,valueonly)%x1e";

pub fn parse_releases(log: &str) -> Vec<Release> {
    let mut out = Vec::new();
    for rec in log.split('\x1e') {
        let mut f = rec.trim_start_matches(['\n', '\r']).split('\x1f');
        let (Some(commit), Some(src), Some(facts)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let sources: Vec<String> = src
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if sources.is_empty() {
            continue;
        }
        out.push(Release {
            commit: commit.trim().to_owned(),
            sources,
            facts: facts.lines().find_map(|l| l.trim().parse().ok()),
            tag: None,
        });
    }
    out
}

/// `git ls-remote --tags` → коммит → имена тегов с префиксом. Для
/// аннотированного тега берётся очищенный (`^{}`) sha.
pub fn parse_tags(ls_remote: &str, prefix: &str) -> BTreeMap<String, Vec<String>> {
    let mut direct: BTreeMap<String, String> = BTreeMap::new();
    let mut peeled: BTreeMap<String, String> = BTreeMap::new();
    for line in ls_remote.lines() {
        let Some((sha, name)) = line.split_once('\t') else { continue };
        let Some(name) = name.trim().strip_prefix("refs/tags/") else { continue };
        match name.strip_suffix("^{}") {
            Some(n) => peeled.insert(n.to_owned(), sha.trim().to_owned()),
            None => direct.insert(name.to_owned(), sha.trim().to_owned()),
        };
    }
    let mut by_commit: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, sha) in direct {
        if !name.starts_with(prefix) {
            continue;
        }
        let commit = peeled.get(&name).cloned().unwrap_or(sha);
        by_commit.entry(commit).or_default().push(name);
    }
    by_commit
}

/// Номер `N` тега `<prefix>N`, если имя такое.
pub fn tag_number(name: &str, prefix: &str) -> Option<u32> {
    name.strip_prefix(prefix)?.parse().ok()
}

/// Следующий номер: наибольший существующий + 1, или 1.
pub fn next_tag_number<'a>(names: impl IntoIterator<Item = &'a str>, prefix: &str) -> u32 {
    names.into_iter().filter_map(|n| tag_number(n, prefix)).max().map_or(1, |n| n + 1)
}

/// `pub const FACTS_VERSION: u32 = N;` из `rdex/src/facts.rs`.
pub fn facts_version(source: &str) -> Option<u32> {
    source.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("pub const FACTS_VERSION")?;
        let value = rest.split_once('=')?.1.trim().trim_end_matches(';').trim();
        value.replace('_', "").parse().ok()
    })
}

/// Сопоставить HEAD с релизами (чистая функция — для тестов).
pub fn judge(dep: &mut DepCheck, releases: &[Release], source_facts: Option<u32>) {
    let head = dep.remu_sha.to_ascii_lowercase();
    dep.release = releases.iter().find(|r| r.sources.iter().any(|s| *s == head)).cloned();
    if dep.dirty {
        dep.unpublished.push(format!(
            "../remu64 has tracked changes: the build would not be {}",
            dep.remu_sha
        ));
    }
    match &dep.release {
        None => {
            let last = releases
                .first()
                .map_or("none".to_owned(), |r| format!("{} (from {})", r.sources[0], r.commit));
            dep.unpublished.push(format!(
                "../remu64 HEAD {} is not the Source-Commit of any public r-emu release; latest release source is {last}. A public VectRE release must build from public r-emu",
                dep.remu_sha
            ));
        }
        Some(r) if r.tag.is_none() => dep
            .unpublished
            .push(format!("public r-emu release {} has no {REMU_TAG_PREFIX}N tag", r.commit)),
        Some(_) => {}
    }
    let release_facts = dep.release.as_ref().and_then(|r| r.facts);
    dep.facts = match (release_facts, source_facts) {
        (Some(a), Some(b)) if a != b => {
            dep.hard.push(format!(
                "Facts-Version mismatch: r-emu release says {a}, ../remu64 rdex/src/facts.rs says {b}"
            ));
            Some(a)
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    };
    if dep.facts.is_none() {
        dep.hard.push("cannot determine Facts-Version (no trailer, no FACTS_VERSION)".to_owned());
    }
}

/// Полная проверка: `vectre` — репозиторий VectRE (туда fetch во временную
/// ссылку), `remu` — `../remu64` (только чтение), `url` — публичный r-emu.
pub fn check(vectre: &Git, remu: &Git, url: &str) -> DepCheck {
    let mut dep = DepCheck::default();
    match remu.out(&["rev-parse", "HEAD"]) {
        Ok(sha) => dep.remu_sha = sha,
        Err(e) => {
            dep.hard.push(format!("cannot read ../remu64 HEAD: {e}"));
            return dep;
        }
    }
    match remu.out(&["status", "--porcelain", "--untracked-files=no"]) {
        Ok(s) => dep.dirty = !s.is_empty(),
        Err(e) => dep.hard.push(format!("cannot read ../remu64 status: {e}")),
    }
    let source_facts =
        remu.out(&["show", "HEAD:rdex/src/facts.rs"]).ok().and_then(|t| facts_version(&t));

    let releases = match read_releases(vectre, url) {
        Ok(r) => r,
        Err(e) => {
            dep.unpublished.push(format!("cannot read public r-emu history: {e:#}"));
            Vec::new()
        }
    };
    judge(&mut dep, &releases, source_facts);
    dep
}

/// История и теги публичного r-emu.
fn read_releases(vectre: &Git, url: &str) -> anyhow::Result<Vec<Release>> {
    let refspec = format!("+refs/heads/main:{TEMP_REF}");
    vectre.out(&["fetch", "--quiet", "--no-tags", "--no-write-fetch-head", url, &refspec])?;
    let log = vectre.out(&["log", LOG_FORMAT, TEMP_REF]);
    let _ = vectre.out(&["update-ref", "-d", TEMP_REF]);
    let mut releases = parse_releases(&log?);
    let pattern = format!("refs/tags/{REMU_TAG_PREFIX}*");
    let tags = parse_tags(&vectre.out(&["ls-remote", "--tags", url, &pattern])?, REMU_TAG_PREFIX);
    for r in &mut releases {
        r.tag = tags
            .get(&r.commit)
            .and_then(|names| names.iter().max_by_key(|n| tag_number(n, REMU_TAG_PREFIX)).cloned());
    }
    Ok(releases)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C1: &str = "1111111111111111111111111111111111111111";
    const C2: &str = "2222222222222222222222222222222222222222";

    fn log() -> String {
        format!(
            "{C2}\x1f{B}\n\x1f7\n\x1e\n{}\x1f\x1f\x1e\n{C1}\x1f{A}\n\x1f6\n\x1e\n",
            "3333333333333333333333333333333333333333"
        )
    }

    #[test]
    fn releases_are_parsed_and_commits_without_trailer_skipped() {
        let r = parse_releases(&log());
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].commit, C2);
        assert_eq!(r[0].sources, [B]);
        assert_eq!(r[0].facts, Some(7));
        assert_eq!(r[1].commit, C1);
        assert_eq!(r[1].facts, Some(6));
    }

    #[test]
    fn tags_use_the_peeled_commit() {
        let ls = format!(
            "{A}\trefs/tags/r-emu-v1\n{B}\trefs/tags/r-emu-v2\n{C2}\trefs/tags/r-emu-v2^{{}}\n{C1}\trefs/tags/other\n"
        );
        let t = parse_tags(&ls, REMU_TAG_PREFIX);
        assert_eq!(t[A], ["r-emu-v1"]);
        assert_eq!(t[C2], ["r-emu-v2"]);
        assert!(!t.contains_key(B));
        assert!(!t.contains_key(C1));
    }

    #[test]
    fn next_number_is_numeric_not_lexical() {
        assert_eq!(next_tag_number(["vectre-v2", "vectre-v10", "vectre-vx"], "vectre-v"), 11);
        assert_eq!(next_tag_number(std::iter::empty(), "vectre-v"), 1);
    }

    #[test]
    fn facts_version_is_read_from_source() {
        let src = "//! doc FACTS_VERSION\npub const FACTS_VERSION: u32 = 52;\n";
        assert_eq!(facts_version(src), Some(52));
        assert_eq!(facts_version("const X: u32 = 1;"), None);
    }

    fn releases() -> Vec<Release> {
        let mut r = parse_releases(&log());
        r[0].tag = Some("r-emu-v2".into());
        r[1].tag = Some("r-emu-v1".into());
        r
    }

    #[test]
    fn exact_match_passes() {
        let mut d = DepCheck { remu_sha: B.into(), ..Default::default() };
        judge(&mut d, &releases(), Some(7));
        assert!(d.unpublished.is_empty() && d.hard.is_empty(), "{d:?}");
        assert_eq!(d.release_trailer(), "r-emu-v2");
        assert_eq!(d.facts, Some(7));
        assert_eq!(d.remu_trailer(), B);
    }

    #[test]
    fn unknown_head_is_refused_naming_both_shas() {
        let mut d = DepCheck { remu_sha: "c".repeat(40), ..Default::default() };
        judge(&mut d, &releases(), Some(7));
        assert_eq!(d.unpublished.len(), 1);
        assert!(d.unpublished[0].contains(&"c".repeat(40)));
        assert!(d.unpublished[0].contains(B));
        assert_eq!(d.release_trailer(), "unpublished");
    }

    #[test]
    fn prefix_is_not_an_exact_match() {
        let mut d = DepCheck { remu_sha: B[..12].into(), ..Default::default() };
        judge(&mut d, &releases(), Some(7));
        assert_eq!(d.unpublished.len(), 1);
    }

    #[test]
    fn dirty_tree_is_refused_and_marked() {
        let mut d = DepCheck { remu_sha: B.into(), dirty: true, ..Default::default() };
        judge(&mut d, &releases(), Some(7));
        assert_eq!(d.unpublished.len(), 1);
        assert!(d.remu_trailer().ends_with("-dirty"));
    }

    #[test]
    fn facts_mismatch_is_a_hard_refusal() {
        let mut d = DepCheck { remu_sha: B.into(), ..Default::default() };
        judge(&mut d, &releases(), Some(8));
        assert_eq!(d.hard.len(), 1);
    }
}
