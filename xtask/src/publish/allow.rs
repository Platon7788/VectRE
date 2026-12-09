//! Списки путей публикации (`xtask/publish/allow.txt`,
//! `xtask/publish/binary_allow.txt`): глобы в духе gitignore.
//!
//! - строка — шаблон от корня репозитория (ведущий `/` можно не писать);
//! - `#` в начале — комментарий, пустые строки пропускаются;
//! - `dir/` — вся папка; шаблон без хвостового `/` совпадает с файлом и с
//!   папкой того же имени;
//! - `*` и `?` не переходят `/`, `**` переходит;
//! - `!шаблон` снова исключает; решает последнее совпадение, как в gitignore.

use anyhow::Context;
use regex::Regex;

/// Разобранный список.
#[derive(Debug)]
pub struct PathList {
    rules: Vec<(bool, Regex, String)>,
}

impl PathList {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut rules = Vec::new();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (include, pat) = match line.strip_prefix('!') {
                Some(rest) => (false, rest.trim()),
                None => (true, line),
            };
            let re = glob_regex(pat).with_context(|| format!("line {}: {line:?}", n + 1))?;
            rules.push((include, re, line.to_owned()));
        }
        Ok(Self { rules })
    }

    /// Путь (через `/`, от корня) в списке?
    pub fn matches(&self, path: &str) -> bool {
        let mut hit = false;
        for (include, re, _) in &self.rules {
            if re.is_match(path) {
                hit = *include;
            }
        }
        hit
    }
}

/// Глоб → якорный regex.
fn glob_regex(pat: &str) -> anyhow::Result<Regex> {
    let pat = pat.trim_start_matches('/');
    anyhow::ensure!(!pat.is_empty(), "empty pattern");
    let (body, dir_only) = match pat.strip_suffix('/') {
        Some(b) => (b, true),
        None => (pat, false),
    };
    let mut re = String::from("^");
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    re.push_str("(?:.*/)?");
                    i += 3;
                } else {
                    re.push_str(".*");
                    i += 2;
                }
                continue;
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    re.push_str(if dir_only { "/.*$" } else { "(?:/.*)?$" });
    Ok(Regex::new(&re)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_pattern_takes_the_whole_folder_only() {
        let l = PathList::parse("# c\n\ndocs/architecture/\n").unwrap();
        assert!(l.matches("docs/architecture/a.md"));
        assert!(l.matches("docs/architecture/deep/b.md"));
        assert!(!l.matches("docs/architecture"));
        assert!(!l.matches("docs/architecture-old/a.md"));
        assert!(!l.matches("x/docs/architecture/a.md"));
    }

    #[test]
    fn file_pattern_is_anchored_and_exact() {
        let l = PathList::parse("README.md\n/Cargo.toml\n").unwrap();
        assert!(l.matches("README.md"));
        assert!(l.matches("Cargo.toml"));
        assert!(!l.matches("crates/x/README.md"));
        assert!(!l.matches("README.md.bak"));
    }

    #[test]
    fn stars_respect_slashes() {
        let l = PathList::parse("corpus/build/*.exe\napp/**/*.png\n").unwrap();
        assert!(l.matches("corpus/build/a.exe"));
        assert!(!l.matches("corpus/build/sub/a.exe"));
        assert!(l.matches("app/a.png"));
        assert!(l.matches("app/x/y/a.png"));
        assert!(!l.matches("app/a.png.txt"));
    }

    #[test]
    fn last_match_wins_with_negation() {
        let l = PathList::parse("crates/\n!crates/*/notes/\ncrates/a/notes/keep.md\n").unwrap();
        assert!(l.matches("crates/a/src/lib.rs"));
        assert!(!l.matches("crates/a/notes/x.md"));
        assert!(l.matches("crates/a/notes/keep.md"));
    }

    #[test]
    fn regex_metacharacters_are_literal() {
        let l = PathList::parse("a+b(c).md\n").unwrap();
        assert!(l.matches("a+b(c).md"));
        assert!(!l.matches("aab(c).md"));
    }

    #[test]
    fn unlisted_paths_are_excluded() {
        let l = PathList::parse("docs/ida.md\n").unwrap();
        assert!(!l.matches("docs/handoff/x.md"));
        assert!(!l.matches("feeback_data.md"));
    }

    #[test]
    fn the_tracked_lists_parse() {
        let root = crate::corpus::repo_root().join("xtask").join("publish");
        for f in ["allow.txt", "binary_allow.txt"] {
            let text = std::fs::read_to_string(root.join(f)).unwrap();
            PathList::parse(&text).unwrap();
        }
        let allow =
            PathList::parse(&std::fs::read_to_string(root.join("allow.txt")).unwrap()).unwrap();
        assert!(allow.matches("crates/vect-ui/src/lib.rs"));
        assert!(!allow.matches("docs/handoff/anything.md"));
        assert!(!allow.matches("docs/superpowers/plans/x.md"));
        assert!(!allow.matches("openspec/changes/x/tasks.md"));
    }
}
