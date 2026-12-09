//! Просмотренные исключения сканера (`xtask/publish/scan_allow.txt`).
//!
//! Строка файла: `<путь> <id правила> <хэш строки>`, дальше по желанию
//! `# почему`. Хэш — первые 12 hex sha256 от байтов строки без перевода
//! строки (`\n` и хвостового `\r`), поэтому исключение умирает вместе с
//! изменением строки. Посчитать в shell:
//!
//! ```text
//! git show master:<путь> | sed -n '<N>p' | tr -d '\r\n' | sha256sum | cut -c1-12
//! ```

use std::collections::BTreeSet;

use anyhow::bail;
use sha2::{Digest, Sha256};

use super::scan::Finding;

/// Длина хэша в hex.
pub const HASH_LEN: usize = 12;

pub fn line_hash(raw: &[u8]) -> String {
    let digest = Sha256::digest(raw);
    let mut hex = String::with_capacity(HASH_LEN);
    for b in digest.iter().take(HASH_LEN / 2) {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Набор исключений `(путь, правило, хэш)`.
#[derive(Debug, Default)]
pub struct Exceptions {
    set: BTreeSet<(String, String, String)>,
}

impl Exceptions {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut set = BTreeSet::new();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.split_once('#').map_or(raw, |(l, _)| l).trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let [path, rule, hash] = parts[..] else {
                bail!("scan_allow line {}: want `<path> <rule> <hash>`, got {line:?}", n + 1);
            };
            if hash.len() != HASH_LEN || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("scan_allow line {}: hash must be {HASH_LEN} hex digits", n + 1);
            }
            set.insert((path.to_owned(), rule.to_owned(), hash.to_ascii_lowercase()));
        }
        Ok(Self { set })
    }

    pub fn covers(&self, f: &Finding) -> bool {
        self.set.contains(&(f.path.clone(), f.rule.clone(), f.hash.clone()))
    }

    /// Записи, которым не нашлось находки: строка изменилась или ушла.
    pub fn unused<'a>(&'a self, findings: &[Finding]) -> Vec<&'a (String, String, String)> {
        self.set
            .iter()
            .filter(|(p, r, h)| {
                !findings.iter().any(|f| &f.path == p && &f.rule == r && &f.hash == h)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(line: &[u8]) -> Finding {
        Finding {
            path: "a/b.rs".into(),
            line: 3,
            rule: "hex-bytes".into(),
            text: String::new(),
            hash: line_hash(line),
        }
    }

    #[test]
    fn hash_is_sha256_prefix_of_the_line() {
        // sha256("abc") = ba7816bf8f01cfea…
        assert_eq!(line_hash(b"abc"), "ba7816bf8f01");
    }

    #[test]
    fn exception_covers_only_the_same_line() {
        let line = b"let x = 1;";
        let text =
            format!("# reviewed\na/b.rs hex-bytes {}  # synthetic vector\n", line_hash(line));
        let ex = Exceptions::parse(&text).unwrap();
        assert!(ex.covers(&finding(line)));
        // Строка изменилась — исключение больше не действует.
        assert!(!ex.covers(&finding(b"let x = 2;")));
        let mut other_rule = finding(line);
        other_rule.rule = "email".into();
        assert!(!ex.covers(&other_rule));
        let mut other_path = finding(line);
        other_path.path = "a/c.rs".into();
        assert!(!ex.covers(&other_path));
    }

    #[test]
    fn stale_exceptions_are_reported() {
        let text = format!("a/b.rs hex-bytes {}\n", line_hash(b"old"));
        let ex = Exceptions::parse(&text).unwrap();
        assert_eq!(ex.unused(&[finding(b"new")]).len(), 1);
        assert!(ex.unused(&[finding(b"old")]).is_empty());
    }

    #[test]
    fn malformed_lines_are_errors() {
        assert!(Exceptions::parse("a/b.rs hex-bytes\n").is_err());
        assert!(Exceptions::parse("a/b.rs hex-bytes nothex000000\n").is_err());
        assert!(Exceptions::parse("a/b.rs hex-bytes abc\n").is_err());
    }
}
