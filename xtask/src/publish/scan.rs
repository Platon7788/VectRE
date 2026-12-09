//! Сканер утечек: правила по строкам текста.
//!
//! Правила намеренно требуют «тело» у токенов и собираются из литералов,
//! которые сами себе не совпадают: исходник сканера тоже публикуется и
//! проходит через этот же сканер.

use anyhow::Context;
use regex::Regex;

/// Фильтр совпадения: `false` — совпадение не находка.
type Accept = fn(&regex::Captures<'_>, &str) -> bool;

/// Одно правило: id для отчёта и исключений, regex и фильтр совпадения.
pub struct Rule {
    pub id: String,
    re: Regex,
    accept: Accept,
}

fn rule(id: &str, re: &str, accept: Accept) -> Rule {
    Rule { id: id.to_owned(), re: Regex::new(re).expect("built-in rule compiles"), accept }
}

/// Находка: где, каким правилом и что совпало.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub path: String,
    /// Номер строки с 1; 0 — само имя пути.
    pub line: usize,
    pub rule: String,
    pub text: String,
    /// Короткий хэш строки целиком (см. [`super::exceptions::line_hash`]).
    pub hash: String,
}

fn any(_: &regex::Captures<'_>, _: &str) -> bool {
    true
}

/// Адрес почты, кроме `noreply@…` и адресов-заглушек GitHub
/// (`…@users.noreply.github.com`).
fn email_ok(c: &regex::Captures<'_>, _: &str) -> bool {
    let local = c.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
    let domain = c.get(2).map_or("", |m| m.as_str()).to_ascii_lowercase();
    local != "noreply" && domain != "users.noreply.github.com"
}

/// Имя профиля, которое не плейсхолдер (`<name>`, `%USERNAME%`, `$env:…`,
/// `{user}`, `*`) и не общий профиль Windows.
fn user_ok(c: &regex::Captures<'_>, _: &str) -> bool {
    let name = c.get(1).map_or("", |m| m.as_str());
    let shared = ["public", "default", "default user", "all users"];
    !(name.is_empty()
        || name.starts_with(['<', '%', '$', '{', '*', '.'])
        || shared.contains(&name.to_ascii_lowercase().as_str()))
}

/// Четыре октета — целый адрес (не кусок версии `1.10.0.0.1`) из 10/8,
/// 172.16/12, 192.168/16 или 100.64/10.
fn private_ip(c: &regex::Captures<'_>, line: &str) -> bool {
    let m = c.get(0).expect("whole match");
    let before = line[..m.start()].chars().next_back();
    let after: Vec<char> = line[m.end()..].chars().take(2).collect();
    if before.is_some_and(|b| b.is_ascii_digit() || b == '.') {
        return false;
    }
    if after.first().is_some_and(|a| a.is_ascii_digit())
        || (after.first() == Some(&'.') && after.get(1).is_some_and(|a| a.is_ascii_digit()))
    {
        return false;
    }
    let o: Vec<u32> = (1..=4).filter_map(|i| c.get(i)?.as_str().parse().ok()).collect();
    if o.len() != 4 || o.iter().any(|&x| x > 255) {
        return false;
    }
    matches!((o[0], o[1]), (10, _) | (172, 16..=31) | (192, 168) | (100, 64..=127))
}

/// URL на голый IP, кроме петли (127/8) и `0.0.0.0`.
fn ip_url(c: &regex::Captures<'_>, _: &str) -> bool {
    let first: u32 = c.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
    first != 127 && first != 0
}

/// Встроенные правила. Каждое — регулярка, которая не совпадает со своим
/// же исходным текстом.
pub fn builtin_rules() -> Vec<Rule> {
    let r = rule;
    vec![
        r(
            "email",
            r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b",
            email_ok,
        ),
        r(
            "user-path",
            r"(?i)(?:\b[a-z]:[\\/]+|(?:^|[^\w])/(?:mnt/)?[a-z]/)users[\\/]+([^\\/\s'`]+)",
            user_ok,
        ),
        r("private-ip", r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", private_ip),
        r("ip-url", r"(?i)\bhttps?://(\d{1,3})\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", ip_url),
        r("token-github", r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})", any),
        r("token-gitlab", r"\bglpat-[A-Za-z0-9_-]{20,}", any),
        r("token-slack", r"\bxox[abposr]-[A-Za-z0-9-]{10,}", any),
        r("token-aws", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", any),
        r("private-key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", any),
        r("xflow-token", r#"XFLOW_TOKEN\s*=\s*["']?[^\s"'`<>$%{}]+"#, any),
        r(
            "private-file",
            r"(?i)CLAUDE[.]local[.]md|AGENTS[.]local[.]md|(?:^|[^\w-])local-notes[/\\]",
            any,
        ),
        r("hex-bytes", r"(?:[0-9a-fA-F]{2} ){8,}", any),
    ]
}

/// Свои шаблоны владельца: по regex на строку, `#` — комментарий. Id —
/// `local-<номер строки>`; текст шаблона в отчёт не попадает.
pub fn local_rules(text: &str) -> anyhow::Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        rules.push(Rule {
            id: format!("local-{}", n + 1),
            re: Regex::new(line).with_context(|| format!("private pattern on line {}", n + 1))?,
            accept: any,
        });
    }
    Ok(rules)
}

/// Байты содержат NUL в первых 8000 — двоичный файл (эвристика git).
pub fn is_binary(data: &[u8]) -> bool {
    data[..data.len().min(8000)].contains(&0)
}

/// Находки в одной строке.
pub fn scan_line(rules: &[Rule], path: &str, line_no: usize, raw: &[u8], out: &mut Vec<Finding>) {
    let line = String::from_utf8_lossy(raw);
    for rule in rules {
        for c in rule.re.captures_iter(&line) {
            if (rule.accept)(&c, &line) {
                out.push(Finding {
                    path: path.to_owned(),
                    line: line_no,
                    rule: rule.id.clone(),
                    text: c[0].trim().to_owned(),
                    hash: super::exceptions::line_hash(raw),
                });
            }
        }
    }
}

/// Находки в тексте файла (строки без `\n` и хвостового `\r`).
pub fn scan_text(rules: &[Rule], path: &str, data: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, raw) in data.split(|&b| b == b'\n').enumerate() {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        scan_line(rules, path, i + 1, raw, &mut out);
    }
    out
}

/// Середина совпадения скрыта: в выводе не повторяется сама утечка.
pub fn mask(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let keep = match chars.len() {
        0..=4 => 0,
        5..=10 => 2,
        _ => 4,
    };
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("{head}{}{tail}", "*".repeat(chars.len() - 2 * keep))
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;
