//! Каждое правило — положительный и отрицательный пример. Строки собираются
//! во время выполнения из частей, чтобы этот файл (он тоже публикуется) не
//! совпадал с правилами сам.

use super::*;

fn ids(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    scan_line(&builtin_rules(), "t.txt", 1, line.as_bytes(), &mut out);
    out.into_iter().map(|f| f.rule).collect()
}

fn hits(line: &str, rule: &str) -> bool {
    ids(line).iter().any(|r| r == rule)
}

fn j(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn email() {
    assert!(hits(&j(&["mail ", "jane.doe", "@", "example", ".org", " now"]), "email"));
    assert!(!hits(&j(&["Co-Authored-By: X <", "noreply", "@", "example", ".com>"]), "email"));
    assert!(!hits(&j(&["1+x", "@", "users.noreply.github", ".com"]), "email"));
    assert!(!hits("a @ b . org, foo@1.2.3, @attr", "email"));
}

#[test]
fn user_profile_paths_in_both_slash_styles() {
    assert!(hits(&j(&["C", r":\", "Users", r"\", "someone", r"\x"]), "user-path"));
    assert!(hits(&j(&["\"d", r":\\", "users", r"\\", "someone", "\""]), "user-path"));
    assert!(hits(&j(&["E", ":/", "Users", "/", "someone", "/AppData"]), "user-path"));
    assert!(hits(&j(&["cd /", "c/", "Users", "/", "someone"]), "user-path"));
    assert!(!hits(&j(&["C", r":\", "Users", r"\", "<name>", r"\x"]), "user-path"));
    assert!(!hits(&j(&["C", r":\", "Users", r"\", "%USERNAME%"]), "user-path"));
    assert!(!hits(&j(&["C", r":\", "Users", r"\", "Public"]), "user-path"));
    assert!(!hits(r"C:\Program Files\x, D:\work\users.txt", "user-path"));
}

#[test]
fn private_ipv4_ranges() {
    for a in [
        ["10", "1", "2", "3"],
        ["172", "20", "0", "9"],
        ["192", "168", "1", "4"],
        ["100", "100", "9", "1"],
    ] {
        assert!(hits(&format!("host {}", a.join(".")), "private-ip"), "{a:?}");
    }
    for a in [
        ["172", "32", "0", "1"],
        ["100", "128", "0", "1"],
        ["8", "8", "8", "8"],
        ["10", "1", "2", "300"],
    ] {
        assert!(!hits(&format!("host {}", a.join(".")), "private-ip"), "{a:?}");
    }
    // Куски версий и длинные цепочки — не адреса.
    assert!(!hits(&j(&["v1.", "10.0", ".0.1", ".2"]), "private-ip"));
    assert!(!hits(&j(&["1.2.", "10.0", ".0.1"]), "private-ip"));
    // Точка в конце предложения не мешает.
    assert!(hits(&j(&["at ", "10.0", ".0.1."]), "private-ip"));
}

#[test]
fn urls_to_raw_ips_but_not_loopback() {
    assert!(hits(&j(&["http", "://", "203.0.113.5", ":3000/x"]), "ip-url"));
    assert!(hits(&j(&["HTTPS", "://", "8.8.8.8/"]), "ip-url"));
    assert!(!hits(&j(&["http", "://", "127.0.0.1", ":7777/mcp"]), "ip-url"));
    assert!(!hits(&j(&["http", "://", "0.0.0.0", ":80"]), "ip-url"));
    assert!(!hits(&j(&["https", "://", "example.org/1.2.3.4"]), "ip-url"));
}

#[test]
fn token_shapes() {
    let body = "A1b2C3d4E5f6G7h8I9j0K1l2";
    assert!(hits(&j(&["gh", "p_", body]), "token-github"));
    assert!(hits(&j(&["github", "_pat_", body]), "token-github"));
    assert!(hits(&j(&["gl", "pat-", body]), "token-gitlab"));
    assert!(hits(&j(&["xo", "xb-", "1234-5678-abcdef"]), "token-slack"));
    assert!(hits(&j(&["AK", "IA", "ABCDEFGHIJKLMNOP"]), "token-aws"));
    assert!(hits(&j(&["-----BEGIN ", "RSA ", "PRIVATE", " KEY-----"]), "private-key"));
    assert!(hits(&j(&["-----BEGIN ", "PRIVATE", " KEY-----"]), "private-key"));
    assert!(hits(&j(&["XFLOW", "_TOKEN=", "s3cr3t"]), "xflow-token"));
    assert!(hits(&j(&["XFLOW", "_TOKEN = \"", "s3cr3t\""]), "xflow-token"));
    // Префикс без тела, плейсхолдеры и публичные ключи — не находки.
    assert!(!hits(&j(&["gh", "p_ short"]), "token-github"));
    assert!(!hits(&j(&["XFLOW", "_TOKEN=", "<token>"]), "xflow-token"));
    assert!(!hits(&j(&["XFLOW", "_TOKEN=", "$TOKEN"]), "xflow-token"));
    assert!(!hits("XFLOW_TOKEN is read from the environment", "xflow-token"));
    assert!(!hits(&j(&["-----BEGIN ", "PUBLIC", " KEY-----"]), "private-key"));
}

#[test]
fn private_file_names() {
    assert!(hits(&j(&["see CLAUDE", ".local", ".md"]), "private-file"));
    assert!(hits(&j(&["AGENTS", ".local", ".md"]), "private-file"));
    assert!(hits(&j(&["/local", "-notes", "/x.txt"]), "private-file"));
    assert!(hits(&j(&["local", "-notes", "/"]), "private-file"));
    assert!(!hits("CLAUDE.md and AGENTS.md", "private-file"));
    assert!(!hits(&j(&["my-local", "-notes", "/x"]), "private-file"));
}

#[test]
fn spaced_hex_runs() {
    let eight = ["4d", "5a", "90", "00", "03", "00", "00", "00"];
    assert!(hits(&format!("{} ", eight.join(" ")), "hex-bytes"));
    assert!(!hits(&format!("{} ", eight[..7].join(" ")), "hex-bytes"));
    assert!(!hits(&eight.join(""), "hex-bytes"));
}

#[test]
fn local_patterns_add_rules() {
    let rules = local_rules("# comment\n\nsecret-[0-9]+\n").unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, "local-3");
    let mut out = Vec::new();
    scan_line(&rules, "p", 7, j(&["x secret", "-42 y"]).as_bytes(), &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].line, 7);
    assert!(local_rules("(unclosed\n").is_err());
}

#[test]
fn text_lines_are_numbered_and_crlf_is_stripped() {
    let data = j(&["ok\r\n", "x ", "AGENTS", ".local", ".md\r\n", "end"]);
    let out = scan_text(&builtin_rules(), "f", data.as_bytes());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].line, 2);
    let line = j(&["x ", "AGENTS", ".local", ".md"]);
    assert_eq!(out[0].hash, crate::publish::exceptions::line_hash(line.as_bytes()));
}

#[test]
fn clean_code_has_no_findings() {
    let text = "fn main() {\n    let v = \"1.10.0\";\n    println!(\"{v}\");\n}\n";
    assert!(scan_text(&builtin_rules(), "m.rs", text.as_bytes()).is_empty());
}

#[test]
fn binary_detection_and_masking() {
    assert!(is_binary(b"MZ\0\x90"));
    assert!(!is_binary("текст".as_bytes()));
    assert_eq!(mask("abcdefghijklmnop"), "abcd********mnop");
    assert_eq!(mask("abcdef"), "ab**ef");
    assert_eq!(mask("abc"), "***");
}
