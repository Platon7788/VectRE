//! The `.app` block format: `[section]` headers and `key = value` lines.
//! Values are quoted strings, bare `true`/`false`, or integers. Comments
//! start with `#`. No keys outside a section; empty sections are allowed.
//! Deterministic serialization (declaration order preserved) for clean diffs.

/// A typed config value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Bool(bool),
    Int(i64),
}

/// An ordered set of sections, each an ordered set of key/value pairs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Document {
    sections: Vec<(String, Vec<(String, Value)>)>,
}

impl Document {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn section_slot(&mut self, name: &str) -> &mut Vec<(String, Value)> {
        let idx = match self.sections.iter().position(|(n, _)| n == name) {
            Some(i) => i,
            None => {
                self.sections.push((name.to_owned(), Vec::new()));
                self.sections.len() - 1
            }
        };
        &mut self.sections[idx].1
    }

    /// Insert or replace a key within a section (creating the section).
    pub fn set(&mut self, section: &str, key: &str, value: Value) {
        let slot = self.section_slot(section);
        if let Some(pair) = slot.iter_mut().find(|(k, _)| k == key) {
            pair.1 = value;
        } else {
            slot.push((key.to_owned(), value));
        }
    }

    /// Ensure a (possibly empty) section exists.
    pub fn ensure_section(&mut self, name: &str) {
        let _ = self.section_slot(name);
    }

    #[must_use]
    pub fn get(&self, section: &str, key: &str) -> Option<&Value> {
        let (_, keys) = self.sections.iter().find(|(n, _)| n == section)?;
        keys.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// All keys of a section in file order (empty for an absent section) —
    /// for sections keyed by data, such as `[windows]`.
    pub fn entries(&self, section: &str) -> impl Iterator<Item = (&str, &Value)> {
        self.sections
            .iter()
            .filter(move |(n, _)| n == section)
            .flat_map(|(_, keys)| keys.iter().map(|(k, v)| (k.as_str(), v)))
    }

    #[must_use]
    pub fn get_str(&self, section: &str, key: &str) -> Option<&str> {
        match self.get(section, key) {
            Some(Value::Str(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub fn get_bool(&self, section: &str, key: &str) -> Option<bool> {
        match self.get(section, key) {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        }
    }

    #[must_use]
    pub fn get_int(&self, section: &str, key: &str) -> Option<i64> {
        match self.get(section, key) {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        }
    }
}

/// A parse failure with a 1-based line number.
#[derive(Debug, PartialEq)]
pub struct ParseError {
    pub line: usize,
    pub reason: String,
}

fn err(line: usize, reason: &str) -> ParseError {
    ParseError { line, reason: reason.to_owned() }
}

fn is_section_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn parse_value(raw: &str, line: usize) -> Result<Value, ParseError> {
    if let Some(rest) = raw.strip_prefix('"') {
        // quoted string with \" and \\ escapes
        let mut out = String::new();
        let mut chars = rest.chars();
        loop {
            match chars.next() {
                Some('"') => {
                    if chars.next().is_some() {
                        return Err(err(line, "trailing characters after string"));
                    }
                    return Ok(Value::Str(out));
                }
                Some('\\') => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    _ => return Err(err(line, "invalid escape (only \\\" and \\\\)")),
                },
                Some(c) => out.push(c),
                None => return Err(err(line, "unterminated string")),
            }
        }
    } else if raw == "true" {
        Ok(Value::Bool(true))
    } else if raw == "false" {
        Ok(Value::Bool(false))
    } else if let Ok(n) = raw.parse::<i64>() {
        Ok(Value::Int(n))
    } else {
        Err(err(line, "value is not a string, bool, or integer"))
    }
}

/// Parse the `.app` text into a [`Document`].
///
/// # Errors
/// Returns [`ParseError`] with the 1-based line of the first problem.
pub fn parse(input: &str) -> Result<Document, ParseError> {
    let mut doc = Document::new();
    let mut current: Option<String> = None;

    for (i, raw_line) in input.lines().enumerate() {
        let line = i + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('[') {
            let Some(name) = inner.strip_suffix(']') else {
                return Err(err(line, "section header missing ']'"));
            };
            let name = name.trim();
            if !is_section_name(name) {
                return Err(err(line, "invalid section name"));
            }
            doc.ensure_section(name);
            current = Some(name.to_owned());
            continue;
        }
        let Some(section) = current.as_deref() else {
            return Err(err(line, "key/value before any section"));
        };
        let Some((key, val)) = trimmed.split_once('=') else {
            return Err(err(line, "expected key = value"));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(err(line, "empty key"));
        }
        let value = parse_value(val.trim(), line)?;
        doc.set(section, key, value);
    }

    Ok(doc)
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out
}

/// Serialize a [`Document`] back to `.app` text. Deterministic.
#[must_use]
pub fn serialize(doc: &Document) -> String {
    let mut out = String::new();
    for (si, (name, keys)) in doc.sections.iter().enumerate() {
        if si > 0 {
            out.push('\n');
        }
        out.push('[');
        out.push_str(name);
        out.push_str("]\n");
        for (k, v) in keys {
            out.push_str(k);
            out.push_str(" = ");
            match v {
                Value::Str(s) => {
                    out.push('"');
                    out.push_str(&escape(s));
                    out.push('"');
                }
                Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                Value::Int(n) => out.push_str(&n.to_string()),
            }
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_keys_and_types() {
        let doc = parse(
            "[application]\nnav_visibility = \"manual\"\n\n[window]\nmaximized = true\nwidth = 1200\n",
        )
        .unwrap();
        assert_eq!(doc.get_str("application", "nav_visibility"), Some("manual"));
        assert_eq!(doc.get_bool("window", "maximized"), Some(true));
        assert_eq!(doc.get_int("window", "width"), Some(1200));
    }

    #[test]
    fn ignores_comments_and_blank_lines() {
        let doc =
            parse("# hi\n\n[application]\n# a comment\nnav_visibility = \"auto-hide\"\n").unwrap();
        assert_eq!(doc.get_str("application", "nav_visibility"), Some("auto-hide"));
    }

    #[test]
    fn empty_section_is_allowed() {
        let doc = parse("[tiles]\n").unwrap();
        assert!(doc.get("tiles", "anything").is_none());
        assert!(serialize(&doc).contains("[tiles]"));
    }

    #[test]
    fn key_before_any_section_is_an_error() {
        let err = parse("nav_visibility = \"manual\"\n").unwrap_err();
        assert_eq!(err.line, 1);
    }

    #[test]
    fn rejects_unterminated_string_and_missing_eq_and_bad_int() {
        assert_eq!(parse("[a]\nk = \"oops\n").unwrap_err().line, 2);
        assert_eq!(parse("[a]\nno equals here\n").unwrap_err().line, 2);
        assert_eq!(parse("[a]\nk = 12x\n").unwrap_err().line, 2);
    }

    #[test]
    fn roundtrip_is_stable_and_preserves_order() {
        let mut doc = Document::new();
        doc.set("meta", "schema", Value::Int(1));
        doc.set("application", "nav_visibility", Value::Str("manual".into()));
        doc.set("window", "maximized", Value::Bool(false));
        doc.ensure_section("tiles");
        let text = serialize(&doc);
        let reparsed = parse(&text).unwrap();
        assert_eq!(reparsed, doc);
        assert_eq!(serialize(&reparsed), text);
    }

    #[test]
    fn string_escaping_roundtrips() {
        let mut doc = Document::new();
        doc.set("a", "k", Value::Str("a\"b\\c".into()));
        let reparsed = parse(&serialize(&doc)).unwrap();
        assert_eq!(reparsed.get_str("a", "k"), Some("a\"b\\c"));
    }
}
