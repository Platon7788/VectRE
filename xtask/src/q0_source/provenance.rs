//! Bind measured /EP offsets to original translation-unit ownership from /E.
use std::path::Path;

pub(super) struct Ownership(Vec<Line>);

struct Line {
    start: usize,
    end: usize,
    owned: bool,
}

impl Ownership {
    pub(super) fn owns(&self, byte: usize) -> Option<bool> {
        let line = self.0.get(self.0.partition_point(|line| line.end <= byte))?;
        (line.start <= byte).then_some(line.owned)
    }
}

pub(super) fn source_ownership(
    plain: &str,
    directed: &str,
    source: &Path,
) -> Result<Ownership, String> {
    let expected =
        source.to_str().ok_or("source name cannot be represented in UTF-8")?.replace('\\', "/");
    let mut owned = false;
    let mut saw_source = false;
    let mut result = Vec::new();
    let mut offset = 0;
    let mut plain_lines = plain
        .split_inclusive('\n')
        .map(|raw| {
            let start = offset;
            offset += raw.len();
            (start, raw.trim_end_matches(['\r', '\n']))
        })
        .filter(|(_, line)| !line.trim_ascii().is_empty());
    for (i, coded) in directed.lines().enumerate() {
        if coded.trim_ascii().is_empty() {
            continue;
        }
        if let Some(marker) = marker(coded).map_err(|why| format!("line {}: {why}", i + 1))? {
            if let Some(file) = marker {
                owned = file.replace('\\', "/").eq_ignore_ascii_case(&expected);
                saw_source |= owned;
            }
            continue;
        }
        let (start, piece) = plain_lines.next().ok_or("more text in /E than /EP")?;
        if piece != coded {
            return Err(format!("nonblank /E line {} differs from /EP byte {start}", i + 1));
        }
        result.push(Line { start, end: start + piece.len(), owned });
    }
    if plain_lines.next().is_some() {
        return Err("more text in /EP than /E".into());
    }
    if !saw_source {
        return Err("source is missing from MSVC /E line directives".into());
    }
    Ok(Ownership(result))
}

// This only compares compiler text; no marker pathname is opened or resolved.
fn marker(line: &str) -> Result<Option<Option<String>>, &'static str> {
    let Some(tail) = line.trim_ascii_start().strip_prefix("#line") else {
        return Ok(None);
    };
    if !tail.starts_with(|c: char| c.is_ascii_whitespace()) {
        return Ok(None);
    }
    let tail = tail.trim_ascii_start();
    let end = tail.find(|c: char| !c.is_ascii_digit()).unwrap_or(tail.len());
    if end == 0 {
        return Err("invalid MSVC line number");
    }
    let rest = tail[end..].trim_ascii();
    if rest.is_empty() {
        return Ok(Some(None));
    }
    let inner = rest
        .strip_prefix('"')
        .and_then(|path| path.strip_suffix('"'))
        .ok_or("invalid MSVC line filename")?;
    let mut chars = inner.chars();
    let mut decoded = String::new();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next @ ('\\' | '"')) => decoded.push(next),
                _ => return Err("unexpected escape in MSVC line filename"),
            },
            '"' => return Err("unescaped quote in MSVC line filename"),
            _ => decoded.push(c),
        }
    }
    Ok(Some(Some(decoded)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ep_matches_e_lines_and_distinguishes_included_header_code() {
        let plain = "#pragma once\r\n\nint from_header(void) { return 1; }\r\nint own(void) { return 2; }\n";
        let directed = concat!(
            "#pragma once\n",
            "#line 1 \"D:\\\\VectRE\\\\corpus\\\\types.h\"\n",
            "int from_header(void) { return 1; }\n",
            "\n#line 7 \"D:\\\\VectRE\\\\corpus\\\\loops.c\"\n",
            "int own(void) { return 2; }\n"
        );
        let m = source_ownership(plain, directed, Path::new("D:/VectRE/corpus/loops.c")).unwrap();
        assert_eq!(m.owns(plain.find("#pragma").unwrap()), Some(false));
        assert_eq!(m.owns(plain.find("from_header").unwrap()), Some(false));
        assert_eq!(m.owns(plain.find("own(").unwrap()), Some(true));
        assert_eq!(m.owns(plain.len()), None);
    }

    #[test]
    fn edited_e_content_or_missing_ownership_is_rejected() {
        let plain = "int own(void) { return 2; }\n";
        let p = Path::new("D:/VectRE/corpus/loops.c");
        let directed =
            "#line 7 \"D:\\\\VectRE\\\\corpus\\\\loops.c\"\nint own(void) { return 7; }\n";
        assert!(source_ownership(plain, directed, p).is_err());
        assert!(source_ownership(plain, plain, p).is_err());
        assert!(
            source_ownership(plain, "#line 7 without-quotes\nint own(void) { return 2; }\n", p)
                .is_err()
        );
    }
}
