//! Legacy `VECTRE_HONESTY_TEXT` frame reader; C is payload, not a grammar.

use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct FunctionText {
    pub(super) done: bool,
    pub(super) body: Vec<String>,
    /// Original lines, including `//! ` starts and unprefixed continuations.
    pub(super) diagnostics: Vec<String>,
}

/// The producer writes a header, C, then each diagnostic's raw message.
/// Only CRLF vs LF is ignored. Once a diagnostic starts, subsequent lines
/// belong to diagnostics until the next header, even if they look like C.
/// The format has no footer or length field; coverage/truncation exactly at a
/// complete line boundary needs an independent inventory from the caller.
pub(super) fn parse_export(text: &str) -> Result<BTreeMap<u64, FunctionText>, String> {
    if text.is_empty() {
        return Err("no function frames".to_owned());
    }
    if !text.ends_with('\n') {
        return Err("truncated export: missing final newline".to_owned());
    }

    let mut rows = BTreeMap::new();
    let mut current: Option<(u64, FunctionText)> = None;
    for (index, line) in text.split_terminator('\n').enumerate() {
        let at = index + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains(['\r', '\0']) {
            return Err(format!("line {at}: embedded CR or NUL in export"));
        }
        if line.starts_with("//@") {
            let (addr, done) =
                frame(line).ok_or_else(|| format!("line {at}: malformed function header"))?;
            if let Some((previous, row)) = current.take() {
                rows.insert(previous, row);
            }
            if rows.contains_key(&addr) {
                return Err(format!("line {at}: duplicate function {addr:#x}"));
            }
            current =
                Some((addr, FunctionText { done, body: Vec::new(), diagnostics: Vec::new() }));
            continue;
        }

        let Some((_, row)) = &mut current else {
            return Err(format!("line {at}: text before first function header"));
        };
        if line.starts_with("//!") && !diagnostic_start(line) {
            return Err(format!("line {at}: malformed diagnostic header"));
        }
        let lines = if line.starts_with("//!") || !row.diagnostics.is_empty() {
            &mut row.diagnostics
        } else {
            &mut row.body
        };
        lines.push(line.to_owned());
    }
    let (addr, row) = current.ok_or_else(|| "no function frames".to_owned())?;
    rows.insert(addr, row);
    Ok(rows)
}

fn frame(line: &str) -> Option<(u64, bool)> {
    let (address, state) = line.strip_prefix("//@ ")?.split_once(" done=")?;
    let done = match state {
        "true" => true,
        "false" => false,
        _ => return None,
    };
    Some((address_value(address)?, done))
}

fn diagnostic_start(line: &str) -> bool {
    let Some((kind, rest)) = line.strip_prefix("//! ").and_then(|line| line.split_once(' ')) else {
        return false;
    };
    let Some((address, _message)) = rest.split_once(": ") else { return false };
    // Debug-format enum variants in the exporter are identifiers; do not
    // hard-code today's set. The message (including an empty one) is opaque.
    let mut kind = kind.bytes();
    kind.next().is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && kind.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && address_value(address).is_some()
}

fn address_value(address: &str) -> Option<u64> {
    let hex = address.strip_prefix("0x")?;
    if hex.is_empty()
        || hex.len() > 16
        || (hex.len() > 1 && hex.starts_with('0'))
        || !hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

#[cfg(test)]
mod tests;
