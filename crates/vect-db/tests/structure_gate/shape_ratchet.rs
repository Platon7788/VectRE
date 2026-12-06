//! Q0 shape ratchet record format and exact comparison.

use std::collections::{BTreeMap, BTreeSet};

pub(super) type Record = BTreeMap<String, String>;
const HEADER: &str = "# Q0 1.4 shape ratchet v1";

pub(super) fn encode(rows: &Record) -> String {
    let mut text = String::from(HEADER);
    text.push('\n');
    for (key, value) in rows {
        assert!(!key.is_empty() && !key.contains(['\t', '\r', '\n']), "invalid key {key:?}");
        assert!(!value.is_empty() && !value.contains(['\r', '\n']), "invalid value for {key:?}");
        text.push_str(key);
        text.push('\t');
        text.push_str(value);
        text.push('\n');
    }
    text
}

pub(super) fn compare(expected: &str, observed: &Record) -> Result<(), String> {
    if expected.contains('\r') {
        return Err("shape record: unexpected CR (use LF)".into());
    }
    let mut lines = expected.split_terminator('\n');
    if lines.next() != Some(HEADER) {
        return Err(format!("shape record: expected format header {HEADER:?}"));
    }
    if !expected.ends_with('\n') {
        return Err("shape record: missing final LF".into());
    }

    let mut wanted = BTreeMap::<&str, &str>::new();
    for (index, line) in lines.enumerate() {
        let number = index + 2;
        let Some((key, value)) = line.split_once('\t') else {
            return Err(format!("shape record line {number}: missing tab"));
        };
        if key.is_empty() {
            return Err(format!("shape record line {number}: empty key"));
        }
        if value.is_empty() {
            return Err(format!("shape record line {number}: empty value for {key:?}"));
        }
        if wanted.contains_key(key) {
            return Err(format!("shape record line {number}: duplicate key {key:?}"));
        }
        if wanted.last_key_value().is_some_and(|(&previous, _)| previous > key) {
            return Err(format!("shape record line {number}: key {key:?} out of order"));
        }
        wanted.insert(key, value);
    }

    let keys: BTreeSet<_> =
        wanted.keys().copied().chain(observed.keys().map(String::as_str)).collect();
    let mut diff = Vec::new();
    for key in keys {
        match (wanted.get(key).copied(), observed.get(key).map(String::as_str)) {
            (None, Some(after)) => diff.push(format!("added {key:?}: {after:?}")),
            (Some(before), None) => diff.push(format!("removed {key:?}: {before:?}")),
            (Some(before), Some(after)) if before != after => {
                diff.push(format!("changed {key:?}: {before:?} -> {after:?}"));
            }
            _ => {}
        }
    }
    if diff.is_empty() { Ok(()) } else { Err(diff.join("\n")) }
}

#[cfg(test)]
mod tests {
    use super::{HEADER, Record, compare, encode};

    #[test]
    fn canonical_encoding_round_trips_utf8_and_tabs() {
        let rows = Record::from([
            ("écho".into(), "значение".into()),
            ("alpha".into(), "complete\t4\t2".into()),
        ]);
        let text = encode(&rows);
        assert_eq!(text, "# Q0 1.4 shape ratchet v1\nalpha\tcomplete\t4\t2\nécho\tзначение\n");
        assert_eq!(compare(&text, &rows), Ok(()));
        assert_eq!(compare(&format!("{HEADER}\n"), &Record::new()), Ok(()));
    }

    #[test]
    fn rejects_noncanonical_records() {
        let rows = Record::new();
        for (text, error) in [
            ("", "header"),
            ("a\t1\n", "header"),
            ("# \n", "header"),
            ("# Q0 1.4 shape ratchet v999\n", "header"),
        ] {
            let actual = compare(text, &rows).expect_err(text);
            assert!(actual.contains(error), "{text:?}: expected {error:?}; got {actual:?}");
        }
        for (body, error) in [
            ("# second\n", "missing tab"),
            ("\n", "missing tab"),
            ("a\t1", "missing final LF"),
            ("a\t1\r\n", "unexpected CR"),
            ("\t1\n", "empty key"),
            ("a\n", "missing tab"),
            ("a\t\n", "empty value"),
            ("a\t1\na\t2\n", "duplicate key"),
            ("b\t1\na\t2\n", "out of order"),
        ] {
            let text = format!("{HEADER}\n{body}");
            let actual = compare(&text, &rows).expect_err(&text);
            assert!(actual.contains(error), "{text:?}: expected {error:?}; got {actual:?}");
        }
    }

    #[test]
    fn reports_every_added_removed_and_changed_key_in_order() {
        let rows = Record::from([
            ("b-added".into(), "B".into()),
            ("c-changed".into(), "after".into()),
            ("d-same".into(), "D".into()),
        ]);
        let old = format!("{HEADER}\na-removed\tA\nc-changed\tbefore\nd-same\tD\n");
        assert_eq!(
            compare(&old, &rows).unwrap_err(),
            "removed \"a-removed\": \"A\"\nadded \"b-added\": \"B\"\nchanged \"c-changed\": \"before\" -> \"after\"",
        );
    }

    #[test]
    fn equal_totals_cannot_hide_a_status_swap() {
        let old = format!("{HEADER}\na\tcomplete\t3\nb\tpartial\nsum\t3\n");
        let rows = Record::from([
            ("a".into(), "partial".into()),
            ("b".into(), "complete\t3".into()),
            ("sum".into(), "3".into()),
        ]);
        assert_eq!(
            compare(&old, &rows).unwrap_err(),
            "changed \"a\": \"complete\\t3\" -> \"partial\"\nchanged \"b\": \"partial\" -> \"complete\\t3\"",
        );
    }
}
