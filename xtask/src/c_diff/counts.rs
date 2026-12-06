//! Independent row coverage from the C honesty runner's stdout table.

use std::collections::BTreeMap;

use super::snapshot::FunctionText;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Coverage {
    pub(super) functions: usize,
    pub(super) printed: usize,
    pub(super) done: usize,
}

impl Coverage {
    fn parse(name: &str, values: impl Iterator<Item = impl AsRef<str>>) -> Result<Self, String> {
        let mut values = values.map(|v| v.as_ref().parse::<usize>());
        let mut next = || {
            values
                .next()
                .and_then(Result::ok)
                .ok_or_else(|| format!("bad coverage count for {name}"))
        };
        let row = Self { functions: next()?, printed: next()?, done: next()? };
        if row.functions == 0 || row.printed > row.functions || row.done > row.functions {
            return Err(format!("invalid coverage counts for {name}: {row:?}"));
        }
        Ok(row)
    }

    fn add(self, rhs: Self) -> Result<Self, String> {
        let sum =
            |a: usize, b| a.checked_add(b).ok_or_else(|| "coverage counter overflow".to_owned());
        Ok(Self {
            functions: sum(self.functions, rhs.functions)?,
            printed: sum(self.printed, rhs.printed)?,
            done: sum(self.done, rhs.done)?,
        })
    }
}

/// The report counts rows before attempting to export C, including functions
/// with unavailable text. Match it to the capture, never trust frame count alone.
pub(super) fn read_report(report: &str) -> Result<BTreeMap<String, Coverage>, String> {
    let mut table = BTreeMap::new();
    let mut total = Coverage::default();
    let mut open = false;
    let mut complete = false;
    for line in report.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        if name == "образ" && fields.next() == Some("функций") {
            if open || complete {
                return Err("duplicate C honesty coverage table".to_owned());
            }
            open = true;
            continue;
        }
        if !open {
            continue;
        }
        if name == "итого" {
            let reported = Coverage::parse(name, fields)?;
            if table.is_empty() || reported != total {
                return Err(format!(
                    "incomplete coverage table: rows add to {total:?}, total says {reported:?}"
                ));
            }
            open = false;
            complete = true;
            continue;
        }
        let stem = name
            .strip_suffix(".exe")
            .ok_or_else(|| format!("expected corpus image name, got {name:?}"))?;
        if stem.is_empty()
            || !stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(format!("unexpected corpus image name {name:?}"));
        }
        let row = Coverage::parse(name, fields)?;
        if table.insert(stem.to_owned(), row).is_some() {
            return Err(format!("duplicate corpus image count {stem}"));
        }
        total = total.add(row)?;
    }
    if !complete {
        return Err("missing or incomplete C honesty coverage table".to_owned());
    }
    Ok(table)
}

pub(super) fn confirm(
    name: &str,
    want: Coverage,
    got: &BTreeMap<u64, FunctionText>,
) -> Result<(), String> {
    let have = Coverage {
        functions: got.len(),
        printed: got.values().filter(|row| !row.body.is_empty()).count(),
        done: got.values().filter(|row| row.done).count(),
    };
    if have != want {
        return Err(format!("{name}: export coverage {have:?}, expected {want:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
