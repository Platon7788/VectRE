//! Deterministic printed-C changes; addresses only join within the same PE bytes.
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    ops::Range,
};

use super::{
    hunk::{Kind, hunks},
    snapshot::FunctionText,
};

pub(super) struct ImageDump {
    pub(super) pe_sha256: [u8; 32],
    pub(super) pdb_sha256: [u8; 32],
    pub(super) rows: BTreeMap<u64, FunctionText>,
}

pub(super) fn write_diff(
    old: &BTreeMap<String, ImageDump>,
    new: &BTreeMap<String, ImageDump>,
    out: &mut impl Write,
) -> io::Result<()> {
    for name in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
        match (old.get(name), new.get(name)) {
            (Some(a), Some(b)) if a.pe_sha256 == b.pe_sha256 => {
                if a.pdb_sha256 != b.pdb_sha256 {
                    writeln!(
                        out,
                        "PDB differs for {name}: {} -> {}",
                        hex(&a.pdb_sha256),
                        hex(&b.pdb_sha256)
                    )?;
                }
                let addresses: BTreeSet<_> = a.rows.keys().chain(b.rows.keys()).copied().collect();
                for pc in addresses {
                    compare_row(name, pc, a.rows.get(&pc), b.rows.get(&pc), out)?;
                }
            }
            (Some(a), Some(b)) => {
                writeln!(
                    out,
                    "fixture replaced {name}: PE {} -> {}",
                    hex(&a.pe_sha256),
                    hex(&b.pe_sha256)
                )?;
                for (&pc, row) in &a.rows {
                    compare_row(name, pc, Some(row), None, out)?;
                }
                for (&pc, row) in &b.rows {
                    compare_row(name, pc, None, Some(row), out)?;
                }
            }
            (Some(a), None) => {
                writeln!(out, "fixture removed {name}: PE {}", hex(&a.pe_sha256))?;
                for (&pc, row) in &a.rows {
                    compare_row(name, pc, Some(row), None, out)?;
                }
            }
            (None, Some(b)) => {
                writeln!(out, "fixture added {name}: PE {}", hex(&b.pe_sha256))?;
                for (&pc, row) in &b.rows {
                    compare_row(name, pc, None, Some(row), out)?;
                }
            }
            (None, None) => unreachable!("fixture names come from either snapshot"),
        }
    }
    Ok(())
}

fn hex(hash: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(64);
    for b in hash {
        write!(result, "{b:02x}").expect("write hash to String");
    }
    result
}

fn compare_row(
    name: &str,
    addr: u64,
    old: Option<&FunctionText>,
    new: Option<&FunctionText>,
    out: &mut impl Write,
) -> io::Result<()> {
    if old == new {
        return Ok(());
    }
    let change = match (old.is_some(), new.is_some()) {
        (true, true) => "changed",
        (true, false) => "removed",
        (false, true) => "added",
        (false, false) => unreachable!("absent rows are identical"),
    };
    writeln!(out, "function {change} {name} {addr:#x}")?;
    if old.map(|f| f.done) != new.map(|f| f.done) {
        writeln!(out, "@@ [other] status @@")?;
        if let Some(row) = old {
            writeln!(out, "-done={}", row.done)?;
        }
        if let Some(row) = new {
            writeln!(out, "+done={}", row.done)?;
        }
    }
    let old_body = old.map_or(&[][..], |f| f.body.as_slice());
    let new_body = new.map_or(&[][..], |f| f.body.as_slice());
    for h in hunks(old_body, new_body) {
        let kind = match h.kind {
            Kind::Parens => "parens",
            Kind::Names => "names",
            Kind::Shape => "shape",
            Kind::Type => "type",
            Kind::Other => "other",
        };
        let (x, y) = (line_span(&h.old), line_span(&h.new));
        writeln!(out, "@@ -{},{} +{},{} [{kind}] @@", x.0, x.1, y.0, y.1)?;
        changed_lines(out, &old_body[h.old], &new_body[h.new])?;
    }
    let old_diag = old.map_or(&[][..], |f| f.diagnostics.as_slice());
    let new_diag = new.map_or(&[][..], |f| f.diagnostics.as_slice());
    if old_diag != new_diag {
        writeln!(out, "@@ [other] diagnostics @@")?;
        changed_lines(out, old_diag, new_diag)?;
    }
    Ok(())
}

fn line_span(range: &Range<usize>) -> (usize, usize) {
    (range.start + usize::from(!range.is_empty()), range.len())
}

fn changed_lines(out: &mut impl Write, old: &[String], new: &[String]) -> io::Result<()> {
    for line in old {
        writeln!(out, "-{line}")?;
    }
    for line in new {
        writeln!(out, "+{line}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
