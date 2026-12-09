//! Report typed outcomes. Guest names reach stdout only through the run
//! report's filter (`GuestText`): a safe character set, cut and marked.

use std::io::Write;

use anyhow::Result;
use vect_image::emulate::report::{Quality, Row, Section, Stop};
use vect_image::emulate::{Outcome, Returned};

pub(super) fn write(out: &mut impl Write, observed: &Outcome) -> Result<()> {
    let steps = observed.steps();
    match &observed.returned {
        Some(Returned { register, value, buffers }) => {
            writeln!(out, "returned {register}={value:#x} steps={steps}")?;
            for buffer in buffers {
                write!(out, "buffer arg={} hex=", buffer.argument)?;
                for byte in &buffer.bytes {
                    write!(out, "{byte:02x}")?;
                }
                writeln!(out, " bytes={} shown={}", buffer.len, buffer.bytes.len())?;
            }
        }
        None => stopped(out, &observed.report.exact.stop, steps)?,
    }
    rows(out, &observed.report.rows())
}

/// The first line of a stop: its reason and where.
fn stopped(out: &mut impl Write, stop: &Stop, steps: u64) -> Result<()> {
    write!(out, "stopped reason={}", stop.reason())?;
    match stop {
        Stop::InstructionLimit { .. } => write!(out, " source=call_limit")?,
        Stop::Budget { resource, limit, spent, .. } => write!(
            out,
            " source=engine_budget limit={limit} spent={spent} unit={}",
            resource.unit()
        )?,
        _ => {}
    }
    if let Some(at) = stop.at() {
        write!(out, " at={at:#x}")?;
    }
    writeln!(out, " steps={steps}")?;
    Ok(())
}

/// Every row of the run report, by section.
pub(super) fn rows(out: &mut impl Write, rows: &[Row]) -> Result<()> {
    for section in Section::ALL {
        let mut first = true;
        for row in rows.iter().filter(|r| r.section == section) {
            if first {
                writeln!(out, "[{}]", section.name())?;
                first = false;
            }
            let value = row.value.display();
            match row.quality {
                Quality::Exact => writeln!(out, "  {:<26} {value}", row.key)?,
                q => writeln!(out, "  {:<26} {value}  [{}]", row.key, q.name())?,
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use vect_image::emulate::{Outcome, Report, Stop};

    /// Stdout carries every row the MCP receipt and the GUI carry.
    #[test]
    fn every_report_row_is_printed() {
        let stop = Stop::UnmodelledImport {
            name: vect_image::emulate::report::GuestText::new("Evil[2J"),
            libraries: Vec::new(),
            call_site: 0x401000,
            by_dispatcher: false,
        };
        let observed = Outcome { returned: None, report: Box::new(Report::sample(stop, 20)) };
        let mut out = Vec::new();
        super::write(&mut out, &observed).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(
                "stopped reason=unmodelled_import at=0x401000 steps=20
"
            ),
            "{text}"
        );
        for row in observed.report.rows() {
            let line = format!("  {:<26} {}", row.key, row.value.display());
            assert!(
                text.lines().any(|l| l.starts_with(&line)),
                "{line}
{text}"
            );
        }
        assert!(!text.contains(''), "guest text is filtered");
        assert!(text.contains("[measured]"));
    }
}
