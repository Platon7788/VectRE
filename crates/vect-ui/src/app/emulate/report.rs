//! The run report in the run dialog: every row of `Report::rows`, by
//! section, with its quality mark. The same rows reach MCP and the CLI.

use vect_image::emulate::report::{Quality, Row, Section, Stop};

use crate::i18n::{Key, Locale};

/// The localized one-line verdict of a stop.
pub(super) fn stop_label(loc: Locale, stop: &Stop) -> String {
    let key = match stop {
        Stop::InstructionLimit { .. } => Key::EmulateStepLimit,
        Stop::Budget { resource, .. } => match resource {
            rdex::facts::BudgetResource::Instructions => Key::EmulateStepLimit,
            rdex::facts::BudgetResource::WallTime => Key::EmulateWallLimit,
            rdex::facts::BudgetResource::Calls => Key::EmulateCallLimit,
            rdex::facts::BudgetResource::HostMemory => Key::EmulateMemoryLimit,
        },
        Stop::GuestException { .. } | Stop::FastFail { .. } => Key::EmulateGuestException,
        Stop::UnmappedAccess { .. } => Key::EmulateUnmapped,
        Stop::UnsupportedInstruction { .. } => Key::EmulateUnsupported,
        Stop::UnmodelledImport { .. } | Stop::UnboundSlot { .. } => Key::EmulateImport,
        _ => Key::EmulateOtherStop,
    };
    loc.t(key).to_owned()
}

fn section_title(loc: Locale, section: Section) -> &'static str {
    loc.t(match section {
        Section::Verdict => Key::EmulateSectionVerdict,
        Section::Steps => Key::EmulateSectionSteps,
        Section::Limits => Key::EmulateSectionLimits,
        Section::Speed => Key::EmulateSectionSpeed,
        Section::Coverage => Key::EmulateSectionCoverage,
        Section::Calls => Key::EmulateSectionCalls,
        Section::Writes => Key::EmulateSectionWrites,
        Section::Exceptions => Key::EmulateSectionExceptions,
        Section::Registers => Key::EmulateSectionRegisters,
        Section::Stamp => Key::EmulateSectionStamp,
    })
}

fn quality_mark(loc: Locale, quality: Quality) -> Option<&'static str> {
    match quality {
        Quality::Exact => None,
        Quality::Measured => Some(loc.t(Key::EmulateQualityMeasured)),
        Quality::Truncated => Some(loc.t(Key::EmulateQualityTruncated)),
        Quality::Unknown => Some(loc.t(Key::EmulateQualityUnknown)),
    }
}

/// The report, one collapsible section each; the verdict opens by default,
/// every section with `open_all`.
pub(super) fn show(ui: &mut egui::Ui, loc: Locale, rows: &[Row], open_all: bool) {
    ui.separator();
    ui.strong(loc.t(Key::EmulateReport));
    egui::ScrollArea::vertical()
        .id_salt("emulate-report")
        .max_height(320.0)
        .show(ui, |ui| sections(ui, loc, rows, open_all));
}

/// The sections, without the scroll area. `open_all` sets every section's
/// first state; the verdict starts open regardless.
fn sections(ui: &mut egui::Ui, loc: Locale, rows: &[Row], open_all: bool) {
    for section in Section::ALL {
        let in_section: Vec<&Row> = rows.iter().filter(|r| r.section == section).collect();
        if in_section.is_empty() {
            continue;
        }
        egui::CollapsingHeader::new(section_title(loc, section))
            .id_salt(section.name())
            .default_open(open_all || section == Section::Verdict)
            .show(ui, |ui| {
                let grid = egui::Grid::new(("emulate-report-grid", section.name())).striped(true);
                grid.show(ui, |ui| {
                    for row in in_section {
                        ui.monospace(row.key);
                        ui.monospace(row.value.display());
                        match quality_mark(loc, row.quality) {
                            Some(mark) => ui.weak(mark),
                            None => ui.label(""),
                        };
                        ui.end_row();
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use vect_image::emulate::{Report, Stop};

    use super::*;

    /// The dialog shows every row the MCP receipt and the CLI carry.
    #[test]
    fn every_report_row_is_drawn() {
        let report =
            Report::sample(Stop::GuestException { code: 0xc000_0005, at: 0x401030, depth: 1 }, 20);
        let rows = report.rows();
        let ctx = egui::Context::default();
        let mut text = Vec::new();
        for _ in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1600.0, 4000.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| sections(ui, Locale::En, &rows, true));
            out.textures_delta.clear();
            text = out
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
        }
        for row in &rows {
            assert!(text.iter().any(|t| t == row.key), "key {}", row.key);
            assert!(text.iter().any(|t| *t == row.value.display()), "value of {}", row.key);
        }
        assert!(text.iter().any(|t| t == "measured"), "quality marks are shown");
    }
}
