use std::sync::Arc;

use vect_image::Image;
use vect_image::emulate::budget::RequestedLimits;
use vect_image::emulate::{Argument, Convention, Outcome, Report, Request, Stop};

use super::*;

fn target() -> Target {
    let bytes = crate::pe_fixture::x86().with_text(vec![0xc3]).build();
    let image = Arc::new(Image::open_bytes(&bytes).unwrap());
    let entry = image.base() + u64::from(crate::pe_fixture::TEXT_RVA);
    Target { id: 1, entry, image, label: "t.exe".into(), stop_at_unmodelled: false }
}

fn view(stop: Stop) -> RunView {
    let target = target();
    let limits =
        RequestedLimits { instructions: Some(1000), ..Default::default() }.validate().unwrap();
    let request = Request {
        entry: target.entry,
        abi: Some(Convention::Cdecl),
        args: vec![Argument::Word(7)],
        steps: 1000,
    };
    let outcome = Outcome { returned: None, report: Box::new(Report::sample(stop, 20)) };
    RunView::new(1, target, request, limits, outcome, false)
}

/// Текст всех надписей кадра.
fn painted(ctx: &egui::Context, mut draw: impl FnMut(&mut Ui)) -> Vec<String> {
    let mut text = Vec::new();
    for _ in 0..2 {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1400.0, 1000.0),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| draw(ui));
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
    text
}

#[test]
fn the_summary_explains_the_stop_and_offers_thiscall() {
    let mut v = view(Stop::UnmappedAccess { at: 0x401030, address: 0x5EED_010C, kind: "read" });
    let ctx = egui::Context::default();
    let text = painted(&ctx, |ui| {
        let _ = v.summary(ui, Locale::En, true);
    });
    let all = text.join("\n");
    assert!(all.contains("Stopped: "), "{all}");
    assert!(all.contains("that is ECX+0xc, and ECX was not set"), "{all}");
    assert!(all.contains("fact"), "{all}");
    assert!(all.contains("As thiscall with a 4 KiB object"), "{all}");
}

#[test]
fn every_page_draws_without_panicking() {
    let mut v = view(Stop::GuestException { code: 0xc000_0005, at: 0x401030, depth: 1 });
    let ctx = egui::Context::default();
    for table in [Table::Calls, Table::Exceptions, Table::Registers] {
        let text = painted(&ctx, |ui| {
            let _ = v.table(ui, Locale::Ru, table, true);
        });
        assert!(!text.is_empty(), "{table:?} painted nothing");
    }
    let text = painted(&ctx, |ui| {
        let _ = v.memory(ui, Locale::En, true);
    });
    assert!(
        text.iter().any(|t| t.starts_with("Every written range is in the hex below")),
        "{text:?}"
    );
    let text = painted(&ctx, |ui| v.all_rows(ui, Locale::En));
    assert!(text.iter().any(|t| t == "Stop diagnosis"), "{text:?}");
}

#[test]
fn picking_a_written_range_brings_the_hex_to_it() {
    let mut v = view(Stop::Returned);
    let ctx = egui::Context::default();
    let _ = painted(&ctx, |ui| {
        let _ = v.memory(ui, Locale::En, true);
    });
    assert_eq!(v.mem.synced, None, "nothing picked yet");
    // Курсор таблицы — первая строка: так её ставит клик.
    v.tables[Table::Writes as usize].select(0);
    let text = painted(&ctx, |ui| {
        let _ = v.memory(ui, Locale::En, true);
    });
    assert_eq!(v.mem.synced, Some(0));
    assert!(
        text.iter().any(|t| t.starts_with("00007000 · ") && t.ends_with("16 bytes")),
        "{text:?}"
    );
    let offset = v.mem.state.cursor_offset();
    assert_eq!(offset % 16, 0x7000 % 16, "the cursor is on the range's first byte");
}

#[test]
fn the_summary_names_the_run_and_the_registers_at_the_stop() {
    let mut v = view(Stop::UnmappedAccess { at: 0x401030, address: 0x5EED_010C, kind: "read" });
    let ctx = egui::Context::default();
    let text = painted(&ctx, |ui| {
        let _ = v.summary(ui, Locale::En, true);
    });
    let all = text.join("\n");
    assert!(all.contains("Entry 10001000 (.text+0x0) · cdecl · arguments: 0x7"), "{all}");
    assert!(all.contains("Registers at the stop"), "{all}");
    assert!(all.contains("00401030"), "{all}");
}

#[test]
fn the_copied_report_carries_every_row_key() {
    let v = view(Stop::InstructionLimit { steps: 20 });
    let text = v.report_text(Locale::En);
    assert!(text.starts_with("emulate "), "{text}");
    assert!(text.contains("args=[0x7]"), "{text}");
    for row in &v.rows {
        assert!(text.contains(row.key), "missing {}", row.key);
    }
}

#[test]
fn a_retry_fills_the_form_from_the_executed_run() {
    let v = view(Stop::Returned);
    let d = super::super::retry_dialog(&v, Retry::Pointer(3));
    assert_eq!(d.arguments, "0x7\n0\nout:0x1000");
    assert!(d.proposal.is_none());
    let d = super::super::retry_dialog(&v, Retry::Thiscall);
    assert_eq!((d.abi, d.arguments.as_str()), (Convention::Thiscall, "out:0x1000\n0x7"));
    let d = super::super::retry_dialog(&v, Retry::Steps(10_000));
    assert_eq!(d.steps, 10_000);
    let d = super::super::retry_dialog(&v, Retry::Wall(50_000));
    assert_eq!(d.budget.wall_ms, Some(50_000));
}
