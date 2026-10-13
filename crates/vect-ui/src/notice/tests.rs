//! UI-3: каждое событие отказа компонента → уведомление с причиной.

use super::*;
use crate::toast::ToastState;

fn texts(ctx: &egui::Context, loc: Locale) -> Vec<String> {
    let mut toasts = ToastState::default();
    for n in drain(ctx) {
        toasts.push_grouped(n.level(), n.group(), n.text(loc, 64));
    }
    toasts.shown_texts()
}

#[test]
fn a_table_copy_rejection_and_an_interrupted_edit_are_named() {
    let ctx = egui::Context::default();
    let mut ev = egui_vtable::TableEvents::default();
    ev.copy_rejected = Some(egui_vtable::CopyRejection {
        reason: egui_vtable::CopyLimitKind::Rows,
        limit: 100,
        required_at_least: 101,
    });
    table_events(&ctx, Surface::Functions, &ev);
    let shown = texts(&ctx, Locale::Ru);
    assert_eq!(shown.len(), 1);
    assert!(shown[0].starts_with("Функции: не скопировано"), "{shown:?}");
    assert!(shown[0].contains("строк больше предела 100"), "{shown:?}");
    assert!(shown[0].contains("101"), "{shown:?}");

    let mut ev = egui_vtable::TableEvents::default();
    ev.cell_edit_interrupted = Some(egui_vtable::CellEditInterrupted {
        row: 0,
        col: 0,
        key: None,
        original: "old".into(),
        draft: "new name".into(),
        reason: egui_vtable::CellEditInterruptionReason::SourceChanged,
    });
    table_events(&ctx, Surface::HubFree, &ev);
    let shown = texts(&ctx, Locale::En);
    assert_eq!(
        shown,
        vec!["Free samples: edit interrupted — the data changed; not applied: «new name»"]
    );
}

#[test]
fn a_tree_copy_rejection_is_named() {
    let ctx = egui::Context::default();
    let mut ev = egui_vtree::TreeEvents::default();
    ev.copy_rejected = Some(egui_vtable::CopyRejection {
        reason: egui_vtable::CopyLimitKind::Bytes,
        limit: 8,
        required_at_least: 9,
    });
    tree_events(&ctx, Surface::Imports, &ev);
    let shown = texts(&ctx, Locale::En);
    assert_eq!(shown.len(), 1);
    assert!(shown[0].starts_with("Imports: not copied — bytes exceed the limit of 8"), "{shown:?}");
}

fn bulk(
    kind: egui_listing::BulkKind,
    outcome: egui_listing::BulkOutcome,
) -> egui_listing::BulkStatus {
    egui_listing::BulkStatus {
        kind,
        stage: egui_listing::BulkStage::Copy,
        processed: 10,
        total: 20,
        applied: 7,
        outcome: Some(outcome),
    }
}

#[test]
fn listing_bulk_failures_are_named_and_success_or_a_user_cancel_is_quiet() {
    use egui_listing::{BulkFailure as F, BulkKind, BulkOutcome as O, CopyFormat};
    let mut ev = egui_listing::ListingEvents::default();
    let copy = BulkKind::Copy(CopyFormat::default());
    ev.bulk_completed = vec![
        bulk(copy, O::Completed),
        bulk(copy, O::Cancelled(F::Cancelled)),
        bulk(copy, O::Cancelled(F::Replaced)),
        bulk(copy, O::Failed(F::OutputLimit)),
        bulk(BulkKind::Mark, O::Partial(F::AddressLimit)),
    ];
    let notices = listing_notices(Surface::Listing, &ev);
    assert_eq!(notices.len(), 2, "{notices:?}");
    let loc = Locale::Ru;
    assert_eq!(
        notices[0].text(loc, 64),
        "Листинг: копирование не выполнено: текст больше предела копирования; буфер обмена не изменён"
    );
    assert_eq!(
        notices[1].text(loc, 64),
        "Листинг: пометки поставлены частично (7 из 20): адресов больше предела"
    );
}

#[test]
fn a_hex_goto_past_the_image_from_the_real_widget_is_named() {
    let ctx = egui::Context::default();
    let src = egui_hex::BytesSource::new(vec![0u8; 64], 0x1000);
    let regions = egui_hex::HexRegions::new();
    let cfg = egui_hex::HexConfig::default();
    let theme = egui_hex::HexTheme::default();
    let mut state = egui_hex::HexState::new();
    state.goto_offset(0x100);
    let mut events = None;
    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
        events = Some(egui_hex::hex_view(
            ui,
            egui::Id::new("t"),
            &src,
            &regions,
            &cfg,
            &theme,
            &egui_hex::KeyMap::default(),
            &mut state,
            &egui_hex::NoView,
        ));
    });
    out.textures_delta.clear();
    let ev = events.expect("a frame");
    assert_eq!(ev.goto_out_of_range, Some(0x1100), "the crate reports the refusal");
    hex_events(&ctx, &ev, cfg.copy_limit);
    assert_eq!(
        texts(&ctx, Locale::Ru),
        vec!["Hex: переход не выполнен: 0000000000001100 вне байт образа"]
    );
}

#[test]
fn hex_copy_truncation_and_paste_refusal_are_named() {
    let ctx = egui::Context::default();
    let ev =
        egui_hex::HexEvents { copy_truncated: true, paste_rejected: true, ..Default::default() };
    hex_events(&ctx, &ev, 4096);
    let shown = texts(&ctx, Locale::En);
    assert_eq!(shown.len(), 2);
    assert!(shown[0].contains("first 4096 bytes"), "{shown:?}");
    assert!(shown[1].contains("read-only"), "{shown:?}");
}

#[test]
fn graph_copy_rejection_and_layout_budget_are_named() {
    let ctx = egui::Context::default();
    let cfg = egui_graph::GraphConfig::default();
    let ev = egui_graph::GraphEvents {
        copy_rejected: Some(egui_graph::CopyRejection::NodeLimit),
        layout_budget_exceeded: true,
        ..Default::default()
    };
    graph_events(&ctx, Surface::Graph, &ev, &cfg, 9000);
    let shown = texts(&ctx, Locale::Ru);
    assert_eq!(shown.len(), 2);
    assert!(shown[0].starts_with("Граф: не скопировано — блоков больше предела 4096"), "{shown:?}");
    assert!(shown[1].contains("9000 блоков"), "{shown:?}");
}

#[test]
fn a_repeated_refusal_counts_in_one_toast_and_another_one_gets_its_own() {
    let ctx = egui::Context::default();
    let mut toasts = ToastState::default();
    for _ in 0..3 {
        post(&ctx, Notice::HexGotoOutOfRange { addr: 0x10 });
    }
    post(&ctx, Notice::FindNoSearch);
    for n in drain(&ctx) {
        toasts.push_grouped(n.level(), n.group(), n.text(Locale::En, 32));
    }
    let shown = toasts.shown_texts();
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert_eq!(shown[0], "Hex: cannot go to 00000010: outside the image bytes (×3)");
    assert_eq!(shown[1], "Listing: F3: no search yet — open it with Ctrl+F");
    assert!(drain(&ctx).is_empty(), "the mailbox is emptied by a drain");
}

#[test]
fn every_notice_text_has_no_unfilled_placeholder() {
    let all = [
        Notice::CopyRejected {
            surface: Surface::Search,
            limit: CopyLimit::Cells,
            max: 1,
            required: 2,
        },
        Notice::CopyRejected {
            surface: Surface::Console,
            limit: CopyLimit::ScanRows,
            max: 1,
            required: 2,
        },
        Notice::BulkFailed {
            surface: Surface::C,
            what: BulkWhat::Mark,
            why: egui_listing::BulkFailure::SelectionUnavailable,
            partial: false,
            applied: 0,
            total: 1,
        },
        Notice::HexGotoOutOfRange { addr: 1 },
        Notice::HexCopyTruncated { limit: 1 },
        Notice::HexPasteRejected,
        Notice::LayoutSimplified { surface: Surface::Xrefs, nodes: 1 },
        Notice::EditInterrupted { surface: Surface::HubProjects, draft: "d".into() },
        Notice::FindNoSearch,
        Notice::FindPending,
        Notice::FindNoHits,
        Notice::FindWrapped { back: false },
        Notice::FindWrapped { back: true },
        Notice::Refused { surface: Surface::Hex, why: Key::NoticeNoPointer, detail: "x".into() },
        Notice::Done { surface: Surface::Graph, what: Key::NoticeExported, detail: "x".into() },
    ];
    for loc in [Locale::Ru, Locale::En] {
        for n in &all {
            let t = n.text(loc, 64);
            assert!(!t.contains('{'), "{t}");
        }
    }
}
