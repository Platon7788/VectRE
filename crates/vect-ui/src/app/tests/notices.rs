//! UI-3 (UIB-1): отказы доходят до тоста; F3 листинга; Id CFG на вкладку.

use super::*;
use crate::listing_pane::PaneOutput;
use crate::notice::{Notice, Surface};

fn listing_frame(app: &mut App, id: u64, events: egui_listing::ListingEvents) {
    app.on_listing_frame(id, PaneOutput { events, visible: 0..0, make_function_here_addr: None });
}

fn f3() -> egui_listing::ListingEvents {
    egui_listing::ListingEvents { find_next_requested: true, ..Default::default() }
}

fn searched_app(hits: Vec<crate::view::SearchHit>) -> (App, u64) {
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = App::new(|| {});
    app.search_state.query = "hello".into();
    app.search_state.mode = vect_db::SearchMode::String;
    app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
    app.view.set_functions(id, vec![main_row()], None);
    app.request_search();
    let seq = app.search_state.images[&id].seq;
    app.handle_msg(Msg::Search { image_id: id, seq, hits });
    (app, id)
}

fn hit_at(addr: u64) -> crate::view::SearchHit {
    crate::view::SearchHit { addr, ..hit("x") }
}

#[test]
fn f3_in_the_listing_goes_to_the_next_search_hit() {
    let (mut app, id) = searched_app(vec![hit_at(0x1400_2000), hit_at(0x1400_1000)]);
    listing_frame(&mut app, id, f3());
    assert_eq!(pending_goto(&app), Some(0x1400_1000), "no cursor yet — the first hit by address");
    assert!(app.toasts.texts().is_empty(), "a found hit says nothing");
}

/// ADOPT-1: Shift+F3 (`find_prev_requested` egui-listing) — предыдущая
/// находка; перед первой — последняя и уведомление о круге.
#[test]
fn shift_f3_in_the_listing_goes_to_the_previous_search_hit() {
    let (mut app, id) = searched_app(vec![hit_at(0x1400_2000), hit_at(0x1400_1000)]);
    let shift_f3 = egui_listing::ListingEvents { find_prev_requested: true, ..Default::default() };
    listing_frame(&mut app, id, shift_f3.clone());
    assert_eq!(pending_goto(&app), Some(0x1400_2000), "no cursor yet — the last hit by address");
    assert!(app.toasts.texts().is_empty(), "a found hit says nothing");

    let (mut app, id) = searched_app(vec![hit_at(0x1400_2000), hit_at(0x1400_1000)]);
    let at = egui_listing::Cursor { line: 0, address: Some(0x1400_1000) };
    app.tables.entry(id).or_default().listing.cursor = Some(at);
    listing_frame(&mut app, id, shift_f3);
    assert_eq!(pending_goto(&app), Some(0x1400_2000), "before the first — the last");
    assert_eq!(
        app.toasts.texts(),
        vec!["Листинг: Shift+F3: дошли до начала — снова с последней находки"]
    );
}

#[test]
fn f3_without_a_search_or_hits_says_why_and_stays() {
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = App::new(|| {});
    app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
    listing_frame(&mut app, id, f3());
    assert_eq!(pending_goto(&app), None);
    assert_eq!(app.toasts.texts(), vec!["Листинг: F3: нет поиска — откройте его Ctrl+F"]);

    let (mut app, id) = searched_app(Vec::new());
    listing_frame(&mut app, id, f3());
    assert_eq!(pending_goto(&app), None);
    assert_eq!(app.toasts.texts(), vec!["Листинг: F3: у поиска нет находок в этом образе"]);
}

#[test]
fn a_listing_copy_cut_by_its_limit_reaches_a_toast() {
    use egui_listing::{BulkFailure, BulkKind, BulkOutcome, BulkStage, BulkStatus, CopyFormat};
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = App::new(|| {});
    app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
    let events = egui_listing::ListingEvents {
        bulk_completed: vec![BulkStatus {
            kind: BulkKind::Copy(CopyFormat::default()),
            stage: BulkStage::Copy,
            processed: 5,
            total: 9,
            applied: 0,
            outcome: Some(BulkOutcome::Failed(BulkFailure::OutputLimit)),
        }],
        ..Default::default()
    };
    listing_frame(&mut app, id, events);
    let texts = app.toasts.texts();
    assert_eq!(texts.len(), 1);
    assert!(texts[0].contains("копирование не выполнено"), "{texts:?}");
}

#[test]
fn notices_posted_on_the_context_are_delivered_once_per_frame() {
    let mut app = App::new(|| {});
    let ctx = egui::Context::default();
    crate::notice::post(&ctx, Notice::HexGotoOutOfRange { addr: 0x10 });
    crate::notice::post(&ctx, Notice::HexGotoOutOfRange { addr: 0x10 });
    crate::notice::post(
        &ctx,
        Notice::Refused {
            surface: Surface::Hex,
            why: crate::i18n::Key::NoticeNoPointer,
            detail: "x".into(),
        },
    );
    app.deliver_notices(&ctx);
    assert_eq!(app.toasts.texts().len(), 2, "a repeat joins its group: {:?}", app.toasts.texts());
    app.deliver_notices(&ctx);
    assert_eq!(app.toasts.texts().len(), 2, "nothing is delivered twice");
}

#[test]
fn the_cfg_widget_id_belongs_to_the_tab() {
    let mut app = app_with_project_image();
    assert!(app.view.select_function(0x1000));
    let base = 0x14001000;
    let snap = crate::view::FunctionSnapshot {
        cfg: vec![crate::view::CfgBlock { id: 0, start: base, end: base + 4, succs: vec![] }],
        cfg_entry: Some(0),
        ..Default::default()
    };
    app.view.set_snapshot(1, 0x1000, snap);
    let tab = app.view.current_tab().expect("a tab");
    let ctx = egui::Context::default();
    let mut state = egui_graph::GraphState::default();
    let mut config = crate::graph::cfg_config();
    let mut cache = None;
    let mut extra = crate::graph::menu::GraphExtras::default();
    run_ui(&ctx, egui::RawInput::default(), |ui| {
        cfg_graph_pane(
            ui,
            &app.view,
            Locale::default(),
            &mut None,
            true,
            Some(&mut state),
            Some(&mut config),
            Some(&mut cache),
            Some(&mut extra),
        );
    });
    assert!(
        ctx.read_response(egui::Id::unique(("cfg", tab))).is_some(),
        "the graph's id is the tab's"
    );
    assert!(ctx.read_response(egui::Id::unique("cfg")).is_none(), "no id shared by every tab");
}
