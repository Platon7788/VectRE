//! UIFIX-1 (owner 2026-10-02): decision modals close only by an explicit
//! button, × or Esc; «Не сейчас» leaves the sample usable and the toolbar
//! can start its autoanalysis later.

use super::*;
use crate::app::aa_start::AaStart;

/// Click at `pos`: hover, press, release — one frame each.
fn click_at(app: &mut App, ctx: &egui::Context, pos: egui::Pos2, t: f64) {
    let modifiers = egui::Modifiers::default();
    let button = egui::PointerButton::Primary;
    let input = |events: Vec<egui::Event>, t: f64| egui::RawInput {
        screen_rect: Some(SCREEN),
        events,
        time: Some(t),
        ..Default::default()
    };
    run_ui(ctx, input(vec![egui::Event::PointerMoved(pos)], t), |ui| {
        let _ = app.ui(ui);
    });
    let press = egui::Event::PointerButton { pos, button, pressed: true, modifiers };
    run_ui(ctx, input(vec![press], t + 0.1), |ui| {
        let _ = app.ui(ui);
    });
    let release = egui::Event::PointerButton { pos, button, pressed: false, modifiers };
    run_ui(ctx, input(vec![release], t + 0.2), |ui| {
        let _ = app.ui(ui);
    });
}

/// Centre of the painted text `text` — where its button is clicked.
fn centre_of(shapes: &[egui::epaint::ClippedShape], text: &str) -> egui::Pos2 {
    shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == text => Some(t.pos + t.galley.size() / 2.0),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{text:?} is painted: {:?}", painted_texts(shapes)))
}

/// Centre of the topmost modal's × — diagonals in `ModalTheme::close`
/// or its documented +20 % hover/focus colour; the topmost
/// layer is painted last. No tool window is open in these tests, so their
/// red crosses do not mix in.
fn cross_of(shapes: &[egui::epaint::ClippedShape]) -> egui::Pos2 {
    let red = crate::theme::modal_theme().close;
    let brighter = |v: u8| (f32::from(v) * 1.2).round().min(255.0) as u8;
    let hover = egui::Color32::from_rgba_premultiplied(
        brighter(red.r()),
        brighter(red.g()),
        brighter(red.b()),
        red.a(),
    );
    shapes
        .iter()
        .rev()
        .find_map(|s| match &s.shape {
            egui::Shape::LineSegment { points, stroke }
                if (stroke.color == red || stroke.color == hover)
                    && (points[1].x - points[0].x).abs() > 1.0
                    && (points[1].y - points[0].y).abs() > 1.0 =>
            {
                Some(points[0].lerp(points[1], 0.5))
            }
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "the modal paints its ×; lines={:?}; texts={:?}",
                shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::Shape::LineSegment { points, stroke } => Some((points, stroke.color)),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
                painted_texts(shapes)
            )
        })
}

/// A point of the backdrop: the screen corner, far from any centred card.
const OUTSIDE: egui::Pos2 = egui::pos2(6.0, 790.0);

/// A scratch tab with its function list and the offer of that sample open.
fn offered_app() -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![main_row()], None);
    app.sample_offer = Some(offer_for_test());
    app
}

/// The bug: a click outside the offer dropped it as if «Позже» was chosen,
/// and nothing could start the analysis of that sample afterwards.
#[test]
fn a_click_outside_does_not_dismiss_the_sample_offer() {
    let mut app = offered_app();
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    click_at(&mut app, &ctx, OUTSIDE, 1.0);
    let _ = frame(&mut app, &ctx);
    let id = crate::SCRATCH_IMAGE_ID;
    assert!(app.sample_offer.is_some(), "the offer survives a click outside");
    assert!(!app.analysis_unlocked.contains(&id), "nothing was decided");
    assert!(!app.pending_autoanalyze.contains(&id));
}

/// «Не сейчас» keeps the tab and leaves the sample usable; the toolbar
/// then offers «Запустить автоанализ», which starts it and hides itself.
#[test]
fn not_now_keeps_the_tab_and_the_toolbar_button_starts_autoanalysis() {
    let mut app = offered_app();
    let ctx = shell_ctx();
    let id = crate::SCRATCH_IMAGE_ID;
    let loc = app.locale();
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    assert_eq!(loc.t(Key::SampleOfferLater), "Не сейчас");
    assert_eq!(loc.t(Key::SampleOfferAuto), "Анализировать");
    let start = loc.t(Key::AutoanalyzeStart);
    assert_eq!(text_count(&shapes, start), 0, "no toolbar start while the offer decides");
    click_at(&mut app, &ctx, centre_of(&shapes, loc.t(Key::SampleOfferLater)), 1.0);
    assert!(app.sample_offer.is_none());
    assert_eq!(app.view.current_tab(), Some(id), "the tab stays open and current");
    assert!(app.analysis_unlocked.contains(&id), "the sample is usable without analysis");
    assert!(!app.pending_autoanalyze.contains(&id) && !app.autoanalyze.contains_key(&id));
    assert_eq!(app.aa_start_state(id), AaStart::Ready);

    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    assert_eq!(text_count(&shapes, start), 1, "the toolbar offers to start it");
    click_at(&mut app, &ctx, centre_of(&shapes, start), 2.0);
    assert!(app.autoanalyze.contains_key(&id), "the click started the autoanalysis");
    assert_eq!(app.aa_start_state(id), AaStart::Hidden, "Pause takes over from here");
    let shapes = frame(&mut app, &ctx);
    assert_eq!(text_count(&shapes, start), 0);
}

#[test]
fn the_offer_cross_and_escape_are_not_now() {
    let id = crate::SCRATCH_IMAGE_ID;
    let ctx = shell_ctx();
    let mut app = offered_app();
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    click_at(&mut app, &ctx, cross_of(&shapes), 1.0);
    assert!(app.sample_offer.is_none(), "× closes the offer");
    assert!(app.analysis_unlocked.contains(&id) && !app.pending_autoanalyze.contains(&id));
    assert_eq!(app.aa_start_state(id), AaStart::Ready);

    let ctx = shell_ctx();
    let mut app = offered_app();
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(app.sample_offer.is_none(), "Esc is «Не сейчас»");
    assert!(app.analysis_unlocked.contains(&id) && !app.pending_autoanalyze.contains(&id));
}

/// A tab locked with no offer (the probe failed, or the offer was replaced
/// by another sample's) is not a dead end: the toolbar unlocks it and
/// queues the run; a function list that fails ends the wait honestly.
#[test]
fn the_toolbar_start_unlocks_a_locked_tab_and_waits_for_its_functions() {
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.hold_functions_load = true;
    assert_eq!(app.aa_start_state(id), AaStart::Hidden, "its probe is in flight");
    app.hold_functions_load = false;
    assert_eq!(app.aa_start_state(id), AaStart::Ready);

    app.start_autoanalyze_now(id);
    assert!(app.analysis_unlocked.contains(&id), "unlocked: its functions load now");
    assert!(app.pending_autoanalyze.contains(&id));
    assert_eq!(app.aa_start_state(id), AaStart::Waiting);

    app.handle_msg(Msg::Failed { image_id: id, rva: None, err: "bad image".into() });
    assert!(!app.pending_autoanalyze.contains(&id), "nothing left to wait for");
    assert_eq!(app.aa_start_state(id), AaStart::NoFunctions);
}

/// The start button while the offer of that very sample is open is the
/// offer's «Анализировать».
#[test]
fn starting_from_the_toolbar_with_the_offer_open_is_analyze() {
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = offered_app();
    assert_eq!(app.aa_start_state(id), AaStart::Hidden);
    app.start_autoanalyze_now(id);
    assert!(app.sample_offer.is_none());
    assert!(app.autoanalyze.contains_key(&id), "functions were ready: the run is queued");
}

/// × of the hub with nothing staged closes it at once; with staged edits
/// it asks, and «Отбросить» closes it with nothing written.
#[test]
fn the_hub_cross_discards_staged_changes_and_writes_nothing() {
    let ctx = shell_ctx();
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.project_open = true;
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    click_at(&mut app, &ctx, cross_of(&shapes), 1.0);
    assert!(!app.project_open, "× closes an untouched hub");

    let staged = PathBuf::from("C:/samples/staged.exe");
    app.project_open = true;
    app.project_modal.stage_free_for_test(staged.clone());
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    click_at(&mut app, &ctx, cross_of(&shapes), 2.0);
    assert!(app.project_open, "staged edits: × asks first");
    assert_eq!(app.project_modal.pending(), 1, "…and keeps them meanwhile");

    // The question is a decision modal too: a click outside does nothing.
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    let loc = app.locale();
    let discard = centre_of(&shapes, loc.t(Key::HubConfirmDiscard));
    click_at(&mut app, &ctx, OUTSIDE, 3.0);
    assert!(app.project_open && app.project_modal.pending() == 1);
    let shapes = frame(&mut app, &ctx);
    let question = loc.t(Key::HubConfirmDiscardTitle);
    assert_eq!(text_count(&shapes, question), 1, "the question is still asked");
    click_at(&mut app, &ctx, discard, 4.0);
    assert!(!app.project_open, "discarded and closed");
    assert_eq!(app.project_modal.pending(), 0);
    assert!(!app.project_modal.free_paths().contains(&staged), "nothing was written");
    assert!(!app.project_modal.is_busy(), "no plan was executed");
}

/// The hub's own backdrop never closed it; its question returns to the hub
/// with the plan kept on Esc and on ×.
#[test]
fn the_hub_question_cancels_back_to_the_hub_on_escape_and_cross() {
    let ctx = shell_ctx();
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.project_open = true;
    app.project_modal.stage_free_for_test(PathBuf::from("C:/samples/a.exe"));
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    click_at(&mut app, &ctx, OUTSIDE, 1.0);
    assert!(app.project_open, "a click outside the hub does nothing");
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(app.project_open && app.project_modal.pending() == 1, "Esc: back to the hub");

    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    click_at(&mut app, &ctx, cross_of(&shapes), 2.0);
    let _ = frame(&mut app, &ctx);
    assert!(app.project_open && app.project_modal.pending() == 1, "×: back to the hub");
}

/// The rename window reads Enter / Esc from the shared input and is drawn
/// before the confirmations: Esc meant for the exit question used to drop
/// the typed name too.
#[test]
fn escape_in_a_confirmation_leaves_the_rename_window_alone() {
    let ctx = shell_ctx();
    let mut app = shell_app();
    app.rename = Some(RenameState {
        image_id: crate::SCRATCH_IMAGE_ID,
        rva: main_row().rva,
        text: "typed_name".into(),
    });
    let _ = frame(&mut app, &ctx);
    app.confirm.open(ConfirmKind::ExitApp);
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(!app.confirm.open, "Esc cancels the question");
    assert_eq!(
        app.rename.as_ref().map(|r| r.text.as_str()),
        Some("typed_name"),
        "…and only the question"
    );
    // `is_blocking` is the last frame's verdict: one frame after the
    // question closed, Esc belongs to the rename window again.
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(app.rename.is_none(), "with nothing on top, Esc cancels the rename");
}
