//! ADOPT-1: уведомления на `egui-toast` — что проверял владелец: группа
//! «×N» в одной карточке на прежнем месте, журнал — первое уведомление,
//! кнопка действия возвращает своё действие, крестик закрывает.

use super::*;
use crate::export::{Table, Target};

const SCREEN: egui::Rect =
    egui::Rect::from_min_max(egui::Pos2::ZERO, egui::Pos2::new(1200.0, 800.0));

/// Кадр на `ctx` в момент `t` с событиями `events`: действия кнопок и
/// нарисованные тексты (с их прямоугольниками).
fn frame(
    toasts: &mut ToastState,
    ctx: &egui::Context,
    t: f64,
    events: Vec<egui::Event>,
) -> (Vec<NoticeAction>, Vec<(String, egui::Rect)>) {
    let input =
        egui::RawInput { screen_rect: Some(SCREEN), time: Some(t), events, ..Default::default() };
    let mut acted = Vec::new();
    let mut out = ctx.run_ui(input, |ui| acted.extend(toasts.show(ui.ctx(), Locale::Ru)));
    out.textures_delta.clear();
    let texts = out
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) => {
                Some((t.galley.text().to_owned(), s.shape.visual_bounding_rect()))
            }
            _ => None,
        })
        .collect();
    (acted, texts)
}

fn click(at: egui::Pos2) -> Vec<Vec<egui::Event>> {
    let m = egui::Modifiers::NONE;
    let b = egui::PointerButton::Primary;
    vec![
        vec![egui::Event::PointerMoved(at)],
        vec![egui::Event::PointerButton { pos: at, button: b, pressed: true, modifiers: m }],
        vec![egui::Event::PointerButton { pos: at, button: b, pressed: false, modifiers: m }],
    ]
}

#[test]
fn a_repeat_merges_into_the_same_card_and_counts() {
    let ctx = egui::Context::default();
    let mut toasts = ToastState::default();
    assert!(toasts.push_grouped(ToastLevel::Warn, 7, "first"), "a new toast");
    let _ = frame(&mut toasts, &ctx, 0.0, vec![]);
    let (_, painted) = frame(&mut toasts, &ctx, 0.1, vec![]);
    let at = painted.iter().find(|(t, _)| t == "first").expect("painted").1;
    assert!(!toasts.push_grouped(ToastLevel::Warn, 7, "second"), "merged, not new");
    assert!(toasts.push_grouped(ToastLevel::Warn, 8, "other"));
    let _ = frame(&mut toasts, &ctx, 0.2, vec![]);
    let (_, painted) = frame(&mut toasts, &ctx, 0.3, vec![]);
    let now = painted.iter().find(|(t, _)| t.starts_with("second")).expect("new text").1;
    let other = painted.iter().find(|(t, _)| t == "other").expect("other").1;
    // Стек привязан к низу: новая карточка встаёт под прежней, и та
    // поднимается; повтор не уходит в конец стека и не появляется заново.
    assert!((now.min.x - at.min.x).abs() <= 1.0, "{now:?} vs {at:?}");
    assert!(now.min.y < other.min.y, "the merged card stays first: {now:?} vs {other:?}");
    assert_eq!(toasts.shown_texts(), ["second ×2", "other"]);
}

#[test]
fn the_action_button_returns_its_action_and_closes_the_toast() {
    let ctx = egui::Context::default();
    let mut toasts = ToastState::default();
    let action = NoticeAction::ExportAll(Target { image_id: 3, table: Table::Strings });
    toasts.push_grouped_with(
        ToastLevel::Info,
        1,
        "copied 10 of 100",
        Some(("Export…".into(), action)),
    );
    let _ = frame(&mut toasts, &ctx, 0.0, vec![]);
    let (_, painted) = frame(&mut toasts, &ctx, 0.1, vec![]);
    let button = painted.iter().find(|(t, _)| t == "Export…").expect("the button").1;
    let mut acted = Vec::new();
    for (i, ev) in click(button.center()).into_iter().enumerate() {
        acted.extend(frame(&mut toasts, &ctx, 0.2 + i as f64 * 0.05, ev).0);
    }
    assert_eq!(acted, [action]);
    for i in 0..10 {
        let _ = frame(&mut toasts, &ctx, 0.5 + f64::from(i) * 0.1, vec![]);
    }
    assert_eq!(toasts.queued(), 0, "the action closes the toast");
}

/// ADOPT-2: the action rides on the button (`Toast::action_with`), not in a
/// side table: a repeat of the group replaces the button with its own
/// action, and the click returns that one.
#[test]
fn a_group_repeat_replaces_the_button_action() {
    let ctx = egui::Context::default();
    let mut toasts = ToastState::default();
    let first = NoticeAction::ExportAll(Target { image_id: 3, table: Table::Strings });
    let second = NoticeAction::OpenHeapBlock { image_id: 4, addr: 0x1000 };
    toasts.push_grouped_with(ToastLevel::Info, 7, "one", Some(("Do".into(), first)));
    let _ = frame(&mut toasts, &ctx, 0.0, vec![]);
    let new = toasts.push_grouped_with(ToastLevel::Info, 7, "two", Some(("Do".into(), second)));
    assert!(!new, "the repeat merged into the shown toast");
    let (_, painted) = frame(&mut toasts, &ctx, 0.1, vec![]);
    let button = painted.iter().find(|(t, _)| t == "Do").expect("the button").1;
    let mut acted = Vec::new();
    for (i, ev) in click(button.center()).into_iter().enumerate() {
        acted.extend(frame(&mut toasts, &ctx, 0.2 + i as f64 * 0.05, ev).0);
    }
    assert_eq!(acted, [second], "the repeat's action, not the first one");
}
