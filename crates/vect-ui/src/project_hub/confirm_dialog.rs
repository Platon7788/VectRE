//! Модалка подтверждения хаба: применить разрушительный план или отбросить его.

use egui::{Align2, FontId, RichText, Sense, Ui, Vec2};
use egui_material_icons::MaterialIcon;

use super::model::{Op, SampleMeta};
use super::{Confirm, ConfirmOutcome, ProjectModalState, model};
use crate::i18n::{Key, Locale};

/// Подтверждения хаба (применить разрушительный план, отбросить план)
/// — модалка поверх хаба. Отмена, Esc и крестик возвращают в хаб с планом
/// на месте; клик по подложке не делает ничего (UIFIX-1: решение — только
/// явное, см. `confirm.rs`).
pub(crate) fn show_confirm(
    ctx: &egui::Context,
    state: &mut ProjectModalState,
    locale: Locale,
) -> Option<ConfirmOutcome> {
    let confirm = state.confirm.clone()?;
    let t = |k: Key| locale.t(k);
    let (title, lines, cta): (&str, Vec<String>, &str) = match &confirm {
        Confirm::Apply { deletes, .. } => {
            let mut lines = Vec::new();
            for d in deletes {
                lines.push(
                    t(Key::HubConfirmDelete).replace("{name}", &model::project_label(&d.project)),
                );
                lines.push(deleted_samples_line(locale, d.samples.as_deref()));
            }
            // Перенос в другой проект аннотации не теряет (RV-D 14).
            let annotated =
                state.plan.ops().iter().filter(|(_, op)| matches!(op, Op::Detach { .. })).count();
            if annotated > 0 {
                lines.push(t(Key::HubConfirmAnnotations).replace("{n}", &annotated.to_string()));
            }
            (t(Key::HubConfirmApplyTitle), lines, t(Key::HubConfirmApply))
        }
        Confirm::Discard => (
            t(Key::HubConfirmDiscardTitle),
            vec![t(Key::HubConfirmDiscardBody).replace("{n}", &state.plan.len().to_string())],
            t(Key::HubConfirmDiscard),
        ),
    };
    let mut open = true;
    let out = egui_modal::Modal::new("vect_hub_confirm")
        .theme(crate::theme::modal_theme())
        .title(title)
        .icon(egui_modal::ModalIcon::Warning)
        .width(460.0)
        .close_on_backdrop(false)
        .close_button(true)
        .open(&mut open)
        .show(ctx, |ui, m| {
            for line in &lines {
                ui.label(RichText::new(line).size(13.0).color(crate::theme::ink_dim()));
            }
            ui.add_space(8.0);
            m.footer(
                ui,
                |ui, s| {
                    let _ = s
                        .button(ui, t(Key::ConfirmCancel), egui_modal::ButtonKind::Default)
                        .cancel();
                },
                |ui, s| {
                    let _ = s.button(ui, cta, egui_modal::ButtonKind::Danger).primary();
                },
            );
        });
    if out.clicked_primary {
        state.confirm = None;
        return Some(match confirm {
            Confirm::Apply { focus, .. } => ConfirmOutcome::Apply(focus),
            Confirm::Discard => ConfirmOutcome::Discard,
        });
    }
    if !open {
        state.confirm = None;
    }
    None
}

/// Строка подтверждения: что станет с семплами удаляемого проекта.
pub(super) fn deleted_samples_line(locale: Locale, samples: Option<&[SampleMeta]>) -> String {
    /// Больше имён строка не перечисляет — дальше «…».
    const NAMES: usize = 6;
    match samples {
        None => locale.t(Key::HubConfirmDeleteUnreadable).to_owned(),
        Some([]) => locale.t(Key::HubConfirmDeleteEmpty).to_owned(),
        Some(samples) => {
            let mut names: Vec<String> = samples.iter().take(NAMES).map(SampleMeta::name).collect();
            if samples.len() > NAMES {
                names.push("…".to_owned());
            }
            locale
                .t(Key::HubConfirmDeleteFrees)
                .replace("{count}", &locale.samples_count(samples.len()))
                .replace("{names}", &names.join(", "))
        }
    }
}

pub(super) fn icon_btn(
    ui: &mut Ui,
    icon: MaterialIcon,
    color: egui::Color32,
    tip: &str,
    enabled: bool,
) -> egui::Response {
    let size = Vec2::splat(24.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let hover = enabled && resp.hovered();
    let painter = ui.painter_at(rect);
    if hover {
        painter.rect_filled(rect.shrink(1.0), 4.0, ui.visuals().widgets.hovered.weak_bg_fill);
    }
    let tint = if enabled { color } else { color.gamma_multiply(0.35) };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        icon.codepoint,
        FontId::new(16.0, icon.font_family()),
        tint,
    );
    if enabled { resp.on_hover_text(tip) } else { resp.on_disabled_hover_text(tip) }
}
