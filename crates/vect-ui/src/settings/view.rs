//! Settings modal body: nav-rail visibility dropdown. Title strip is
//! painted by the caller via [`crate::modal::paint_modal_title`].

use egui::{FontId, Frame, Margin, RichText, Ui};
use vect_theme::Tokens;

use crate::nav::NavVisibility;
use crate::settings::model::Settings;

/// Fixed modal size. One setting today; language comes later.
pub(crate) const SIZE: [f32; 2] = [480.0, 260.0];

/// Draw the settings form. Returns `true` if any value changed this frame.
pub(crate) fn show(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let mut changed = false;
    Frame::NONE.inner_margin(Margin::symmetric(24, 20)).show(ui, |ui| {
        ui.label(
            RichText::new("Navigation rail")
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(6.0);
        let mut vis = settings.application.nav_visibility;
        egui::ComboBox::from_id_salt("vect_nav_visibility")
            .selected_text(vis.label())
            .width(220.0)
            .show_ui(ui, |ui| {
                for &mode in NavVisibility::all() {
                    ui.selectable_value(&mut vis, mode, mode.label());
                }
            });
        if vis != settings.application.nav_visibility {
            settings.application.nav_visibility = vis;
            changed = true;
        }
        ui.add_space(8.0);
        ui.label(
            RichText::new(visibility_hint(settings.application.nav_visibility))
                .font(FontId::proportional(12.0))
                .color(tokens.muted.to_color32()),
        );
    });
    changed
}

fn visibility_hint(mode: NavVisibility) -> &'static str {
    match mode {
        NavVisibility::AutoHide => "Collapses when the pointer leaves the rail.",
        NavVisibility::Manual => "Chevron buttons toggle collapse.",
        NavVisibility::AlwaysVisible => "Rail stays expanded; chevrons are hidden.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_is_fixed() {
        assert_eq!(SIZE, [480.0, 260.0]);
    }

    #[test]
    fn hints_cover_every_mode() {
        for &mode in NavVisibility::all() {
            assert!(!visibility_hint(mode).is_empty());
            assert!(!mode.label().is_empty());
        }
    }

    #[test]
    fn paints_without_a_window() {
        let ctx = egui::Context::default();
        let mut settings = Settings::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            crate::modal::show(ui.ctx(), "vect_settings_size_test", SIZE, |ui| {
                let closed = crate::modal::paint_modal_title(ui, "Settings");
                assert!(!closed);
                assert!(!show(ui, &vect_theme::NXT_DARK, &mut settings));
            });
        })
        .drop_without_applying_deltas();
        assert_eq!(settings.application.nav_visibility, NavVisibility::Manual);
    }
}
