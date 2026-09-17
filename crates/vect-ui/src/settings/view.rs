//! Settings modal body: language, nav-rail visibility, path dirs.
//! Title strip is painted by the caller via [`crate::modal::paint_modal_title`].

use egui::{FontId, Frame, Margin, RichText, TextEdit, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::nav::NavVisibility;
use crate::settings::model::Settings;

/// Fixed modal size. Language + nav + two path rows.
pub(crate) const SIZE: [f32; 2] = [520.0, 480.0];

/// Draw the settings form. Returns `true` if any value changed this frame.
pub(crate) fn show(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let mut changed = false;
    Frame::NONE.inner_margin(Margin::symmetric(24, 20)).show(ui, |ui| {
        let loc = settings.application.language;

        ui.label(
            RichText::new(loc.t(Key::SettingsLanguage))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(6.0);
        let mut language = settings.application.language;
        egui::ComboBox::from_id_salt("vect_language")
            .selected_text(language.native_name())
            .width(220.0)
            .show_ui(ui, |ui| {
                for &mode in Locale::all() {
                    ui.selectable_value(&mut language, mode, mode.native_name());
                }
            });
        if language != settings.application.language {
            settings.application.language = language;
            changed = true;
        }

        let loc = settings.application.language;
        ui.add_space(16.0);
        ui.label(
            RichText::new(loc.t(Key::SettingsNavRail))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(6.0);
        let mut vis = settings.application.nav_visibility;
        egui::ComboBox::from_id_salt("vect_nav_visibility")
            .selected_text(vis.label(loc))
            .width(220.0)
            .show_ui(ui, |ui| {
                for &mode in NavVisibility::all() {
                    ui.selectable_value(&mut vis, mode, mode.label(loc));
                }
            });
        if vis != settings.application.nav_visibility {
            settings.application.nav_visibility = vis;
            changed = true;
        }
        ui.add_space(8.0);
        ui.label(
            RichText::new(visibility_hint(loc, settings.application.nav_visibility))
                .font(FontId::proportional(12.0))
                .color(tokens.muted.to_color32()),
        );

        ui.add_space(16.0);
        ui.label(
            RichText::new(loc.t(Key::SettingsProjectsDir))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(4.0);
        let hint = settings.resolved_projects_dir().display().to_string();
        let resp = ui.add(
            TextEdit::singleline(&mut settings.application.projects_dir)
                .desired_width(ui.available_width())
                .hint_text(hint),
        );
        if resp.changed() {
            changed = true;
        }
        ui.label(
            RichText::new(loc.t(Key::SettingsProjectsDirHint))
                .font(FontId::proportional(11.0))
                .color(tokens.muted.to_color32()),
        );

        ui.add_space(12.0);
        ui.label(
            RichText::new(loc.t(Key::SettingsArtifactsDir))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(4.0);
        let hint = settings.resolved_artifacts_dir().display().to_string();
        let resp = ui.add(
            TextEdit::singleline(&mut settings.application.artifacts_dir)
                .desired_width(ui.available_width())
                .hint_text(hint),
        );
        if resp.changed() {
            changed = true;
        }
        ui.label(
            RichText::new(loc.t(Key::SettingsArtifactsDirHint))
                .font(FontId::proportional(11.0))
                .color(tokens.muted.to_color32()),
        );
    });
    changed
}

fn visibility_hint(loc: Locale, mode: NavVisibility) -> &'static str {
    loc.t(match mode {
        NavVisibility::AutoHide => Key::SettingsNavHintAutoHide,
        NavVisibility::Manual => Key::SettingsNavHintManual,
        NavVisibility::AlwaysVisible => Key::SettingsNavHintAlwaysVisible,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_is_fixed() {
        assert_eq!(SIZE, [520.0, 480.0]);
    }

    #[test]
    fn hints_cover_every_mode_in_both_locales() {
        for &loc in Locale::all() {
            for &mode in NavVisibility::all() {
                assert!(!visibility_hint(loc, mode).is_empty());
                assert!(!mode.label(loc).is_empty());
            }
        }
    }

    #[test]
    fn paints_without_a_window() {
        let ctx = egui::Context::default();
        let mut settings = Settings::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let tokens = vect_theme::NXT_DARK;
            let _ = show(ui, &tokens, &mut settings);
        })
        .drop_without_applying_deltas();
    }
}
