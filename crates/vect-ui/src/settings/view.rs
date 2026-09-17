//! Settings modal body: language, nav-rail visibility, path dirs.
//! Title strip is painted by the caller via [`crate::modal::paint_modal_title`].

use std::path::{Path, PathBuf};

use egui::{FontId, Frame, Margin, RichText, TextEdit, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::nav::NavVisibility;
use crate::settings::model::Settings;

/// Fixed modal size. Language + nav + two path rows with browse.
pub(crate) const SIZE: [f32; 2] = [540.0, 760.0];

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
        let projects_resolved = settings.resolved_projects_dir();
        if path_row(
            ui,
            tokens,
            loc,
            Key::SettingsProjectsDir,
            Key::SettingsProjectsDirHint,
            &mut settings.application.projects_dir,
            &projects_resolved,
        ) {
            changed = true;
        }

        ui.add_space(12.0);
        let artifacts_resolved = settings.resolved_artifacts_dir();
        if path_row(
            ui,
            tokens,
            loc,
            Key::SettingsArtifactsDir,
            Key::SettingsArtifactsDirHint,
            &mut settings.application.artifacts_dir,
            &artifacts_resolved,
        ) {
            changed = true;
        }

        ui.add_space(20.0);

        ui.add_space(20.0);
        ui.separator();
        ui.add_space(12.0);
        ui.label(
            RichText::new(loc.t(Key::SettingsAutosave))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(8.0);
        if ui
            .checkbox(
                &mut settings.application.autosave_functions_after_discover,
                loc.t(Key::SettingsAutosaveDiscover),
            )
            .changed()
        {
            changed = true;
        }
        ui.label(
            RichText::new(loc.t(Key::SettingsAutosaveDiscoverHint))
                .font(FontId::proportional(12.0))
                .color(tokens.muted.to_color32()),
        );
        ui.add_space(8.0);
        if ui
            .checkbox(
                &mut settings.application.autosave_functions_after_autoanalyze,
                loc.t(Key::SettingsAutosaveAutoanalyze),
            )
            .changed()
        {
            changed = true;
        }
        ui.label(
            RichText::new(loc.t(Key::SettingsAutosaveAutoanalyzeHint))
                .font(FontId::proportional(12.0))
                .color(tokens.muted.to_color32()),
        );

        ui.separator();
        ui.add_space(12.0);
        ui.label(
            RichText::new(loc.t(Key::SettingsMcp))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(6.0);
        let mut enabled = settings.mcp.enabled;
        if ui.checkbox(&mut enabled, loc.t(Key::SettingsMcpEnabled)).changed() {
            settings.mcp.enabled = enabled;
            changed = true;
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(loc.t(Key::SettingsMcpPort))
                    .font(FontId::proportional(12.0))
                    .color(tokens.muted.to_color32()),
            );
            let mut port_str = settings.mcp.port.to_string();
            let resp = ui.add(TextEdit::singleline(&mut port_str).desired_width(72.0));
            if resp.changed() {
                if let Ok(p) = port_str.parse::<u16>() {
                    if p > 0 {
                        settings.mcp.port = p;
                        changed = true;
                    }
                }
            }
        });
        ui.add_space(4.0);
        let mut no_token = settings.mcp.no_token;
        if ui.checkbox(&mut no_token, loc.t(Key::SettingsMcpNoToken)).changed() {
            settings.mcp.no_token = no_token;
            changed = true;
        }
        if !settings.mcp.no_token {
            ui.add_space(4.0);
            ui.label(
                RichText::new(loc.t(Key::SettingsMcpToken))
                    .font(FontId::proportional(12.0))
                    .color(tokens.muted.to_color32()),
            );
            let resp = ui.add(
                TextEdit::singleline(&mut settings.mcp.token)
                    .desired_width(ui.available_width())
                    .password(true)
                    .hint_text("Bearer…"),
            );
            if resp.changed() {
                changed = true;
            }
        }
        ui.add_space(8.0);
        ui.label(
            RichText::new(settings.mcp.http_endpoint())
                .font(FontId::monospace(12.0))
                .color(tokens.ink.to_color32()),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if ui.button(loc.t(Key::SettingsMcpCopyUrl)).clicked() {
                ui.ctx().copy_text(settings.mcp.http_endpoint());
            }
            if ui.button(loc.t(Key::SettingsMcpCopyJson)).clicked() {
                ui.ctx().copy_text(settings.mcp.cursor_mcp_json());
            }
            if ui.button(loc.t(Key::SettingsMcpCopyCmd)).clicked() {
                ui.ctx().copy_text(settings.mcp.launch_command());
            }
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new(loc.t(Key::SettingsMcpHint))
                .font(FontId::proportional(11.0))
                .color(tokens.muted.to_color32()),
        );
    });
    changed
}

fn path_row(
    ui: &mut Ui,
    tokens: &Tokens,
    loc: Locale,
    label: Key,
    hint_key: Key,
    value: &mut String,
    resolved: &Path,
) -> bool {
    let mut changed = false;
    ui.label(
        RichText::new(loc.t(label))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(4.0);
    let hint = resolved.display().to_string();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let edit_w = (ui.available_width() - 72.0).max(120.0);
        let resp = ui.add(TextEdit::singleline(value).desired_width(edit_w).hint_text(hint));
        if resp.changed() {
            changed = true;
        }
        if ui.add_sized([64.0, 24.0], egui::Button::new(loc.t(Key::SettingsBrowse))).clicked() {
            if let Some(dir) = pick_directory(resolved) {
                *value = dir.to_string_lossy().into_owned();
                changed = true;
            }
        }
    });
    ui.label(
        RichText::new(loc.t(hint_key))
            .font(FontId::proportional(11.0))
            .color(tokens.muted.to_color32()),
    );
    changed
}

/// Native folder picker. Starts in `start` when it exists.
fn pick_directory(start: &Path) -> Option<PathBuf> {
    let mut dialog = rfd::FileDialog::new().set_title("VectRE");
    if start.exists() {
        dialog = dialog.set_directory(start);
    } else if let Some(parent) = start.parent().filter(|p| p.exists()) {
        dialog = dialog.set_directory(parent);
    }
    dialog.pick_folder()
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
        assert_eq!(SIZE, [540.0, 760.0]);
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
