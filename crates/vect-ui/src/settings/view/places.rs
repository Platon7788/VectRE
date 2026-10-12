//! APPDIR: «Где лежат файлы» на вкладке «Проекты» — только чтение: каталог
//! приложения и откуда он (`vect_perf::app_dir`), каталог сохранённого
//! анализа образцов без проекта, каталог проектов; у каждого «Открыть»
//! (проводник). Каталог артефактов правится полем выше.

use std::path::{Path, PathBuf};

use egui::{FontId, RichText, Ui};
use vect_perf::app_dir::Origin;
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::settings::model::Settings;

/// Строки раздела: подпись, путь, пояснение (откуда / что там).
pub(crate) fn rows(settings: &Settings) -> Vec<(Key, Option<PathBuf>, String)> {
    let loc = settings.application.language;
    let app = vect_perf::app_dir::resolved();
    let origin = app.as_ref().map_or(String::new(), |d| {
        loc.t(match d.origin {
            Origin::Env => Key::AppDirFromEnv,
            Origin::ExeDir => Key::AppDirFromExe,
            Origin::LocalAppData => Key::AppDirFromLocal,
        })
        .to_owned()
    });
    vec![
        (Key::SettingsAppDir, app.map(|d| d.path), origin),
        (Key::SettingsSamplesDir, Some(settings.resolved_samples_dir()), String::new()),
        (Key::SettingsProjectsDir, Some(settings.resolved_projects_dir()), String::new()),
    ]
}

/// Раздел «Где лежат файлы».
pub(super) fn show_places(ui: &mut Ui, tokens: &Tokens, settings: &Settings) {
    let loc = settings.application.language;
    ui.label(
        RichText::new(loc.t(Key::SettingsPlaces))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    for (label, path, origin) in rows(settings) {
        ui.add_space(8.0);
        place_row(ui, tokens, loc, label, path.as_deref(), &origin);
        let hint = match label {
            Key::SettingsAppDir => Some(Key::SettingsAppDirHint),
            Key::SettingsSamplesDir => Some(Key::SettingsSamplesDirHint),
            _ => None,
        };
        if let Some(hint) = hint {
            ui.label(
                RichText::new(loc.t(hint))
                    .font(FontId::proportional(11.0))
                    .color(tokens.muted.to_color32()),
            );
        }
    }
}

fn place_row(
    ui: &mut Ui,
    tokens: &Tokens,
    loc: Locale,
    label: Key,
    path: Option<&Path>,
    origin: &str,
) {
    ui.label(
        RichText::new(loc.t(label))
            .font(FontId::proportional(12.0))
            .color(tokens.muted.to_color32()),
    );
    ui.horizontal_wrapped(|ui| {
        let Some(path) = path else {
            ui.label("—");
            return;
        };
        let exists = path.is_dir();
        let resp = ui.add_enabled(exists, egui::Button::new(loc.t(Key::SettingsOpenFolder)));
        if resp.clicked() {
            open_folder(path);
        }
        ui.add(
            egui::Label::new(RichText::new(path.display().to_string()).monospace())
                .selectable(true),
        );
        let note = match (origin.is_empty(), exists) {
            (false, _) => format!("— {origin}"),
            (true, false) => format!("— {}", loc.t(Key::SettingsNotCreatedYet)),
            (true, true) => String::new(),
        };
        if !note.is_empty() {
            ui.label(RichText::new(note).color(tokens.muted.to_color32()));
        }
    });
}

/// Папка в проводнике (Windows) / файловом менеджере.
fn open_folder(path: &Path) {
    let program = if cfg!(windows) { "explorer" } else { "xdg-open" };
    if let Err(e) = std::process::Command::new(program).arg(path).spawn() {
        tracing::warn!(path = %path.display(), "cannot open the folder: {e}");
    }
}
