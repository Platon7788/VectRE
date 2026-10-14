//! APPDIR: «Где лежат файлы» на вкладке «Проекты» — только чтение: каталог
//! приложения и откуда он (`vect_perf::app_dir`) и каталог сохранённого
//! анализа образцов без проекта; у каждого «Открыть» (проводник). Каталоги
//! проектов и артефактов правятся полями выше (у них своё «Открыть»), здесь
//! не повторяются (SET-1).

use std::path::{Path, PathBuf};

use egui::{RichText, Ui};
use vect_perf::app_dir::Origin;
use vect_theme::Tokens;

use super::style::{FIELD_GAP, field_label, hint};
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
    ]
}

/// Раздел «Где лежат файлы» (заголовок рисует вкладка).
pub(super) fn show_places(ui: &mut Ui, tokens: &Tokens, settings: &Settings) {
    let loc = settings.application.language;
    for (i, (label, path, origin)) in rows(settings).into_iter().enumerate() {
        if i > 0 {
            ui.add_space(FIELD_GAP);
        }
        place_row(ui, tokens, loc, label, path.as_deref(), &origin);
        let help = match label {
            Key::SettingsAppDir => Some(Key::SettingsAppDirHint),
            Key::SettingsSamplesDir => Some(Key::SettingsSamplesDirHint),
            _ => None,
        };
        if let Some(help) = help {
            hint(ui, tokens, loc.t(help));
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
    field_label(ui, tokens, loc.t(label));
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
pub(super) fn open_folder(path: &Path) {
    let program = if cfg!(windows) { "explorer" } else { "xdg-open" };
    if let Err(e) = std::process::Command::new(program).arg(path).spawn() {
        tracing::warn!(path = %path.display(), "cannot open the folder: {e}");
    }
}
