//! CAS-1: кэш производного анализа в Настройках — включён ли и предел
//! размера («по умолчанию» — min(10 ГБ, 5 % тома) или своё число ГиБ).
//! Применяется к вкладкам, открытым после смены (`App::sync_cache_config`).

use egui::Ui;
use vect_theme::Tokens;

use super::style::{heading, hint};
use crate::i18n::Key;
use crate::settings::model::{ANALYSIS_CACHE_MAX_GIB, Settings};

/// Предел по умолчанию для тома каталога `root`, ГиБ (округление вверх).
fn default_gib(root: &std::path::Path) -> u64 {
    let total = vect_perf::disk_space(root.ancestors().find(|p| p.exists()).unwrap_or(root))
        .map(|d| d.total);
    vect_db::default_cache_cap(total).div_ceil(1 << 30)
}

/// Блок «Кэш анализа»; `true` — что-то сменилось.
pub(super) fn show_cache_setting(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let loc = settings.application.language;
    let before = (settings.application.analysis_cache, settings.application.analysis_cache_gib);
    heading(ui, tokens, loc.t(Key::SettingsCache), false);
    ui.checkbox(&mut settings.application.analysis_cache, loc.t(Key::SettingsCacheOn));
    if settings.application.analysis_cache {
        let root = settings.resolved_cache_dir();
        let mut auto = settings.application.analysis_cache_gib == 0;
        let auto_text =
            loc.t(Key::SettingsCacheAuto).replace("{gib}", &default_gib(&root).to_string());
        if ui.checkbox(&mut auto, auto_text).changed() {
            settings.application.analysis_cache_gib =
                if auto { 0 } else { u32::try_from(default_gib(&root)).unwrap_or(10).max(1) };
        }
        if settings.application.analysis_cache_gib != 0 {
            ui.horizontal_wrapped(|ui| {
                ui.label(loc.t(Key::SettingsCacheCap));
                ui.add(
                    egui::DragValue::new(&mut settings.application.analysis_cache_gib)
                        .range(1..=ANALYSIS_CACHE_MAX_GIB),
                );
            });
        }
        hint(
            ui,
            tokens,
            &loc.t(Key::SettingsCacheHint).replace("{path}", &root.display().to_string()),
        );
    }
    (settings.application.analysis_cache, settings.application.analysis_cache_gib) != before
}

/// Блок «Дампы»: файлы модулей с диска (по умолчанию ищутся; выключено —
/// офлайн). Применяется к дампам, открытым после смены
/// (`App::sync_module_files`); `true` — сменилось.
pub(super) fn show_module_files_setting(
    ui: &mut Ui,
    tokens: &Tokens,
    settings: &mut Settings,
) -> bool {
    let loc = settings.application.language;
    heading(ui, tokens, loc.t(Key::SettingsDumps), false);
    let changed = ui
        .checkbox(&mut settings.application.module_files, loc.t(Key::SettingsModuleFilesOn))
        .changed();
    hint(ui, tokens, loc.t(Key::SettingsModuleFilesHint));
    changed
}
