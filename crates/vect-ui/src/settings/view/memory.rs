//! MEM-1b: потолок памяти процесса в Настройках — «по умолчанию» (от
//! памяти машины) или своё число ГиБ в допустимых пределах; применяется
//! сразу (сторож и Job Object, `App::sync_memory_ceiling`).

use egui::Ui;
use vect_perf::governor::{Ceiling, GIB, physical_ram};
use vect_theme::Tokens;

use super::style::{heading, hint};
use crate::i18n::Key;
use crate::settings::model::Settings;

/// Блок «Память»; `true` — что-то сменилось.
pub(super) fn show_memory_setting(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let loc = settings.application.language;
    let ram = physical_ram().unwrap_or(16 * GIB);
    let default_gib = Ceiling::default_for(ram).hard / GIB;
    let (lo, hi) = Ceiling::range(ram);
    let before = settings.application.memory_ceiling_gib;
    heading(ui, tokens, loc.t(Key::SettingsMemory), false);
    let mut auto = before == 0;
    let auto_text = loc.t(Key::SettingsMemoryAuto).replace("{gib}", &default_gib.to_string());
    if ui.checkbox(&mut auto, auto_text).changed() {
        settings.application.memory_ceiling_gib =
            if auto { 0 } else { u32::try_from(default_gib).unwrap_or(u32::MAX) };
    }
    if settings.application.memory_ceiling_gib != 0 {
        ui.horizontal_wrapped(|ui| {
            ui.label(loc.t(Key::SettingsMemoryCeiling));
            let range = u32::try_from(lo / GIB).unwrap_or(2)..=u32::try_from(hi / GIB).unwrap_or(2);
            ui.add(egui::DragValue::new(&mut settings.application.memory_ceiling_gib).range(range));
        });
    }
    hint(ui, tokens, loc.t(Key::SettingsMemoryHint));
    settings.application.memory_ceiling_gib != before
}

/// Потолок из настройки (`0` — по умолчанию для машины), байт.
pub(crate) fn ceiling_of(settings: &Settings) -> Ceiling {
    let gib = settings.application.memory_ceiling_gib;
    vect_perf::governor::ceiling_for((gib != 0).then(|| u64::from(gib) * GIB))
}
