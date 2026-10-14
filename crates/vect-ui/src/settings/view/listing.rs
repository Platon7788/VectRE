//! LST-2: вид листинга в Настройках — имена кадра в операндах и предел
//! перекрёстных ссылок у метки.

use egui::Ui;
use vect_theme::Tokens;

use super::style::{FIELD_GAP, heading, hint};
use crate::i18n::Key;
use crate::listing_look::XREF_CAP_MAX;
use crate::settings::model::Settings;

/// Блок «Листинг»; `true` — что-то сменилось.
pub(super) fn show_listing_setting(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let loc = settings.application.language;
    let before = settings.application.listing;
    let look = &mut settings.application.listing;
    heading(ui, tokens, loc.t(Key::SettingsListing), false);
    ui.checkbox(&mut look.frame_names, loc.t(Key::SettingsFrameNames));
    hint(ui, tokens, loc.t(Key::SettingsFrameNamesHint));
    ui.add_space(FIELD_GAP);
    ui.horizontal_wrapped(|ui| {
        ui.label(loc.t(Key::SettingsXrefCap));
        ui.add(egui::DragValue::new(&mut look.xref_cap).range(1..=XREF_CAP_MAX));
    });
    hint(ui, tokens, loc.t(Key::SettingsXrefCapHint));
    settings.application.listing != before
}
