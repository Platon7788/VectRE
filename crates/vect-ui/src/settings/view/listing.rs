//! LST-2: вид листинга в Настройках — имена кадра в операндах и предел
//! перекрёстных ссылок у метки.

use egui::{FontId, RichText, Ui};
use vect_theme::Tokens;

use crate::i18n::Key;
use crate::listing_look::XREF_CAP_MAX;
use crate::settings::model::Settings;

/// Блок «Листинг»; `true` — что-то сменилось.
pub(super) fn show_listing_setting(ui: &mut Ui, tokens: &Tokens, settings: &mut Settings) -> bool {
    let loc = settings.application.language;
    let hint = |ui: &mut Ui, key: Key| {
        ui.label(
            RichText::new(loc.t(key))
                .font(FontId::proportional(12.0))
                .color(tokens.muted.to_color32()),
        );
    };
    let before = settings.application.listing;
    let look = &mut settings.application.listing;
    ui.add_space(16.0);
    ui.label(
        RichText::new(loc.t(Key::SettingsListing))
            .font(FontId::proportional(13.0))
            .color(tokens.ink_dim.to_color32()),
    );
    ui.add_space(6.0);
    ui.checkbox(&mut look.frame_names, loc.t(Key::SettingsFrameNames));
    hint(ui, Key::SettingsFrameNamesHint);
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(loc.t(Key::SettingsXrefCap));
        ui.add(egui::DragValue::new(&mut look.xref_cap).range(1..=XREF_CAP_MAX));
    });
    hint(ui, Key::SettingsXrefCapHint);
    settings.application.listing != before
}
