//! MEM-1b: «Области кода» в окне диагностик — каждая исполняемая область
//! образа, решение классификатора правдоподобия с доказательством
//! (`vect_db::RegionEvidence`) и решение пользователя `auto | include |
//! exclude`; смена уходит в `DiagnosticsWindow::policy_change` (App пишет
//! её в слот и проект).

use egui::{RichText, Ui};
use vect_db::RegionPolicy;

use super::{DiagnosticsFrame, DiagnosticsWindow};
use crate::i18n::{Key, Locale};
use crate::theme::muted;

fn policy_word(loc: Locale, p: RegionPolicy) -> &'static str {
    match p {
        RegionPolicy::Auto => loc.t(Key::RegionAuto),
        RegionPolicy::Include => loc.t(Key::RegionInclude),
        RegionPolicy::Exclude => loc.t(Key::RegionExclude),
    }
}

/// Раздел «Области кода» (пока воркер не ответил или областей нет —
/// ничего).
pub(super) fn section(ui: &mut Ui, fr: &DiagnosticsFrame<'_>, win: &mut DiagnosticsWindow) {
    let Some(Ok(regions)) = fr.regions else { return };
    if regions.is_empty() {
        return;
    }
    let loc = fr.loc;
    let excluded = regions.iter().filter(|r| r.excluded).count();
    let title = format!(
        "{} — {} / {excluded} {}",
        loc.t(Key::RegionsTitle),
        regions.len(),
        loc.t(Key::RegionExcluded)
    );
    egui::CollapsingHeader::new(title)
        .id_salt(("vect_regions", fr.image_id))
        .default_open(excluded > 0)
        .show(ui, |ui| {
            ui.label(RichText::new(loc.t(Key::RegionsHint)).small().color(muted()));
            for r in regions.iter() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&r.name).strong());
                    ui.label(RichText::new(format!("{:#x}–{:#x}", r.start, r.end)).monospace());
                    let state = if r.excluded { Key::RegionExcluded } else { Key::RegionIncluded };
                    let text = RichText::new(loc.t(state));
                    ui.label(if r.excluded { text.color(crate::theme::warn()) } else { text });
                    let mut p = r.policy;
                    egui::ComboBox::from_id_salt(("vect_region_policy", fr.image_id, r.start))
                        .selected_text(policy_word(loc, p))
                        .width(110.0)
                        .show_ui(ui, |ui| {
                            for choice in
                                [RegionPolicy::Auto, RegionPolicy::Include, RegionPolicy::Exclude]
                            {
                                ui.selectable_value(&mut p, choice, policy_word(loc, choice));
                            }
                        });
                    if p != r.policy {
                        win.policy_change = Some((r.start, p));
                    }
                });
                ui.label(RichText::new(r.evidence.to_string()).small().color(muted()));
            }
        });
    ui.separator();
}
