//! UI-6: точки входа экспорта в окнах и карточка хода.
//!
//! Окну не нужен `&mut App`: кнопка и пункт меню кладут запрос в ящик
//! контекста ([`request`]), App забирает его раз в кадр ([`drain`]) —
//! тот же путь, что у уведомлений ([`crate::notice`]).

use egui::{Id, RichText, Ui};
use egui_material_icons::icons::ICON_DOWNLOAD;

use super::Target;
use crate::i18n::{Key, Locale};

#[derive(Clone, Default)]
struct Mailbox(Vec<Target>);

fn mailbox_id() -> Id {
    Id::unique("vect_export_mailbox")
}

/// Попросить экспорт таблицы `target` (диалог «Сохранить» откроет App).
pub(crate) fn request(ctx: &egui::Context, target: Target) {
    ctx.data_mut(|d| d.get_temp_mut_or_default::<Mailbox>(mailbox_id()).0.push(target));
}

/// Забрать запросы кадра.
#[must_use]
pub(crate) fn drain(ctx: &egui::Context) -> Vec<Target> {
    ctx.data_mut(|d| std::mem::take(&mut d.get_temp_mut_or_default::<Mailbox>(mailbox_id()).0))
}

/// Кнопка «Экспорт…» в строке управления окна.
pub(crate) fn button(ui: &mut Ui, loc: Locale, target: Target) {
    let text = format!("{} {}", ICON_DOWNLOAD.codepoint, loc.t(Key::ExportMenu));
    if ui.small_button(text).on_hover_text(loc.t(Key::ExportTip)).clicked() {
        request(ui.ctx(), target);
    }
}

/// Пункт «Экспорт…» контекстного меню; `true` — выбран (меню закрыть).
pub(crate) fn menu_item(ui: &mut Ui, loc: Locale, target: Target) -> bool {
    let clicked = ui
        .add(egui::Button::new(loc.t(Key::ExportMenu)))
        .on_hover_text(loc.t(Key::ExportTip))
        .clicked();
    if clicked {
        request(ui.ctx(), target);
    }
    clicked
}

/// Ход экспорта для карточки.
pub(crate) struct Progress<'a> {
    pub what: &'a str,
    pub done: usize,
    pub total: usize,
    pub flushing: bool,
}

/// Карточка хода внизу слева: подпись, полоса, «Отменить». `true` —
/// нажата «Отменить».
pub(crate) fn progress_card(ctx: &egui::Context, loc: Locale, p: &Progress<'_>) -> bool {
    let mut cancel = false;
    let tokens = crate::theme::tokens();
    egui::Area::new(Id::unique("vect_export_progress"))
        .anchor(egui::Align2::LEFT_BOTTOM, egui::vec2(16.0, -40.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(tokens.surface.to_color32())
                .stroke(egui::Stroke::new(1.0, tokens.hair.to_color32()))
                .corner_radius(egui::CornerRadius::same(6))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(360.0);
                    let text = if p.flushing {
                        loc.t(Key::ExportFlushing).replace("{what}", p.what)
                    } else {
                        loc.t(Key::ExportProgress)
                            .replace("{what}", p.what)
                            .replace("{done}", &p.done.to_string())
                            .replace("{total}", &p.total.to_string())
                    };
                    ui.label(RichText::new(text).color(tokens.ink.to_color32()));
                    let frac = if p.total == 0 { 1.0 } else { p.done as f32 / p.total as f32 };
                    ui.add(egui::ProgressBar::new(frac).desired_height(6.0));
                    if ui.button(loc.t(Key::ExportCancel)).clicked() {
                        cancel = true;
                    }
                });
        });
    cancel
}
