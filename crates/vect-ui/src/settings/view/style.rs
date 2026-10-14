//! SET-1: один вид разделов на всех вкладках Настроек — заголовок,
//! пояснение, подпись поля, промежутки и ширины полей. Разделы рисуют
//! только этими функциями: размеры шрифтов и отступы не расходятся от
//! вкладки к вкладке.

use egui::{FontId, Label, RichText, Ui};
use vect_theme::Tokens;

/// Промежуток между разделами (половина — над линией, половина — под).
const SECTION_GAP: f32 = 20.0;
/// Шрифт заголовка раздела.
const HEADING_SIZE: f32 = 13.5;
/// Шрифт пояснения и подписи поля.
const HINT_SIZE: f32 = 12.0;
/// Ширина выпадающего списка (не шире строки).
const COMBO_W: f32 = 260.0;
/// Промежуток между полями одного раздела.
pub(super) const FIELD_GAP: f32 = 8.0;

/// Заголовок раздела; у всех, кроме первого на вкладке, — промежуток и
/// линия над ним.
pub(super) fn heading(ui: &mut Ui, tokens: &Tokens, text: &str, first: bool) {
    if !first {
        ui.add_space(SECTION_GAP / 2.0);
        ui.separator();
        ui.add_space(SECTION_GAP / 2.0);
    }
    ui.label(
        RichText::new(text).font(FontId::proportional(HEADING_SIZE)).color(tokens.ink.to_color32()),
    );
    ui.add_space(6.0);
}

/// Пояснение под полем: переносится по ширине окна.
pub(super) fn hint(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.add(
        Label::new(
            RichText::new(text)
                .font(FontId::proportional(HINT_SIZE))
                .color(tokens.muted.to_color32()),
        )
        .wrap(),
    );
}

/// Предупреждение под полем (цвет `warn`).
pub(super) fn warning(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.add(
        Label::new(
            RichText::new(text)
                .font(FontId::proportional(HINT_SIZE))
                .color(tokens.warn.to_color32()),
        )
        .wrap(),
    );
}

/// Подпись поля внутри раздела (порт, токен, путь).
pub(super) fn field_label(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.label(
        RichText::new(text)
            .font(FontId::proportional(HINT_SIZE))
            .color(tokens.ink_dim.to_color32()),
    );
}

/// Моноширинная строка (адрес, команда): переносится, выделяется мышью.
pub(super) fn mono(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.add(
        Label::new(
            RichText::new(text).font(FontId::monospace(HINT_SIZE)).color(tokens.ink.to_color32()),
        )
        .wrap()
        .selectable(true),
    );
}

/// Ширина выпадающего списка в этой строке.
pub(super) fn combo_width(ui: &Ui) -> f32 {
    COMBO_W.min(ui.available_width())
}
