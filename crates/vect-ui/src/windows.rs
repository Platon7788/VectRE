//! Инструментальные окна — консоль, граф, C, hex, xrefs, каталоги, поиск,
//! переименование, диагностика, настройки — на [`egui_window::WindowPanel`].
//! Блокирующие диалоги (проект, образ открыт, подтверждения) — не здесь: они
//! на `egui_modal::Modal` у своих вызывающих.
//!
//! Рама у всех одна: заголовок с глифом Material, красный крестик,
//! перетаскивание за заголовок, у сворачиваемых — стрелка, у изменяемых по
//! размеру — хэндлы крейта. Позиция / размер / свёрнутость живут в
//! `ctx.data` по id окна — окно возвращается туда, где его оставили.
//! Отличаются окна только [`WindowSpec`]: геометрией и двумя флагами.

use egui::{FontFamily, FontId, Ui};
use egui_material_icons::MaterialIcon;
use egui_window::{WindowPanel, WindowResponse};

/// Размер шрифта заголовка окна.
const TITLE_TEXT_SIZE: f32 = 13.0;

/// Геометрия и поведение одного окна.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WindowSpec {
    /// Где окно появляется, пока пользователь его не двигал.
    pub default_pos: [f32; 2],
    pub default_size: [f32; 2],
    pub min_size: [f32; 2],
    pub max_size: [f32; 2],
    /// Хэндлы ресайза (угол, правая и нижняя грани).
    pub resizable: bool,
    /// Стрелка «свернуть до заголовка» и double-click по заголовку.
    pub collapsible: bool,
}

impl WindowSpec {
    /// Окно с изменяемым размером в пределах `min_size..=max_size`.
    pub(crate) const fn sized(
        default_pos: [f32; 2],
        default_size: [f32; 2],
        min_size: [f32; 2],
        max_size: [f32; 2],
    ) -> Self {
        Self { default_pos, default_size, min_size, max_size, resizable: true, collapsible: false }
    }

    /// Окно ровно `size`, без ресайза.
    pub(crate) const fn fixed(default_pos: [f32; 2], size: [f32; 2]) -> Self {
        Self {
            default_pos,
            default_size: size,
            min_size: size,
            max_size: size,
            resizable: false,
            collapsible: false,
        }
    }

    /// То же окно, но со стрелкой сворачивания.
    pub(crate) const fn collapsible(self) -> Self {
        Self { collapsible: true, ..self }
    }
}

/// Рама инструментального окна. Крестик крейта опускает `open`, и со
/// следующего кадра окно не рисуется — вызывающий ничего не проверяет.
pub(crate) fn tool_window<'a>(
    id: impl std::hash::Hash + std::fmt::Debug,
    title: &'a str,
    icon: MaterialIcon,
    open: &'a mut bool,
    spec: WindowSpec,
) -> ToolWindow<'a> {
    ToolWindow(
        WindowPanel::new(id)
            .title(title)
            // Глиф Material: шрифт иконок стоит младшим fallback семейства
            // `Proportional` (`egui_material_icons::initialize`), которым
            // крейт и рисует иконку.
            .icon(icon.codepoint)
            .title_font(FontId::new(
                TITLE_TEXT_SIZE,
                FontFamily::Name(vect_theme::UI_STRONG.into()),
            ))
            .theme(crate::theme::window_theme())
            .open(open)
            .draggable(true)
            .closable(true)
            .resizable(spec.resizable)
            .collapsible(spec.collapsible)
            .default_pos(spec.default_pos)
            .default_size(spec.default_size)
            .min_size(spec.min_size)
            .max_size(spec.max_size),
    )
}

/// Рама окна вместе с прелюдией тела: единственный путь показать окно —
/// [`Self::show`], и прелюдия ([`fill_body`]) не может быть забыта на одном
/// из окон (забытая тихо вернула бы рисование поверх листинга).
pub(crate) struct ToolWindow<'a>(WindowPanel<'a>);

impl ToolWindow<'_> {
    /// Нарисовать окно; `body` — его содержимое после прелюдии.
    pub(crate) fn show<R>(
        self,
        ctx: &egui::Context,
        body: impl FnOnce(&mut Ui) -> R,
    ) -> WindowResponse<R> {
        self.0.show(ctx, |ui| {
            fill_body(ui);
            body(ui)
        })
    }
}

/// Начало тела окна. Содержимое режется по телу — крейт своего clip не
/// ставит, и таблица шире окна рисовалась бы поверх листинга (`egui::Window`
/// резал через `Resize`). И занимает всё тело, чтобы ресайз растил панель, а
/// не оставлял мёртвую полосу под коротким содержимым.
fn fill_body(ui: &mut Ui) {
    ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
    ui.set_min_size(ui.available_size());
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_material_icons::icons::ICON_TERMINAL;

    const SCREEN: egui::Rect =
        egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1200.0, 800.0));
    const SPEC: WindowSpec =
        WindowSpec::sized([80.0, 60.0], [400.0, 300.0], [200.0, 100.0], [900.0, 700.0]);

    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        ctx
    }

    /// Один кадр окна с `events` в момент `time` (с); фигуры — для
    /// проверок, `FullOutput` отпущен сразу (см. `app/tests.rs::shapes_of`).
    /// Время идёт секундами, чтобы fade-in новой `Area` (0.1 с) кончался
    /// к следующему кадру и цвета были без примеси прозрачности.
    fn frame(
        ctx: &egui::Context,
        open: &mut bool,
        events: Vec<egui::Event>,
        time: f64,
    ) -> Vec<egui::epaint::ClippedShape> {
        let input = egui::RawInput {
            screen_rect: Some(SCREEN),
            events,
            time: Some(time),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            // Прелюдию тела (clip + min size) ставит сама обёртка.
            tool_window("vect_window_test", "Console", ICON_TERMINAL, open, SPEC).show(
                ui.ctx(),
                |ui| {
                    ui.label("body");
                    // Шире окна (400): без clip рисовалось бы поверх соседей.
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(900.0, 10.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, 0.0, egui::Color32::WHITE);
                },
            );
        });
        let shapes = std::mem::take(&mut out.shapes);
        out.drop_without_applying_deltas();
        shapes
    }

    fn texts(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn window_paints_icon_title_and_body_only_while_open() {
        let ctx = ctx();
        let mut open = true;
        // Первый кадр новой `Area` — sizing pass с невидимым painter'ом.
        let _ = frame(&ctx, &mut open, vec![], 0.0);
        let painted = texts(&frame(&ctx, &mut open, vec![], 1.0));
        assert!(painted.iter().any(|t| t == "Console"), "{painted:?}");
        assert!(painted.iter().any(|t| t == ICON_TERMINAL.codepoint), "{painted:?}");
        assert!(painted.iter().any(|t| t == "body"), "{painted:?}");
        assert!(open);

        open = false;
        let painted = texts(&frame(&ctx, &mut open, vec![], 2.0));
        assert!(painted.is_empty(), "closed window paints nothing: {painted:?}");
    }

    #[test]
    fn body_shapes_are_clipped_to_the_window() {
        let ctx = ctx();
        let mut open = true;
        let _ = frame(&ctx, &mut open, vec![], 0.0);
        let shapes = frame(&ctx, &mut open, vec![], 1.0);
        let window = egui::Rect::from_min_size(SPEC.default_pos.into(), SPEC.default_size.into());
        let wide = shapes
            .iter()
            .find(|s| matches!(&s.shape, egui::Shape::Rect(r) if r.fill == egui::Color32::WHITE))
            .expect("the 900 px strip is painted");
        assert!(wide.shape.visual_bounding_rect().right() > window.right(), "strip is wider");
        assert!(
            window.contains_rect(wide.clip_rect),
            "its clip rect stays inside the window: {:?} vs {window:?}",
            wide.clip_rect
        );
    }

    #[test]
    fn the_close_cross_clears_the_bound_flag() {
        let ctx = ctx();
        let mut open = true;
        let _ = frame(&ctx, &mut open, vec![], 0.0);
        let shapes = frame(&ctx, &mut open, vec![], 1.0);
        // Крестик — отрезки в правых 40 px заголовка (цвет и размер — дело
        // крейта; окно не сворачиваемое, других отрезков там нет); кликают
        // в их общий центр.
        let window = egui::Rect::from_min_size(SPEC.default_pos.into(), SPEC.default_size.into());
        let corner = egui::Rect::from_min_max(
            egui::pos2(window.right() - 40.0, window.top()),
            egui::pos2(window.right(), window.top() + 30.0),
        );
        let points: Vec<egui::Pos2> = shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::LineSegment { points, .. }
                    if points.iter().all(|p| corner.contains(*p)) =>
                {
                    Some(points)
                }
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        assert!(points.len() >= 4, "two segments of the close cross: {points:?}");
        let cross =
            points.iter().fold(egui::Vec2::ZERO, |acc, p| acc + p.to_vec2()) / points.len() as f32;
        let cross = egui::Pos2::ZERO + cross;
        let modifiers = egui::Modifiers::default();
        let press = egui::Event::PointerButton {
            pos: cross,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers,
        };
        let release = egui::Event::PointerButton {
            pos: cross,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers,
        };
        let _ = frame(&ctx, &mut open, vec![egui::Event::PointerMoved(cross)], 2.0);
        let _ = frame(&ctx, &mut open, vec![press], 2.1);
        assert!(open, "the flag drops on release, not on press");
        let _ = frame(&ctx, &mut open, vec![release], 2.2);
        assert!(!open, "clicking the cross clears the bound flag");
    }
}
