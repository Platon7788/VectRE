//! Инструментальные окна — консоль, граф, C, hex, xrefs, каталоги, поиск,
//! переименование, диагностика, настройки, черновик восстановления — на
//! [`egui_window::WindowPanel`]. Блокирующие диалоги (проект, образ открыт,
//! подтверждения) — не здесь: они на `egui_modal::Modal` у своих вызывающих.
//!
//! Рама у всех одна: заголовок с глифом Material, красный крестик,
//! перетаскивание за заголовок, у сворачиваемых — стрелка, у изменяемых по
//! размеру — хэндлы крейта, подписи кнопок для AccessKit — на языке
//! интерфейса. Окно живёт под заголовком программы ([`window_area`]: его
//! не затащить на кнопки окна ОС) и прилипает к краям и к соседним окнам
//! ([`SNAP`]). Позиция / размер / свёрнутость живут в `ctx.data` по id
//! окна — окно возвращается туда, где его оставили; окна вкладки, закрытой
//! навсегда, забываются (`WindowPanel::forget`). Отличаются окна только
//! [`WindowSpec`]: геометрией и флагами.

use egui::{FontFamily, FontId, Ui};
use egui_material_icons::MaterialIcon;
use egui_window::{WindowLabels, WindowPanel, WindowResponse};

use crate::i18n::{Key, Locale};

/// Размер шрифта заголовка окна.
const TITLE_TEXT_SIZE: f32 = 13.0;

/// Прилипание грани окна к краю области и к граням соседних окон, px.
pub(crate) const SNAP: f32 = 8.0;

/// Подписи кнопок заголовка (AccessKit) на языке `locale`.
const fn labels_for(locale: Locale) -> WindowLabels {
    use std::borrow::Cow::Borrowed;
    WindowLabels {
        close: Borrowed(locale.t(Key::WindowClose)),
        overflow: Borrowed(locale.t(Key::WindowActions)),
        collapse: Borrowed(locale.t(Key::WindowCollapse)),
        expand: Borrowed(locale.t(Key::WindowExpand)),
        maximize: Borrowed(locale.t(Key::WindowMaximize)),
        restore: Borrowed(locale.t(Key::WindowRestore)),
    }
}

static LABELS_RU: WindowLabels = labels_for(Locale::Ru);
static LABELS_EN: WindowLabels = labels_for(Locale::En);

/// Подписи кнопок заголовка окон на языке интерфейса.
pub(crate) fn window_labels(locale: Locale) -> &'static WindowLabels {
    match locale {
        Locale::Ru => &LABELS_RU,
        Locale::En => &LABELS_EN,
    }
}

/// Где живут окна: экран без заголовка программы (`chrome::titlebar`).
/// Иначе окно поднималось на его 28 px и закрывало кнопки окна ОС
/// (свернуть / развернуть / закрыть). Над левой колонкой и строкой
/// состояния окна ходят свободно.
pub(crate) fn window_area(ctx: &egui::Context) -> egui::Rect {
    let mut r = ctx.content_rect();
    r.min.y = (r.min.y + crate::chrome::titlebar::TITLEBAR_HEIGHT).min(r.max.y);
    r
}

/// Геометрия и поведение одного окна.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WindowSpec {
    /// Где окно появляется, пока пользователь его не двигал; `None` — по
    /// центру области окон (`default_pos_centered` крейта).
    pub default_pos: Option<[f32; 2]>,
    pub default_size: [f32; 2],
    pub min_size: [f32; 2],
    pub max_size: [f32; 2],
    /// Хэндлы ресайза (угол, правая и нижняя грани).
    pub resizable: bool,
    /// Стрелка «свернуть до заголовка» и double-click по заголовку.
    pub collapsible: bool,
    /// Крестик в заголовке. Без него окно уходит только по своим кнопкам
    /// (черновик восстановления — «Удалить черновик»).
    pub closable: bool,
    /// Esc закрывает окно — после его тела: Esc, взятый виджетом
    /// (листингом, полем ввода), окно не закрывает.
    pub close_on_escape: bool,
}

impl WindowSpec {
    /// Окно с изменяемым размером в пределах `min_size..=max_size`.
    pub(crate) const fn sized(
        default_pos: [f32; 2],
        default_size: [f32; 2],
        min_size: [f32; 2],
        max_size: [f32; 2],
    ) -> Self {
        Self {
            default_pos: Some(default_pos),
            default_size,
            min_size,
            max_size,
            resizable: true,
            collapsible: false,
            closable: true,
            close_on_escape: false,
        }
    }

    /// Окно с изменяемым размером, при первом показе — по центру.
    pub(crate) const fn sized_centered(
        default_size: [f32; 2],
        min_size: [f32; 2],
        max_size: [f32; 2],
    ) -> Self {
        Self { default_pos: None, ..Self::sized([0.0, 0.0], default_size, min_size, max_size) }
    }

    /// Окно ровно `size`, без ресайза.
    pub(crate) const fn fixed(default_pos: [f32; 2], size: [f32; 2]) -> Self {
        Self { resizable: false, ..Self::sized(default_pos, size, size, size) }
    }

    /// То же окно, но со стрелкой сворачивания.
    pub(crate) const fn collapsible(self) -> Self {
        Self { collapsible: true, ..self }
    }

    /// То же окно, но Esc его закрывает.
    pub(crate) const fn escape_closes(self) -> Self {
        Self { close_on_escape: true, ..self }
    }

    /// То же окно, но без крестика.
    pub(crate) const fn without_close(self) -> Self {
        Self { closable: false, ..self }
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
    locale: Locale,
) -> ToolWindow<'a> {
    let key = egui::Id::new(&id);
    let panel = WindowPanel::new(id)
        .title(title)
        // Глиф Material: шрифт иконок стоит младшим fallback семейства
        // `Proportional` (`egui_material_icons::initialize`), которым
        // крейт и рисует иконку.
        .icon(icon.codepoint)
        .title_font(FontId::new(TITLE_TEXT_SIZE, FontFamily::Name(vect_theme::UI_STRONG.into())))
        .theme(crate::theme::window_theme())
        .labels(window_labels(locale))
        .open(open)
        .draggable(true)
        .closable(spec.closable)
        .close_on_escape(spec.close_on_escape)
        .snap(SNAP)
        .resizable(spec.resizable)
        .collapsible(spec.collapsible)
        .default_size(spec.default_size)
        .min_size(spec.min_size)
        .max_size(spec.max_size);
    let panel = match spec.default_pos {
        Some(pos) => panel.default_pos(pos),
        None => panel.default_pos_centered(),
    };
    ToolWindow { panel, key }
}

/// Рама окна вместе с прелюдией тела: единственный путь показать окно —
/// [`Self::show`], и прелюдия ([`fill_body`]) и область ([`window_area`])
/// не могут быть забыты на одном из окон.
pub(crate) struct ToolWindow<'a> {
    panel: WindowPanel<'a>,
    /// `Id::new(id окна)` — по нему `app::window_layout` узнаёт окно в
    /// [`take_geometry_events`].
    key: egui::Id,
}

impl ToolWindow<'_> {
    /// Нарисовать окно; `body` — его содержимое после прелюдии.
    pub(crate) fn show<R>(
        self,
        ctx: &egui::Context,
        body: impl FnOnce(&mut Ui) -> R,
    ) -> WindowResponse<R> {
        let resp = self.panel.constrain_to(window_area(ctx)).show(ctx, |ui| {
            fill_body(ui);
            body(ui)
        });
        note_geometry_event(ctx, self.key, &resp);
        resp
    }
}

/// Очередь кадра «у окна закончилось изменение геометрии» (`ctx.data`).
const GEOMETRY_EVENTS: &str = "vect_window_geometry_events";

/// UI-7 (UIA-2): окно попадает в очередь, когда пользователь закончил
/// жест — тягу или ресайз, успешно или отменой (крейт оставляет на экране
/// последнюю применённую геометрию, README советует сохранять и её), — или
/// переключил «свернуть» / «развернуть». Посреди жеста — ничего: запись
/// настроек не идёт каждый кадр. Простой кадр очередь не трогает, кроме
/// одной пары флагов на открытое окно.
fn note_geometry_event<R>(ctx: &egui::Context, key: egui::Id, resp: &WindowResponse<R>) {
    let flags_key = key.with(GEOMETRY_EVENTS);
    let flags = (resp.collapsed, resp.maximized);
    let toggled = ctx.data_mut(|d| {
        let before = d.get_temp::<(bool, bool)>(flags_key);
        d.insert_temp(flags_key, flags);
        before.is_some_and(|b| b != flags)
    });
    let gesture =
        resp.drag_finished || resp.resize_finished || resp.drag_cancelled || resp.resize_cancelled;
    if gesture || toggled {
        ctx.data_mut(|d| {
            d.get_temp_mut_or_default::<Vec<egui::Id>>(egui::Id::new(GEOMETRY_EVENTS)).push(key)
        });
    }
}

/// Забрать очередь кадра: `Id::new(id окна)` окон, чья геометрия
/// изменилась. Пусто — одно чтение `ctx.data`.
pub(crate) fn take_geometry_events(ctx: &egui::Context) -> Vec<egui::Id> {
    ctx.data_mut(|d| d.remove_temp::<Vec<egui::Id>>(egui::Id::new(GEOMETRY_EVENTS)))
        .unwrap_or_default()
}

/// Начало тела окна: оно занимает всё тело, чтобы ресайз растил панель, а
/// не оставлял мёртвую полосу под коротким содержимым. Режет содержимое по
/// телу сам крейт: таблица шире окна не рисуется поверх листинга (тест
/// `body_shapes_are_clipped_to_the_window`).
fn fill_body(ui: &mut Ui) {
    ui.set_min_size(ui.available_size());
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_material_icons::icons::ICON_TERMINAL;

    const SCREEN: egui::Rect =
        egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1200.0, 800.0));
    const POS: [f32; 2] = [80.0, 60.0];
    const SPEC: WindowSpec = WindowSpec::sized(POS, [400.0, 300.0], [200.0, 100.0], [900.0, 700.0]);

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
        let mut out =
            ctx.run_ui(input, |ui| {
                // Прелюдию тела и область ставит сама обёртка.
                tool_window("vect_window_test", "Console", ICON_TERMINAL, open, SPEC, Locale::Ru)
                    .show(ui.ctx(), |ui| {
                        ui.label("body");
                        // Шире окна (400): без clip рисовалось бы поверх соседей.
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(900.0, 10.0), egui::Sense::hover());
                        ui.painter().rect_filled(rect, 0.0, egui::Color32::WHITE);
                    });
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
        let window = egui::Rect::from_min_size(POS.into(), SPEC.default_size.into());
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
        let window = egui::Rect::from_min_size(POS.into(), SPEC.default_size.into());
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

    /// UIA-1: окно не затащить на заголовок программы — тянем за свой
    /// заголовок к самому верху экрана, верх окна остаётся под 28 px
    /// заголовка (и кнопки окна ОС не закрыты).
    #[test]
    fn a_window_cannot_be_dragged_over_the_program_title_bar() {
        let ctx = ctx();
        let mut open = true;
        let _ = frame(&ctx, &mut open, vec![], 0.0);
        let _ = frame(&ctx, &mut open, vec![], 1.0);
        let grab = egui::pos2(POS[0] + 120.0, POS[1] + 10.0);
        let to = egui::pos2(grab.x, 0.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::default(),
        };
        let _ = frame(&ctx, &mut open, vec![egui::Event::PointerMoved(grab)], 2.0);
        let _ = frame(&ctx, &mut open, vec![button(grab, true)], 2.1);
        for (i, y) in [40.0, 20.0, 0.0].into_iter().enumerate() {
            let p = egui::pos2(grab.x, y);
            let _ =
                frame(&ctx, &mut open, vec![egui::Event::PointerMoved(p)], 2.2 + i as f64 * 0.1);
        }
        let _ = frame(&ctx, &mut open, vec![button(to, false)], 2.6);
        let _ = frame(&ctx, &mut open, vec![], 3.0);
        let pos = WindowPanel::state(&ctx, "vect_window_test").and_then(|s| s.pos).expect("pos");
        let title = crate::chrome::titlebar::TITLEBAR_HEIGHT;
        assert!(pos.y < POS[1], "the window was dragged up: {pos:?}");
        assert!(pos.y >= title, "it stops under the program title bar: {pos:?}");
        assert_eq!(window_area(&ctx).top(), title);
    }

    /// UIA-1: подписи кнопок заголовка — на языке интерфейса.
    #[test]
    fn title_bar_labels_follow_the_interface_language() {
        assert_eq!(window_labels(Locale::Ru).close, "Закрыть");
        assert_eq!(window_labels(Locale::En).close, "Close");
        assert_eq!(window_labels(Locale::En).overflow, "Window actions");
        assert_eq!(window_labels(Locale::En).restore, "Restore size");
        assert_eq!(*window_labels(Locale::Ru), WindowLabels::DEFAULT, "same Russian as the crate");
    }

    /// UI-7: окно с восстановленной геометрией в простое кадров не
    /// заказывает и в очередь жестов не попадает.
    #[test]
    fn a_restored_window_idles_without_frames_or_geometry_events() {
        let ctx = ctx();
        let restored = egui_window::WindowState {
            pos: Some(egui::pos2(300.0, 200.0)),
            size: Some(egui::vec2(420.0, 260.0)),
            ..Default::default()
        };
        WindowPanel::set_state(&ctx, "vect_window_test", restored);
        let mut open = true;
        let mut delay = std::time::Duration::ZERO;
        for k in 0..4 {
            let input = egui::RawInput {
                screen_rect: Some(SCREEN),
                time: Some(f64::from(k)),
                ..Default::default()
            };
            let out = ctx.run_ui(input, |ui| {
                let _ = tool_window(
                    "vect_window_test",
                    "Console",
                    ICON_TERMINAL,
                    &mut open,
                    SPEC,
                    Locale::Ru,
                )
                .show(ui.ctx(), |ui| ui.label("body"));
            });
            delay = out.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
            out.drop_without_applying_deltas();
            assert!(take_geometry_events(&ctx).is_empty(), "frame {k}");
        }
        assert_eq!(delay, std::time::Duration::MAX);
        let state = WindowPanel::state(&ctx, "vect_window_test").expect("shown");
        assert_eq!((state.pos, state.size), (restored.pos, restored.size));
    }
}
