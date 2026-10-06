//! Полоса вкладок образцов на [`egui_tabs::TabControl`].
//!
//! Раньше `App::image_tabs` рисовал каждую вкладку сам (`Frame` + `Label` +
//! свой крестик 24×24, свой «•» фонового автоанализа); после A13 полоса —
//! готовый виджет, а этот модуль держит две обязанности: (1) синхронизирует
//! `TabControl<SampleTabItem>` с `ViewState::images` каждый кадр (добавить
//! новый образ, обновить имя/подсказку/статус, удалить закрытый, выставить
//! активную) и (2) переводит [`TabAction`] виджета в события уровня App —
//! `Activate`/`CloseRequested`/`Reordered`. `defer_close = true` в
//! конфиге — крестик (и средняя кнопка) не удаляет вкладку сразу, а даёт
//! `CloseRequested`; своё подтверждение открывает App через
//! [`ConfirmKind`][crate::confirm].

use std::collections::{HashMap, HashSet};

use egui::{Color32, Ui};
use egui_tabs::{
    Badge, TabAction, TabControl, TabControlConfig, TabId, TabItem, TabStatus, TabTheme,
};
use vect_project::ImageKind;

use crate::view::ImageTab;

/// Тег типа образа в бейдже вкладки: «PE» / «DMP».
#[must_use]
pub fn kind_tag(kind: ImageKind) -> &'static str {
    match kind {
        ImageKind::Pe => "PE",
        ImageKind::Minidump => "DMP",
    }
}

/// Данные одного образа в полосе вкладок. `TabId` виджета — свой
/// автоинкремент; настоящий ключ — [`Self::image_id`].
#[derive(Clone, Debug)]
pub struct SampleTabItem {
    pub image_id: u64,
    pub name: String,
    pub kind: ImageKind,
    pub tooltip: String,
    pub unlocked: bool,
    /// `Some((done, total))` — идёт фоновой автоанализ; тогда виджет
    /// показывает точку-статус после имени. Для активной вкладки прогресс
    /// показывает навигатор, а не полоса — поэтому здесь всегда `None`.
    pub busy: Option<(usize, usize)>,
    /// Вкладка — активная (из `sync`): тег типа зелёным (`ok`), у
    /// остальных — muted.
    pub active: bool,
    /// MCP-1: бейдж агентов — предложения, непросмотренные изменения, зов
    /// (`App::agent.lane.badge`); 0 — бейджа нет.
    pub agents: usize,
    /// MCP-1: подсказка вкладки с тем, что сделали агенты (пусто — нет).
    pub agents_tip: String,
}

impl TabItem for SampleTabItem {
    fn title(&self) -> &str {
        &self.name
    }

    fn tooltip(&self) -> Option<&str> {
        if self.agents > 0 && !self.agents_tip.is_empty() {
            return Some(&self.agents_tip);
        }
        Some(&self.tooltip)
    }

    fn status(&self) -> TabStatus {
        if self.busy.is_some() {
            // Warning-точка — тёплого цвета (`palette.warn`), сразу видно на
            // тёмной полосе. Dirty здесь нельзя: виджет тогда прячет крестик,
            // а закрывать грязную вкладку — можно, только со своим confirm.
            TabStatus::Warning
        } else {
            // Явно: без точки (зелёной «Active» у нас не было и нет).
            TabStatus::None
        }
    }

    /// Тип образа — мягкий тег (T5): полупрозрачная тёмная пилюля, текст —
    /// зелёный (`ok` палитры) на активной вкладке и muted на прочих.
    fn badge(&self) -> Option<Badge> {
        // MCP-1: агенты что-то предложили или сделали — счёт цветом акцента.
        if self.agents > 0 {
            let text = format!("{} \u{25C6}{}", kind_tag(self.kind), self.agents);
            return Some(Badge::styled(
                text,
                Color32::from_black_alpha(80),
                crate::theme::accent(),
            ));
        }
        let text = if self.active { crate::theme::ok() } else { crate::theme::muted() };
        Some(Badge::styled(kind_tag(self.kind), Color32::from_black_alpha(80), text))
    }

    fn text_color(&self) -> Option<[u8; 3]> {
        // Не unlocked (`analysis_unlocked` в App) — образ ждёт «Открыть»
        // подтверждения, показываем его серым.
        if self.unlocked { None } else { Some([0x88, 0x88, 0x88]) }
    }
}

/// События виджета, которые App разбирает после [`SampleTabs::render`], в
/// порядке возникновения за кадр (`TabControl::show`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SampleTabEvent {
    /// Клик по имени/бейджу вкладки.
    Activate(u64),
    /// Крестик или средняя кнопка (`defer_close` перевёл закрытие в
    /// `CloseRequested`); App открывает `ConfirmKind::CloseTab`/`CloseTabDirty`.
    CloseRequested(u64),
    /// Drag-reorder применён виджетом; порядок `image_id` уже новый.
    Reordered(Vec<u64>),
}

/// Полоса вкладок образцов — обёртка над [`TabControl<SampleTabItem>`].
///
/// Держит `HashMap<image_id, TabId>` для O(1) поиска (виджет тоже отдаёт
/// `find_id(pred)`, но словарь — быстрее и удобнее для sync). Drag/scroll
/// живут между кадрами внутри виджета; sync не пересобирает `entries`, а
/// только добавляет/удаляет/обновляет — поэтому drag не «сбрасывается».
pub struct SampleTabs {
    ctl: TabControl<SampleTabItem>,
    by_iid: HashMap<u64, TabId>,
    /// UI-V-22: из чего собрана подсказка вкладки (проект, путь) —
    /// подсказка и заголовок пересобираются только при их смене, не на
    /// каждый кадр.
    tip_src: HashMap<u64, (Option<String>, std::path::PathBuf)>,
}

impl Default for SampleTabs {
    fn default() -> Self {
        let cfg = TabControlConfig {
            // `defer_close = true`: крестик даёт `CloseRequested`, виджет
            // вкладку НЕ удаляет; App показывает свою `ConfirmKind` и после
            // «Закрыть» зовёт [`SampleTabs::close`]. Наш модал в i18n
            // (RU/EN); встроенный `confirm_close` — русская модалка с
            // зашитым текстом, поэтому он выключен.
            defer_close: true,
            confirm_close: false,
            // «Добавить» есть у навигатора («Открыть образ»), полосе не нужна.
            show_add_button: false,
            // Overflow-выпадашка (▾) появляется, когда вкладок больше, чем
            // помещается в ленту — сейчас у нас их не бывает много, но
            // пусть будет: пропадёт нижняя вкладка при разбитом окне.
            overflow_dropdown: true,
            drag_reorder: true,
            closable: true,
            // Крестик — у каждой вкладки, как было до волны egui-tabs
            // 23.09 (новое умолчание прячет его у неактивных без наведения).
            close_on_hover_only: false,
            // Средняя кнопка закрывает — через `defer_close`, то есть тем же
            // `CloseRequested` и нашим подтверждением.
            middle_click_close: true,
            // Warning-точка фонового автоанализа не пульсирует: пульс держит
            // перерисовку ≈30 Гц всё время прогона (минуты на больших
            // образах) ради одной точки.
            pulse_status: false,
            animate_open: true,
            // Имя + бейдж-тег «PE»/«DMP» + крестик: при виджет-дефолте
            // 240 px длинное имя зажималось. 320 px — запас под ~28
            // символов имени в 13pt proportional.
            tab_max_width: 320.0,
            // Минимум чуть шире: даже пустое имя оставит место для тега.
            tab_min_width: 96.0,
            ..Default::default()
        };
        Self {
            ctl: TabControl::with_config("vect_sample_tabs", cfg),
            by_iid: HashMap::new(),
            tip_src: HashMap::new(),
        }
    }
}

impl SampleTabs {
    pub fn set_theme(&mut self, theme: TabTheme) {
        self.ctl.theme = theme;
    }

    /// `true`, если в полосе нет ни одной вкладки. Полосу пусто не рисуем —
    /// показываем hint «перетащите PE» — так же, как до A13.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ctl.is_empty()
    }

    /// Идёт ли фоновой автоанализ у этого образа — то, что виджет
    /// показывает точкой. Тестовый геттер: `sync` уже перевёл наши поля в
    /// виджет, и полагаться на них проще, чем считать глифы в кадре.
    #[cfg(test)]
    pub fn is_busy(&self, image_id: u64) -> bool {
        self.by_iid
            .get(&image_id)
            .and_then(|&tid| self.ctl.get(tid))
            .is_some_and(|it| it.busy.is_some())
    }

    /// Синхронизировать полосу с состоянием App за один кадр: добавить
    /// новые вкладки, обновить данные существующих, удалить закрытые,
    /// выставить активную. Порядок виджета остаётся тем, что дал
    /// drag-reorder (последующие `add`-ы уходят в конец) — App перед
    /// вызовом должен привести `view.images` к порядку виджета, если было
    /// событие `Reordered`, иначе новые вкладки будут появляться в конце
    /// независимо от `ViewState`.
    ///
    /// `busy` — замыкание, а не мапа, чтобы вызвать `App::aa_progress`
    /// без лишнего клона; в App его удобно предвычислить в `HashMap` и
    /// передать `|iid| map.get(&iid).copied()`.
    pub fn sync(
        &mut self,
        images: &[ImageTab],
        current: Option<u64>,
        project_tip: Option<&str>,
        unlocked: &HashSet<u64>,
        busy: impl Fn(u64) -> Option<(usize, usize)>,
    ) {
        // 1) Удалить исчезнувшие. Собираем сначала, потом трогаем — иначе
        //    Iterator::for_each на by_iid.keys() пересекётся с remove.
        let dead: Vec<u64> = self
            .by_iid
            .keys()
            .copied()
            .filter(|iid| !images.iter().any(|i| i.image_id == *iid))
            .collect();
        for iid in dead {
            if let Some(tid) = self.by_iid.remove(&iid) {
                self.ctl.remove(tid);
            }
            self.tip_src.remove(&iid);
        }
        // 2) Добавить / обновить.
        let tooltip_of = |img: &ImageTab| match project_tip {
            Some(proj) => format!("{proj}\n{}", img.path.display()),
            None => img.path.display().to_string(),
        };
        for img in images {
            let unlocked_v = unlocked.contains(&img.image_id);
            let busy_v = busy(img.image_id);
            let active_v = current == Some(img.image_id);
            if let Some(&tid) = self.by_iid.get(&img.image_id) {
                let tip_changed = self
                    .tip_src
                    .get(&img.image_id)
                    .is_none_or(|(proj, path)| proj.as_deref() != project_tip || *path != img.path);
                if let Some(it) = self.ctl.get_mut(tid) {
                    if it.name != img.name {
                        // Имя сменилось (rename файла в проекте) — иначе без
                        // аллокаций на кадр.
                        it.name.clone_from(&img.name);
                    }
                    it.kind = img.kind;
                    if tip_changed {
                        it.tooltip = tooltip_of(img);
                    }
                    it.unlocked = unlocked_v;
                    it.busy = busy_v;
                    it.active = active_v;
                }
                if tip_changed {
                    self.tip_src
                        .insert(img.image_id, (project_tip.map(str::to_owned), img.path.clone()));
                }
            } else {
                let tooltip = tooltip_of(img);
                self.tip_src
                    .insert(img.image_id, (project_tip.map(str::to_owned), img.path.clone()));
                let tid = self.ctl.add(SampleTabItem {
                    image_id: img.image_id,
                    name: img.name.clone(),
                    kind: img.kind,
                    tooltip,
                    unlocked: unlocked_v,
                    busy: busy_v,
                    active: active_v,
                    agents: 0,
                    agents_tip: String::new(),
                });
                self.by_iid.insert(img.image_id, tid);
            }
        }
        // 3) Активная. Виджет уже показывает её же, если она не менялась;
        //    но при внешней смене (клик по функции из другого модуля,
        //    открытие проекта) — здесь единственная точка синхронизации.
        if let Some(iid) = current
            && let Some(&tid) = self.by_iid.get(&iid)
        {
            self.ctl.set_active(tid);
        }
    }

    /// MCP-1: бейдж агентов вкладки `image_id` — число и подсказка
    /// (подсказка — файл вкладки и строки агентов).
    pub fn set_agents(&mut self, image_id: u64, count: usize, lines: &[String]) {
        let Some(&tid) = self.by_iid.get(&image_id) else { return };
        let Some(it) = self.ctl.get_mut(tid) else { return };
        if it.agents == count && (count == 0 || it.agents_tip.ends_with(lines.join("\n").as_str()))
        {
            return;
        }
        it.agents = count;
        it.agents_tip = if count == 0 {
            String::new()
        } else {
            format!("{}\n\n{}", it.tooltip, lines.join("\n"))
        };
    }

    /// Отрисовать полосу и вернуть события кадра в порядке возникновения.
    ///
    /// `TabControl::show`, а не `render`: `render` отдаёт одно «самое
    /// значимое» действие, и `Activated` в кадре с `CloseRequested` или
    /// `Reordered` терялся бы. Вкладку виджет сам не закрывает
    /// (`defer_close`), так что `Closed` здесь не бывает.
    pub fn render(&mut self, ui: &mut Ui) -> Vec<SampleTabEvent> {
        let resp = self.ctl.show(ui);
        self.events_of(resp.actions())
    }

    fn events_of(&self, actions: &[TabAction]) -> Vec<SampleTabEvent> {
        let iid = |tid: TabId| self.ctl.get(tid).map(|t| t.image_id);
        actions
            .iter()
            .filter_map(|a| match *a {
                TabAction::Activated(tid) => iid(tid).map(SampleTabEvent::Activate),
                TabAction::CloseRequested(tid) => iid(tid).map(SampleTabEvent::CloseRequested),
                // Виджет гарантирует: `order()` уже отражает новый порядок.
                // Собираем `image_id`-ы, чтобы App пересобрал `view.images`
                // одним `reorder_images`.
                TabAction::Reordered(_) => {
                    Some(SampleTabEvent::Reordered(self.ctl.order().filter_map(iid).collect()))
                }
                // AddRequested — только с `show_add_button` (выключен);
                // DoubleClicked нам не нужен.
                _ => None,
            })
            .collect()
    }

    /// Удалить вкладку из виджета — App зовёт после того, как своё
    /// подтверждение закрытия завершилось «Закрыть». В следующий кадр
    /// [`Self::sync`] всё равно бы её убрал (после `view.remove_image_tab`),
    /// но `close` даёт кадр без «мигания» удалённой вкладки в полосе.
    pub fn close(&mut self, image_id: u64) {
        if let Some(tid) = self.by_iid.remove(&image_id) {
            self.ctl.remove(tid);
        }
        self.tip_src.remove(&image_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_tabs::TabItem;

    fn item(kind: ImageKind, active: bool) -> SampleTabItem {
        SampleTabItem {
            image_id: 1,
            name: "L2.bin".into(),
            kind,
            tooltip: "/tmp/L2.bin".into(),
            unlocked: true,
            busy: None,
            agents: 0,
            agents_tip: String::new(),
            active,
        }
    }

    /// T5: заголовок — чистое имя, тип — мягкий тег-бейдж: тёмная
    /// полупрозрачная пилюля, текст — зелёный у активной, muted у прочих.
    #[test]
    fn the_kind_is_a_soft_badge_next_to_the_plain_name() {
        let it = item(ImageKind::Pe, true);
        assert_eq!(it.title(), "L2.bin");
        let b = it.badge().expect("kind badge");
        assert_eq!(b.text, "PE");
        assert_eq!(b.fill, Color32::from_black_alpha(80));
        assert_eq!(b.text_color, crate::theme::ok());
        let b = item(ImageKind::Minidump, false).badge().expect("kind badge");
        assert_eq!(b.text, "DMP");
        assert_eq!(b.text_color, crate::theme::muted());
        // Без автоанализа точки нет; идёт — тёплая Warning.
        assert_eq!(it.status(), TabStatus::None);
        let busy = SampleTabItem { busy: Some((1, 2)), ..item(ImageKind::Pe, false) };
        assert_eq!(busy.status(), TabStatus::Warning);
    }

    /// Все действия кадра доходят до App по порядку — не одно «главное».
    #[test]
    fn every_action_of_a_frame_becomes_an_event_in_order() {
        let mut tabs = SampleTabs::default();
        let images: Vec<ImageTab> = [7u64, 9]
            .into_iter()
            .map(|image_id| {
                let name = format!("s{image_id}.bin");
                ImageTab::from_path(image_id, std::path::Path::new(&name), ImageKind::Pe)
            })
            .collect();
        tabs.sync(&images, Some(7), None, &HashSet::new(), |_| None);
        let t7 = tabs.by_iid[&7];
        let t9 = tabs.by_iid[&9];
        let got = tabs.events_of(&[
            TabAction::CloseRequested(t9),
            TabAction::Activated(t7),
            TabAction::Reordered(t9),
        ]);
        assert_eq!(
            got,
            [
                SampleTabEvent::CloseRequested(9),
                SampleTabEvent::Activate(7),
                SampleTabEvent::Reordered(vec![7, 9]),
            ]
        );
    }

    /// Прежний UX полосы задан явно, не умолчаниями egui-tabs.
    #[test]
    fn strip_config_keeps_the_vectre_behaviour() {
        let c = &SampleTabs::default().ctl.config;
        assert!(c.defer_close && !c.confirm_close);
        assert!(!c.close_on_hover_only, "cross on every tab");
        assert!(c.middle_click_close, "middle click → CloseRequested → our confirm");
        assert!(!c.pulse_status, "no 30 Hz repaint for the autoanalysis dot");
    }
}
