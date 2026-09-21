//! Полоса вкладок образцов на [`egui_tabs::TabControl`].
//!
//! Раньше `App::image_tabs` рисовал каждую вкладку сам (`Frame` + `Label` +
//! свой крестик 24×24, свой «•» фонового автоанализа); после A13 полоса —
//! готовый виджет, а этот модуль держит две обязанности: (1) синхронизирует
//! `TabControl<SampleTabItem>` с `ViewState::images` каждый кадр (добавить
//! новый образ, обновить имя/подсказку/статус, удалить закрытый, выставить
//! активную) и (2) переводит [`TabAction`] виджета в события уровня App —
//! `Activate`/`CloseRequested`/`Reordered`. `defer_close = true` в
//! конфиге — крестик не удаляет вкладку сразу, а даёт `CloseRequested`;
//! своё подтверждение открывает App через [`ConfirmKind`][crate::confirm].

use std::collections::{HashMap, HashSet};

use egui::Ui;
use egui_tabs::{Badge, TabAction, TabControl, TabControlConfig, TabId, TabItem, TabStatus, TabTheme};
use vect_project::ImageKind;

use crate::view::ImageTab;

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
}

impl TabItem for SampleTabItem {
    fn title(&self) -> &str {
        &self.name
    }

    fn tooltip(&self) -> Option<&str> {
        Some(&self.tooltip)
    }

    fn status(&self) -> TabStatus {
        if self.busy.is_some() {
            // Warning-точка — тёплого цвета (`palette.warn`), сразу видно на
            // тёмной полосе. Dirty здесь нельзя: виджет тогда прячет крестик,
            // а закрывать грязную вкладку — можно, только со своим confirm.
            TabStatus::Warning
        } else {
            TabStatus::None
        }
    }

    fn badge(&self) -> Option<Badge> {
        // «pe» / «dmp» — тип образа. Цвет — приглушённый, чтобы тип не
        // конкурировал с именем файла.
        let text = match self.kind {
            ImageKind::Pe => "pe",
            ImageKind::Minidump => "dmp",
        };
        Some(Badge::label(text, [0x55, 0x55, 0x55]))
    }

    fn text_color(&self) -> Option<[u8; 3]> {
        // Не unlocked (`analysis_unlocked` в App) — образ ждёт «Открыть»
        // подтверждения, показываем его серым.
        if self.unlocked {
            None
        } else {
            Some([0x88, 0x88, 0x88])
        }
    }
}

/// События виджета, которые App разбирает после [`SampleTabs::render`].
/// Не более одного события за кадр — гарантия [`TabControl::render`].
#[derive(Debug, Clone)]
pub enum SampleTabEvent {
    /// Клик по имени/бейджу вкладки.
    Activate(u64),
    /// Крестик нажат (`defer_close` перевёл `Closed` в `CloseRequested`);
    /// App открывает `ConfirmKind::CloseTab`/`CloseTabDirty`.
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
            ..Default::default()
        };
        Self { ctl: TabControl::with_config("vect_sample_tabs", cfg), by_iid: HashMap::new() }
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
        let live: HashSet<u64> = images.iter().map(|i| i.image_id).collect();
        let dead: Vec<u64> =
            self.by_iid.keys().copied().filter(|iid| !live.contains(iid)).collect();
        for iid in dead {
            if let Some(tid) = self.by_iid.remove(&iid) {
                self.ctl.remove(tid);
            }
        }
        // 2) Добавить / обновить.
        for img in images {
            let tooltip = match project_tip {
                Some(proj) => format!("{proj}\n{}", img.path.display()),
                None => img.path.display().to_string(),
            };
            let unlocked_v = unlocked.contains(&img.image_id);
            let busy_v = busy(img.image_id);
            if let Some(&tid) = self.by_iid.get(&img.image_id) {
                if let Some(it) = self.ctl.get_mut(tid) {
                    it.name.clone_from(&img.name);
                    it.kind = img.kind;
                    it.tooltip = tooltip;
                    it.unlocked = unlocked_v;
                    it.busy = busy_v;
                }
            } else {
                let tid = self.ctl.add(SampleTabItem {
                    image_id: img.image_id,
                    name: img.name.clone(),
                    kind: img.kind,
                    tooltip,
                    unlocked: unlocked_v,
                    busy: busy_v,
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

    /// Отрисовать полосу и вернуть максимум одно событие за кадр.
    pub fn render(&mut self, ui: &mut Ui) -> Option<SampleTabEvent> {
        let action = self.ctl.render(ui)?;
        match action {
            TabAction::Activated(tid) => {
                self.ctl.get(tid).map(|t| SampleTabEvent::Activate(t.image_id))
            }
            TabAction::CloseRequested(tid) => {
                self.ctl.get(tid).map(|t| SampleTabEvent::CloseRequested(t.image_id))
            }
            TabAction::Reordered(_) => {
                // Виджет гарантирует: `order()` уже отражает новый порядок.
                // Собираем `image_id`-ы, чтобы App пересобрал `view.images`
                // одним `reorder_images`. Аллокация одна на событие.
                let order: Vec<u64> = self
                    .ctl
                    .order()
                    .filter_map(|tid| self.ctl.get(tid).map(|t| t.image_id))
                    .collect();
                Some(SampleTabEvent::Reordered(order))
            }
            // AddRequested виджет отдаёт только с `show_add_button = true` — у нас
            // выключено; DoubleClicked нам сейчас не нужен — вернёт None.
            _ => None,
        }
    }

    /// Удалить вкладку из виджета — App зовёт после того, как своё
    /// подтверждение закрытия завершилось «Закрыть». В следующий кадр
    /// [`Self::sync`] всё равно бы её убрал (после `view.remove_image_tab`),
    /// но `close` даёт кадр без «мигания» удалённой вкладки в полосе.
    pub fn close(&mut self, image_id: u64) {
        if let Some(tid) = self.by_iid.remove(&image_id) {
            self.ctl.remove(tid);
        }
    }
}
