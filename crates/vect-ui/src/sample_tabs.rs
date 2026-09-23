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
use egui_tabs::{TabAction, TabControl, TabControlConfig, TabId, TabItem, TabStatus, TabTheme};
use vect_project::ImageKind;

use crate::view::ImageTab;

/// Разделитель между именем файла и типовым тегом «PE»/«DMP» в
/// [`SampleTabItem::display_title`]. Тонкий средний dot (U+00B7),
/// а не обычная точка — не путается с `. .bin` / `. .exe`, глазом
/// читается как «имя · тип».
const KIND_SEP: &str = " · ";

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
    /// Пред-собранный display-title: `"{name} · PE"` / `"{name} · DMP"`.
    /// `TabItem::title` возвращает `&str`, значит формат нужно хранить
    /// как поле. Пересобирается в `sync` при смене `name` / `kind`.
    ///
    /// Ранее тип отображался через `Badge` (round-rect «pill» с
    /// hardcoded-белым текстом), но пилюля рядом с именем зажимала
    /// расширение файла и рисовалась «кружочком». Инлайн `· PE` даёт
    /// явный зазор и одинаковую метрику для всех вкладок; за отдельный
    /// цвет для «PE» просим `egui-tabs` через VECTRE-FEEDBACK
    /// (нужен `Badge.text_color` + `Badge.fill: Color32` c alpha,
    /// либо `title_spans: Vec<(String, Color32)>`).
    pub display_title: String,
}

/// Собрать `display_title` из имени и типа. Отдельная функция —
/// чтобы sync и тесты собирали одну и ту же строку.
#[must_use]
pub fn display_title_of(name: &str, kind: ImageKind) -> String {
    let tag = match kind {
        ImageKind::Pe => "PE",
        ImageKind::Minidump => "DMP",
    };
    format!("{name}{KIND_SEP}{tag}")
}

impl TabItem for SampleTabItem {
    fn title(&self) -> &str {
        &self.display_title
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

    // `badge()` больше не переопределяем — трейт-дефолт `None`.
    // Ранее тут был `Badge::label("pe", ...)` — round-rect «pill» с
    // hardcoded-белым текстом и без alpha; результат сжимал расширение
    // файла в `L2.bin` до `L2.bi` и рисовался «кружочком» на pe-hover.
    // Теперь тип встроен в `display_title`. Feedback owner'у egui-tabs
    // — за возможностью выделить «PE» цветом в самом виджете.

    fn text_color(&self) -> Option<[u8; 3]> {
        // Не unlocked (`analysis_unlocked` в App) — образ ждёт «Открыть»
        // подтверждения, показываем его серым.
        if self.unlocked { None } else { Some([0x88, 0x88, 0x88]) }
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
            // Title теперь несёт `имя · PE` / `имя · DMP` — при
            // виджет-дефолте 240 px длинное имя (например `L2.bin`)
            // + разделитель + тег зажимало расширение. 320 px даёт
            // запас под ~28 символов имени в 13pt proportional +
            // разделитель + тег + крестик.
            tab_max_width: 320.0,
            // Минимум чуть шире: даже пустое имя оставит место для
            // тега `· PE` без прыжков ширины при typing.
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
            if let Some(&tid) = self.by_iid.get(&img.image_id) {
                let tip_changed = self
                    .tip_src
                    .get(&img.image_id)
                    .is_none_or(|(proj, path)| proj.as_deref() != project_tip || *path != img.path);
                if let Some(it) = self.ctl.get_mut(tid) {
                    if it.name != img.name || it.kind != img.kind {
                        // `name` или `kind` сменились (rename файла в проекте) —
                        // заголовок заново; иначе без аллокаций на кадр.
                        it.name.clone_from(&img.name);
                        it.kind = img.kind;
                        it.display_title = display_title_of(&it.name, it.kind);
                    }
                    if tip_changed {
                        it.tooltip = tooltip_of(img);
                    }
                    it.unlocked = unlocked_v;
                    it.busy = busy_v;
                }
                if tip_changed {
                    self.tip_src
                        .insert(img.image_id, (project_tip.map(str::to_owned), img.path.clone()));
                }
            } else {
                let tooltip = tooltip_of(img);
                self.tip_src
                    .insert(img.image_id, (project_tip.map(str::to_owned), img.path.clone()));
                let display_title = display_title_of(&img.name, img.kind);
                let tid = self.ctl.add(SampleTabItem {
                    image_id: img.image_id,
                    name: img.name.clone(),
                    kind: img.kind,
                    tooltip,
                    unlocked: unlocked_v,
                    busy: busy_v,
                    display_title,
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
        self.tip_src.remove(&image_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_tabs::TabItem;

    #[test]
    fn display_title_uses_middot_and_uppercase_kind_tag() {
        assert_eq!(display_title_of("L2.bin", ImageKind::Pe), "L2.bin · PE");
        assert_eq!(display_title_of("crash.dmp", ImageKind::Minidump), "crash.dmp · DMP");
        // Пустое имя — не паникуем, тег виден.
        assert_eq!(display_title_of("", ImageKind::Pe), " · PE");
    }

    #[test]
    fn sample_tab_item_returns_display_title_not_raw_name_and_no_badge() {
        let it = SampleTabItem {
            image_id: 1,
            name: "L2.bin".into(),
            kind: ImageKind::Pe,
            tooltip: "/tmp/L2.bin".into(),
            unlocked: true,
            busy: None,
            display_title: display_title_of("L2.bin", ImageKind::Pe),
        };
        assert_eq!(it.title(), "L2.bin · PE", "title carries the kind tag inline");
        assert!(it.badge().is_none(), "no pill/circle badge — tag is inline in title");
    }
}
