//! Полоса вкладок образцов на [`egui_tabs::TabControl`].
//!
//! Модуль держит две обязанности: (1) синхронизирует
//! `TabControl<SampleTabItem>` с `ViewState::images` каждый кадр (добавить
//! новый образ, обновить имя/подсказку/статус, удалить закрытый, выставить
//! активную) и (2) переводит действия виджета в события уровня App —
//! [`SampleTabEvent`]. `defer_close = true` в конфиге — крестик, средняя
//! кнопка и Ctrl+W не удаляют вкладку сразу, а дают `CloseRequested`; своё
//! подтверждение открывает App через [`ConfirmKind`][crate::confirm].
//!
//! Вид — пресет крейта `TabControlConfig::compact()` (выбор владельца,
//! 2026-10-11) с нашими полями поведения поверх; цвета — мост палитры
//! (`crate::theme::tab_theme`). Клавиши крейта (`keyboard_shortcuts`):
//! Ctrl+Tab / Ctrl+Shift+Tab, Ctrl+PgUp / Ctrl+PgDn, Ctrl+1…8 / Ctrl+9
//! (последняя), Ctrl+W. Правый клик — меню вкладки ([`TabMenu`]).

use std::collections::{HashMap, HashSet};

use egui::{Color32, Ui};
use egui_tabs::{
    Badge, TabAction, TabControl, TabControlConfig, TabId, TabItem, TabStatus, TabTheme,
};
use vect_project::ImageKind;

use crate::i18n::{Key, Locale};
use crate::overlay::Tip as _;
use crate::view::ImageTab;

/// Тег типа образа в бейдже вкладки: «PE» / «DMP» / «SNAP» (папка дампа
/// регионов, RGN-1) / «RGN» (один файл сырого региона, RGN-3).
#[must_use]
pub fn kind_tag(kind: ImageKind) -> &'static str {
    match kind {
        ImageKind::Pe => "PE",
        ImageKind::Minidump => "DMP",
        ImageKind::Snapshot => "SNAP",
        ImageKind::Region => "RGN",
    }
}

/// Данные одного образа в полосе вкладок. `TabId` виджета — свой
/// автоинкремент; настоящий ключ — [`Self::image_id`].
#[derive(Clone, Debug)]
pub struct SampleTabItem {
    pub image_id: u64,
    pub name: String,
    /// Заголовок: имя файла и, когда открыто больше одного проекта, —
    /// проект вкладки (MP-1, [`TabPlace::tag`]).
    pub title: String,
    pub kind: ImageKind,
    pub tooltip: String,
    pub unlocked: bool,
    /// `Some((done, total))` — идёт фоновой автоанализ; тогда виджет
    /// показывает точку-статус после имени. Для активной вкладки прогресс
    /// показывает навигатор, а не полоса — поэтому здесь всегда `None`.
    pub busy: Option<(usize, usize)>,
    /// У вкладки есть несохранённое (`App::has_unsaved` — то же, от чего
    /// зелёная «Сохранить»).
    pub dirty: bool,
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
        &self.title
    }

    fn tooltip(&self) -> Option<&str> {
        if self.agents > 0 && !self.agents_tip.is_empty() {
            return Some(&self.agents_tip);
        }
        Some(&self.tooltip)
    }

    fn status(&self) -> TabStatus {
        if self.busy.is_some() {
            // Идёт фоновый автоанализ — тёплая точка (`palette.warn`) после
            // имени: он важнее несохранённого (сохранится и после него).
            TabStatus::Warning
        } else if self.dirty {
            // Несохранённое: точка в слоте крестика, на наведении она
            // становится крестиком (README крейта «Status dots»); закрытие
            // идёт тем же `CloseRequested` и нашим confirm с «Сохранить».
            TabStatus::Dirty
        } else {
            // Явно: без точки (зелёной «Active» у нас не было и нет).
            TabStatus::None
        }
    }

    /// Тип образа — мягкий тег (T5): подложка тега моста вкладок
    /// (`TabTheme::tag_fill`), текст — зелёный (`ok` палитры) на активной
    /// вкладке и `muted` на прочих. Цвет текста поднимается до AA на теге
    /// поверх заливки вкладки ([`tag_ink`]): акцент на затемнённом акценте
    /// активной вкладки не читался (UI-6).
    fn badge(&self) -> Option<Badge> {
        let fill = crate::theme::tab_theme().tag_fill;
        // MCP-1: агенты что-то предложили или сделали — счёт цветом акцента.
        if self.agents > 0 {
            let text = format!("{} \u{25C6}{}", kind_tag(self.kind), self.agents);
            return Some(Badge::styled(text, fill, tag_ink(crate::theme::accent())));
        }
        let text = if self.active { crate::theme::ok() } else { crate::theme::muted() };
        Some(Badge::styled(kind_tag(self.kind), fill, tag_ink(text)))
    }

    fn text_color(&self) -> Option<Color32> {
        // Не unlocked (`analysis_unlocked` в App) — образ ждёт «Открыть»
        // подтверждения, показываем его приглушённым (`muted` палитры).
        if self.unlocked { None } else { Some(crate::theme::muted()) }
    }
}

/// Текст тега: `preferred`, поднятый до AA на теге поверх заливки и
/// активной (акцент), и неактивной (приглушённый акцент) вкладки — тон
/// остаётся (`vect_theme::lift`).
fn tag_ink(preferred: Color32) -> Color32 {
    use egui_mods_core::color::{AA_TEXT, blend_opaque, mix_toward};
    let theme = crate::theme::tab_theme();
    let active = crate::theme::accent();
    let inactive = mix_toward(active, Color32::BLACK, theme.inactive_darken);
    let under = [blend_opaque(active, theme.tag_fill), blend_opaque(inactive, theme.tag_fill)];
    vect_theme::lift(preferred, &under, AA_TEXT)
}

/// MP-1: чья вкладка — для заголовка и подсказки. Вкладка без проекта —
/// `None` (подсказка — путь файла).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TabPlace<'a> {
    /// Короткое имя проекта в заголовке — когда открыто больше одного
    /// проекта (иначе `None`: однопроектный вид не меняется).
    pub tag: Option<&'a str>,
    /// Путь `.vectre` — первая строка подсказки.
    pub tip: &'a str,
}

/// Заголовок вкладки: имя и, если есть, проект.
fn title_of(name: &str, place: Option<TabPlace<'_>>) -> String {
    match place.and_then(|p| p.tag) {
        Some(tag) => format!("{name} · {tag}"),
        None => name.to_owned(),
    }
}

/// Из чего собраны заголовок и подсказка вкладки (UI-V-22, MP-1).
type TipSrc = (Option<String>, Option<String>, String, std::path::PathBuf);

fn tip_src_of(name: &str, place: Option<TabPlace<'_>>, path: &std::path::Path) -> TipSrc {
    (
        place.map(|p| p.tip.to_owned()),
        place.and_then(|p| p.tag).map(str::to_owned),
        name.to_owned(),
        path.to_path_buf(),
    )
}

fn same_src(src: &TipSrc, name: &str, place: Option<TabPlace<'_>>, path: &std::path::Path) -> bool {
    src.0.as_deref() == place.map(|p| p.tip)
        && src.1.as_deref() == place.and_then(|p| p.tag)
        && src.2 == name
        && src.3 == path
}

/// События полосы, которые App разбирает после [`SampleTabs::render`], в
/// порядке возникновения за кадр.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SampleTabEvent {
    /// Клик по имени/бейджу вкладки, Ctrl+Tab, Ctrl+цифра.
    Activate(u64),
    /// Крестик, средняя кнопка, Ctrl+W, «Закрыть» в меню (`defer_close`
    /// перевёл закрытие в `CloseRequested`); App открывает
    /// `ConfirmKind::CloseTab`/`CloseTabDirty`.
    CloseRequested(u64),
    /// Меню: «Закрыть остальные» / «Закрыть вкладки справа» — эти вкладки
    /// (не пусто), App подтверждает их одним `ConfirmKind::CloseTabs`.
    CloseMany(Vec<u64>),
    /// Меню: «Копировать путь» файла вкладки.
    CopyPath(u64),
    /// RGN-3: меню вкладки сырого региона без проекта: «База и
    /// разрядность…» — спросить снова.
    RegionAnswer(u64),
    /// Меню вкладки дампа: искать файлы его модулей и открыть заново.
    ModuleFiles(u64),
    /// Drag-reorder применён виджетом; порядок `image_id` уже новый.
    Reordered(Vec<u64>),
}

/// Пункт меню вкладки (правый клик).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabMenu {
    Close,
    CloseOthers,
    CloseToRight,
    CopyPath,
    RegionAnswer,
    ModuleFiles,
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
    /// UI-V-22: из чего собраны подсказка и заголовок вкладки (проект,
    /// его метка, имя, путь) — они пересобираются только при их смене, не на
    /// каждый кадр.
    tip_src: HashMap<u64, TipSrc>,
    /// Язык подписей AccessKit полосы (`close_label` …), уже в конфиге.
    labels: Option<Locale>,
}

/// Конфиг полосы: вид и геометрия — пресет `compact()` крейта (явно, а не
/// `Default`: смена умолчания крейта не меняет наш вид), поверх — только
/// поля поведения.
pub(crate) fn strip_config() -> TabControlConfig {
    TabControlConfig {
        // `defer_close = true`: крестик даёт `CloseRequested`, виджет
        // вкладку НЕ удаляет; App показывает свою `ConfirmKind` и после
        // «Закрыть» зовёт [`SampleTabs::close`]. Наш модал в i18n
        // (RU/EN); встроенной модалки у крейта больше нет (ADOPT-3).
        defer_close: true,
        // «Добавить» есть у навигатора («Открыть образ»), полосе не нужна.
        show_add_button: false,
        // Overflow-выпадашка (▾) появляется, когда вкладок больше, чем
        // помещается в ленту.
        overflow_dropdown: true,
        drag_reorder: true,
        closable: true,
        // Крестик — у каждой вкладки (умолчание крейта прячет его у
        // неактивных без наведения).
        close_on_hover_only: false,
        // Средняя кнопка закрывает — через `defer_close`, то есть тем же
        // `CloseRequested` и нашим подтверждением.
        middle_click_close: true,
        // Warning-точка фонового автоанализа не пульсирует: пульс держит
        // перерисовку ≈30 Гц всё время прогона (минуты на больших
        // образах) ради одной точки.
        pulse_status: false,
        animate_open: true,
        // Клавиши вкладок без фокуса полосы (листинг почти всегда в
        // фокусе); в поле ввода крейт их не берёт. Модификаторы крейт
        // сверяет точно: Ctrl+Alt+цифра (слоты закладок листинга и hex)
        // и Ctrl+Shift+цифра остаются в событиях.
        keyboard_shortcuts: true,
        // Имя + бейдж-тег «PE»/«DMP» + крестик: при 240 px длинное имя
        // зажималось. 320 px — запас под ~28 символов имени. Ширины — от
        // содержимого вкладки, а не от вида пресета.
        tab_max_width: 320.0,
        // Минимум чуть шире: даже пустое имя оставит место для тега.
        tab_min_width: 96.0,
        ..TabControlConfig::compact()
    }
}

impl Default for SampleTabs {
    fn default() -> Self {
        Self {
            ctl: TabControl::with_config("vect_sample_tabs", strip_config()),
            by_iid: HashMap::new(),
            tip_src: HashMap::new(),
            labels: None,
        }
    }
}

impl SampleTabs {
    pub fn set_theme(&mut self, theme: TabTheme) {
        self.ctl.theme = theme;
    }

    /// Подписи AccessKit полосы (крестик, «+», «▾») на языке интерфейса;
    /// конфиг трогается только при смене языка.
    pub fn set_locale(&mut self, locale: Locale) {
        if self.labels == Some(locale) {
            return;
        }
        self.labels = Some(locale);
        let c = &mut self.ctl.config;
        c.close_label = locale.t(Key::CloseTabTitle).to_owned();
        c.add_label = locale.t(Key::TabsAdd).to_owned();
        c.overflow_label = locale.t(Key::TabsOverflow).to_owned();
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
        self.item(image_id).is_some_and(|it| it.busy.is_some())
    }

    /// Вкладка образа в виджете (тесты).
    #[cfg(test)]
    pub(crate) fn item(&self, image_id: u64) -> Option<&SampleTabItem> {
        self.by_iid.get(&image_id).and_then(|&tid| self.ctl.get(tid))
    }

    /// Синхронизировать полосу с состоянием App за один кадр: добавить
    /// новые вкладки, обновить данные существующих, удалить закрытые,
    /// выставить активную. Порядок виджета остаётся тем, что дал
    /// drag-reorder (последующие `add`-ы уходят в конец) — App перед
    /// вызовом должен привести `view.images` к порядку виджета, если было
    /// событие `Reordered`, иначе новые вкладки будут появляться в конце
    /// независимо от `ViewState`.
    ///
    /// `busy` и `dirty` — замыкания, а не мапы, чтобы спросить App без
    /// лишнего клона.
    pub fn sync<'p>(
        &mut self,
        images: &[ImageTab],
        current: Option<u64>,
        place: impl Fn(u64) -> Option<TabPlace<'p>>,
        unlocked: &HashSet<u64>,
        busy: impl Fn(u64) -> Option<(usize, usize)>,
        dirty: impl Fn(u64) -> bool,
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
        let tooltip_of = |img: &ImageTab, place: Option<TabPlace<'_>>| match place {
            Some(p) => format!(
                "{}
{}",
                p.tip,
                img.path.display()
            ),
            None => img.path.display().to_string(),
        };
        for img in images {
            let unlocked_v = unlocked.contains(&img.image_id);
            let busy_v = busy(img.image_id);
            let dirty_v = dirty(img.image_id);
            let active_v = current == Some(img.image_id);
            let place_v = place(img.image_id);
            if let Some(&tid) = self.by_iid.get(&img.image_id) {
                let tip_changed = self
                    .tip_src
                    .get(&img.image_id)
                    .is_none_or(|src| !same_src(src, &img.name, place_v, &img.path));
                if let Some(it) = self.ctl.get_mut(tid) {
                    if tip_changed {
                        // Имя сменилось (rename файла в проекте) или проект
                        // вкладки — иначе без аллокаций на кадр.
                        it.name.clone_from(&img.name);
                        it.title = title_of(&img.name, place_v);
                        it.tooltip = tooltip_of(img, place_v);
                    }
                    it.kind = img.kind;
                    it.unlocked = unlocked_v;
                    it.busy = busy_v;
                    it.dirty = dirty_v;
                    it.active = active_v;
                }
                if tip_changed {
                    self.tip_src.insert(img.image_id, tip_src_of(&img.name, place_v, &img.path));
                }
            } else {
                let tooltip = tooltip_of(img, place_v);
                self.tip_src.insert(img.image_id, tip_src_of(&img.name, place_v, &img.path));
                let tid = self.ctl.add(SampleTabItem {
                    image_id: img.image_id,
                    name: img.name.clone(),
                    title: title_of(&img.name, place_v),
                    kind: img.kind,
                    tooltip,
                    unlocked: unlocked_v,
                    busy: busy_v,
                    dirty: dirty_v,
                    active: active_v,
                    agents: 0,
                    agents_tip: String::new(),
                });
                self.by_iid.insert(img.image_id, tid);
            }
        }
        // 3) Активная. Виджет уже показывает её же, если она не менялась;
        //    при внешней смене (клик по функции из другого модуля, агент,
        //    открытие проекта) — здесь единственная точка синхронизации, и
        //    вкладка прокручивается в видимую часть ленты.
        if let Some(iid) = current
            && let Some(&tid) = self.by_iid.get(&iid)
            && self.ctl.active() != Some(tid)
        {
            self.ctl.set_active(tid);
            self.ctl.scroll_to(tid);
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

    /// Отрисовать полосу и её меню, вернуть события кадра по порядку.
    ///
    /// `show_with_context_menu_and_owner` (поверх `show_with_shortcut_owner`),
    /// а не `render`: `render` отдаёт одно «самое значимое» действие, и
    /// `Activated` в кадре с `CloseRequested` или `Reordered` терялся бы.
    /// Вкладку виджет сам не закрывает (`defer_close`), так что `Closed`
    /// здесь не бывает. Меню — крейта: его замыкание получает снимок
    /// `TabMenuInfo` (ADOPT-2), и «Закрыть остальные» / «справа» погашены,
    /// когда закрывать нечего; списки вкладок для события собираются уже
    /// после кадра, когда лента свободна.
    pub fn render(&mut self, ui: &mut Ui, locale: Locale) -> Vec<SampleTabEvent> {
        // RGN-3: «База и разрядность…» — у вкладок сырого региона без
        // проекта (у вкладки проекта ответ — в записи проекта).
        let regions: HashSet<TabId> = self
            .ctl
            .order()
            .filter(|&tid| {
                self.ctl.get(tid).is_some_and(|t| {
                    t.kind == ImageKind::Region && crate::view::is_scratch(t.image_id)
                })
            })
            .collect();
        let dumps: HashSet<TabId> = self
            .ctl
            .order()
            .filter(|&tid| self.ctl.get(tid).is_some_and(|t| t.kind == ImageKind::Minidump))
            .collect();
        let (resp, picked) = self.ctl.show_with_context_menu_and_owner(ui, true, |ui, info| {
            let item = menu_items(
                ui,
                locale,
                info.others_closable > 0,
                info.to_right_closable > 0,
                regions.contains(&info.id),
                dumps.contains(&info.id),
            );
            item.map(|m| (info.id, m))
        });
        let mut events = self.events_of(resp.actions());
        let Some((tid, item)) = picked.flatten() else {
            return events;
        };
        let iid = self.iid(tid);
        let event = match (item, iid) {
            (TabMenu::Close, Some(iid)) => Some(SampleTabEvent::CloseRequested(iid)),
            (TabMenu::CloseOthers, _) => Some(SampleTabEvent::CloseMany(self.others(tid))),
            (TabMenu::CloseToRight, _) => Some(SampleTabEvent::CloseMany(self.to_the_right(tid))),
            (TabMenu::CopyPath, Some(iid)) => Some(SampleTabEvent::CopyPath(iid)),
            (TabMenu::RegionAnswer, Some(iid)) => Some(SampleTabEvent::RegionAnswer(iid)),
            (TabMenu::ModuleFiles, Some(iid)) => Some(SampleTabEvent::ModuleFiles(iid)),
            _ => None,
        };
        events.extend(event);
        events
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
                // AddRequested — только с `show_add_button` (выключен) и
                // Ctrl+T; DoubleClicked нам не нужен.
                _ => None,
            })
            .collect()
    }

    /// Образы всех вкладок, кроме `tid`, в порядке ленты — запрос крейта
    /// `others_closable`, без удаления: закрывает App после своего confirm
    /// и «Сохранить» у несохранённых.
    fn others(&self, tid: TabId) -> Vec<u64> {
        self.ctl.others_closable(tid).into_iter().filter_map(|t| self.iid(t)).collect()
    }

    /// Образы вкладок правее `tid` в порядке ленты (`to_right_closable`
    /// крейта, без удаления).
    fn to_the_right(&self, tid: TabId) -> Vec<u64> {
        self.ctl.to_right_closable(tid).into_iter().filter_map(|t| self.iid(t)).collect()
    }

    fn iid(&self, tid: TabId) -> Option<u64> {
        self.ctl.get(tid).map(|t| t.image_id)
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

/// Пункты меню вкладки; `Some` — пункт нажат.
fn menu_items(
    ui: &mut Ui,
    locale: Locale,
    others: bool,
    right: bool,
    region: bool,
    dump: bool,
) -> Option<TabMenu> {
    let mut picked = None;
    if ui.button(locale.t(Key::CloseTabConfirm)).clicked() {
        picked = Some(TabMenu::Close);
    }
    if ui.add_enabled(others, egui::Button::new(locale.t(Key::TabMenuCloseOthers))).clicked() {
        picked = Some(TabMenu::CloseOthers);
    }
    if ui.add_enabled(right, egui::Button::new(locale.t(Key::TabMenuCloseRight))).clicked() {
        picked = Some(TabMenu::CloseToRight);
    }
    ui.separator();
    if ui.button(locale.t(Key::TabMenuCopyPath)).clicked() {
        picked = Some(TabMenu::CopyPath);
    }
    if region && ui.button(locale.t(Key::TabMenuRegionAnswer)).clicked() {
        picked = Some(TabMenu::RegionAnswer);
    }
    if dump
        && ui
            .button(locale.t(Key::TabMenuModuleFiles))
            .tip(locale.t(Key::TabMenuModuleFilesTip))
            .clicked()
    {
        picked = Some(TabMenu::ModuleFiles);
    }
    picked
}

#[cfg(test)]
mod tests;
