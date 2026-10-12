//! Вкладки и проект: список образов, текущая вкладка, мета образа, слоты воркера, версии карты.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[cfg(doc)]
use super::FunctionRow;
use super::{ImageTab, LoadState, ViewState, is_scratch, rva_of};

impl ViewState {
    /// Версия карты снимков и списков функций (см. поле).
    pub fn snapshots_version(&self) -> u64 {
        self.snapshots_version
    }

    pub(super) fn touch_map(&mut self) {
        self.snapshots_version = self.snapshots_version.wrapping_add(1);
    }

    /// Карта снимков / строк образа изменилась: глобальная версия и версия
    /// образа (UI-V-7 — навигатор текущей вкладки не пересчитывается от
    /// автоанализа фоновой).
    pub(super) fn touch_image_map(&mut self, image_id: u64) {
        self.touch_map();
        let v = self.image_map_version.entry(image_id).or_insert(0);
        *v = v.wrapping_add(1);
    }

    /// Версия карты снимков и строк одного образа (см. [`Self::touch_image_map`]).
    #[must_use]
    pub fn image_map_version(&self, image_id: u64) -> u64 {
        self.image_map_version.get(&image_id).copied().unwrap_or(0)
    }

    /// Без проекта — один файл, колонка библиотеки свёрнута.
    pub fn library_collapsed(&self) -> bool {
        self.project_path.is_none()
    }

    pub fn project_path(&self) -> Option<&Path> {
        self.project_path.as_deref()
    }

    pub fn images(&self) -> &[ImageTab] {
        &self.images
    }

    pub fn current_tab(&self) -> Option<u64> {
        self.current_tab
    }

    pub fn current_image(&self) -> Option<&ImageTab> {
        let id = self.current_tab?;
        self.images.iter().find(|img| img.image_id == id)
    }

    /// Открыть проект: его образы — вкладки; scratch-вкладки сессии остаются
    /// в конце списка со всем своим анализом. Текущая — первый образ
    /// проекта, а без них — первая (оставшаяся) scratch-вкладка.
    pub fn set_project(&mut self, path: PathBuf, images: Vec<ImageTab>) {
        self.project_path = Some(path);
        self.replace_project_tabs(images);
        // B9a: pending от прежнего проекта устарел (их image_id — из старого
        // digests, к новым не привяжется).
        self.pending_comments.clear();
    }

    /// Добавить образ без проекта. `project_path` не трогает: scratch живёт
    /// и рядом с открытым проектом. Вкладка с таким id уже есть (тот же файл
    /// брошен второй раз) — только выбирается, ничего не открывается заново.
    pub fn add_scratch(&mut self, image: ImageTab) {
        let id = image.image_id;
        if !self.images.iter().any(|img| img.image_id == id) {
            self.images.push(image);
        }
        if self.current_tab != Some(id) {
            self.clear_sync();
        }
        self.current_tab = Some(id);
        self.status = None;
    }

    /// DUP-1: вкладка образца с этим SHA-256 — одна на приложение
    /// (вкладка проекта или без проекта). Нулевой хеш (запись проекта без
    /// хеша, тестовые вкладки) неизвестен и ни с чем не совпадает.
    #[must_use]
    pub fn tab_of_sample(&self, sha256: &[u8; 32]) -> Option<u64> {
        if *sha256 == [0u8; 32] {
            return None;
        }
        self.images.iter().find(|img| img.sha256 == *sha256).map(|img| img.image_id)
    }

    /// Close project: drop its path and tabs; scratch tabs stay.
    pub fn close_project(&mut self) {
        self.project_path = None;
        self.replace_project_tabs(Vec::new());
    }

    /// UI-V-1 (аудит 2026-09-23): id образов проекта — маленькие целые
    /// redb (с 1), у двух проектов они совпадают. Смена проекта обязана
    /// забыть **всё** по каждому не-scratch id — иначе образ 1 нового
    /// проекта показывал бы функции / снимки / строки образа 1 старого.
    /// Забываются и проектные аннотации (overlay, комментарии, pending):
    /// новый проект приносит свои.
    fn replace_project_tabs(&mut self, images: Vec<ImageTab>) {
        let mut stale: BTreeSet<u64> = self.known_image_ids();
        stale.retain(|id| !is_scratch(*id));
        for id in stale {
            self.forget_image(id);
            self.drop_image_annotations(id);
        }
        self.pending_comments.retain(|&(id, _), _| is_scratch(id));
        let scratch: Vec<ImageTab> =
            self.images.drain(..).filter(|img| is_scratch(img.image_id)).collect();
        self.images = images;
        self.images.extend(scratch);
        self.current_tab = self.images.first().map(|img| img.image_id);
        self.clear_sync();
        self.status = None;
    }

    /// Все id, о которых вид что-то помнит (вкладки и любые карты по образу).
    fn known_image_ids(&self) -> BTreeSet<u64> {
        let mut ids: BTreeSet<u64> = self.images.iter().map(|img| img.image_id).collect();
        ids.extend(self.functions.keys().copied());
        ids.extend(self.current_rva.keys().copied());
        ids.extend(self.snapshots.keys().map(|&(id, _)| id));
        ids.extend(self.nav_status.keys().map(|&(id, _)| id));
        ids.extend(self.full_upgrade_pending.iter().map(|&(id, _)| id));
        ids.extend(self.functions_partial.iter().copied());
        ids.extend(self.slot_open.iter().copied());
        ids.extend(self.imports.keys().copied());
        ids.extend(self.exports.keys().copied());
        ids.extend(self.types.keys().copied());
        ids.extend(self.strings.keys().copied());
        ids.extend(self.string_xrefs.keys().copied());
        ids.extend(self.overlay.keys().map(|&(id, _)| id));
        ids.extend(self.comments.keys().copied());
        ids
    }

    /// UI-V-1: забыть всё, что вид держит о **сессии** образа — строки,
    /// выбор, историю навигации, снимки, nav-статус, LRU, флаги загрузки,
    /// каталог, строки. Проектные аннотации (overlay имён, комментарии)
    /// здесь не трогаются — см. [`Self::drop_image_annotations`]. Версии
    /// (`functions_version`, `catalog_version`, `snapshots_version`)
    /// только растут: кэши, ключённые `(image_id, version)`, не совпадут с
    /// тем, что было до забывания, даже если id вернётся.
    ///
    /// Единая точка для закрытия вкладки, удаления образа из проекта и
    /// смены / закрытия проекта. Новое поле «на образ» обязано чиститься
    /// здесь.
    pub fn forget_image(&mut self, image_id: u64) {
        self.functions.remove(&image_id);
        self.data_names.remove(&image_id);
        self.diagnostics.remove(&image_id);
        self.current_rva.remove(&image_id);
        let lo = (image_id, 0u64);
        let hi = (image_id, u64::MAX);
        let keys: Vec<(u64, u64)> = self.snapshots.range(lo..=hi).map(|(k, _)| *k).collect();
        for k in keys {
            self.snapshots.remove(&k);
        }
        let keys: Vec<(u64, u64)> = self.nav_status.range(lo..=hi).map(|(k, _)| *k).collect();
        for k in keys {
            self.nav_status.remove(&k);
        }
        self.snapshots_light_lru.forget_image(image_id);
        self.snapshots_full_lru.forget_image(image_id);
        self.full_upgrade_pending.retain(|(id, _)| *id != image_id);
        // Строки образа уйдут — новые свернут overlay целиком.
        self.unrowed_names.retain(|(id, _)| *id != image_id);
        // История ◀ ▶ не должна вести на образ, которого нет (или на
        // чужой образ с тем же id после смены проекта).
        let before = self.nav_stack.len();
        let cur = self.nav_stack.get(self.nav_index).copied();
        self.nav_stack.retain(|(id, _)| *id != image_id);
        if self.nav_stack.len() != before {
            self.nav_index = cur
                .and_then(|c| self.nav_stack.iter().position(|e| *e == c))
                .unwrap_or_else(|| self.nav_stack.len().saturating_sub(1));
        }
        self.functions_partial.remove(&image_id);
        self.slot_open.remove(&image_id);
        self.agent_highlights.remove(&image_id);
        self.imports.remove(&image_id);
        self.exports.remove(&image_id);
        self.types.remove(&image_id);
        self.strings.remove(&image_id);
        self.string_xrefs.remove(&image_id);
        self.touch_strings(image_id);
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
        self.touch_catalog(image_id);
    }

    /// Проектные аннотации образа: overlay имён, комментарии (VA и
    /// ожидающие по RVA). Scratch-образ и образ, удалённый из проекта,
    /// забывают их вместе с вкладкой; закрытая вкладка образа проекта — нет
    /// (см. [`Self::remove_image_tab`]).
    pub fn drop_image_annotations(&mut self, image_id: u64) {
        self.overlay.retain(|&(id, _), _| id != image_id);
        self.comments.remove(&image_id);
        self.pending_comments.retain(|&(id, _), _| id != image_id);
        self.touch_comments();
    }

    /// Переставить `images` в порядок, заданный `image_id`-ами: то, что
    /// применил drag-reorder в полосе вкладок (`egui_tabs::TabControl`
    /// сообщает новый порядок через [`crate::sample_tabs::SampleTabEvent::Reordered`]).
    /// Образы, которых нет в `order` (не должно случаться при живом sync),
    /// уходят в хвост в исходном относительном порядке; лишние `id` в
    /// `order` — молча пропускаются.
    pub fn reorder_images(&mut self, order: &[u64]) {
        if order.is_empty() {
            return;
        }
        self.images.sort_by_key(|img| {
            order.iter().position(|&iid| iid == img.image_id).unwrap_or(usize::MAX)
        });
    }

    /// Drop one image tab; select a neighbour if needed.
    ///
    /// Scratch-образ уносит и свои аннотации (они жили только в сессии).
    /// Образ проекта свои сохраняет: overlay остаётся, комментарии по VA
    /// возвращаются в очередь ожидания по RVA — повторное открытие той же
    /// вкладки из хаба покажет их снова (раньше они терялись до reload).
    pub fn remove_image_tab(&mut self, image_id: u64) {
        let base = self.image_base(image_id);
        self.images.retain(|img| img.image_id != image_id);
        self.forget_image(image_id);
        if is_scratch(image_id) {
            self.drop_image_annotations(image_id);
        } else if let Some(map) = self.comments.remove(&image_id) {
            self.touch_comments();
            let base = base.unwrap_or(0);
            for (va, text) in map.iter() {
                self.pending_comments.insert((image_id, rva_of(*va, base)), text.clone());
            }
        }
        if self.current_tab == Some(image_id) {
            self.current_tab = self.images.first().map(|img| img.image_id);
        }
    }

    /// Retarget the open project path after a rename on disk.
    pub fn set_project_path_only(&mut self, path: PathBuf) {
        self.project_path = Some(path);
    }

    /// Append an image tab (project add). Selects the new tab.
    pub fn push_image(&mut self, image: ImageTab) {
        self.push_image_ex(image, true);
    }

    /// Append an image tab. When `select` is false the current tab is left alone
    /// (project hub mass-add must not jump into analysis).
    pub fn push_image_ex(&mut self, image: ImageTab, select: bool) {
        let id = image.image_id;
        if let Some(existing) = self.images.iter_mut().find(|img| img.image_id == id) {
            *existing = image;
        } else {
            self.images.push(image);
        }
        if select {
            self.current_tab = Some(id);
        }
        self.status = None;
    }

    pub fn select_tab(&mut self, image_id: u64) -> bool {
        if !self.images.iter().any(|img| img.image_id == image_id) {
            return false;
        }
        if self.current_tab != Some(image_id) {
            self.clear_sync();
        }
        self.current_tab = Some(image_id);
        self.status = None;
        true
    }

    /// Разрядность и база образа — от пробы или списка функций. Строки
    /// Функций следуют за вкладкой (см. [`FunctionRow::bits`]): ширина VA
    /// в таблице та же, что у листинга и Сегментов.
    ///
    /// B9a: этот же вызов разгружает [`Self::pending_comments`] для
    /// `image_id` — RVA → VA через свежую `base`. Так `Msg::Opened` (D3)
    /// достаточно, чтобы сохранённые комментарии открылись под курсором.
    ///
    /// D4-D2 (2026-09-23): entry не входит — пробы образцов её не знают
    /// (даёт только `Msg::Opened`/`Msg::Functions`). Отдельный
    /// [`Self::set_image_entry`] пишет её, когда она приходит.
    pub fn set_image_meta(&mut self, image_id: u64, bits: u32, base: u64) {
        if let Some(img) = self.images.iter_mut().find(|img| img.image_id == image_id) {
            img.bits = bits;
            img.base = base;
        }
        if matches!(bits, 32 | 64)
            && let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id)
        {
            for row in rows {
                row.bits = bits;
            }
        }
        self.drain_pending_comments(image_id);
    }

    /// Записать VA точки входа образа. `Msg::Opened` даёт entry сразу
    /// после парсинга PE; `Msg::Functions` перезаписывает тем же значением
    /// (discovery не меняет entry). Для образов без `AddressOfEntryPoint`
    /// (у минидампов встречается) вызов с `None` — легитимный.
    ///
    /// D4-D2 (2026-09-23): раньше `App.image_entry: HashMap<u64,
    /// Option<u64>>` был параллельной картой. Теперь entry живёт на
    /// `ImageTab`; `remove_image_tab` уносит запись без отдельной чистки.
    pub fn set_image_entry(&mut self, image_id: u64, entry: Option<u64>) {
        if let Some(img) = self.images.iter_mut().find(|img| img.image_id == image_id) {
            img.entry = entry;
        }
    }

    /// VA точки входа образа, если известна. `None` — образа нет во
    /// вкладках, либо entry ещё не пришла / отсутствует в PE.
    #[must_use]
    pub fn entry_of(&self, image_id: u64) -> Option<u64> {
        self.images.iter().find(|img| img.image_id == image_id).and_then(|img| img.entry)
    }

    /// Imagebase вкладки, если она есть в списке образов. Используется
    /// B9a для перевода VA курсора листинга в RVA перед `Job::SetComment`.
    pub fn image_base(&self, image_id: u64) -> Option<u64> {
        self.images.iter().find(|img| img.image_id == image_id).map(|img| img.base)
    }

    /// Разрядность вкладки, когда она известна (32 / 64).
    pub(super) fn tab_bits(&self, image_id: u64) -> Option<u32> {
        self.images
            .iter()
            .find(|img| img.image_id == image_id)
            .map(|img| img.bits)
            .filter(|b| matches!(b, 32 | 64))
    }

    /// D3: слот воркера открыт (`Msg::Opened`), но discovery ещё может идти.
    /// UI просит чанки листинга по этому флагу — построятся линейной
    /// развёрткой; после `Msg::Functions` документ очищается и просит их
    /// повторно с заголовками.
    pub fn is_slot_open(&self, image_id: u64) -> bool {
        self.slot_open.contains(&image_id)
    }

    pub fn mark_slot_open(&mut self, image_id: u64) {
        self.slot_open.insert(image_id);
    }

    pub fn mark_slot_closed(&mut self, image_id: u64) {
        self.slot_open.remove(&image_id);
    }
}
