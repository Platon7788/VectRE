//! Аннотации: overlay имён, переименование, комментарии листинга и комментарии проекта в ожидании.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::functions::row_index_in;
use super::{FunctionRow, LoadState, ViewState, slot_of, va_of};

impl ViewState {
    /// Worker rows carry the overlay at dispatch. A reload or edit between
    /// dispatch and delivery must win, including the removal of the last name.
    /// Only the incoming batch is visited; unchanged names are not refolded.
    pub(crate) fn reconcile_function_overlays(&self, image_id: u64, rows: &mut [FunctionRow]) {
        let has_overlay = self.overlay.range((image_id, 0)..=(image_id, u64::MAX)).next().is_some();
        for row in rows {
            let current = if has_overlay {
                self.overlay
                    .get(&(image_id, row.rva))
                    .map(|name| name.trim())
                    .filter(|name| !name.is_empty())
            } else {
                None
            };
            let carried = row.unnamed.as_ref().map(|_| row.name.as_str());
            if current != carried {
                row.set_overlay(current);
            }
        }
    }

    /// UI-V-2 (аудит 2026-09-23): заменить overlay имён снимком с диска и
    /// **применить** его к строкам Функций — раньше reload менял только
    /// карту, строки / листинг / перекрёстки показывали старые имена. Имя,
    /// чей overlay исчез, возвращается к имени по адресу (`sub_…`): имя
    /// экспорта / PDB строка уже не помнит — его вернёт следующая загрузка
    /// функций (у строки есть [`FunctionRow::unnamed`]). Снимки с прежними
    /// именами (любой функции образа: C
    /// вызывающих несёт имя вызываемой) устаревают по версии имён и
    /// перепечатываются при показе (RV-H H3, 17). Возвращает образы, у
    /// которых что-то поменялось.
    ///
    /// RV-H H3 (8): имена вкладок scratch на диске не живут — снимок с диска
    /// их не заменяет (прежде reload стирал их), а scratch-строки снимка
    /// (сироты старых сборок) не принимаются. MP-1: снимок — одного проекта
    /// (слот `slot`, ключи — уже id его вкладок): имена других проектов он
    /// не заменяет, чужие строки не принимает.
    pub fn replace_overlay(
        &mut self,
        slot: u32,
        overlay: BTreeMap<(u64, u64), String>,
    ) -> BTreeSet<u64> {
        self.replace_overlay_of(&|id| slot_of(id) == Some(slot), overlay)
    }

    /// [`Self::replace_overlay`] для образов, о которых `mine` говорит «да»
    /// (SCR-2: одна вкладка без проекта — снимок её хранилища образца).
    pub fn replace_overlay_of(
        &mut self,
        mine: &dyn Fn(u64) -> bool,
        mut overlay: BTreeMap<(u64, u64), String>,
    ) -> BTreeSet<u64> {
        // F27: пустое имя — снятое имя, не overlay: в карте его не держим.
        overlay.retain(|&(id, _), name| mine(id) && !name.trim().is_empty());
        overlay.extend(
            self.overlay.iter().filter(|((id, _), _)| !mine(*id)).map(|(k, v)| (*k, v.clone())),
        );
        let mut changed_keys: BTreeSet<(u64, u64)> = BTreeSet::new();
        for (k, name) in &overlay {
            if self.overlay.get(k) != Some(name) {
                changed_keys.insert(*k);
            }
        }
        for k in self.overlay.keys() {
            if !overlay.contains_key(k) {
                changed_keys.insert(*k);
            }
        }
        self.overlay = overlay;
        let mut images = BTreeSet::new();
        for &(image_id, rva) in &changed_keys {
            images.insert(image_id);
            if let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id)
                && let Some(row) = row_index_in(rows, rva).and_then(|i| rows.get_mut(i))
            {
                row.set_overlay(self.overlay.get(&(image_id, rva)).map(String::as_str));
            }
        }
        for &image_id in &images {
            self.touch_functions(image_id);
            self.touch_image_map(image_id);
        }
        if !images.is_empty() {
            self.touch_map();
        }
        images
    }

    /// UI-V-2: заменить комментарии снимком с диска (`(image_id, rva) →
    /// текст`). Образы, у которых база уже известна (вкладка открыта и
    /// проба прошла), получают их сразу по VA — раньше reload отправлял всё
    /// в очередь ожидания, и комментарии открытых вкладок пропадали до
    /// повторного открытия. Возвращает образы, у которых что-то поменялось.
    ///
    /// RV-H H3 (8): комментарии вкладок scratch — только в памяти сессии:
    /// снимок с диска их не заменяет, его scratch-строки не принимаются.
    /// MP-1: снимок — одного проекта (слот `slot`, как у
    /// [`Self::replace_overlay`]).
    pub fn replace_comments(
        &mut self,
        slot: u32,
        comments: BTreeMap<(u64, u64), String>,
    ) -> BTreeSet<u64> {
        self.replace_comments_of(&|id| slot_of(id) == Some(slot), comments)
    }

    /// [`Self::replace_comments`] для образов, о которых `mine` говорит «да»
    /// (SCR-2: одна вкладка без проекта).
    pub fn replace_comments_of(
        &mut self,
        mine: &dyn Fn(u64) -> bool,
        mut comments: BTreeMap<(u64, u64), String>,
    ) -> BTreeSet<u64> {
        comments.retain(|&(id, _), _| mine(id));
        let old_pending = std::mem::take(&mut self.pending_comments);
        let old_live = std::mem::take(&mut self.comments);
        comments.extend(
            old_pending.iter().filter(|((id, _), _)| !mine(*id)).map(|(k, v)| (*k, v.clone())),
        );
        self.comments =
            old_live.iter().filter(|(id, _)| !mine(**id)).map(|(k, v)| (*k, v.clone())).collect();
        self.pending_comments = comments;
        let ids: Vec<u64> = self
            .images
            .iter()
            .filter(|img| img.base != 0 && matches!(img.bits, 32 | 64))
            .map(|img| img.image_id)
            .collect();
        for id in ids {
            self.drain_pending_comments(id);
        }
        let mut changed = BTreeSet::new();
        for id in old_live.keys().chain(self.comments.keys()) {
            if old_live.get(id) != self.comments.get(id) {
                changed.insert(*id);
            }
        }
        // RV-H H3 (18): ожидающие сравниваются по разу на образ — прежде
        // каждый ключ собирал в `Vec` весь диапазон своего образа (O(C²):
        // 50k комментариев закрытой вкладки — минуты на каждый reload).
        let pending_ids: BTreeSet<u64> =
            old_pending.keys().chain(self.pending_comments.keys()).map(|&(id, _)| id).collect();
        for id in pending_ids {
            let range = (id, 0)..=(id, u64::MAX);
            if !old_pending.range(range.clone()).eq(self.pending_comments.range(range)) {
                changed.insert(id);
            }
        }
        if !changed.is_empty() {
            self.touch_comments();
        }
        changed
    }

    /// Перенести ожидающие комментарии образа (RVA) в живую карту (VA) по
    /// базе его вкладки.
    pub(super) fn drain_pending_comments(&mut self, image_id: u64) {
        let Some(base) = self.image_base(image_id) else {
            return;
        };
        let lo = (image_id, 0u64);
        let hi = (image_id, u64::MAX);
        let rvas: Vec<u64> =
            self.pending_comments.range(lo..=hi).map(|(&(_, rva), _)| rva).collect();
        for rva in rvas {
            let text = self.pending_comments.remove(&(image_id, rva)).unwrap_or_default();
            self.set_comment(image_id, va_of(rva, base), &text);
        }
    }

    /// RV-H H3 (17): версия имён функций образа — растёт при любой смене
    /// имени, видимой где угодно (переименование, reload overlay, новый
    /// или частичный список, «Сделать функцией», закрытие). Имена образа —
    /// ровно имена его строк Функций (карта `VA → имя` заданий
    /// воркера строится из них), поэтому это версия строк
    /// ([`Self::functions_version`]); отдельный метод — договор для всех,
    /// кто показывает имена: снимки (C, граф, hex, перекрёстки), кэш
    /// карты имён App, поиск, ответы перекрёстков ключуются ею.
    #[must_use]
    ///
    /// LST-1: плюс эпоха режима показа имён ([`Self::set_name_display`]) —
    /// оба слагаемых только растут, сумма меняется с каждым из них.
    pub fn names_version(&self, image_id: u64) -> u64 {
        self.functions_version(image_id).wrapping_add(self.name_epoch())
    }

    /// Комментарий листинга по VA: пустой (после `trim`) текст снимает его.
    /// `true`, если карта изменилась.
    ///
    /// D4-D1 (аудит 2026-09-23): **намеренно** не бампает
    /// `snapshots_version` / `functions_version`. Комментарий не
    /// влияет на «проанализированность» функции — навигатор
    /// (`nav_cache`) и другие потребители версии игнорируют
    /// комментарии; сам виджет листинга пересобирает `Doc` через
    /// `ListingDoc::patch_line_comment`, у него своя версия. Если
    /// когда-нибудь появится consumer `snapshots_version`, которому
    /// нужны комментарии, — придётся добавить `touch_map()` сюда.
    pub fn set_comment(&mut self, image_id: u64, addr: u64, text: &str) -> bool {
        let text = text.trim();
        // UI-V-12: карта образа — `Arc`, её делят задания чанков; правка —
        // копия только если задание ещё держит прежнюю.
        let map = Arc::make_mut(self.comments.entry(image_id).or_default());
        let changed = if text.is_empty() {
            map.remove(&addr).is_some()
        } else if map.get(&addr).map(String::as_str) == Some(text) {
            false
        } else {
            map.insert(addr, text.to_string());
            true
        };
        if map.is_empty() {
            self.comments.remove(&image_id);
        }
        if changed {
            self.touch_comments();
        }
        changed
    }

    /// RV-H H7: версия комментариев (см. поле).
    #[must_use]
    pub fn comments_version(&self) -> u64 {
        self.comments_version
    }

    pub(super) fn touch_comments(&mut self) {
        self.comments_version = self.comments_version.wrapping_add(1);
    }

    /// RV-H H7: комментарии образа по VA (панель C — без клона `Arc`).
    #[must_use]
    pub fn comments_map(&self, image_id: u64) -> Option<&BTreeMap<u64, String>> {
        self.comments.get(&image_id).map(|m| &**m)
    }

    pub fn comment(&self, image_id: u64, addr: u64) -> Option<&str> {
        self.comments.get(&image_id)?.get(&addr).map(String::as_str)
    }

    /// Комментарии образа `VA → текст` — то, что уходит воркеру с чанком.
    /// UI-V-12: `Arc` — задание получает ссылку, не копию карты на кадр.
    pub fn comments_of(&self, image_id: u64) -> Arc<BTreeMap<u64, String>> {
        self.comments.get(&image_id).cloned().unwrap_or_default()
    }

    /// B9a: положить комментарии проекта (`(image_id, rva) → text`) в
    /// очередь ожидания открытия образов. Существующие записи с теми же
    /// ключами перезаписываются — открытие того же проекта дважды не
    /// раздувает карту.
    pub fn queue_pending_comments(&mut self, comments: BTreeMap<(u64, u64), String>) {
        self.pending_comments.extend(comments);
    }

    /// Сколько комментариев ждут открытия своего образа. 0 в норме
    /// после того, как все образы проекта увидели `set_image_meta`.
    /// Полезно для диагностики (тесты, DiagHUD) и для чистки в UI, где
    /// «нежданные RVA» — сигнал битого `.vectre` или изменившегося digest.
    #[must_use]
    pub fn pending_comments_len(&self) -> usize {
        self.pending_comments.len()
    }

    /// Overlay: ключ `(image_id, rva)`. Имя — value.
    /// Пустое (после `trim`) имя — не overlay (F27): не кладётся.
    pub fn set_overlay_name(&mut self, image_id: u64, rva: u64, name: impl Into<String>) {
        let name = name.into();
        if !name.trim().is_empty() {
            self.overlay.insert((image_id, rva), name);
        }
    }

    /// Переименовать функцию: строка списка и overlay `(image_id, rva)`.
    /// Версия имён образа растёт — снимки **всех** его функций (C
    /// вызывающих, перекрёстки, соседи в листинге) устаревают и
    /// перепечатываются при показе, старый остаётся на экране до прихода
    /// нового (RV-H H3, 17; прежде забывался только снимок самой функции).
    /// `false`, если такой функции нет.
    pub fn rename_function(&mut self, image_id: u64, rva: u64, name: &str) -> bool {
        let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id) else {
            return false;
        };
        let Some(row) = row_index_in(rows, rva).and_then(|i| rows.get_mut(i)) else {
            return false;
        };
        row.set_overlay(Some(name));
        // F27: пустое имя снимает overlay (строка — к имени без него).
        if name.trim().is_empty() {
            self.overlay.remove(&(image_id, rva));
        } else {
            self.overlay.insert((image_id, rva), name.to_string());
        }
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        true
    }

    /// MG-4: имя функции по ключу `rva` — как [`Self::rename_function`], но
    /// и без строки (агент называет функцию, найденную базой слота, а строки
    /// ещё не пришли — [`Self::set_functions`] наложит overlay на них), и
    /// пустое (после `trim`) `name` снимает overlay. `true` — overlay
    /// изменился; тогда версия имён образа растёт.
    pub fn set_function_name(&mut self, image_id: u64, rva: u64, name: &str) -> bool {
        let name = name.trim();
        let changed = if name.is_empty() {
            self.overlay.remove(&(image_id, rva)).is_some()
        } else {
            self.overlay.insert((image_id, rva), name.to_owned()).as_deref() != Some(name)
        };
        let row = match self.functions.get_mut(&image_id) {
            Some(LoadState::Ready(rows)) => row_index_in(rows, rva).and_then(|i| rows.get_mut(i)),
            _ => None,
        };
        match row {
            Some(row) => row.set_overlay((!name.is_empty()).then_some(name)),
            // Строки нет (список ещё идёт, функция найдена базой слота): её
            // свёрнут без этого имени — `set_functions` наложит его сверху.
            None => {
                self.unrowed_names.insert((image_id, rva));
            }
        }
        if changed {
            self.touch_image_map(image_id);
            self.touch_functions(image_id);
        }
        changed
    }

    /// SCR-1: знания хранилища образца вкладки без проекта — имена в
    /// overlay (строки, если они уже есть), комментарии по RVA: сразу по VA,
    /// если база вкладки известна, иначе в очередь до неё. `true` — имена
    /// изменились.
    pub fn restore_sample_knowledge(
        &mut self,
        image_id: u64,
        names: &BTreeMap<u64, String>,
        comments: &BTreeMap<u64, String>,
    ) -> bool {
        let mut renamed = false;
        for (rva, name) in names {
            renamed |= self.set_function_name(image_id, *rva, name);
        }
        if !comments.is_empty() {
            self.pending_comments
                .extend(comments.iter().map(|(rva, text)| ((image_id, *rva), text.clone())));
            self.drain_pending_comments(image_id);
            self.touch_comments();
        }
        renamed
    }

    pub fn overlay_name(&self, image_id: u64, rva: u64) -> Option<&str> {
        self.overlay.get(&(image_id, rva)).map(String::as_str)
    }

    /// Overlay одного образа: `rva → name`. То, что уходит в worker.
    pub fn overlay_of_image(&self, image_id: u64) -> BTreeMap<u64, String> {
        let mut out = BTreeMap::new();
        for ((id, rva), name) in &self.overlay {
            if *id == image_id {
                out.insert(*rva, name.clone());
            }
        }
        out
    }
}
