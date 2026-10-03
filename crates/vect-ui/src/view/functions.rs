//! Список функций образа: загрузка, пачки discovery, дельты, строка по адресу, счёт анализа.

use super::{FunctionRow, LoadState, NavStatusKind, ViewState, rva_of, va_of};

impl ViewState {
    /// Версия строк функций образа (см. поле). `0`, пока строк не было.
    pub fn functions_version(&self, image_id: u64) -> u64 {
        self.functions_version.get(&image_id).copied().unwrap_or(0)
    }

    pub(super) fn touch_functions(&mut self, image_id: u64) {
        let v = self.functions_version.entry(image_id).or_insert(0);
        *v = v.wrapping_add(1);
    }

    pub fn set_functions_loading(&mut self, image_id: u64) {
        self.functions.insert(image_id, LoadState::Loading);
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
    }

    /// B9b «Make function here» (P в IDA): добавить пользовательскую
    /// строку в таблицу Функций образа оптимистично, до подтверждения от
    /// воркера. Идемпотентно: если строка с таким `rva` уже есть,
    /// возвращает `false` (UI показывает подсказку «уже функция»).
    ///
    /// Seed в живой слот пишет App заданием `Job::ApplySeeds` (MG-1); список
    /// функций после записи приходит разницей
    /// ([`Self::apply_functions_delta`]) — строка видна сразу, до неё.
    #[must_use]
    pub fn add_user_function_row(&mut self, image_id: u64, addr: u64) -> bool {
        let base = match self.image_base(image_id) {
            Some(b) => b,
            None => return false,
        };
        let bits = self.tab_bits(image_id).unwrap_or(64);
        let rva = rva_of(addr, base);
        let rows = self.functions.entry(image_id).or_insert_with(|| LoadState::Ready(Vec::new()));
        let LoadState::Ready(rows) = rows else {
            // Loading / Failed — таблицы нет, вставлять некуда.
            return false;
        };
        let pos = rows.partition_point(|r| r.addr < addr);
        if rows.get(pos).is_some_and(|r| r.addr == addr) {
            return false;
        }
        // Дефолтное «sub_ADDR» — как в IDA до присвоения имени; своё имя
        // адреса (экспорт, PDB, rdex) приносит `Msg::FunctionsDelta` после
        // применения seed'а к живому слоту (MG-1). Overlay с этим адресом
        // (user rename до make-function; редкий кейс) побеждает.
        let overlay = self.overlay.get(&(image_id, rva)).map(String::as_str);
        let mut row = FunctionRow::folded(addr, base, overlay, None);
        row.bits = bits;
        // Держим таблицу отсортированной по адресу — таблица Функций
        // ожидает это (иначе бинпоиск / сортировка виджета съедет).
        rows.insert(pos, row);
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
        true
    }

    /// Откат `add_user_function_row` — снимает строку с этим addr, если
    /// её там и правда добавили. Используется на `Msg::UserFunctionAdded
    /// { Err }`, когда persist в `.vectre` не удался.
    pub fn remove_user_function_row(&mut self, image_id: u64, addr: u64) -> bool {
        let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id) else {
            return false;
        };
        let pos = rows.partition_point(|r| r.addr < addr);
        if rows.get(pos).is_none_or(|r| r.addr != addr) {
            return false;
        }
        rows.remove(pos);
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
        true
    }

    /// MG-1: разница списка функций живого слота после записи seed'ов
    /// (`Msg::FunctionsDelta`). Новая функция — строка с именем без overlay
    /// `plain` (под overlay проекта, если он есть); строка, что уже есть
    /// (оптимистичная «Сделать функцией» с `sub_…`), получает `plain` своим
    /// именем без overlay. Снятые — строки убираются. Список не готов
    /// (discovery, ошибка) — ничего: полный список придёт своим путём.
    /// `true` — строки изменились (версия имён выросла).
    pub fn apply_functions_delta(
        &mut self,
        image_id: u64,
        added: Vec<(u64, String)>,
        removed: &[u64],
    ) -> bool {
        let Some(base) = self.image_base(image_id) else { return false };
        let bits = self.tab_bits(image_id);
        let overlay: Vec<Option<String>> = added
            .iter()
            .map(|(addr, _)| self.overlay.get(&(image_id, rva_of(*addr, base))).cloned())
            .collect();
        let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id) else {
            return false;
        };
        let mut changed = false;
        for ((addr, plain), overlay) in added.into_iter().zip(overlay) {
            let pos = rows.partition_point(|r| r.addr < addr);
            match rows.get_mut(pos).filter(|r| r.addr == addr) {
                Some(row) => {
                    let slot = row.unnamed.as_mut().unwrap_or(&mut row.name);
                    if *slot != plain {
                        *slot = plain;
                        row.refresh_forms();
                        changed = true;
                    }
                }
                None => {
                    let mut row = FunctionRow::folded(addr, base, overlay.as_deref(), Some(&plain));
                    if let Some(bits) = bits {
                        row.bits = bits;
                    }
                    rows.insert(pos, row);
                    changed = true;
                }
            }
        }
        for &addr in removed {
            let pos = rows.partition_point(|r| r.addr < addr);
            if rows.get(pos).is_some_and(|r| r.addr == addr) {
                rows.remove(pos);
                changed = true;
            }
        }
        if changed {
            self.touch_image_map(image_id);
            self.touch_functions(image_id);
            self.recount_analyzed(image_id);
        }
        changed
    }

    /// Частичный список (discovery ещё идёт): строки показываются, функция
    /// выбирается, но снимки не запрашиваются до [`set_functions`](Self::set_functions).
    pub fn set_functions_partial(&mut self, image_id: u64, rows: Vec<FunctionRow>) {
        self.functions_partial.insert(image_id);
        self.set_functions(image_id, rows, None);
        self.functions_partial.insert(image_id);
    }

    /// UI-C-5: дописать пачку строк к частичному списку (discovery идёт).
    /// Первая пачка создаёт список; финальный `set_functions` заменит его.
    ///
    /// RV-H H4 (6): пачка дописывается на месте за O(пачки) — прежде каждая
    /// из ~1 200 пачек mshtml заново проходила весь накопленный список
    /// (`set_functions`: разрядность, проверка сортировки, имена без строк):
    /// O(n²/64), 116 мс работы UI-потока на 74k функциях. Discovery отдаёт
    /// строки по возрастанию адреса — пачка ложится в хвост; иначе (не
    /// бывает, но не ломаемся) — слияние с сортировкой.
    pub fn extend_functions_partial(&mut self, image_id: u64, mut delta: Vec<FunctionRow>) {
        if self.functions_final(image_id) {
            // Финальный список уже здесь — запоздалая пачка его не портит.
            return;
        }
        if !self.functions_partial.contains(&image_id)
            || !matches!(self.functions.get(&image_id), Some(LoadState::Ready(_)))
        {
            self.set_functions_partial(image_id, delta);
            return;
        }
        #[cfg(test)]
        {
            self.row_work += delta.len() as u64;
        }
        if let Some(bits) = self.tab_bits(image_id) {
            for row in &mut delta {
                row.bits = bits;
            }
        }
        if !delta.is_sorted_by_key(|r| r.addr) {
            delta.sort_by_key(|r| r.addr);
        }
        let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id) else { return };
        let in_order = match (rows.last(), delta.first()) {
            (Some(last), Some(first)) => last.addr <= first.addr,
            _ => true,
        };
        let from = rows.len();
        rows.extend(delta);
        if !in_order {
            rows.sort_by_key(|r| r.addr);
        }
        // MG-4: имя, данное без строки, — на пришедшую строку (как в
        // `set_functions`); таких имён единицы, строк ищем двоичным поиском.
        let lo = (image_id, 0u64);
        let hi = (image_id, u64::MAX);
        let unrowed: Vec<u64> = self.unrowed_names.range(lo..=hi).map(|&(_, rva)| rva).collect();
        for rva in unrowed {
            let Some(i) = row_index_in(rows, rva) else { continue };
            if in_order && i < from {
                continue;
            }
            rows[i].set_overlay(self.overlay.get(&(image_id, rva)).map(String::as_str));
            self.unrowed_names.remove(&(image_id, rva));
        }
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
    }

    pub fn set_functions(
        &mut self,
        image_id: u64,
        mut rows: Vec<FunctionRow>,
        prefer_entry: Option<u64>,
    ) {
        // D4-D2 (2026-09-23): entry образа приходит с `Msg::Functions`;
        // `set_functions_partial(rows)` внутри зовёт нас с `None` — тогда
        // ImageTab не трогаем, чтобы entry от `Msg::Opened` не терялся до
        // прихода финального списка. Иначе окно между partial и final —
        // `entry_of == None`; ни один текущий consumer этого не читает,
        // но контракт слабый — лучше не порождать пропасти вовсе.
        if let Some(entry) = prefer_entry {
            self.set_image_entry(image_id, Some(entry));
        }
        #[cfg(test)]
        {
            self.row_work += rows.len() as u64;
        }
        if let Some(bits) = self.tab_bits(image_id) {
            for row in &mut rows {
                row.bits = bits;
            }
        }
        // UI-V-13: строки держатся отсортированными по адресу — поиск
        // строки по RVA / адресу бинарный, а не проход 50k строк несколько
        // раз за кадр. Уже отсортированный список сортируется за O(n).
        if !rows.is_sorted_by_key(|r| r.addr) {
            rows.sort_by_key(|r| r.addr);
        }
        // MG-4: строки свёрнуты воркером с overlay момента запроса; имя,
        // данное или снятое без строки (агент пишет, не дожидаясь строк,
        // [`Self::set_function_name`]), — поверх, когда строка пришла.
        let lo = (image_id, 0u64);
        let hi = (image_id, u64::MAX);
        let unrowed: Vec<u64> = self.unrowed_names.range(lo..=hi).map(|&(_, rva)| rva).collect();
        for rva in unrowed {
            if let Some(row) = row_index_in(&rows, rva).and_then(|i| rows.get_mut(i)) {
                row.set_overlay(self.overlay.get(&(image_id, rva)).map(String::as_str));
                self.unrowed_names.remove(&(image_id, rva));
            }
        }
        if self.functions_partial.remove(&image_id) {
            // Отказы, полученные пока образ ещё не был открыт у воркера, — не
            // приговор функции: слот освобождается и будет запрошен заново.
            // UI-V-19: только ключи этого образа (диапазон BTreeMap), не
            // проход по снимкам всех вкладок.
            let lo = (image_id, 0u64);
            let hi = (image_id, u64::MAX);
            let transient: Vec<(u64, u64)> = self
                .snapshots
                .range(lo..=hi)
                .filter(|(_, st)| matches!(st, LoadState::Failed(e) if e == "image is not loaded"))
                .map(|(k, _)| *k)
                .collect();
            // D2-B4: у Failed('image is not loaded') был выставлен
            // nav_status=Failed — теперь слот вернулся в Unknown, чтобы
            // навигатор не подсвечивал функцию красным зря. RV-H H4: только
            // эти ключи — прежде снимался статус каждой функции без снимка,
            // и Ready вытесненного LRU light-снимка (D2-B4 держит его
            // нарочно) терял цвет и счёт «проанализировано».
            for &(_, rva) in &transient {
                self.snapshots.remove(&(image_id, rva));
                self.set_nav(image_id, rva, None);
            }
        }
        if let std::collections::btree_map::Entry::Vacant(e) = self.current_rva.entry(image_id) {
            let rva = prefer_entry
                .and_then(|entry| rows.iter().find(|r| r.addr == entry).map(|r| r.rva))
                .or_else(|| {
                    prefer_entry.and_then(|entry| {
                        rows.iter()
                            .filter(|r| r.addr <= entry)
                            .max_by_key(|r| r.addr)
                            .map(|r| r.rva)
                    })
                })
                .or_else(|| rows.first().map(|r| r.rva));
            if let Some(rva) = rva {
                e.insert(rva);
                self.push_nav(image_id, rva);
            }
        }
        self.functions.insert(image_id, LoadState::Ready(rows));
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
    }

    pub fn set_functions_failed(&mut self, image_id: u64, err: impl Into<String>) {
        self.functions.insert(image_id, LoadState::Failed(err.into()));
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
    }

    pub fn functions_of(&self, image_id: u64) -> Option<&LoadState<Vec<FunctionRow>>> {
        self.functions.get(&image_id)
    }

    /// Готовые строки образа (отсортированы по адресу).
    pub(super) fn ready_rows(&self, image_id: u64) -> Option<&[FunctionRow]> {
        match self.functions.get(&image_id)? {
            LoadState::Ready(rows) => Some(rows),
            _ => None,
        }
    }

    /// UI-V-13: индекс строки функции по RVA — бинарный поиск (строки
    /// отсортированы по адресу, RVA растёт вместе с ним).
    #[must_use]
    pub fn row_index(&self, image_id: u64, rva: u64) -> Option<usize> {
        row_index_in(self.ready_rows(image_id)?, rva)
    }

    /// Строка функции, начинающейся ровно на `addr`.
    #[must_use]
    pub fn row_at_addr(&self, image_id: u64, addr: u64) -> Option<&FunctionRow> {
        let rows = self.ready_rows(image_id)?;
        let i = rows.partition_point(|r| r.addr < addr);
        rows.get(i).filter(|r| r.addr == addr)
    }

    /// Функция, которой принадлежит `addr` (наибольший старт ≤ `addr`).
    #[must_use]
    pub fn row_containing(&self, image_id: u64, addr: u64) -> Option<&FunctionRow> {
        let rows = self.ready_rows(image_id)?;
        let i = rows.partition_point(|r| r.addr <= addr);
        i.checked_sub(1).and_then(|i| rows.get(i))
    }

    /// Functions **текущего** образа, не общая куча на проект.
    pub fn current_functions(&self) -> Option<&LoadState<Vec<FunctionRow>>> {
        self.functions_of(self.current_tab?)
    }

    /// То же вместе с id вкладки — для ключей кэша по образу: строки без
    /// текущей вкладки не бывают, и подставного id не нужно.
    pub fn current_functions_with_id(&self) -> Option<(u64, &LoadState<Vec<FunctionRow>>)> {
        let image_id = self.current_tab?;
        Some((image_id, self.functions_of(image_id)?))
    }

    /// Previous / next function by VA around the current selection (not the whole image).
    pub fn neighbor_function_addrs(&self) -> (Option<u64>, Option<u64>) {
        // UI-V-13: строки уже по адресу — соседи по индексу, без
        // сортировки копии всего списка на каждый снимок.
        let (Some(image_id), Some(rva)) = (self.current_tab, self.current_rva()) else {
            return (None, None);
        };
        let (Some(rows), Some(idx)) = (self.ready_rows(image_id), self.row_index(image_id, rva))
        else {
            return (None, None);
        };
        let prev = idx.checked_sub(1).map(|i| rows[i].addr);
        let next = rows.get(idx + 1).map(|r| r.addr);
        (prev, next)
    }

    /// Function that owns `addr` (largest start VA <= addr), if any.
    pub fn function_row_for_addr(&self, addr: u64) -> Option<&FunctionRow> {
        self.row_containing(self.current_tab?, addr)
    }

    /// Пересчитать «проанализировано» образа по статусам навигатора — набор
    /// строк сменился. O(статусов образа · log строк).
    pub(super) fn recount_analyzed(&mut self, image_id: u64) {
        #[cfg(test)]
        {
            self.analyzed_recounts += 1;
        }
        let n = match self.ready_rows(image_id) {
            Some(rows) => self
                .nav_status
                .range((image_id, 0)..=(image_id, u64::MAX))
                .filter(|((_, rva), b)| {
                    b.kind == NavStatusKind::Ready && row_index_in(rows, *rva).is_some()
                })
                .count(),
            None => 0,
        };
        if n == 0 {
            self.analyzed.remove(&image_id);
        } else {
            self.analyzed.insert(image_id, n);
        }
    }

    /// Сколько функций образа проанализировано (снимок Ready, light или
    /// full; LRU-вытеснение снимка счёт не уменьшает — D2-B4). O(log n).
    #[must_use]
    pub fn analyzed_count(&self, image_id: u64) -> usize {
        self.analyzed.get(&image_id).copied().unwrap_or(0)
    }

    /// Список функций получен целиком (не частичный live-fill): образ открыт у воркера.
    pub fn functions_final(&self, image_id: u64) -> bool {
        matches!(self.functions.get(&image_id), Some(LoadState::Ready(_)))
            && !self.functions_partial.contains(&image_id)
    }

    pub fn needs_functions_load(&self, image_id: u64) -> bool {
        !self.functions.contains_key(&image_id)
            && self.images.iter().any(|img| img.image_id == image_id)
    }
}

/// Индекс строки с этим ключом ([`rva_of`]) в отсортированных по адресу
/// строках образа. Ключ ниже базы дампа «завёрнут» и с адресом не растёт —
/// поэтому ключ переводится в адрес (база одна на образ, любая строка её
/// знает: `addr − rva`), и поиск бинарный по адресу: промах тоже O(log n).
pub(super) fn row_index_in(rows: &[FunctionRow], rva: u64) -> Option<usize> {
    let first = rows.first()?;
    let addr = va_of(rva, first.addr.wrapping_sub(first.rva));
    let i = rows.partition_point(|r| r.addr < addr);
    rows.get(i).filter(|r| r.rva == rva).map(|_| i)
}
