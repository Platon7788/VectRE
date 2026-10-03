//! Выбор и подсветка: выбор функции, история назад/вперёд, синхронизация панелей, импорты, агент.

use std::collections::BTreeSet;

use super::functions::row_index_in;
use super::import_ref::{image_file_matches, row_matches};
use super::{
    FunctionRow, FunctionSnapshot, LoadState, SearchHit, ViewState, ViewStatus, parse_import_ref,
};

impl ViewState {
    pub fn select_function(&mut self, rva: u64) -> bool {
        self.select_function_ex(rva, true)
    }

    /// Select a function. When `record` is true, push onto nav history (user click).
    pub fn select_function_ex(&mut self, rva: u64, record: bool) -> bool {
        let Some(image_id) = self.current_tab else {
            return false;
        };
        if self.row_index(image_id, rva).is_none() {
            return false;
        }
        if self.current_rva.get(&image_id).copied() != Some(rva) {
            self.clear_sync();
        }
        self.current_rva.insert(image_id, rva);
        self.status = None;
        if record {
            self.push_nav(image_id, rva);
        }
        true
    }

    pub fn can_nav_back(&self) -> bool {
        self.nav_index > 0 && !self.nav_stack.is_empty()
    }

    pub fn can_nav_forward(&self) -> bool {
        !self.nav_stack.is_empty() && self.nav_index + 1 < self.nav_stack.len()
    }

    pub fn nav_back(&mut self) -> bool {
        if !self.can_nav_back() {
            return false;
        }
        self.nav_index -= 1;
        let (image_id, rva) = self.nav_stack[self.nav_index];
        self.apply_nav(image_id, rva)
    }

    pub fn nav_forward(&mut self) -> bool {
        if !self.can_nav_forward() {
            return false;
        }
        self.nav_index += 1;
        let (image_id, rva) = self.nav_stack[self.nav_index];
        self.apply_nav(image_id, rva)
    }

    pub(super) fn push_nav(&mut self, image_id: u64, rva: u64) {
        let cur = (image_id, rva);
        if self.nav_stack.get(self.nav_index).copied() == Some(cur) {
            return;
        }
        if !self.nav_stack.is_empty() {
            self.nav_stack.truncate(self.nav_index.saturating_add(1));
        }
        self.nav_stack.push(cur);
        self.nav_index = self.nav_stack.len() - 1;
        const CAP: usize = 64;
        if self.nav_stack.len() > CAP {
            let drop_n = self.nav_stack.len() - CAP;
            self.nav_stack.drain(0..drop_n);
            self.nav_index = self.nav_index.saturating_sub(drop_n);
        }
    }

    fn apply_nav(&mut self, image_id: u64, rva: u64) -> bool {
        if !self.images.iter().any(|img| img.image_id == image_id) {
            return false;
        }
        self.current_tab = Some(image_id);
        self.select_function_ex(rva, false)
    }

    pub fn current_rva(&self) -> Option<u64> {
        self.current_rva.get(&self.current_tab?).copied()
    }

    pub fn current_row(&self) -> Option<&FunctionRow> {
        let image_id = self.current_tab?;
        let rva = *self.current_rva.get(&image_id)?;
        let rows = self.ready_rows(image_id)?;
        rows.get(row_index_in(rows, rva)?)
    }

    /// Клик по строке C (1-based в `Decompiled.text` / `CSpan.line`).
    /// Подсветка листинга — объединение `span.addrs` этой строки; пустые
    /// `addrs` не маппятся на соседние инструкции.
    pub fn select_c_line(&mut self, line: u32) -> Vec<u64> {
        self.highlighted_c_lines = vec![line];
        let mut addrs = BTreeSet::new();
        if let Some(snap) = self.ready_snapshot() {
            for span in &snap.spans {
                if span.line == line {
                    addrs.extend(span.addrs.iter().copied());
                }
            }
        }
        self.highlighted_listing_addrs = addrs.into_iter().collect();
        self.highlighted_listing_addrs.clone()
    }

    /// Клик по строке листинга (VA инструкции). Подсветка C — строки, чьи
    /// спаны содержат этот адрес. Адреса без спана не выдумывают карту.
    pub fn select_listing(&mut self, addr: u64) -> Vec<u32> {
        self.highlighted_listing_addrs = vec![addr];
        let mut lines = BTreeSet::new();
        if let Some(snap) = self.ready_snapshot() {
            for span in &snap.spans {
                if span.addrs.contains(&addr) {
                    lines.insert(span.line);
                }
            }
        }
        self.highlighted_c_lines = lines.into_iter().collect();
        self.highlighted_c_lines.clone()
    }

    /// Клик по блоку графа: тот же синхрон, что listing/C — `select_listing(start)`.
    pub fn select_graph_block(&mut self, start: u64) -> Vec<u32> {
        self.select_listing(start)
    }

    /// Клик по находке: содержащая функция, затем listing (hex подсветит строку).
    pub fn select_search_hit(&mut self, hit: &SearchHit) -> Vec<u32> {
        if let Some(rva) = hit.func_rva {
            let _ = self.select_function(rva);
        }
        self.select_listing(hit.addr)
    }

    /// Клик по `mod!name` / `mod!OrdN`: вкладка проекта + `select_function`.
    /// Нет такого файла/экспорта среди образов вида — «не в проекте», не System32.
    pub fn click_import(&mut self, token: &str) -> bool {
        let Some((module, symbol)) = parse_import_ref(token) else {
            return false;
        };
        // LST-1: имя импорта в тексте — в режиме имён: полная форма с
        // доступом и типом, короткая с шаблонами `<…>` и параметрами — их
        // ищем по хвосту текста за `mod!` (самая длинная форма); иначе — по
        // разобранному слову (сырое имя, `OrdN`, имя без параметров).
        let tail = token.find(&format!("{module}!")).map_or("", |i| &token[i + module.len() + 1..]);
        let found = self
            .resolve_import_tail(&module, tail)
            .or_else(|| self.resolve_import(&module, &symbol));
        let Some((image_id, rva)) = found else {
            self.status = Some(ViewStatus::NotInProject);
            return false;
        };
        self.select_tab(image_id) && self.select_function(rva)
    }

    /// Клик по строке C: если в тексте есть `mod!name`, прыжок по импорту.
    pub fn click_import_in_c_line(&mut self, line: u32) -> bool {
        let Some(text) = self.c_body_line(line) else {
            return false;
        };
        parse_import_ref(&text).is_some() && self.click_import(&text)
    }

    /// Клик по инструкции листинга: если в тексте есть `mod!name`, прыжок.
    pub fn click_import_in_listing(&mut self, addr: u64) -> bool {
        let Some(text) = self.listing_text_at(addr) else {
            return false;
        };
        parse_import_ref(&text).is_some() && self.click_import(&text)
    }

    fn c_body_line(&self, line: u32) -> Option<String> {
        let snap = self.ready_snapshot()?;
        let skip = snap.c_header_lines.saturating_add(line.saturating_sub(1));
        snap.c.lines().nth(skip as usize).map(str::to_owned)
    }

    fn listing_text_at(&self, addr: u64) -> Option<String> {
        let snap = self.ready_snapshot()?;
        snap.listing_insns.iter().find(|i| i.addr == addr).map(|i| i.text.clone())
    }

    /// Только образы вида, не файловая система и не System32. Имя — строки
    /// функций (главное имя экспорта, PDB, overlay…), а если там нет —
    /// любое имя слота экспорта (F14: псевдоним, по которому
    /// `GetProcAddress` отвечает тем же слотом) — функция по его адресу.
    fn resolve_import(&self, module: &str, symbol: &str) -> Option<(u64, u64)> {
        let image_id = self.images.iter().find(|img| image_file_matches(img, module))?.image_id;
        let LoadState::Ready(rows) = self.functions.get(&image_id)? else {
            return None;
        };
        if let Some(row) = rows.iter().find(|row| row_matches(row, symbol)) {
            return Some((image_id, row.rva));
        }
        let addr = self.data_names.get(&image_id)?.export_named(symbol)?;
        let i = rows.binary_search_by_key(&addr, |r| r.addr).ok()?;
        Some((image_id, rows[i].rva))
    }

    /// LST-1: функция, чьё имя (сырое или любая форма) — начало `tail`;
    /// у нескольких — самое длинное.
    fn resolve_import_tail(&self, module: &str, tail: &str) -> Option<(u64, u64)> {
        let image_id = self.images.iter().find(|img| image_file_matches(img, module))?.image_id;
        let LoadState::Ready(rows) = self.functions.get(&image_id)? else {
            return None;
        };
        let fits = |form: &str| !form.is_empty() && tail.starts_with(form);
        let (_, row) = rows
            .iter()
            .filter_map(|r| {
                let f = r.forms.as_deref()?;
                let len = [&r.name, &f.full, &f.short, &f.bare]
                    .into_iter()
                    .filter(|form| fits(form))
                    .map(|form| form.len())
                    .max()?;
                Some((len, r))
            })
            .max_by_key(|&(len, _)| len)?;
        Some((image_id, row.rva))
    }

    pub fn highlighted_listing_addrs(&self) -> &[u64] {
        &self.highlighted_listing_addrs
    }

    /// MG-5: подсветка агента вкладки `image_id` после `mode` с `addrs`
    /// (`Clear` с пустыми `addrs` — снять всю). Итог — адресов в подсветке;
    /// `Err(n)` — вышло бы `n` больше `max`, подсветка не тронута.
    pub fn set_agent_highlight(
        &mut self,
        image_id: u64,
        addrs: &[u64],
        mode: vect_mcp::HighlightMode,
        max: usize,
    ) -> Result<usize, usize> {
        use vect_mcp::HighlightMode as M;
        let old = self.agent_highlights.get(&image_id);
        let next: BTreeSet<u64> = match mode {
            M::Replace => addrs.iter().copied().collect(),
            M::Add => old.into_iter().flatten().chain(addrs).copied().collect(),
            M::Clear if addrs.is_empty() => BTreeSet::new(),
            M::Clear => {
                let gone: BTreeSet<u64> = addrs.iter().copied().collect();
                old.into_iter().flatten().filter(|a| !gone.contains(a)).copied().collect()
            }
        };
        if next.len() > max {
            return Err(next.len());
        }
        let count = next.len();
        if next.is_empty() {
            self.agent_highlights.remove(&image_id);
        } else {
            self.agent_highlights.insert(image_id, next);
        }
        Ok(count)
    }

    /// MG-5: подсветка агента вкладки (`None` — нет).
    pub fn agent_highlight(&self, image_id: u64) -> Option<&BTreeSet<u64>> {
        self.agent_highlights.get(&image_id)
    }

    /// MG-5: адресов в подсветке агента вкладки.
    pub fn agent_highlight_count(&self, image_id: u64) -> usize {
        self.agent_highlights.get(&image_id).map_or(0, BTreeSet::len)
    }

    pub fn highlighted_c_lines(&self) -> &[u32] {
        &self.highlighted_c_lines
    }

    fn ready_snapshot(&self) -> Option<&FunctionSnapshot> {
        match self.current_snapshot()? {
            LoadState::Ready(snap) => Some(snap),
            _ => None,
        }
    }

    pub(super) fn clear_sync(&mut self) {
        self.highlighted_listing_addrs.clear();
        self.highlighted_c_lines.clear();
    }
}
