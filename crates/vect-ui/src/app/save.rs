//! MP-2: «Сохранить» — проект текущей вкладки, «Сохранить всё» — все открытые проекты.
//!
//! Что пишет «Сохранить», — индекс функций образа (см. [`App::has_unsaved`]):
//! имена, комментарии и «Сделать функцией» уходят писателю сразу, по каждой
//! правке. При нескольких открытых проектах «Сохранить» (Ctrl+S) пишет
//! грязные индексы всех вкладок *проекта текущей вкладки* — не «активного»
//! и не всех; «Сохранить всё» (Ctrl+Shift+S) — каждого открытого проекта,
//! каждый индекс в `.vectre` своей вкладки (`function_index_job` берёт
//! проект по слоту id вкладки).

use super::App;
use super::project_io::IndexBlock;
use crate::i18n::Key;
use crate::view::slot_of;

impl App {
    /// «Сохранить» (Ctrl+S, кнопка панели). Текущая вкладка — как в FIX-RN:
    /// её индекс уходит писателю или тост говорит, почему нет (нет вкладки,
    /// нет проекта, вкладка без проекта, список строится, seed'ы не
    /// прочитаны, нет отпечатка анализа). MP-2: вместе с ней — грязные
    /// индексы других вкладок *её* проекта; вкладки других проектов не
    /// трогаются. Успех — тост по ответу писателя (`Msg::FunctionIndexSaved`).
    pub(super) fn save_now(&mut self) {
        let loc = self.locale();
        let Some(id) = self.view.current_tab() else {
            self.toasts.push_info(loc.t(Key::SaveNoTab));
            return;
        };
        if let Err(block) = self.save_index_explicit(id) {
            let text = self.index_block_text(id, block);
            self.toasts.push_warn(text);
        }
        let Some(slot) = slot_of(id).filter(|_| self.view.project_of_tab(id).is_some()) else {
            return;
        };
        for other in self.unsaved_tabs_of(slot) {
            if other != id {
                self.save_sibling(other);
            }
        }
    }

    /// «Сохранить всё» (Ctrl+Shift+S, кнопка панели при нескольких
    /// проектах): несохранённые индексы всех открытых проектов, каждый — в
    /// проект своей вкладки. Нечего — тост, ничего не пишется.
    pub(super) fn save_all(&mut self) {
        let ids = self.unsaved_tabs();
        if ids.is_empty() {
            let loc = self.locale();
            self.toasts.push_info(loc.t(Key::SaveAllNothing));
            return;
        }
        for id in ids {
            self.save_sibling(id);
        }
    }

    /// Вкладки проекта слота `slot` с несохранённым индексом — по порядку
    /// полосы вкладок.
    pub(crate) fn unsaved_tabs_of(&self, slot: u32) -> Vec<u64> {
        self.view.tabs_of_slot(slot).into_iter().filter(|&id| self.has_unsaved(id)).collect()
    }

    /// Все вкладки с несохранённым индексом (всех открытых проектов) — по
    /// порядку полосы вкладок.
    pub(crate) fn unsaved_tabs(&self) -> Vec<u64> {
        self.view.images().iter().map(|i| i.image_id).filter(|&id| self.has_unsaved(id)).collect()
    }

    /// Открытые проекты, где есть несохранённое, — имена файлов по слоту.
    pub(crate) fn unsaved_projects(&self) -> Vec<String> {
        self.view
            .projects()
            .iter()
            .filter(|p| !self.unsaved_tabs_of(p.slot).is_empty())
            .map(|p| crate::project_hub::project_label(&p.path))
            .collect()
    }

    /// Кнопка «Сохранить»: зелёная (`true`) — у проекта текущей вкладки
    /// есть несохранённое (в любой его вкладке, MP-2); подсказка называет
    /// этот проект, когда открыто больше одного.
    pub(crate) fn save_chip(&self) -> (bool, String) {
        let loc = self.locale();
        let current = self.view.current_tab();
        // SCR-2: вкладка без проекта с хранилищем образца — её индекс туда.
        if let Some(id) = current.filter(|&id| {
            self.view.project_of_tab(id).is_none() && self.knowledge_file(id).is_some()
        }) {
            let dirty = self.has_unsaved(id);
            let key = if dirty { Key::SaveHasUnsavedSample } else { Key::SaveNowSample };
            return (dirty, loc.t(key).to_owned());
        }
        if self.view.projects().is_empty() {
            return (false, loc.t(Key::SaveNoProject).to_owned());
        }
        let project = current.and_then(|id| Some((slot_of(id)?, self.view.project_of_tab(id)?)));
        let dirty = project.is_some_and(|(slot, _)| !self.unsaved_tabs_of(slot).is_empty());
        let tip = match project {
            Some((_, path)) if self.view.projects().len() > 1 => {
                let key = if dirty { Key::SaveHasUnsavedIn } else { Key::SaveNowIn };
                loc.t(key).replace("{project}", &crate::project_hub::project_label(path))
            }
            _ if dirty => loc.t(Key::SaveHasUnsaved).to_owned(),
            _ => loc.t(Key::SaveNow).to_owned(),
        };
        (dirty, tip)
    }

    /// Кнопка «Сохранить всё» — только при двух и более открытых проектах
    /// (при одном она — то же, что «Сохранить»): зелёная, если где-то есть
    /// несохранённое; подсказка перечисляет такие проекты.
    pub(crate) fn save_all_chip(&self) -> Option<(bool, String)> {
        if self.view.projects().len() < 2 {
            return None;
        }
        let loc = self.locale();
        let dirty = self.unsaved_projects();
        Some(if dirty.is_empty() {
            (false, loc.t(Key::SaveAllTip).to_owned())
        } else {
            (true, loc.t(Key::SaveAllHasUnsaved).replace("{projects}", &dirty.join(", ")))
        })
    }

    /// «Сохранить» и, при нескольких проектах, «Сохранить всё» на панели
    /// инструментов вкладки.
    pub(super) fn paint_save_chips(&mut self, ui: &mut egui::Ui, enabled: bool) {
        use crate::shell::{ChipTone, tool_chip_icon_tone};
        use egui_icons::icons::{ICON_SAVE, ICON_SAVE_AS};
        let tone = |dirty: bool| if dirty { ChipTone::Success } else { ChipTone::Plain };
        let any_target = !self.view.projects().is_empty()
            || self.view.current_tab().is_some_and(|id| self.knowledge_file(id).is_some());
        let (dirty, tip) = self.save_chip();
        if tool_chip_icon_tone(ui, ICON_SAVE, tone(dirty), enabled && any_target, &tip).clicked() {
            self.save_now();
        }
        if let Some((dirty, tip)) = self.save_all_chip()
            && tool_chip_icon_tone(ui, ICON_SAVE_AS, tone(dirty), true, &tip).clicked()
        {
            self.save_all();
        }
    }

    /// Индекс вкладки — писателю как явное сохранение (тост успеха по
    /// ответу) или причина, почему нет.
    fn save_index_explicit(&mut self, id: u64) -> Result<(), IndexBlock> {
        // UI-C-10: «сохранено» — по ответу писателя, не по нажатию.
        let job = self.function_index_job(id)?;
        // SCR-2: хранилище образца — создать до записи.
        let _ = self.annotation_target(id);
        self.send_job(job);
        self.save_now_pending.insert(id);
        Ok(())
    }

    /// Соседняя вкладка (не текущая): сохранить; отказ — тостом с именем
    /// её образа (у неё есть несохранённое, молчать нельзя).
    fn save_sibling(&mut self, id: u64) {
        if let Err(block) = self.save_index_explicit(id) {
            let text = self.index_block_text(id, block);
            self.toasts.push_warn(text);
        }
    }

    /// FIX-RN: текст отказа «Сохранить» для вкладки `id`.
    fn index_block_text(&self, id: u64, block: IndexBlock) -> String {
        let loc = self.locale();
        let name = self.tab_file_name(id);
        match block {
            IndexBlock::NoProject => loc.t(Key::SaveNoProject).to_owned(),
            // MP-2: при нескольких проектах «проект рядом» — не один;
            // называть «активный» было бы догадкой.
            IndexBlock::Scratch if self.view.projects().len() > 1 => loc
                .t(Key::SaveScratchTabMany)
                .replace("{name}", &name)
                .replace("{n}", &self.view.projects().len().to_string()),
            IndexBlock::Scratch => loc
                .t(Key::SaveScratchTab)
                .replace("{name}", &name)
                .replace("{project}", &self.project_file_name(None)),
            IndexBlock::NotReady => loc.t(Key::SaveNotReady).to_owned(),
            IndexBlock::SeedsUnread => {
                loc.t(Key::IndexNotSaved).replace("{err}", loc.t(Key::SaveBlockedSeeds))
            }
            IndexBlock::NoAnalysis => loc.t(Key::SaveNoAnalysis).replace("{name}", &name),
        }
    }
}
