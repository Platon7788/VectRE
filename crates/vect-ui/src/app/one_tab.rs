//! DUP-1 / MP-3: один образец (SHA-256) — не больше одной вкладки на
//! открытый проект и одной без проекта; вкладка без проекта и вкладка
//! проекта одного образца вместе не живут.
//!
//! Открытие образца, чья вкладка уже есть, — диалог, перетаскивание,
//! аргументы второго запуска, свободный образец хаба, `open` агента, образец
//! проекта из хаба — выбирает её и говорит тостом, где он открыт (агенту —
//! id этой вкладки, без тоста). Вкладка без проекта и образец проекта с тем
//! же хешем — выбор пользователя ([`ConfirmKind::LooseToProject`]): «Открыть
//! в проекте» переносит сохранённый анализ вкладки без проекта в проект
//! (SCR-2, дополняя, с происхождением); ничего не закрывается молча.
//!
//! Тождество образца — хеш вкладки ([`crate::view::ViewState::tabs_of_sample`]),
//! не id и не путь: id вкладки без проекта — от хеша, id образа проекта —
//! номер записи `.vectre` (MP-1: со слотом проекта), путь — у копии
//! другой. MP-3: образец двух открытых проектов — вкладка каждого (у
//! каждой свои имена, комментарии и записи; GUI-хост MCP выдаёт образ на
//! пару (проект, путь)); образец проекта сверяется с вкладками своего
//! проекта и вкладкой без проекта, а файл без проекта — со всеми. Место
//! вкладки ([`App::sample_place_label`]) — её собственный проект.

use super::App;
use super::recorded::NamedFile;
use crate::confirm::{ConfirmKind, loose_place};
use crate::i18n::Key;
use crate::project_hub;
use crate::view::{ImageTab, is_scratch, slot_of};

impl App {
    /// Другая вкладка того же образца, что `image` (не сама `image`), —
    /// та, что его держит (MP-3). У вкладки проекта — вкладка того же
    /// проекта или без проекта (вкладка другого проекта — не помеха). У
    /// файла без проекта — вкладка без проекта, иначе текущая из держащих,
    /// иначе первая в полосе.
    pub(super) fn other_tab_of(&self, image: &ImageTab) -> Option<u64> {
        let holders: Vec<u64> = self
            .view
            .tabs_of_sample(&image.sha256)
            .into_iter()
            .filter(|&id| id != image.image_id)
            .collect();
        match slot_of(image.image_id) {
            Some(slot) => {
                holders.into_iter().find(|&id| is_scratch(id) || slot_of(id) == Some(slot))
            }
            None => {
                let current = self.view.current_tab();
                holders
                    .iter()
                    .copied()
                    .find(|&id| is_scratch(id))
                    .or_else(|| holders.iter().copied().find(|&id| Some(id) == current))
                    .or_else(|| holders.first().copied())
            }
        }
    }

    /// MP-3: вкладки разных проектов, держащие образец `image` (файл без
    /// проекта) — больше одной: агенту, не назвавшему проект, — отказ.
    pub(super) fn project_holders_of(&self, image: &ImageTab) -> Vec<u64> {
        let holders = self.view.tabs_of_sample(&image.sha256);
        if holders.iter().any(|&id| is_scratch(id)) {
            return Vec::new();
        }
        holders
    }

    /// Проект вкладки образца — для текстов (путь `.vectre`); у вкладки без
    /// проекта — пусто.
    pub(super) fn sample_place_label(&self, image_id: u64) -> String {
        self.view.project_of_tab(image_id).map(|p| p.display().to_string()).unwrap_or_default()
    }

    /// Тост «уже открыт …» про вкладку `id`.
    fn note_already_open(&mut self, id: u64) {
        let Some(name) =
            self.view.images().iter().find(|i| i.image_id == id).map(|i| i.name.clone())
        else {
            return;
        };
        let loc = self.locale();
        let text = if is_scratch(id) {
            loc.t(Key::SampleOpenLoose).replace("{name}", &name)
        } else {
            loc.t(Key::SampleOpenInProject)
                .replace("{name}", &name)
                .replace("{project}", &self.sample_place_label(id))
        };
        self.toasts.push_info(text);
    }

    /// `Msg::OpenedScratch`: воркер открыл файл без проекта (`by_agent` —
    /// по `open` агента: ему отвечает вызывающий, тостов нет).
    ///
    /// Образец уже открыт другой вкладкой (вкладка проекта, копия файла
    /// под другим путём) — выбрана она, вкладка без проекта не заводится.
    /// Ответ — вкладка, которой стал образец.
    pub(in crate::app) fn opened_scratch(&mut self, image: ImageTab, by_agent: bool) -> u64 {
        self.analysis.finish();
        if let Some(held) = self.other_tab_of(&image) {
            if by_agent {
                return held;
            }
            tracing::info!(held, path = %image.path.display(), "sample already open — tab selected");
            self.note_already_open(held);
            self.activate_sample(held);
            return held;
        }
        let id = image.image_id;
        let path = image.path.clone();
        let digest = image.sha256;
        let already_open = self.tab_open(id);
        if !by_agent && !already_open {
            self.hint_sample_in_project(&image);
            // RGN-3: регион из папки дампа — предложить всю папку.
            self.offer_region_folder(&image);
        }
        if !by_agent {
            self.project_modal.choose(&image.path);
        }
        // Открыт без проекта — в хабе он среди свободных семплов.
        self.project_modal.note_scratch(&image);
        // Adds a tab: the samples already open keep their analysis.
        self.view.add_scratch(image);
        self.invalidate_search();
        if already_open {
            // Тот же файл брошен второй раз: его вкладка выбрана;
            // проба и предложение анализа — только если он ещё заперт.
            if !by_agent {
                self.note_already_open(id);
            }
            self.activate_sample_with(id, Some(digest));
        } else {
            // SCR-1: знания образца без проекта — из его хранилища.
            self.restore_sample_store(id);
            self.kick_sample_probe(id, path);
        }
        id
    }

    /// Образец без проекта, который есть в открытом проекте (вкладки
    /// проекта нет): одна вкладка — правило соблюдено, но правки пойдут в
    /// файл образца, не в проект, — сказать, где они и как работать в проекте.
    fn hint_sample_in_project(&mut self, image: &ImageTab) {
        if image.sha256 == [0u8; 32] {
            return;
        }
        // MP-1: первый из открытых проектов, где образец записан.
        let holder = self.view.projects().iter().find_map(|p| {
            let Some(project_hub::SamplesPeek::Ready(list)) = self.project_modal.peek(&p.path)
            else {
                return None;
            };
            list.iter().any(|r| r.sha256 == image.sha256).then(|| p.path.display().to_string())
        });
        let Some(holder) = holder else {
            return;
        };
        let store = vect_project::samples::store_path;
        let store = self.sample_store_dir().map(|d| store(&d, &image.sha256).display().to_string());
        let loc = self.locale();
        let text = loc
            .t(Key::SampleInProjectHint)
            .replace("{name}", &image.name)
            .replace("{project}", &holder)
            .replace("{where}", &loose_place(loc, store.as_deref()));
        self.toasts.push_info(text);
    }

    /// Можно ли открыть вкладку образца проекта `tab`. Нет — образец уже
    /// открыт: вкладкой проекта (выбрана она, тост) или без проекта
    /// (выбрана она и задан вопрос [`ConfirmKind::LooseToProject`]).
    pub(super) fn admit_project_tab(&mut self, tab: &ImageTab) -> bool {
        let Some(held) = self.other_tab_of(tab) else {
            return true;
        };
        if !is_scratch(held) {
            // Две записи одного образца в проекте (старый проект, `vectre
            // add` дважды) — одна вкладка.
            self.note_already_open(held);
            self.activate_sample(held);
            return false;
        }
        self.activate_sample(held);
        self.confirm.open(ConfirmKind::LooseToProject {
            loose_id: held,
            project_image_id: tab.image_id,
            name: tab.name.clone(),
            project: self.sample_place_label(tab.image_id),
            store: self.sample_store_path(held).map(|p| p.display().to_string()),
        });
        false
    }

    /// «Открыть в проекте»: вкладка без проекта закрывается (её записи уже
    /// у писателя и дойдут — ответ писателя разбирается и после закрытия,
    /// черновики листинга сохраняются), её сохранённый анализ переносится в
    /// запись проекта (SCR-2), открывается вкладка проекта.
    /// Проект сменился, пока вопрос был открыт, — ничего не делается.
    pub(super) fn loose_to_project(
        &mut self,
        loose_id: u64,
        project_image_id: u64,
        project: &str,
        store: Option<&str>,
    ) {
        if self.sample_place_label(project_image_id) != project {
            tracing::warn!(project, "project changed under the loose-to-project choice — kept");
            return;
        }
        let loose = self.view.images().iter().find(|i| i.image_id == loose_id);
        let (name, file) = loose.map(|i| (i.name.clone(), i.path.clone())).unzip();
        // До закрытия: путь хранилища — по вкладке.
        self.import_loose_into_project(loose_id, project_image_id);
        if let Some(name) = name {
            self.close_sample_tab(loose_id);
            let loc = self.locale();
            let text = loc
                .t(Key::LooseClosedForProject)
                .replace("{name}", &name)
                .replace("{where}", &loose_place(loc, store));
            self.toasts.push_info(text);
        }
        // Записанный путь без вопроса не открыть — файл вкладки без проекта:
        // его человек уже открыл, и байты те же.
        self.open_project_sample_named(project_image_id, file.map(NamedFile::opened));
    }
}
