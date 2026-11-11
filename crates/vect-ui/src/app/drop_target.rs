//! MP-2: брошенный файл при нескольких открытых проектах и текущей вкладке без проекта — вопрос «в какой проект», не отказ.
//!
//! MP-1 в этом случае отказывал тостом: проект был бы догадкой. Теперь —
//! решающая модалка (`Modal::new(…).close_button(true)`: закрывается только кнопкой, × или
//! Esc; клик мимо карточки ничего не решает, UIFIX-1): по кнопке на каждый
//! открытый проект, «Открыть без проекта» и «Отмена». Enter ничего не
//! выбирает — основной кнопки нет, выбор только явным кликом. Файлы,
//! брошенные, пока вопрос открыт, присоединяются к нему. Проект, закрытый
//! или переименованный, пока вопрос был открыт, не получает файлов —
//! тост, ничего не пишется.

use std::path::PathBuf;

use egui::RichText;
use egui_modal::{ButtonKind, Modal, ModalAction, ModalIcon};

use super::App;
use crate::i18n::Key;
use crate::overlay::Tip as _;
use crate::project_hub::project_label;

/// Ширина карточки вопроса.
const WIDTH: f32 = 460.0;

/// Вопрос «в какой проект»: брошенные файлы и проекты, открытые в момент
/// броска (порядок слотов).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DropChoice {
    pub files: Vec<PathBuf>,
    pub projects: Vec<PathBuf>,
}

/// Ответ на вопрос.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DropAnswer {
    /// Добавить файлы в этот проект (`Job::AddImage`).
    Project(PathBuf),
    /// Открыть файлы вкладками без проекта.
    Loose,
    /// Отмена / × / Esc — ничего.
    Cancel,
}

impl App {
    /// Спросить, в какой открытый проект добавить `path` (или присоединить
    /// его к уже открытому вопросу).
    pub(super) fn ask_drop_target(&mut self, path: PathBuf) {
        match self.drop_choice.as_mut() {
            Some(choice) => {
                if !choice.files.contains(&path) {
                    choice.files.push(path);
                }
            }
            None => {
                let projects = self.view.project_paths();
                self.drop_choice = Some(DropChoice { files: vec![path], projects });
            }
        }
    }

    /// Ответ на вопрос: вопрос снимается в любом случае.
    pub(crate) fn answer_drop_target(&mut self, answer: DropAnswer) {
        let Some(choice) = self.drop_choice.take() else {
            return;
        };
        match answer {
            DropAnswer::Cancel => {}
            DropAnswer::Loose => {
                for file in choice.files {
                    self.queue_open(file);
                }
            }
            DropAnswer::Project(project) => {
                // Проект закрыт или переименован, пока вопрос был открыт:
                // писать в файл, которого пользователь уже не видит, нельзя.
                if self.view.project_slot(&project).is_none() {
                    let loc = self.locale();
                    self.toasts.push_warn(
                        loc.t(Key::DropTargetGone).replace("{project}", &project_label(&project)),
                    );
                    return;
                }
                for file in choice.files {
                    self.queue_add_image(project.clone(), file);
                }
            }
        }
    }

    /// Карточка вопроса (если он есть).
    pub(super) fn show_drop_target(&mut self, ctx: &egui::Context) {
        let Some(choice) = self.drop_choice.clone() else {
            return;
        };
        let loc = self.locale();
        let files = match choice.files.as_slice() {
            [one] => one
                .file_name()
                .map_or_else(|| one.display().to_string(), |n| n.to_string_lossy().into_owned()),
            many => loc.t(Key::DropTargetFiles).replace("{n}", &many.len().to_string()),
        };
        let body = loc
            .t(Key::DropTargetBody)
            .replace("{files}", &format!("«{files}»"))
            .replace("{n}", &choice.projects.len().to_string());
        let labels: Vec<String> = choice.projects.iter().map(|p| project_label(p)).collect();
        let mut open = true;
        let out = Modal::new("vect_drop_target")
            .close_button(true)
            .theme(crate::theme::modal_theme())
            .title(loc.t(Key::DropTargetTitle))
            .icon(ModalIcon::Question)
            .width(WIDTH)
            .open(&mut open)
            .show(ctx, |ui, m| {
                ui.label(RichText::new(body).size(13.5).color(crate::theme::ink_dim()));
                ui.add_space(8.0);
                let mut picked = None;
                for (path, label) in choice.projects.iter().zip(&labels) {
                    // Два проекта с одним именем файла — различает путь.
                    let twins = labels.iter().filter(|l| *l == label).count() > 1;
                    let text = if twins { path.display().to_string() } else { label.clone() };
                    let resp = m.button(ui, text, ButtonKind::Default).plain();
                    if resp.tip(path.display().to_string()).clicked() {
                        picked = Some(DropAnswer::Project(path.clone()));
                    }
                    ui.add_space(4.0);
                }
                m.footer(
                    |ui, s| {
                        let _ =
                            s.button(ui, loc.t(Key::ConfirmCancel), ButtonKind::Default).cancel();
                    },
                    |ui, s| {
                        let loose = s.button(ui, loc.t(Key::DropTargetLoose), ButtonKind::Default);
                        if loose.plain().clicked() {
                            picked = Some(DropAnswer::Loose);
                        }
                    },
                );
                picked
            });
        if let Some(answer) = out.value.flatten() {
            self.answer_drop_target(answer);
        } else if !open || out.action.is_some_and(ModalAction::is_cancel) {
            self.answer_drop_target(DropAnswer::Cancel);
        }
    }
}
