//! Путь образца, который выбрал не пользователь: он записан в проекте или в
//! списке свободных образцов. Обычный путь диска (и папка своего проекта)
//! открывается сразу; прочий показан целиком с причиной, и решает человек —
//! указать файл самому или открыть этот путь.
//!
//! Решение помнит эта машина ([`vect_perf::chosen_paths`]), а указанный файл
//! записывается в проект: второй раз VectRE не спрашивает, но у того, кто
//! получит проект, этот путь — снова только записанный.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use vect_perf::recorded_path::{
    PathRefusal, Refused, is_plain_text, recorded_path, recorded_path_in, shown_path,
};

use super::App;
use super::drop::sample_dialog;
use crate::confirm::{AskedSample, ConfirmChoice, ConfirmKind};
use crate::i18n::Key;
use crate::project_hub::same_path;
use crate::view::{ImageTab, is_scratch, record_of};
use crate::worker::Job;

pub(super) const DLG_LOCATE: &str = "app.locate_sample";

/// Причина отказа на языке интерфейса.
pub(crate) fn refusal_key(why: PathRefusal) -> Key {
    match why {
        PathRefusal::Share => Key::PathRefusedShare,
        PathRefusal::Drive => Key::PathRefusedDrive,
        PathRefusal::Device => Key::PathRefusedDevice,
        PathRefusal::NotAbsolute => Key::PathRefusedNotAbsolute,
        PathRefusal::Spelling => Key::PathRefusedSpelling,
        PathRefusal::Link => Key::PathRefusedLink,
        PathRefusal::Missing => Key::PathRefusedMissing,
    }
}

/// Файл образца, который назвал человек.
#[derive(Debug, Clone)]
pub(crate) struct NamedFile {
    path: PathBuf,
    /// Образец, о котором спросили; `None` — файл уже открыт вкладкой.
    sample: Option<AskedSample>,
    /// Указан вместо записанного: путь уходит в проект.
    replaces: bool,
}

impl NamedFile {
    /// Файл, открытый вкладкой того же содержимого.
    pub(crate) fn opened(path: PathBuf) -> Self {
        Self { path, sample: None, replaces: false }
    }
}

/// Образец на диске этой машины не переехал. О файле в сети не спрашивается: его
/// откроет воркер, а кадр UI ждал бы отключённый сервер.
fn still_there(path: &Path) -> Result<(), Refused> {
    let gone = is_plain_text(path)
        && std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound);
    if gone {
        return Err(Refused { why: PathRefusal::Missing, leads_to: path.to_path_buf() });
    }
    Ok(())
}

impl App {
    /// Открывается ли путь без вопроса: обычный путь диска, папка `folder`
    /// проекта, который открыл пользователь, или путь, который он уже выбирал.
    pub(super) fn check_path(&self, path: &Path, folder: Option<&Path>) -> Result<(), Refused> {
        let checked = match folder {
            Some(folder) => recorded_path_in(path, folder),
            None => recorded_path(path),
        };
        match checked {
            Err(refused) if !self.project_modal.is_chosen(path) => Err(refused),
            _ => Ok(()),
        }
    }

    /// Каким путём откроется образец проекта `tab` (вкладка `id`); `false` —
    /// сначала вопрос.
    pub(super) fn settle_path(
        &mut self,
        id: u64,
        tab: &mut ImageTab,
        named: Option<NamedFile>,
    ) -> bool {
        let project = self.view.project_of_tab(id).map(Path::to_path_buf);
        let allowed = self
            .check_path(&tab.path, project.as_deref().and_then(Path::parent))
            .and_then(|()| still_there(&tab.path));
        // Запись сменилась, пока вопрос был открыт, — файл не о ней.
        let named = named.filter(|n| n.sample.as_ref().is_none_or(|s| s.sha256 == tab.sha256));
        match (named, allowed) {
            (Some(file), allowed) if file.replaces || allowed.is_err() => {
                if let Some(project) = project.filter(|_| file.replaces) {
                    let (image_id, path) = (record_of(id), file.path.clone());
                    self.send_job(Job::RelocateImage { project, image_id, path });
                }
                tab.path = file.path;
            }
            (_, Err(refused)) => {
                let sha256 = tab.sha256;
                let sample = project.map(|project| AskedSample { tab: id, project, sha256 });
                self.ask_recorded(sample, &tab.path, refused);
                return false;
            }
            // Образец проекта в сети открыл пользователь.
            (None, Ok(())) => self.project_modal.choose(&tab.path),
            (Some(_), Ok(())) => {}
        }
        true
    }

    /// Свободный образец из списка хаба: в нём и образцы удалённых проектов.
    pub(super) fn open_free_sample(&mut self, path: PathBuf) {
        match self.check_path(&path, None) {
            Ok(()) => self.queue_open(path),
            Err(refused) => self.ask_recorded(None, &path, refused),
        }
    }

    fn ask_recorded(&mut self, sample: Option<AskedSample>, path: &Path, refused: Refused) {
        tracing::info!(path = %shown_path(path), why = %refused, "recorded sample path not opened");
        self.confirm.open(ConfirmKind::RecordedPath { sample, path: path.to_path_buf(), refused });
    }

    /// Ответ на вопрос: указать файл (диалог) или открыть записанный путь.
    pub(super) fn recorded_choice(
        &mut self,
        ctx: &egui::Context,
        sample: Option<AskedSample>,
        path: PathBuf,
        choice: ConfirmChoice,
    ) {
        match choice {
            ConfirmChoice::Discard => self.open_named_sample(sample, path, false),
            ConfirmChoice::Confirm => {
                self.locating = Some(sample);
                let dialog = sample_dialog(&self.settings.resolved_artifacts_dir());
                crate::dialogs::spawn(ctx, DLG_LOCATE, crate::dialogs::Kind::File, dialog);
            }
        }
    }

    /// Файл, выбранный в диалоге «указать файл».
    pub(super) fn poll_located_sample(&mut self) {
        if self.locating.is_some()
            && let Some(picked) = crate::dialogs::take_one(DLG_LOCATE)
            && let Some(sample) = self.locating.take()
            && let Some(path) = picked
        {
            self.open_named_sample(sample, path, true);
        }
    }

    /// Путь назвал человек — он открывается где угодно.
    fn open_named_sample(&mut self, sample: Option<AskedSample>, path: PathBuf, replaces: bool) {
        self.project_modal.choose(&path);
        let Some(asked) = sample else {
            self.queue_open(path);
            return;
        };
        let id = asked.tab;
        if self.view.project_of_tab(id).is_none_or(|p| !same_path(p, &asked.project)) {
            // Вкладку с этим номером мог получить другой проект.
            self.toasts.push_warn(self.locale().t(Key::RecordedPathStale).to_owned());
            return;
        }
        self.open_project_sample_named(id, Some(NamedFile { path, sample: Some(asked), replaces }));
    }

    /// Указанный файл записан в проект (или нет).
    pub(super) fn sample_relocated(&mut self, result: Result<PathBuf, String>) {
        match result {
            Ok(path) => {
                self.project_modal.choose(&path);
                self.project_modal.forget_peeks();
            }
            Err(err) => {
                let text = self.locale().t(Key::RecordedPathNotSaved).replace("{err}", &err);
                self.toasts.push_warn(text);
            }
        }
    }

    /// Меню вкладки дампа: искать файлы его модулей на этом компьютере —
    /// дамп открывается заново. Выбор — о содержимом вкладки: хеш, записанный в
    /// проекте, годится, только если файл с ним сошёлся.
    pub(super) fn reopen_with_module_files(&mut self, image_id: u64) {
        let Some(tab) = self.view.images().iter().find(|i| i.image_id == image_id).cloned() else {
            return;
        };
        let checked = is_scratch(image_id) || self.verified_files.contains_key(&image_id);
        let len = std::fs::metadata(&tab.path).map(|m| m.len());
        let (true, Ok(len)) = (checked, len) else {
            self.toasts.push_warn(self.locale().t(Key::ModuleFilesOtherDump).to_owned());
            return;
        };
        vect_image::allow_module_files_of(len, tab.sha256);
        self.close_sample_tab(image_id);
        if is_scratch(image_id) {
            self.queue_open(tab.path);
        } else {
            self.open_project_sample_named(image_id, Some(NamedFile::opened(tab.path)));
        }
    }
}
