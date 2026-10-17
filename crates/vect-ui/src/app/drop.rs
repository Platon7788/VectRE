//! Файлы извне: перетаскивание, диалоги открытия.

use std::path::{Path, PathBuf};

use egui::{FontId, Ui};

use super::App;
use crate::i18n::{Key, Locale};
use crate::theme::ink;

impl App {
    /// egui-winit already maps OS drag-drop into `raw.dropped_files` /
    /// `hovered_files`. One policy for the whole shell:
    /// - `.vectre` → open that project
    /// - image + project open → persist via `AddImage` into the project of
    ///   the current tab, or the only open project (MP-1); several projects
    ///   and no project tab current → the user picks the project (MP-2,
    ///   [`Self::ask_drop_target`]) — a guess would write into someone else's
    ///   project
    /// - image otherwise → open as scratch
    pub(super) fn consume_file_drops(&mut self, ui: &Ui) {
        let (hovered, dropped) =
            ui.ctx().input(|i| (i.raw.hovered_files.clone(), i.raw.dropped_files.clone()));
        // Хаб открыт — файлы его: в выделенный проект или в свободные
        // (отложенной правкой, как всё в хабе).
        if self.project_open {
            let paths: Vec<PathBuf> = dropped.iter().map(|f| f.path().to_path_buf()).collect();
            if !paths.is_empty() {
                self.project_modal.drop_files(paths);
            }
            return;
        }
        if !hovered.is_empty() {
            let into = match (self.view.projects().is_empty(), self.drop_target_project()) {
                (true, _) => DropInto::Loose,
                (false, Some(_)) => DropInto::Project,
                (false, None) => DropInto::Ask,
            };
            paint_drop_overlay(ui, self.locale(), into, &hovered);
        }
        for file in dropped {
            self.handle_dropped_path(file.path().to_path_buf());
        }
    }

    pub(super) fn handle_dropped_path(&mut self, path: PathBuf) {
        match classify_drop(&path, !self.view.projects().is_empty()) {
            DropAction::Open => self.queue_open(path),
            DropAction::AddToProject => match self.drop_target_project() {
                Some(project) => self.queue_add_image(project, path),
                // MP-2: проект — выбор пользователя, не догадка и не отказ.
                None => self.ask_drop_target(path),
            },
        }
    }

    /// MP-1: проект, в который ляжет брошенный образ, — проект текущей
    /// вкладки или единственный открытый. `None` — открыто несколько, а
    /// текущая вкладка без проекта (или вкладок нет): выбор — догадка, и
    /// MP-2 спрашивает ([`Self::ask_drop_target`]).
    pub(super) fn drop_target_project(&self) -> Option<PathBuf> {
        let of_tab = self.view.current_tab().and_then(|id| self.view.project_of_tab(id));
        match (of_tab, self.view.projects()) {
            (Some(p), _) => Some(p.to_path_buf()),
            (None, [only]) => Some(only.path.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DropAction {
    Open,
    AddToProject,
}

fn is_vectre_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("vectre"))
        .unwrap_or(false)
}

pub(super) fn classify_drop(path: &Path, project_open: bool) -> DropAction {
    if is_vectre_path(path) {
        DropAction::Open
    } else if project_open {
        DropAction::AddToProject
    } else {
        DropAction::Open
    }
}

/// Куда ляжет брошенный образ — для подписи над окном.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropInto {
    /// Проектов нет — вкладка без проекта.
    Loose,
    /// В проект текущей вкладки или единственный открытый.
    Project,
    /// MP-2: открыто несколько, текущая вкладка без проекта — спросим.
    Ask,
}

fn paint_drop_overlay(ui: &Ui, locale: Locale, into: DropInto, hovered: &[egui::HoveredFile]) {
    let hint = if hovered.iter().any(|f| f.path.as_ref().is_some_and(|p| is_vectre_path(p))) {
        locale.t(Key::DropOpenProject)
    } else {
        match into {
            DropInto::Project => locale.t(Key::DropAddToProject),
            DropInto::Ask => locale.t(Key::DropAskProject),
            DropInto::Loose => locale.t(Key::DropOpen),
        }
    };
    let screen = ui.ctx().viewport_rect();
    egui::Area::new(egui::Id::unique("vect_drop_overlay"))
        .order(egui::Order::Foreground)
        .fixed_pos(screen.min)
        .show(ui.ctx(), |ui| {
            ui.painter().rect_filled(screen, 0.0, crate::theme::sem().scrim);
            let galley =
                ui.painter().layout_no_wrap(hint.to_owned(), FontId::proportional(18.0), ink());
            let pos = screen.center() - galley.size() * 0.5;
            ui.painter().galley(pos, galley, ink());
        });
}

/// Ключи диалогов App в [`crate::dialogs`].
pub(super) const DLG_OPEN: &str = "app.open";

pub(super) fn vectre_dialog(start: &Path) -> rfd::FileDialog {
    let mut dialog =
        rfd::FileDialog::new().set_title("VectRE").add_filter("VectRE project", &["vectre"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    dialog
}

/// «Открыть»: образы (тот же список, что у «Добавить файлы» хаба — BIN),
/// проект `.vectre`, все файлы.
pub(super) fn sample_dialog(start: &Path) -> rfd::FileDialog {
    crate::dialogs::image_dialog(start, &[("VectRE project", &["vectre"])])
}
