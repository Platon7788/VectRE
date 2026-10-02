//! Файлы извне: перетаскивание, диалоги открытия.

use std::path::{Path, PathBuf};

use egui::{Color32, FontId, Ui};

use crate::i18n::{Key, Locale};
use crate::theme::ink;

use super::App;

impl App {
    /// egui-winit already maps OS drag-drop into `raw.dropped_files` /
    /// `hovered_files`. One policy for the whole shell:
    /// - `.vectre` → open that project
    /// - image + project open → persist via `AddImage`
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
            paint_drop_overlay(ui, self.locale(), self.view.project_path().is_some(), &hovered);
        }
        for file in dropped {
            self.handle_dropped_path(file.path().to_path_buf());
        }
    }

    pub(super) fn handle_dropped_path(&mut self, path: PathBuf) {
        match classify_drop(&path, self.view.project_path().is_some()) {
            DropAction::Open => self.queue_open(path),
            DropAction::AddToProject => {
                if let Some(project) = self.view.project_path().map(Path::to_path_buf) {
                    self.queue_add_image(project, path);
                } else {
                    self.queue_open(path);
                }
            }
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

fn paint_drop_overlay(ui: &Ui, locale: Locale, project_open: bool, hovered: &[egui::HoveredFile]) {
    let hint = if hovered.iter().any(|f| f.path.as_ref().is_some_and(|p| is_vectre_path(p))) {
        locale.t(Key::DropOpenProject)
    } else if project_open {
        locale.t(Key::DropAddToProject)
    } else {
        locale.t(Key::DropOpen)
    };
    let screen = ui.ctx().viewport_rect();
    egui::Area::new(egui::Id::new("vect_drop_overlay"))
        .order(egui::Order::Foreground)
        .fixed_pos(screen.min)
        .show(ui.ctx(), |ui| {
            ui.painter().rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(20, 24, 32, 160));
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

pub(super) fn sample_dialog(start: &Path) -> rfd::FileDialog {
    let mut dialog = rfd::FileDialog::new()
        .set_title("VectRE")
        .add_filter("Images", &["exe", "dll", "sys", "dmp", "bin"])
        .add_filter("VectRE project", &["vectre"])
        .add_filter("All", &["*"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    dialog
}
