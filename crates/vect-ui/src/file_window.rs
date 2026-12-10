//! Окно «Файл» вкладки (W1): сводка файла образа — хэши, Rich header,
//! строение, защиты и находки rdex. Строки те же, что печатают
//! `vectre triage` и MCP `triage` (`vect_image::triage::rows`), группами
//! по разделам, как отчёт прогона в окне «Выполнить функцию».
//!
//! Сводку считает задание пула (`Job::Triage`): файл читается заново и
//! сверяется с открытым образом. Считается один раз на вкладку — при
//! первом открытии окна; «Перечитать» просит снова. Отказ (дамп, регион,
//! другой файл по пути) показывается текстом вместо строк.

use vect_image::triage::rows::{Row, Section};

use crate::i18n::{Key, Locale};
use crate::windows::{WindowSpec, tool_window};

pub(crate) const FILE_WINDOW: WindowSpec =
    WindowSpec::sized([200.0, 130.0], [760.0, 520.0], [420.0, 200.0], [1800.0, 1400.0])
        .collapsible()
        .escape_closes();

/// Что окно знает о сводке.
#[derive(Debug, Default)]
pub(crate) enum FileData {
    /// Ещё не просили.
    #[default]
    Idle,
    /// Задание послано, ответа нет.
    Computing,
    /// Строки или текст отказа.
    Done(Result<Vec<Row>, String>),
}

/// Состояние окна «Файл» одной вкладки (живёт в `ImageTables`).
#[derive(Debug, Default)]
pub(crate) struct FileWindow {
    pub open: bool,
    /// Поднять окно наверх на следующем кадре.
    pub raise: bool,
    pub data: FileData,
}

/// Что окно знает об образе за кадр.
pub(crate) struct FileFrame<'a> {
    pub image_id: u64,
    pub title: &'a str,
    pub loc: Locale,
}

/// Id окна вкладки.
pub(crate) fn window_id(image_id: u64) -> (&'static str, u64) {
    ("vect_file_triage_v1", image_id)
}

/// Нарисовать окно «Файл» вкладки. Крестик опускает `win.open`; `true` —
/// пользователь просит перечитать файл.
pub(crate) fn show(ctx: &egui::Context, fr: &FileFrame<'_>, win: &mut FileWindow) -> bool {
    if !win.open {
        return false;
    }
    if std::mem::take(&mut win.raise) {
        egui_window::WindowPanel::bring_to_front(ctx, window_id(fr.image_id));
    }
    let mut open = true;
    let mut reread = false;
    tool_window(
        window_id(fr.image_id),
        fr.title,
        egui_icons::icons::ICON_DESCRIPTION,
        &mut open,
        FILE_WINDOW,
        fr.loc,
    )
    .show(ctx, |ui| reread = body(ui, fr.loc, &win.data));
    if !open {
        win.open = false;
    }
    reread
}

/// Тело окна: строка состояния и кнопка, затем разделы в прокрутке.
fn body(ui: &mut egui::Ui, loc: Locale, data: &FileData) -> bool {
    let mut reread = false;
    ui.horizontal(|ui| {
        let busy = matches!(data, FileData::Idle | FileData::Computing);
        if busy {
            ui.spinner();
            ui.weak(loc.t(Key::FileTriageLoading));
        }
        // Кнопка доступна и во время счёта: потерянный ответ (вкладка
        // переоткрыта под той же id) не оставит окно в «считается».
        if ui.button(loc.t(Key::FileTriageReread)).clicked() {
            reread = true;
        }
    });
    match data {
        FileData::Idle | FileData::Computing => {}
        FileData::Done(Err(why)) => {
            ui.separator();
            ui.label(loc.t(Key::FileTriageRefused).replace("{why}", why));
        }
        FileData::Done(Ok(rows)) => {
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("file-triage")
                .auto_shrink([false, false])
                .show(ui, |ui| sections(ui, loc, rows));
        }
    }
    reread
}

fn section_title(loc: Locale, section: Section) -> &'static str {
    loc.t(match section {
        Section::Identity => Key::FileSectionIdentity,
        Section::Build => Key::FileSectionBuild,
        Section::Structure => Key::FileSectionStructure,
        Section::Mitigations => Key::FileSectionMitigations,
        Section::Findings => Key::FileSectionFindings,
    })
}

/// Разделы без прокрутки (её содержимое ниже края не рисуется — тест
/// рисует разделы сам). Все разделы открыты сразу: сводка короткая.
fn sections(ui: &mut egui::Ui, loc: Locale, rows: &[Row]) {
    for section in Section::ALL {
        let in_section: Vec<&Row> = rows.iter().filter(|r| r.section == section).collect();
        if in_section.is_empty() {
            continue;
        }
        egui::CollapsingHeader::new(section_title(loc, section))
            .id_salt(section.name())
            .default_open(true)
            .show(ui, |ui| {
                let grid = egui::Grid::new(("file-triage-grid", section.name())).striped(true);
                grid.show(ui, |ui| {
                    for row in in_section {
                        ui.monospace(row.key);
                        ui.monospace(row.value.display());
                        ui.end_row();
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// Окно показывает каждую строку сводки, что печатают CLI и MCP, — на
    /// настоящем файле корпуса.
    #[test]
    fn every_triage_row_is_drawn() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-O2.exe");
        let image = vect_image::Image::open_path(&path).expect("corpus image opens");
        let rows = vect_image::triage::of_file(&image, &path).expect("triage of a PE file").rows();
        assert!(rows.len() > 20, "{} rows", rows.len());
        let ctx = egui::Context::default();
        let mut text = Vec::new();
        for _ in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1600.0, 4000.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| sections(ui, Locale::En, &rows));
            out.textures_delta.clear();
            text = out
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
        }
        for row in &rows {
            assert!(text.iter().any(|t| t == row.key), "key {}", row.key);
            assert!(text.iter().any(|t| *t == row.value.display()), "value of {}", row.key);
        }
        for section in Section::ALL {
            if rows.iter().any(|r| r.section == section) {
                let title = section_title(Locale::En, section);
                assert!(text.iter().any(|t| t == title), "section {title}");
            }
        }
    }
}
