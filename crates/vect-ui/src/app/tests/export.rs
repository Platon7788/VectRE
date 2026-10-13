//! UI-6: «Экспорт…» таблиц в файл — что видит пользователь (фильтр,
//! сортировка, все строки), отмена и смена данных, кнопка в тосте копии.
//!
//! Один тест на сценарии с диалогом: ключ диалога экспорта общий, ответы
//! [`crate::dialogs::answer_next`] не должны пересекаться между потоками.

use super::*;
use crate::export::{Table, Target};
use crate::notice::{CopyLimit, Notice, NoticeAction, Surface};

fn named(n: u64, name: &str) -> crate::view::FunctionRow {
    crate::view::FunctionRow::folded(0x1400_0000 + n * 0x1000, 0x1400_0000, Some(name), None)
}

fn app_with_rows() -> App {
    let mut app = shell_app();
    app.view.set_functions(
        crate::SCRATCH_IMAGE_ID,
        vec![
            named(1, "alpha"),
            named(2, "beta"),
            named(3, "gamma=1"),
            named(4, "alpine"),
            named(5, "zeta"),
        ],
        None,
    );
    app
}

/// Кадры, пока экспорт идёт (с пределом по времени, а не по числу кадров:
/// под нагрузкой полного прогона тестов поток экспорта получает процессор
/// не сразу, и 2000 кадров по 1 мс не хватало).
fn frames_until_done(app: &mut App, ctx: &egui::Context) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        let _ = frame(app, ctx);
        if !app.export_running() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    panic!("the export did not finish");
}

const FUNCTIONS: Target = Target { image_id: crate::SCRATCH_IMAGE_ID, table: Table::Functions };

#[test]
fn exports_follow_the_view_and_stop_honestly() {
    let dir = vect_perf::app_dir::for_tests();
    let ctx = shell_ctx();

    // 1. Фильтр «al» и сортировка по имени ↓ — в файле ровно это, все строки.
    let mut app = app_with_rows();
    app.function_filter = "al".into();
    let _ = frame(&mut app, &ctx);
    app.tables
        .get_mut(&crate::SCRATCH_IMAGE_ID)
        .unwrap()
        .functions
        .set_sort(Some((crate::vtable::FN_COL_NAME, false)));
    let _ = frame(&mut app, &ctx);
    let path = dir.join("functions.csv");
    crate::dialogs::answer_next(super::super::export::DLG_EXPORT, vec![path.clone()]);
    crate::export::ui::request(&ctx, FUNCTIONS);
    frames_until_done(&mut app, &ctx);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; toasts: {:?}", path.display(), app.toasts.texts()));
    let lines: Vec<&str> = text.split("\r\n").collect();
    assert!(lines[0].starts_with('\u{FEFF}'), "CSV starts with the BOM");
    assert_eq!(lines[0].trim_start_matches('\u{FEFF}'), "ИМЯ,Старт");
    assert_eq!(&lines[1..3], ["alpine,0000000014004000", "alpha,0000000014001000"]);
    assert_eq!(lines.len(), 4, "two rows + header + the final CRLF: {lines:?}");
    let toast = app.toasts.texts().join("\n");
    assert!(toast.contains("2 строк, CSV"), "the result is told: {toast}");

    // 2. TSV по расширению: без BOM, LF; «=» не в начале ячейки — не формула.
    let mut app = app_with_rows();
    app.function_filter = "gamma".into();
    let _ = frame(&mut app, &ctx);
    let path = dir.join("functions.tsv");
    crate::dialogs::answer_next(super::super::export::DLG_EXPORT, vec![path.clone()]);
    app.request_export(&ctx, FUNCTIONS);
    frames_until_done(&mut app, &ctx);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; toasts: {:?}", path.display(), app.toasts.texts()));
    assert_eq!(text, "ИМЯ\tСтарт\ngamma=1\t0000000014003000\n");

    // 3. «Отмена» в диалоге — ни файла, ни уведомления.
    let mut app = app_with_rows();
    let _ = frame(&mut app, &ctx);
    crate::dialogs::answer_next(super::super::export::DLG_EXPORT, Vec::new());
    app.request_export(&ctx, FUNCTIONS);
    let _ = frame(&mut app, &ctx);
    assert!(!app.export_running());
    assert!(app.toasts.texts().is_empty(), "a cancelled dialog is the user's own choice");

    // 4. Список функций сменился во время экспорта — файла нет, причина в
    // тосте. Строк много: экспорт не успевает за один кадр.
    let mut app = shell_app();
    let many: Vec<_> = (1..=200_000u64).map(|i| named(i, &format!("f{i}"))).collect();
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, many, None);
    let _ = frame(&mut app, &ctx);
    let path = dir.join("changed.csv");
    crate::dialogs::answer_next(super::super::export::DLG_EXPORT, vec![path.clone()]);
    app.request_export(&ctx, FUNCTIONS);
    let _ = frame(&mut app, &ctx);
    assert!(app.export_running(), "200k rows take more than one frame");
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![named(1, "other")], None);
    frames_until_done(&mut app, &ctx);
    assert!(!path.exists(), "no half-written file");
    let toast = app.toasts.texts().join("\n");
    assert!(toast.contains("таблица изменилась во время экспорта"), "{toast}");

    // 5. Второй экспорт, пока идёт первый, — отказ с причиной.
    let mut app = shell_app();
    let many: Vec<_> = (1..=200_000u64).map(|i| named(i, &format!("f{i}"))).collect();
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, many, None);
    let _ = frame(&mut app, &ctx);
    let path = dir.join("busy.csv");
    crate::dialogs::answer_next(super::super::export::DLG_EXPORT, vec![path.clone()]);
    app.request_export(&ctx, FUNCTIONS);
    let _ = frame(&mut app, &ctx);
    app.request_export(&ctx, FUNCTIONS);
    assert!(app.toasts.texts().join("\n").contains("уже идёт экспорт"));
    frames_until_done(&mut app, &ctx);
    let rows = std::fs::read_to_string(&path).expect("the file").lines().count();
    assert_eq!(rows, 200_001, "the first export still finished in full");
}

/// «скопировано N из M» и «не скопировано» — с кнопкой «Экспортировать всё
/// в файл…» той же таблицы; у мест без таблицы-экспорта кнопки нет.
#[test]
fn a_bounded_copy_toast_offers_the_export_of_its_table() {
    let mut app = app_with_rows();
    let truncated = Notice::CopyTruncated {
        surface: Surface::Strings,
        limit: CopyLimit::Rows,
        copied: 10,
        total: Some(100),
    };
    app.notify(&truncated);
    assert_eq!(app.toasts.action_labels(), ["Экспортировать всё в файл…"]);
    let rejected = Notice::CopyRejected {
        surface: Surface::Functions,
        limit: CopyLimit::Bytes,
        max: 1,
        required: 2,
    };
    app.notify(&rejected);
    assert_eq!(app.toasts.action_labels().len(), 2);
    let console = Notice::CopyRejected {
        surface: Surface::Console,
        limit: CopyLimit::Bytes,
        max: 1,
        required: 2,
    };
    app.notify(&console);
    assert_eq!(app.toasts.action_labels().len(), 2, "the console has no table export");
    // Кнопка ставит запрос; диалог откроет кадр.
    app.notice_action(NoticeAction::ExportAll(FUNCTIONS));
    assert_eq!(app.export.asked, [FUNCTIONS]);
}
