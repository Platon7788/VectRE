//! UI-6: строки экспорта таблиц в файл ([`crate::export`]). Продолжение
//! таблицы `keys.rs` через `edit_keys!`: тот же формат `Имя => ("ru", "en")`.

/// Дописать строки этой темы (и `$more`) к таблице `$then!` вслед за
/// `place_keys!`.
macro_rules! export_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        place_keys! { $then,
    /// Пункт меню и кнопка окна.
    ExportMenu => ("Экспорт…", "Export…"),
    ExportTip => (
        "Вся таблица в файл: все строки под фильтром в порядке сортировки, видимые колонки, полный текст ячеек. CSV (UTF-8 с BOM — для Excel) или TSV (UTF-8, для скриптов) — по расширению в диалоге.",
        "The whole table to a file: every row under the filter in sort order, the visible columns, full cell text. CSV (UTF-8 with BOM — for Excel) or TSV (UTF-8, for scripts) — by the extension in the dialog.",
    ),
    /// Кнопка тоста «скопировано N из M».
    ExportAll => ("Экспортировать всё в файл…", "Export everything to a file…"),
    ExportProgress => ("Экспорт «{what}»: {done} из {total}", "Exporting «{what}»: {done} of {total}"),
    ExportFlushing => ("Экспорт «{what}»: запись на диск…", "Exporting «{what}»: writing to disk…"),
    ExportCancel => ("Отменить", "Cancel"),
    ExportDone => ("экспортировано: {detail}", "exported: {detail}"),
    ExportRows => ("{rows} строк, {format} → {path}", "{rows} rows, {format} → {path}"),
    ExportCancelled => ("экспорт отменён — файл {detail} не записан", "export cancelled — {detail} not written"),
    ExportChanged => (
        "таблица изменилась во время экспорта — файл {detail} не записан; запустите экспорт снова",
        "the table changed during the export — {detail} not written; start the export again",
    ),
    ExportGone => (
        "вкладка закрыта — экспорт остановлен, файл {detail} не записан",
        "the tab was closed — export stopped, {detail} not written",
    ),
    ExportBusy => (
        "уже идёт экспорт «{detail}» — дождитесь конца или отмените его",
        "an export of «{detail}» is running — wait for it or cancel it",
    ),
    ExportNotReady => (
        "таблица «{detail}» ещё не показана или считает порядок — откройте её и повторите экспорт",
        "the «{detail}» table is not shown yet or is still ordering — open it and export again",
    ),
    ColLibrary => ("Библиотека", "Library"),
            $($($more)*)?
        }
    };
}
