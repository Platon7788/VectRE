//! UI-4: строки таблиц на компонентах — подсказка глобала с типом (F21),
//! копирование «Строк» и «Диагностик», окна «Конфликты», «Сессии» и
//! «Отладка». Продолжение таблицы `keys.rs` через `notice_keys!`: тот же
//! формат `Имя => ("ru", "en")`.

/// Дописать строки этой темы к таблице `$then!` вслед за `notice_keys!`.
macro_rules! table_keys {
    ($then:ident) => {
        notice_keys! { $then,
        /// F21 → UI-4: подсказка строки глобала или структуры из карты данных.
        TypedKindGlobal => ("глобал", "global"),
        TypedKindStructure => ("структура", "structure"),
        TypedTierProven => ("доказано", "proven"),
        TypedTierInferred => ("выведено", "inferred"),
        TypedTierCandidate => ("кандидат", "candidate"),
        TypedTipName => ("имя", "name"),
        TypedTipFromArtifact => ("из артефакта", "artifact"),
        TypedTipFromConvention => ("соглашение MSVC CRT", "MSVC CRT convention"),
        TypedTipProof => ("доказательство rdex", "rdex proof"),
        TypedTipValue => ("значение", "value"),
        /// Подписи мест уведомлений (UI-4).
        SurfaceStrings => ("Строки", "Strings"),
        SurfaceDiagnostics => ("Диагностики", "Diagnostics"),
        SurfaceConflicts => ("Конфликты", "Conflicts"),
        SurfaceSessions => ("Сессии", "Sessions"),
        SurfaceDebug => ("Отладка", "Debug"),
        /// Копирование своей формы: в буфере начало, дальше предел.
        NoticeCopyTruncated => (
            "скопировано {n} из {total} — превышен предел ({what})",
            "copied {n} of {total} — limit exceeded ({what})",
        ),
        /// «Строки»: подменю копирования выделенных строк (UI-4).
        StringsCopyAs => ("Копировать как…", "Copy as…"),
        StringsCopyAsText => ("Текст", "Text"),
        StringsCopyAsAddrText => ("Адрес ⇥ текст", "Address ⇥ text"),
        StringsCopyAsAddr => ("Адрес", "Address"),
        StringsCopyAsRow => ("Строку таблицы (TSV с заголовком)", "Table row (TSV with header)"),
        StringsCopyAsC => ("Литерал C", "C literal"),
        StringsCopyAsHex => ("Байты (hex)", "Bytes (hex)"),
        StringsBytesUnknown => (
            "байты строки {detail} не восстановить из текста — не скопировано",
            "the bytes of the string at {detail} cannot be rebuilt from its text — not copied",
        ),
        /// Общий счёт отфильтрованной таблицы (`vtable::shown_of`).
        TableShownOf => ("{shown} из {total}", "{shown} of {total}"),
            }
    };
}
