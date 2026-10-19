//! UI-4: строки таблиц на компонентах — подсказка глобала с типом (F21),
//! копирование «Строк» и «Диагностик», окна «Конфликты», «Сессии» и
//! «Отладка». Продолжение таблицы `keys.rs` через `notice_keys!`: тот же
//! формат `Имя => ("ru", "en")`.

/// Дописать строки этой темы к таблице `$then!` вслед за `export_keys!`.
macro_rules! table_keys {
    ($then:ident) => {
        export_keys! { $then,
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
        /// То же, когда копию остановил предел просмотра строк и «из
        /// скольких» не считалось (`CopyTruncated::total == None`).
        NoticeCopyTruncatedOfMany => (
            "скопировано {n} из многих — превышен предел ({what})",
            "copied {n} of many — limit exceeded ({what})",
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
        /// «Сессии» канала MCP консоли (UI-4).
        SessionsSummary => (
            "живых {live} · закрытых хранится {closed} · отказов на пределе {refused}",
            "{live} live · {closed} closed kept · {refused} refused at the limit",
        ),
        SessionColId => ("Сессия", "Session"),
        SessionColWho => ("Кто", "Who"),
        SessionColClient => ("Клиент", "Client"),
        SessionColCalls => ("Вызовов", "Calls"),
        SessionColInFlight => ("В полёте", "In flight"),
        SessionColState => ("Состояние", "State"),
        SessionColWhen => ("Когда", "When"),
        SessionColWhy => ("Причина", "Reason"),
        SessionLive => ("живая", "live"),
        SessionClosed => ("закрыта", "closed"),
        SessionWhyDeleted => ("закрыта клиентом", "closed by the client"),
        SessionWhyEnded => ("транспорт закрыт", "transport ended"),
        SessionWhyIdle => ("простой", "idle"),
        SessionWhyOneShotIdle => ("простой разовой", "one-shot idle"),
        SessionWhyEvicted => ("вытеснена на пределе", "evicted at the limit"),
        SessionWhyShutdown => ("сервер остановлен", "server shut down"),
        /// «Конфликты» панели агентов (UI-4).
        ConflictColImage => ("Образ", "Image"),
        ConflictColLast => ("Последнее значение", "Last value"),
        ConflictColWho => ("Кто правил", "Changed by"),
        /// «Отладка» (минидамп): колонки и поля (UI-4).
        DebugColField => ("Поле", "Field"),
        DebugColValue => ("Значение", "Value"),
        DebugFieldCode => ("Код", "Code"),
        DebugFieldAddress => ("Адрес", "Address"),
        DebugFieldThread => ("Нить", "Thread"),
        DebugFieldFlags => ("Флаги", "Flags"),
        DebugFieldParams => ("Параметры", "Parameters"),
        DebugContinuable => ("продолжаемое", "continuable"),
        DebugNoncontinuable => ("непродолжаемое", "noncontinuable"),
        DebugJumpTip => ("Enter или двойной клик — в листинг", "Enter or double-click — to the listing"),
        DebugColHandle => ("Дескриптор", "Handle"),
        DebugColAccess => ("Доступ", "Access"),
        DebugColAttrs => ("Атрибуты", "Attributes"),
        DebugColName => ("Имя", "Name"),
        DebugColBase => ("База", "Base"),
        DebugColSize => ("Размер", "Size"),
        DebugColEvidence => ("Признак", "Evidence"),
        DebugColBytes => ("Байты", "Bytes"),
        DebugColThreadFrame => ("Нить / кадр", "Thread / frame"),
        DebugColRip => ("RIP", "RIP"),
        DebugColSymbol => ("Модуль!функция", "Module!function"),
        DebugNoName => ("(без имени)", "(no name)"),
        /// RGN-1: регионы папки дампа (паспорт `SnapshotInfo`) и модули,
        /// которых в её адресном пространстве нет.
        DebugRegionsHeader => ("Регионы папки", "Folder regions"),
        DebugNoRegions => (
            "Регионов нет — образ не папка дампа регионов",
            "No regions — the image is not a dump folder",
        ),
        DebugSkippedHeader => ("Пропущенные модули", "Skipped modules"),
        DebugNoSkipped => ("Пропущенных модулей нет", "No skipped modules"),
        DebugColProt => ("Права", "Protection"),
        DebugColCategory => ("Категория?", "Category?"),
        DebugColHints => ("Подсказки дампера", "Dumper hints"),
        DebugColMapped => ("Отображено", "Mapped"),
        DebugColFile => ("Файл", "File"),
        DebugColReason => ("Причина", "Reason"),
        DebugHintTip => (
            "Подсказка дампера, не факт: VectRE её не проверял",
            "The dumper's hint, not a fact: VectRE has not checked it",
        ),
        /// Общий счёт отфильтрованной таблицы (`vtable::shown_of`).
        TableShownOf => ("{shown} из {total}", "{shown} of {total}"),
        /// Подсказка кнопки очистки поля фильтра (`filter_bar` крейта).
        TableFilterClear => ("Очистить фильтр", "Clear filter"),
        /// STR-2: колонка окна «Строки» — чем найдена строка.
        ColFoundBy => ("Найдена", "Found by"),
        StringsFoundByScan => ("скан", "scan"),
        StringsFoundByRef => ("ссылка", "reference"),
            }
    };
}
