//! Строки окон, вкладок образцов и подтверждений их закрытия, черновиков
//! прерванных редакторов. Продолжение таблицы `keys.rs`: тот же формат
//! `Имя => ("ru", "en")`, те же варианты [`super::Key`].

/// Дописать строки этой темы (и `$more` — строки следующей темы) к таблице
/// `$then!` (`main_keys!` в `keys.rs`).
macro_rules! window_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        $then! {
    /// UI-2 (UI-TB): меню редких окон на панели инструментов.
    ToolbarWindows => ("Окна", "Windows"),
    ToolbarWindowsTip => (
        "Остальные окна: импорты, экспорты, диагностики, отладка, поиск, консоль",
        "More windows: imports, exports, diagnostics, debug, search, console",
    ),
    /// UI-M1: главное меню в заголовке окна (`app/main_menu.rs`).
    MenuFile => ("Файл", "File"),
    MenuEdit => ("Правка", "Edit"),
    MenuNavigate => ("Переход", "Navigate"),
    MenuView => ("Вид", "View"),
    /// Доступное имя кнопки «…», куда уходят не влезшие меню.
    MenuMore => ("Ещё", "More"),
    MenuProjects => ("Проекты…", "Projects…"),
    MenuSave => ("Сохранить", "Save"),
    MenuSaveAll => ("Сохранить всё", "Save all"),
    MenuReload => ("Перечитать имена и комментарии", "Reload names and comments"),
    MenuSettings => ("Настройки…", "Settings…"),
    MenuRename => ("Переименовать функцию", "Rename function"),
    /// Ctrl+K — палитра команд (`app/palette.rs`): пункты главного меню и
    /// вкладки образцов в одном списке с фильтром.
    PaletteTitle => ("Команды", "Commands"),
    PalettePlaceholder => ("Команда или вкладка…", "Command or tab…"),
    PaletteEmpty => ("Нет совпадений «{}»", "No matches for “{}”"),
    PaletteHint => (
        "Up/Down: выбор   Enter: выполнить   Esc: сброс, закрыть",
        "Up/Down: pick   Enter: run   Esc: clear, close",
    ),
    PaletteRecent => ("Недавние", "Recent"),
    PaletteTabs => ("Вкладки", "Tabs"),
    CloseTabTitle => ("Закрыть вкладку", "Close tab"),
    CloseTabBody => ("Закрыть эту вкладку семпла?", "Close this sample tab?"),
    CloseTabDirtyBody => (
        "Есть несохранённые данные. Сохранить индекс функций в проект перед закрытием?",
        "There are unsaved changes. Save the function index to the project before closing?",
    ),
    CloseTabSave => ("Сохранить", "Save"),
    CloseTabDiscard => ("Не сохранять", "Don't save"),
    CloseTabConfirm => ("Закрыть", "Close"),
    /// Несколько вкладок разом (меню вкладки: остальные, справа).
    CloseTabsTitle => ("Закрыть вкладки", "Close tabs"),
    CloseTabsBody => ("Закрыть вкладки: {n}?", "Close {n} tabs?"),
    CloseTabsDirtyBody => (
        "Закрыть вкладки: {n}. Несохранённый индекс функций у {dirty} из них — сохранить его в проект перед закрытием?",
        "Close {n} tabs? {dirty} of them have an unsaved function index — save it to the project before closing?",
    ),
    /// Меню вкладки образца (правый клик).
    TabMenuCloseOthers => ("Закрыть остальные", "Close others"),
    TabMenuCloseRight => ("Закрыть вкладки справа", "Close tabs to the right"),
    TabMenuCopyPath => ("Копировать путь", "Copy path"),
    /// Подписи AccessKit полосы вкладок (крестик — `CloseTabTitle`).
    TabsAdd => ("Новая вкладка", "New tab"),
    TabsOverflow => ("Все вкладки", "All tabs"),
    /// Подписи AccessKit кнопок заголовка инструментальных окон.
    WindowClose => ("Закрыть", "Close"),
    WindowActions => ("Действия окна", "Window actions"),
    WindowCollapse => ("Свернуть", "Collapse"),
    WindowExpand => ("Развернуть", "Expand"),
    WindowMaximize => ("Во весь экран", "Maximize"),
    WindowRestore => ("Восстановить размер", "Restore size"),
    /// Окно черновиков прерванных редакторов листинга и C.
    RecoveryTitle => ("Сохранённый черновик", "Recovered draft"),
    RecoveryWhere => ("Образ {image} · {pane}", "Image {image} · {pane}"),
    RecoverySavedDrafts => ("Сохранено черновиков: {count}", "Saved drafts: {count}"),
    RecoveryAddress => ("Адрес: {addr}", "Address: {addr}"),
    RecoveryNotApplied => (
        "Текст не применён. Копирование сохраняет черновик целиком.",
        "Text has not been applied. Copy preserves the entire draft.",
    ),
    RecoveryCopy => ("Копировать черновик", "Copy draft"),
    RecoveryApply => ("Применить", "Apply"),
    RecoveryApplyDisabled => (
        "Образ, права или исходный текст изменились; скопируйте черновик.",
        "Image, permission or original text changed; copy the draft instead.",
    ),
    RecoveryApplyFailed => (
        "Черновик не применён и остаётся в очереди: {why}",
        "Draft not applied, it stays in the queue: {why}",
    ),
    RecoveryNotAccepted => (
        "Правка не принята (метка блока или текст не изменился).",
        "The edit was not accepted (block label, or the text did not change).",
    ),
    RecoveryDiscard => ("Удалить черновик", "Discard draft"),
    RecoveryNext => ("Следующий", "Next"),
    RecoveryWhyTargetMissing => ("Исходная строка исчезла", "Original row is missing"),
    RecoveryWhyIdentityChanged => ("Документ или строка изменились", "Document or row changed"),
    RecoveryWhyTextConflict => ("Исходный текст изменился", "Original text changed"),
    RecoveryWhyPermissionDenied => ("Правка больше не разрешена", "Editing is no longer allowed"),
    RecoveryWhyAmbiguousTarget => ("Исходная строка неоднозначна", "Original row is ambiguous"),
    RecoveryWhyOffscreen =>
        ("Редактор вышел за видимую область", "Editor moved outside the visible area"),
    RecoveryWhyDataChanged => ("Данные изменились во время кадра", "Data changed during the frame"),
    ConfirmExitDrafts => (
        "Неприменённые черновики будут потеряны при выходе. Отмените выход, чтобы скопировать или применить их.",
        "Unapplied drafts will be lost on exit. Cancel to copy or apply them.",
    ),
    // W1: окно «Файл» — сводка файла образа (`vect_image::triage`).
    PaneFile => ("Файл", "File"),
    FileWindowTitle => ("Файл — {name}", "File — {name}"),
    FileTriageLoading => ("файл читается и сверяется…", "reading and checking the file…"),
    FileTriageRefused => ("Сводки нет: {why}", "No triage: {why}"),
    FileTriageReread => ("Перечитать", "Read again"),
    FileSectionIdentity => ("Опознание", "Identity"),
    FileSectionBuild => ("Сборка (Rich header)", "Build (Rich header)"),
    FileSectionStructure => ("Строение", "Structure"),
    FileSectionMitigations => ("Защиты", "Mitigations"),
    FileSectionFindings => ("Находки rdex", "rdex findings"),
        $($($more)*)?
        }
    };
}
