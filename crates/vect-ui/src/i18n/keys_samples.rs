//! SCR-2: строки сохранённого анализа образца без проекта — «Сохранить» во
//! вкладке без проекта, хаб («есть сохранённый анализ», очистить, импорт в
//! проект и обратно). Продолжение таблицы `keys.rs` через `edit_keys!`: тот
//! же формат `Имя => ("ru", "en")`.

/// Дописать строки этой темы (и `$more`) к таблице `$then!` вслед за
/// `edit_keys!`.
macro_rules! sample_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        edit_keys! { $then,
    SaveNowSample => (
        "Сохранить список функций в хранилище образца (Ctrl+S)",
        "Save the function list to the sample store (Ctrl+S)",
    ),
    SaveHasUnsavedSample => (
        "Список функций не сохранён — сохранить в хранилище образца (Ctrl+S)",
        "The function list is not saved — save it to the sample store (Ctrl+S)",
    ),
    SaveDoneIndexSample => (
        "Сохранено в хранилище образца: индекс функций «{name}» — {n} функций. Имена, комментарии и «Сделать функцией» пишутся туда сразу, по каждой правке",
        "Saved to the sample store: the function index of «{name}» — {n} functions. Names, comments and Make function go there at once, edit by edit",
    ),
    /// Отметка строки хаба: у образца есть хранилище образца.
    HubStoredMark => ("сохранённый анализ", "saved analysis"),
    HubStoredTip => (
        "Сохранённый анализ без проекта: {path}",
        "Saved analysis without a project: {path}",
    ),
    HubImportStored => (
        "Импортировать сохранённый анализ",
        "Import the saved analysis",
    ),
    HubClearStored => ("Очистить сохранённый анализ…", "Clear the saved analysis…"),
    HubConfirmClearTitle => ("Очистить сохранённый анализ?", "Clear the saved analysis?"),
    HubConfirmClearBody => (
        "Сохранённый анализ «{name}» без проекта ({store}) будет удалён: имена, комментарии, «Сделать функцией», решения об областях и индекс функций этого образца вне проектов. Проекты не затрагиваются.",
        "The saved analysis of «{name}» without a project ({store}) will be deleted: names, comments, Make function, region decisions and the function index of this sample outside projects. Projects are not touched.",
    ),
    HubConfirmClear => ("Очистить", "Clear"),
    HubConfirmAnnotationsKept => (
        "Семплов уходит из проектов: {n}. Их имена функций, комментарии, «Сделать функцией» и решения об областях перейдут в сохранённый анализ образца без проекта; индекс функций в прежнем проекте будет потерян.",
        "Samples leaving projects: {n}. Their function names, comments, Make function and region decisions move into the sample's saved analysis without a project; the function index in the old project is lost.",
    ),
    KnowledgeImported => (
        "Сохранённый анализ перенесён в «{project}»: имён {names}, комментариев {comments}, «Сделать функцией» {seeds}, решений об областях {regions}, прочего {other}; бывшее в проекте не тронуто ({kept})",
        "The saved analysis went into «{project}»: {names} names, {comments} comments, {seeds} Make function, {regions} region decisions, {other} other; what the project had stays ({kept})",
    ),
    KnowledgeExported => (
        "Знания образца из «{project}» сохранены в его анализе без проекта: имён {names}, комментариев {comments}, «Сделать функцией» {seeds}, решений об областях {regions}, прочего {other}",
        "The sample's knowledge from «{project}» is kept in its analysis without a project: {names} names, {comments} comments, {seeds} Make function, {regions} region decisions, {other} other",
    ),
    KnowledgeExportedProject => (
        "Проект «{project}» — в корзине Windows; знания его образцов добавлены в их анализ без проекта: имён {names}, комментариев {comments}, «Сделать функцией» {seeds}, решений об областях {regions}, прочего {other}",
        "Project «{project}» is in the Windows Recycle Bin; its samples' knowledge was added to their analysis without a project: {names} names, {comments} comments, {seeds} Make function, {regions} region decisions, {other} other",
    ),
    /// Хвост тоста удалённого проекта: `kept > 0`.
    KnowledgeExportKept => (
        ". В анализе без проекта {samples} уже были другие значения ({kept}): они остались, а значения проекта — в его файле в корзине",
        ". The analysis without a project of {samples} already held other values ({kept}): they stay, and the project's values are in its file in the Recycle Bin",
    ),
    /// Хвост тоста: в хранилище указан другой PDB.
    KnowledgeOtherPdb => (
        ". Указанный в проекте PDB туда не записан: там уже другой",
        ". The PDB named in the project was not written there: another one is already named",
    ),
    KnowledgeNotCopied => (
        "Проект «{project}» — в корзине Windows. Часть имён и комментариев в анализ без проекта не попала ({err}): они есть только в файле проекта в корзине",
        "Project «{project}» is in the Windows Recycle Bin. Some names and comments did not get into the analysis without a project ({err}): they are only in the project file in the Recycle Bin",
    ),
    HubConfirmDeleteKept => (
        "Имена функций, комментарии и другие пометки его семплов добавятся в их сохранённый анализ без проекта; что там уже есть, не заменяется.",
        "Function names, comments and other notes on its samples are added to their saved analysis without a project; what is already there is not replaced.",
    ),
    HubConfirmDeleteNotCopied => (
        "Имена функций, комментарии и другие пометки его семплов останутся только в файле в корзине (каталог сохранённого анализа не задан).",
        "Function names, comments and other notes on its samples stay only in the file in the Recycle Bin (no saved-analysis folder is set).",
    ),
    KnowledgeFailed => (
        "Сохранённый анализ не перенесён: {err}",
        "The saved analysis was not moved: {err}",
    ),
    StoreCleared => ("Сохранённый анализ образца удалён", "The sample's saved analysis is deleted"),
    StoreClearOpenTab => (
        "«{name}» открыт вкладкой без проекта — закройте её, затем очистите сохранённый анализ",
        "«{name}» is open in a tab without a project — close it, then clear the saved analysis",
    ),
    /// CAS-1: блок Настроек «Кэш анализа».
    SettingsCache => ("Кэш анализа", "Analysis cache"),
    SettingsCacheOn => (
        "Повторное открытие образца — без пересчёта (кэш производного анализа)",
        "Reopen a sample without recomputing (derived-analysis cache)",
    ),
    SettingsCacheAuto => ("Предел по умолчанию: {gib} ГиБ", "Default limit: {gib} GiB"),
    SettingsCacheCap => ("Предел размера кэша, ГиБ", "Cache size limit, GiB"),
    SettingsCacheHint => (
        "Список функций, CFG, сигнатуры, строки, отпечатки и последние декомпиляции образца лежат в {path}. Ключ — содержимое образца, его семена и области, PDB и сборка VectRE: ответ с кэшем тот же, что без него, а после обновления VectRE кэш строится заново. Меньше 2 ГБ свободно на томе — кэш не пишется; сверх предела уходят давно не открытые образцы. Смена — для вкладок, открытых после неё.",
        "The function list, CFGs, signatures, strings, fingerprints and the latest decompilations of a sample live in {path}. The key is the sample's contents, its seeds and regions, the PDB and the VectRE build: an answer from the cache is the same as without it, and after a VectRE update the cache is rebuilt. Below 2 GB free on the volume the cache is not written; past the limit, samples not opened for longest go first. A change applies to tabs opened after it.",
    ),
    /// Блок Настроек «Дампы»: файлы модулей с диска.
    SettingsDumps => ("Дампы", "Dumps"),
    SettingsModuleFilesOn => (
        "Читать файлы модулей и PDB с этого компьютера",
        "Read module files and PDBs from this computer",
    ),
    SettingsModuleFilesHint => (
        "Модули, чьих страниц нет в дампе (MiniDumpNormal), читаются из их файлов: по пути, записанному в дампе (только с буквой диска, сетевые пути — нет), и из локальных папок _NT_SYMBOL_PATH. Файл берётся, только если это тот самый модуль (время сборки, размер образа, RSDS); файлы только читаются. Без этого у таких модулей нет кода, экспортов и стеков дальше первого кадра. PDB образа, которого нет рядом с файлом, ищется там же: по пути, записанному компоновщиком, и в локальных хранилищах _NT_SYMBOL_PATH; берётся только PDB с тем же GUID и age. Для модулей самой Windows недостающий PDB скачивается с сервера символов Microsoft (для остальных — нет: запрос назвал бы серверу образец). Выключите для работы офлайн. Смена — для образов, открытых после неё.",
        "Modules whose pages the dump does not hold (MiniDumpNormal) are read from their files: at the path the dump recorded (drive paths only, no network paths) and in the local folders of _NT_SYMBOL_PATH. A file is taken only if it is that very module (build time, image size, RSDS); files are only read. Without this such modules have no code, exports or stacks past the first frame. An image's PDB that is not next to the file is looked for the same way: at the path the linker recorded and in the local stores of _NT_SYMBOL_PATH; only a PDB with the same GUID and age is taken. For the modules of Windows itself a missing PDB is downloaded from the Microsoft symbol server (not for other images: the request would name the sample to the server). Turn it off to work offline. A change applies to images opened after it.",
    ),
    /// CAS-1: строка состояния — кэш образа текущей вкладки не служит.
    StatusCacheLowSpace => ("кэш анализа не пишется: на томе меньше 2 ГБ", "analysis cache not written: under 2 GB free"),
    StatusCacheMismatch => (
        "кэш анализа выключен для образа: самопроверка разошлась ({path})",
        "analysis cache off for this image: the self-check disagreed ({path})",
    ),
    StatusCacheUnavailable => ("кэш анализа недоступен: {err}", "analysis cache unavailable: {err}"),
            $($($more)*)?
        }
    };
}
