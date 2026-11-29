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
        "Сохранённый анализ перенесён в «{project}»: имён {names}, комментариев {comments}, «Сделать функцией» {seeds}, решений об областях {regions}; бывшее в проекте не тронуто ({kept})",
        "The saved analysis went into «{project}»: {names} names, {comments} comments, {seeds} Make function, {regions} region decisions; what the project had stays ({kept})",
    ),
    KnowledgeExported => (
        "Знания образца из «{project}» сохранены в его анализе без проекта: имён {names}, комментариев {comments}, «Сделать функцией» {seeds}, решений об областях {regions}",
        "The sample's knowledge from «{project}» is kept in its analysis without a project: {names} names, {comments} comments, {seeds} Make function, {regions} region decisions",
    ),
    /// Хвост тоста переноса в хранилище: `kept > 0`.
    KnowledgeExportKept => (
        "; по адресам: {kept} — в анализе без проекта уже были другие значения, они не заменены значениями проекта",
        "; at {kept} address(es) the analysis without a project already held other values — they were not replaced by the project's",
    ),
    KnowledgeExportedProject => (
        "Проект «{project}» удаляется — знания его образцов сохранены в их анализе без проекта: имён {names}, комментариев {comments}, «Сделать функцией» {seeds}, решений об областях {regions}",
        "Project «{project}» is being deleted — its samples' knowledge is kept in their analysis without a project: {names} names, {comments} comments, {seeds} Make function, {regions} region decisions",
    ),
    HubConfirmDeleteKept => (
        "Имена функций, комментарии, «Сделать функцией» и решения об областях его семплов перейдут в их сохранённый анализ без проекта; индекс функций проекта будет потерян.",
        "Its samples' function names, comments, Make function and region decisions move into their saved analysis without a project; the project's function index is lost.",
    ),
    HubConfirmDeleteLost => (
        "Имена функций, комментарии и индекс его семплов будут потеряны вместе с файлом (каталог сохранённого анализа не задан).",
        "Its samples' function names, comments and index are lost with the file (no saved-analysis folder is set).",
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
