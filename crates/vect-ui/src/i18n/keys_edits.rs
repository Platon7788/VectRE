//! FIX-RN: отказы переименования пользователя и ответы «Сохранить» — каждый
//! со своей причиной (прежде часть путей молчала). Продолжение таблицы
//! `keys.rs` через `heap_keys!`: тот же формат `Имя => ("ru", "en")`.

/// Дописать строки этой темы (и `$more`) к таблице `$then!` вслед за
/// `heap_keys!`.
macro_rules! edit_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        heap_keys! { $then,
    /// F2 / двойной клик без выбранной функции.
    RenameNoFunction => (
        "Переименовать нечего: функция не выбрана — выберите её в списке «Функции» или в листинге, затем F2",
        "Nothing to rename: no function is selected — pick one in Functions or in the listing, then F2",
    ),
    /// Список функций вкладки ещё строится (или не загрузился).
    RenameWaitFunctions => (
        "Список функций ещё строится — переименование станет доступно, когда поиск функций закончится",
        "The function list is still being built — renaming works once function discovery finishes",
    ),
    /// Применение имени функции, которой в списке больше нет.
    RenameFunctionGone => (
        "Имя не применено: функции {addr} больше нет в списке (её сняли или список перестроился)",
        "The name was not applied: function {addr} is no longer in the list (removed or rebuilt)",
    ),
    /// `N` на адресе, который не начало функции.
    RenameNotFunctionStart => (
        "{addr} — не начало функции: имена ставятся функциям. «Сделать функцией» (P) на этом адресе, затем N",
        "{addr} is not a function start: names go on functions. Make function (P) here, then N",
    ),
    /// `N` на метке внутри функции.
    RenameInsideFunction => (
        "{addr} — метка внутри функции {func}: имена ставятся функциям. Переименуйте {func} (F2) или «Сделать функцией» (P) здесь, затем N",
        "{addr} is a label inside {func}: names go on functions. Rename {func} (F2) or Make function (P) here, then N",
    ),
    /// Пустое имя в диалоге у функции без своего имени.
    RenameEmptyNoop => (
        "Пустое имя: у функции нет своего имени — ничего не изменилось",
        "Empty name: the function has no name of its own — nothing changed",
    ),
    /// «Сохранить» без вкладки.
    SaveNoTab => (
        "Сохранять нечего: нет открытой вкладки",
        "Nothing to save: no tab is open",
    ),
    /// «Сохранить» на вкладке без проекта при открытом проекте.
    SaveScratchTab => (
        "«{name}» не в проекте «{project}»: индекс функций сохраняется только у образов проекта. Имена и комментарии этой вкладки пишутся в хранилище образца сразу, по каждой правке",
        "«{name}» is not in project «{project}»: the function index is saved only for project images. This tab's names and comments go to the sample store at once, edit by edit",
    ),
    /// «Сохранить» без отпечатка анализа этой сессии.
    SaveNoAnalysis => (
        "Индекс функций «{name}» не сохранён: у вкладки нет отпечатка анализа этой сессии — закройте и откройте её заново. Имена и комментарии уже в проекте",
        "The function index of «{name}» was not saved: the tab has no analysis stamp from this session — close and reopen it. Names and comments are already in the project",
    ),
    /// Подтверждение писателя после явного «Сохранить».
    SaveDoneIndex => (
        "Сохранено в «{project}»: индекс функций «{name}» — {n} функций. Имена и комментарии пишутся в проект сразу, по каждой правке",
        "Saved to «{project}»: the function index of «{name}» — {n} functions. Names and comments go to the project at once, edit by edit",
    ),
            $($($more)*)?
        }
    };
}
