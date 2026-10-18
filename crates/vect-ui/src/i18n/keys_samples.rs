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
            $($($more)*)?
        }
    };
}
