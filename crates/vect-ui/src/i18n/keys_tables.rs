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
            }
    };
}
