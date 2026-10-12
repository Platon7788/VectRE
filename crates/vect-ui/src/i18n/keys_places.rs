//! APPDIR: где лежат файлы — раздел «Где лежат файлы» в Настройки → Проекты,
//! тосты переезда каталога приложения и первого хранилища образца.
//! Продолжение таблицы `keys.rs` через `edit_keys!`: тот же формат
//! `Имя => ("ru", "en")`.

/// Дописать строки этой темы (и `$more`) к таблице `$then!` вслед за
/// `edit_keys!`.
macro_rules! place_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        edit_keys! { $then,
    SettingsPlaces => ("Где лежат файлы", "Where files live"),
    SettingsAppDir => ("Каталог приложения", "App directory"),
    SettingsAppDirHint => (
        "Настройки (VectRE.app), locations.txt, реестр свободных образцов, ключи агентов, журналы (logs\\), крошки сторожа. Один у GUI, vectre-mcp и vectre из одной папки. Переменная VECTRE_APP_DIR задаёт свой.",
        "Settings (VectRE.app), locations.txt, the free-samples registry, agent keys, logs (logs\\), governor crumbs. Shared by the GUI, vectre-mcp and vectre from one folder. The VECTRE_APP_DIR variable sets another.",
    ),
    AppDirFromEnv => ("задан переменной VECTRE_APP_DIR", "set by the VECTRE_APP_DIR variable"),
    AppDirFromExe => ("рядом с программой (переносная установка)", "next to the program (portable)"),
    AppDirFromLocal => (
        "%LOCALAPPDATA%\\VectRE — в папку программы писать нельзя",
        "%LOCALAPPDATA%\\VectRE — the program's folder is not writable",
    ),
    SettingsSamplesDir => ("Анализ образцов без проекта", "Analysis of samples without a project"),
    SettingsSamplesDirHint => (
        "<каталог артефактов>\\samples\\<2 знака>\\<sha256>.vectre — файл образца создаётся первой правкой (имя, комментарий) во вкладке без проекта; открытие того же образца без проекта возвращает правки.",
        "<artifacts dir>\\samples\\<2 chars>\\<sha256>.vectre — a sample's file is made by the first edit (name, comment) in a tab without a project; opening the same sample without a project brings the edits back.",
    ),
    SettingsOpenFolder => ("Открыть", "Open"),
    SettingsNotCreatedYet => ("ещё не создан", "not created yet"),
    SettingsStoresLeftBehind => (
        "Сохранённый анализ образцов в {old} сам не переносится — новые файлы пойдут в {new}. Чтобы забрать старые: закройте VectRE (и vectre-mcp) и перенесите папку samples целиком.",
        "Saved sample analysis in {old} is not moved by itself — new files go to {new}. To take the old ones along: close VectRE (and vectre-mcp) and move the samples folder as a whole.",
    ),
    SampleStoreCreated => (
        "Правки образца «{name}» без проекта сохраняются в {path} (файл создан этой правкой; папка — Настройки → Проекты)",
        "Edits of «{name}» without a project are kept in {path} (the file was made by this edit; the folder — Settings → Projects)",
    ),
    AppDirMoved => (
        "Файлы VectRE перенесены ({n}) из {from} в {to}: каталог приложения теперь рядом с программой",
        "VectRE files moved ({n}) from {from} to {to}: the app directory is now next to the program",
    ),
    AppDirMoveKept => (
        "Обе копии сохранены: новее — {kept}, другая — {bak}",
        "Both copies kept: the newer at {kept}, the other at {bak}",
    ),
    AppDirMoveRebased => (
        "Каталог артефактов переехал вместе с ним: {from} → {to}",
        "The artifacts directory moved along: {from} → {to}",
    ),
    AppDirMoveFailed => ("Не перенесено, осталось на месте: {err}", "Not moved, left in place: {err}"),
            $($($more)*)?
        }
    };
}
