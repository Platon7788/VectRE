//! APPDIR: где лежат файлы — раздел «Где лежат файлы» в Настройки → Проекты,
//! тосты переезда каталога приложения и первого хранилища образца; DUP-1 —
//! где образец уже открыт (одна вкладка на образец) и выбор «без проекта →
//! в проект».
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
    SampleOpenInProject => (
        "«{name}» уже открыт в проекте {project} — выбрана его вкладка",
        "«{name}» is already open in project {project} — its tab is selected",
    ),
    SampleOpenLoose => (
        "«{name}» уже открыт без проекта — выбрана его вкладка",
        "«{name}» is already open without a project — its tab is selected",
    ),
    SampleInProjectHint => (
        "«{name}» есть в открытом проекте {project}, а открыт без проекта: его имена и комментарии пойдут {where}, не в проект. Работать в проекте — откройте образец из хаба проектов.",
        "«{name}» is in the open project {project} but opened without it: its names and comments go {where}, not into the project. To work in the project, open the sample from the project hub.",
    ),
    LooseWhereStore => ("в {store}", "to {store}"),
    LooseWhereSession => (
        "только в эту сессию (каталог образцов не задан)",
        "into this session only (no samples folder is set)",
    ),
    LooseToProjectTitle => ("Образец уже открыт без проекта", "Sample already open without a project"),
    LooseToProjectBody => (
        "«{name}» уже открыт вкладкой без проекта. Открыть его в проекте {project}? Вкладка без проекта закроется; её имена и комментарии остаются {where} и в проект не переносятся.",
        "«{name}» is already open in a tab without a project. Open it in project {project}? The tab without a project closes; its names and comments stay {where} and are not carried into the project.",
    ),
    LooseToProjectOpen => ("Открыть в проекте", "Open in the project"),
    LooseToProjectKeep => ("Оставить без проекта", "Keep without a project"),
    LooseClosedForProject => (
        "Вкладка «{name}» без проекта закрыта; её имена и комментарии остаются {where}",
        "The tab «{name}» without a project is closed; its names and comments stay {where}",
    ),
    SampleAlreadyInProject => (
        "«{name}» уже есть в проекте (образец #{id}) — второй раз не добавлен",
        "«{name}» is already in the project (sample #{id}) — not added a second time",
    ),
    ProjectRecordTooLarge => (
        "Проект {project} не открыт: номер образца #{id} больше 4294967295 — такой номер вкладке не дать",
        "Project {project} is not opened: sample number #{id} is above 4294967295 — a tab cannot carry it",
    ),
    StatusProjectsOpen => ("открыто проектов: {n}", "{n} projects open"),
    DropSeveralProjects => (
        "«{name}» не добавлен: открыто несколько проектов, а текущая вкладка — без проекта. Выберите вкладку нужного проекта или добавьте файл в хабе проектов.",
        "«{name}» is not added: several projects are open and the current tab has no project. Select a tab of the project you mean, or add the file in the project hub.",
    ),
    UndoSeveralProjects => (
        "Отмена правок агента — по одному проекту, а открыто несколько. Закройте лишние проекты и повторите.",
        "Undoing an agent's edits works on one project and several are open. Close the other projects and try again.",
    ),
            $($($more)*)?
        }
    };
}
