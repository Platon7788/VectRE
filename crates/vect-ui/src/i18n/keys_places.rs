//! APPDIR: где лежат файлы — раздел «Где лежат файлы» в Настройки → Проекты,
//! тост первого хранилища образца; DUP-1 —
//! где образец уже открыт (одна вкладка на образец) и выбор «без проекта →
//! в проект».
//! Продолжение таблицы `keys.rs` через `edit_keys!`: тот же формат
//! `Имя => ("ru", "en")`.

/// Дописать строки этой темы (и `$more`) к таблице `$then!` вслед за
/// `sample_keys!`.
macro_rules! place_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        sample_keys! { $then,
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
        "<каталог артефактов>\\samples\\<2 знака>\\<sha256>.vectre — файл образца создаётся первой правкой во вкладке без проекта (имя, комментарий, «Сделать функцией», решение об области, «Сохранить»); открытие того же образца без проекта возвращает их. Хаб показывает такие образцы как «есть сохранённый анализ».",
        "<artifacts dir>\\samples\\<2 chars>\\<sha256>.vectre — a sample's file is made by the first edit in a tab without a project (name, comment, Make function, a region decision, Save); opening the same sample without a project brings them back. The hub marks such samples «saved analysis».",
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
    SampleOpenInProject => (
        "«{name}» уже открыт в проекте {project} — выбрана его вкладка",
        "«{name}» is already open in project {project} — its tab is selected",
    ),
    SampleOpenLoose => (
        "«{name}» уже открыт без проекта — выбрана его вкладка",
        "«{name}» is already open without a project — its tab is selected",
    ),
    SampleInProjectHint => (
        "«{name}» есть в открытом проекте {project}, а открыт без проекта: его имена и комментарии пойдут {where}, не в проект. Работать в проекте — откройте образец из хаба проектов: сохранённый анализ перенесётся в проект.",
        "«{name}» is in the open project {project} but opened without it: its names and comments go {where}, not into the project. To work in the project, open the sample from the project hub: the saved analysis is carried into the project.",
    ),
    LooseWhereStore => ("в {store}", "to {store}"),
    LooseWhereSession => (
        "только в эту сессию (каталог образцов не задан)",
        "into this session only (no samples folder is set)",
    ),
    LooseToProjectTitle => ("Образец уже открыт без проекта", "Sample already open without a project"),
    LooseToProjectBody => (
        "«{name}» уже открыт вкладкой без проекта. Открыть его в проекте {project}? Вкладка без проекта закроется; её сохранённый анализ ({where}) перенесётся в проект — то, что уже есть в проекте, не меняется.",
        "«{name}» is already open in a tab without a project. Open it in project {project}? The tab without a project closes; its saved analysis ({where}) is carried into the project — what the project already has stays.",
    ),
    LooseToProjectOpen => ("Открыть в проекте", "Open in the project"),
    LooseToProjectKeep => ("Оставить без проекта", "Keep without a project"),
    LooseClosedForProject => (
        "Вкладка «{name}» без проекта закрыта; её сохранённый анализ ({where}) переносится в проект",
        "The tab «{name}» without a project is closed; its saved analysis ({where}) is carried into the project",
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
    UndoSeveralProjects => (
        "Отмена правок агента — по одному проекту, а открыто несколько: выберите проект в меню «Отменить всё».",
        "Undoing an agent's edits works on one project and several are open: pick the project in the «Undo all» menu.",
    ),
    // MP-3: «Отменить всё агента» по проекту.
    UndoProjectClosed => (
        "Проект {project} уже закрыт — правки агента в нём не отменены",
        "Project {project} is already closed — the agent's edits in it were not undone",
    ),
    AgentUndoAllIn => ("в «{project}»", "in «{project}»"),
    // MP-2: «Сохранить» по проекту вкладки, «Сохранить всё», выбор проекта
    // для брошенного файла.
    SaveNowIn => ("Сохранить «{project}» сейчас (Ctrl+S)", "Save «{project}» now (Ctrl+S)"),
    SaveHasUnsavedIn => (
        "Есть несохранённое в «{project}» — сохранить его (Ctrl+S)",
        "Unsaved changes in «{project}» — save it (Ctrl+S)",
    ),
    SaveAllTip => (
        "Сохранить все открытые проекты (Ctrl+Shift+S)",
        "Save all open projects (Ctrl+Shift+S)",
    ),
    SaveAllHasUnsaved => (
        "Есть несохранённое: {projects} — сохранить всё (Ctrl+Shift+S)",
        "Unsaved changes: {projects} — save all (Ctrl+Shift+S)",
    ),
    SaveAllNothing => (
        "Сохранять нечего: у открытых проектов нет несохранённого",
        "Nothing to save: the open projects have no unsaved changes",
    ),
    SaveScratchTabMany => (
        "«{name}» — вкладка без проекта (открыто проектов: {n}): индекс функций сохраняется только у образов проекта. «Сохранить всё» (Ctrl+Shift+S) пишет несохранённое всех открытых проектов. Имена и комментарии этой вкладки пишутся в хранилище образца сразу, по каждой правке",
        "«{name}» is a tab without a project ({n} projects open): the function index is saved only for project images. Save all (Ctrl+Shift+S) writes what is unsaved in every open project. This tab's names and comments go to the sample store at once, edit by edit",
    ),
    DropAskProject => (
        "Отпустите — спросим, в какой проект добавить",
        "Drop — you will be asked which project to add to",
    ),
    DropTargetTitle => ("В какой проект добавить?", "Add to which project?"),
    DropTargetBody => (
        "{files}: открыто проектов — {n}, текущая вкладка без проекта. Выберите проект, в который добавить, или откройте без проекта.",
        "{files}: {n} projects are open and the current tab has no project. Choose the project to add to, or open without a project.",
    ),
    DropTargetFiles => ("{n} файлов", "{n} files"),
    DropTargetLoose => ("Открыть без проекта", "Open without a project"),
    DropTargetGone => (
        "Не добавлено: проект «{project}» уже закрыт — файлы не тронуты",
        "Not added: project «{project}» is no longer open — the files are untouched",
    ),
    /// RGN-3: вопрос «база и разрядность» сырого региона.
    RegionAskTitle => ("База и разрядность", "Base and bitness"),
    RegionAskBody => (
        "«{file}» ({size} байт) — сырой регион памяти: заголовка PE нет, и имя не дамперское (region_<база>_<размер>_<права>.bin). Где он лежал в процессе? Ответ запомнится для этих байт; другая база — другой образец.",
        "«{file}» ({size} bytes) is a raw memory region: no PE header, and the name is not the dumper's (region_<base>_<size>_<prot>.bin). Where did it live in the process? The answer is remembered for these bytes; another base is another sample.",
    ),
    RegionAskBase => ("База (hex)", "Base (hex)"),
    RegionAskBits => ("Разрядность", "Bitness"),
    RegionAskKind => ("Содержимое", "Contents"),
    RegionAskCode => ("код — искать функции от начала", "code — find functions from the start"),
    RegionAskData => ("данные — hex и строки", "data — hex and strings"),
    RegionAskOpen => ("Открыть", "Open"),
    RegionAskBadBase => (
        "база — шестнадцатеричное число, например 6CD0000",
        "the base is a hex number, such as 6CD0000",
    ),
    RegionAskOutOfSpace => (
        "база + размер файла выходят за {bits}-битное адресное пространство",
        "base + file size run past the {bits}-bit address space",
    ),
    RegionInFolder => (
        "регион лежит в папке дампа «{detail}» — её можно открыть целиком: модули, импорты, остальные регионы",
        "the region lies in the dump folder «{detail}» — it can be opened whole: modules, imports, the other regions",
    ),
    RegionOpenFolder => ("Открыть папку дампа", "Open the dump folder"),
    TabMenuRegionAnswer => ("База и разрядность…", "Base and bitness…"),
    TabMenuModuleFiles => ("Искать файлы модулей и открыть заново", "Look for module files and reopen"),
    TabMenuModuleFilesTip => (
        "Код модулей, которых нет в дампе, читается из их файлов на этом компьютере. Где они, записано в дампе, поэтому без вашего выбора VectRE их не ищет.",
        "Code of modules the dump does not hold is read from their files on this computer. The dump says where they are, so VectRE does not look for them unless you choose to.",
    ),
    /// Записанный путь образца не открывается без вопроса (`app/recorded.rs`).
    RecordedPathTitle => ("Открыть образец по записанному пути?", "Open the sample at its recorded path?"),
    RecordedPathBody => (
        "Этот путь записан в файле, а не выбран вами: {why}. Если открыть его, Windows обратится туда и может передать ваши данные для входа. Укажите файл сами, если не уверены.",
        "This path was recorded in a file, not chosen by you: {why}. Opening it makes Windows contact that place, and it may send your sign-in data. Locate the file yourself if you are not sure.",
    ),
    SampleMovedTitle => ("Файл образца не найден", "The sample's file was not found"),
    SampleMovedBody => (
        "По записанному пути файла нет: его переместили, переименовали или удалили. Укажите, где он теперь.",
        "There is no file at the recorded path: it was moved, renamed or deleted. Show where it is now.",
    ),
    RecordedPathLeads => ("Ведёт в:", "Leads to:"),
    RecordedPathText => ("Записанный путь:", "Recorded path:"),
    /// Файл указан, но путь в проект не записан (`app/recorded.rs`).
    RecordedPathNotSaved => (
        "Путь указанного файла не записан в проект, и VectRE спросит снова: {err}",
        "The path of the located file was not written into the project, so VectRE will ask again: {err}",
    ),
    RecordedPathStale => (
        "Проект, о котором был вопрос, уже закрыт.",
        "The project the question was about is closed.",
    ),
    ModuleFilesOtherDump => (
        "Файл дампа изменился или ещё проверяется. Откройте его заново и выберите снова.",
        "The dump's file changed or is still being checked. Open it again and choose again.",
    ),
    RecordedPathLocate => ("Указать файл…", "Locate the file…"),
    RecordedPathOpen => ("Открыть этот путь", "Open this path"),
    FreeNotAdded => (
        "Образец не добавлен: его путь выбрали не вы, и {why}. Добавьте сам файл кнопкой или перетаскиванием. Путь: {path}",
        "The sample was not added: you did not choose its path, and {why}. Add the file itself with the button or by dragging it. Path: {path}",
    ),
    PathRefusedShare => ("он ведёт в сеть", "it is on the network"),
    PathRefusedDrive => ("его диск — не диск этого компьютера", "its drive is not a disk of this computer"),
    PathRefusedDevice => ("это устройство, а не файл", "it is a device, not a file"),
    PathRefusedNotAbsolute => ("это не полный путь с буквой диска", "it is not a full path with a drive letter"),
    PathRefusedLink => ("ссылку или папку на нём не проверить", "a link or folder on its way cannot be checked"),
    PathRefusedMissing => ("файла по нему нет", "there is no file at it"),
    PathRefusedSpelling => ("он записан не как обычный путь файла", "it is not written as a plain file path"),
    SurfaceSample => ("Образец", "Sample"),
            $($($more)*)?
        }
    };
}
