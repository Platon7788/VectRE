//! The key table: one row per [`Key`] variant, `Name => ("ru", "en")`,
//! in declaration order. A row without both strings does not compile.

keys! {
    NavWorkspace => ("Рабочая область", "Workspace"),
    NavProject => ("Проект", "Project"),
    NavTypes => ("Типы", "Types"),
    NavSettings => ("Настройки", "Settings"),
    NavExpand => ("Развернуть", "Expand"),
    NavCollapse => ("Свернуть", "Collapse"),
    NavVisAutoHide => ("Автоскрытие", "Auto-hide"),
    NavVisManual => ("Вручную", "Manual"),
    NavVisAlwaysVisible => ("Всегда видна", "Always visible"),
    SettingsNavRail => ("Панель навигации", "Navigation rail"),
    SettingsNavHintAutoHide => (
        "Сворачивается, когда указатель покидает панель.",
        "Collapses when the pointer leaves the rail.",
    ),
    SettingsNavHintManual => (
        "Кнопки-шевроны сворачивают и разворачивают панель.",
        "Chevron buttons toggle collapse.",
    ),
    SettingsNavHintAlwaysVisible => (
        "Панель всегда развёрнута; шевроны скрыты.",
        "Rail stays expanded; chevrons are hidden.",
    ),
    SettingsNames => ("Имена C++", "C++ names"),
    SettingsNamesShort => ("Короткие, как у IDA", "Short, as in IDA"),
    SettingsNamesFull => ("Полный демангл", "Full demangled"),
    SettingsNamesMangled => ("Искажённые, как в образе", "Mangled, as in the image"),
    SettingsNamesHint => (
        "Везде, где видно имя: Функции, листинг, C, перекрёстки, поиск, вкладки. Только показ: проект хранит искажённое имя; поиск, фильтр и Ctrl+G находят имя по любой форме.",
        "Wherever a name is shown: Functions, listing, C, xrefs, search, tabs. Display only: the project keeps the mangled name; search, filter and Ctrl+G find a name by any form.",
    ),
    SettingsListing => ("Листинг", "Listing"),
    SettingsFrameNames => (
        "Имена кадра в операндах: [ebp+arg_4]",
        "Frame names in operands: [ebp+arg_4]",
    ),
    SettingsFrameNamesHint => (
        "Как у IDA: аргументы и локальные стека по имени, где кадр это доказал; переменные — в заголовке функции. Иначе — операнд как в машинном коде (он же в подсказке над именем).",
        "As in IDA: stack arguments and locals by name where the frame proves it; the variables are listed in the function header. Otherwise the operand as in the machine code (also in the tip over a name).",
    ),
    SettingsXrefCap => ("Перекрёстных ссылок у метки", "Cross-references at a label"),
    SettingsXrefCapHint => (
        "CODE XREF / DATA XREF у меток, данных и начала функции; лишние — «...» у последней.",
        "CODE XREF / DATA XREF at labels, data and function starts; the rest is «...» on the last one.",
    ),
    SettingsMemory => ("Память", "Memory"),
    SettingsMemoryAuto => (
        "Потолок по умолчанию: {gib} ГиБ",
        "Default ceiling: {gib} GiB",
    ),
    SettingsMemoryCeiling => ("Потолок памяти процесса, ГиБ", "Process memory ceiling, GiB"),
    SettingsMemoryHint => (
        "Сторож памяти останавливает тяжёлое задание (автоанализ, прогрев, декомпиляцию), когда процесс подходит к потолку, и говорит почему — VectRE не падает. Job Object Windows не даёт процессу выйти за потолок, что бы ни случилось. По умолчанию — меньшее из 60 % памяти машины и «память − 4 ГиБ» ({ram} ГиБ на этой машине); допустимо от 2 ГиБ до 90 % памяти. Потолок выше умолчания — на вашей ответственности: системе и другим программам может не хватить памяти.",
        "The memory governor stops a heavy job (autoanalysis, warm-up, decompile) when the process nears the ceiling and says why — VectRE does not crash. A Windows Job Object keeps the process under the ceiling whatever happens. The default is the smaller of 60 % of the machine's memory and «memory − 4 GiB» ({ram} GiB on this machine); 2 GiB to 90 % of memory is allowed. A ceiling above the default is your responsibility: the system and other programs may run short of memory.",
    ),
    RegionExcludedToast => (
        "Область {region} исключена из межпроцедурного анализа: {evidence}. Почему и как вернуть — Диагностики → Области кода.",
        "Region {region} is excluded from interprocedural analysis: {evidence}. Why and how to include it — Diagnostics → Code regions.",
    ),
    RegionPolicyFailed => ("Решение об области не записано", "The region decision was not written"),
    RegionsTitle => ("Области кода", "Code regions"),
    RegionsHint => (
        "Область с признаками обфускации или протектора (перекрытие инструкций, редкие опкоды при веере вызовов) не участвует в межпроцедурном анализе: её функции — по локальной сигнатуре, вызовы в неё — «неизвестно». Решение можно сменить; в проекте оно сохраняется.",
        "A region with signs of obfuscation or a protector (overlapping instructions, rare opcodes with a call fan-out) takes no part in interprocedural analysis: its functions get a local signature, calls into it are «unknown». The decision can be changed; a project keeps it.",
    ),
    RegionAuto => ("авто", "auto"),
    RegionInclude => ("анализировать", "include"),
    RegionExclude => ("исключить", "exclude"),
    RegionExcluded => ("исключена", "excluded"),
    RegionIncluded => ("анализируется", "analysed"),
    FrameRawTip => ("В машинном коде: {op}", "In the machine code: {op}"),
    FrameNameTip => ("Переменная кадра (анализ кадра)", "Frame variable (frame analysis)"),
    NameTipShort => ("Коротко: {name}", "Short: {name}"),
    NameTipFull => ("Полностью: {name}", "Full: {name}"),
    NameTipMangled => ("Искажённое: {name}", "Mangled: {name}"),
    NameCopyShown => ("Копировать имя", "Copy name"),
    NameCopyMangled => ("Копировать искажённое имя", "Copy mangled name"),
    NameCopyDemangled => ("Копировать полный демангл", "Copy full demangled name"),
    SettingsLanguage => ("Язык", "Language"),
    SettingsTabProgram => ("Программа", "Program"),
    SettingsTabProjects => ("Проекты", "Projects"),
    StatusReady => ("Готово", "Ready"),
    Console => ("Консоль", "Console"),
    StatusNotInProject => ("Не в проекте", "Not in project"),
    ConfirmExitTitle => ("Выйти из VectRE?", "Exit VectRE?"),
    ConfirmExitBody => (
        "Окно закроется. Текущий анализ остановится.",
        "The window will close. Running analysis will stop.",
    ),
    ConfirmExitCta => ("Выйти", "Exit"),
    ConfirmCancel => ("Отмена", "Cancel"),
    SettingsTitle => ("Настройки", "Settings"),
    ConsoleTitle => ("Консоль", "Console"),
    DiagnosticsTitle => ("Диагностика", "Diagnostics"),
    ProfilerTitle => ("Профайлер", "Profiler"),
    ProfilerMemory => ("Учёт памяти", "Memory accounting"),
    ProfilerMemoryHint => (
        "Каждое выделение пишется в запись (вид «Память»: утечки, churn, пики). \
         Замедляет программу, пока идёт запись.",
        "Every allocation goes into the recording (Memory view: leaks, churn, peaks). \
         Slows the program down while recording.",
    ),
    ProfilerStacks => ("Стеки", "Stacks"),
    ProfilerViewer => ("prof-viewer подключён", "prof-viewer connected"),
    ProfilerSaved => ("Сохранено", "Saved"),
    ProfilerSourceCopied => ("Скопировано", "Copied"),
    PaneListing => ("Листинг", "Listing"),
    PaneGraph => ("Граф", "Graph"),
    PaneC => ("C", "C"),
    /// RV-H H7: полоса панели C — `done = false` печати.
    CPartial => (
        "частично: разбор не дошёл до конца функции (done = false)",
        "partial: decompilation stopped before the end of the function (done = false)",
    ),
    /// RV-H H7: полоса панели C — предел печати (за ней — «N из M»).
    CTruncated => (
        "обрезано пределом печати, строк показано",
        "truncated by the print limit, lines shown",
    ),
    PaneHex => ("Hex", "Hex"),
    LibraryProject => ("ПРОЕКТ", "PROJECT"),
    SymbolsHeader => ("Функции", "Functions"),
    SectionsHeader => ("Сегменты", "Segments"),
    SectionsEmpty => ("Нет сегментов", "No segments"),
    SettingsAutosave => ("Автосохранение", "Autosave"),
    SettingsAutosaveDiscover =>
        ("Индекс функций после discovery", "Function index after discovery"),
    SettingsAutosaveDiscoverHint => (
        "Писать список функций в `.vectre`, когда worker закончил поиск.",
        "Write the function list into `.vectre` when discovery finishes.",
    ),
    SettingsAutosaveAutoanalyze =>
        ("Индекс функций после автоанализа", "Function index after autoanalyze"),
    SettingsAutosaveAutoanalyzeHint => (
        "Повторить запись индекса, когда очередь light-snapshot опустела.",
        "Write the function index again when the light-snapshot queue drains.",
    ),
    SettingsAutosaveLogs => ("Автоматически сохранять логи", "Automatically save logs"),
    SettingsAutosaveLogsHint => (
        "Писать кольцо консоли в программа/logs/ДД_ММ_ГГГГ_ЧЧ_ММ_СС.log",
        "Write the console ring to program/logs/DD_MM_YYYY_HH_MM_SS.log",
    ),
    SearchHint => ("поиск", "search"),
    ColAddr => ("АДРЕС", "ADDR"),
    ColName => ("ИМЯ", "NAME"),
    ColHex => ("HEX", "HEX"),
    ColAscii => ("ASCII", "ASCII"),
    StateComputing => ("считается", "computing"),
    ListingChunkFailed => ("не построено", "not built"),
    StateEmpty => ("пусто", "empty"),
    SampleLockedHint => (
        "Семпл в проекте, но анализ ещё не открыт — кликните вкладку или строку в хабе.",
        "Sample is in the project but analysis is not open yet — click the tab or a hub row.",
    ),
    XrefsHeader => ("ПЕРЕКРЁСТКИ", "CODE XREFS"),
    SplashTagline =>
        ("ДИЗАССЕМБЛИРОВАНИЕ / ЭМУЛЯЦИЯ / АНАЛИЗ", "DISASSEMBLY / EMULATION / ANALYSIS"),
    SplashIdle => ("Готово", "Ready"),
    SplashLoading => ("Считается", "Computing"),
    ConsoleClear => ("Очистить", "Clear"),
    ConsoleExport => ("Экспорт…", "Export…"),
    ConsoleExportHint => ("Сохранить лог в файл", "Save log to a file"),
    ConsoleEmpty => ("Пока нет записей", "No log entries yet"),
    LevelTrace => ("Трассировка", "Trace"),
    LevelDebug => ("Отладка", "Debug"),
    LevelInfo => ("Инфо", "Info"),
    LevelWarn => ("Предупр.", "Warn"),
    LevelError => ("Ошибки", "Error"),
    SearchModeName => ("имя", "name"),
    SearchModeString => ("строка", "string"),
    SearchModeInsn => ("инстр.", "insn"),
    SearchModeHex => ("hex", "hex"),
    SearchModePattern => ("шаблон", "pattern"),
    SearchModeComment => ("коммент.", "comment"),
    TabsEmptyHint => ("Нет вкладок — открой семпл в Project", "No tabs — open a sample in Project"),
    SettingsProjectsDir => ("Каталог проектов", "Projects directory"),
    SettingsArtifactsDir => ("Каталог артефактов", "Artifacts directory"),
    SettingsProjectsDirHint =>
        ("Пусто — Documents/VectRE/Projects", "Empty — Documents/VectRE/Projects"),
    SettingsArtifactsDirHint =>
        (
            "Пусто — LocalAppData/VectRE/scratch. Общий с vectre-mcp и vectre \
             (LocalAppData/VectRE/locations.txt); сохранённый анализ образцов без \
             проекта — в samples\\ под ним",
            "Empty — LocalAppData/VectRE/scratch. Shared with vectre-mcp and vectre \
             (LocalAppData/VectRE/locations.txt); saved analysis of samples without \
             a project lives in samples\\ under it",
        ),
    ProjectTitle => ("Проект", "Project"),
    ProjectRecent => ("Недавние", "Recent"),
    SettingsBrowse => ("Обзор…", "Browse…"),
    HomeTitle => ("Нет открытых образов", "No images open"),
    HomeBody => (
        "Откройте .vectre или PE/minidump — вкладки семплов появятся сверху.",
        "Open a .vectre or PE/minidump — sample tabs appear on top.",
    ),
    HomeOpenProject => ("Открыть проект…", "Open project…"),
    HomeOpenFile => ("Открыть файл…", "Open file…"),
    DropAddToProject => ("Отпустите, чтобы добавить в проект", "Drop to add to the project"),
    DropOpen => ("Отпустите, чтобы открыть", "Drop to open"),
    DropOpenProject => ("Отпустите, чтобы открыть проект", "Drop to open the project"),
    SettingsMcp => ("MCP", "MCP"),
    SettingsMcpPort => ("Порт", "Port"),
    SettingsMcpNoToken => ("Без токена (--no-token)", "No token (--no-token)"),
    SettingsMcpToken => (
        "Bearer-токен (пусто — из stderr при старте)",
        "Bearer token (empty — from stderr on start)",
    ),
    SettingsMcpCopyUrl => ("Копировать URL", "Copy URL"),
    SettingsMcpCopyJson => ("Копировать mcp.json", "Copy mcp.json"),
    SettingsMcpCopyCmd => ("Копировать команду", "Copy command"),
    SettingsMcpHint => (
        "Отдельный процесс vectre-mcp со своим рабочим пространством (не видит вкладки GUI): запустите его командой и подключите клиента по URL или mcp.json.",
        "A separate vectre-mcp process with its own workspace (it does not see the GUI tabs): start it with the command and connect the client by URL or mcp.json.",
    ),
    SettingsMcpGuiTitle => ("MCP в GUI", "MCP in the GUI"),
    SettingsMcpGuiEnabled =>
        ("Включить MCP в GUI (только 127.0.0.1)", "Enable MCP in the GUI (127.0.0.1 only)"),
    SettingsMcpGuiHint => (
        "Агент (Claude Code и др.) видит вкладки GUI и читает их общую базу — без второго анализа и второй копии в памяти.",
        "An agent (Claude Code etc.) sees the GUI tabs and reads their shared database — no second analysis, no second copy in memory.",
    ),
    SettingsMcpGuiToken => ("Токен", "Token"),
    SettingsMcpShow => ("Показать", "Show"),
    SettingsMcpHide => ("Скрыть", "Hide"),
    SettingsMcpCopyToken => ("Копировать токен", "Copy token"),
    SettingsMcpRegenerate => ("Сгенерировать заново", "Regenerate"),
    SettingsMcpGuiNoToken => ("Без токена", "No token"),
    SettingsMcpGuiNoTokenWarn => (
        "Без токена любой процесс этого компьютера может читать открытые образы.",
        "Without a token any process on this computer can read the open samples.",
    ),
    SettingsMcpAgentWritesPaused => ("Пауза записей агента", "Pause the agent's writes"),
    SettingsMcpAgentWritesHint => (
        "Имена, комментарии и «Сделать функцией» агента получают отказ; вид и проект не меняются. Действует сразу.",
        "The agent's renames, comments and \"make function\" are refused; the view and the project stay as they are. Takes effect at once.",
    ),
    SettingsMcpCopyClaude => ("Копировать команду Claude Code", "Copy the Claude Code command"),
    SettingsMcpCopyGuiJson => ("Копировать .mcp.json", "Copy .mcp.json"),
    SettingsMcpJsonHint => (
        ".mcp.json берёт токен из переменной окружения VECTRE_GUI_TOKEN — в репозиторий он не попадает.",
        ".mcp.json reads the token from the VECTRE_GUI_TOKEN environment variable, so it never lands in a repository.",
    ),
    SettingsMcpRestart => ("Перезапустить", "Restart"),
    McpStatusOff => ("выключен", "off"),
    McpStatusStarting => ("запускается…", "starting…"),
    McpStatusRunning => ("слушает {addr}", "listening on {addr}"),
    McpStatusFailed => ("не запущен: {err}", "not running: {err}"),
    McpStatusStopping => ("останавливается…", "stopping…"),
    McpHostFailed => ("MCP в GUI не запущен: {err}", "MCP in the GUI did not start: {err}"),
    // MG-5: тост `gui_message` — простой текст агента с пометкой.
    McpAgentMessage => ("Агент {agent}: {text}", "Agent {agent}: {text}"),
    // MCP-1: полоса агента (модель внимания), происхождение, подключение.
    AgentSuggests => ("Агент {agent} предлагает: {label}", "Agent {agent} suggests: {label}"),
    AgentGo => ("Перейти", "Go"),
    AgentFollow => ("Следовать", "Follow"),
    AgentDismiss => ("Скрыть", "Dismiss"),
    AgentsChip => ("Агенты", "Agents"),
    AgentsChipFollowing => ("Следую: {agent}", "Following: {agent}"),
    AgentsPanelTitle => ("Агенты MCP", "MCP agents"),
    AgentsPanelNone => (
        "Агенты ещё не обращались к GUI.",
        "No agent has called the GUI yet.",
    ),
    AgentsPanelHint => (
        "«Следовать» — переходы агента двигают ваш вид; любой ваш переход это снимает. Иначе переход агента — предложение: метка у строки, бейдж вкладки, «Перейти».",
        "«Follow» — the agent's moves move your view; any move of yours turns it off. Otherwise an agent's move is a suggestion: a marker at the line, a tab badge, «Go».",
    ),
    AgentsPanelCalls => ("{n} вызовов, последний {ago} назад", "{n} calls, the last {ago} ago"),
    AgentUndoAll => ("Отменить всё агента", "Undo all of the agent"),
    // MCP-2: просьба агента закрыть вкладку (решает человек), «Конфликты».
    AgentAsksClose => (
        "Агент {agent} просит закрыть {image}",
        "Agent {agent} asks to close {image}",
    ),
    AgentCloseYes => ("Закрыть", "Close"),
    AgentCloseNo => ("Нет", "No"),
    ConflictsTitle => ("Конфликты", "Conflicts"),
    ConflictsHint => (
        "Элементы, которые за этот сеанс правили несколько происхождений (вы и агенты или разные агенты).",
        "Items changed in this session by more than one origin (you and agents, or different agents).",
    ),
    ConflictName => ("имя", "name"),
    ConflictComment => ("комментарий", "comment"),
    ConflictSeed => ("функция", "function"),
    McpUndoneAgent => (
        "Отменено правок агента {agent}: {n}; пропущено (позже менял другой): {skipped}",
        "Reverted edits of agent {agent}: {n}; skipped (changed later by someone else): {skipped}",
    ),
    AgentBadgeTip => ("Агенты на этой вкладке:", "Agents on this tab:"),
    SettingsMcpOverHuman => (
        "Агенты могут менять мои имена и комментарии",
        "Agents may change my names and comments",
    ),
    SettingsMcpOverHumanHint => (
        "Выкл. — запись агента поверх имени или комментария, поставленного вами, отказывается (human_owned), агент видит, чьё это.",
        "Off — an agent's write over a name or comment you set is refused (human_owned), and the agent sees whose it is.",
    ),
    SettingsMcpConnectTitle => ("Подключить агента", "Connect an agent"),
    SettingsMcpConnectHint => (
        "Одна регистрация на оба случая: vectre-mcp --stdio сам присоединяется к этому GUI, когда «MCP в GUI» включён, и работает отдельным сервером, когда GUI нет.",
        "One registration for both cases: vectre-mcp --stdio attaches to this GUI when «MCP in the GUI» is on, and serves on its own when there is no GUI.",
    ),
    SettingsMcpAgentName => ("Имя агента", "Agent name"),
    SettingsMcpCopyStdio => ("Копировать команду Claude Code (stdio)", "Copy the Claude Code command (stdio)"),
    SettingsMcpCreateKeyButton => ("Создать ключ HTTP и скопировать команду", "Create an HTTP key and copy the command"),
    SettingsMcpKeyShown => (
        "Ключ «{name}» создан; секрет показан один раз, команда — в буфере обмена:",
        "Key «{name}» created; the secret is shown once, the command is on the clipboard:",
    ),
    SettingsMcpKeys => ("Ключи агентов", "Agent keys"),
    SettingsMcpKeyRemove => ("Удалить", "Remove"),
    SettingsMcpNoKeys => ("Ключей нет.", "No keys."),
    SettingsMcpCheck => ("Проверить подключение", "Check the connection"),
    SettingsMcpNoBridge => (
        "vectre-mcp не найден рядом с vect-ui — команда HTTP с ключом.",
        "vectre-mcp is not next to vect-ui — use the HTTP command with a key.",
    ),
    ConsoleMcpSessions => ("Сессии и агенты", "Sessions and agents"),
    ConsoleMcpWho => ("Кто", "Who"),
    /// MG-6: канал «MCP» консоли и точка статус-бара.
    ConsoleChannelLog => ("Журнал", "Log"),
    ConsoleChannelMcp => ("MCP", "MCP"),
    McpColTool => ("ИНСТРУМЕНТ", "TOOL"),
    McpColArgs => ("АРГУМЕНТЫ", "ARGUMENTS"),
    McpColImage => ("ОБРАЗ", "IMAGE"),
    McpColMs => ("МС", "MS"),
    McpColOutcome => ("ИТОГ", "OUTCOME"),
    McpColWrite => ("ЗАП.", "WR"),
    McpColCalls => ("ВЫЗОВЫ", "CALLS"),
    McpColErrors => ("НЕ OK", "NOT OK"),
    McpColP50 => ("P50, МС", "P50, MS"),
    McpColP95 => ("P95, МС", "P95, MS"),
    McpColMax => ("MAX, МС", "MAX, MS"),
    McpColLastMinute => ("ЗА 60 С", "LAST 60 S"),
    McpColAvgSize => ("СР. РАЗМЕР", "AVG SIZE"),
    McpAllTools => ("все инструменты", "all tools"),
    McpOutcomeAll => ("все итоги", "all outcomes"),
    McpOutcomeNotOk => ("не ok", "not ok"),
    McpOnlyWrites => ("только записи", "writes only"),
    McpMetrics => ("Метрики", "Metrics"),
    McpMetricsReset => ("Сбросить", "Reset"),
    McpMetricsResetHint => (
        "Обнулить метрики сессии (строки журнала остаются)",
        "Reset the session metrics (journal rows stay)",
    ),
    McpFullArgs => ("Полные аргументы", "Full arguments"),
    McpFullArgsHint => (
        "JSON до 2 КиБ вместо сводки — для следующих вызовов",
        "JSON up to 2 KiB instead of a summary — for the next calls",
    ),
    McpEmpty => ("Вызовов MCP пока нет", "No MCP calls yet"),
    McpHostOff =>
        ("MCP в GUI выключен — Настройки → MCP", "MCP in the GUI is off — Settings → MCP"),
    McpHostOn => ("хост: {addr}", "host: {addr}"),
    McpExportHint =>
        ("Сохранить показанные вызовы в файл (TSV)", "Save the shown calls to a file (TSV)"),
    McpPollNote => (" (ожидание)", " (waiting)"),
    McpPollHint => (
        "gui_context ждёт перехода пользователя: время — ожидание, а не работа",
        "gui_context waits for the user to move: the time is waiting, not work",
    ),
    McpMsHint => ("очередь {q} мс + работа {w} мс", "queue {q} ms + work {w} ms"),
    McpStatusHint => (
        "MCP в GUI: {n} вызовов за последние 60 с — открыть журнал MCP",
        "MCP in the GUI: {n} calls in the last 60 s — open the MCP journal",
    ),
    McpSelectHint => (
        "Выберите строку — здесь будут подробности вызова",
        "Select a row to see the call details here",
    ),
    McpDetArgs => ("аргументы", "arguments"),
    McpDetError => ("ошибка", "error"),
    McpDetChange => ("было → стало", "before → after"),
    McpDetTime => (
        "стена {w} мс (очередь {q} мс), ответ {b}",
        "wall {w} ms (queue {q} ms), answer {b}",
    ),
    SettingsMcpServerTitle => ("Отдельный сервер vectre-mcp", "Standalone vectre-mcp server"),
    HubProjects => ("Проекты", "Projects"),
    HubAccept => ("Принять", "Accept"),
    HubCancel => ("Отмена", "Cancel"),
    HubFreeSamples => ("Свободные семплы", "Free samples"),
    HubFilterHint => ("Фильтр: имя, путь, хэш…", "Filter: name, path, hash…"),
    HubFilterLoading => (
        "Поиск по всем проектам: прочитано {done} из {total}",
        "Searching all projects: {done} of {total} read",
    ),
    HubColName => ("Имя", "Name"),
    HubColFormat => ("Формат", "Format"),
    HubColHash => ("Хэш", "Hash"),
    HubColSize => ("Размер", "Size"),
    HubColState => ("Состояние", "State"),
    HubColDir => ("Каталог", "Folder"),
    HubColumns => ("Колонки", "Columns"),
    HubNewProject => ("Новый проект (Ctrl+N)", "New project (Ctrl+N)"),
    HubOpenExisting => ("Добавить существующий проект… (Ctrl+O)", "Add existing project… (Ctrl+O)"),
    HubAddToProjectTip => ("Добавить семплы в проект… (Ins)", "Add samples to project… (Ins)"),
    HubRenameTip => ("Переименовать (F2)", "Rename (F2)"),
    HubRemoveTip => (
        "Удалить проект / убрать семпл из проекта (Del)",
        "Delete project / remove sample from project (Del)",
    ),
    HubForgetProject => ("Убрать из списка (файл остаётся)", "Remove from list (file is kept)"),
    HubCloseWorkspace => (
        "Закрыть текущий проект в рабочей области",
        "Close the current project in the workspace",
    ),
    HubRefresh => ("Обновить (F5)", "Refresh (F5)"),
    HubAddFree => ("Добавить файлы в свободные… (Ins)", "Add files to free samples… (Ins)"),
    HubAttachTo => ("Добавить выбранные в проект «{name}»", "Add selected to project “{name}”"),
    HubAttachNoTarget => ("Выберите проект слева", "Select a project on the left"),
    HubForgetFree => ("Убрать из списка (Del)", "Remove from list (Del)"),
    HubMenuOpen => ("Открыть", "Open"),
    HubMoveTo => ("Перенести в проект", "Move to project"),
    HubAttachMenu => ("Добавить в проект", "Add to project"),
    HubDetach => ("Убрать в свободные", "Move to free samples"),
    HubDeleteProject => ("Удалить проект…", "Delete project…"),
    HubCopyPath => ("Копировать путь", "Copy path"),
    HubNoPending => ("Нет изменений", "No changes"),
    HubPendingN => ("Изменений: {n}", "Changes: {n}"),
    HubPendingTip => (
        "Изменения применятся по «Принять»; «Отмена» их отбросит",
        "Changes apply on Accept; Cancel discards them",
    ),
    HubUndo => ("Отменить это изменение", "Undo this change"),
    HubUndoAll => ("Отменить все изменения", "Undo all changes"),
    HubAcceptN => ("Принять ({n})", "Accept ({n})"),
    HubStCurrent => ("текущий", "current"),
    HubStNew => ("новый", "new"),
    HubStRenamed => ("было: {name}", "was: {name}"),
    HubStMissing => ("файл не найден", "file not found"),
    HubStUnreadable => ("не читается", "unreadable"),
    HubStLoading => ("загрузка…", "loading…"),
    HubStAdded => ("+ добавится", "+ to be added"),
    HubStMovedFrom => ("← из {name}", "← from {name}"),
    HubStOpen => ("открыт", "open"),
    HubEmptyProject => ("пусто — перетащите сюда семплы", "empty — drag samples here"),
    HubProjectsEmpty => (
        "Проектов нет. Создайте новый (Ctrl+N) или добавьте существующий (Ctrl+O).",
        "No projects. Create one (Ctrl+N) or add an existing one (Ctrl+O).",
    ),
    HubFreeEmpty => (
        "Свободных семплов нет. Добавьте файлы кнопкой сверху или перетащите семпл из проекта.",
        "No free samples. Add files with the button above or drag a sample out of a project.",
    ),
    HubDropInto => ("{n} → «{name}»", "{n} → “{name}”"),
    HubDropFree => ("{n} → свободные", "{n} → free samples"),
    HubDropNowhere => ("{n} — сюда нельзя", "{n} — cannot drop here"),
    HubErrExists => ("Проект с таким именем уже есть", "A project with this name already exists"),
    HubErrName => ("Недопустимое имя проекта", "Invalid project name"),
    HubErrDuplicate => ("Семпл уже в этом проекте", "The sample is already in this project"),
    HubErrNotLoaded => (
        "Семплы проекта ещё не прочитаны — раскройте проект",
        "The project's samples are not loaded yet — expand the project",
    ),
    HubErrAlreadyFree => ("Файл уже в списке свободных", "The file is already a free sample"),
    HubErrIsCurrent => (
        "Открытый проект нельзя убрать из списка",
        "The open project cannot be removed from the list",
    ),
    HubErrUnavailable => ("Действие недоступно", "Action unavailable"),
    HubPlanDropped => (
        "Часть изменений снята: проекты изменились на диске",
        "Some changes were dropped: projects changed on disk",
    ),
    HubHint => (
        "Перетаскивайте семплы между проектами и свободными · Del — убрать · F2 — переименовать · Enter — открыть",
        "Drag samples between projects and free samples · Del removes · F2 renames · Enter opens",
    ),
    HubSelected => ("Выбрано: {n}", "Selected: {n}"),
    HubApplying => ("Применение: {done}/{total}", "Applying: {done}/{total}"),
    HubOpCreate => ("Создать проект «{name}»", "Create project “{name}”"),
    HubOpRename => ("Переименовать «{from}» → «{to}»", "Rename “{from}” → “{to}”"),
    HubOpDelete => ("Удалить проект «{name}»", "Delete project “{name}”"),
    HubOpForget => ("Убрать из списка «{name}»", "Remove “{name}” from the list"),
    HubOpAttach => ("{sample} → «{to}»", "{sample} → “{to}”"),
    HubOpMove => ("{sample}: «{from}» → «{to}»", "{sample}: “{from}” → “{to}”"),
    HubRegistryCorrupt => (
        "Список свободных семплов был повреждён — отложен как «{file}», список начат заново",
        "The free-sample list was corrupt — kept as “{file}”, the list starts empty",
    ),
    HubRegistryUnreadable => (
        "Список свободных семплов не прочитан ({err}) — в этой сессии он не сохраняется",
        "The free-sample list could not be read ({err}) — it is not saved this session",
    ),
    HubOpDetach => ("{sample}: из «{from}» в свободные", "{sample}: “{from}” → free samples"),
    HubOpAddFree => ("{sample} → свободные", "{sample} → free samples"),
    HubOpForgetFree => ("{sample}: убрать из свободных", "{sample}: remove from free samples"),
    HubConfirmApplyTitle => ("Применить изменения?", "Apply changes?"),
    HubConfirmDelete => (
        "Файл проекта «{name}» будет удалён с диска.",
        "Project file “{name}” will be deleted from disk.",
    ),
    HubConfirmDeleteFrees => (
        "Его семплы станут свободными ({count}): {names}.",
        "Its samples become free ({count}): {names}.",
    ),
    HubConfirmDeleteEmpty => ("Семплов в нём нет.", "It has no samples."),
    HubConfirmDeleteUnreadable => (
        "Список его семплов не читается — свободными они не станут.",
        "Its sample list cannot be read — its samples will not become free.",
    ),
    HubDeleteWaitsRead => (
        "Читается список семплов «{name}» — удаление встанет в план после чтения…",
        "Reading the samples of “{name}” — the deletion is staged once they are read…",
    ),
    HubConfirmAnnotations => (
        "Семплов уходит из проектов: {n}. Их имена функций, комментарии и индекс в прежнем проекте будут потеряны.",
        "Samples leaving projects: {n}. Their function names, comments and index in the old project will be lost.",
    ),
    HubConfirmApply => ("Применить", "Apply"),
    HubConfirmDiscardTitle => ("Отбросить изменения?", "Discard changes?"),
    HubConfirmDiscardBody => (
        "Неприменённых изменений: {n}. Они будут потеряны.",
        "Unapplied changes: {n}. They will be lost.",
    ),
    HubConfirmDiscard => ("Отбросить", "Discard"),
    HubSampleUnlocked => ("анализ открыт", "analysis open"),
    HubSampleAnalyzed => ("функции найдены", "functions ready"),
    CloseTabTitle => ("Закрыть вкладку", "Close tab"),
    CloseTabBody => ("Закрыть эту вкладку семпла?", "Close this sample tab?"),
    CloseTabDirtyBody => (
        "Есть несохранённые данные. Сохранить индекс функций в проект перед закрытием?",
        "There are unsaved changes. Save the function index to the project before closing?",
    ),
    CloseTabSave => ("Сохранить", "Save"),
    CloseTabDiscard => ("Не сохранять", "Don't save"),
    CloseTabConfirm => ("Закрыть", "Close"),
    FunctionsFilterHint => ("имя или RVA…", "name or RVA…"),
    FunctionsLoading => ("поиск функций…", "finding functions…"),
    ColStart => ("Старт", "Start"),
    AnalysisBusy => ("Анализ", "Analyzing"),
    AnalysisIdle => ("Нет активного анализа", "No analysis running"),
    AnalysisPaused => ("на паузе", "paused"),
    AnalysisPhaseReading => ("Чтение", "Reading"),
    AnalysisPhaseParsing => ("Разбор", "Parsing"),
    AnalysisPhaseFunctions => ("Функции", "Functions"),
    AnalysisPhaseSymbols => ("Символы", "Symbols"),
    AnalysisPhaseCfg => ("CFG", "CFG"),
    AnalysisPhaseListing => ("Листинг", "Listing"),
    AnalysisPhaseDecompile => ("Декомпиляция", "Decompile"),
    AnalysisPhaseXrefs => ("Перекрёстки", "Xrefs"),
    AnalysisPhaseSearch => ("Поиск", "Search"),
    AnalysisPhaseSignatures => ("Сигнатуры", "Signatures"),
    AnalysisPhaseDone => ("Готово", "Done"),
    AnalysisPhasePending => ("ожидание", "pending"),
    NavBack => ("Назад", "Back"),
    NavForward => ("Вперёд", "Forward"),
    SearchTitle => ("Поиск", "Search"),
    SearchRun => ("Искать", "Search"),
    SearchEmpty => ("Нет результатов", "No results"),
    SearchInRange => ("Только в текущей функции", "Current function only"),
    SearchButtonTip => ("Поиск (Ctrl+F)", "Search (Ctrl+F)"),
    SearchMatchCase => ("Учитывать регистр", "Match case"),
    SearchWhole => ("Целиком", "Whole string"),
    SearchNoFunction => ("Нет текущей функции", "No current function"),
    SearchOf => ("из", "of"),
    SearchLimitReached => (
        "показаны первые находки: достигнут предел",
        "showing the first hits: limit reached",
    ),
    ColSection => ("СЕКЦИЯ", "SECTION"),
    SampleOfferTitle => ("Образ открыт", "Sample opened"),
    SampleOfferBody => (
        "Запустить автоанализ после загрузки функций, чтобы заполнить карту статуса? «Не сейчас» — образ открыт и без него; запустить можно позже кнопкой «Запустить автоанализ» на панели инструментов.",
        "Run autoanalysis after functions load to fill the status map? «Not now» keeps the sample open without it; start it later with «Run autoanalysis» on the toolbar.",
    ),
    SampleOfferAuto => ("Анализировать", "Analyze"),
    SampleOfferLater => ("Не сейчас", "Not now"),
    SampleOfferLabelFile => ("Файл", "File"),
    SampleOfferLabelKind => ("Тип", "Kind"),
    SampleOfferLabelBits => ("Разрядность", "Bitness"),
    SampleOfferLabelBase => ("База образа", "Image base"),
    SampleOfferLabelEntry => ("Точка входа (VA)", "Entry point (VA)"),
    SampleOfferLabelEntryRva => ("Точка входа (RVA)", "Entry point (RVA)"),
    SampleOfferLabelFileSize => ("Размер файла", "File size"),
    SampleOfferLabelVirtSize => ("Виртуальный размер", "Virtual size"),
    SampleOfferLabelTimestamp => ("TimeDateStamp", "TimeDateStamp"),
    SampleOfferLabelSubsystem => ("Подсистема", "Subsystem"),
    SampleOfferLabelPdb => ("PDB рядом", "Sidecar PDB"),
    SampleOfferLabelSections => ("Секции", "Sections"),
    SampleOfferLabelModules => ("Модули", "Modules"),
    SampleOfferLabelFunctions => ("Функции", "Functions"),
    SampleOfferLabelVerFile => ("FileVersion", "FileVersion"),
    SampleOfferLabelVerProduct => ("ProductVersion", "ProductVersion"),
    SampleOfferLabelVerCompany => ("CompanyName", "CompanyName"),
    SampleOfferLabelVerDesc => ("FileDescription", "FileDescription"),
    SampleOfferLabelVerOrig => ("OriginalFilename", "OriginalFilename"),
    PaneImports => ("Импорты", "Imports"),
    PaneExports => ("Экспорты", "Exports"),
    PaneLocalTypes => ("Локальные типы", "Local Types"),
    PaneStrings => ("Строки", "Strings"),
    AutoanalyzePause => ("Приостановить автоанализ", "Pause autoanalyze"),
    AutoanalyzeResume => ("Продолжить автоанализ", "Resume autoanalyze"),
    /// UIFIX-1: «Запустить автоанализ» на панели инструментов вкладки.
    AutoanalyzeStart => ("Запустить автоанализ", "Run autoanalysis"),
    AutoanalyzeStartTip => (
        "Автоанализ этого образа ещё не запускался: снять снимки всех функций и заполнить карту статуса",
        "Autoanalysis of this sample has not run yet: snapshot every function and fill the status map",
    ),
    AutoanalyzeStartWaiting => (
        "Автоанализ начнётся, как только загрузится список функций",
        "Autoanalysis starts as soon as the function list is loaded",
    ),
    AutoanalyzeStartNoFunctions => (
        "Список функций не загрузился — анализировать нечего",
        "The function list failed to load — nothing to analyze",
    ),
    /// Явное сохранение: кнопка в шапке пула и tooltip'ы.
    SaveNow => ("Сохранить сейчас (Ctrl+S)", "Save now (Ctrl+S)"),
    SaveNoProject =>
        ("Проект не открыт — сохранять некуда", "No project is open — nothing to save to"),
    SaveDone => ("Проект сохранён", "Project saved"),
    /// Пере-чтение overlay проекта (rename/comment писал другой процесс).
    ReloadFromDisk =>
        ("Перечитать имена и комментарии (Ctrl+R)", "Reload names and comments (Ctrl+R)"),
    ReloadNoProject =>
        ("Проект не открыт — читать нечего", "No project is open — nothing to reload"),
    ReloadDone => ("Overlay проекта обновлён с диска", "Project overlay refreshed from disk"),
    ReloadFailed => ("Не удалось перечитать overlay", "Overlay reload failed"),
    /// Debug-context tool window (minidump-only): title, sections
    /// (Exception / Threads / Handles / Modules), empty-state.
    PaneDebug => ("Отладка", "Debug"),
    DebugExceptionHeader => ("Исключение", "Exception"),
    DebugThreadsHeader => ("Нити", "Threads"),
    DebugHandlesHeader => ("Хендлы", "Handles"),
    DebugUnloadedHeader => ("Выгруженные модули", "Unloaded modules"),
    /// T8: Hidden modules (`lm v` в WinDbg) — модули не в стандартном списке.
    DebugHiddenHeader => ("Скрытые модули", "Hidden modules"),
    DebugNoException => (
        "Нет исключения — дамп снят с работающего процесса",
        "No exception — dump of a running process",
    ),
    DebugNoThreads => ("Нет нитей в потоке", "No threads in the stream"),
    DebugNoStack => (
        "Стек не раскручен (нет thread context или битые фреймы)",
        "Stack not walked (no thread context or broken frames)",
    ),
    DebugNoHandles => (
        "Нет хендлов (нужен MiniDumpWithHandleData)",
        "No handles (needs MiniDumpWithHandleData)",
    ),
    DebugNoUnloaded => ("Нет выгруженных модулей", "No unloaded modules"),
    /// T8: пустая секция «Hidden modules» — писатель не дал `PEB.Ldr` /
    /// memory-info list, либо действительно ничего не спрятано.
    DebugNoHidden => ("Скрытых модулей нет", "No hidden modules"),
    /// EXT-1: модули без страницы заголовков в дампе (`MiniDumpNormal`) и
    /// откуда их байты — с диска или ниоткуда.
    DebugHeaderlessHeader => ("Модули без страниц в дампе", "Modules without pages in the dump"),
    DebugNoHeaderless =>
        ("Заголовки всех модулей — в дампе", "Every module's headers are in the dump"),
    DebugImageFromDisk => ("образ с диска", "image from disk"),
    DebugImageMissing => ("образа нет — не читается", "no image — not read"),
    /// T8: короткие ярлыки для колонки `Evidence` таблицы hidden modules.
    /// Все — существительные без глагола, помещаются в узкую ячейку.
    HiddenEvInLdrNotInList => ("В Ldr, не в списке", "In Ldr, not in list"),
    HiddenEvInListNotInLdr => ("В списке, не в Ldr", "In list, not in Ldr"),
    HiddenEvUnlinkedInLoad => ("Отвязан из InLoadOrder", "Unlinked from InLoadOrder"),
    HiddenEvUnlinkedInMemory => ("Отвязан из InMemoryOrder", "Unlinked from InMemoryOrder"),
    HiddenEvUnlinkedInInit => ("Отвязан из InInitOrder", "Unlinked from InInitOrder"),
    HiddenEvPeHeader => ("PE-заголовок в регионе", "PE header in region"),
    HiddenEvImageRegion => ("MEM_IMAGE-регион", "MEM_IMAGE region"),
    HiddenEvOther => ("Другое (новый rdex-вариант)", "Other (new rdex kind)"),
    /// `crash_summary` баннер сверху и кнопка копирования стеков.
    DebugCrashedIn => ("Упало в", "Crashed in"),
    DebugCopyStacks => ("Копировать стеки", "Copy stacks"),
    DebugStacksCopied => ("Стеки скопированы", "Stacks copied"),
    /// Тулбар графа CFG/Flow: hover-подсказки чекбоксов и кнопок.
    GraphFit => ("вписать граф (F)", "fit graph (F)"),
    GraphMinimap => ("миникарта", "minimap"),
    GraphAnimate => ("анимации", "animations"),
    GraphPulse => ("пульс рёбер", "edge pulse"),
    GraphDim => ("приглушать несвязанное", "dim unrelated"),
    GraphLabels => ("подписи T/F у ветвлений", "T/F edge labels"),
    GraphStats => ("оверлей статистики", "stats overlay"),
    GraphDirection => ("направление", "direction"),
    GraphEdges => ("стиль рёбер", "edge style"),
    GraphWheelZoom => ("колесо ↔ zoom", "wheel ↔ zoom"),
    StatusSample => ("образец:", "cur.sample:"),
    StatusRenameSessionOnly => (
        "Имя действует до закрытия: образ не в проекте",
        "Name lives until close: the sample is not in a project",
    ),
    SampleStoreFailed => (
        "Сохранённый анализ образца недоступен — правки только до закрытия: {err}",
        "The saved analysis of this sample is unavailable — edits last until close: {err}",
    ),
    RenameTitle => ("Имя функции", "Function name"),
    RenameHint => ("F2 / двойной клик — переименовать", "F2 / double-click — rename"),
    RenameApply => ("Применить", "Apply"),
    RenameCancel => ("Отмена", "Cancel"),
    ColIat => ("IAT", "IAT"),
    ColOrdinal => ("ОРДИНАЛ", "ORDINAL"),
    ColSize => ("РАЗМЕР", "SIZE"),
    /// A14: колонки окна Консоли.
    ColTime => ("ВРЕМЯ", "TIME"),
    ColLevel => ("УРОВЕНЬ", "LEVEL"),
    ColTarget => ("ЦЕЛЬ", "TARGET"),
    ColMessage => ("СООБЩЕНИЕ", "MESSAGE"),
    /// A14: подпись контекстного меню заголовка таблицы Консоли.
    ConsoleColumnsMenu => ("Колонки", "Columns"),
    ColSegment => ("СЕГМЕНТ", "SEGMENT"),
    ColLength => ("ДЛИНА", "LEN"),
    ColKind => ("ТИП", "KIND"),
    ColText => ("ТЕКСТ", "TEXT"),
    TableFilterHint => ("фильтр…", "Filter"),
    ImportsEmpty => ("Нет импортов", "No imports"),
    ExportsEmpty => ("Нет экспортов", "No exports"),
    TypesEmpty =>
        ("Нет типов — нет PDB или арена пуста", "No types — no PDB or the arena is empty"),
    StringsEmpty => ("Нет строк", "No strings"),
    ImportsLoading => ("чтение импортов…", "reading imports…"),
    ExportsLoading => ("чтение экспортов…", "reading exports…"),
    TypesLoading => ("чтение типов…", "reading types…"),
    StringsLoading => ("чтение строк…", "reading strings…"),
    StringKindAscii => ("ASCII", "ASCII"),
    StringKindUtf16 => ("UTF-16", "UTF-16"),
    MainEntry => ("[main entry]", "[main entry]"),
    TypesDefEmpty => ("Выберите тип", "Select a type"),
    /// Статус: переход по ссылке листинга не удался (`{addr}` — адрес).
    StatusFollowFailed => (
        "Переход не удался: {addr} вне листинга",
        "Cannot follow: {addr} is not in the listing",
    ),
    /// Статус: `N` на метке блока — имена меток пока не хранятся.
    StatusRenameLabelUnsupported => (
        "Метки блоков пока не переименовываются — только функции",
        "Block labels cannot be renamed yet — only functions",
    ),
    /// Toast: комментарий не сохранён в `.vectre`. Подстрочный `{err}` —
    /// причина от redb / файловой системы.
    CommentNotSaved => (
        "Комментарий не сохранён в проект: {err}",
        "Comment not saved to the project: {err}",
    ),
    /// Toast: rename не записан в `.vectre` (диск / redb сломались).
    /// In-memory rename применён — на следующем открытии проекта старое
    /// имя вернётся, поэтому пользователю надо это видеть, а не только
    /// в журнал (D3-C1/D4-D3 аудита autoanalyze).
    RenameNotSaved => (
        "Переименование не сохранено в проект: {err}",
        "Rename not saved to the project: {err}",
    ),
    /// Toast: индекс функций не записан в `.vectre` (после discovery /
    /// autoanalyze). Такой же класс тихой потери, как rename.
    IndexNotSaved => (
        "Индекс функций не сохранён в проект: {err}",
        "Function index not saved to the project: {err}",
    ),
    /// Toast: пользовательский seed «Make function here» (B9b, P в IDA)
    /// не записан в `.vectre`. Оптимистичный FunctionRow откачен.
    MakeFunctionNotSaved => (
        "«Сделать функцией» не сохранено в проект: {err}",
        "Make function not saved to the project: {err}",
    ),
    /// Toast: клик «Make function» без открытого проекта — persist
    /// невозможен, seed прожил бы только эту сессию. Пока просто
    /// подсказка без выполнения действия.
    MakeFunctionNoProject => (
        "«Сделать функцией»: образ не в проекте — семя сохраняется в .vectre",
        "Make function: the sample is not in a project — the seed is persisted in .vectre",
    ),
    /// Toast: клик «Make function» по не-исполняемому адресу (data
    /// section, вне секций, между функциями). Действие отклонено.
    MakeFunctionNotCode => (
        "«Сделать функцией»: адрес вне исполняемой секции",
        "Make function: address is outside any executable section",
    ),
    /// Toast (UI-C-12): seed'ы «Make function here» не прочитались — индекс функций не сохраняется.
    SeedsUnreadable => (
        "Пользовательские функции образа не прочитаны из проекта — индекс функций не будет сохранён: {err}",
        "User functions of the image could not be read from the project — the function index will not be saved: {err}",
    ),
    /// Toast (UI-C-10): «Сохранить» до конца загрузки функций — сохранять нечего.
    SaveNotReady => (
        "Функции ещё загружаются — сохранять пока нечего",
        "Functions are still loading — nothing to save yet",
    ),
    /// Статус (UI-C-13): `X` до конца discovery — входящие перекрёстки ждут финального списка функций.
    StatusXrefsWaitDiscovery => (
        "Перекрёстные ссылки — после поиска функций",
        "Cross-references are available once function discovery finishes",
    ),
    /// Подсказка библиотеки в Импортах (UI-V-20).
    ImportTipLibrary => (
        "{name} · {count} импортов · клик — свернуть/развернуть",
        "{name} · {count} imports · click to collapse/expand",
    ),
    /// Подсказка импорта: куда ведёт клик (UI-V-20).
    ImportTipGoto => ("Перейти к IAT-слоту {addr} · {name}", "Go to IAT slot {addr} · {name}"),
    /// Подсказка строки Сегментов (UI-V-20).
    SegmentTipGoto => ("Перейти к {name} · {addr}", "Go to {name} · {addr}"),
    /// Подсказка ячейки начала сегмента (UI-V-20).
    SegmentTipStart => ("Начало сегмента {name}", "Start of segment {name}"),
    /// Метка отложенного импорта (`/DELAYLOAD`) после имени в Импортах.
    ImportDelayTag => ("[отложенный]", "[delay-load]"),
    /// STR-UI: чип «Строки» на панели инструментов — подсказка.
    StringsToolTip =>
        ("Строки этого образца — отдельное окно", "Strings of this sample — own window"),
    /// Заголовок окна строк образца; `{name}` — имя образца.
    StringsWindowTitle => ("Строки — {name}", "Strings — {name}"),
    StringsFilterHint => ("подстрока, без учёта регистра", "substring, case-insensitive"),
    StringsRegexHint => ("регулярное выражение", "regular expression"),
    StringsRegexTip => (
        "Регулярное выражение (синтаксис Rust regex), без учёта регистра",
        "Regular expression (Rust regex syntax), case-insensitive",
    ),
    /// Неверное регулярное выражение; `{err}` — текст ошибки `regex`.
    StringsRegexError => ("Ошибка в выражении: {err}", "Invalid expression: {err}"),
    StringsMinLen => ("мин. длина", "min length"),
    StringsMinLenTip => ("Не короче стольких символов", "At least this many characters"),
    /// Флажок вида строк; `{kind}` — подпись вида.
    StringsKindTip => ("Показывать строки вида {kind}", "Show {kind} strings"),
    /// Строка состояния: `{shown}` из `{total}`.
    StringsShown => ("{shown} из {total}", "{shown} of {total}"),
    StringsFiltering => ("фильтрация…", "filtering…"),
    StringsXrefsPending => ("ссылки считаются…", "counting references…"),
    StringsXrefsWait => (
        "число ссылок — после поиска функций",
        "reference counts — after function discovery",
    ),
    StringsGoListing => ("Перейти в листинг", "Go to listing"),
    StringsGoHex => ("Показать в Hex", "Show in Hex"),
    StringsCopyAddr => ("Копировать адрес", "Copy address"),
    StringsCopyText => ("Копировать текст", "Copy text"),
    StringsCopyRows =>
        ("Копировать выделенное (адрес и текст)", "Copy selection (address and text)"),
    StringsShowXrefs => ("Показать ссылки", "Show references"),
    ColXrefs => ("XREF", "XREF"),
    /// LST-4: чип «Диагностики» на панели инструментов и заголовок окна.
    PaneDiagnostics => ("Диагностики", "Diagnostics"),
    /// Подсказка чипа; `{counts}` — счёт по уровням (`12 in 3 group(s): …`).
    DiagnosticsToolTip => (
        "Что сказали загрузка и обходы этого образца — группами по коду: {counts}",
        "What loading and the walks said about this sample, grouped by code: {counts}",
    ),
    DiagnosticsToolTipNone =>
        ("Диагностик у этого образца нет", "This sample has no diagnostics"),
    /// Заголовок окна; `{name}` — имя образца.
    DiagnosticsWindowTitle => ("Диагностики — {name}", "Diagnostics — {name}"),
    DiagLoading => ("диагностики считаются…", "collecting diagnostics…"),
    DiagEmpty => ("Диагностик нет: образ прочитан как лежит", "No diagnostics: the image read as it is"),
    DiagLevelInfo => ("инфо", "info"),
    DiagLevelWarn => ("внимание", "warn"),
    DiagLevelError => ("ошибка", "error"),
    /// Флажок уровня; `{level}` — подпись уровня.
    DiagLevelTip => ("Показывать уровень «{level}»", "Show level «{level}»"),
    DiagExpandAll => ("раскрыть все", "expand all"),
    DiagColLevel => ("УРОВЕНЬ", "LEVEL"),
    DiagColCode => ("КОД", "CODE"),
    DiagColCount => ("ЧИСЛО", "COUNT"),
    DiagColWhere => ("ГДЕ", "WHERE"),
    /// Строка состояния: строк, групп, показано строк таблицы.
    DiagStatus => (
        "{lines} строк в {groups} группах · показано {rows}",
        "{lines} lines in {groups} groups · {rows} shown",
    ),
    DiagToggle => ("Раскрыть / свернуть группу", "Expand / collapse group"),
    DiagCopyGroup => ("Копировать строки группы", "Copy the group's lines"),
    DiagCopyLine => ("Копировать строку", "Copy line"),
    DiagCopySelection => ("Копировать выделенное", "Copy selection"),
    /// Подсказка «Сохранить», когда есть несохранённое (`App::has_unsaved`).
    SaveHasUnsaved => (
        "Есть несохранённое — сохранить сейчас (Ctrl+S)",
        "Unsaved changes — save now (Ctrl+S)",
    ),
    /// Подтверждение паузы автоанализа.
    PauseConfirmTitle => ("Приостановить автоанализ?", "Pause autoanalysis?"),
    PauseConfirmBody => (
        "Автоанализ текущего образца остановится до нажатия «Продолжить». \
         Уже посчитанное не пропадёт.",
        "Autoanalysis of the current sample stops until you press Resume. \
         Nothing computed so far is lost.",
    ),
    ConfirmYes => ("Да", "Yes"),
    /// «Сохранить» не записал индекс: пользовательские функции не прочитаны.
    SaveBlockedSeeds => (
        "пользовательские функции образа не прочитаны из проекта",
        "the image's user functions could not be read from the project",
    ),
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
    RecoveryWhyMissingOrigin => ("Исходная сессия не найдена", "Editing session is missing"),
    ConfirmExitDrafts => (
        "Неприменённые черновики будут потеряны при выходе. Отмените выход, чтобы скопировать или применить их.",
        "Unapplied drafts will be lost on exit. Cancel to copy or apply them.",
    ),
}
