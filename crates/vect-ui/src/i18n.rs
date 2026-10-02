//! User-visible Russian/English strings for the VectRE GUI.
//!
//! A [`Locale`] plus [`Key`] table — no i18n crate. Default is
//! [`Locale::Ru`]: the operator-facing language of this tree. Missing or
//! unknown `[application] language` values fall back to that default.
//!
//! Lookups are cheap and happen every frame, so changing the language in
//! Settings repaints chrome on the next frame without a restart. Tray
//! menu labels (Windows) are built at process start and need a restart.

use std::fmt;

/// UI language persisted as `[application] language` (`"ru"` / `"en"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    /// Default. Matches the existing Russian analysis chrome.
    #[default]
    Ru,
    En,
}

impl Locale {
    /// Stable code written to `VectRE.app`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Ru => "ru",
            Self::En => "en",
        }
    }

    /// Parse a persisted code. Unknown values are `None` so the caller
    /// can fall back to [`Locale::Ru`].
    #[must_use]
    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "ru" => Some(Self::Ru),
            "en" => Some(Self::En),
            _ => None,
        }
    }

    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Ru, Self::En]
    }

    /// Native name in the language picker — not translated, so the
    /// operator can always find their language.
    #[must_use]
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::Ru => "Русский",
            Self::En => "English",
        }
    }

    #[must_use]
    pub const fn t(self, key: Key) -> &'static str {
        match self {
            Self::Ru => key.ru(),
            Self::En => key.en(),
        }
    }

    /// `{n} image(s) · overlay` / `{n} образ(а|ов) · overlay`.
    #[must_use]
    pub fn library_images(self, n: usize) -> String {
        match self {
            Self::En => {
                let word = if n == 1 { "image" } else { "images" };
                format!("{n} {word} · overlay")
            }
            Self::Ru => {
                let word = ru_plural(n, "образ", "образа", "образов");
                format!("{n} {word} · overlay")
            }
        }
    }

    /// `{n} sample(s)` / `{n} семпл(а|ов)` — хаб проекта.
    #[must_use]
    pub fn samples_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} {}", if n == 1 { "sample" } else { "samples" }),
            Self::Ru => format!("{n} {}", ru_plural(n, "семпл", "семпла", "семплов")),
        }
    }

    /// `{n} entry/entries` / `{n} запис(ь|и|ей)`.
    #[must_use]
    pub fn console_entries(self, n: usize) -> String {
        match self {
            Self::En => {
                let word = if n == 1 { "entry" } else { "entries" };
                format!("{n} {word}")
            }
            Self::Ru => {
                let word = ru_plural(n, "запись", "записи", "записей");
                format!("{n} {word}")
            }
        }
    }
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// One user-visible chrome / analysis string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    NavWorkspace,
    NavProject,
    NavTypes,
    NavSettings,
    NavExpand,
    NavCollapse,
    NavVisAutoHide,
    NavVisManual,
    NavVisAlwaysVisible,
    SettingsNavRail,
    SettingsNavHintAutoHide,
    SettingsNavHintManual,
    SettingsNavHintAlwaysVisible,
    SettingsLanguage,
    SettingsTabProgram,
    SettingsTabProjects,
    StatusReady,
    Console,
    StatusNotInProject,
    ConfirmExitTitle,
    ConfirmExitBody,
    ConfirmExitCta,
    ConfirmCancel,
    SettingsTitle,
    ConsoleTitle,
    DiagnosticsTitle,
    ProfilerTitle,
    ProfilerMemory,
    ProfilerMemoryHint,
    ProfilerStacks,
    ProfilerViewer,
    ProfilerSaved,
    ProfilerSourceCopied,
    PaneListing,
    PaneGraph,
    PaneC,
    /// RV-H H7: полоса панели C — `done = false` печати.
    CPartial,
    /// RV-H H7: полоса панели C — предел печати (за ней — «N из M»).
    CTruncated,
    PaneHex,
    LibraryProject,
    SymbolsHeader,
    SectionsHeader,
    SectionsEmpty,
    SettingsAutosave,
    SettingsAutosaveDiscover,
    SettingsAutosaveDiscoverHint,
    SettingsAutosaveAutoanalyze,
    SettingsAutosaveAutoanalyzeHint,
    SettingsAutosaveLogs,
    SettingsAutosaveLogsHint,
    SearchHint,
    ColAddr,
    ColName,
    ColHex,
    ColAscii,
    StateComputing,
    ListingChunkFailed,
    StateEmpty,
    SampleLockedHint,
    XrefsHeader,
    SplashTagline,
    SplashIdle,
    SplashLoading,
    ConsoleClear,
    ConsoleExport,
    ConsoleExportHint,
    ConsoleEmpty,
    LevelTrace,
    LevelDebug,
    LevelInfo,
    LevelWarn,
    LevelError,
    SearchModeName,
    SearchModeString,
    SearchModeInsn,
    SearchModeHex,
    SearchModePattern,
    SearchModeComment,
    TabsEmptyHint,
    SettingsProjectsDir,
    SettingsArtifactsDir,
    SettingsProjectsDirHint,
    SettingsArtifactsDirHint,
    ProjectTitle,
    ProjectRecent,
    SettingsBrowse,
    HomeTitle,
    HomeBody,
    HomeOpenProject,
    HomeOpenFile,
    DropAddToProject,
    DropOpen,
    DropOpenProject,
    SettingsMcp,
    SettingsMcpPort,
    SettingsMcpNoToken,
    SettingsMcpToken,
    SettingsMcpCopyUrl,
    SettingsMcpCopyJson,
    SettingsMcpCopyCmd,
    SettingsMcpHint,
    SettingsMcpGuiTitle,
    SettingsMcpGuiEnabled,
    SettingsMcpGuiHint,
    SettingsMcpGuiToken,
    SettingsMcpShow,
    SettingsMcpHide,
    SettingsMcpCopyToken,
    SettingsMcpRegenerate,
    SettingsMcpGuiNoToken,
    SettingsMcpGuiNoTokenWarn,
    SettingsMcpAgentWritesPaused,
    SettingsMcpAgentWritesHint,
    SettingsMcpCopyClaude,
    SettingsMcpCopyGuiJson,
    SettingsMcpJsonHint,
    SettingsMcpRestart,
    McpStatusOff,
    McpStatusStarting,
    McpStatusRunning,
    McpStatusFailed,
    McpStatusStopping,
    McpHostFailed,
    McpAgentMessage,
    /// MG-6: канал «MCP» консоли и точка статус-бара.
    ConsoleChannelLog,
    ConsoleChannelMcp,
    McpColTool,
    McpColArgs,
    McpColImage,
    McpColMs,
    McpColOutcome,
    McpColWrite,
    McpColCalls,
    McpColErrors,
    McpColP50,
    McpColP95,
    McpColMax,
    McpColLastMinute,
    McpColAvgSize,
    McpAllTools,
    McpOutcomeAll,
    McpOutcomeNotOk,
    McpOnlyWrites,
    McpMetrics,
    McpMetricsReset,
    McpMetricsResetHint,
    McpFullArgs,
    McpFullArgsHint,
    McpEmpty,
    McpHostOff,
    McpHostOn,
    McpExportHint,
    McpPollNote,
    McpPollHint,
    McpMsHint,
    McpStatusHint,
    McpSelectHint,
    McpDetArgs,
    McpDetError,
    McpDetChange,
    McpDetTime,
    SettingsMcpServerTitle,
    HubProjects,
    HubAccept,
    HubCancel,
    HubFreeSamples,
    HubFilterHint,
    HubFilterLoading,
    HubColName,
    HubColFormat,
    HubColHash,
    HubColSize,
    HubColState,
    HubColDir,
    HubColumns,
    HubNewProject,
    HubOpenExisting,
    HubAddToProjectTip,
    HubRenameTip,
    HubRemoveTip,
    HubForgetProject,
    HubCloseWorkspace,
    HubRefresh,
    HubAddFree,
    HubAttachTo,
    HubAttachNoTarget,
    HubForgetFree,
    HubMenuOpen,
    HubMoveTo,
    HubAttachMenu,
    HubDetach,
    HubDeleteProject,
    HubCopyPath,
    HubNoPending,
    HubPendingN,
    HubPendingTip,
    HubUndo,
    HubUndoAll,
    HubAcceptN,
    HubStCurrent,
    HubStNew,
    HubStRenamed,
    HubStMissing,
    HubStUnreadable,
    HubStLoading,
    HubStAdded,
    HubStMovedFrom,
    HubStOpen,
    HubEmptyProject,
    HubProjectsEmpty,
    HubFreeEmpty,
    HubDropInto,
    HubDropFree,
    HubDropNowhere,
    HubErrExists,
    HubErrName,
    HubErrDuplicate,
    HubErrNotLoaded,
    HubErrAlreadyFree,
    HubErrIsCurrent,
    HubErrUnavailable,
    HubPlanDropped,
    HubHint,
    HubSelected,
    HubApplying,
    HubOpCreate,
    HubOpRename,
    HubOpDelete,
    HubOpForget,
    HubOpAttach,
    HubOpMove,
    HubRegistryCorrupt,
    HubRegistryUnreadable,
    HubOpDetach,
    HubOpAddFree,
    HubOpForgetFree,
    HubConfirmApplyTitle,
    HubConfirmDelete,
    HubConfirmDeleteFrees,
    HubConfirmDeleteEmpty,
    HubConfirmDeleteUnreadable,
    HubDeleteWaitsRead,
    HubConfirmAnnotations,
    HubConfirmApply,
    HubConfirmDiscardTitle,
    HubConfirmDiscardBody,
    HubConfirmDiscard,
    HubSampleUnlocked,
    HubSampleAnalyzed,
    CloseTabTitle,
    CloseTabBody,
    CloseTabDirtyBody,
    CloseTabSave,
    CloseTabDiscard,
    CloseTabConfirm,
    FunctionsFilterHint,
    FunctionsLoading,
    ColStart,
    AnalysisBusy,
    AnalysisIdle,
    AnalysisPaused,
    AnalysisPhaseReading,
    AnalysisPhaseParsing,
    AnalysisPhaseFunctions,
    AnalysisPhaseSymbols,
    AnalysisPhaseCfg,
    AnalysisPhaseListing,
    AnalysisPhaseDecompile,
    AnalysisPhaseXrefs,
    AnalysisPhaseSearch,
    AnalysisPhaseDone,
    AnalysisPhasePending,
    NavBack,
    NavForward,
    SearchTitle,
    SearchRun,
    SearchEmpty,
    SearchInRange,
    SearchButtonTip,
    SearchMatchCase,
    SearchWhole,
    SearchNoFunction,
    SearchOf,
    SearchLimitReached,
    ColSection,
    SampleOfferTitle,
    SampleOfferBody,
    SampleOfferAuto,
    SampleOfferLater,
    SampleOfferLabelFile,
    SampleOfferLabelKind,
    SampleOfferLabelBits,
    SampleOfferLabelBase,
    SampleOfferLabelEntry,
    SampleOfferLabelEntryRva,
    SampleOfferLabelFileSize,
    SampleOfferLabelVirtSize,
    SampleOfferLabelTimestamp,
    SampleOfferLabelSubsystem,
    SampleOfferLabelPdb,
    SampleOfferLabelSections,
    SampleOfferLabelModules,
    SampleOfferLabelFunctions,
    SampleOfferLabelVerFile,
    SampleOfferLabelVerProduct,
    SampleOfferLabelVerCompany,
    SampleOfferLabelVerDesc,
    SampleOfferLabelVerOrig,
    PaneImports,
    PaneExports,
    PaneLocalTypes,
    PaneStrings,
    AutoanalyzePause,
    AutoanalyzeResume,
    /// UIFIX-1: «Запустить автоанализ» на панели инструментов вкладки.
    AutoanalyzeStart,
    AutoanalyzeStartTip,
    AutoanalyzeStartWaiting,
    AutoanalyzeStartNoFunctions,
    /// Явное сохранение: кнопка в шапке пула и tooltip'ы.
    SaveNow,
    SaveNoProject,
    SaveDone,
    /// Пере-чтение overlay проекта (rename/comment писал другой процесс).
    ReloadFromDisk,
    ReloadNoProject,
    ReloadDone,
    ReloadFailed,
    /// Debug-context tool window (minidump-only): title, sections
    /// (Exception / Threads / Handles / Modules), empty-state.
    PaneDebug,
    DebugExceptionHeader,
    DebugThreadsHeader,
    DebugHandlesHeader,
    DebugUnloadedHeader,
    /// T8: Hidden modules (`lm v` в WinDbg) — модули не в стандартном списке.
    DebugHiddenHeader,
    DebugNoException,
    DebugNoThreads,
    DebugNoStack,
    DebugNoHandles,
    DebugNoUnloaded,
    /// T8: пустая секция «Hidden modules» — писатель не дал `PEB.Ldr` /
    /// memory-info list, либо действительно ничего не спрятано.
    DebugNoHidden,
    /// EXT-1: модули без страницы заголовков в дампе (`MiniDumpNormal`) и
    /// откуда их байты — с диска или ниоткуда.
    DebugHeaderlessHeader,
    DebugNoHeaderless,
    DebugImageFromDisk,
    DebugImageMissing,
    /// T8: короткие ярлыки для колонки `Evidence` таблицы hidden modules.
    /// Все — существительные без глагола, помещаются в узкую ячейку.
    HiddenEvInLdrNotInList,
    HiddenEvInListNotInLdr,
    HiddenEvUnlinkedInLoad,
    HiddenEvUnlinkedInMemory,
    HiddenEvUnlinkedInInit,
    HiddenEvPeHeader,
    HiddenEvImageRegion,
    HiddenEvOther,
    /// `crash_summary` баннер сверху и кнопка копирования стеков.
    DebugCrashedIn,
    DebugCopyStacks,
    DebugStacksCopied,
    /// Тулбар графа CFG/Flow: hover-подсказки чекбоксов и кнопок.
    GraphFit,
    GraphMinimap,
    GraphAnimate,
    GraphPulse,
    GraphDim,
    GraphLabels,
    GraphStats,
    GraphDirection,
    GraphEdges,
    GraphWheelZoom,
    StatusSample,
    StatusRenameSessionOnly,
    RenameTitle,
    RenameHint,
    RenameApply,
    RenameCancel,
    ColIat,
    ColOrdinal,
    ColSize,
    /// A14: колонки окна Консоли.
    ColTime,
    ColLevel,
    ColTarget,
    ColMessage,
    /// A14: подпись контекстного меню заголовка таблицы Консоли.
    ConsoleColumnsMenu,
    ColSegment,
    ColLength,
    ColKind,
    ColText,
    TableFilterHint,
    ImportsEmpty,
    ExportsEmpty,
    TypesEmpty,
    StringsEmpty,
    ImportsLoading,
    ExportsLoading,
    TypesLoading,
    StringsLoading,
    StringKindAscii,
    StringKindUtf16,
    MainEntry,
    TypesDefEmpty,
    /// Статус: переход по ссылке листинга не удался (`{addr}` — адрес).
    StatusFollowFailed,
    /// Статус: `N` на метке блока — имена меток пока не хранятся.
    StatusRenameLabelUnsupported,
    /// Toast: комментарий не сохранён в `.vectre`. Подстрочный `{err}` —
    /// причина от redb / файловой системы.
    CommentNotSaved,
    /// Toast: rename не записан в `.vectre` (диск / redb сломались).
    /// In-memory rename применён — на следующем открытии проекта старое
    /// имя вернётся, поэтому пользователю надо это видеть, а не только
    /// в журнал (D3-C1/D4-D3 аудита autoanalyze).
    RenameNotSaved,
    /// Toast: индекс функций не записан в `.vectre` (после discovery /
    /// autoanalyze). Такой же класс тихой потери, как rename.
    IndexNotSaved,
    /// Toast: пользовательский seed «Make function here» (B9b, P в IDA)
    /// не записан в `.vectre`. Оптимистичный FunctionRow откачен.
    MakeFunctionNotSaved,
    /// Toast: клик «Make function» без открытого проекта — persist
    /// невозможен, seed прожил бы только эту сессию. Пока просто
    /// подсказка без выполнения действия.
    MakeFunctionNoProject,
    /// Toast: клик «Make function» по не-исполняемому адресу (data
    /// section, вне секций, между функциями). Действие отклонено.
    MakeFunctionNotCode,
    /// Toast (UI-C-12): seed'ы «Make function here» не прочитались — индекс функций не сохраняется.
    SeedsUnreadable,
    /// Toast (UI-C-10): «Сохранить» до конца загрузки функций — сохранять нечего.
    SaveNotReady,
    /// Статус (UI-C-13): `X` до конца discovery — входящие перекрёстки ждут финального списка функций.
    StatusXrefsWaitDiscovery,
    /// Подсказка библиотеки в Импортах (UI-V-20).
    ImportTipLibrary,
    /// Подсказка импорта: куда ведёт клик (UI-V-20).
    ImportTipGoto,
    /// Подсказка строки Сегментов (UI-V-20).
    SegmentTipGoto,
    /// Подсказка ячейки начала сегмента (UI-V-20).
    SegmentTipStart,
    /// Метка отложенного импорта (`/DELAYLOAD`) после имени в Импортах.
    ImportDelayTag,
    /// STR-UI: чип «Строки» на панели инструментов — подсказка.
    StringsToolTip,
    /// Заголовок окна строк образца; `{name}` — имя образца.
    StringsWindowTitle,
    StringsFilterHint,
    StringsRegexHint,
    StringsRegexTip,
    /// Неверное регулярное выражение; `{err}` — текст ошибки `regex`.
    StringsRegexError,
    StringsMinLen,
    StringsMinLenTip,
    /// Флажок вида строк; `{kind}` — подпись вида.
    StringsKindTip,
    /// Строка состояния: `{shown}` из `{total}`.
    StringsShown,
    StringsFiltering,
    StringsXrefsPending,
    StringsXrefsWait,
    StringsGoListing,
    StringsGoHex,
    StringsCopyAddr,
    StringsCopyText,
    StringsCopyRows,
    StringsShowXrefs,
    ColXrefs,
    /// Подсказка «Сохранить», когда есть несохранённое (`App::has_unsaved`).
    SaveHasUnsaved,
    /// Подтверждение паузы автоанализа.
    PauseConfirmTitle,
    PauseConfirmBody,
    ConfirmYes,
    /// «Сохранить» не записал индекс: пользовательские функции не прочитаны.
    SaveBlockedSeeds,
}

impl Key {
    /// Every key — used to assert both tables are complete and non-empty.
    #[cfg(test)]
    pub const ALL: &'static [Key] = &[
        Self::NavWorkspace,
        Self::NavProject,
        Self::NavTypes,
        Self::NavSettings,
        Self::NavExpand,
        Self::NavCollapse,
        Self::NavVisAutoHide,
        Self::NavVisManual,
        Self::NavVisAlwaysVisible,
        Self::SettingsNavRail,
        Self::SettingsNavHintAutoHide,
        Self::SettingsNavHintManual,
        Self::SettingsNavHintAlwaysVisible,
        Self::SettingsLanguage,
        Self::SettingsTabProgram,
        Self::SettingsTabProjects,
        Self::StatusReady,
        Self::Console,
        Self::StatusNotInProject,
        Self::ConfirmExitTitle,
        Self::ConfirmExitBody,
        Self::ConfirmExitCta,
        Self::ConfirmCancel,
        Self::SettingsTitle,
        Self::ConsoleTitle,
        Self::DiagnosticsTitle,
        Self::ProfilerTitle,
        Self::ProfilerMemory,
        Self::ProfilerMemoryHint,
        Self::ProfilerStacks,
        Self::ProfilerViewer,
        Self::ProfilerSaved,
        Self::ProfilerSourceCopied,
        Self::PaneListing,
        Self::PaneGraph,
        Self::PaneC,
        Self::CPartial,
        Self::CTruncated,
        Self::PaneHex,
        Self::LibraryProject,
        Self::SymbolsHeader,
        Self::SectionsHeader,
        Self::SectionsEmpty,
        Self::SettingsAutosave,
        Self::SettingsAutosaveDiscover,
        Self::SettingsAutosaveDiscoverHint,
        Self::SettingsAutosaveAutoanalyze,
        Self::SettingsAutosaveAutoanalyzeHint,
        Self::SettingsAutosaveLogs,
        Self::SettingsAutosaveLogsHint,
        Self::SearchHint,
        Self::ColAddr,
        Self::ColName,
        Self::ColHex,
        Self::ColAscii,
        Self::StateComputing,
        Self::ListingChunkFailed,
        Self::StateEmpty,
        Self::SampleLockedHint,
        Self::XrefsHeader,
        Self::SplashTagline,
        Self::SplashIdle,
        Self::SplashLoading,
        Self::ConsoleClear,
        Self::ConsoleExport,
        Self::ConsoleExportHint,
        Self::ConsoleEmpty,
        Self::LevelTrace,
        Self::LevelDebug,
        Self::LevelInfo,
        Self::LevelWarn,
        Self::LevelError,
        Self::SearchModeName,
        Self::SearchModeString,
        Self::SearchModeInsn,
        Self::SearchModeHex,
        Self::SearchModePattern,
        Self::SearchModeComment,
        Self::TabsEmptyHint,
        Self::SettingsProjectsDir,
        Self::SettingsArtifactsDir,
        Self::SettingsProjectsDirHint,
        Self::SettingsArtifactsDirHint,
        Self::ProjectTitle,
        Self::ProjectRecent,
        Self::SettingsBrowse,
        Self::HomeTitle,
        Self::HomeBody,
        Self::HomeOpenProject,
        Self::HomeOpenFile,
        Self::DropAddToProject,
        Self::DropOpen,
        Self::DropOpenProject,
        Self::SettingsMcp,
        Self::SettingsMcpPort,
        Self::SettingsMcpNoToken,
        Self::SettingsMcpToken,
        Self::SettingsMcpCopyUrl,
        Self::SettingsMcpCopyJson,
        Self::SettingsMcpCopyCmd,
        Self::SettingsMcpHint,
        Self::SettingsMcpGuiTitle,
        Self::SettingsMcpGuiEnabled,
        Self::SettingsMcpGuiHint,
        Self::SettingsMcpGuiToken,
        Self::SettingsMcpShow,
        Self::SettingsMcpHide,
        Self::SettingsMcpCopyToken,
        Self::SettingsMcpRegenerate,
        Self::SettingsMcpGuiNoToken,
        Self::SettingsMcpGuiNoTokenWarn,
        Self::SettingsMcpAgentWritesPaused,
        Self::SettingsMcpAgentWritesHint,
        Self::SettingsMcpCopyClaude,
        Self::SettingsMcpCopyGuiJson,
        Self::SettingsMcpJsonHint,
        Self::SettingsMcpRestart,
        Self::McpStatusOff,
        Self::McpStatusStarting,
        Self::McpStatusRunning,
        Self::McpStatusFailed,
        Self::McpStatusStopping,
        Self::McpHostFailed,
        Self::McpAgentMessage,
        Self::ConsoleChannelLog,
        Self::ConsoleChannelMcp,
        Self::McpColTool,
        Self::McpColArgs,
        Self::McpColImage,
        Self::McpColMs,
        Self::McpColOutcome,
        Self::McpColWrite,
        Self::McpColCalls,
        Self::McpColErrors,
        Self::McpColP50,
        Self::McpColP95,
        Self::McpColMax,
        Self::McpColLastMinute,
        Self::McpColAvgSize,
        Self::McpAllTools,
        Self::McpOutcomeAll,
        Self::McpOutcomeNotOk,
        Self::McpOnlyWrites,
        Self::McpMetrics,
        Self::McpMetricsReset,
        Self::McpMetricsResetHint,
        Self::McpFullArgs,
        Self::McpFullArgsHint,
        Self::McpEmpty,
        Self::McpHostOff,
        Self::McpHostOn,
        Self::McpExportHint,
        Self::McpPollNote,
        Self::McpPollHint,
        Self::McpMsHint,
        Self::McpStatusHint,
        Self::McpSelectHint,
        Self::McpDetArgs,
        Self::McpDetError,
        Self::McpDetChange,
        Self::McpDetTime,
        Self::SettingsMcpServerTitle,
        Self::HubProjects,
        Self::HubAccept,
        Self::HubCancel,
        Self::HubFreeSamples,
        Self::HubFilterHint,
        Self::HubFilterLoading,
        Self::HubColName,
        Self::HubColFormat,
        Self::HubColHash,
        Self::HubColSize,
        Self::HubColState,
        Self::HubColDir,
        Self::HubColumns,
        Self::HubNewProject,
        Self::HubOpenExisting,
        Self::HubAddToProjectTip,
        Self::HubRenameTip,
        Self::HubRemoveTip,
        Self::HubForgetProject,
        Self::HubCloseWorkspace,
        Self::HubRefresh,
        Self::HubAddFree,
        Self::HubAttachTo,
        Self::HubAttachNoTarget,
        Self::HubForgetFree,
        Self::HubMenuOpen,
        Self::HubMoveTo,
        Self::HubAttachMenu,
        Self::HubDetach,
        Self::HubDeleteProject,
        Self::HubCopyPath,
        Self::HubNoPending,
        Self::HubPendingN,
        Self::HubPendingTip,
        Self::HubUndo,
        Self::HubUndoAll,
        Self::HubAcceptN,
        Self::HubStCurrent,
        Self::HubStNew,
        Self::HubStRenamed,
        Self::HubStMissing,
        Self::HubStUnreadable,
        Self::HubStLoading,
        Self::HubStAdded,
        Self::HubStMovedFrom,
        Self::HubStOpen,
        Self::HubEmptyProject,
        Self::HubProjectsEmpty,
        Self::HubFreeEmpty,
        Self::HubDropInto,
        Self::HubDropFree,
        Self::HubDropNowhere,
        Self::HubErrExists,
        Self::HubErrName,
        Self::HubErrDuplicate,
        Self::HubErrNotLoaded,
        Self::HubErrAlreadyFree,
        Self::HubErrIsCurrent,
        Self::HubErrUnavailable,
        Self::HubPlanDropped,
        Self::HubHint,
        Self::HubSelected,
        Self::HubApplying,
        Self::HubOpCreate,
        Self::HubOpRename,
        Self::HubOpDelete,
        Self::HubOpForget,
        Self::HubOpAttach,
        Self::HubOpMove,
        Self::HubRegistryCorrupt,
        Self::HubRegistryUnreadable,
        Self::HubOpDetach,
        Self::HubOpAddFree,
        Self::HubOpForgetFree,
        Self::HubConfirmApplyTitle,
        Self::HubConfirmDelete,
        Self::HubConfirmDeleteFrees,
        Self::HubConfirmDeleteEmpty,
        Self::HubConfirmDeleteUnreadable,
        Self::HubDeleteWaitsRead,
        Self::HubConfirmAnnotations,
        Self::HubConfirmApply,
        Self::HubConfirmDiscardTitle,
        Self::HubConfirmDiscardBody,
        Self::HubConfirmDiscard,
        Self::HubSampleUnlocked,
        Self::HubSampleAnalyzed,
        Self::CloseTabTitle,
        Self::CloseTabBody,
        Self::CloseTabDirtyBody,
        Self::CloseTabSave,
        Self::CloseTabDiscard,
        Self::CloseTabConfirm,
        Self::FunctionsFilterHint,
        Self::FunctionsLoading,
        Self::ColStart,
        Self::AnalysisBusy,
        Self::AnalysisIdle,
        Self::AnalysisPaused,
        Self::AnalysisPhaseReading,
        Self::AnalysisPhaseParsing,
        Self::AnalysisPhaseFunctions,
        Self::AnalysisPhaseSymbols,
        Self::AnalysisPhaseCfg,
        Self::AnalysisPhaseListing,
        Self::AnalysisPhaseDecompile,
        Self::AnalysisPhaseXrefs,
        Self::AnalysisPhaseSearch,
        Self::AnalysisPhaseDone,
        Self::AnalysisPhasePending,
        Self::NavBack,
        Self::NavForward,
        Self::SearchTitle,
        Self::SearchRun,
        Self::SearchEmpty,
        Self::SearchInRange,
        Self::SearchButtonTip,
        Self::SearchMatchCase,
        Self::SearchWhole,
        Self::SearchNoFunction,
        Self::SearchOf,
        Self::SearchLimitReached,
        Self::ColSection,
        Self::SampleOfferTitle,
        Self::SampleOfferBody,
        Self::SampleOfferAuto,
        Self::SampleOfferLater,
        Self::SampleOfferLabelFile,
        Self::SampleOfferLabelKind,
        Self::SampleOfferLabelBits,
        Self::SampleOfferLabelBase,
        Self::SampleOfferLabelEntry,
        Self::SampleOfferLabelEntryRva,
        Self::SampleOfferLabelFileSize,
        Self::SampleOfferLabelVirtSize,
        Self::SampleOfferLabelTimestamp,
        Self::SampleOfferLabelSubsystem,
        Self::SampleOfferLabelPdb,
        Self::SampleOfferLabelSections,
        Self::SampleOfferLabelModules,
        Self::SampleOfferLabelFunctions,
        Self::SampleOfferLabelVerFile,
        Self::SampleOfferLabelVerProduct,
        Self::SampleOfferLabelVerCompany,
        Self::SampleOfferLabelVerDesc,
        Self::SampleOfferLabelVerOrig,
        Self::PaneImports,
        Self::PaneExports,
        Self::PaneLocalTypes,
        Self::PaneStrings,
        Self::AutoanalyzePause,
        Self::AutoanalyzeResume,
        Self::AutoanalyzeStart,
        Self::AutoanalyzeStartTip,
        Self::AutoanalyzeStartWaiting,
        Self::AutoanalyzeStartNoFunctions,
        Self::SaveNow,
        Self::SaveNoProject,
        Self::SaveDone,
        Self::ReloadFromDisk,
        Self::ReloadNoProject,
        Self::ReloadDone,
        Self::ReloadFailed,
        Self::PaneDebug,
        Self::DebugExceptionHeader,
        Self::DebugThreadsHeader,
        Self::DebugHandlesHeader,
        Self::DebugUnloadedHeader,
        Self::DebugHiddenHeader,
        Self::DebugNoException,
        Self::DebugNoThreads,
        Self::DebugNoStack,
        Self::DebugNoHandles,
        Self::DebugNoUnloaded,
        Self::DebugNoHidden,
        Self::DebugHeaderlessHeader,
        Self::DebugNoHeaderless,
        Self::DebugImageFromDisk,
        Self::DebugImageMissing,
        Self::HiddenEvInLdrNotInList,
        Self::HiddenEvInListNotInLdr,
        Self::HiddenEvUnlinkedInLoad,
        Self::HiddenEvUnlinkedInMemory,
        Self::HiddenEvUnlinkedInInit,
        Self::HiddenEvPeHeader,
        Self::HiddenEvImageRegion,
        Self::HiddenEvOther,
        Self::DebugCrashedIn,
        Self::DebugCopyStacks,
        Self::DebugStacksCopied,
        Self::GraphFit,
        Self::GraphMinimap,
        Self::GraphAnimate,
        Self::GraphPulse,
        Self::GraphDim,
        Self::GraphLabels,
        Self::GraphStats,
        Self::GraphDirection,
        Self::GraphEdges,
        Self::GraphWheelZoom,
        Self::StatusSample,
        Self::StatusRenameSessionOnly,
        Self::RenameTitle,
        Self::RenameHint,
        Self::RenameApply,
        Self::RenameCancel,
        Self::ColIat,
        Self::ColOrdinal,
        Self::ColSize,
        Self::ColTime,
        Self::ColLevel,
        Self::ColTarget,
        Self::ColMessage,
        Self::ConsoleColumnsMenu,
        Self::ColSegment,
        Self::ColLength,
        Self::ColKind,
        Self::ColText,
        Self::TableFilterHint,
        Self::ImportsEmpty,
        Self::ExportsEmpty,
        Self::TypesEmpty,
        Self::StringsEmpty,
        Self::ImportsLoading,
        Self::ExportsLoading,
        Self::TypesLoading,
        Self::StringsLoading,
        Self::StringKindAscii,
        Self::StringKindUtf16,
        Self::MainEntry,
        Self::TypesDefEmpty,
        Self::StatusFollowFailed,
        Self::StatusRenameLabelUnsupported,
        Self::CommentNotSaved,
        Self::RenameNotSaved,
        Self::IndexNotSaved,
        Self::MakeFunctionNotSaved,
        Self::MakeFunctionNoProject,
        Self::MakeFunctionNotCode,
        Self::SeedsUnreadable,
        Self::SaveNotReady,
        Self::StatusXrefsWaitDiscovery,
        Self::ImportTipLibrary,
        Self::ImportTipGoto,
        Self::SegmentTipGoto,
        Self::SegmentTipStart,
        Self::ImportDelayTag,
        Self::StringsToolTip,
        Self::StringsWindowTitle,
        Self::StringsFilterHint,
        Self::StringsRegexHint,
        Self::StringsRegexTip,
        Self::StringsRegexError,
        Self::StringsMinLen,
        Self::StringsMinLenTip,
        Self::StringsKindTip,
        Self::StringsShown,
        Self::StringsFiltering,
        Self::StringsXrefsPending,
        Self::StringsXrefsWait,
        Self::StringsGoListing,
        Self::StringsGoHex,
        Self::StringsCopyAddr,
        Self::StringsCopyText,
        Self::StringsCopyRows,
        Self::StringsShowXrefs,
        Self::ColXrefs,
        Self::SaveHasUnsaved,
        Self::PauseConfirmTitle,
        Self::PauseConfirmBody,
        Self::ConfirmYes,
        Self::SaveBlockedSeeds,
    ];

    /// `(ru, en)` pair so a missing translation is a compile error.
    const fn pair(self) -> (&'static str, &'static str) {
        match self {
            Self::NavWorkspace => ("Рабочая область", "Workspace"),
            Self::NavProject => ("Проект", "Project"),
            Self::NavTypes => ("Типы", "Types"),
            Self::NavSettings => ("Настройки", "Settings"),
            Self::NavExpand => ("Развернуть", "Expand"),
            Self::NavCollapse => ("Свернуть", "Collapse"),
            Self::NavVisAutoHide => ("Автоскрытие", "Auto-hide"),
            Self::NavVisManual => ("Вручную", "Manual"),
            Self::NavVisAlwaysVisible => ("Всегда видна", "Always visible"),
            Self::SettingsNavRail => ("Панель навигации", "Navigation rail"),
            Self::SettingsNavHintAutoHide => (
                "Сворачивается, когда указатель покидает панель.",
                "Collapses when the pointer leaves the rail.",
            ),
            Self::SettingsNavHintManual => (
                "Кнопки-шевроны сворачивают и разворачивают панель.",
                "Chevron buttons toggle collapse.",
            ),
            Self::SettingsNavHintAlwaysVisible => (
                "Панель всегда развёрнута; шевроны скрыты.",
                "Rail stays expanded; chevrons are hidden.",
            ),
            Self::SettingsLanguage => ("Язык", "Language"),
            Self::SettingsTabProgram => ("Программа", "Program"),
            Self::SettingsTabProjects => ("Проекты", "Projects"),
            Self::StatusReady => ("Готово", "Ready"),
            Self::Console => ("Консоль", "Console"),
            Self::StatusNotInProject => ("Не в проекте", "Not in project"),
            Self::ConfirmExitTitle => ("Выйти из VectRE?", "Exit VectRE?"),
            Self::ConfirmExitBody => (
                "Окно закроется. Текущий анализ остановится.",
                "The window will close. Running analysis will stop.",
            ),
            Self::ConfirmExitCta => ("Выйти", "Exit"),
            Self::ConfirmCancel => ("Отмена", "Cancel"),
            Self::SettingsTitle => ("Настройки", "Settings"),
            Self::ConsoleTitle => ("Консоль", "Console"),
            Self::DiagnosticsTitle => ("Диагностика", "Diagnostics"),
            Self::ProfilerTitle => ("Профайлер", "Profiler"),
            Self::ProfilerMemory => ("Учёт памяти", "Memory accounting"),
            Self::ProfilerMemoryHint => (
                "Каждое выделение пишется в запись (вид «Память»: утечки, churn, пики). \
                 Замедляет программу, пока идёт запись.",
                "Every allocation goes into the recording (Memory view: leaks, churn, peaks). \
                 Slows the program down while recording.",
            ),
            Self::ProfilerStacks => ("Стеки", "Stacks"),
            Self::ProfilerViewer => ("prof-viewer подключён", "prof-viewer connected"),
            Self::ProfilerSaved => ("Сохранено", "Saved"),
            Self::ProfilerSourceCopied => ("Скопировано", "Copied"),
            Self::PaneListing => ("Листинг", "Listing"),
            Self::PaneGraph => ("Граф", "Graph"),
            Self::PaneC => ("C", "C"),
            Self::CPartial => (
                "частично: разбор не дошёл до конца функции (done = false)",
                "partial: decompilation stopped before the end of the function (done = false)",
            ),
            Self::CTruncated => (
                "обрезано пределом печати, строк показано",
                "truncated by the print limit, lines shown",
            ),
            Self::PaneHex => ("Hex", "Hex"),
            Self::LibraryProject => ("ПРОЕКТ", "PROJECT"),
            Self::SymbolsHeader => ("Функции", "Functions"),
            Self::SectionsHeader => ("Сегменты", "Segments"),
            Self::SectionsEmpty => ("Нет сегментов", "No segments"),
            Self::SettingsAutosave => ("Автосохранение", "Autosave"),
            Self::SettingsAutosaveDiscover => {
                ("Индекс функций после discovery", "Function index after discovery")
            }
            Self::SettingsAutosaveDiscoverHint => (
                "Писать список функций в `.vectre`, когда worker закончил поиск.",
                "Write the function list into `.vectre` when discovery finishes.",
            ),
            Self::SettingsAutosaveAutoanalyze => {
                ("Индекс функций после автоанализа", "Function index after autoanalyze")
            }
            Self::SettingsAutosaveLogs => {
                ("Автоматически сохранять логи", "Automatically save logs")
            }
            Self::SettingsAutosaveLogsHint => (
                "Писать кольцо консоли в программа/logs/ДД_ММ_ГГГГ_ЧЧ_ММ_СС.log",
                "Write the console ring to program/logs/DD_MM_YYYY_HH_MM_SS.log",
            ),
            Self::SettingsAutosaveAutoanalyzeHint => (
                "Повторить запись индекса, когда очередь light-snapshot опустела.",
                "Write the function index again when the light-snapshot queue drains.",
            ),
            Self::SearchHint => ("поиск", "search"),
            Self::ColAddr => ("АДРЕС", "ADDR"),
            Self::ColName => ("ИМЯ", "NAME"),
            Self::ColHex => ("HEX", "HEX"),
            Self::ColAscii => ("ASCII", "ASCII"),
            Self::StateComputing => ("считается", "computing"),
            Self::ListingChunkFailed => ("не построено", "not built"),
            Self::StateEmpty => ("пусто", "empty"),
            Self::SampleLockedHint => (
                "Семпл в проекте, но анализ ещё не открыт — кликните вкладку или строку в хабе.",
                "Sample is in the project but analysis is not open yet — click the tab or a hub row.",
            ),
            Self::XrefsHeader => ("ПЕРЕКРЁСТКИ", "CODE XREFS"),
            Self::SplashTagline => {
                ("ДИЗАССЕМБЛИРОВАНИЕ / ЭМУЛЯЦИЯ / АНАЛИЗ", "DISASSEMBLY / EMULATION / ANALYSIS")
            }
            Self::SplashIdle => ("Готово", "Ready"),
            Self::SplashLoading => ("Считается", "Computing"),
            Self::ConsoleExport => ("Экспорт…", "Export…"),
            Self::ConsoleExportHint => ("Сохранить лог в файл", "Save log to a file"),
            Self::ConsoleClear => ("Очистить", "Clear"),
            Self::ConsoleEmpty => ("Пока нет записей", "No log entries yet"),
            Self::LevelTrace => ("Трассировка", "Trace"),
            Self::LevelDebug => ("Отладка", "Debug"),
            Self::LevelInfo => ("Инфо", "Info"),
            Self::LevelWarn => ("Предупр.", "Warn"),
            Self::LevelError => ("Ошибки", "Error"),
            Self::SearchModeName => ("имя", "name"),
            Self::SearchModeString => ("строка", "string"),
            Self::SearchModeInsn => ("инстр.", "insn"),
            Self::SearchModeHex => ("hex", "hex"),
            Self::SearchModePattern => ("шаблон", "pattern"),
            Self::SearchModeComment => ("коммент.", "comment"),
            Self::TabsEmptyHint => {
                ("Нет вкладок — открой семпл в Project", "No tabs — open a sample in Project")
            }
            Self::SettingsProjectsDir => ("Каталог проектов", "Projects directory"),
            Self::SettingsArtifactsDir => ("Каталог артефактов", "Artifacts directory"),
            Self::SettingsProjectsDirHint => {
                ("Пусто — Documents/VectRE/Projects", "Empty — Documents/VectRE/Projects")
            }
            Self::SettingsArtifactsDirHint => {
                ("Пусто — LocalAppData/VectRE/scratch", "Empty — LocalAppData/VectRE/scratch")
            }
            Self::ProjectTitle => ("Проект", "Project"),
            Self::ProjectRecent => ("Недавние", "Recent"),
            Self::SettingsBrowse => ("Обзор…", "Browse…"),
            Self::HomeTitle => ("Нет открытых образов", "No images open"),
            Self::HomeBody => (
                "Откройте .vectre или PE/minidump — вкладки семплов появятся сверху.",
                "Open a .vectre or PE/minidump — sample tabs appear on top.",
            ),
            Self::HomeOpenProject => ("Открыть проект…", "Open project…"),
            Self::HomeOpenFile => ("Открыть файл…", "Open file…"),
            Self::DropAddToProject => {
                ("Отпустите, чтобы добавить в проект", "Drop to add to the project")
            }
            Self::DropOpen => ("Отпустите, чтобы открыть", "Drop to open"),
            Self::DropOpenProject => {
                ("Отпустите, чтобы открыть проект", "Drop to open the project")
            }
            Self::SettingsMcp => ("MCP", "MCP"),
            Self::SettingsMcpPort => ("Порт", "Port"),
            Self::SettingsMcpNoToken => ("Без токена (--no-token)", "No token (--no-token)"),
            Self::SettingsMcpToken => (
                "Bearer-токен (пусто — из stderr при старте)",
                "Bearer token (empty — from stderr on start)",
            ),
            Self::SettingsMcpCopyUrl => ("Копировать URL", "Copy URL"),
            Self::SettingsMcpCopyJson => ("Копировать mcp.json", "Copy mcp.json"),
            Self::SettingsMcpCopyCmd => ("Копировать команду", "Copy command"),
            Self::SettingsMcpHint => (
                "Отдельный процесс vectre-mcp со своим рабочим пространством (не видит вкладки GUI): запустите его командой и подключите клиента по URL или mcp.json.",
                "A separate vectre-mcp process with its own workspace (it does not see the GUI tabs): start it with the command and connect the client by URL or mcp.json.",
            ),
            Self::SettingsMcpGuiTitle => ("MCP в GUI", "MCP in the GUI"),
            Self::SettingsMcpGuiEnabled => {
                ("Включить MCP в GUI (только 127.0.0.1)", "Enable MCP in the GUI (127.0.0.1 only)")
            }
            Self::SettingsMcpGuiHint => (
                "Агент (Claude Code и др.) видит вкладки GUI и читает их общую базу — без второго анализа и второй копии в памяти.",
                "An agent (Claude Code etc.) sees the GUI tabs and reads their shared database — no second analysis, no second copy in memory.",
            ),
            Self::SettingsMcpGuiToken => ("Токен", "Token"),
            Self::SettingsMcpShow => ("Показать", "Show"),
            Self::SettingsMcpHide => ("Скрыть", "Hide"),
            Self::SettingsMcpCopyToken => ("Копировать токен", "Copy token"),
            Self::SettingsMcpRegenerate => ("Сгенерировать заново", "Regenerate"),
            Self::SettingsMcpGuiNoToken => ("Без токена", "No token"),
            Self::SettingsMcpGuiNoTokenWarn => (
                "Без токена любой процесс этого компьютера может читать открытые образы.",
                "Without a token any process on this computer can read the open samples.",
            ),
            Self::SettingsMcpAgentWritesPaused => {
                ("Пауза записей агента", "Pause the agent's writes")
            }
            Self::SettingsMcpAgentWritesHint => (
                "Имена, комментарии и «Сделать функцией» агента получают отказ; вид и проект не меняются. Действует сразу.",
                "The agent's renames, comments and \"make function\" are refused; the view and the project stay as they are. Takes effect at once.",
            ),
            Self::SettingsMcpCopyClaude => {
                ("Копировать команду Claude Code", "Copy the Claude Code command")
            }
            Self::SettingsMcpCopyGuiJson => ("Копировать .mcp.json", "Copy .mcp.json"),
            Self::SettingsMcpJsonHint => (
                ".mcp.json берёт токен из переменной окружения VECTRE_GUI_TOKEN — в репозиторий он не попадает.",
                ".mcp.json reads the token from the VECTRE_GUI_TOKEN environment variable, so it never lands in a repository.",
            ),
            Self::SettingsMcpRestart => ("Перезапустить", "Restart"),
            Self::McpStatusOff => ("выключен", "off"),
            Self::McpStatusStarting => ("запускается…", "starting…"),
            Self::McpStatusRunning => ("слушает {addr}", "listening on {addr}"),
            Self::McpStatusFailed => ("не запущен: {err}", "not running: {err}"),
            Self::McpStatusStopping => ("останавливается…", "stopping…"),
            Self::McpHostFailed => {
                ("MCP в GUI не запущен: {err}", "MCP in the GUI did not start: {err}")
            }
            // MG-5: тост `gui_message` — простой текст агента с пометкой.
            Self::McpAgentMessage => ("Агент: {text}", "Agent: {text}"),
            Self::ConsoleChannelLog => ("Журнал", "Log"),
            Self::ConsoleChannelMcp => ("MCP", "MCP"),
            Self::McpColTool => ("ИНСТРУМЕНТ", "TOOL"),
            Self::McpColArgs => ("АРГУМЕНТЫ", "ARGUMENTS"),
            Self::McpColImage => ("ОБРАЗ", "IMAGE"),
            Self::McpColMs => ("МС", "MS"),
            Self::McpColOutcome => ("ИТОГ", "OUTCOME"),
            Self::McpColWrite => ("ЗАП.", "WR"),
            Self::McpColCalls => ("ВЫЗОВЫ", "CALLS"),
            Self::McpColErrors => ("НЕ OK", "NOT OK"),
            Self::McpColP50 => ("P50, МС", "P50, MS"),
            Self::McpColP95 => ("P95, МС", "P95, MS"),
            Self::McpColMax => ("MAX, МС", "MAX, MS"),
            Self::McpColLastMinute => ("ЗА 60 С", "LAST 60 S"),
            Self::McpColAvgSize => ("СР. РАЗМЕР", "AVG SIZE"),
            Self::McpAllTools => ("все инструменты", "all tools"),
            Self::McpOutcomeAll => ("все итоги", "all outcomes"),
            Self::McpOutcomeNotOk => ("не ok", "not ok"),
            Self::McpOnlyWrites => ("только записи", "writes only"),
            Self::McpMetrics => ("Метрики", "Metrics"),
            Self::McpMetricsReset => ("Сбросить", "Reset"),
            Self::McpMetricsResetHint => (
                "Обнулить метрики сессии (строки журнала остаются)",
                "Reset the session metrics (journal rows stay)",
            ),
            Self::McpFullArgs => ("Полные аргументы", "Full arguments"),
            Self::McpFullArgsHint => (
                "JSON до 2 КиБ вместо сводки — для следующих вызовов",
                "JSON up to 2 KiB instead of a summary — for the next calls",
            ),
            Self::McpEmpty => ("Вызовов MCP пока нет", "No MCP calls yet"),
            Self::McpHostOff => {
                ("MCP в GUI выключен — Настройки → MCP", "MCP in the GUI is off — Settings → MCP")
            }
            Self::McpHostOn => ("хост: {addr}", "host: {addr}"),
            Self::McpExportHint => {
                ("Сохранить показанные вызовы в файл (TSV)", "Save the shown calls to a file (TSV)")
            }
            Self::McpPollNote => (" (ожидание)", " (waiting)"),
            Self::McpPollHint => (
                "gui_context ждёт перехода пользователя: время — ожидание, а не работа",
                "gui_context waits for the user to move: the time is waiting, not work",
            ),
            Self::McpMsHint => ("очередь {q} мс + работа {w} мс", "queue {q} ms + work {w} ms"),
            Self::McpStatusHint => (
                "MCP в GUI: {n} вызовов за последние 60 с — открыть журнал MCP",
                "MCP in the GUI: {n} calls in the last 60 s — open the MCP journal",
            ),
            Self::McpSelectHint => (
                "Выберите строку — здесь будут подробности вызова",
                "Select a row to see the call details here",
            ),
            Self::McpDetArgs => ("аргументы", "arguments"),
            Self::McpDetError => ("ошибка", "error"),
            Self::McpDetChange => ("было → стало", "before → after"),
            Self::McpDetTime => (
                "стена {w} мс (очередь {q} мс), ответ {b}",
                "wall {w} ms (queue {q} ms), answer {b}",
            ),
            Self::SettingsMcpServerTitle => {
                ("Отдельный сервер vectre-mcp", "Standalone vectre-mcp server")
            }
            Self::HubProjects => ("Проекты", "Projects"),
            Self::HubAccept => ("Принять", "Accept"),
            Self::HubCancel => ("Отмена", "Cancel"),
            Self::HubFreeSamples => ("Свободные семплы", "Free samples"),
            Self::HubFilterHint => ("Фильтр: имя, путь, хэш…", "Filter: name, path, hash…"),
            Self::HubFilterLoading => (
                "Поиск по всем проектам: прочитано {done} из {total}",
                "Searching all projects: {done} of {total} read",
            ),
            Self::HubColName => ("Имя", "Name"),
            Self::HubColFormat => ("Формат", "Format"),
            Self::HubColHash => ("Хэш", "Hash"),
            Self::HubColSize => ("Размер", "Size"),
            Self::HubColState => ("Состояние", "State"),
            Self::HubColDir => ("Каталог", "Folder"),
            Self::HubColumns => ("Колонки", "Columns"),
            Self::HubNewProject => ("Новый проект (Ctrl+N)", "New project (Ctrl+N)"),
            Self::HubOpenExisting => {
                ("Добавить существующий проект… (Ctrl+O)", "Add existing project… (Ctrl+O)")
            }
            Self::HubAddToProjectTip => {
                ("Добавить семплы в проект… (Ins)", "Add samples to project… (Ins)")
            }
            Self::HubRenameTip => ("Переименовать (F2)", "Rename (F2)"),
            Self::HubRemoveTip => (
                "Удалить проект / убрать семпл из проекта (Del)",
                "Delete project / remove sample from project (Del)",
            ),
            Self::HubForgetProject => {
                ("Убрать из списка (файл остаётся)", "Remove from list (file is kept)")
            }
            Self::HubCloseWorkspace => (
                "Закрыть текущий проект в рабочей области",
                "Close the current project in the workspace",
            ),
            Self::HubRefresh => ("Обновить (F5)", "Refresh (F5)"),
            Self::HubAddFree => {
                ("Добавить файлы в свободные… (Ins)", "Add files to free samples… (Ins)")
            }
            Self::HubAttachTo => {
                ("Добавить выбранные в проект «{name}»", "Add selected to project “{name}”")
            }
            Self::HubAttachNoTarget => ("Выберите проект слева", "Select a project on the left"),
            Self::HubForgetFree => ("Убрать из списка (Del)", "Remove from list (Del)"),
            Self::HubMenuOpen => ("Открыть", "Open"),
            Self::HubMoveTo => ("Перенести в проект", "Move to project"),
            Self::HubAttachMenu => ("Добавить в проект", "Add to project"),
            Self::HubDetach => ("Убрать в свободные", "Move to free samples"),
            Self::HubDeleteProject => ("Удалить проект…", "Delete project…"),
            Self::HubCopyPath => ("Копировать путь", "Copy path"),
            Self::HubNoPending => ("Нет изменений", "No changes"),
            Self::HubPendingN => ("Изменений: {n}", "Changes: {n}"),
            Self::HubPendingTip => (
                "Изменения применятся по «Принять»; «Отмена» их отбросит",
                "Changes apply on Accept; Cancel discards them",
            ),
            Self::HubUndo => ("Отменить это изменение", "Undo this change"),
            Self::HubUndoAll => ("Отменить все изменения", "Undo all changes"),
            Self::HubAcceptN => ("Принять ({n})", "Accept ({n})"),
            Self::HubStCurrent => ("текущий", "current"),
            Self::HubStNew => ("новый", "new"),
            Self::HubStRenamed => ("было: {name}", "was: {name}"),
            Self::HubStMissing => ("файл не найден", "file not found"),
            Self::HubStUnreadable => ("не читается", "unreadable"),
            Self::HubStLoading => ("загрузка…", "loading…"),
            Self::HubStAdded => ("+ добавится", "+ to be added"),
            Self::HubStMovedFrom => ("← из {name}", "← from {name}"),
            Self::HubStOpen => ("открыт", "open"),
            Self::HubEmptyProject => {
                ("пусто — перетащите сюда семплы", "empty — drag samples here")
            }
            Self::HubProjectsEmpty => (
                "Проектов нет. Создайте новый (Ctrl+N) или добавьте существующий (Ctrl+O).",
                "No projects. Create one (Ctrl+N) or add an existing one (Ctrl+O).",
            ),
            Self::HubFreeEmpty => (
                "Свободных семплов нет. Добавьте файлы кнопкой сверху или перетащите семпл из проекта.",
                "No free samples. Add files with the button above or drag a sample out of a project.",
            ),
            Self::HubDropInto => ("{n} → «{name}»", "{n} → “{name}”"),
            Self::HubDropFree => ("{n} → свободные", "{n} → free samples"),
            Self::HubDropNowhere => ("{n} — сюда нельзя", "{n} — cannot drop here"),
            Self::HubErrExists => {
                ("Проект с таким именем уже есть", "A project with this name already exists")
            }
            Self::HubErrName => ("Недопустимое имя проекта", "Invalid project name"),
            Self::HubErrDuplicate => {
                ("Семпл уже в этом проекте", "The sample is already in this project")
            }
            Self::HubErrNotLoaded => (
                "Семплы проекта ещё не прочитаны — раскройте проект",
                "The project's samples are not loaded yet — expand the project",
            ),
            Self::HubErrAlreadyFree => {
                ("Файл уже в списке свободных", "The file is already a free sample")
            }
            Self::HubErrIsCurrent => (
                "Открытый проект нельзя убрать из списка",
                "The open project cannot be removed from the list",
            ),
            Self::HubErrUnavailable => ("Действие недоступно", "Action unavailable"),
            Self::HubPlanDropped => (
                "Часть изменений снята: проекты изменились на диске",
                "Some changes were dropped: projects changed on disk",
            ),
            Self::HubHint => (
                "Перетаскивайте семплы между проектами и свободными · Del — убрать · F2 — переименовать · Enter — открыть",
                "Drag samples between projects and free samples · Del removes · F2 renames · Enter opens",
            ),
            Self::HubSelected => ("Выбрано: {n}", "Selected: {n}"),
            Self::HubApplying => ("Применение: {done}/{total}", "Applying: {done}/{total}"),
            Self::HubOpCreate => ("Создать проект «{name}»", "Create project “{name}”"),
            Self::HubOpRename => ("Переименовать «{from}» → «{to}»", "Rename “{from}” → “{to}”"),
            Self::HubOpDelete => ("Удалить проект «{name}»", "Delete project “{name}”"),
            Self::HubOpForget => ("Убрать из списка «{name}»", "Remove “{name}” from the list"),
            Self::HubOpAttach => ("{sample} → «{to}»", "{sample} → “{to}”"),
            Self::HubOpMove => ("{sample}: «{from}» → «{to}»", "{sample}: “{from}” → “{to}”"),
            Self::HubRegistryCorrupt => (
                "Список свободных семплов был повреждён — отложен как «{file}», список начат заново",
                "The free-sample list was corrupt — kept as “{file}”, the list starts empty",
            ),
            Self::HubRegistryUnreadable => (
                "Список свободных семплов не прочитан ({err}) — в этой сессии он не сохраняется",
                "The free-sample list could not be read ({err}) — it is not saved this session",
            ),
            Self::HubOpDetach => {
                ("{sample}: из «{from}» в свободные", "{sample}: “{from}” → free samples")
            }
            Self::HubOpAddFree => ("{sample} → свободные", "{sample} → free samples"),
            Self::HubOpForgetFree => {
                ("{sample}: убрать из свободных", "{sample}: remove from free samples")
            }
            Self::HubConfirmApplyTitle => ("Применить изменения?", "Apply changes?"),
            Self::HubConfirmDelete => (
                "Файл проекта «{name}» будет удалён с диска.",
                "Project file “{name}” will be deleted from disk.",
            ),
            Self::HubConfirmDeleteFrees => (
                "Его семплы станут свободными ({count}): {names}.",
                "Its samples become free ({count}): {names}.",
            ),
            Self::HubConfirmDeleteEmpty => ("Семплов в нём нет.", "It has no samples."),
            Self::HubConfirmDeleteUnreadable => (
                "Список его семплов не читается — свободными они не станут.",
                "Its sample list cannot be read — its samples will not become free.",
            ),
            Self::HubDeleteWaitsRead => (
                "Читается список семплов «{name}» — удаление встанет в план после чтения…",
                "Reading the samples of “{name}” — the deletion is staged once they are read…",
            ),
            Self::HubConfirmAnnotations => (
                "Семплов уходит из проектов: {n}. Их имена функций, комментарии и индекс в прежнем проекте будут потеряны.",
                "Samples leaving projects: {n}. Their function names, comments and index in the old project will be lost.",
            ),
            Self::HubConfirmApply => ("Применить", "Apply"),
            Self::HubConfirmDiscardTitle => ("Отбросить изменения?", "Discard changes?"),
            Self::HubConfirmDiscardBody => (
                "Неприменённых изменений: {n}. Они будут потеряны.",
                "Unapplied changes: {n}. They will be lost.",
            ),
            Self::HubConfirmDiscard => ("Отбросить", "Discard"),
            Self::HubSampleUnlocked => ("анализ открыт", "analysis open"),
            Self::HubSampleAnalyzed => ("функции найдены", "functions ready"),
            Self::CloseTabTitle => ("Закрыть вкладку", "Close tab"),
            Self::CloseTabBody => ("Закрыть эту вкладку семпла?", "Close this sample tab?"),
            Self::CloseTabDirtyBody => (
                "Есть несохранённые данные. Сохранить индекс функций в проект перед закрытием?",
                "There are unsaved changes. Save the function index to the project before closing?",
            ),
            Self::CloseTabSave => ("Сохранить", "Save"),
            Self::CloseTabDiscard => ("Не сохранять", "Don't save"),
            Self::CloseTabConfirm => ("Закрыть", "Close"),
            Self::FunctionsFilterHint => ("имя или RVA…", "name or RVA…"),
            Self::FunctionsLoading => ("поиск функций…", "finding functions…"),
            Self::ColStart => ("Старт", "Start"),
            Self::AnalysisBusy => ("Анализ", "Analyzing"),
            Self::AnalysisIdle => ("Нет активного анализа", "No analysis running"),
            Self::AnalysisPaused => ("на паузе", "paused"),
            Self::AnalysisPhaseReading => ("Чтение", "Reading"),
            Self::AnalysisPhaseParsing => ("Разбор", "Parsing"),
            Self::AnalysisPhaseFunctions => ("Функции", "Functions"),
            Self::AnalysisPhaseSymbols => ("Символы", "Symbols"),
            Self::AnalysisPhaseCfg => ("CFG", "CFG"),
            Self::AnalysisPhaseListing => ("Листинг", "Listing"),
            Self::AnalysisPhaseDecompile => ("Декомпиляция", "Decompile"),
            Self::AnalysisPhaseXrefs => ("Перекрёстки", "Xrefs"),
            Self::AnalysisPhaseSearch => ("Поиск", "Search"),
            Self::AnalysisPhaseDone => ("Готово", "Done"),
            Self::AnalysisPhasePending => ("ожидание", "pending"),
            Self::NavBack => ("Назад", "Back"),
            Self::NavForward => ("Вперёд", "Forward"),
            Self::SearchTitle => ("Поиск", "Search"),
            Self::SearchRun => ("Искать", "Search"),
            Self::SearchEmpty => ("Нет результатов", "No results"),
            Self::SearchInRange => ("Только в текущей функции", "Current function only"),
            Self::SearchButtonTip => ("Поиск (Ctrl+F)", "Search (Ctrl+F)"),
            Self::SearchMatchCase => ("Учитывать регистр", "Match case"),
            Self::SearchWhole => ("Целиком", "Whole string"),
            Self::SearchNoFunction => ("Нет текущей функции", "No current function"),
            Self::SearchOf => ("из", "of"),
            Self::SearchLimitReached => (
                "показаны первые находки: достигнут предел",
                "showing the first hits: limit reached",
            ),
            Self::ColSection => ("СЕКЦИЯ", "SECTION"),
            Self::SampleOfferTitle => ("Образ открыт", "Sample opened"),
            Self::SampleOfferBody => (
                "Запустить автоанализ после загрузки функций, чтобы заполнить карту статуса? «Не сейчас» — образ открыт и без него; запустить можно позже кнопкой «Запустить автоанализ» на панели инструментов.",
                "Run autoanalysis after functions load to fill the status map? «Not now» keeps the sample open without it; start it later with «Run autoanalysis» on the toolbar.",
            ),
            Self::SampleOfferAuto => ("Анализировать", "Analyze"),
            Self::SampleOfferLater => ("Не сейчас", "Not now"),
            Self::SampleOfferLabelFile => ("Файл", "File"),
            Self::SampleOfferLabelKind => ("Тип", "Kind"),
            Self::SampleOfferLabelBits => ("Разрядность", "Bitness"),
            Self::SampleOfferLabelBase => ("База образа", "Image base"),
            Self::SampleOfferLabelEntry => ("Точка входа (VA)", "Entry point (VA)"),
            Self::SampleOfferLabelEntryRva => ("Точка входа (RVA)", "Entry point (RVA)"),
            Self::SampleOfferLabelFileSize => ("Размер файла", "File size"),
            Self::SampleOfferLabelVirtSize => ("Виртуальный размер", "Virtual size"),
            Self::SampleOfferLabelTimestamp => ("TimeDateStamp", "TimeDateStamp"),
            Self::SampleOfferLabelSubsystem => ("Подсистема", "Subsystem"),
            Self::SampleOfferLabelPdb => ("PDB рядом", "Sidecar PDB"),
            Self::SampleOfferLabelSections => ("Секции", "Sections"),
            Self::SampleOfferLabelModules => ("Модули", "Modules"),
            Self::SampleOfferLabelFunctions => ("Функции", "Functions"),
            Self::SampleOfferLabelVerFile => ("FileVersion", "FileVersion"),
            Self::SampleOfferLabelVerProduct => ("ProductVersion", "ProductVersion"),
            Self::SampleOfferLabelVerCompany => ("CompanyName", "CompanyName"),
            Self::SampleOfferLabelVerDesc => ("FileDescription", "FileDescription"),
            Self::SampleOfferLabelVerOrig => ("OriginalFilename", "OriginalFilename"),
            Self::PaneImports => ("Импорты", "Imports"),
            Self::PaneExports => ("Экспорты", "Exports"),
            Self::PaneLocalTypes => ("Локальные типы", "Local Types"),
            Self::PaneStrings => ("Строки", "Strings"),
            Self::AutoanalyzePause => ("Приостановить автоанализ", "Pause autoanalyze"),
            Self::AutoanalyzeResume => ("Продолжить автоанализ", "Resume autoanalyze"),
            Self::AutoanalyzeStart => ("Запустить автоанализ", "Run autoanalysis"),
            Self::AutoanalyzeStartTip => (
                "Автоанализ этого образа ещё не запускался: снять снимки всех функций и заполнить карту статуса",
                "Autoanalysis of this sample has not run yet: snapshot every function and fill the status map",
            ),
            Self::AutoanalyzeStartWaiting => (
                "Автоанализ начнётся, как только загрузится список функций",
                "Autoanalysis starts as soon as the function list is loaded",
            ),
            Self::AutoanalyzeStartNoFunctions => (
                "Список функций не загрузился — анализировать нечего",
                "The function list failed to load — nothing to analyze",
            ),
            Self::SaveNow => ("Сохранить сейчас (Ctrl+S)", "Save now (Ctrl+S)"),
            Self::SaveNoProject => {
                ("Проект не открыт — сохранять некуда", "No project is open — nothing to save to")
            }
            Self::SaveDone => ("Проект сохранён", "Project saved"),
            Self::ReloadFromDisk => {
                ("Перечитать имена и комментарии (Ctrl+R)", "Reload names and comments (Ctrl+R)")
            }
            Self::ReloadNoProject => {
                ("Проект не открыт — читать нечего", "No project is open — nothing to reload")
            }
            Self::ReloadDone => {
                ("Overlay проекта обновлён с диска", "Project overlay refreshed from disk")
            }
            Self::ReloadFailed => ("Не удалось перечитать overlay", "Overlay reload failed"),
            Self::PaneDebug => ("Отладка", "Debug"),
            Self::DebugExceptionHeader => ("Исключение", "Exception"),
            Self::DebugThreadsHeader => ("Нити", "Threads"),
            Self::DebugHandlesHeader => ("Хендлы", "Handles"),
            Self::DebugUnloadedHeader => ("Выгруженные модули", "Unloaded modules"),
            Self::DebugHiddenHeader => ("Скрытые модули", "Hidden modules"),
            Self::DebugNoException => (
                "Нет исключения — дамп снят с работающего процесса",
                "No exception — dump of a running process",
            ),
            Self::DebugNoThreads => ("Нет нитей в потоке", "No threads in the stream"),
            Self::DebugNoStack => (
                "Стек не раскручен (нет thread context или битые фреймы)",
                "Stack not walked (no thread context or broken frames)",
            ),
            Self::DebugNoHandles => (
                "Нет хендлов (нужен MiniDumpWithHandleData)",
                "No handles (needs MiniDumpWithHandleData)",
            ),
            Self::DebugNoUnloaded => ("Нет выгруженных модулей", "No unloaded modules"),
            Self::DebugNoHidden => ("Скрытых модулей нет", "No hidden modules"),
            Self::DebugHeaderlessHeader => {
                ("Модули без страниц в дампе", "Modules without pages in the dump")
            }
            Self::DebugNoHeaderless => {
                ("Заголовки всех модулей — в дампе", "Every module's headers are in the dump")
            }
            Self::DebugImageFromDisk => ("образ с диска", "image from disk"),
            Self::DebugImageMissing => ("образа нет — не читается", "no image — not read"),
            Self::HiddenEvInLdrNotInList => ("В Ldr, не в списке", "In Ldr, not in list"),
            Self::HiddenEvInListNotInLdr => ("В списке, не в Ldr", "In list, not in Ldr"),
            Self::HiddenEvUnlinkedInLoad => ("Отвязан из InLoadOrder", "Unlinked from InLoadOrder"),
            Self::HiddenEvUnlinkedInMemory => {
                ("Отвязан из InMemoryOrder", "Unlinked from InMemoryOrder")
            }
            Self::HiddenEvUnlinkedInInit => ("Отвязан из InInitOrder", "Unlinked from InInitOrder"),
            Self::HiddenEvPeHeader => ("PE-заголовок в регионе", "PE header in region"),
            Self::HiddenEvImageRegion => ("MEM_IMAGE-регион", "MEM_IMAGE region"),
            Self::HiddenEvOther => ("Другое (новый rdex-вариант)", "Other (new rdex kind)"),
            Self::DebugCrashedIn => ("Упало в", "Crashed in"),
            Self::DebugCopyStacks => ("Копировать стеки", "Copy stacks"),
            Self::DebugStacksCopied => ("Стеки скопированы", "Stacks copied"),
            Self::GraphFit => ("вписать граф (F)", "fit graph (F)"),
            Self::GraphMinimap => ("миникарта", "minimap"),
            Self::GraphAnimate => ("анимации", "animations"),
            Self::GraphPulse => ("пульс рёбер", "edge pulse"),
            Self::GraphDim => ("приглушать несвязанное", "dim unrelated"),
            Self::GraphLabels => ("подписи T/F у ветвлений", "T/F edge labels"),
            Self::GraphStats => ("оверлей статистики", "stats overlay"),
            Self::GraphDirection => ("направление", "direction"),
            Self::GraphEdges => ("стиль рёбер", "edge style"),
            Self::GraphWheelZoom => ("колесо ↔ zoom", "wheel ↔ zoom"),
            Self::StatusSample => ("образец:", "cur.sample:"),
            Self::StatusRenameSessionOnly => (
                "Имя действует до закрытия: образ не в проекте",
                "Name lives until close: the sample is not in a project",
            ),
            Self::RenameTitle => ("Имя функции", "Function name"),
            Self::RenameHint => ("F2 / двойной клик — переименовать", "F2 / double-click — rename"),
            Self::RenameApply => ("Применить", "Apply"),
            Self::RenameCancel => ("Отмена", "Cancel"),
            Self::ColIat => ("IAT", "IAT"),
            Self::ColOrdinal => ("ОРДИНАЛ", "ORDINAL"),
            Self::ColSize => ("РАЗМЕР", "SIZE"),
            Self::ColTime => ("ВРЕМЯ", "TIME"),
            Self::ColLevel => ("УРОВЕНЬ", "LEVEL"),
            Self::ColTarget => ("ЦЕЛЬ", "TARGET"),
            Self::ColMessage => ("СООБЩЕНИЕ", "MESSAGE"),
            Self::ConsoleColumnsMenu => ("Колонки", "Columns"),
            Self::ColSegment => ("СЕГМЕНТ", "SEGMENT"),
            Self::ColLength => ("ДЛИНА", "LEN"),
            Self::ColKind => ("ТИП", "KIND"),
            Self::ColText => ("ТЕКСТ", "TEXT"),
            Self::TableFilterHint => ("фильтр…", "Filter"),
            Self::ImportsEmpty => ("Нет импортов", "No imports"),
            Self::ExportsEmpty => ("Нет экспортов", "No exports"),
            Self::TypesEmpty => {
                ("Нет типов — нет PDB или арена пуста", "No types — no PDB or the arena is empty")
            }
            Self::StringsEmpty => ("Нет строк", "No strings"),
            Self::ImportsLoading => ("чтение импортов…", "reading imports…"),
            Self::ExportsLoading => ("чтение экспортов…", "reading exports…"),
            Self::TypesLoading => ("чтение типов…", "reading types…"),
            Self::StringsLoading => ("чтение строк…", "reading strings…"),
            Self::StringKindAscii => ("ASCII", "ASCII"),
            Self::StringKindUtf16 => ("UTF-16", "UTF-16"),
            Self::MainEntry => ("[main entry]", "[main entry]"),
            Self::TypesDefEmpty => ("Выберите тип", "Select a type"),
            Self::StatusFollowFailed => (
                "Переход не удался: {addr} вне листинга",
                "Cannot follow: {addr} is not in the listing",
            ),
            Self::StatusRenameLabelUnsupported => (
                "Метки блоков пока не переименовываются — только функции",
                "Block labels cannot be renamed yet — only functions",
            ),
            Self::CommentNotSaved => (
                "Комментарий не сохранён в проект: {err}",
                "Comment not saved to the project: {err}",
            ),
            Self::RenameNotSaved => (
                "Переименование не сохранено в проект: {err}",
                "Rename not saved to the project: {err}",
            ),
            Self::MakeFunctionNotSaved => (
                "«Сделать функцией» не сохранено в проект: {err}",
                "Make function not saved to the project: {err}",
            ),
            Self::MakeFunctionNoProject => (
                "«Сделать функцией»: образ не в проекте — семя сохраняется в .vectre",
                "Make function: the sample is not in a project — the seed is persisted in .vectre",
            ),
            Self::MakeFunctionNotCode => (
                "«Сделать функцией»: адрес вне исполняемой секции",
                "Make function: address is outside any executable section",
            ),
            Self::IndexNotSaved => (
                "Индекс функций не сохранён в проект: {err}",
                "Function index not saved to the project: {err}",
            ),
            Self::SeedsUnreadable => (
                "Пользовательские функции образа не прочитаны из проекта — индекс функций не будет сохранён: {err}",
                "User functions of the image could not be read from the project — the function index will not be saved: {err}",
            ),
            Self::SaveNotReady => (
                "Функции ещё загружаются — сохранять пока нечего",
                "Functions are still loading — nothing to save yet",
            ),
            Self::StatusXrefsWaitDiscovery => (
                "Перекрёстные ссылки — после поиска функций",
                "Cross-references are available once function discovery finishes",
            ),
            Self::ImportTipLibrary => (
                "{name} · {count} импортов · клик — свернуть/развернуть",
                "{name} · {count} imports · click to collapse/expand",
            ),
            Self::ImportTipGoto => {
                ("Перейти к IAT-слоту {addr} · {name}", "Go to IAT slot {addr} · {name}")
            }
            Self::SegmentTipGoto => ("Перейти к {name} · {addr}", "Go to {name} · {addr}"),
            Self::SegmentTipStart => ("Начало сегмента {name}", "Start of segment {name}"),
            Self::ImportDelayTag => ("[отложенный]", "[delay-load]"),
            Self::StringsToolTip => {
                ("Строки этого образца — отдельное окно", "Strings of this sample — own window")
            }
            Self::StringsWindowTitle => ("Строки — {name}", "Strings — {name}"),
            Self::StringsFilterHint => {
                ("подстрока, без учёта регистра", "substring, case-insensitive")
            }
            Self::StringsRegexHint => ("регулярное выражение", "regular expression"),
            Self::StringsRegexTip => (
                "Регулярное выражение (синтаксис Rust regex), без учёта регистра",
                "Regular expression (Rust regex syntax), case-insensitive",
            ),
            Self::StringsRegexError => ("Ошибка в выражении: {err}", "Invalid expression: {err}"),
            Self::StringsMinLen => ("мин. длина", "min length"),
            Self::StringsMinLenTip => {
                ("Не короче стольких символов", "At least this many characters")
            }
            Self::StringsKindTip => ("Показывать строки вида {kind}", "Show {kind} strings"),
            Self::StringsShown => ("{shown} из {total}", "{shown} of {total}"),
            Self::StringsFiltering => ("фильтрация…", "filtering…"),
            Self::StringsXrefsPending => ("ссылки считаются…", "counting references…"),
            Self::StringsXrefsWait => (
                "число ссылок — после поиска функций",
                "reference counts — after function discovery",
            ),
            Self::StringsGoListing => ("Перейти в листинг", "Go to listing"),
            Self::StringsGoHex => ("Показать в Hex", "Show in Hex"),
            Self::StringsCopyAddr => ("Копировать адрес", "Copy address"),
            Self::StringsCopyText => ("Копировать текст", "Copy text"),
            Self::StringsCopyRows => {
                ("Копировать выделенное (адрес и текст)", "Copy selection (address and text)")
            }
            Self::StringsShowXrefs => ("Показать ссылки", "Show references"),
            Self::ColXrefs => ("XREF", "XREF"),
            Self::SaveHasUnsaved => (
                "Есть несохранённое — сохранить сейчас (Ctrl+S)",
                "Unsaved changes — save now (Ctrl+S)",
            ),
            Self::PauseConfirmTitle => ("Приостановить автоанализ?", "Pause autoanalysis?"),
            Self::PauseConfirmBody => (
                "Автоанализ текущего образца остановится до нажатия «Продолжить». \
                 Уже посчитанное не пропадёт.",
                "Autoanalysis of the current sample stops until you press Resume. \
                 Nothing computed so far is lost.",
            ),
            Self::ConfirmYes => ("Да", "Yes"),
            Self::SaveBlockedSeeds => (
                "пользовательские функции образа не прочитаны из проекта",
                "the image's user functions could not be read from the project",
            ),
        }
    }

    #[must_use]
    pub const fn ru(self) -> &'static str {
        self.pair().0
    }

    #[must_use]
    pub const fn en(self) -> &'static str {
        self.pair().1
    }
}

/// Russian plural: 1 / 21 → one; 2–4 / 22–24 → few; else many.
/// 11–14 are always many.
fn ru_plural(n: usize, one: &'static str, few: &'static str, many: &'static str) -> &'static str {
    let n100 = n % 100;
    let n10 = n % 10;
    if (11..=14).contains(&n100) {
        many
    } else if n10 == 1 {
        one
    } else if (2..=4).contains(&n10) {
        few
    } else {
        many
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_locale_is_russian() {
        assert_eq!(Locale::default(), Locale::Ru);
        assert_eq!(Locale::Ru.code(), "ru");
        assert_eq!(Locale::En.code(), "en");
    }

    #[test]
    fn language_codes_roundtrip() {
        for &loc in Locale::all() {
            assert_eq!(Locale::from_code(loc.code()), Some(loc));
            assert!(!loc.native_name().is_empty());
        }
        assert_eq!(Locale::from_code("de"), None);
        assert_eq!(Locale::from_code(""), None);
        assert_eq!(Locale::from_code("RU"), None);
    }

    #[test]
    fn every_key_has_non_empty_ru_and_en() {
        assert_eq!(Key::ALL.len(), 434);
        for &key in Key::ALL {
            assert!(!key.ru().is_empty(), "{key:?} ru");
            assert!(!key.en().is_empty(), "{key:?} en");
            assert_eq!(Locale::Ru.t(key), key.ru());
            assert_eq!(Locale::En.t(key), key.en());
        }
    }

    #[test]
    fn sample_lookups_are_not_mixed() {
        assert_eq!(Locale::En.t(Key::SymbolsHeader), "Functions");
        assert_eq!(Locale::Ru.t(Key::SymbolsHeader), "Функции");
        assert_eq!(Locale::En.t(Key::LibraryProject), "PROJECT");
        assert_eq!(Locale::Ru.t(Key::LibraryProject), "ПРОЕКТ");
        assert_eq!(Locale::En.t(Key::SearchHint), "search");
        assert_eq!(Locale::Ru.t(Key::SearchHint), "поиск");
        assert_eq!(Locale::En.t(Key::StateComputing), "computing");
        assert_eq!(Locale::Ru.t(Key::StateComputing), "считается");
        assert_eq!(Locale::En.t(Key::StateEmpty), "empty");
        assert_eq!(Locale::Ru.t(Key::StateEmpty), "пусто");
        assert_eq!(Locale::En.t(Key::StatusReady), "Ready");
        assert_eq!(Locale::Ru.t(Key::StatusReady), "Готово");
        assert_eq!(Locale::En.t(Key::SettingsTitle), "Settings");
        assert_eq!(Locale::Ru.t(Key::SettingsTitle), "Настройки");
        assert_eq!(Locale::En.t(Key::PaneListing), "Listing");
        assert_eq!(Locale::Ru.t(Key::PaneListing), "Листинг");
        assert_eq!(Locale::En.t(Key::ConfirmExitTitle), "Exit VectRE?");
        assert_eq!(Locale::Ru.t(Key::ConfirmExitTitle), "Выйти из VectRE?");
        assert_eq!(Locale::En.t(Key::SplashTagline), "DISASSEMBLY / EMULATION / ANALYSIS");
        assert_eq!(Locale::Ru.t(Key::SplashTagline), "ДИЗАССЕМБЛИРОВАНИЕ / ЭМУЛЯЦИЯ / АНАЛИЗ");
    }

    #[test]
    fn formatted_strings_pluralize() {
        assert_eq!(Locale::En.library_images(1), "1 image · overlay");
        assert_eq!(Locale::En.library_images(2), "2 images · overlay");
        assert_eq!(Locale::Ru.library_images(1), "1 образ · overlay");
        assert_eq!(Locale::Ru.library_images(2), "2 образа · overlay");
        assert_eq!(Locale::Ru.library_images(5), "5 образов · overlay");
        assert_eq!(Locale::Ru.library_images(21), "21 образ · overlay");
        assert_eq!(Locale::Ru.library_images(12), "12 образов · overlay");

        assert_eq!(Locale::En.console_entries(1), "1 entry");
        assert_eq!(Locale::En.console_entries(4), "4 entries");
        assert_eq!(Locale::Ru.console_entries(1), "1 запись");
        assert_eq!(Locale::Ru.console_entries(3), "3 записи");
        assert_eq!(Locale::Ru.console_entries(10), "10 записей");
    }
}
