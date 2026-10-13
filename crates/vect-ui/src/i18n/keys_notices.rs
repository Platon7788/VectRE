//! UI-3 (UIB-1): строки уведомлений об отказах компонентов
//! ([`crate::notice`]) и контекстных меню hex и графа. Продолжение таблицы
//! `keys.rs` через `window_keys!`: тот же формат `Имя => ("ru", "en")`.

/// Дописать строки этой темы (и `$more` — строки следующей темы) к таблице
/// `$then!` вслед за `window_keys!`.
macro_rules! notice_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        window_keys! { $then,
    /// Подписи мест в начале текста уведомления.
    SurfaceSegments => ("Сегменты", "Segments"),
    SurfaceFunctions => ("Функции", "Functions"),
    SurfaceImports => ("Импорты", "Imports"),
    SurfaceExports => ("Экспорты", "Exports"),
    SurfaceTypes => ("Типы", "Types"),
    SurfaceSearch => ("Поиск", "Search"),
    SurfaceConsole => ("Консоль", "Console"),
    SurfaceMcpJournal => ("Журнал MCP", "MCP journal"),
    SurfaceMcpMetrics => ("Метрики MCP", "MCP metrics"),
    SurfaceHubProjects => ("Проекты", "Projects"),
    SurfaceHubFree => ("Свободные семплы", "Free samples"),
    SurfaceListing => ("Листинг", "Listing"),
    SurfaceC => ("C", "C"),
    SurfaceHex => ("Hex", "Hex"),
    SurfaceGraph => ("Граф", "Graph"),
    SurfaceXrefs => ("Перекрёстки", "Xrefs"),
    /// Копирование отклонено целиком: `{what}` — предел, `{max}` — его
    /// величина, `{need}` — сколько нужно хотя бы.
    NoticeCopyRejected => (
        "не скопировано — {what} больше предела {max} (нужно не меньше {need}); буфер обмена не изменён",
        "not copied — {what} exceed the limit of {max} (at least {need} needed); the clipboard is unchanged",
    ),
    NoticeLimitRows => ("строк", "rows"),
    NoticeLimitBytes => ("байт", "bytes"),
    NoticeLimitCells => ("ячеек", "cells"),
    NoticeLimitScanRows => ("просмотренных строк", "scanned rows"),
    NoticeLimitNodes => ("блоков", "blocks"),
    NoticeBulkCopyFailed => (
        "копирование не выполнено: {why}; буфер обмена не изменён",
        "copy not done: {why}; the clipboard is unchanged",
    ),
    NoticeBulkMarkFailed => ("пометки не поставлены: {why}", "marks not set: {why}"),
    NoticeBulkMarkPartial => (
        "пометки поставлены частично ({n} из {total}): {why}",
        "marks set partially ({n} of {total}): {why}",
    ),
    NoticeBulkWhyCancelled => ("отменено", "cancelled"),
    NoticeBulkWhyReplaced => ("начато новое действие", "a new action started"),
    NoticeBulkWhySourceChanged => ("листинг изменился по ходу", "the listing changed meanwhile"),
    NoticeBulkWhyConfigChanged => ("сменился вид листинга", "the listing view changed"),
    NoticeBulkWhyOutputLimit => ("текст больше предела копирования", "the text exceeds the copy limit"),
    NoticeBulkWhyRowLimit => ("строк больше предела", "more rows than the limit"),
    NoticeBulkWhyAddressLimit => ("адресов больше предела", "more addresses than the limit"),
    NoticeBulkWhyRangeLimit => ("отрезков выделения больше предела", "more selection ranges than the limit"),
    NoticeBulkWhySelection => ("выделение нельзя восстановить", "the selection cannot be restored"),
    NoticeHexGotoOut => (
        "переход не выполнен: {addr} вне байт образа",
        "cannot go to {addr}: outside the image bytes",
    ),
    NoticeHexCopyTruncated => (
        "скопировано только начало выделения — {n} байт (предел копирования)",
        "only the first {n} bytes of the selection were copied (copy limit)",
    ),
    NoticeHexPasteRejected => (
        "вставка отклонена: байты образа только для чтения",
        "paste refused: the image bytes are read-only",
    ),
    NoticeLayoutSimplified => (
        "раскладка упрощена до сетки — {n} блоков больше бюджета послойной раскладки",
        "layout simplified to a grid — {n} blocks exceed the layered layout budget",
    ),
    /// Полоса внутри окна графа, пока раскладка упрощена.
    GraphLayoutSimplifiedBand => (
        "Раскладка упрощена: {n} блоков — больше бюджета послойной раскладки, блоки сеткой",
        "Layout simplified: {n} blocks exceed the layered layout budget, blocks on a grid",
    ),
    NoticeEditInterrupted => (
        "правка прервана — данные изменились; не применено: «{draft}»",
        "edit interrupted — the data changed; not applied: «{draft}»",
    ),
    NoticeFindNoSearch => (
        "F3: нет поиска — откройте его Ctrl+F",
        "F3: no search yet — open it with Ctrl+F",
    ),
    NoticeFindPending => ("F3: поиск ещё идёт", "F3: the search is still running"),
    NoticeFindNoHits => ("F3: у поиска нет находок в этом образе", "F3: the search found nothing in this image"),
    NoticeFindWrapped => ("F3: дошли до конца — снова с первой находки", "F3: reached the end — back to the first hit"),
    NoticeFindWrappedBack => (
        "Shift+F3: дошли до начала — снова с последней находки",
        "Shift+F3: reached the start — back to the last hit",
    ),
    /// Меню: действие не выполнено, `{detail}` — подробность.
    NoticeNoPointer => (
        "по адресу {detail} нет указателя внутрь образа",
        "no pointer into the image at {detail}",
    ),
    NoticeExportFailed => ("экспорт не записан: {detail}", "export not written: {detail}"),
    NoticeExported => ("Записано: {detail}", "Written: {detail}"),
    NoticeCopied => ("Скопировано: {detail}", "Copied: {detail}"),
    NoticeNoSelection => ("нечего копировать — ничего не выделено", "nothing to copy — nothing is selected"),
    /// Hex: сжатие дырок отключилось — источник нарезан слишком мелко.
    NoticeHexCollapseIncomplete => (
        "дырки дампа не свёрнуты: отрезков слишком много — показана обычная сетка с ??",
        "dump holes are not collapsed: too many pieces — the plain grid with ?? is shown",
    ),
    /// Hex: в скопированном выделении были дырки дампа — записаны `??`.
    NoticeHexCopyHoles => (
        "скопировано; недоступные байты (дырки дампа) записаны как ??",
        "copied; unreadable bytes (dump holes) are written as ??",
    ),
    /// Hex: формат не умеет «неизвестный байт», а в выделении есть дырки.
    NoticeHexCopyHolesRefused => (
        "не скопировано: в выделении есть недоступные байты (дырки дампа), а этот формат их не передаёт — возьмите hex-формат",
        "not copied: the selection has unreadable bytes (dump holes) and this format cannot carry them — use a hex format",
    ),
    /// «Где этот адрес»: `{detail}` — «адрес: функция+смещение · секция».
    NoticeWhereIs => ("Где: {detail}", "Where: {detail}"),
    NoticeWhereNoFunction => ("вне функций", "outside functions"),
    NoticeWhereNoSection => ("вне секций", "outside sections"),
    /// Контекстное меню hex.
    HexMenuCopyAs => ("Копировать как", "Copy as"),
    HexMenuCopyAddr => ("Копировать адрес", "Copy address"),
    HexMenuGoto => ("Перейти к адресу…", "Go to address…"),
    HexMenuFollow => ("Перейти по указателю", "Follow pointer"),
    HexMenuListing => ("Показать в листинге", "Show in listing"),
    HexMenuWhere => ("Где этот адрес", "Where is this address"),
    /// Контекстное меню графа.
    GraphMenuListing => ("Блок в листинге", "Block in listing"),
    GraphMenuCopyAddr => ("Копировать адрес блока", "Copy block address"),
    GraphMenuCopy => ("Копировать выделенные блоки", "Copy selected blocks"),
    GraphMenuCenter => ("Центрировать на блоке", "Center on block"),
    GraphMenuFit => ("Вписать граф", "Fit graph"),
    GraphMenuExportDot => ("Экспорт DOT…", "Export DOT…"),
    GraphMenuExportSvg => ("Экспорт SVG…", "Export SVG…"),
            $($($more)*)?
        }
    };
}
