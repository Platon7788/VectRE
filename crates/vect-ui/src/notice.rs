//! UI-3 (UIB-1): единый путь отказов компонентов к пользователю.
//!
//! Компоненты `egui-custom-mods` сообщают об отказе событием кадра
//! (`copy_rejected`, `bulk_completed`, `goto_out_of_range`,
//! `copy_truncated`, `layout_budget_exceeded`, `cell_edit_interrupted`).
//! До UI-3 эти поля никто не читал: отказ становился тишиной.
//!
//! Путь один для всех мест:
//! 1. место вызова виджета зовёт [`table_events`] / [`tree_events`] /
//!    [`hex_events`] / [`graph_events`] (или [`post`]
//!    со своим [`Notice`]) — нужен только `egui::Context`, не `&mut App`;
//!    у кого есть `&mut App` (листинг, F3), — `App::notify` напрямую;
//! 2. уведомление ложится в почтовый ящик контекста;
//! 3. раз в кадр `App` забирает ящик ([`drain`]) и отдаёт каждое
//!    уведомление в [`crate::toast::ToastState::push_grouped_with`]: тост с
//!    причиной (RU/EN), запись в журнал (Консоль) — только у первого в
//!    группе; повтор той же группы, пока тост виден, — счётчик «×N» и
//!    продление, не новый тост и не новая строка журнала.
//!
//! Почему тост, а не строка состояния: строка состояния — одно место на
//! вид, её перезаписывает курсор листинга и другие статусы вида; отказ —
//! ответ на действие пользователя в любом окне (в том числе модальном
//! хабе), его нужно увидеть сразу и там, где смотрит пользователь.
//! Состояние, которое длится (раскладка графа упрощена), дополнительно
//! показывает своё окно полосой — тост говорит о переходе в это состояние.

use egui::Id;

use crate::i18n::{Key, Locale};
use crate::toast::ToastLevel;

/// Где случился отказ — подпись в начале текста и часть ключа группы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Surface {
    Segments,
    Functions,
    Imports,
    Exports,
    Types,
    Search,
    Console,
    McpJournal,
    McpMetrics,
    HubProjects,
    HubFree,
    Listing,
    Hex,
    Graph,
    Xrefs,
    Strings,
    Diagnostics,
    Conflicts,
    Sessions,
    Debug,
    Heaps,
    Vftables,
    Classes,
    /// RGN-3: образец целиком (вкладка, а не её окно).
    Sample,
    /// Окно результата прогона функции.
    Emulation,
}

impl Surface {
    fn key(self) -> Key {
        match self {
            Self::Segments => Key::SurfaceSegments,
            Self::Functions => Key::SurfaceFunctions,
            Self::Imports => Key::SurfaceImports,
            Self::Exports => Key::SurfaceExports,
            Self::Types => Key::SurfaceTypes,
            Self::Search => Key::SurfaceSearch,
            Self::Console => Key::SurfaceConsole,
            Self::McpJournal => Key::SurfaceMcpJournal,
            Self::McpMetrics => Key::SurfaceMcpMetrics,
            Self::HubProjects => Key::SurfaceHubProjects,
            Self::HubFree => Key::SurfaceHubFree,
            Self::Listing => Key::SurfaceListing,
            Self::Hex => Key::SurfaceHex,
            Self::Vftables => Key::PaneVftables,
            Self::Classes => Key::PaneClasses,
            Self::Graph => Key::SurfaceGraph,
            Self::Xrefs => Key::SurfaceXrefs,
            Self::Strings => Key::SurfaceStrings,
            Self::Diagnostics => Key::SurfaceDiagnostics,
            Self::Conflicts => Key::SurfaceConflicts,
            Self::Sessions => Key::SurfaceSessions,
            Self::Debug => Key::SurfaceDebug,
            Self::Heaps => Key::SurfaceHeaps,
            Self::Sample => Key::SurfaceSample,
            Self::Emulation => Key::SurfaceEmulation,
        }
    }
}

/// Какой предел копирования сработал.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CopyLimit {
    Rows,
    Bytes,
    Cells,
    ScanRows,
    Nodes,
}

/// Что сделал листинг массово.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum BulkWhat {
    Copy,
    Mark,
}

/// Одно уведомление: отказ компонента или его итог, который пользователь
/// должен увидеть.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Notice {
    /// Копирование не выполнено целиком: буфер обмена не тронут.
    CopyRejected { surface: Surface, limit: CopyLimit, max: usize, required: usize },
    /// UI-4: в буфере начало — `copied` строк из `total`, дальше предел
    /// ([`crate::vtable::copy`]).
    CopyTruncated { surface: Surface, limit: CopyLimit, copied: usize, total: Option<usize> },
    /// Массовое действие листинга оборвано; `partial` — часть пометок уже
    /// применена (`applied` из `total`).
    BulkFailed {
        surface: Surface,
        what: BulkWhat,
        why: egui_listing::BulkFailure,
        partial: bool,
        applied: usize,
        total: usize,
    },
    /// Hex: переход (`Ctrl+G`) на адрес вне байт образа.
    HexGotoOutOfRange { addr: u64 },
    /// Hex: в буфере только начало выделения (`limit` байт).
    HexCopyTruncated { limit: u64 },
    /// Hex: вставка отклонена (только чтение / непредставимый символ).
    HexPasteRejected,
    /// Граф: узлов слишком много для послойной раскладки — показана сетка.
    LayoutSimplified { surface: Surface, nodes: usize },
    /// Правка ячейки прервана (данные сменились): черновик не применён.
    EditInterrupted { surface: Surface, draft: String },
    /// F3 без поиска: искать нечего.
    FindNoSearch,
    /// F3, пока поиск ещё идёт.
    FindPending,
    /// F3: у поиска нет находок в этом образе.
    FindNoHits,
    /// F3 дошёл до конца и начал с первой находки; Shift+F3 (`back`) —
    /// до начала и начал с последней.
    FindWrapped { back: bool },
    /// Действие меню не выполнено: причина — текст ключа, `{detail}` в нём
    /// — подробность.
    Refused { surface: Surface, why: Key, detail: String },
    /// Итог действия меню (экспорт записан, скопировано, где адрес).
    Done { surface: Surface, what: Key, detail: String },
    /// UI-5: итог, как [`Self::Done`], и кнопка в тосте — что сделать с
    /// ним дальше («где этот адрес» в блоке кучи → «Открыть в «Кучах»»).
    Offer { surface: Surface, what: Key, detail: String, action: NoticeAction },
}

/// Действие кнопки тоста ([`Notice::Offer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoticeAction {
    /// Открыть окно «Кучи» вкладки на блоке, которому принадлежит `addr`.
    OpenHeapBlock { image_id: u64, addr: u64 },
    /// UI-6: копирование упёрлось в предел — вся таблица в файл.
    ExportAll(crate::export::Target),
    /// RGN-3: вкладка — регион из папки дампа: открыть всю папку.
    OpenDumpFolder { image_id: u64 },
}

impl NoticeAction {
    /// Подпись кнопки.
    pub(crate) fn label(self) -> Key {
        match self {
            Self::OpenHeapBlock { .. } => Key::WhereOpenHeaps,
            Self::ExportAll(_) => Key::ExportAll,
            Self::OpenDumpFolder { .. } => Key::RegionOpenFolder,
        }
    }
}

impl Notice {
    /// Уровень тоста.
    #[must_use]
    pub(crate) fn level(&self) -> ToastLevel {
        match self {
            Self::FindWrapped { .. } | Self::Done { .. } | Self::Offer { .. } => ToastLevel::Info,
            _ => ToastLevel::Warn,
        }
    }

    /// Кнопка тоста, если есть.
    #[must_use]
    pub(crate) fn action(&self) -> Option<NoticeAction> {
        match self {
            Self::Offer { action, .. } => Some(*action),
            _ => None,
        }
    }

    /// Ключ группы: одинаковые отказы одного места сливаются в один тост.
    #[must_use]
    pub(crate) fn group(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::hash::DefaultHasher::new();
        std::mem::discriminant(self).hash(&mut h);
        match self {
            Self::CopyRejected { surface, limit, .. }
            | Self::CopyTruncated { surface, limit, .. } => {
                (surface, limit).hash(&mut h);
            }
            Self::BulkFailed { surface, what, why, partial, .. } => {
                (surface, what, partial).hash(&mut h);
                format!("{why:?}").hash(&mut h);
            }
            Self::LayoutSimplified { surface, .. } | Self::EditInterrupted { surface, .. } => {
                surface.hash(&mut h);
            }
            Self::Refused { surface, why, .. } => (surface, *why as u32).hash(&mut h),
            Self::Done { surface, what, detail } | Self::Offer { surface, what, detail, .. } => {
                (surface, *what as u32, detail).hash(&mut h);
            }
            _ => {}
        }
        h.finish()
    }

    /// Текст на языке интерфейса.
    #[must_use]
    pub(crate) fn text(&self, loc: Locale, bits: u32) -> String {
        let at = |s: Surface, body: String| format!("{}: {body}", loc.t(s.key()));
        let limit_what = |limit: &CopyLimit| {
            loc.t(match limit {
                CopyLimit::Rows => Key::NoticeLimitRows,
                CopyLimit::Bytes => Key::NoticeLimitBytes,
                CopyLimit::Cells => Key::NoticeLimitCells,
                CopyLimit::ScanRows => Key::NoticeLimitScanRows,
                CopyLimit::Nodes => Key::NoticeLimitNodes,
            })
        };
        match self {
            Self::CopyTruncated { surface, limit, copied, total } => {
                // `total: None` — копию остановил предел просмотра строк, и
                // крейт не пересчитывал весь вид: «из скольких» неизвестно.
                let key = if total.is_some() {
                    Key::NoticeCopyTruncated
                } else {
                    Key::NoticeCopyTruncatedOfMany
                };
                let body = loc
                    .t(key)
                    .replace("{n}", &copied.to_string())
                    .replace("{total}", &total.unwrap_or_default().to_string())
                    .replace("{what}", limit_what(limit));
                at(*surface, body)
            }
            Self::CopyRejected { surface, limit, max, required } => {
                let what = limit_what(limit);
                let body = loc
                    .t(Key::NoticeCopyRejected)
                    .replace("{what}", what)
                    .replace("{max}", &max.to_string())
                    .replace("{need}", &required.to_string());
                at(*surface, body)
            }
            Self::BulkFailed { surface, what, why, partial, applied, total } => {
                let key = match (what, partial) {
                    (BulkWhat::Copy, _) => Key::NoticeBulkCopyFailed,
                    (BulkWhat::Mark, false) => Key::NoticeBulkMarkFailed,
                    (BulkWhat::Mark, true) => Key::NoticeBulkMarkPartial,
                };
                let body = loc
                    .t(key)
                    .replace("{why}", loc.t(bulk_why(*why)))
                    .replace("{n}", &applied.to_string())
                    .replace("{total}", &total.to_string());
                at(*surface, body)
            }
            Self::HexGotoOutOfRange { addr } => at(
                Surface::Hex,
                loc.t(Key::NoticeHexGotoOut)
                    .replace("{addr}", &crate::shell::format_va(*addr, bits)),
            ),
            Self::HexCopyTruncated { limit } => at(
                Surface::Hex,
                loc.t(Key::NoticeHexCopyTruncated).replace("{n}", &limit.to_string()),
            ),
            Self::HexPasteRejected => {
                at(Surface::Hex, loc.t(Key::NoticeHexPasteRejected).to_owned())
            }
            Self::LayoutSimplified { surface, nodes } => {
                at(*surface, loc.t(Key::NoticeLayoutSimplified).replace("{n}", &nodes.to_string()))
            }
            Self::EditInterrupted { surface, draft } => {
                at(*surface, loc.t(Key::NoticeEditInterrupted).replace("{draft}", draft))
            }
            Self::FindNoSearch => at(Surface::Listing, loc.t(Key::NoticeFindNoSearch).to_owned()),
            Self::FindPending => at(Surface::Listing, loc.t(Key::NoticeFindPending).to_owned()),
            Self::FindNoHits => at(Surface::Listing, loc.t(Key::NoticeFindNoHits).to_owned()),
            Self::FindWrapped { back } => {
                let key = if *back { Key::NoticeFindWrappedBack } else { Key::NoticeFindWrapped };
                at(Surface::Listing, loc.t(key).to_owned())
            }
            Self::Refused { surface, why: key, detail }
            | Self::Done { surface, what: key, detail }
            | Self::Offer { surface, what: key, detail, .. } => {
                at(*surface, loc.t(*key).replace("{detail}", detail))
            }
        }
    }
}

fn bulk_why(why: egui_listing::BulkFailure) -> Key {
    use egui_listing::BulkFailure as F;
    match why {
        F::Cancelled => Key::NoticeBulkWhyCancelled,
        F::Replaced => Key::NoticeBulkWhyReplaced,
        F::SourceChanged => Key::NoticeBulkWhySourceChanged,
        F::ConfigChanged => Key::NoticeBulkWhyConfigChanged,
        F::OutputLimit => Key::NoticeBulkWhyOutputLimit,
        F::RowLimit => Key::NoticeBulkWhyRowLimit,
        F::AddressLimit => Key::NoticeBulkWhyAddressLimit,
        F::RangeLimit => Key::NoticeBulkWhyRangeLimit,
        F::SelectionUnavailable => Key::NoticeBulkWhySelection,
    }
}

#[derive(Clone, Default)]
struct Mailbox(Vec<Notice>);

fn mailbox_id() -> Id {
    Id::unique("vect_notice_mailbox")
}

/// Положить уведомление в ящик кадра.
pub(crate) fn post(ctx: &egui::Context, notice: Notice) {
    ctx.data_mut(|d| d.get_temp_mut_or_default::<Mailbox>(mailbox_id()).0.push(notice));
}

/// Забрать всё, что накопилось за кадр.
#[must_use]
pub(crate) fn drain(ctx: &egui::Context) -> Vec<Notice> {
    ctx.data_mut(|d| std::mem::take(&mut d.get_temp_mut_or_default::<Mailbox>(mailbox_id()).0))
}

pub(crate) fn copy_limit(kind: egui_vtable::CopyLimitKind) -> CopyLimit {
    use egui_vtable::CopyLimitKind as K;
    match kind {
        K::Rows => CopyLimit::Rows,
        K::Bytes => CopyLimit::Bytes,
        K::Cells => CopyLimit::Cells,
        K::ScanRows => CopyLimit::ScanRows,
    }
}

fn table_copy(
    ctx: &egui::Context,
    surface: Surface,
    r: Option<&egui_vtable::CopyRejection>,
    t: Option<&egui_vtable::CopyTruncated>,
) {
    if let Some(t) = t {
        let limit = copy_limit(t.reason.reason);
        post(ctx, Notice::CopyTruncated { surface, limit, copied: t.copied, total: t.total });
    }
    if let Some(r) = r {
        post(
            ctx,
            Notice::CopyRejected {
                surface,
                limit: copy_limit(r.reason),
                max: r.limit,
                required: r.required_at_least,
            },
        );
    }
}

/// Отказы таблицы: копирование по бюджету, прерванная правка ячейки.
pub(crate) fn table_events(ctx: &egui::Context, surface: Surface, ev: &egui_vtable::TableEvents) {
    table_copy(ctx, surface, ev.copy_rejected.as_ref(), ev.copy_truncated.as_ref());
    if let Some(e) = &ev.cell_edit_interrupted {
        post(ctx, Notice::EditInterrupted { surface, draft: e.draft.clone() });
    }
}

/// Отказы дерева — те же, что у таблицы.
pub(crate) fn tree_events(ctx: &egui::Context, surface: Surface, ev: &egui_vtree::TreeEvents) {
    table_copy(ctx, surface, ev.copy_rejected.as_ref(), ev.copy_truncated.as_ref());
    if let Some(e) = &ev.cell_edit_interrupted {
        post(ctx, Notice::EditInterrupted { surface, draft: e.draft.clone() });
    }
}

/// Итоги массовых действий листинга: всё, кроме успеха и отмены самим
/// пользователем (Esc, новое действие поверх старого), — уведомление.
#[must_use]
pub(crate) fn listing_notices(surface: Surface, ev: &egui_listing::ListingEvents) -> Vec<Notice> {
    use egui_listing::{BulkFailure as F, BulkKind, BulkOutcome as O};
    let mut out = Vec::new();
    for s in &ev.bulk_completed {
        let (why, partial) = match s.outcome {
            None | Some(O::Completed | O::Cancelled(F::Cancelled | F::Replaced)) => continue,
            Some(O::Failed(w) | O::Cancelled(w)) => (w, false),
            Some(O::Partial(w)) => (w, true),
        };
        let what = match s.kind {
            BulkKind::Copy(_) => BulkWhat::Copy,
            BulkKind::Mark => BulkWhat::Mark,
        };
        out.push(Notice::BulkFailed {
            surface,
            what,
            why,
            partial,
            applied: s.applied,
            total: s.total,
        });
    }
    out
}

/// Отказы hex: переход вне образа, обрезанное копирование, копирование
/// через дырку дампа (`??` в hex-форматах или отказ прочих), вставка.
pub(crate) fn hex_events(ctx: &egui::Context, ev: &egui_hex::HexEvents, copy_limit: u64) {
    if let Some(addr) = ev.goto_out_of_range {
        post(ctx, Notice::HexGotoOutOfRange { addr });
    }
    if ev.copy_truncated {
        post(ctx, Notice::HexCopyTruncated { limit: copy_limit });
    }
    if ev.copy_had_holes {
        let what = Key::NoticeHexCopyHoles;
        post(ctx, Notice::Done { surface: Surface::Hex, what, detail: String::new() });
    }
    if let Some(r) = ev.copy_rejected {
        let why = match r {
            egui_hex::CopyRejection::Holes => Key::NoticeHexCopyHolesRefused,
            _ => Key::NoticeNoSelection,
        };
        post(ctx, Notice::Refused { surface: Surface::Hex, why, detail: String::new() });
    }
    if ev.paste_rejected {
        post(ctx, Notice::HexPasteRejected);
    }
    if ev.collapse_incomplete {
        let what = Key::NoticeHexCollapseIncomplete;
        post(ctx, Notice::Done { surface: Surface::Hex, what, detail: String::new() });
    }
}

/// Отказы графа: копирование по бюджету, раскладка упрощена до сетки.
pub(crate) fn graph_events(
    ctx: &egui::Context,
    surface: Surface,
    ev: &egui_graph::GraphEvents,
    cfg: &egui_graph::GraphConfig,
    nodes: usize,
) {
    if let Some(r) = ev.copy_rejected {
        graph_copy_rejected(ctx, surface, r, cfg);
    }
    if ev.layout_budget_exceeded {
        post(ctx, Notice::LayoutSimplified { surface, nodes });
    }
}

/// Отказ копирования графа по бюджету `copy_limits` — от Ctrl+C крейта и
/// от пункта меню (`egui_graph::copy_text`); сколько требовалось, крейт не
/// сообщает — «больше предела».
pub(crate) fn graph_copy_rejected(
    ctx: &egui::Context,
    surface: Surface,
    r: egui_graph::CopyRejection,
    cfg: &egui_graph::GraphConfig,
) {
    let (limit, max) = match r {
        egui_graph::CopyRejection::NodeLimit => (CopyLimit::Nodes, cfg.copy_limits.max_nodes),
        egui_graph::CopyRejection::ByteLimit => (CopyLimit::Bytes, cfg.copy_limits.max_bytes),
    };
    post(ctx, Notice::CopyRejected { surface, limit, max, required: max.saturating_add(1) });
}

#[cfg(test)]
mod tests;
