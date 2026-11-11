//! MCP-1: «Сессии и агенты» в канале MCP консоли — кто подключён (ключ,
//! заявленное имя, `clientInfo`), сколько вызовов, что в полёте, когда
//! закрыта и почему (`DELETE`, простой, вытеснение на пределе), и агенты с
//! их правками: «Отменить всё агента».
//!
//! UI-4 (UIB-6): сессии — таблица `egui-vtable` (виртуальная, сортировка,
//! фильтр, копирование крейта с пределом), **все** живые и все хранимые
//! закрытые ([`vect_mcp::sessions::CLOSED_KEPT`]), а не первые 16 закрытых
//! без пометки; сводка и причины закрытия — на языке интерфейса. Выбор
//! таблицы, а не дерева: строка — одна сессия, иерархии нет (живая или
//! закрыта — колонка «Состояние»), а связь «агент → сессии» журнал не
//! сохраняет точно (подпись агента — из вызова, сессия — из рукопожатия).
//! Агенты считаются из снимка журнала, который канал уже держит, — раз на
//! ревизию ([`AgentsSeen`]), а не каждый кадр.

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use egui::{RichText, Ui};
use egui_vtable::{Align, CellKind, CellStyle, ColumnDef, TableRowCtx, TableState};
use vect_mcp::journal::CallRecord;
use vect_mcp::sessions::{CloseReason, SessionRow, SessionsSnapshot};
use vect_theme::Tokens;

use crate::console::level_palette;
use crate::i18n::{Key, Locale};
use crate::logs::LogLevel;
use crate::overlay::Tip as _;

/// Агент по журналу: подпись, вызовов, последний вызов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentSeen {
    pub(crate) label: String,
    pub(crate) calls: usize,
    pub(crate) last: SystemTime,
}

/// Агенты, звавшие GUI-хост, — по записям журнала, новые первыми.
pub(crate) fn agents_of(records: &[std::sync::Arc<CallRecord>]) -> Vec<AgentSeen> {
    let mut out: Vec<AgentSeen> = Vec::new();
    for r in records {
        if r.origin.is_empty() {
            continue;
        }
        match out.iter_mut().find(|a| a.label == r.origin) {
            Some(a) => {
                a.calls += 1;
                a.last = a.last.max(r.at);
            }
            None => out.push(AgentSeen { label: r.origin.clone(), calls: 1, last: r.at }),
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.last));
    out
}

/// Агенты журнала, посчитанные раз на ревизию журнала (UIB-6: раньше —
/// полный снимок и проход по записям каждый кадр, пока панель открыта).
#[derive(Debug, Default)]
pub(crate) struct AgentsSeen {
    rev: Option<u64>,
    agents: Vec<AgentSeen>,
}

impl AgentsSeen {
    /// Агенты на ревизию `rev`; `records` зовётся только при её смене.
    pub(crate) fn of(
        &mut self,
        rev: u64,
        records: impl FnOnce() -> Vec<std::sync::Arc<CallRecord>>,
    ) -> &[AgentSeen] {
        if self.rev != Some(rev) {
            self.agents = agents_of(&records());
            self.rev = Some(rev);
        }
        &self.agents
    }
}

/// «12 s», «4 min», «2 h».
pub(crate) fn ago(t: SystemTime) -> String {
    let d = SystemTime::now().duration_since(t).unwrap_or(Duration::ZERO).as_secs();
    match d {
        0..60 => format!("{d} s"),
        60..3600 => format!("{} min", d / 60),
        _ => format!("{} h", d / 3600),
    }
}

const COL_ID: usize = 0;
const COL_WHO: usize = 1;
const COL_CLIENT: usize = 2;
const COL_CALLS: usize = 3;
const COL_FLIGHT: usize = 4;
const COL_STATE: usize = 5;
const COL_WHEN: usize = 6;
const COL_WHY: usize = 7;

/// Видимых строк таблицы сессий без прокрутки (дальше — прокрутка внутри).
const SESSION_ROWS: usize = 8;

/// Состояние таблицы сессий канала (живёт в `McpConsoleState`).
#[derive(Default)]
pub(crate) struct SessionsView {
    pub(crate) table: TableState,
    pub(crate) filter: String,
    rows: Vec<SessionRow>,
    version: u64,
}

impl SessionsView {
    /// Строки: живые, затем закрытые (новые первыми) — все.
    fn set(&mut self, s: &SessionsSnapshot) {
        let same = self.rows.len() == s.live.len() + s.closed.len()
            && self.rows.iter().zip(s.live.iter().chain(&s.closed)).all(|(a, b)| a == b);
        if !same {
            self.rows = s.live.iter().chain(&s.closed).cloned().collect();
            self.version = self.version.wrapping_add(1);
        }
    }
}

/// Контекст ячеек: язык.
struct SessCtx {
    loc: Locale,
}

fn why_key(why: CloseReason) -> Key {
    match why {
        CloseReason::Deleted => Key::SessionWhyDeleted,
        CloseReason::Ended => Key::SessionWhyEnded,
        CloseReason::Idle => Key::SessionWhyIdle,
        CloseReason::OneShotIdle => Key::SessionWhyOneShotIdle,
        CloseReason::Evicted => Key::SessionWhyEvicted,
        CloseReason::Shutdown => Key::SessionWhyShutdown,
    }
}

/// Когда: у живой — последний вызов, у закрытой — закрытие.
fn when(s: &SessionRow) -> SystemTime {
    s.closed.map_or(s.last, |(at, _)| at)
}

impl TableRowCtx<SessCtx> for SessionRow {
    fn cell(&self, cx: &SessCtx, col: usize, out: &mut String) {
        out.clear();
        match col {
            COL_ID => out.push_str(&self.id),
            COL_WHO => out.push_str(&self.who()),
            COL_CLIENT => out.push_str(self.client.as_deref().unwrap_or("")),
            COL_CALLS => {
                let _ = write!(out, "{}", self.calls);
            }
            COL_FLIGHT if self.in_flight > 0 => {
                let _ = write!(out, "{}", self.in_flight);
            }
            COL_STATE => out.push_str(cx.loc.t(if self.closed.is_some() {
                Key::SessionClosed
            } else {
                Key::SessionLive
            })),
            COL_WHEN => out.push_str(&ago(when(self))),
            COL_WHY => {
                if let Some((_, why)) = self.closed {
                    out.push_str(cx.loc.t(why_key(why)));
                }
            }
            _ => {}
        }
    }

    fn cell_kind(&self, _cx: &SessCtx, col: usize) -> CellKind {
        if col != COL_STATE {
            return CellKind::Text;
        }
        let level = if self.closed.is_some() { LogLevel::Trace } else { LogLevel::Info };
        let (fg, bg) = level_palette(level);
        CellKind::Badge { fg, bg, corner_radius: None }
    }

    fn cell_style(&self, _cx: &SessCtx, col: usize) -> Option<CellStyle> {
        (col != COL_WHO && col != COL_STATE).then(crate::vtable::dim_cell).flatten()
    }

    fn compare(&self, cx: &SessCtx, other: &Self, col: usize) -> Ordering {
        let o = match col {
            COL_CALLS => self.calls.cmp(&other.calls),
            COL_FLIGHT => self.in_flight.cmp(&other.in_flight),
            COL_STATE => self.closed.is_some().cmp(&other.closed.is_some()),
            COL_WHEN => when(other).cmp(&when(self)),
            _ => {
                let (mut a, mut b) = (String::new(), String::new());
                self.cell(cx, col, &mut a);
                other.cell(cx, col, &mut b);
                a.cmp(&b)
            }
        };
        o.then_with(|| self.id.cmp(&other.id))
    }

    fn matches(&self, cx: &SessCtx, needle: &str) -> bool {
        let mut cell = String::new();
        [COL_ID, COL_WHO, COL_CLIENT, COL_WHY].iter().any(|&c| {
            self.cell(cx, c, &mut cell);
            crate::vtable::filter_matches(&cell, needle)
        })
    }

    fn key(&self, _cx: &SessCtx) -> Option<u64> {
        use std::hash::{Hash, Hasher};
        let mut h = std::hash::DefaultHasher::new();
        (&self.id, self.started).hash(&mut h);
        Some(h.finish())
    }

    fn hover_text(&self, _cx: &SessCtx, col: usize) -> Option<String> {
        (col == COL_WHEN).then(|| format!("{} / {}", ago(self.started), ago(self.last)))
    }
}

fn columns(loc: Locale) -> [ColumnDef; 8] {
    let num = |k| ColumnDef::new(loc.t(k)).min(52.0).align(Align::Right).mono(true).sortable(true);
    [
        ColumnDef::new(loc.t(Key::SessionColId)).min(80.0).mono(true).sortable(true),
        ColumnDef::new(loc.t(Key::SessionColWho)).stretch(1.0).min(90.0).sortable(true),
        ColumnDef::new(loc.t(Key::SessionColClient)).stretch(1.0).min(90.0).sortable(true),
        num(Key::SessionColCalls),
        num(Key::SessionColInFlight),
        ColumnDef::new(loc.t(Key::SessionColState)).min(72.0).sortable(true),
        ColumnDef::new(loc.t(Key::SessionColWhen)).min(64.0).align(Align::Right).sortable(true),
        ColumnDef::new(loc.t(Key::SessionColWhy)).min(90.0).sortable(true),
    ]
}

/// MP-3: «Отменить всё агента». Открыт один проект (или ни одного) —
/// кнопка, нажата — `Some(None)` (проект решит App: единственный); открыто
/// несколько — меню с проектом на пункт, выбран — `Some(Some(путь))`:
/// правки агента откатываются только в нём, догадки «какой» нет.
pub(crate) fn undo_all_button(
    ui: &mut Ui,
    projects: &[std::path::PathBuf],
    locale: Locale,
) -> Option<Option<std::path::PathBuf>> {
    if projects.len() < 2 {
        return ui.small_button(locale.t(Key::AgentUndoAll)).clicked().then_some(None);
    }
    let title = format!("{} \u{25BE}", locale.t(Key::AgentUndoAll));
    let picked = ui.menu_button(title, |ui| {
        let mut picked = None;
        for p in projects {
            let name = p
                .file_stem()
                .map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned());
            let text = locale.t(Key::AgentUndoAllIn).replace("{project}", &name);
            if ui.button(text).tip(p.display().to_string()).clicked() {
                picked = Some(p.clone());
                ui.close();
            }
        }
        picked
    });
    picked.inner.flatten().map(Some)
}

/// Панель (в свёрнутом заголовке канала). `undo` — нажато «Отменить всё
/// агента»: подпись агента и проект (MP-3: при нескольких открытых — тот,
/// что выбран в меню кнопки; `projects` — открытые проекты).
#[allow(clippy::too_many_arguments)]
pub(crate) fn panel(
    ui: &mut Ui,
    tokens: &Tokens,
    sessions: Option<&SessionsSnapshot>,
    agents: &[AgentSeen],
    view: &mut SessionsView,
    undo: &mut Option<(String, Option<std::path::PathBuf>)>,
    projects: &[std::path::PathBuf],
    locale: Locale,
) {
    let dim = tokens.ink_dim.to_color32();
    if agents.is_empty() {
        ui.label(RichText::new(locale.t(Key::AgentsPanelNone)).color(dim));
    }
    for a in agents {
        ui.horizontal(|ui| {
            let color = crate::app::color_of(&vect_project::origin::agent(&a.label));
            ui.label(RichText::new("\u{25CF}").color(color));
            ui.label(RichText::new(&a.label).strong());
            let calls = locale
                .t(Key::AgentsPanelCalls)
                .replace("{n}", &a.calls.to_string())
                .replace("{ago}", &ago(a.last));
            ui.label(RichText::new(calls).color(dim));
            if a.label != vect_project::origin::HUMAN
                && let Some(project) = undo_all_button(ui, projects, locale)
            {
                *undo = Some((a.label.clone(), project));
            }
        });
    }
    let Some(s) = sessions else { return };
    ui.add_space(4.0);
    let summary = locale
        .t(Key::SessionsSummary)
        .replace("{live}", &s.live.len().to_string())
        .replace("{closed}", &s.closed.len().to_string())
        .replace("{refused}", &s.refused.to_string());
    ui.label(RichText::new(summary).color(dim));
    view.set(s);
    if view.rows.is_empty() {
        return;
    }
    table(ui, view, locale);
}

fn table(ui: &mut Ui, view: &mut SessionsView, loc: Locale) {
    let cx = SessCtx { loc };
    let cols = columns(loc);
    let needle = crate::vtable::normalize_filter(&view.filter);
    view.table.set_filter(&needle);
    let shown = view.table.filtered_len_with(&view.rows, &cx, view.version, &cols);
    crate::vtable::filter_bar_counted(
        ui,
        loc,
        loc.t(Key::TableFilterHint),
        &mut view.filter,
        shown,
        view.rows.len(),
    );
    let mut cfg = crate::vtable::table_config();
    cfg.selection = egui_vtable::Selection::Multi;
    let h = cfg.row_h * (shown.clamp(1, SESSION_ROWS) as f32 + 1.0) + 4.0;
    let theme = crate::theme::table_theme();
    let events = ui
        .allocate_ui(egui::vec2(ui.available_width(), h), |ui| {
            ui.set_min_height(h);
            egui_vtable::virtual_table_with(
                ui,
                egui::Id::unique("vect_console_mcp_sessions_table"),
                &view.rows,
                &cx,
                view.version,
                &cols,
                &cfg,
                theme,
                &mut view.table,
            )
        })
        .inner;
    crate::notice::table_events(ui.ctx(), crate::notice::Surface::Sessions, &events);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agents_are_counted_by_origin_newest_first() {
        let mut a =
            crate::mcp_host::journal::tests::record("rename", vect_mcp::journal::Outcome::Ok, 1);
        a.origin = "revr".into();
        a.at = SystemTime::now() - Duration::from_secs(60);
        let mut b = a.clone();
        b.origin = "claude".into();
        b.at = SystemTime::now();
        let c = a.clone();
        let rows: Vec<_> = [a, b, c].into_iter().map(std::sync::Arc::new).collect();
        let seen = agents_of(&rows);
        assert_eq!(
            seen.iter().map(|s| (s.label.as_str(), s.calls)).collect::<Vec<_>>(),
            [("claude", 1), ("revr", 2)]
        );
        assert!(ago(SystemTime::now() - Duration::from_secs(120)).ends_with("min"));
        // Раз на ревизию: та же ревизия — записи не читаются.
        let mut cache = AgentsSeen::default();
        assert_eq!(cache.of(1, || rows.clone()).len(), 2);
        assert_eq!(cache.of(1, || panic!("the same revision is not re-read")).len(), 2);
        assert!(cache.of(2, Vec::new).is_empty());
    }

    fn session(id: &str, closed: bool) -> SessionRow {
        let now = SystemTime::now();
        SessionRow {
            id: id.into(),
            key: None,
            claimed: Some(format!("agent-{id}")),
            client: Some("claude-code 2.1".into()),
            started: now,
            last: now,
            calls: 3,
            in_flight: 0,
            closed: closed.then_some((now, CloseReason::Idle)),
        }
    }

    /// Все сессии — в таблице: 32 живые и 64 закрытые, без среза; фильтр и
    /// счёт «N из M»; причина — на языке интерфейса.
    #[test]
    fn every_session_is_a_row_and_the_filter_counts_them() {
        let snap = SessionsSnapshot {
            live: (0..32).map(|i| session(&format!("L{i:02}"), false)).collect(),
            closed: (0..64).map(|i| session(&format!("C{i:02}"), true)).collect(),
            refused: 2,
        };
        let mut view = SessionsView::default();
        view.set(&snap);
        assert_eq!(view.rows.len(), 96);
        let v = view.version;
        view.set(&snap);
        assert_eq!(view.version, v, "the same snapshot keeps the version");
        let cx = SessCtx { loc: Locale::Ru };
        let cols = columns(Locale::Ru);
        view.table.set_filter("c6");
        assert_eq!(view.table.filtered_len_with(&view.rows, &cx, view.version, &cols), 4);
        let mut out = String::new();
        view.rows[40].cell(&cx, COL_WHY, &mut out);
        assert_eq!(out, Locale::Ru.t(Key::SessionWhyIdle));
        view.rows[0].cell(&cx, COL_STATE, &mut out);
        assert_eq!(out, Locale::Ru.t(Key::SessionLive));
    }
}
