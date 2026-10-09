//! MCP-1: «Сессии и агенты» в канале MCP консоли — кто подключён (ключ,
//! заявленное имя, `clientInfo`), сколько вызовов, что в полёте, когда
//! закрыта и почему (`DELETE`, простой, вытеснение на пределе), и агенты с
//! их правками: «Отменить всё агента».

use std::time::{Duration, SystemTime};

use egui::{RichText, Ui};
use vect_mcp::journal::CallRecord;
use vect_mcp::sessions::{SessionRow, SessionsSnapshot};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};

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

/// «12 s», «4 min», «2 h».
pub(crate) fn ago(t: SystemTime) -> String {
    let d = SystemTime::now().duration_since(t).unwrap_or(Duration::ZERO).as_secs();
    match d {
        0..60 => format!("{d} s"),
        60..3600 => format!("{} min", d / 60),
        _ => format!("{} h", d / 3600),
    }
}

fn session_line(s: &SessionRow) -> String {
    let mut line = format!("{}  {}", s.id, s.who());
    if let Some(c) = &s.client
        && Some(c) != s.claimed.as_ref()
    {
        line.push_str(&format!(" ({c})"));
    }
    line.push_str(&format!(" · {} calls", s.calls));
    if s.in_flight > 0 {
        line.push_str(&format!(" · {} in flight", s.in_flight));
    }
    match s.closed {
        Some((at, why)) => line.push_str(&format!(" · closed {} ago: {}", ago(at), why.key())),
        None => {
            line.push_str(&format!(" · started {} ago, last {} ago", ago(s.started), ago(s.last)))
        }
    }
    line
}

/// Панель (в свёрнутом заголовке канала). `undo` — нажато «Отменить всё
/// агента» (подпись агента).
pub(crate) fn panel(
    ui: &mut Ui,
    tokens: &Tokens,
    sessions: Option<&SessionsSnapshot>,
    agents: &[AgentSeen],
    undo: &mut Option<String>,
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
                && ui.small_button(locale.t(Key::AgentUndoAll)).clicked()
            {
                *undo = Some(a.label.clone());
            }
        });
    }
    let Some(s) = sessions else { return };
    ui.add_space(4.0);
    ui.label(
        RichText::new(format!(
            "{}: {} live, {} closed kept, {} refused at the limit",
            locale.t(Key::ConsoleMcpSessions),
            s.live.len(),
            s.closed.len(),
            s.refused
        ))
        .color(dim),
    );
    for row in s.live.iter().chain(s.closed.iter().take(16)) {
        let color = if row.closed.is_some() { dim } else { tokens.ink.to_color32() };
        ui.label(RichText::new(session_line(row)).monospace().size(11.0).color(color));
    }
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
    }
}
