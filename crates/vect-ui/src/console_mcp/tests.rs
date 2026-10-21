use vect_mcp::journal::{CallSink as _, WriteChange};

use super::rows::{fmt_bytes, fmt_ms};
use super::*;
use crate::console::{ConsoleState, MIN_SIZE};
use crate::mcp_host::journal::JournalSink;
use crate::mcp_host::journal::tests::record;

fn journal_with_calls() -> Arc<McpJournal> {
    let sink = JournalSink(Arc::new(McpJournal::new()));
    sink.record(record("images", Outcome::Ok, 1));
    sink.record(CallRecord {
        args: "image=\"img1\" addr=0x10".into(),
        error: "0x10 is not code\tin a.exe".into(),
        ..record("cfg", Outcome::Refused, 12)
    });
    sink.record(CallRecord {
        write: true,
        change: Some(WriteChange::new("sub_401000", "parse_header")),
        queued: Duration::from_millis(2),
        perf: vec!["perf v=4 rename".into()],
        ..record("rename", Outcome::Ok, 5)
    });
    sink.record(CallRecord {
        error: "no such image: img9".into(),
        ..record("entry", Outcome::Invalid, 0)
    });
    sink.0
}

fn rows(state: &mut McpConsoleState, journal: &McpJournal) -> Vec<String> {
    let changed = state.refresh_snapshot(journal);
    state.refresh_rows(changed, &vect_theme::NXT_DARK, Locale::En);
    state.rows.iter().map(|r| r.rec.name.clone()).collect()
}

#[test]
fn filters_by_tool_outcome_and_writes() {
    let j = journal_with_calls();
    let mut s = McpConsoleState::default();
    assert_eq!(rows(&mut s, &j), ["images", "cfg", "rename", "entry"]);
    assert_eq!(s.tools, ["cfg", "entry", "images", "rename"]);
    s.filter.outcome = OutcomeFilter::NotOk;
    assert_eq!(rows(&mut s, &j), ["cfg", "entry"]);
    s.filter.outcome = OutcomeFilter::Invalid;
    assert_eq!(rows(&mut s, &j), ["entry"]);
    s.filter = McpFilter { writes_only: true, ..McpFilter::default() };
    assert_eq!(rows(&mut s, &j), ["rename"]);
    s.filter = McpFilter { tool: Some("cfg".into()), ..McpFilter::default() };
    assert_eq!(rows(&mut s, &j), ["cfg"]);
    // Ключ строки — номер записи в журнале, не номер в фильтре.
    assert_eq!(s.rows[0].ordinal, 2);
    let v = s.rows_version;
    assert!(!s.refresh_rows(false, &vect_theme::NXT_DARK, Locale::En), "nothing changed");
    assert_eq!(s.rows_version, v);
}

#[test]
fn exports_the_shown_rows_as_tsv() {
    let j = journal_with_calls();
    let mut s = McpConsoleState::default();
    s.filter.outcome = OutcomeFilter::All;
    rows(&mut s, &j);
    let tsv = s.export_tsv();
    let lines: Vec<&str> = tsv.lines().collect();
    assert_eq!(lines.len(), 5, "{tsv}");
    let header: Vec<&str> = lines[0].split('\t').collect();
    assert_eq!(header.len(), 17, "MCP-1: the agent column");
    for line in &lines[1..] {
        assert_eq!(line.split('\t').count(), 17, "{line}");
    }
    // Таб внутри поля — `\t` текстом, иначе он сдвинул бы колонки.
    assert!(lines[2].contains("0x10 is not code\\tin a.exe"), "tabs escaped: {}", lines[2]);
    assert!(lines[3].contains("\tsub_401000\tparse_header\t"), "{}", lines[3]);
    assert!(lines[3].contains("\t5.000\t2.000\t"), "wall and queue: {}", lines[3]);
}

#[test]
fn details_and_autosave_lines_carry_the_error_and_the_change() {
    let j = journal_with_calls();
    let mut s = McpConsoleState::default();
    rows(&mut s, &j);
    let rename = &s.rows[2];
    let d = details_text(rename, Locale::En);
    assert!(d.contains("before → after: \"sub_401000\" → \"parse_header\""), "{d}");
    assert!(d.contains("wall 5.0 ms (queue 2.0 ms)"), "{d}");
    assert!(d.contains("perf v=4 rename"), "{d}");
    let d = details_text(&s.rows[1], Locale::Ru);
    assert!(d.contains("ошибка: 0x10 is not code\tin a.exe"), "{d}");
    let line = autosave_line(&s.rows[2].rec);
    assert!(line.contains("mcp tool rename ok 5.0ms queued=2.0ms"), "{line}");
    assert!(line.contains("write") && line.contains("change=\"sub_401000\" -> \"parse_header\""));
    assert!(!autosave_line(&s.rows[1].rec).contains('\t'), "one line, no raw tabs");
    assert_eq!(
        (fmt_ms(Duration::from_micros(2_500)), fmt_ms(Duration::from_millis(250))),
        ("2.5".into(), "250".into())
    );
    assert_eq!(
        (fmt_bytes(512), fmt_bytes(2048), fmt_bytes(3 << 20)),
        ("512 B".into(), "2.0 KB".into(), "3.0 MB".into())
    );
}

/// Канал рисуется без окна на минимальном и широком размере: строки,
/// метрики, подробности выбранной строки; выключатели меняют настройки.
#[test]
fn paints_at_min_and_wide_sizes_without_a_window() {
    let j = journal_with_calls();
    let mut settings = crate::settings::model::McpSettings::default();
    let mut state = ConsoleState::default();
    state.mcp_channel = true;
    state.mcp.metrics_open = true;
    let ctx = egui::Context::default();
    for size in [egui::vec2(MIN_SIZE[0], MIN_SIZE[1]), egui::vec2(1100.0, 560.0)] {
        for _ in 0..2 {
            ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.set_min_size(size);
                ui.set_max_size(size);
                let mut ch = McpChannel {
                    journal: &j,
                    host: Some(([127, 0, 0, 1], 7392).into()),
                    settings: &mut settings,
                    sessions: None,
                    undo_agent: None,
                    projects: Vec::new(),
                };
                crate::console::show(
                    ui,
                    &vect_theme::NXT_DARK,
                    &mut state,
                    Locale::Ru,
                    Some(&mut ch),
                );
            })
            .drop_without_applying_deltas();
            state.mcp.table.select(2);
        }
    }
    assert!(state.mcp_channel);
    assert_eq!(state.mcp.rows.len(), 4);
    assert_eq!(state.mcp.metrics.len(), 4, "a metrics row per tool");
    assert_eq!(state.mcp.selected().map(|r| r.rec.name.as_str()), Some("rename"));
}

/// Хост выключен и журнал пуст — канала нет, консоль на «Журнале».
#[test]
fn the_channel_hides_without_a_host_and_records() {
    let j = McpJournal::new();
    let mut settings = crate::settings::model::McpSettings::default();
    let mut state = ConsoleState::default();
    state.mcp_channel = true;
    let ctx = egui::Context::default();
    ctx.run_ui(egui::RawInput::default(), |ui| {
        let mut ch = McpChannel {
            journal: &j,
            host: None,
            settings: &mut settings,
            sessions: None,
            undo_agent: None,
            projects: Vec::new(),
        };
        assert!(!ch.visible());
        crate::console::show(ui, &vect_theme::NXT_DARK, &mut state, Locale::En, Some(&mut ch));
    })
    .drop_without_applying_deltas();
    assert!(!state.mcp_channel);
    let sink = JournalSink(Arc::new(McpJournal::new()));
    sink.record(record("images", Outcome::Ok, 1));
    let ch = McpChannel {
        journal: &sink.0,
        host: None,
        settings: &mut settings,
        sessions: None,
        undo_agent: None,
        projects: Vec::new(),
    };
    assert!(ch.visible(), "records keep the channel after the host stops");
}
