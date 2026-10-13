use super::*;

#[test]
fn console_window_sizes() {
    assert_eq!(DEFAULT_POS, [80.0, 60.0]);
    assert_eq!(DEFAULT_SIZE, [760.0, 420.0]);
    assert_eq!(MIN_SIZE, [700.0, 300.0]);
    assert_eq!(MAX_SIZE, [1200.0, 600.0]);
    assert_eq!(ROW_H, 20.0);
    assert_eq!(Locale::En.t(Key::ConsoleEmpty), "No log entries yet");
    assert_eq!(Locale::Ru.t(Key::ConsoleEmpty), "Пока нет записей");
    const { assert!(MIN_SIZE[0] <= DEFAULT_SIZE[0] && DEFAULT_SIZE[0] <= MAX_SIZE[0]) };
    const { assert!(MIN_SIZE[1] <= DEFAULT_SIZE[1] && DEFAULT_SIZE[1] <= MAX_SIZE[1]) };
}

#[test]
fn level_filter_default_matches_every_level() {
    let f = LevelFilter::default();
    for lvl in [LogLevel::Trace, LogLevel::Debug, LogLevel::Info, LogLevel::Warn, LogLevel::Error] {
        assert!(f.matches(lvl));
    }
}

#[test]
fn level_filter_each_flag_gates_only_its_own_level() {
    let mut f = LevelFilter { trace: false, debug: false, info: false, warn: false, error: false };
    assert!(!f.matches(LogLevel::Warn));
    f.warn = true;
    assert!(f.matches(LogLevel::Warn));
    assert!(!f.matches(LogLevel::Error));
    assert!(!f.matches(LogLevel::Trace));
}

#[test]
fn level_filter_combines_independently_selected_levels() {
    let f = LevelFilter { trace: false, debug: false, info: false, warn: true, error: true };
    assert!(f.matches(LogLevel::Warn));
    assert!(f.matches(LogLevel::Error));
    assert!(!f.matches(LogLevel::Info));
    assert!(!f.matches(LogLevel::Debug));
    assert!(!f.matches(LogLevel::Trace));
}

/// Автосохранение пишет журнал, хотя консоль ни разу не открывали:
/// тик не зависит от окна, каждая запись — в файле один раз.
#[test]
fn autosave_writes_without_the_console_window_and_each_entry_once() {
    let dir = std::env::temp_dir().join(format!("vect-ui-autosave-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ring = logs::LogRing::new(100);
    let line = |i: u64| LogEntry {
        timestamp_unix_ms: i,
        level: LogLevel::Info,
        target: "t".into(),
        message: format!("entry {i}"),
    };
    ring.push_entry(line(1));
    let mut state = ConsoleState::default();
    state.tick_autosave(&ring, None, &dir);
    ring.push_entry(line(2));
    ring.push_entry(line(3));
    state.tick_autosave(&ring, None, &dir);
    state.tick_autosave(&ring, None, &dir);
    let path = state.autosave_path.clone().expect("autosave file");
    drop(state); // писатель дописывает и закрывает файл
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let text = loop {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.lines().count() >= 3 || std::time::Instant::now() > deadline {
            break text;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let got: Vec<&str> = text.lines().collect();
    assert_eq!(got.len(), 3, "{text}");
    for (l, want) in got.iter().zip(["entry 1", "entry 2", "entry 3"]) {
        assert!(l.ends_with(want), "{l}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// MG-6: записи журнала MCP — в том же файле строками `mcp …`, каждая
/// один раз, и при закрытой консоли.
#[test]
fn autosave_writes_mcp_records_once() {
    use vect_mcp::journal::Outcome;
    let dir = std::env::temp_dir().join(format!("vect-ui-autosave-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ring = logs::LogRing::new(100);
    let journal = crate::mcp_host::McpJournal::new();
    let rec = crate::mcp_host::journal::tests::record;
    ring.push_entry(LogEntry {
        timestamp_unix_ms: 1,
        level: LogLevel::Info,
        target: "t".into(),
        message: "entry 1".into(),
    });
    let sink = crate::mcp_host::journal::JournalSink(Arc::new(journal));
    use vect_mcp::journal::CallSink as _;
    sink.record(rec("entry", Outcome::Ok, 3));
    let mut state = ConsoleState::default();
    state.tick_autosave(&ring, Some(&sink.0), &dir);
    sink.record(vect_mcp::journal::CallRecord {
        error: "no such image: img9".into(),
        ..rec("cfg", Outcome::Invalid, 1)
    });
    state.tick_autosave(&ring, Some(&sink.0), &dir);
    state.tick_autosave(&ring, Some(&sink.0), &dir);
    sink.0.reset_metrics();
    state.tick_autosave(&ring, Some(&sink.0), &dir);
    let path = state.autosave_path.clone().expect("autosave file");
    drop(state);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let text = loop {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.lines().count() >= 3 || std::time::Instant::now() > deadline {
            break text;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let mcp: Vec<&str> = text.lines().filter(|l| l.contains(" mcp ")).collect();
    assert_eq!(text.lines().count(), 3, "{text}");
    assert_eq!(mcp.len(), 2, "{text}");
    assert!(mcp[0].contains("mcp tool entry ok"), "{}", mcp[0]);
    assert!(
        mcp[1].contains("mcp tool cfg invalid") && mcp[1].contains("error=no such image: img9"),
        "{}",
        mcp[1]
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn format_ts_zero_is_midnight() {
    assert_eq!(format_ts(0), "00:00:00.000");
}

#[test]
fn format_ts_one_hour() {
    assert_eq!(format_ts(3_600_000), "01:00:00.000");
}

#[test]
fn format_ts_wraps_at_day() {
    let one_day_plus_1ms = 24 * 60 * 60 * 1000 + 1;
    assert_eq!(format_ts(one_day_plus_1ms), "00:00:00.001");
}

#[test]
fn refresh_snapshot_is_noop_when_revision_unchanged() {
    let ring = crate::logs::LogRing::new(4);
    ring.clear();
    let mut state = ConsoleState::default();
    assert!(state.refresh_snapshot_if_needed(&ring));
    assert_eq!(state.cached_revision, ring.revision());
    assert!(!state.refresh_snapshot_if_needed(&ring));
}

#[test]
fn refresh_filter_reruns_on_filter_change_and_bumps_version() {
    let mut state = ConsoleState {
        cached: vec![
            Arc::new(crate::logs::LogEntry {
                timestamp_unix_ms: 1,
                level: LogLevel::Info,
                target: "t".into(),
                message: "info-msg".into(),
            }),
            Arc::new(crate::logs::LogEntry {
                timestamp_unix_ms: 2,
                level: LogLevel::Warn,
                target: "t".into(),
                message: "warn-msg".into(),
            }),
        ],
        cached_revision: 0,
        filter: LevelFilter::default(),
        ..Default::default()
    };
    let v0 = state.filtered_version;
    assert!(state.refresh_filter_if_needed(true));
    assert_eq!(state.filtered, vec![0, 1]);
    assert_ne!(state.filtered_version, v0, "версия таблицы бампнута");

    let v1 = state.filtered_version;
    state.filter =
        LevelFilter { trace: false, debug: false, info: false, warn: true, error: false };
    assert!(state.refresh_filter_if_needed(false));
    assert_eq!(state.filtered, vec![1]);
    assert_ne!(state.filtered_version, v1);

    let v2 = state.filtered_version;
    assert!(!state.refresh_filter_if_needed(false));
    assert_eq!(state.filtered_version, v2, "версия без изменений — тот же ключ");
}

#[test]
fn selected_snapshot_indices_maps_through_filtered() {
    let mut state = ConsoleState {
        cached: vec![
            Arc::new(entry(LogLevel::Info, "i")),
            Arc::new(entry(LogLevel::Warn, "w")),
            Arc::new(entry(LogLevel::Error, "e")),
        ],
        cached_revision: 0,
        filter: LevelFilter { trace: false, debug: false, info: false, warn: true, error: true },
        ..Default::default()
    };
    state.refresh_filter_if_needed(true);
    assert_eq!(state.filtered, vec![1, 2]);
    // Widget selection speaks в терминах фильтрованных индексов; наш helper
    // переводит в snapshot-индексы.
    state.table.select(0);
    assert!(state.table.toggle_selection(1), "the second row joins the selection");
    let mut got = state.selected_snapshot_indices();
    got.sort();
    assert_eq!(got, vec![1, 2]);
}

#[test]
fn write_short_target_trims_deep_paths_and_leaves_shallow_ones() {
    let mut out = String::new();
    write_short_target("vect_ui::app", &mut out);
    assert_eq!(out, "vect_ui::app");
    out.clear();
    write_short_target("wgpu_core::device::global::something", &mut out);
    assert_eq!(out, "…::global::something");
}

#[test]
fn paints_empty_without_a_window() {
    let ctx = egui::Context::default();
    let mut state = ConsoleState::default();
    ctx.run_ui(egui::RawInput::default(), |ui| {
        show(ui, &vect_theme::NXT_DARK, &mut state, Locale::En, None);
    })
    .drop_without_applying_deltas();
    assert!(state.filtered.is_empty());
}

#[test]
fn empty_placeholder_fills_available_rect() {
    let ctx = egui::Context::default();
    let mut allocated = None;
    ctx.run_ui(egui::RawInput::default(), |ui| {
        let size = egui::vec2(640.0, 280.0);
        ui.set_min_size(size);
        ui.set_max_size(size);
        let available = ui.available_size();
        empty_placeholder(ui, &vect_theme::NXT_DARK, Locale::En);
        allocated = Some((available, ui.min_size()));
    })
    .drop_without_applying_deltas();
    let (available, used) = allocated.expect("placeholder ran");
    assert!(used.x >= available.x - 1.0, "width {used:?} vs {available:?}");
    assert!(used.y >= available.y - 1.0, "height {used:?} vs {available:?}");
}

#[test]
fn paints_at_min_and_wide_sizes_without_a_window() {
    let ctx = egui::Context::default();
    let mut state = ConsoleState::default();
    for size in [egui::vec2(MIN_SIZE[0], MIN_SIZE[1]), egui::vec2(960.0, MIN_SIZE[1])] {
        ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_min_size(size);
            ui.set_max_size(size);
            show(ui, &vect_theme::NXT_DARK, &mut state, Locale::Ru, None);
        })
        .drop_without_applying_deltas();
    }
    assert!(state.filtered.is_empty());
}

/// UI-4: уровень — плашка `CellKind::Badge` с цветами уровня для всех
/// уровней (A14 эмулировал её `CellStyle { fg, bg }`); остальные — `fg`.
#[test]
fn level_cell_is_a_badge_in_the_level_colours_for_every_level() {
    let tokens = vect_theme::NXT_DARK;
    for lvl in [LogLevel::Trace, LogLevel::Debug, LogLevel::Info, LogLevel::Warn, LogLevel::Error] {
        let e = entry(lvl, "vect_ui::x");
        let row = LogTableRow { entry: Arc::new(e), pal: test_palette(&tokens) };
        let (fg, bg) = level_palette(lvl);
        assert_eq!(
            row.cell_kind(COL_LEVEL),
            egui_vtable::CellKind::Badge { fg, bg, corner_radius: None },
            "{lvl:?}"
        );
        assert!(row.cell_style(COL_LEVEL).is_none(), "the badge carries the colours");
        // time — только fg, без фона.
        let ts = row.cell_style(COL_TIME).expect("time style");
        assert!(ts.fg.is_some() && ts.bg.is_none());
    }
}

/// A14: колонка сортировки TIME эквивалентна `timestamp_unix_ms.cmp(...)`
/// — то есть строгий хронологический порядок.
#[test]
fn compare_time_is_chronological() {
    let tokens = vect_theme::NXT_DARK;
    let a = LogEntry { timestamp_unix_ms: 1_000, ..entry(LogLevel::Info, "a") };
    let b = LogEntry { timestamp_unix_ms: 2_000, ..entry(LogLevel::Info, "b") };
    let ra = LogTableRow { entry: Arc::new(a), pal: test_palette(&tokens) };
    let rb = LogTableRow { entry: Arc::new(b), pal: test_palette(&tokens) };
    assert_eq!(ra.compare(&rb, COL_TIME), std::cmp::Ordering::Less);
    assert_eq!(rb.compare(&ra, COL_TIME), std::cmp::Ordering::Greater);
    assert_eq!(ra.compare(&ra, COL_TIME), std::cmp::Ordering::Equal);
}

fn test_palette(tokens: &Tokens) -> RowPalette {
    RowPalette {
        muted: tokens.muted.to_color32(),
        ours: tokens.accent.to_color32(),
        ink_dim: tokens.ink_dim.to_color32(),
        message: tokens.ink.to_color32(),
    }
}

fn entry(level: LogLevel, target: &str) -> LogEntry {
    LogEntry { timestamp_unix_ms: 0, level, target: target.into(), message: "msg".into() }
}
