//! Строки таблиц консоли MCP: палитра исходов, форматы времени и размера, ячейки строк вызовов и метрик, колонки.

use std::time::{Duration, UNIX_EPOCH};

use egui::Color32;
use egui_vtable::{Align as ColAlign, CellStyle, ColumnDef, TableRow};
use vect_mcp::journal::{CallKind, CallRecord, Outcome};
use vect_theme::Tokens;

use super::{
    COL_ARGS, COL_IMAGE, COL_MS, COL_OUTCOME, COL_SIZE, COL_TIME, COL_TOOL, COL_WRITE, M_AVG,
    M_CALLS, M_ERRORS, M_MAX, M_MINUTE, M_P50, M_P95, M_TOOL, McpRow, MetricsRow, POLL_TOOL,
};
use crate::console::{format_ts, level_palette};
use crate::i18n::{Key, Locale};
use crate::logs::LogLevel;

/// Цвета строки, снятые с токенов один раз при сборке строк.
#[derive(Clone, Copy)]
pub(super) struct McpPalette {
    muted: Color32,
    ink: Color32,
    ink_dim: Color32,
    accent: Color32,
}

impl McpPalette {
    pub(super) fn of(tokens: &Tokens) -> Self {
        Self {
            muted: tokens.muted.to_color32(),
            ink: tokens.ink.to_color32(),
            ink_dim: tokens.ink_dim.to_color32(),
            accent: tokens.accent.to_color32(),
        }
    }
}

/// Цвет итога — как у уровня журнала (спек §9.4): ok — ink, refused —
/// warn, invalid / internal — error, cancelled — muted. Отказы — плашкой
/// (`CellKind::Badge`, UI-4), как уровень в журнале программы.
fn outcome_style(o: Outcome, pal: McpPalette) -> Option<CellStyle> {
    match o {
        Outcome::Ok => Some(CellStyle { fg: Some(pal.ink), bg: None }),
        Outcome::Cancelled => Some(CellStyle { fg: Some(pal.muted), bg: None }),
        Outcome::Refused | Outcome::Invalid | Outcome::Internal => None,
    }
}

/// Плашка итога-отказа; `None` — итог текстом ([`outcome_style`]).
fn outcome_badge(o: Outcome) -> Option<egui_vtable::CellKind> {
    let level = match o {
        Outcome::Refused => LogLevel::Warn,
        Outcome::Invalid | Outcome::Internal => LogLevel::Error,
        Outcome::Ok | Outcome::Cancelled => return None,
    };
    let (fg, bg) = level_palette(level);
    Some(egui_vtable::CellKind::Badge { fg, bg, corner_radius: None })
}

pub(super) fn unix_ms(r: &CallRecord) -> u64 {
    r.at.duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

/// Миллисекунды: до 10 — с десятой, дальше — целые.
pub(crate) fn fmt_ms(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1e3;
    if ms < 10.0 { format!("{ms:.1}") } else { format!("{ms:.0}") }
}

/// Размер: байты, КБ, МБ (по 1024).
pub(crate) fn fmt_bytes(n: u64) -> String {
    const K: f64 = 1024.0;
    let f = n as f64;
    if f < K {
        format!("{n} B")
    } else if f < K * K {
        format!("{:.1} KB", f / K)
    } else {
        format!("{:.1} MB", f / (K * K))
    }
}

/// Работа вызова — стена без ожидания в очереди.
fn work(r: &CallRecord) -> Duration {
    r.wall.saturating_sub(r.queued)
}

impl TableRow for McpRow {
    fn cell(&self, col: usize, out: &mut String) {
        use std::fmt::Write as _;
        out.clear();
        let r = &self.rec;
        match col {
            COL_TIME => out.push_str(&format_ts(unix_ms(r))),
            COL_TOOL => {
                out.push_str(&r.name);
                if r.kind != CallKind::Tool {
                    let _ = write!(out, " [{}]", r.kind.key());
                }
            }
            COL_ARGS => out.push_str(&r.args),
            COL_IMAGE => out.push_str(r.image.as_deref().unwrap_or("—")),
            COL_MS => out.push_str(&fmt_ms(r.wall)),
            COL_OUTCOME => out.push_str(r.outcome.key()),
            COL_SIZE if r.result_bytes > 0 => out.push_str(&fmt_bytes(r.result_bytes as u64)),
            COL_WRITE if r.write => out.push('✎'),
            _ => {}
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        let fg = |c| Some(CellStyle { fg: Some(c), bg: None });
        match col {
            COL_TIME | COL_SIZE => fg(self.pal.muted),
            COL_TOOL => fg(self.pal.ink),
            COL_ARGS | COL_IMAGE | COL_MS => fg(self.pal.ink_dim),
            COL_OUTCOME => outcome_style(self.rec.outcome, self.pal),
            COL_WRITE => fg(self.pal.accent),
            _ => None,
        }
    }

    fn cell_kind(&self, col: usize) -> egui_vtable::CellKind {
        match col {
            COL_OUTCOME => outcome_badge(self.rec.outcome).unwrap_or_default(),
            _ => egui_vtable::CellKind::Text,
        }
    }

    fn compare(&self, other: &Self, col: usize) -> std::cmp::Ordering {
        let (a, b) = (&self.rec, &other.rec);
        match col {
            COL_TOOL => a.name.cmp(&b.name).then(self.ordinal.cmp(&other.ordinal)),
            COL_ARGS => a.args.cmp(&b.args).then(self.ordinal.cmp(&other.ordinal)),
            COL_IMAGE => a.image.cmp(&b.image).then(self.ordinal.cmp(&other.ordinal)),
            COL_MS => a.wall.cmp(&b.wall).then(self.ordinal.cmp(&other.ordinal)),
            COL_OUTCOME => {
                a.outcome.key().cmp(b.outcome.key()).then(self.ordinal.cmp(&other.ordinal))
            }
            COL_SIZE => a.result_bytes.cmp(&b.result_bytes).then(self.ordinal.cmp(&other.ordinal)),
            COL_WRITE => a.write.cmp(&b.write).then(self.ordinal.cmp(&other.ordinal)),
            _ => self.ordinal.cmp(&other.ordinal),
        }
    }

    fn matches(&self, _needle: &str) -> bool {
        // Фильтр — внешний (инструмент / итог / записи), до таблицы.
        true
    }

    fn key(&self) -> Option<u64> {
        Some(self.ordinal)
    }

    fn hover_text(&self, col: usize) -> Option<String> {
        let r = &self.rec;
        match col {
            COL_MS => Some(
                self.locale
                    .t(Key::McpMsHint)
                    .replace("{q}", &fmt_ms(r.queued))
                    .replace("{w}", &fmt_ms(work(r))),
            ),
            COL_OUTCOME if !r.error.is_empty() => Some(r.error.clone()),
            // У обрезанных аргументов подсказку даёт сам виджет.
            COL_ARGS => None,
            _ => {
                let mut s = r.args.clone();
                for line in &r.perf {
                    s.push('\n');
                    s.push_str(line);
                }
                (!s.is_empty()).then_some(s)
            }
        }
    }
}

impl TableRow for MetricsRow {
    fn cell(&self, col: usize, out: &mut String) {
        use std::fmt::Write as _;
        out.clear();
        let m = &self.m;
        let _ = match col {
            M_TOOL => {
                out.push_str(&m.name);
                if m.name == POLL_TOOL {
                    out.push_str(self.locale.t(Key::McpPollNote));
                }
                Ok(())
            }
            M_CALLS => write!(out, "{}", m.calls),
            M_ERRORS => write!(out, "{}", m.errors()),
            M_P50 => write!(out, "{}", fmt_ms(m.p50)),
            M_P95 => write!(out, "{}", fmt_ms(m.p95)),
            M_MAX => write!(out, "{}", fmt_ms(m.max)),
            M_MINUTE => write!(out, "{}", m.last_minute),
            M_AVG => write!(out, "{}", fmt_bytes(m.avg_bytes())),
            _ => Ok(()),
        };
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        let fg = match col {
            M_TOOL => self.pal.ink,
            M_ERRORS if self.m.internal + self.m.invalid > 0 => level_palette(LogLevel::Error).0,
            M_ERRORS if self.m.errors() > 0 => level_palette(LogLevel::Warn).0,
            _ => self.pal.ink_dim,
        };
        Some(CellStyle { fg: Some(fg), bg: None })
    }

    fn compare(&self, other: &Self, col: usize) -> std::cmp::Ordering {
        let (a, b) = (&self.m, &other.m);
        let by = match col {
            M_CALLS => a.calls.cmp(&b.calls),
            M_ERRORS => a.errors().cmp(&b.errors()),
            M_P50 => a.p50.cmp(&b.p50),
            M_P95 => a.p95.cmp(&b.p95),
            M_MAX => a.max.cmp(&b.max),
            M_MINUTE => a.last_minute.cmp(&b.last_minute),
            M_AVG => a.avg_bytes().cmp(&b.avg_bytes()),
            _ => std::cmp::Ordering::Equal,
        };
        by.then_with(|| a.name.cmp(&b.name))
    }

    fn matches(&self, _needle: &str) -> bool {
        true
    }

    fn hover_text(&self, col: usize) -> Option<String> {
        let m = &self.m;
        match col {
            M_TOOL if m.name == POLL_TOOL => Some(self.locale.t(Key::McpPollHint).to_owned()),
            M_ERRORS => Some(format!(
                "refused {} · invalid {} · internal {} · cancelled {}",
                m.refused, m.invalid, m.internal, m.cancelled
            )),
            M_CALLS if m.writes > 0 => Some(format!("✎ {}", m.writes)),
            _ => None,
        }
    }
}

pub(super) fn mcp_columns(locale: Locale) -> [ColumnDef; 8] {
    [
        ColumnDef::new(locale.t(Key::ColTime)).min(96.0).hideable(true),
        ColumnDef::new(locale.t(Key::McpColTool)).min(110.0).hideable(false),
        ColumnDef::new(locale.t(Key::McpColArgs)).stretch(1.0).min(140.0).hideable(false),
        ColumnDef::new(locale.t(Key::McpColImage)).min(52.0).hideable(true),
        ColumnDef::new(locale.t(Key::McpColMs)).min(56.0).align(ColAlign::Right).hideable(true),
        ColumnDef::new(locale.t(Key::McpColOutcome)).min(72.0).hideable(false),
        ColumnDef::new(locale.t(Key::ColSize)).min(64.0).align(ColAlign::Right).hideable(true),
        ColumnDef::new(locale.t(Key::McpColWrite)).min(36.0).hideable(true),
    ]
}

pub(super) fn metrics_columns(locale: Locale) -> [ColumnDef; 8] {
    let num = |k| ColumnDef::new(locale.t(k)).min(64.0).align(ColAlign::Right).hideable(true);
    [
        ColumnDef::new(locale.t(Key::McpColTool)).stretch(1.0).min(130.0).hideable(false),
        num(Key::McpColCalls),
        num(Key::McpColErrors),
        num(Key::McpColP50),
        num(Key::McpColP95),
        num(Key::McpColMax),
        num(Key::McpColLastMinute),
        num(Key::McpColAvgSize),
    ]
}
