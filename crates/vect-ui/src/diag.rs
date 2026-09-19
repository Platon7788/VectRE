//! In-app diagnostics HUD — a toggleable overlay (F12) that surfaces the
//! things worth watching while tuning the shell:
//!
//! 1. **Frame health** — live FPS, rolling frame time (avg / max), a
//!    per-phase split (ui build / tessellate / gpu+present), and a
//!    rolling frame-time graph annotated with the 60 fps budget line.
//! 2. **System load** — this process's CPU % (machine-relative) and RSS.
//! 3. **Env** — pixels-per-point, focus flag, session uptime, and the
//!    log-event throughput read from the global `LogRing` revision
//!    counter (integer counter delta divided by wall time = safe rate
//!    estimate even under wildly changing frame budgets).
//!
//! ## Threshold-driven colouring
//!
//! Every numeric metric is coloured through
//! [`level_of`]-style thresholds: green under budget, amber over budget,
//! red past a hard limit. RAM warn/bad are 500 / 1500 MB (RE, lower
//! than a typical bot-shell HUD).
//!
//! ## No `puffin_egui` here
//!
//! `puffin_egui` binds an older egui (0.33) and would pull a second
//! copy in next to our 0.36. F11 starts `puffin` + `puffin_http` and
//! the operator views the flamegraph in external `puffin_viewer`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use egui::{Align2, CornerRadius, FontId, Pos2, RichText, Sense, Shape, Stroke, Ui, pos2, vec2};
use egui_material_icons::icons::ICON_BUG_REPORT;
use sysinfo::{Pid, ProcessesToUpdate, System, get_current_pid};
use vect_theme::{Rgba8, Tokens};

use crate::windows::{WindowSpec, fill_body, tool_window};

/// How many frame samples the graph keeps (~4 s at 60 fps).
const FRAME_HISTORY: usize = 240;
/// How many CPU % samples the sparkline keeps (~2 min at the
/// `SYS_REFRESH` cadence below).
const SPARK_HISTORY: usize = 240;
/// System stats (CPU / RSS) are polled at most this often — CPU % needs a
/// diff over time, and refreshing every frame would be noise plus cost.
const SYS_REFRESH: Duration = Duration::from_millis(500);
/// 60 fps budget in ms — drawn as a reference line on the graph.
const BUDGET_MS: f32 = 1000.0 / 60.0;
/// Hard frame-time ceiling; anything above trips the "red" tint.
const FRAME_BAD_MS: f32 = 33.4;
/// CPU % thresholds for amber / red.
const CPU_WARN_PCT: f32 = 15.0;
const CPU_BAD_PCT: f32 = 40.0;
/// RSS thresholds in MB. RE process, not a bot shell — warn earlier.
const RAM_WARN_MB: f32 = 500.0;
const RAM_BAD_MB: f32 = 1500.0;
/// Log throughput thresholds (events/sec) into the Console ring buffer.
/// The ring is filtered to this workspace's own crates only (see
/// `event_loop::init_tracing`'s `ring_filter`), so normal operation sits
/// in the low single digits; anything sustained past a few dozen/sec
/// usually means something is logging in a hot loop.
const LOGS_WARN_PER_SEC: f32 = 50.0;
const LOGS_BAD_PER_SEC: f32 = 500.0;
/// Overlay layout.
const OVERLAY_W: f32 = 210.0;
/// Высота окна HUD по умолчанию: `egui-window` не подгоняет окно под
/// содержимое, поэтому берём высоту всех трёх секций с графиками; тянется
/// только по вертикали (ширина зажата `OVERLAY_W`).
const OVERLAY_H: f32 = 470.0;
const OVERLAY_MIN_H: f32 = 120.0;
const OVERLAY_MAX_H: f32 = 800.0;
/// Frame-graph dimensions.
const GRAPH_W: f32 = OVERLAY_W - 20.0;
const GRAPH_H: f32 = 46.0;
/// Height of the compact frame-time-distribution histogram that sits
/// directly under the line-graph.
const HIST_H: f32 = 22.0;
/// Bucket edges in ms (inclusive-lower, exclusive-upper) for the
/// frame-time distribution histogram. Chosen around the two obvious
/// psychophysical breakpoints — 60 fps budget (16.7 ms) and the
/// "user-visible hitch" threshold (33.4 ms).
const HIST_EDGES: &[f32] = &[8.0, 16.7, 22.0, 33.4];
/// Sparkline dimensions (a small trend indicator next to a metric).
const SPARK_W: f32 = 48.0;
const SPARK_H: f32 = 12.0;

/// Threshold category — drives the tint of every metric row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    Warn,
    Bad,
}

impl Level {
    #[inline]
    fn colour(self, tokens: &Tokens) -> Rgba8 {
        match self {
            Level::Ok => tokens.ok,
            Level::Warn => tokens.warn,
            Level::Bad => tokens.danger,
        }
    }
}

/// Classify a metric on a `<= warn <= bad` scale.
fn level_of(value: f32, warn: f32, bad: f32) -> Level {
    if value >= bad {
        Level::Bad
    } else if value >= warn {
        Level::Warn
    } else {
        Level::Ok
    }
}

/// Classify FPS on the reverse scale (LOWER is worse).
fn level_of_fps(fps: f32) -> Level {
    if fps < 24.0 {
        Level::Bad
    } else if fps < 45.0 {
        Level::Warn
    } else {
        Level::Ok
    }
}

pub struct Diagnostics {
    visible: bool,
    /// Whether F11 has armed the puffin_http stream. The event loop
    /// reads this to start the server and to gate `puffin::set_scopes_on`.
    profiler_open: bool,
    /// Frame durations in ms, newest at the back.
    frames: VecDeque<f32>,
    last_frame: Instant,
    focused: bool,
    ppp: f32,

    // Per-phase wall time (ms) from the previous painted frame.
    ui_ms: f32,
    tess_ms: f32,
    gpu_ms: f32,

    // System sampling.
    sys: System,
    pid: Pid,
    ncpu: f32,
    last_sys: Instant,
    cpu_pct: f32,
    rss_bytes: u64,
    /// Rolling CPU % samples for the mini sparkline — appended once per
    /// `maybe_refresh_system` tick (i.e. once every `SYS_REFRESH`).
    cpu_history: VecDeque<f32>,

    /// Short wgpu backend label — "vk" / "dx12" / "mtl" / "gl" /
    /// "webgpu" / "?". Populated once at startup via [`set_backend`].
    backend: String,
    /// Short GPU adapter name — truncated to the HUD's column width so
    /// even a verbose "NVIDIA GeForce RTX 4070 Laptop GPU" stays on
    /// one row.
    gpu_name: String,

    // Session uptime + log throughput anchors.
    session_started: Instant,
    /// LogRing revision from the previous "logs/sec" sample.
    last_log_rev: u64,
    /// Wall-clock reading when we captured `last_log_rev`.
    last_log_check: Instant,
    /// Cached logs-per-second — recomputed on `maybe_refresh_system`.
    logs_per_sec: f32,
}

impl Diagnostics {
    #[must_use]
    pub fn new() -> Self {
        let pid = get_current_pid().unwrap_or_else(|_| Pid::from(0));
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
        let ncpu = std::thread::available_parallelism().map(|n| n.get() as f32).unwrap_or(1.0);
        let now = Instant::now();
        Self {
            visible: false,
            profiler_open: false,
            frames: VecDeque::with_capacity(FRAME_HISTORY + 1),
            last_frame: now,
            focused: true,
            ppp: 1.0,
            ui_ms: 0.0,
            tess_ms: 0.0,
            gpu_ms: 0.0,
            sys,
            pid,
            ncpu,
            last_sys: now,
            cpu_pct: 0.0,
            rss_bytes: 0,
            cpu_history: VecDeque::with_capacity(SPARK_HISTORY + 1),
            backend: "?".to_string(),
            gpu_name: "?".to_string(),
            session_started: now,
            last_log_rev: 0,
            last_log_check: now,
            logs_per_sec: 0.0,
        }
    }

    pub fn toggle(&mut self) {
        self.visible = !self.visible;
    }

    pub fn toggle_profiler(&mut self) {
        self.profiler_open = !self.profiler_open;
    }

    #[must_use]
    pub fn is_profiler_open(&self) -> bool {
        self.profiler_open
    }

    /// True when the loop must keep painting continuously (either overlay
    /// needs live frames to update).
    #[must_use]
    pub fn wants_continuous(&self) -> bool {
        self.visible || self.profiler_open
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    pub fn set_ppp(&mut self, ppp: f32) {
        self.ppp = ppp;
    }

    /// Record the wgpu backend + adapter name so the HUD can display
    /// which graphics API + device is driving the shell. Called once
    /// from the event loop after `GpuState::new`.
    ///
    /// `backend` should be a short slug like `"dx12"`/`"vk"`; the caller
    /// maps `wgpu::Backend` → these slugs so this module doesn't need a
    /// wgpu dependency of its own.
    pub fn set_backend(&mut self, backend: &str, gpu_name: &str) {
        self.backend = backend.to_string();
        // Truncate the GPU name so a very long device (e.g. "NVIDIA
        // GeForce RTX 4070 Laptop GPU") still fits inside the HUD
        // column. 24 chars keeps enough for "RTX 4070 Laptop GPU"
        // without spilling to a second row.
        const MAX_GPU_NAME: usize = 24;
        self.gpu_name = if gpu_name.chars().count() > MAX_GPU_NAME {
            let mut short: String = gpu_name.chars().take(MAX_GPU_NAME - 1).collect();
            short.push('…');
            short
        } else {
            gpu_name.to_string()
        };
    }

    pub fn set_phases(&mut self, ui_ms: f32, tess_ms: f32, gpu_ms: f32) {
        self.ui_ms = ui_ms;
        self.tess_ms = tess_ms;
        self.gpu_ms = gpu_ms;
    }

    /// Record one frame's wall time. Call once per painted frame.
    pub fn tick(&mut self) {
        let now = Instant::now();
        let dt = (now - self.last_frame).as_secs_f32() * 1000.0;
        self.last_frame = now;
        // Ignore the long gap after an idle park — it is not a slow frame and
        // would otherwise show as a false spike in the graph.
        if dt > 100.0 {
            return;
        }
        self.frames.push_back(dt);
        while self.frames.len() > FRAME_HISTORY {
            self.frames.pop_front();
        }
    }

    /// Refresh CPU / RSS + log throughput, but only every
    /// [`SYS_REFRESH`]. Cheap to call each frame; only does work when
    /// the interval has elapsed and the HUD is up.
    pub fn maybe_refresh_system(&mut self) {
        if !self.visible || self.last_sys.elapsed() < SYS_REFRESH {
            return;
        }
        let now = Instant::now();
        self.last_sys = now;
        self.sys.refresh_processes(ProcessesToUpdate::Some(&[self.pid]), true);
        if let Some(p) = self.sys.process(self.pid) {
            // `cpu_usage` sums across cores; divide by core count for a
            // machine-relative 0..100 reading.
            self.cpu_pct = p.cpu_usage() / self.ncpu;
            self.rss_bytes = p.memory();
        }
        // Push a sample into the sparkline history — bounded ring.
        self.cpu_history.push_back(self.cpu_pct);
        while self.cpu_history.len() > SPARK_HISTORY {
            self.cpu_history.pop_front();
        }

        // Log throughput. Cheap: one atomic read on the LogRing revision
        // counter (installed in `logs::install_global_ring`).
        if let Some(ring) = crate::logs::global_ring() {
            let cur = ring.revision();
            let dt = now.duration_since(self.last_log_check).as_secs_f32();
            let dr = cur.saturating_sub(self.last_log_rev) as f32;
            if dt > 0.0 {
                self.logs_per_sec = dr / dt;
            }
            self.last_log_rev = cur;
            self.last_log_check = now;
        }
    }

    /// Draw the window if visible. Call inside the egui pass.
    pub fn show(&mut self, ctx: &egui::Context, tokens: &Tokens, locale: crate::i18n::Locale) {
        if !self.visible {
            return;
        }
        // Default spot mirrors the old `Align2::RIGHT_TOP` anchor this
        // replaced — computed from the live content rect (not a
        // hardcoded window size) so it still lands sensibly on a
        // resized or differently-sized-monitor window. Only matters for
        // the very first frame the HUD is ever shown; the window remembers
        // wherever the operator drags it to after that.
        let default_pos = {
            let right = ctx.content_rect().right();
            [(right - OVERLAY_W - 10.0).max(10.0), 44.0]
        };
        let spec = WindowSpec::sized(
            default_pos,
            [OVERLAY_W, OVERLAY_H],
            [OVERLAY_W, OVERLAY_MIN_H],
            [OVERLAY_W, OVERLAY_MAX_H],
        )
        .collapsible();
        // Тело зовёт методы `self`, поэтому флаг окна — локальный: крестик
        // опускает его, и HUD гаснет так же, как по F12.
        let mut open = true;
        tool_window(
            "vect_diag_hud",
            locale.t(crate::i18n::Key::DiagnosticsTitle),
            ICON_BUG_REPORT,
            &mut open,
            spec,
        )
        .show(ctx, |ui| {
            fill_body(ui);
            ui.set_width(OVERLAY_W - 20.0);
            self.header_row(ui, tokens);
            ui.add_space(4.0);
            self.contents(ui, tokens);
        });
        if !open {
            self.visible = false;
        }
    }

    /// "F12 to toggle · uptime".
    fn header_row(&self, ui: &mut Ui, tokens: &Tokens) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("F12")
                    .font(FontId::proportional(10.0))
                    .color(tokens.muted.to_color32()),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format_uptime(self.session_started.elapsed()))
                        .font(FontId::monospace(10.0))
                        .color(tokens.ink_dim.to_color32()),
                );
            });
        });
    }

    fn contents(&self, ui: &mut Ui, tokens: &Tokens) {
        let (avg, max) = self.frame_stats();
        let fps = if avg > 0.0 { 1000.0 / avg } else { 0.0 };

        section_label(ui, tokens, "FRAME");
        kv_coloured(ui, tokens, "fps", &format!("{fps:.0}"), level_of_fps(fps));
        kv_coloured(
            ui,
            tokens,
            "frame",
            &format!("{avg:.1} / {max:.1} ms"),
            level_of(max, BUDGET_MS, FRAME_BAD_MS),
        );
        // Each phase judged against the same frame budget individually —
        // a single phase alone eating the whole budget is exactly as
        // worth flagging as the frame total being over, and this is the
        // one row that tells you *which* phase to go look at.
        let phase_lvl =
            level_of(self.ui_ms.max(self.tess_ms).max(self.gpu_ms), BUDGET_MS, FRAME_BAD_MS);
        kv_coloured(
            ui,
            tokens,
            "phase",
            &format!("ui {:.1}  ts {:.1}  gpu {:.1}", self.ui_ms, self.tess_ms, self.gpu_ms),
            phase_lvl,
        );
        ui.add_space(4.0);
        self.graph(ui, tokens);
        ui.add_space(2.0);
        self.histogram(ui, tokens);

        ui.add_space(6.0);
        divider(ui, tokens);
        ui.add_space(4.0);

        section_label(ui, tokens, "SYSTEM");
        let cpu_lvl = level_of(self.cpu_pct, CPU_WARN_PCT, CPU_BAD_PCT);
        let ram_mb = self.rss_bytes as f32 / (1024.0 * 1024.0);
        let ram_lvl = level_of(ram_mb, RAM_WARN_MB, RAM_BAD_MB);
        self.kv_cpu_with_spark(ui, tokens, cpu_lvl);
        kv_coloured(ui, tokens, "ram", &format!("{ram_mb:.0} MB"), ram_lvl);
        kv(ui, tokens, "focus", if self.focused { "yes" } else { "no" });

        ui.add_space(6.0);
        divider(ui, tokens);
        ui.add_space(4.0);

        section_label(ui, tokens, "ENV");
        kv(ui, tokens, "backend", &self.backend);
        kv(ui, tokens, "gpu", &self.gpu_name);
        kv(ui, tokens, "ppp", &format!("{:.2}", self.ppp));
        let logs_lvl = level_of(self.logs_per_sec, LOGS_WARN_PER_SEC, LOGS_BAD_PER_SEC);
        kv_coloured(ui, tokens, "logs", &format!("{:.0} /s", self.logs_per_sec), logs_lvl);
    }

    /// Rolling frame-time graph with the 60 fps budget line + a labeled
    /// scale marker so the reader can read absolute numbers off the chart.
    fn graph(&self, ui: &mut Ui, tokens: &Tokens) {
        let (rect, _) = ui.allocate_exact_size(vec2(GRAPH_W, GRAPH_H), Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(3), tokens.ground.to_color32());

        // Fixed-ish vertical scale so the line doesn't jump around: at least
        // twice the budget, expanded to fit any spike in view.
        let peak = self.frames.iter().copied().fold(0.0_f32, f32::max);
        let scale = peak.max(BUDGET_MS * 2.0);

        // Budget reference line + label.
        let by = rect.bottom() - (BUDGET_MS / scale) * rect.height();
        painter.line_segment(
            [pos2(rect.left(), by), pos2(rect.right(), by)],
            Stroke::new(1.0, tokens.hair.to_color32()),
        );
        painter.text(
            pos2(rect.left() + 4.0, by - 6.0),
            Align2::LEFT_BOTTOM,
            format!("{BUDGET_MS:.1}"),
            FontId::monospace(8.0),
            tokens.muted.to_color32(),
        );
        // Peak label at top-right — only when peak actually exceeded budget
        // (else it duplicates the budget marker).
        if peak > BUDGET_MS {
            painter.text(
                pos2(rect.right() - 4.0, rect.top() + 2.0),
                Align2::RIGHT_TOP,
                format!("{peak:.1}"),
                FontId::monospace(8.0),
                tokens.warn.to_color32(),
            );
        }

        if self.frames.len() >= 2 {
            let n = self.frames.len();
            let dx = rect.width() / (FRAME_HISTORY - 1) as f32;
            // Right-align the trace so newest frames sit at the right edge.
            let x0 = rect.right() - dx * (n - 1) as f32;
            let pts: Vec<Pos2> = self
                .frames
                .iter()
                .enumerate()
                .map(|(i, &ms)| {
                    let x = x0 + dx * i as f32;
                    let y = rect.bottom() - (ms / scale) * rect.height();
                    pos2(x, y.max(rect.top()))
                })
                .collect();
            let over = self.frames.back().copied().unwrap_or(0.0) > BUDGET_MS;
            let col = if over { tokens.warn.to_color32() } else { tokens.accent.to_color32() };
            painter.add(Shape::line(pts, Stroke::new(1.0, col)));
        }
    }

    /// Compact frame-time distribution histogram. Same rolling window
    /// as the line-graph (`FRAME_HISTORY`), bucketed at
    /// [`HIST_EDGES`].
    fn histogram(&self, ui: &mut Ui, tokens: &Tokens) {
        let (rect, _) = ui.allocate_exact_size(vec2(GRAPH_W, HIST_H), Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(3), tokens.ground.to_color32());
        if self.frames.is_empty() {
            return;
        }
        let buckets = histogram_buckets(&self.frames, HIST_EDGES);
        let total = self.frames.len() as f32;
        let n = buckets.len() as f32;
        // Small horizontal gutter so bars read as separate bars.
        let gutter = 1.0;
        let bar_w = ((rect.width() - gutter * (n - 1.0)) / n).max(1.0);
        let mut x = rect.left();
        for (idx, &count) in buckets.iter().enumerate() {
            let frac = if total > 0.0 { count as f32 / total } else { 0.0 };
            let h = frac * rect.height();
            let bar_rect = egui::Rect::from_min_max(
                pos2(x, rect.bottom() - h),
                pos2(x + bar_w, rect.bottom()),
            );
            painter.rect_filled(
                bar_rect,
                CornerRadius::same(1),
                bucket_colour(idx, tokens).to_color32(),
            );
            x += bar_w + gutter;
        }
    }

    /// CPU row with a trailing 48×12 sparkline of the last
    /// [`SPARK_HISTORY`] samples.
    fn kv_cpu_with_spark(&self, ui: &mut Ui, tokens: &Tokens, level: Level) {
        ui.horizontal(|ui| {
            ui.add_sized(
                [42.0, 14.0],
                egui::Label::new(
                    RichText::new("cpu")
                        .font(FontId::monospace(11.0))
                        .color(tokens.muted.to_color32()),
                ),
            );
            ui.add_sized(
                [40.0, 14.0],
                egui::Label::new(
                    RichText::new(format!("{:.0} %", self.cpu_pct))
                        .font(FontId::monospace(11.0))
                        .color(level.colour(tokens).to_color32()),
                )
                .truncate(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                self.cpu_sparkline(ui, tokens, level);
            });
        });
    }

    fn cpu_sparkline(&self, ui: &mut Ui, tokens: &Tokens, level: Level) {
        let (rect, _) = ui.allocate_exact_size(vec2(SPARK_W, SPARK_H), Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(2), tokens.ground.to_color32());
        if self.cpu_history.len() < 2 {
            return;
        }
        // Fixed scale 0..100 % so the trend is comparable frame-to-frame.
        let scale = 100.0_f32;
        let n = self.cpu_history.len();
        let dx = rect.width() / (SPARK_HISTORY - 1) as f32;
        let x0 = rect.right() - dx * (n - 1) as f32;
        let pts: Vec<Pos2> = self
            .cpu_history
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let x = x0 + dx * i as f32;
                let y = rect.bottom() - (v / scale) * rect.height();
                pos2(x, y.clamp(rect.top(), rect.bottom()))
            })
            .collect();
        painter.add(Shape::line(pts, Stroke::new(1.0, level.colour(tokens).to_color32())));
    }

    fn frame_stats(&self) -> (f32, f32) {
        if self.frames.is_empty() {
            return (0.0, 0.0);
        }
        let sum: f32 = self.frames.iter().sum();
        let avg = sum / self.frames.len() as f32;
        let max = self.frames.iter().copied().fold(0.0_f32, f32::max);
        (avg, max)
    }
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self::new()
    }
}

/// Draw a section-header label ("FRAME" / "SYSTEM" / "ENV").
fn section_label(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.label(RichText::new(text).font(FontId::proportional(9.0)).color(tokens.muted.to_color32()));
}

/// Thin horizontal divider between sections.
fn divider(ui: &mut Ui, tokens: &Tokens) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(w, 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, tokens.hair.to_color32());
}

fn kv(ui: &mut Ui, tokens: &Tokens, key: &str, val: &str) {
    kv_coloured(ui, tokens, key, val, Level::Ok);
}

/// Width reserved for a row's value, after the fixed-width key label —
/// see the doc on [`VALUE_WIDTH`] for why this is fixed rather than
/// left to size to content.
const KEY_WIDTH: f32 = 42.0;

/// Fixed width for a `kv`/`kv_coloured` value. Without this, a plain
/// `ui.label(...)` sizes to its own text — and since these values are
/// monospace numbers that change digit count frame to frame, the
/// window's own size (which auto-fits its content each frame) shifts
/// with it. Fixing the value column + `.truncate()` removes the wobble.
const VALUE_WIDTH: f32 = OVERLAY_W - 20.0 - KEY_WIDTH - 6.0;

fn kv_coloured(ui: &mut Ui, tokens: &Tokens, key: &str, val: &str, level: Level) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [KEY_WIDTH, 14.0],
            egui::Label::new(
                RichText::new(key).font(FontId::monospace(11.0)).color(tokens.muted.to_color32()),
            ),
        );
        ui.add_sized(
            [VALUE_WIDTH, 14.0],
            egui::Label::new(
                RichText::new(val)
                    .font(FontId::monospace(11.0))
                    .color(level.colour(tokens).to_color32()),
            )
            .truncate(),
        );
    });
}

/// Sort `frames` into buckets defined by `edges`. Returns
/// `edges.len() + 1` counts: everything below `edges[0]` goes to
/// bucket 0, `[edges[i-1], edges[i])` to bucket i, and values
/// `>= edges.last()` to the last bucket.
fn histogram_buckets(frames: &VecDeque<f32>, edges: &[f32]) -> Vec<u32> {
    let mut buckets = vec![0u32; edges.len() + 1];
    for &v in frames.iter() {
        // Find the first edge `v < edge`; that's the bucket.
        let mut idx = edges.len();
        for (i, &e) in edges.iter().enumerate() {
            if v < e {
                idx = i;
                break;
            }
        }
        buckets[idx] += 1;
    }
    buckets
}

/// Colour a distribution bar by its bucket's meaning:
/// bucket 0 (`<8 ms`) — accent (very fast, good)
/// bucket 1 (`8..16.7 ms`) — accent (in budget)
/// bucket 2 (`16.7..22 ms`) — warn (small overshoot)
/// bucket 3 (`22..33.4 ms`) — warn (bad but not visibly stalling)
/// bucket 4 (`>= 33.4 ms`) — danger (visible hitch)
fn bucket_colour(idx: usize, tokens: &Tokens) -> Rgba8 {
    match idx {
        0 | 1 => tokens.accent,
        2 | 3 => tokens.warn,
        _ => tokens.danger,
    }
}

/// Session uptime formatter: `H:MM:SS` up to 99 hours, then `Nd HH:MM`.
fn format_uptime(d: Duration) -> String {
    let total_secs = d.as_secs();
    let h = total_secs / 3_600;
    let m = (total_secs % 3_600) / 60;
    let s = total_secs % 60;
    if h < 100 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        let days = h / 24;
        let hh = h % 24;
        format!("{days}d {hh:02}:{m:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_of_thresholds_are_inclusive_on_the_upper_bound() {
        assert_eq!(level_of(0.0, 10.0, 20.0), Level::Ok);
        assert_eq!(level_of(9.9, 10.0, 20.0), Level::Ok);
        assert_eq!(level_of(10.0, 10.0, 20.0), Level::Warn);
        assert_eq!(level_of(19.9, 10.0, 20.0), Level::Warn);
        assert_eq!(level_of(20.0, 10.0, 20.0), Level::Bad);
        assert_eq!(level_of(100.0, 10.0, 20.0), Level::Bad);
    }

    #[test]
    fn ram_thresholds_are_500_warn_1500_bad() {
        assert_eq!(RAM_WARN_MB, 500.0);
        assert_eq!(RAM_BAD_MB, 1500.0);
        assert_eq!(level_of(499.0, RAM_WARN_MB, RAM_BAD_MB), Level::Ok);
        assert_eq!(level_of(500.0, RAM_WARN_MB, RAM_BAD_MB), Level::Warn);
        assert_eq!(level_of(1499.0, RAM_WARN_MB, RAM_BAD_MB), Level::Warn);
        assert_eq!(level_of(1500.0, RAM_WARN_MB, RAM_BAD_MB), Level::Bad);
    }

    #[test]
    fn level_of_fps_flips_at_the_expected_edges() {
        assert_eq!(level_of_fps(120.0), Level::Ok);
        assert_eq!(level_of_fps(45.0), Level::Ok);
        assert_eq!(level_of_fps(44.9), Level::Warn);
        assert_eq!(level_of_fps(24.0), Level::Warn);
        assert_eq!(level_of_fps(23.9), Level::Bad);
        assert_eq!(level_of_fps(0.0), Level::Bad);
    }

    #[test]
    fn format_uptime_hms_under_100_hours() {
        assert_eq!(format_uptime(Duration::from_secs(0)), "0:00:00");
        assert_eq!(format_uptime(Duration::from_secs(65)), "0:01:05");
        assert_eq!(format_uptime(Duration::from_secs(3_661)), "1:01:01");
        assert_eq!(format_uptime(Duration::from_secs(99 * 3600 + 59 * 60 + 59)), "99:59:59");
    }

    #[test]
    fn histogram_buckets_split_at_edges_correctly() {
        let frames: VecDeque<f32> = [5.0, 10.0, 16.6, 16.7, 20.0, 30.0, 40.0].into_iter().collect();
        let buckets = histogram_buckets(&frames, HIST_EDGES);
        // 5 buckets: <8, 8..16.7, 16.7..22, 22..33.4, >=33.4
        assert_eq!(buckets.len(), 5);
        assert_eq!(buckets[0], 1); // 5.0
        assert_eq!(buckets[1], 2); // 10.0, 16.6
        assert_eq!(buckets[2], 2); // 16.7 (== edge → next bucket), 20.0
        assert_eq!(buckets[3], 1); // 30.0
        assert_eq!(buckets[4], 1); // 40.0
        assert_eq!(buckets.iter().sum::<u32>(), 7);
    }

    #[test]
    fn histogram_buckets_empty_input_yields_zeros() {
        let frames: VecDeque<f32> = VecDeque::new();
        let buckets = histogram_buckets(&frames, HIST_EDGES);
        assert_eq!(buckets, vec![0, 0, 0, 0, 0]);
    }

    #[test]
    fn set_backend_truncates_verbose_gpu_names_and_keeps_short_ones() {
        let mut d = Diagnostics::new();
        d.set_backend("dx12", "RTX 4070");
        assert_eq!(d.backend, "dx12");
        assert_eq!(d.gpu_name, "RTX 4070");

        d.set_backend("vk", "NVIDIA GeForce RTX 4070 Laptop GPU");
        assert_eq!(d.backend, "vk");
        assert_eq!(d.gpu_name.chars().count(), 24);
        assert!(d.gpu_name.ends_with('…'));
        assert!(d.gpu_name.starts_with("NVIDIA GeForce"));
    }

    #[test]
    fn format_uptime_switches_to_days_past_100_hours() {
        let d = Duration::from_secs(100 * 3600);
        assert_eq!(format_uptime(d), "4d 04:00");
    }

    #[test]
    fn toggle_and_profiler_flag_work_without_a_window() {
        let mut d = Diagnostics::new();
        assert!(!d.wants_continuous());
        d.toggle();
        assert!(d.wants_continuous());
        d.toggle();
        assert!(!d.wants_continuous());
        d.toggle_profiler();
        assert!(d.is_profiler_open());
        assert!(d.wants_continuous());
    }

    /// Тексты одного кадра HUD — и сразу отпустить `FullOutput` (см.
    /// `app.rs::shapes_of`).
    fn hud_texts(
        d: &mut Diagnostics,
        ctx: &egui::Context,
        locale: crate::i18n::Locale,
    ) -> Vec<String> {
        let out = ctx.run_ui(egui::RawInput::default(), |_ui| {
            d.show(ctx, &vect_theme::NXT_DARK, locale);
        });
        let texts = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts
    }

    #[test]
    fn hud_paints_title_with_icon_while_visible_and_nothing_when_hidden() {
        let mut d = Diagnostics::new();
        d.toggle();
        d.set_backend("dx12", "test-gpu");
        d.set_phases(1.0, 2.0, 3.0);
        d.set_ppp(1.25);
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        let locale = crate::i18n::Locale::En;
        let title = locale.t(crate::i18n::Key::DiagnosticsTitle);
        let icon = egui_material_icons::icons::ICON_BUG_REPORT.codepoint;
        // Первый кадр новой `Area` — sizing pass с невидимым painter'ом.
        let _ = hud_texts(&mut d, &ctx, locale);
        let texts = hud_texts(&mut d, &ctx, locale);
        assert!(d.wants_continuous());
        assert!(texts.iter().any(|t| t == title), "HUD title painted: {texts:?}");
        assert!(texts.iter().any(|t| t == icon), "HUD title icon painted: {texts:?}");
        assert!(texts.iter().any(|t| t == "F12"), "HUD body painted: {texts:?}");

        d.toggle();
        let texts = hud_texts(&mut d, &ctx, locale);
        assert!(texts.is_empty(), "hidden HUD paints nothing: {texts:?}");
    }
}
