//! Analysis activity: phases from the worker + IDA-like progress UX.
//!
//! Status bar shows a compact strip while work runs. A floating HUD
//! (tool window) lists the current phase and recent steps — toggle by
//! clicking the strip or with F9.

use std::collections::VecDeque;
use std::time::Instant;

use egui::{FontId, Sense, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::navmap::NavEntry;

const LOG_CAP: usize = 24;

/// What the worker is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnalysisTask {
    Open,
    Functions {
        image_id: u64,
    },
    Snapshot {
        image_id: u64,
    },
    Search {
        image_id: u64,
    },
    /// MEM-1a: прогрев сигнатур после автоанализа.
    Signatures {
        image_id: u64,
    },
}

impl AnalysisTask {
    /// The image a task belongs to; `None` for a project open / sample probe.
    #[must_use]
    pub fn image_id(self) -> Option<u64> {
        match self {
            Self::Open => None,
            Self::Functions { image_id }
            | Self::Snapshot { image_id }
            | Self::Search { image_id }
            | Self::Signatures { image_id } => Some(image_id),
        }
    }
}

/// Coarse phases inside a task (progress messages from the worker).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisPhase {
    Reading,
    Parsing,
    Functions,
    Symbols,
    Cfg,
    Listing,
    Decompile,
    Xrefs,
    Search,
    /// MEM-1a: прогрев сигнатур снизу вверх по графу вызовов.
    Signatures,
    #[allow(dead_code)]
    Done,
}

impl AnalysisPhase {
    #[must_use]
    pub fn key(self) -> Key {
        match self {
            Self::Reading => Key::AnalysisPhaseReading,
            Self::Parsing => Key::AnalysisPhaseParsing,
            Self::Functions => Key::AnalysisPhaseFunctions,
            Self::Symbols => Key::AnalysisPhaseSymbols,
            Self::Cfg => Key::AnalysisPhaseCfg,
            Self::Listing => Key::AnalysisPhaseListing,
            Self::Decompile => Key::AnalysisPhaseDecompile,
            Self::Xrefs => Key::AnalysisPhaseXrefs,
            Self::Search => Key::AnalysisPhaseSearch,
            Self::Signatures => Key::AnalysisPhaseSignatures,
            Self::Done => Key::AnalysisPhaseDone,
        }
    }

    /// Rough fraction for the bar when the worker has no finer number.
    #[must_use]
    pub fn hint_frac(self) -> f32 {
        match self {
            Self::Reading => 0.08,
            Self::Parsing => 0.18,
            Self::Functions => 0.40,
            Self::Symbols => 0.55,
            Self::Cfg => 0.70,
            Self::Listing => 0.78,
            Self::Decompile => 0.90,
            Self::Xrefs => 0.96,
            Self::Search => 0.50,
            Self::Signatures => 0.50,
            Self::Done => 1.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveAnalysis {
    pub task: AnalysisTask,
    pub phase: AnalysisPhase,
    pub frac: f32,
    pub detail: String,
    pub started: Instant,
    /// RV-H H4 (19): автоанализ на паузе с этого момента — полоса стоит:
    /// ни секунд в подписи, ни перерисовки (прежде пауза держала 10 Гц).
    pub paused_since: Option<Instant>,
    /// Сколько длились прошлые паузы — секунды подписи их не считают
    /// (прежде время паузы шло в «… · 45s»).
    pub paused_for: std::time::Duration,
}

impl ActiveAnalysis {
    #[must_use]
    pub fn paused(&self) -> bool {
        self.paused_since.is_some()
    }

    /// Время работы без пауз.
    #[must_use]
    pub fn active(&self) -> std::time::Duration {
        let now = Instant::now();
        let pausing = self.paused_since.map_or(std::time::Duration::ZERO, |t| now - t);
        now.saturating_duration_since(self.started).saturating_sub(self.paused_for + pausing)
    }
}

#[derive(Debug)]
pub struct AnalysisState {
    pub current: Option<ActiveAnalysis>,
    pub log: VecDeque<String>,
    /// Last worker detail string per busy-pipeline phase (for live hover tips).
    phase_last_detail: [Option<String>; PIPELINE_PHASES],
}

impl Default for AnalysisState {
    fn default() -> Self {
        Self {
            current: None,
            log: VecDeque::new(),
            phase_last_detail: std::array::from_fn(|_| None),
        }
    }
}

const PIPELINE_PHASES: usize = 8;

fn pipeline_phases() -> [AnalysisPhase; PIPELINE_PHASES] {
    [
        AnalysisPhase::Reading,
        AnalysisPhase::Parsing,
        AnalysisPhase::Functions,
        AnalysisPhase::Symbols,
        AnalysisPhase::Cfg,
        AnalysisPhase::Listing,
        AnalysisPhase::Decompile,
        AnalysisPhase::Xrefs,
    ]
}

fn pipeline_index(phase: AnalysisPhase) -> Option<usize> {
    pipeline_phases().iter().position(|&p| p == phase)
}

impl AnalysisState {
    pub fn begin(&mut self, task: AnalysisTask, phase: AnalysisPhase, detail: impl Into<String>) {
        let detail = detail.into();
        self.push_log(&detail);
        self.remember_phase_detail(phase, &detail);
        self.current = Some(ActiveAnalysis {
            task,
            phase,
            frac: phase.hint_frac(),
            detail,
            started: Instant::now(),
            paused_since: None,
            paused_for: std::time::Duration::ZERO,
        });
        // Progress is shown on the IDA-like strip under sample tabs (no HUD).
    }

    /// Пауза автоанализа: только если полоса сейчас про него (снимки), а не
    /// про загрузку функций или поиск того же образа.
    pub fn set_paused(&mut self, paused: bool) {
        if let Some(cur) = self.current.as_mut()
            && matches!(cur.task, AnalysisTask::Snapshot { .. })
        {
            match (paused, cur.paused_since) {
                (true, None) => cur.paused_since = Some(Instant::now()),
                (false, Some(since)) => {
                    cur.paused_for += since.elapsed();
                    cur.paused_since = None;
                }
                _ => {}
            }
        }
    }

    pub fn update_phase(
        &mut self,
        phase: AnalysisPhase,
        frac: Option<f32>,
        detail: impl Into<String>,
    ) {
        let detail = detail.into();
        self.push_log(&detail);
        self.remember_phase_detail(phase, &detail);
        if let Some(cur) = &mut self.current {
            cur.phase = phase;
            cur.frac = frac.unwrap_or_else(|| phase.hint_frac()).clamp(0.0, 1.0);
            cur.detail = detail;
        } else {
            self.begin(AnalysisTask::Open, phase, detail);
        }
    }

    pub fn finish(&mut self) {
        if let Some(cur) = self.current.take() {
            let ms = cur.started.elapsed().as_millis();
            self.push_log(&format!("done - {ms} ms"));
        }
        self.phase_last_detail = std::array::from_fn(|_| None);
    }

    fn remember_phase_detail(&mut self, phase: AnalysisPhase, detail: &str) {
        if let Some(i) = pipeline_index(phase) {
            self.phase_last_detail[i] = Some(detail.to_string());
        }
    }

    pub fn is_busy(&self) -> bool {
        self.current.is_some()
    }

    fn push_log(&mut self, line: &str) {
        if line.is_empty() {
            return;
        }
        self.log.push_back(line.to_owned());
        while self.log.len() > LOG_CAP {
            self.log.pop_front();
        }
    }
}

/// One cell on the idle function status map (under sample tabs).
///
/// Ranked (see `worst` in [`crate::navmap`]) so a column with several
/// functions surfaces the most alarming state: a Loading job masks a
/// Failed neighbour (still analysing), Failed masks Suspicious, and
/// Packed always dominates plain Ready so an operator sees at a glance
/// where an image's packer sections start and end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapStatus {
    /// Never opened / no snapshot yet.
    Unknown,
    /// Snapshot job in flight.
    Loading,
    /// CFG/listing/C snapshot ready.
    Ready,
    /// Last snapshot failed (decomp / cfg / …).
    Failed,
    /// Snapshot returned but flagged unusual results — e.g. lifter refusals
    /// inside the function, opaque predicates or an unreachable-heavy CFG.
    /// Not a hard failure, but the operator should look before trusting.
    /// Producer: `FunctionSnapshot::suspicious` (Stage G — vect_deobf
    /// diagnostics in `vect_db::high`): OpaquePredicate, Flattening,
    /// VmDispatcher, IndirectUnresolved, OverlappingInstructions,
    /// SelfModifying. See `paint_ida_strip` in `app/toolbar.rs` for the
    /// Ready → Suspicious upgrade rule.
    Suspicious,
    /// Column lies inside a section whose name matches a known packer /
    /// protector (`UPX*`, `.aaz*` / Themida, `.vmp*` / VMProtect,
    /// `.enigma*`, `.mpress*`, `.petite*`). Colour code says "here be
    /// dragons" long before the lifter tries and refuses.
    ///
    /// Not produced by `paint_ida_strip` anymore — packer bands render
    /// as an independent magenta background layer in `paint_ida_nav_bar`,
    /// so Loading / Failed / Suspicious on individual functions stay
    /// visible on top (Grok report 2026-09-22 caught the earlier
    /// `worst(Loading, Packed) → Loading` regression on `r_clmods.dll`
    /// during autoanalyze). Kept in the enum for `map_status_color` and
    /// as a stable API surface for future producers.
    #[allow(dead_code)]
    Packed,
    /// No function starts in this column at all (navigator only).
    Empty,
}

/// Section-name heuristic for [`MapStatus::Packed`]. Matches the well-known
/// section markers used by common Windows packers and protectors:
///
/// - **UPX** → `UPX0`, `UPX1`, `UPX2`
/// - **Themida** / WinLicense → `.aaz0` … `.aaz9`, `.themida`, `.taz*`
/// - **VMProtect** → `.vmp0`, `.vmp1`, `.vmp2`
/// - **Enigma** → `.enigma1`, `.enigma2`
/// - **MPRESS** → `.MPRESS1`, `.MPRESS2`
/// - **PECompact / Petite** → `pec*`, `.petite`
/// - **ASPack / ASProtect** → `.aspack`, `.asprot*`, `.adata`
///
/// Comparison is case-insensitive because different packers ship both
/// upper and lower spellings. The check is cheap enough (`starts_with`
/// with tiny prefixes) to run per band on every navigator rebuild.
#[must_use]
pub fn is_packed_section(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "upx", ".aaz", ".themida", ".taz", ".vmp", ".enigma", ".mpress", ".pec", ".petite",
        ".aspack", ".asprot", ".adata", ".nsp",
    ];
    PREFIXES.iter().any(|p| n.starts_with(p))
}

/// Drop filesystem paths from worker detail — the tab already shows name/path.
fn display_detail(detail: &str) -> String {
    let d = detail.trim();
    if d.is_empty() {
        return String::new();
    }
    if d.starts_with("autoanalyze") || d.starts_with("0x") || d.starts_with("0X") {
        return d.to_owned();
    }
    let bytes = d.as_bytes();
    let drive = bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/');
    if drive || d.starts_with('/') {
        return String::new();
    }
    // Truncate long paths that slipped through as relative segments.
    if d.contains("\\") || (d.contains('/') && d.contains('.')) {
        return String::new();
    }
    if d.chars().count() > 40 {
        let t: String = d.chars().take(39).collect();
        return format!("{t}…");
    }
    d.to_owned()
}

/// Ширина рабочей полосы навигатора при данной доступной ширине: внешний
/// отступ [`NAV_PAD`] с двух сторон и рамка в 1 px. Одна формула для
/// кэша (`App`) и для отрисовки, иначе они разъедутся на пиксель.
pub(crate) fn nav_inner_width(available: f32) -> u32 {
    (available - 2.0 * NAV_PAD - 2.0).max(0.0) as u32
}

const NAV_PAD: f32 = 4.0;
/// Высота полосы навигатора. Увеличена на 2 px против прежних 24, чтобы
/// разные семантические статусы (Packed / Suspicious / Failed / Loading)
/// читались как самостоятельные цветовые ленты, а не как узкая полоска
/// одного оттенка.
const NAV_H: f32 = 26.0;
/// Зазор над рабочей полосой: в него целиком помещается маркер текущего
/// адреса (треугольник в 5 px над рамкой) — раньше его основание лежало
/// на пиксель выше полосы, в соседнем ряду.
const NAV_TOP: f32 = 6.0;
/// Высота маркера текущего адреса.
const MARKER_H: f32 = 5.0;

/// IDA-like strip under sample tabs: analysis progress while busy, else the
/// navigator — address space by section, one pixel column per address range,
/// the current function marked.
///
/// Всё рисуется через `painter_at(rect)`: подпись шире узкой полосы режется
/// по её краю, а не уезжает в соседний ряд.
pub(crate) fn paint_ida_nav_bar(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    state: &AnalysisState,
    nav: Option<&NavEntry>,
    current_addr: Option<u64>,
    click_addr: &mut Option<u64>,
) {
    let (rect, _resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), NAV_H), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, tokens.chrome.to_color32());
    painter.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        egui::Stroke::new(1.0, tokens.hair.to_color32()),
    );

    let track = egui::Rect::from_min_max(
        egui::pos2(rect.left() + NAV_PAD, rect.top() + NAV_TOP),
        egui::pos2(rect.right() - NAV_PAD, rect.bottom() - NAV_PAD),
    );

    // Visible outer frame so the strip reads as a finite bar.
    painter.rect_filled(track, 2.0, tokens.ground.to_color32());
    painter.rect_stroke(
        track,
        2.0,
        egui::Stroke::new(1.0, tokens.hair.to_color32()),
        egui::StrokeKind::Outside,
    );
    let inner = track.shrink(1.0);

    if state.current.is_some() {
        // Busy: segmented pipeline (done / current / pending), not a flat fill.
        paint_busy_pipeline(ui, &painter, inner, tokens, locale, state);
        return;
    }

    let Some(nav) = nav.filter(|n| !n.map.bands().is_empty()) else {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            locale.t(Key::AnalysisIdle),
            FontId::proportional(10.0),
            tokens.muted.to_color32(),
        );
        return;
    };

    // Одна колонка = один пиксель `inner`; прогоны одного статуса — одним
    // прямоугольником. Полосы секций разделены «делениями» цвета рамки.
    let col_x = |x: u32| inner.left() + x as f32;
    // Background pass: packer / protector bands — magenta заливка на всю
    // высоту полосы, но приглушённая, чтобы поверх был виден Loading /
    // Failed / Ready функции. Это независимый визуальный слой: если весь
    // band в Loading во время autoanalyze, оператор всё равно видит, что
    // регион упакован (см. отчёт Grok 2026-09-22, `nav-r-clmods-auto.png`
    // — до этой правки magenta не рисовалось из-за rank Loading > Packed
    // в `worst()`). Цвет — тот же, что MapStatus::Packed рендерил бы, но
    // с альфой 0x38 (~22 %).
    for band in nav.map.bands() {
        let name = nav.map.sections().get(band.section).map(|s| s.name.as_str()).unwrap_or("");
        if !is_packed_section(name) {
            continue;
        }
        let r = egui::Rect::from_min_max(
            egui::pos2(col_x(band.x0), inner.top()),
            egui::pos2(col_x(band.x1), inner.bottom()),
        );
        painter.rect_filled(r, 0.0, egui::Color32::from_rgba_unmultiplied(0xA0, 0x50, 0xE0, 0x38));
    }
    for band in nav.map.bands() {
        let mut run_start = band.x0;
        let mut run_status =
            nav.statuses.get(band.x0 as usize).copied().unwrap_or(MapStatus::Empty);
        for x in band.x0..=band.x1 {
            let status = if x < band.x1 {
                nav.statuses.get(x as usize).copied().unwrap_or(MapStatus::Empty)
            } else {
                run_status // sentinel: flush below
            };
            if x == band.x1 || status != run_status {
                if run_status != MapStatus::Empty {
                    let r = egui::Rect::from_min_max(
                        egui::pos2(col_x(run_start), inner.top()),
                        egui::pos2(col_x(x), inner.bottom()),
                    );
                    painter.rect_filled(r, 0.0, map_status_color(tokens, run_status, false));
                }
                run_start = x;
                run_status = status;
            }
        }
        if nav.map.dividers() && band.x1 < nav.map.width() {
            painter.vline(
                col_x(band.x1) + 0.5,
                inner.y_range(),
                egui::Stroke::new(1.0, tokens.hair.to_color32()),
            );
        }
    }

    let resp = ui.interact(inner, ui.id().with("ida_nav_map"), Sense::click());
    let column_at = |pos: egui::Pos2| -> Option<u32> {
        let x = pos.x - inner.left();
        (x >= 0.0).then_some(x as u32)
    };
    if let Some(pos) = resp.hover_pos()
        && let Some(col) = column_at(pos)
        && let Some((name, addr)) = nav.map.addr_at(col)
    {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        let mut tip =
            if name.is_empty() { format!("{addr:#x}") } else { format!("{name} · {addr:#x}") };
        // Stage G: если Suspicious — расшифровка kind'ов, что видел
        // vect-deobf в этой колонке (opaque / flatten / vm / …).
        let mask = nav.suspicious_kinds.get(col as usize).copied().unwrap_or(0);
        if mask != 0 {
            let words = crate::view::SuspiciousKind::words_of(mask).join(", ");
            tip.push_str("\nsuspicious: ");
            tip.push_str(&words);
        }
        resp.clone().on_hover_text(tip);
    }
    if resp.clicked()
        && let Some(pos) = resp.interact_pointer_pos()
        && let Some((_, addr)) = column_at(pos).and_then(|x| nav.map.addr_at(x))
    {
        *click_addr = Some(addr);
    }

    if let Some(x) = current_addr.and_then(|a| nav.map.column_of(a)) {
        // Треугольник остриём на рамку, основанием в зазоре `NAV_TOP`.
        let cx = col_x(x) + 0.5;
        let tip = egui::pos2(cx, track.top());
        let base_y = tip.y - MARKER_H;
        painter.add(egui::Shape::convex_polygon(
            vec![tip, egui::pos2(cx - 4.0, base_y), egui::pos2(cx + 4.0, base_y)],
            tokens.warn.to_color32(),
            egui::Stroke::NONE,
        ));
    }
}

fn map_status_color(tokens: &Tokens, status: MapStatus, is_current: bool) -> egui::Color32 {
    let base = match status {
        MapStatus::Unknown => tokens.hair.to_color32(),
        MapStatus::Loading => tokens.accent.to_color32(),
        MapStatus::Ready => tokens.ok.to_color32(),
        // Suspicious sits between Ready and Failed — a distinct amber
        // read so an operator does not confuse "worth a second look"
        // with "this exploded". `warn` in the palette is that amber.
        MapStatus::Suspicious => tokens.warn.to_color32(),
        // Failed is the strongest alarm — palette `danger` (red).
        MapStatus::Failed => tokens.danger.to_color32(),
        // Packer / protector sections — magenta, the industry cue in
        // IDA and x64dbg for "not straight code" so an operator's eye
        // finds them at a glance without reading section names.
        MapStatus::Packed => egui::Color32::from_rgb(0xA0, 0x50, 0xE0),
        MapStatus::Empty => tokens.ground.to_color32(),
    };
    if is_current { tokens.hero_crest.to_color32() } else { base }
}

/// Занятая полоса. `painter` — клип полосы (`painter_at`): подпись длиннее
/// узкой полосы обрезается по её краю.
fn paint_busy_pipeline(
    ui: &mut Ui,
    painter: &egui::Painter,
    track: egui::Rect,
    tokens: &Tokens,
    locale: Locale,
    state: &AnalysisState,
) {
    let Some(cur) = state.current.as_ref() else {
        return;
    };
    // RV-H H4 (19): на паузе полоса стоит — перерисовки не просим. Ход
    // автоанализа двигают его ответы (каждый будит UI), а подписи нужна
    // только смена секунды; пульсу фаз открытия — ~10 Гц (прежде 10 Гц
    // всегда, и на паузе тоже).
    let snapshots = matches!(cur.task, AnalysisTask::Snapshot { .. });
    if !cur.paused() {
        let after = if snapshots {
            let into = cur.active().as_millis() % 1000;
            std::time::Duration::from_millis((1000 - into) as u64)
        } else {
            std::time::Duration::from_millis(100)
        };
        ui.ctx().request_repaint_after(after);
    }

    // Autoanalyze is "N light snapshots", not the open/decompile pipeline.
    // Drawing phase cells here looked stuck at ~Listing forever even when the
    // queue was nearly empty — show a real fraction instead.
    if matches!(cur.task, AnalysisTask::Snapshot { .. }) {
        let fill = track.width() * cur.frac.clamp(0.0, 1.0);
        painter.rect_filled(track, 1.0, tokens.hair.to_color32());
        if fill > 0.0 {
            let filled = egui::Rect::from_min_size(track.min, egui::vec2(fill, track.height()));
            painter.rect_filled(filled, 1.0, tokens.ok.to_color32());
        }
        let secs = cur.active().as_secs();
        let shown = display_detail(&cur.detail);
        let detail_bit = if shown.is_empty() { String::new() } else { format!(" · {shown}") };
        let label = if cur.paused() {
            format!(
                "{} · {}{detail_bit} · {}",
                locale.t(Key::AnalysisBusy),
                locale.t(cur.phase.key()),
                locale.t(Key::AnalysisPaused)
            )
        } else if secs < 1 {
            format!("{} · {}{detail_bit}", locale.t(Key::AnalysisBusy), locale.t(cur.phase.key()))
        } else {
            format!(
                "{} · {}{detail_bit} · {secs}s",
                locale.t(Key::AnalysisBusy),
                locale.t(cur.phase.key())
            )
        };
        painter.text(
            egui::pos2(track.left() + 4.0, track.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            FontId::proportional(9.0),
            tokens.ink.to_color32(),
        );
        let resp = ui.interact(track, ui.id().with("aa_frac"), Sense::hover());
        if resp.hovered() {
            let tip = {
                let shown = display_detail(&cur.detail);
                if shown.is_empty() {
                    locale.t(cur.phase.key()).to_string()
                } else {
                    format!("{} · {}", locale.t(cur.phase.key()), shown)
                }
            };
            resp.on_hover_text(tip);
        }
        return;
    }

    let phases = pipeline_phases();
    let cur_idx = phases.iter().position(|&p| p == cur.phase).unwrap_or(0);
    let n = phases.len() as f32;
    let gap = 1.0;
    let cell_w = ((track.width() - gap * (n - 1.0)) / n).max(4.0);
    let elapsed = cur.started.elapsed().as_secs_f32();
    // Soft pulse so a long single phase still feels alive.
    let pulse = 0.55 + 0.45 * (elapsed * 3.5).sin().abs();
    for (i, phase) in phases.iter().enumerate() {
        let x = track.left() + i as f32 * (cell_w + gap);
        // Минимум в 4 px на ячейку может не влезть в совсем узкую полосу —
        // ячейка режется по полосе, а не выходит за неё.
        let cell = egui::Rect::from_min_size(
            egui::pos2(x, track.top()),
            egui::vec2(cell_w, track.height()),
        )
        .intersect(track);
        if !cell.is_positive() {
            break;
        }
        if i < cur_idx {
            painter.rect_filled(cell, 1.0, tokens.ok.to_color32());
        } else if i == cur_idx {
            painter.rect_filled(cell, 1.0, tokens.hair.to_color32());
            // Intra-phase fill is the worker's own fraction — no time creep:
            // a bar that moves by the clock lies about the work.
            let fill_t = cur.frac.clamp(0.0, 1.0);
            let fill = egui::Rect::from_min_size(
                cell.min,
                egui::vec2((cell.width() * fill_t).max(2.0), cell.height()),
            )
            .intersect(cell);
            let mut color = tokens.hero_crest.to_color32();
            color = egui::Color32::from_rgba_unmultiplied(
                color.r(),
                color.g(),
                color.b(),
                (220.0 * pulse) as u8,
            );
            painter.rect_filled(fill, 1.0, color);
        } else {
            painter.rect_filled(cell, 1.0, tokens.hair.to_color32());
        }
        let resp = ui.interact(cell, ui.id().with(("ida_busy", i)), Sense::hover());
        if resp.hovered() {
            let phase_name = locale.t(phase.key());
            let tip = if i == cur_idx {
                if cur.detail.is_empty() {
                    phase_name.to_string()
                } else {
                    format!("{phase_name} · {}", display_detail(&cur.detail))
                }
            } else if i < cur_idx {
                match state.phase_last_detail.get(i).and_then(|d| d.as_ref()) {
                    Some(d) if !d.is_empty() => format!("{phase_name} · {d}"),
                    _ => phase_name.to_string(),
                }
            } else {
                format!("{phase_name} · {}", locale.t(Key::AnalysisPhasePending))
            };
            resp.on_hover_text(tip);
        }
    }
    let secs = cur.started.elapsed().as_secs();
    let shown = display_detail(&cur.detail);
    let detail_bit = if shown.is_empty() { String::new() } else { format!(" · {shown}") };
    let label = if secs < 1 {
        format!("{} · {}{detail_bit}", locale.t(Key::AnalysisBusy), locale.t(cur.phase.key()))
    } else {
        format!(
            "{} · {}{detail_bit} · {secs}s",
            locale.t(Key::AnalysisBusy),
            locale.t(cur.phase.key())
        )
    };
    painter.text(
        egui::pos2(track.left() + 4.0, track.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(9.0),
        tokens.ink.to_color32(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::navmap::{NavMap, NavSection};

    /// RV-H H4: секунды полосы автоанализа не считают паузу; пауза ставится
    /// только полосе автоанализа (не загрузке функций).
    #[test]
    fn the_strip_seconds_leave_the_pause_out() {
        let mut s = AnalysisState::default();
        s.begin(AnalysisTask::Functions { image_id: 1 }, AnalysisPhase::Functions, "f");
        s.set_paused(true);
        assert!(!s.current.as_ref().unwrap().paused(), "not an autoanalyze strip");
        s.begin(AnalysisTask::Snapshot { image_id: 1 }, AnalysisPhase::Listing, "aa");
        let secs = std::time::Duration::from_secs;
        let cur = s.current.as_mut().unwrap();
        cur.started = Instant::now() - secs(12);
        s.set_paused(true);
        let cur = s.current.as_mut().unwrap();
        assert!(cur.paused());
        cur.paused_since = Some(Instant::now() - secs(10));
        s.set_paused(false);
        let cur = s.current.as_ref().unwrap();
        assert!(!cur.paused());
        let active = cur.active();
        assert!(active >= secs(1) && active < secs(3), "{active:?}");
    }

    /// Нарисовать полосу в корневом `Ui` ширины `width` с `n_sections`
    /// секциями (0 — навигатора нет, полоса пишет «нет анализа»). Возвращает
    /// прямоугольник полосы и все фигуры кадра.
    fn paint_bar(
        width: f32,
        n_sections: usize,
        state: &AnalysisState,
        current: Option<u64>,
    ) -> (egui::Rect, Vec<egui::epaint::ClippedShape>) {
        let sections: Vec<NavSection> = (0..n_sections as u64)
            .map(|i| NavSection {
                name: format!(".s{i}"),
                start: i * 0x1_0000,
                end: i * 0x1_0000 + 0x800 * (i + 1),
            })
            .collect();
        let nav = (n_sections > 0).then(|| {
            let map = NavMap::new(sections, nav_inner_width(width));
            let statuses = map.column_statuses(
                (0..n_sections as u64).map(|i| (i * 0x1_0000 + 0x10, MapStatus::Ready)),
            );
            let suspicious_kinds = vec![0u8; statuses.len()];
            NavEntry { map, statuses, suspicious_kinds }
        });
        let ctx = egui::Context::default();
        let mut bar = egui::Rect::NOTHING;
        let mut click = None;
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_max_width(width);
            paint_ida_nav_bar(
                ui,
                &vect_theme::NXT_DARK,
                Locale::Ru,
                state,
                nav.as_ref(),
                current,
                &mut click,
            );
            // Полоса — единственное, что занято в корневом `Ui`.
            bar = ui.min_rect();
        });
        let shapes = out.shapes.clone();
        out.drop_without_applying_deltas();
        (bar, shapes)
    }

    /// Ни одна фигура полосы не выходит за её прямоугольник: геометрия — а не
    /// только клип — внутри (штрих в 1 px даёт bbox на полпикселя шире своих
    /// концов, отсюда допуск 0.5). Текст шире полосы (узкие окна) режется
    /// клипом — у текста проверяется обрезанная часть; клип каждой фигуры —
    /// сама полоса, т.е. рисует `painter_at(rect)`.
    fn assert_inside(bar: egui::Rect, shapes: &[egui::epaint::ClippedShape], what: &str) {
        assert_eq!(bar.height(), NAV_H, "{what}: bar {bar:?}");
        let tolerant = bar.expand(0.5);
        for s in shapes {
            let r = s.shape.visual_bounding_rect();
            if !r.is_positive() {
                continue;
            }
            let is_text = matches!(s.shape, egui::Shape::Text(_));
            let checked = if is_text { r.intersect(s.clip_rect) } else { r };
            assert!(
                tolerant.contains_rect(checked),
                "{what}: shape {:?} at {r:?} escapes {bar:?}",
                std::mem::discriminant(&s.shape)
            );
            assert!(
                tolerant.contains_rect(s.clip_rect),
                "{what}: clip {:?} is wider than the bar {bar:?}",
                s.clip_rect
            );
        }
    }

    const WIDTHS: [f32; 4] = [80.0, 120.0, 300.0, 1100.0];

    #[test]
    fn navigator_never_paints_outside_its_rect() {
        for &width in &WIDTHS {
            for &n in &[0usize, 1, 5, 12] {
                // Текущий адрес — в первой секции: маркер рисуется всегда.
                let (bar, shapes) = paint_bar(width, n, &AnalysisState::default(), Some(0x10));
                assert!(!shapes.is_empty());
                assert_inside(bar, &shapes, &format!("width {width}, {n} sections"));
            }
        }
    }

    #[test]
    fn busy_pipeline_never_paints_outside_its_rect() {
        let mut open = AnalysisState::default();
        open.begin(AnalysisTask::Open, AnalysisPhase::Functions, "autoanalyze 12/300");
        let mut snapshot = AnalysisState::default();
        snapshot.begin(AnalysisTask::Snapshot { image_id: 1 }, AnalysisPhase::Listing, "0x1000");
        for &width in &WIDTHS {
            for (state, what) in [(&open, "open"), (&snapshot, "snapshot")] {
                let (bar, shapes) = paint_bar(width, 5, state, Some(0x10));
                assert!(!shapes.is_empty());
                assert_inside(bar, &shapes, &format!("{what} at width {width}"));
            }
        }
    }

    #[test]
    fn begin_and_finish_clears() {
        let mut s = AnalysisState::default();
        s.begin(AnalysisTask::Open, AnalysisPhase::Reading, "a.exe");
        assert!(s.is_busy());
        s.update_phase(AnalysisPhase::Functions, Some(0.4), "funcs");
        assert_eq!(s.current.as_ref().unwrap().frac, 0.4);
        s.finish();
        assert!(!s.is_busy());
        assert!(!s.log.is_empty());
    }
}
