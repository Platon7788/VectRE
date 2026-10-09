//! Переписи всего образа (`census`, `ssa_census` и их задачи) — порциями
//! (MEM-2, INV-2 п. 4, дизайн §2.7g).
//!
//! До MEM-2 перепись держала клон базы весь проход (`ssa_census`
//! Engine.dll — 190 с): ни барьер записи, ни вытеснение L2 слота за это
//! время не проходили, а GUI-хост не мог вытеснить L2 агентов. Теперь каждая
//! порция из [`PORTION`] функций — своё чтение (`with_db_bulk`): между
//! порциями клон отпущен, слот обслуживается. Мемо переписи — L1 (итог по
//! функции); Low и SSA перепись SSA строит транзитно (MEM-1a), так что
//! порции не копят L2. Свёртка — последним чтением, по мемо.
//!
//! Под давлением памяти `Shed` и выше (модель бюджета, дизайн §3.1) новая
//! перепись не начинается: отказ `memory_pressure` с числами.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;
use tokio_util::sync::CancellationToken;
use vect_db::queries::Function;
use vect_db::{Census, Database, ImageInput, SsaCensus};
use vect_perf::governor::Pressure;

use super::args::{CensusOut, CodeTally, Finding, FlagsOut, SsaCensusOut};
use super::{Stop, both, listed, with_perf};
use crate::tasks::{CensusKind, Progress};
use crate::workspace::{ImageSlot, ReadError};

/// Функций в порции: клон базы живёт одну порцию (дизайн §2.7g).
pub(crate) const PORTION: usize = 256;

/// Итог переписи: ответ (`None` — отменено) и отчёты LOG-1 — о поиске
/// функций, если он исполнился, и об обходе (и при отмене: сколько сделано).
pub(crate) struct Walked<T> {
    pub(crate) out: Option<T>,
    pub(crate) reports: Vec<vect_perf::PerfReport>,
}

impl Walked<(String, serde_json::Value)> {
    /// Ответ инструмента: текст и структура, отчёты — в `_meta`; `None` —
    /// отменено.
    pub(crate) fn result(self) -> Option<Result<CallToolResult, McpError>> {
        let (text, value) = self.out?;
        Some(both(text, &value).map(|r| with_perf(r, &self.reports)))
    }
}

/// Отказ новой переписи под давлением памяти.
fn pressure_refusal() -> Option<ReadError> {
    let p = vect_perf::governor::current_pressure();
    (p >= Pressure::Shed).then(|| {
        let gib = |b: u64| b as f64 / vect_perf::governor::GIB as f64;
        let used = vect_perf::governor::private_now().unwrap_or(0);
        let ceiling = vect_perf::governor::global().map_or(0, |g| g.ceiling().hard);
        ReadError::MemoryCeiling(format!(
            "memory_pressure: a whole-image census is not started — the process uses {:.1} GiB \
             of the {:.1} GiB memory ceiling ({p:?}); retry when memory is released",
            gib(used),
            gib(ceiling)
        ))
    })
}

/// Перепись `kind` образа слота порциями (модульный комментарий): `stop` —
/// между функциями, ход — в `progress`. `Ok(Walked { out: None, .. })` —
/// отменено.
pub(crate) async fn census_walk(
    slot: &Arc<ImageSlot>,
    ct: CancellationToken,
    kind: CensusKind,
    stop: Stop,
    progress: Progress,
) -> Result<Walked<(String, serde_json::Value)>, ReadError> {
    if let Some(refusal) = pressure_refusal() {
        return Err(refusal);
    }
    let path = slot.path.clone();
    let phase = match kind {
        CensusKind::Lifter { .. } => vect_perf::Phase::Census,
        CensusKind::Ssa { .. } => vect_perf::Phase::SsaCensus,
    };
    let meter = vect_perf::PhaseMeter::start(vect_perf::CpuSource::Process);
    let listed_path = path.clone();
    let (found, discovery) = slot
        .with_db_bulk(ct.clone(), move |db, img| {
            let (found, report) = listed(db, img, &listed_path);
            (Arc::<[u64]>::from(found.as_slice()), report)
        })
        .await?;
    let total = found.len();
    let mut done = 0;
    let mut cpu = Duration::ZERO;
    for start in (0..total).step_by(PORTION) {
        if stop.is_cancelled() {
            break;
        }
        let (found, stop, progress) = (Arc::clone(&found), stop.clone(), progress.clone());
        let (n, spent) = slot
            .with_db_bulk(ct.clone(), move |db, img| {
                let thread = vect_perf::PhaseMeter::start(vect_perf::CpuSource::Thread);
                let mut n = 0;
                for &f in &found[start..(start + PORTION).min(found.len())] {
                    if stop.is_cancelled() {
                        break;
                    }
                    each(db, img, Function::new(db, f), kind);
                    n += 1;
                    progress.step(start + n, found.len());
                }
                (n, thread.finish().cpu.map_or(Duration::ZERO, |c| c.time))
            })
            .await?;
        done = start + n;
        cpu += spent;
        if n < PORTION.min(total - start) {
            break;
        }
    }
    let mut out = None;
    if done == total && !stop.is_cancelled() {
        let fold_path = path.clone();
        out = Some(
            slot.with_db_bulk(ct, move |db, img| fold(db, img, &fold_path, kind))
                .await?
                .map_err(|e| ReadError::Panicked(format!("serialising the census: {e}")))?,
        );
    }
    let mut m = meter.finish();
    m.cpu = Some(vect_perf::Cpu { time: cpu, scope: vect_perf::CpuScope::Thread });
    let report = vect_perf::PerfReport::measured(
        phase,
        vect_perf::image_name(Path::new(&path)),
        None,
        if out.is_some() { vect_perf::Outcome::Completed } else { vect_perf::Outcome::Cancelled },
        &m,
        vect_perf::Detail::Walk(vect_perf::WalkStats {
            paused: Duration::ZERO,
            done,
            failed: 0,
            cancelled: total - done,
            total,
        }),
    );
    vect_perf::publish(report.clone());
    Ok(Walked { out, reports: discovery.into_iter().chain([report]).collect() })
}

/// Итог переписи одной функции — мемо L1.
fn each(db: &Database, img: ImageInput, f: Function<'_>, kind: CensusKind) {
    match kind {
        CensusKind::Lifter { .. } => {
            vect_db::function_census(db, img, f);
        }
        CensusKind::Ssa { states } => {
            vect_db::ssa_verdict(db, img, f, states);
        }
    }
}

/// Свёртка по мемо: текст и структура ответа.
fn fold(
    db: &Database,
    img: ImageInput,
    path: &str,
    kind: CensusKind,
) -> Result<(String, serde_json::Value), serde_json::Error> {
    let bits = img.parsed(db).bits();
    let (text, value) = match kind {
        CensusKind::Lifter { top, intrinsics } => {
            let excluded = vect_db::excluded_function_count(db, img);
            let (text, out) =
                census_out(path, bits, vect_db::census(db, img), top, intrinsics, excluded);
            (text, serde_json::to_value(out)?)
        }
        CensusKind::Ssa { states } => {
            let (text, out) = ssa_census_out(path, bits, vect_db::ssa_census(db, img, states));
            (text, serde_json::to_value(out)?)
        }
    };
    Ok((text, value))
}

/// Текст и структура `census` из готовой переписи.
pub(crate) fn census_out(
    path: &str,
    bits: u32,
    c: &Census,
    top: usize,
    intrinsics: bool,
    excluded: usize,
) -> (String, CensusOut) {
    // MCP-2: строка исключённых — как у `vectre census`.
    let mut text = vect_print::census(path, bits, c, top, intrinsics);
    text.push_str(&vect_print::census_excluded(excluded).unwrap_or_default());
    let out = CensusOut {
        functions: c.functions,
        blocks: c.blocks,
        insns: c.insns,
        lifted: c.lifted,
        intrinsic: c.intrinsic,
        refused: c.refused,
        by_code: c
            .by_code
            .iter()
            .map(|(code, t)| CodeTally {
                code: format!("{code:?}"),
                seen: t.seen,
                refused: t.refused,
                intrinsic: t.intrinsic,
            })
            .collect(),
        excluded_functions: excluded,
    };
    (text, out)
}

/// Текст и структура `ssa_census` из готовой переписи.
pub(crate) fn ssa_census_out(path: &str, bits: u32, c: &SsaCensus) -> (String, SsaCensusOut) {
    let text = vect_print::ssa_census(path, bits, c, None);
    let finding = |(addr, what): &(u64, String)| Finding { addr: *addr, what: what.clone() };
    let out = SsaCensusOut {
        functions: c.functions,
        complete: c.complete,
        same: c.same,
        same_error: c.same_error,
        diverged: c.diverged.iter().map(finding).collect(),
        liveness_violations: c.liveness_violations.iter().map(finding).collect(),
        flags: FlagsOut {
            low_flag_ops: c.flags.low_flag_ops,
            ssa_flag_ops: c.flags.ssa_flag_ops,
            ssa_flag_reads: c.flags.ssa_flag_reads,
        },
        states: c.states,
        error_reasons: c.error_reasons.clone(),
        incomplete_reasons: c.incomplete_reasons.clone(),
    };
    (text, out)
}

#[cfg(test)]
mod tests {
    use super::{CensusKind, PORTION, Progress, Stop, census_walk};
    use crate::Workspace;
    use tokio_util::sync::CancellationToken;

    /// Обход останавливает любой из двух токенов — запроса или сервера:
    /// транспорт без сессий гасит первый сам, но Ctrl-C гасит только
    /// второй. Целый обход — порциями, ответ и отчёт о сделанном.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_walk_stops_on_either_token() {
        let path = r"C:\Windows\System32\notepad.exe";
        if !vect_image::test_input::present(path) {
            return;
        }
        let ws = Workspace::new();
        let (_, slot) = ws.open(std::path::Path::new(path)).expect("open notepad.exe");
        let kind = CensusKind::Ssa { states: 1 };
        let (request, shutdown) = (CancellationToken::new(), CancellationToken::new());
        let stop = Stop::any_of([request.clone(), shutdown.clone()]);
        shutdown.cancel();
        let w = census_walk(&slot, CancellationToken::new(), kind, stop, Progress::none())
            .await
            .expect("walk");
        assert!(w.out.is_none(), "shutdown ignored");
        // LOG-1: остановленный обход — отчёт `cancelled`, ничего не сделано;
        // поиск исполнился в первом обходе — отчёт о нём впереди.
        let lines: Vec<String> = w.reports.iter().map(|r| r.machine_line()).collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains(" phase=discovery ") && lines[0].contains(" outcome=completed "));
        assert!(
            lines[1].contains(" phase=ssa_census ") && lines[1].contains(" outcome=cancelled ")
        );
        assert!(lines[1].contains(" done=0 failed=0 cancelled="), "{}", lines[1]);
        let stop = Stop::any_of([request.clone(), CancellationToken::new()]);
        request.cancel();
        let w = census_walk(&slot, CancellationToken::new(), kind, stop, Progress::none())
            .await
            .expect("walk");
        assert!(w.out.is_none(), "request ignored");
        assert_eq!(w.reports.len(), 1, "discovery is a memo hit now");
        let stop = Stop::any_of([CancellationToken::new(), CancellationToken::new()]);
        let w = census_walk(&slot, CancellationToken::new(), kind, stop, Progress::none())
            .await
            .expect("walk");
        let last = w.reports[0].machine_line();
        assert!(w.out.is_some());
        assert!(last.contains(" outcome=completed ") && last.contains(" cancelled=0 "), "{last}");
        let total: usize = last
            .split(" total=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .and_then(|s| s.parse().ok())
            .expect("total in the report");
        assert!(total > PORTION, "notepad has more than one portion ({total})");

        // MEM-2: давление `Shed` — новая перепись отказывает с причиной.
        vect_perf::governor::override_pressure(Some(vect_perf::governor::Pressure::Shed));
        let stop = Stop::any_of([CancellationToken::new()]);
        let refused =
            census_walk(&slot, CancellationToken::new(), kind, stop, Progress::none()).await;
        vect_perf::governor::override_pressure(None);
        match refused {
            Err(e) => assert!(e.to_string().starts_with("memory_pressure: "), "{e}"),
            Ok(_) => panic!("a census started under memory pressure"),
        }
    }
}
