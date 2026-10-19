//! Discovery образа: пульс прогресса, список функций, кэш индекса, остановленный прогон.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use vect_db::queries::functions as functions_of;

use super::opened::open_slot_with;
use super::protocol::Msg;
use super::{Loaded, Opened, Out, perf, seeds};
use crate::analysis::{AnalysisPhase, AnalysisTask};
use crate::view::{FunctionRow, rva_of};

/// Компактный формат размера файла: «12 MB» / «256 KB» / «7 B». Отдельный
/// helper, чтобы полоса «Чтение · 12 MB» осталась короткой и не сдвигала
/// подпись за границу узкой полосы.
fn format_bytes_short(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.0} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.0} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

/// Запустить `body` (обычно долгий `functions_of`) с heartbeat-потоком,
/// который раз в 500 мс шлёт `Msg::Progress { phase: Functions, .. }` c
/// текущей стадией и числом найденных функций из
/// [`vect_db::DiscoveryProgress`]. Устанавливает прогресс на текущий
/// поток `install_progress`; heartbeat-поток читает те же атомики через
/// клон `Arc`. Плохой канал (UI закрылся) — просто прекращаем.
///
/// UI-C-4 (аудит 2026-09-23): остановка — в `Drop` охранника, поэтому
/// паника внутри `body` (её ловит `catch_unwind` в `run_one`) больше не
/// оставляет heartbeat-поток слать `Progress` каждые 500 мс до конца
/// сессии, а `install_progress` не остаётся на потоке пула.
fn with_discovery_heartbeat<T>(msgs: Out, task: AnalysisTask, body: impl FnOnce() -> T) -> T {
    let progress = Arc::new(vect_db::DiscoveryProgress::new());
    vect_db::install_progress(Arc::clone(&progress));
    let stop = Arc::new(AtomicBool::new(false));
    let hb_progress = Arc::clone(&progress);
    let hb_stop = Arc::clone(&stop);
    let hb = thread::Builder::new().name("vect-ui-discovery-heartbeat".into()).spawn(move || {
        // Первый тик — сразу же, потом раз в 500 мс. Мы читаем `checked` и
        // `found` — оба relaxed: точное значение не нужно, важна монотонность.
        loop {
            let stage = hb_progress.stage.load(Ordering::Relaxed);
            let found = hb_progress.found.load(Ordering::Relaxed);
            let stage_str = if stage == vect_db::discovery_stage::SEEDS {
                "seeding"
            } else if stage == vect_db::discovery_stage::CODE_DRAIN {
                "code drain"
            } else if stage == vect_db::discovery_stage::DATA_SWEEP {
                "data sweep"
            } else {
                "finalizing"
            };
            let detail = format!("{stage_str} · {found} found");
            let sent = msgs.send(Msg::Progress {
                task,
                phase: AnalysisPhase::Functions,
                frac: None,
                detail,
            });
            if sent.is_err() {
                return;
            }
            // Спим короткими шагами, чтобы быстро отреагировать на `stop`
            // (иначе UI ждёт до 500 мс на завершение задачи-открытия
            // маленького бинаря).
            for _ in 0..5 {
                if hb_stop.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    });
    let hb = match hb {
        Ok(h) => Some(h),
        Err(err) => {
            tracing::warn!(%err, "discovery heartbeat thread not started — no live progress");
            None
        }
    };
    let _guard = HeartbeatGuard { stop, hb };
    body()
}

/// Останавливает heartbeat discovery и снимает `install_progress` — и на
/// обычном выходе, и при раскрутке паники (UI-C-4).
struct HeartbeatGuard {
    stop: Arc<AtomicBool>,
    hb: Option<thread::JoinHandle<()>>,
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(hb) = self.hb.take()
            && hb.join().is_err()
        {
            // ENG-14: раньше `let _ = hb.join()` молча глотал панику потока.
            tracing::warn!("discovery heartbeat thread panicked");
        }
        vect_db::clear_progress();
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn load_functions<F, P, O>(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
    overlay: &BTreeMap<u64, String>,
    user_seeds: Arc<[u64]>,
    regions: &BTreeMap<u64, String>,
    identity: Option<[u8; 32]>,
    opened: Option<Opened>,
    task: AnalysisTask,
    msgs: &Out,
    perf: &perf::Sink<'_>,
    report: &mut F,
    on_slot_open: O,
    mut on_partial: P,
    should_stop: &dyn Fn() -> bool,
) -> Result<Loaded, String>
where
    F: FnMut(AnalysisPhase, Option<f32>, String),
    P: FnMut(&[FunctionRow]),
    O: FnOnce(&Opened, u64, Option<u64>),
{
    // P7.4: кэш-путь уже открыл образ, чтобы сверить отпечаток фактов, и
    // отдаёт слот сюда, когда индекс устарел, — второй раз не разбираем.
    let slot = match opened {
        Some(slot) => slot,
        None => {
            let file_size = std::fs::metadata(path).map(|m| m.len()).ok();
            let size_bit = file_size.map(format_bytes_short).unwrap_or_else(|| "…".to_string());
            report(AnalysisPhase::Reading, Some(0.08), format!("read · {size_bit}"));
            report(AnalysisPhase::Parsing, Some(0.18), format!("PE headers · {size_bit}"));
            perf.open(path, || open_slot_with(path, pdb, user_seeds, regions, identity))?
        }
    };
    let parsed = slot.img.parsed(&slot.db);
    // LST-4: одна строка консоли на образ — счёт по уровням; список группами —
    // в окне «Диагностики» (панель инструментов). Есть warn/error — тост:
    // образ открыт, но не как лежит; одни послабления загрузчика — info.
    super::banner::log_diagnostics(&slot.path, &vect_db::group_diagnostics(parsed.diagnostics()));
    let bits = parsed.bits();
    let base = parsed.base();
    let entry = parsed.entry_point();
    let n_sections = parsed.sections().len();
    let entry_bit = entry.map(|e| format!(", entry {e:X}")).unwrap_or_default();
    // Слот со свежим `functions_final=false` (`open_slot`): линейная
    // развёртка (D3) уже может собирать чанки, пока salsa считает discovery.
    on_slot_open(&slot, base, entry);
    // LOG-1: поиск функций — обход и именование строк.
    let phase = perf.begin(vect_perf::Phase::Discovery);
    let stop = |phase: perf::Guard<'_>| {
        phase.finish(perf.stopped(), vect_perf::Detail::Discovery(stopped_discovery()));
        Err("image closed while loading".to_owned())
    };
    // UI-C-14: вкладку закрыли (или слот отдан вкладке новее) — discovery
    // на минуты не запускаем.
    if should_stop() {
        return stop(phase);
    }
    report(
        AnalysisPhase::Functions,
        Some(0.40),
        format!("scanning · {n_sections} sections{entry_bit}"),
    );
    // Heartbeat: пока salsa крутит `functions_of` (минуты на упакованных
    // бинарях), фоновой поток раз в 500 мс читает счётчики
    // `DiscoveryProgress` и шлёт `Progress` с текущей стадией + числом
    // найденных функций, чтобы полоса «Функции» не выглядела застрявшей.
    //
    // UI-C-14: флаг отмены эпохи уже на потоке (`run_cancellable`);
    // отмену ловим здесь, чтобы вызывающий снял слот своей эпохи.
    let found = with_discovery_heartbeat(msgs.clone(), task, || {
        vect_db::catch_cancelled(|| functions_of(&slot.db, slot.img).clone())
    });
    if should_stop() {
        return stop(phase);
    }
    let Some(found) = found else {
        phase.finish(perf.stopped(), vect_perf::Detail::Discovery(stopped_discovery()));
        return Err("function discovery was cancelled".into());
    };
    report(AnalysisPhase::Symbols, Some(0.55), format!("naming {} functions", found.len()));
    // MG-1: имя без overlay — та же свёртка, что у `vectre functions`
    // (экспорт, PDB, имена rdex), одна выборка на список. Отмена (закрытие
    // вкладки посреди карты rdex) — как отмена обхода.
    let Some(mut plain) =
        vect_db::catch_cancelled(|| vect_db::plain_function_names(&slot.db, slot.img, &found))
    else {
        return stop(phase);
    };
    let mut rows: Vec<FunctionRow> = Vec::with_capacity(found.len());
    // Каждые 64 строки vtable подхватывает новые — до этого было 128, но
    // на 14 000-функциональном образе это давало паузы по секунде между
    // «пачками»; пользователь спрашивал живее (2026-09-21).
    const PARTIAL_EVERY: usize = 64;
    for (i, &addr) in found.iter().enumerate() {
        let rva = crate::view::rva_of(addr, base);
        rows.push(
            FunctionRow::folded(
                addr,
                base,
                overlay.get(&rva).map(String::as_str),
                plain.remove(&addr).as_deref(),
            )
            .with_bits(bits),
        );
        if (i + 1) % PARTIAL_EVERY == 0 {
            if should_stop() {
                return stop(phase);
            }
            on_partial(&rows);
            let frac = 0.55 + 0.40 * ((i + 1) as f32 / found.len().max(1) as f32);
            report(
                AnalysisPhase::Symbols,
                Some(frac),
                format!("{} / {} functions", i + 1, found.len()),
            );
        }
    }
    // Источники семян — до ворот ниже: после них seed'ы (MG-1) пишутся в
    // базу сразу, и запрос этого клона запись отменила бы.
    let sources = vect_db::discovery_sources(&slot.db, slot.img);
    // Discovery закончилась — открываем ворота полноценной сборке чанков.
    // Все клоны слота (в карте воркера, в pending ListingChunk-jobах) видят
    // тот же Arc<AtomicBool>: следующий `build_chunk` пойдёт по полному пути.
    // Список UI — база разницы живых seed'ов (модуль `seeds`).
    seeds::finish_discovery(&slot, &found);
    // CAS-1: список функций — в кэш сразу, не дожидаясь закрытия вкладки.
    vect_db::flush_cache(&slot.db);
    phase.finish(
        vect_perf::Outcome::Completed,
        vect_perf::Detail::Discovery(vect_perf::DiscoveryStats {
            functions: rows.len(),
            cached: false,
            sources: Some(sources),
        }),
    );
    Ok(Loaded { rows, bits, base, entry })
}

/// Строки Функций из сохранённого индекса: адреса — его, ключ и имя —
/// заново, как у обнаружения ([`load_functions`]): overlay проекта (ключ
/// [`rva_of`]) ?? [`vect_db::plain_function_names`].
pub(super) fn cached_rows(
    slot: &Opened,
    cached: &vect_project::FunctionIndex,
    overlay: &BTreeMap<u64, String>,
) -> Vec<FunctionRow> {
    let addrs: Vec<u64> = cached.rows.iter().map(|r| r.addr).collect();
    let mut plain = vect_db::plain_function_names(&slot.db, slot.img, &addrs);
    cached
        .rows
        .iter()
        .map(|r| {
            FunctionRow::folded(
                r.addr,
                cached.base,
                overlay.get(&rva_of(r.addr, cached.base)).map(String::as_str),
                plain.remove(&r.addr).as_deref(),
            )
            .with_bits(cached.bits)
        })
        .collect()
}

/// Подробности остановленного поиска: ничего не найдено до конца.
pub(super) fn stopped_discovery() -> vect_perf::DiscoveryStats {
    vect_perf::DiscoveryStats { functions: 0, cached: false, sources: None }
}
