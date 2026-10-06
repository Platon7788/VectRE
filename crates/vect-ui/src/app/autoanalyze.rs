//! Автоанализ: очередь, окно в полёте, пауза, отчёты прогона, полоса.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use super::{AaRun, App, AutoanalyzeState};
use crate::analysis::AnalysisState;
use crate::sound::Cue;
use crate::view::LoadState;
use crate::worker::Job;

impl App {
    /// What the navigator strip shows: the current tab's activity, else the
    /// global one (project open, probe).
    #[cfg(test)]
    pub(super) fn strip_analysis(&self) -> &AnalysisState {
        strip_analysis_of(&self.analysis, &self.image_analysis, self.view.current_tab())
    }

    /// Autoanalyze of `image_id` still has work queued or in flight.
    pub(super) fn aa_active(&self, image_id: u64) -> bool {
        self.autoanalyze.get(&image_id).is_some_and(|s| !s.queue.is_empty())
            || self.autoanalyze_inflight.iter().any(|(img, _)| *img == image_id)
    }

    /// `(done, total)` of a running autoanalyze — the tab dot's tip.
    pub(super) fn aa_progress(&self, image_id: u64) -> Option<(usize, usize)> {
        if !self.aa_active(image_id) {
            return None;
        }
        self.autoanalyze.get(&image_id).map(|s| (s.done, s.total))
    }

    pub(super) fn enqueue_autoanalyze(&mut self, image_id: u64) {
        let Some(LoadState::Ready(rows)) = self.view.functions_of(image_id) else {
            return;
        };
        let mut queue = VecDeque::new();
        for row in rows {
            match self.view.snapshot_state(image_id, row.rva) {
                Some(LoadState::Ready(s)) if !s.light => {}
                Some(LoadState::Loading) => {}
                _ => queue.push_back((row.addr, row.rva)),
            }
        }
        let total = queue.len();
        // LOG-1: прежний прогон, ещё не кончившийся, — перезапущен.
        self.finish_autoanalyze_run(image_id, vect_perf::Outcome::Restarted);
        let run = (total > 0).then(|| {
            let tab = self.view.images().iter().find(|i| i.image_id == image_id);
            AaRun {
                meter: vect_perf::PhaseMeter::start(vect_perf::CpuSource::Group(Arc::clone(
                    self.worker.pool(),
                ))),
                image: tab.map(|t| t.name.clone()).unwrap_or_default(),
                sha: tab.and_then(|t| vect_perf::sha_prefix(&t.sha256)),
                failed: 0,
            }
        });
        // A fresh run for this image only: other images' jobs stay in flight.
        self.autoanalyze_inflight.retain(|(img, _)| *img != image_id);
        // An empty queue is not a run: nothing to save, nothing to announce.
        self.autoanalyze.insert(
            image_id,
            AutoanalyzeState {
                queue,
                total,
                done: 0,
                paused: false,
                held: 0,
                run,
                autosave: total > 0,
                cue: total > 0,
            },
        );
        if total > 0 {
            self.image_state_mut(image_id).begin(
                crate::analysis::AnalysisTask::Snapshot { image_id },
                crate::analysis::AnalysisPhase::Listing,
                autoanalyze_detail(0, total),
            );
            self.report_autoanalyze_progress(image_id);
        } else {
            if self.settings.application.autosave_functions_after_autoanalyze {
                let _ = self.persist_function_index(image_id);
            }
            // MEM-1a: снимков не нужно — сразу прогрев сигнатур.
            self.start_warm(image_id);
        }
        self.kick_autoanalyze();
    }

    /// Feed the worker pool with light snapshots of every open image under
    /// one in-flight cap: the current tab first, then the other tabs in
    /// order; a paused image sends nothing.
    pub(super) fn kick_autoanalyze(&mut self) {
        let max_inflight = autoanalyze_max_inflight();
        let current = self.view.current_tab();
        let order: Vec<u64> = current
            .into_iter()
            .chain(
                self.view.images().iter().map(|img| img.image_id).filter(|id| Some(*id) != current),
            )
            .collect();
        for &image_id in &order {
            if self.autoanalyze_inflight.len() >= max_inflight {
                break;
            }
            if self.kick_autoanalyze_of(image_id, max_inflight) {
                self.report_autoanalyze_progress(image_id);
            }
        }
        // Прогон образа кончается и здесь, а не только на его собственном
        // ответе: функция, которую уже снял интерактивный full-снимок,
        // уходит из очереди на kick по ответу **другого** образа (окно было
        // занято, когда пришёл сам full). Без этого полоса образа навсегда
        // оставалась «autoanalyze N-1 / N», без автосохранения и сигнала
        // (флейк `two_real_samples_analyze_side_by_side_without_a_project`
        // под нагрузкой).
        for image_id in order {
            self.autoanalyze_settle(image_id);
        }
    }

    /// Подать задания образа в окно in-flight. `true` — из очереди ушли
    /// функции, у которых уже есть full-снимок: они засчитаны в `done`, и
    /// полосе нужен новый счётчик.
    fn kick_autoanalyze_of(&mut self, image_id: u64, max_inflight: usize) -> bool {
        // Автоанализ текущей вкладки воркер берёт раньше остальных вкладок:
        // задание само говорит, фоновое оно или нет.
        let background = self.view.current_tab() != Some(image_id);
        // MEM-2: под давлением `Shed` невидимые вкладки не подают заданий
        // (очередь и полоса на месте; `app::memory` подаст, когда спадёт).
        if background && self.background_shed() {
            return false;
        }
        // Разделяемый `Arc` — на каждое задание кладём `Arc::clone` вместо
        // 28k-entry `BTreeMap` (F1 аудита autoanalyze). Кэш `App` живёт до
        // rename / нового `Msg::Functions`, поэтому цикл не переспрашивает.
        // Хойстим до `get_mut(autoanalyze)`: `names_arc` берёт `&mut self`.
        let names = self.names_arc(image_id);
        let display = self.view.name_display();
        // D2-B3: `open_gen` — счётчик открытий; в light-jobs идёт как тэг,
        // чтобы отбросить ответы старой сессии того же файла.
        let open_gen = self.image_open_gen.get(&image_id).copied().unwrap_or(0);
        let names_version = self.view.names_version(image_id);
        let epoch = self.epoch_of(image_id);
        let Some(state) = self.autoanalyze.get_mut(&image_id) else {
            return false;
        };
        if state.paused {
            return false;
        }
        let mut retired = false;
        let mut i = 0;
        while i < state.queue.len() {
            if self.autoanalyze_inflight.len() >= max_inflight {
                return retired;
            }
            let (addr, rva) = state.queue[i];
            match self.view.snapshot_state(image_id, rva) {
                Some(LoadState::Ready(s)) if !s.light => {
                    // Проанализирована (интерактивным full-снимком) — это
                    // сделанная работа прогона, а не пропавшая.
                    state.queue.remove(i);
                    state.done = (state.done + 1).min(state.total);
                    retired = true;
                    continue;
                }
                Some(LoadState::Loading) => {
                    // Someone else (an interactive click) is already computing it.
                    i += 1;
                    continue;
                }
                Some(LoadState::Ready(_)) | None | Some(LoadState::Failed(_)) => {
                    // Ready(light) / None / Failed - (re)probe lightly for the map.
                    state.queue.remove(i);
                    self.view.set_snapshot_loading(image_id, rva);
                    self.autoanalyze_inflight.insert((image_id, rva));
                    self.worker.send_tagged(
                        epoch,
                        Job::Snapshot {
                            image_id,
                            addr,
                            rva,
                            names: Arc::clone(&names),
                            display,
                            frame_names: false,
                            prev_addr: None,
                            next_addr: None,
                            light: true,
                            background,
                            generation: 0,
                            open_gen,
                            names_version,
                        },
                    );
                    // removed at i; do not advance i
                    continue;
                }
            }
        }
        retired
    }

    /// Ответ воркера на задание автоанализа (снимок, отказ или обгон):
    /// снять с in-flight, продвинуть честный счётчик образа, подать
    /// следующее, погасить полосу образа, когда работы не осталось.
    ///
    /// D2-B5 (аудит 2026-09-23): если образ на паузе, in-flight ответы
    /// **всё равно** возвращаются (fire-and-forget: pause отменяет только
    /// новые kick, но не отменяет уже отправленные). Раньше `done`
    /// бампился на этих возвратах — полоса `autoanalyze N/M` двигалась
    /// после клика Pause, «пауза выглядит как не сработала».
    /// Теперь бампим только когда `!paused` — прогресс замирает мгновенно.
    pub(super) fn autoanalyze_job_returned(&mut self, image_id: u64, rva: u64, failed: bool) {
        if self.autoanalyze_inflight.remove(&(image_id, rva))
            && let Some(state) = self.autoanalyze.get_mut(&image_id)
        {
            if failed && let Some(run) = &mut state.run {
                run.failed += 1;
            }
            if state.paused {
                state.held += 1;
            } else {
                state.done = (state.done + 1).min(state.total);
                self.report_autoanalyze_progress(image_id);
            }
        }
        self.kick_autoanalyze();
        self.autoanalyze_settle(image_id);
    }

    /// Пауза одного образа не завершает его автоанализ: полоса и очередь
    /// остаются, а продолжение сразу заполняет окно in-flight.
    pub(super) fn set_autoanalyze_paused(&mut self, image_id: u64, paused: bool) {
        if let Some(strip) = self.image_analysis.get_mut(&image_id) {
            strip.set_paused(paused);
        }
        if let Some(state) = self.autoanalyze.get_mut(&image_id) {
            state.paused = paused;
            if let Some(run) = &mut state.run {
                if paused {
                    run.meter.pause();
                } else {
                    run.meter.resume();
                }
            }
            if !paused && state.held > 0 {
                // Вернувшиеся на паузе — сделанная работа (D2-B5 их только
                // придерживал, чтобы полоса замерла).
                state.done = (state.done + std::mem::take(&mut state.held)).min(state.total);
                self.report_autoanalyze_progress(image_id);
            }
        }
        if !paused {
            // Досчитанный прогон без работы кончается здесь же (settle).
            self.kick_autoanalyze();
        }
    }

    /// LOG-1: отчёт о прогоне автоанализа образа — завершён (очередь и
    /// полёт пусты) или остановлен (вкладка, выход, новый прогон). Один на
    /// прогон: замер снимается.
    fn finish_autoanalyze_run(&mut self, image_id: u64, outcome: vect_perf::Outcome) {
        let Some(state) = self.autoanalyze.get_mut(&image_id) else { return };
        let Some(run) = state.run.take() else { return };
        let m = run.meter.finish();
        let processed = (state.done + state.held).min(state.total);
        let failed = run.failed.min(processed);
        let report = vect_perf::PerfReport::measured(
            vect_perf::Phase::Autoanalyze,
            run.image,
            run.sha,
            outcome,
            &m,
            vect_perf::Detail::Walk(vect_perf::WalkStats {
                paused: m.paused,
                done: processed - failed,
                failed,
                cancelled: state.total - processed,
                total: state.total,
            }),
        );
        if let Some(session) = self.perf_sessions.get_mut(&image_id) {
            session.stats.autoanalyze_runs += 1;
            session.stats.autoanalyzed += processed;
            session.stats.autoanalyze_active += report.active();
            if let Some(cpu) = report.cpu {
                session.stats.pool_cpu =
                    Some(session.stats.pool_cpu.unwrap_or_default() + cpu.time);
            }
            session.add_peak(report.peak_private);
        }
        vect_perf::publish(report);
    }

    /// LOG-1: итог вкладки — при её закрытии или выходе, если образ
    /// анализировался; идущий прогон автоанализа пишется первым.
    pub(super) fn finish_perf_session(&mut self, image_id: u64, outcome: vect_perf::Outcome) {
        self.finish_autoanalyze_run(image_id, outcome);
        if let Some(report) = self.perf_sessions.remove(&image_id).and_then(|s| s.report(outcome)) {
            vect_perf::publish(report);
        }
    }

    fn report_autoanalyze_progress(&mut self, image_id: u64) {
        let Some((done, total)) = self.autoanalyze.get(&image_id).map(|s| (s.done, s.total)) else {
            return;
        };
        let frac = if total == 0 { 1.0 } else { done as f32 / total as f32 };
        self.image_state_mut(image_id).update_phase(
            crate::analysis::AnalysisPhase::Listing,
            Some(frac),
            autoanalyze_detail(done, total),
        );
    }

    /// Полоса автоанализа образа гаснет только когда пусты и его очередь, и
    /// его задания в полёте — и только если полоса сейчас про автоанализ, а
    /// не про загрузку функций или поиск.
    pub(super) fn autoanalyze_settle(&mut self, image_id: u64) {
        // MEM-1a: прогон (не интерактивный снимок после него) кончился — за ним
        // прогрев сигнатур.
        let ran = !self.aa_active(image_id)
            && self.autoanalyze.get(&image_id).is_some_and(|s| s.run.is_some());
        // Прогон кончился — отчёт, какой бы задачей ни была занята полоса.
        if !self.aa_active(image_id) {
            self.finish_autoanalyze_run(image_id, vect_perf::Outcome::Completed);
        }
        let aa_running = matches!(
            self.image_analysis.get(&image_id).and_then(|s| s.current.as_ref()).map(|c| c.task),
            Some(crate::analysis::AnalysisTask::Snapshot { .. })
        );
        if aa_running && !self.aa_active(image_id) {
            self.image_state_mut(image_id).finish();
            self.maybe_autosave_after_autoanalyze(image_id);
            self.maybe_cue_autoanalysis_complete(image_id);
        }
        if ran {
            self.start_warm(image_id);
        }
    }

    /// Сигнал о завершении прогона — один на образ на прогон, и только у
    /// прогона, в котором что-то было (пустая очередь — не «завершение»).
    /// Пауза сюда не доходит: с работой в очереди образ ещё активен; закрытая
    /// вкладка — тоже, её состояние снял [`Self::forget_image`].
    fn maybe_cue_autoanalysis_complete(&mut self, image_id: u64) {
        let Some(state) = self.autoanalyze.get_mut(&image_id) else {
            return;
        };
        if !state.cue || !state.queue.is_empty() {
            return;
        }
        state.cue = false;
        let locale = self.locale();
        self.sound.play(Cue::AutoanalysisComplete, locale);
    }
}

/// Полоса навигатора: занятость текущей вкладки, иначе — общая (открытие
/// проекта, проба образца). Фоновые вкладки на полосу не попадают.
pub(super) fn strip_analysis_of<'a>(
    global: &'a AnalysisState,
    per_image: &'a HashMap<u64, AnalysisState>,
    current: Option<u64>,
) -> &'a AnalysisState {
    match current.and_then(|id| per_image.get(&id)) {
        Some(state) if state.is_busy() => state,
        _ => global,
    }
}

/// Текст полосы автоанализа: «autoanalyze done / total» — только реальные числа.
fn autoanalyze_detail(done: usize, total: usize) -> String {
    format!("autoanalyze {done} / {total}")
}

/// Пиковое число параллельных `Job::Snapshot { light: true }` в
/// автоанализе. F6 аудита autoanalyze (2026-09-22): раньше жёсткий
/// `MAX_INFLIGHT = 4` простаивал 12 ядер на 16-ядерной машине.
/// Берём фактическое число ядер и ограничиваем `[4, 8]`: не задираем
/// пиковую нагрузку на CPU (пользователь: 15-32% при анализе —
/// норма), но удваиваем throughput на современных машинах.
///
/// В тестовой сборке — константа `4`, чтобы регрессии на очередь
/// автоанализа проверялись детерминированно, независимо от машины
/// CI.
///
/// 2026-09-25 (модель памяти, `docs/architecture/2026-09-25-memory-model.md`):
/// окно — не число ядер, а глубина конвейера. Нагрузку CPU ограничивает
/// пул воркера (`available_parallelism().clamp(2, 8)` потоков), а окно
/// должно лишь держать каждый поток занятым, пока ответ идёт через кадр UI
/// и обратно: с окном «= потокам» пул простаивал до следующего кадра после
/// каждого задания (на кадре 16–80 мс — 100–400 функций/с при миллисекундах
/// работы на функцию). Light-задание теперь дёшево и по памяти (только CFG,
/// ответ — статус), так что `PIPELINE_DEPTH` заданий на поток в очереди
/// ничего не стоят; интерактивные задания идут из очереди High раньше.
#[cfg(not(test))]
pub(crate) fn autoanalyze_max_inflight() -> usize {
    const PIPELINE_DEPTH: usize = 4;
    let threads =
        std::thread::available_parallelism().map_or(4, std::num::NonZero::get).clamp(2, 8);
    threads * PIPELINE_DEPTH
}

/// Тестовый форс: детерминированный `4` — тесты на конкретные числа
/// в очереди/полёте (`kick_autoanalyze_serves_the_current_tab_first…`,
/// `paused_autoanalyze_sends_nothing_until_resumed`) не должны прыгать
/// от числа ядер CI-раннера.
#[cfg(test)]
pub(crate) fn autoanalyze_max_inflight() -> usize {
    4
}
