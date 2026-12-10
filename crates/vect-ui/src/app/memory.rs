//! MEM-1b: сторож памяти GUI (`vect_perf::governor`): ставится при старте
//! окна с потолком из Настроек и Job Object Windows, смена настройки
//! двигает потолок сразу, штатный выход убирает крошку. Прошлый запуск,
//! кончившийся посреди работы (крошка мёртвого процесса), — тост и строка
//! в консоли: что считалось и сколько было памяти.
//!
//! MEM-2 (модель бюджета, дизайн 2026-10-05 §3.1): ступени сторожа в виде
//! — `Shrink`: полные снимки только текущих функций вкладок, прогрев
//! сигнатур стоит (продолжится с той же порции); `Shed`: автоанализ
//! невидимых вкладок не подаёт заданий. Рабочий набор L2 слотов пула
//! сужает и вытесняет сам `vect_db::slot` (сторож зовёт его напрямую).

use vect_perf::governor::Pressure;

use super::App;
use crate::settings::view::ceiling_of;
use crate::worker::Job;

impl App {
    /// Поставить сторож процесса (окно GUI; харнесс и тесты — без него).
    pub(crate) fn install_memory_governor(&mut self) {
        let ceiling = ceiling_of(&self.settings);
        let (gov, job) =
            vect_perf::governor::install(ceiling, vect_perf::governor::default_crumbs_dir());
        let gib = ceiling.hard as f64 / vect_perf::governor::GIB as f64;
        match job {
            Ok(()) => tracing::info!("memory ceiling {gib:.1} GiB (governor + Job Object)"),
            Err(err) => tracing::warn!(
                "memory ceiling {gib:.1} GiB (governor only — Job Object not set: {err})"
            ),
        }
        self.worker.port().shed_on_pressure();
        for run in gov.previous_runs() {
            tracing::warn!("{run}");
            self.toasts.push_warn(run.to_string());
        }
    }

    /// CAS-1: где кэш анализа и какой предел — воркеру (вкладки, открытые
    /// после смены). Корень — как у хранилищ образцов: у окна — всегда, у
    /// безоконного App и в тестах — только при явном каталоге артефактов.
    pub(crate) fn sync_cache_config(&self) {
        let app = &self.settings.application;
        let explicit = !app.artifacts_dir.trim().is_empty();
        let window = self.persist_settings && !cfg!(test);
        let root = (app.analysis_cache && (window || explicit) && !cache_off_by_env())
            .then(|| self.settings.resolved_cache_dir());
        let cap = (app.analysis_cache_gib != 0).then(|| u64::from(app.analysis_cache_gib) << 30);
        crate::worker::cache::configure(crate::worker::cache::Config { root, cap });
    }

    /// Настройка «файлы модулей дампа с диска» — открытию дампов (со
    /// следующего открытия).
    pub(crate) fn sync_module_files(&self) {
        vect_image::set_module_files(self.settings.application.module_files);
        // SYM-1: и PDB модулей Windows с сервера символов.
        vect_db::set_symbol_download(self.settings.application.module_files);
    }

    /// Настройка потолка сменилась — сторож (и Job Object) берут новый.
    pub(super) fn sync_memory_ceiling(&self) {
        if let Some(gov) = vect_perf::governor::global() {
            let ceiling = ceiling_of(&self.settings);
            if gov.ceiling() != ceiling {
                gov.set_ceiling(ceiling);
                tracing::info!(hard = ceiling.hard, "memory ceiling changed");
            }
        }
    }
}

/// `VECTRE_CACHE=off` — кэш анализа выключен у всех хостов (сверки с
/// чужой сборкой rdex через `--config paths`, отладка).
pub(crate) fn cache_off_by_env() -> bool {
    std::env::var("VECTRE_CACHE").is_ok_and(|v| v.eq_ignore_ascii_case("off") || v == "0")
}

impl App {
    /// Давление памяти процесса (нет сторожа — норма).
    pub(super) fn memory_pressure(&self) -> Pressure {
        #[cfg(any(test, feature = "test-harness"))]
        if let Some(p) = self.pressure_override {
            return p;
        }
        vect_perf::governor::current_pressure()
    }

    /// Ступень сменилась — ответ вида (модульный комментарий). Зовётся
    /// каждый кадр: одна атомарная загрузка, работа — только на смене.
    pub(super) fn memory_tick(&mut self) {
        let p = self.memory_pressure();
        if p == self.memory_level {
            return;
        }
        let before = std::mem::replace(&mut self.memory_level, p);
        tracing::info!(?p, ?before, "memory pressure: the view follows");
        self.view.shrink_full_snapshots(p >= Pressure::Shrink);
        if p < Pressure::Shrink && before >= Pressure::Shrink {
            let held: Vec<(u64, u32)> = self.warm_held.drain().collect();
            for (image_id, from) in held {
                if self.tab_open(image_id) {
                    self.send_job(Job::WarmSignatures { image_id, from });
                }
            }
        }
        if p < Pressure::Shed && before >= Pressure::Shed {
            self.kick_autoanalyze();
        }
    }

    /// Прогрев образа стоит из-за давления памяти — следующая порция `from`
    /// уйдёт, когда давление спадёт ниже `Shrink`. `false` — давления нет.
    pub(super) fn hold_warm(&mut self, image_id: u64, from: u32) -> bool {
        if self.memory_pressure() < Pressure::Shrink {
            return false;
        }
        self.warm_held.insert(image_id, from);
        true
    }

    /// Автоанализ невидимой вкладки стоит (`Shed` и выше).
    pub(super) fn background_shed(&self) -> bool {
        self.memory_pressure() >= Pressure::Shed
    }
}

#[cfg(any(test, feature = "test-harness"))]
impl App {
    /// Харнесс и тесты: давление памяти вместо сторожа процесса.
    pub(crate) fn set_pressure_override(&mut self, p: Option<Pressure>) {
        self.pressure_override = p;
        self.memory_tick();
    }

    /// Полных снимков в виде (MEM-2, LRU).
    pub(crate) fn harness_full_snapshots(&self) -> usize {
        self.view.full_snapshots()
    }

    /// Счёт барьеров вытеснения слотов пула (MEM-2).
    pub(crate) fn harness_barrier_stats(&self) -> vect_db::slot::BarrierStats {
        self.worker.port().barrier_stats()
    }
}

/// Штатный выход: крошка сторожа не нужна.
pub(super) fn exit_clean() {
    if let Some(gov) = vect_perf::governor::global() {
        gov.exit_clean();
    }
}
