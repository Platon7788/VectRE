//! MEM-1b: сторож памяти GUI (`vect_perf::governor`): ставится при старте
//! окна с потолком из Настроек и Job Object Windows, смена настройки
//! двигает потолок сразу, штатный выход убирает крошку. Прошлый запуск,
//! кончившийся посреди работы (крошка мёртвого процесса), — тост и строка
//! в консоли: что считалось и сколько было памяти.

use super::App;
use crate::settings::view::ceiling_of;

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
        for run in gov.previous_runs() {
            tracing::warn!("{run}");
            self.toasts.push_warn(run.to_string());
        }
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

/// Штатный выход: крошка сторожа не нужна.
pub(super) fn exit_clean() {
    if let Some(gov) = vect_perf::governor::global() {
        gov.exit_clean();
    }
}
