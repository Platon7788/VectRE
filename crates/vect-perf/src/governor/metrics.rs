//! PROF-1: показатели процесса на таймлайне профайлера. Сторож и так
//! читает частные байты раз в [`super::POLL`] — тот же отсчёт уходит
//! графиком `memory.private` (дорожка egui-prof, формат «байты»), а раз в
//! [`SLOW`] — потолок, ступень давления и CPU процесса в процентах машины.
//! Прежде это рисовал свой HUD окна (F12) — отдельным окном, с перерисовкой
//! 5 Гц и без связи со временем зон; теперь показатели — в данных записи:
//! видны рядом с зонами, сохраняются в `.prof`, сравниваются с базой и
//! идут во внешний `prof-viewer`.
//!
//! Без записи (`prof_core::is_armed() == false`) — одна загрузка флага на
//! опрос: ни системных вызовов CPU, ни вычислений.

use std::time::{Duration, Instant};

use prof_core::{PlotDef, PlotFormat, PlotStyle, profile_plot};

use super::Pressure;

/// Как часто пишутся медленные показатели (CPU %, потолок, ступень): CPU %
/// — разность за интервал, на 10 мс он шумит тиком планировщика (15,6 мс).
pub(super) const SLOW: Duration = Duration::from_millis(250);

/// Отсчёты графиков потока сторожа.
pub(super) struct Gauges {
    /// Прошлый медленный отсчёт: когда и CPU процесса тогда.
    last: Option<(Instant, Duration)>,
    /// Логических процессоров: CPU % — доля машины, как в диспетчере задач.
    cores: u32,
}

impl Gauges {
    pub(super) fn new() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self { last: None, cores: u32::try_from(cores).unwrap_or(u32::MAX) }
    }

    /// Отсчёт опроса: `used` частных байт при потолке `ceiling` и ступени `p`.
    pub(super) fn sample(&mut self, used: u64, ceiling: u64, p: Pressure) {
        if !prof_core::is_armed() {
            // Запись выключена: следующий отсчёт после включения начнёт
            // интервал CPU заново, а не с давнего значения.
            self.last = None;
            return;
        }
        profile_plot!("memory.private", used as f64, PlotDef::new(PlotFormat::Memory));
        let now = Instant::now();
        if self.last.is_some_and(|(at, _)| now.duration_since(at) < SLOW) {
            return;
        }
        let memory_step = PlotDef::new(PlotFormat::Memory).style(PlotStyle::Step);
        profile_plot!("memory.ceiling", ceiling as f64, memory_step);
        profile_plot!(
            "memory.pressure",
            f64::from(p as u8),
            PlotDef::new(PlotFormat::Number).style(PlotStyle::Step).integer()
        );
        let Some(cpu) = crate::sys::process_cpu() else { return };
        if let Some((at, before)) = self.last {
            let pct = cpu_percent(cpu.saturating_sub(before), now.duration_since(at), self.cores);
            profile_plot!("process.cpu", pct, PlotDef::new(PlotFormat::Percent));
        }
        self.last = Some((now, cpu));
    }
}

/// CPU процесса за интервал в процентах машины: `cpu` ядро+пользователь
/// всех потоков за `wall` стены на `cores` логических процессорах.
pub(super) fn cpu_percent(cpu: Duration, wall: Duration, cores: u32) -> f64 {
    let capacity = wall.as_secs_f64() * f64::from(cores.max(1));
    if capacity <= 0.0 {
        return 0.0;
    }
    (cpu.as_secs_f64() / capacity * 100.0).clamp(0.0, 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_percent_is_a_share_of_the_whole_machine() {
        let ms = Duration::from_millis;
        assert!((cpu_percent(ms(250), ms(250), 1) - 100.0).abs() < 1e-9);
        assert!((cpu_percent(ms(250), ms(250), 4) - 25.0).abs() < 1e-9);
        assert!((cpu_percent(ms(500), ms(250), 8) - 25.0).abs() < 1e-9);
        // Шум тика не даёт больше 100 %, пустой интервал — 0, а не NaN.
        assert!((cpu_percent(ms(300), ms(250), 1) - 100.0).abs() < 1e-9);
        assert!(cpu_percent(ms(5), Duration::ZERO, 4).abs() < 1e-9);
        assert!((cpu_percent(ms(250), ms(250), 0) - 100.0).abs() < 1e-9, "0 cores → 1");
    }

    /// Без записи отсчёт ничего не меряет: интервал CPU не копится.
    #[test]
    fn without_recording_the_sample_keeps_no_interval() {
        assert!(!prof_core::is_armed(), "this test binary installs no profiler");
        let mut g = Gauges::new();
        g.last = Some((Instant::now(), Duration::ZERO));
        g.sample(1 << 30, 4 << 30, Pressure::Normal);
        assert!(g.last.is_none());
    }
}
