//! LOG-1: отчёты о времени анализа в программе — строка человеку на языке
//! интерфейса в консоль (журнал, цель `vect_ui::perf`) и обе строки в
//! `logs/perf.log` рядом с программой (там же, где автосохранение консоли и
//! `panic-*.log`; конфиг `VectRE.app` — тоже у исполняемого файла).
//! Файл пишется всегда, независимо от автосохранения консоли: он — журнал
//! прогонов для сравнения версий. Ротация по [`PERF_LOG_CAP`]: `perf.log`
//! и предыдущий `perf.1.log`, на диске не больше двух пределов.
//!
//! Машинную строку в консоль кладёт сам `vect_perf::publish` (цель
//! `vect_perf`, фильтр кольца её пропускает).

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::i18n::Locale;

/// Предел `perf.log` — ~3 500 отчётов (машинная строка ~300 байт и строка
/// человеку).
pub(crate) const PERF_LOG_CAP: u64 = 1 << 20;

/// Язык строки человеку — язык интерфейса; App ставит его каждый кадр
/// (настройки меняют язык без перезапуска).
static LANG: AtomicU8 = AtomicU8::new(0);

pub(crate) fn set_locale(locale: Locale) {
    LANG.store(u8::from(locale == Locale::En), Ordering::Relaxed);
}

fn lang() -> vect_perf::Lang {
    lang_of(if LANG.load(Ordering::Relaxed) == 1 { Locale::En } else { Locale::Ru })
}

/// Язык отчёта для языка интерфейса.
pub(crate) fn lang_of(locale: Locale) -> vect_perf::Lang {
    match locale {
        Locale::En => vect_perf::Lang::En,
        Locale::Ru => vect_perf::Lang::Ru,
    }
}

/// Писатель `perf.log`: строки отчёта — сразу на поток публикации (фаза
/// кончается раз в секунды, запись — сотни байт).
pub(crate) struct PerfLog {
    file: Mutex<Option<vect_perf::RotatingFile>>,
    warned: AtomicBool,
}

impl PerfLog {
    /// Файл `dir/perf.log`; не открылся — пишем только в консоль (одно
    /// предупреждение).
    pub(crate) fn open(dir: &Path) -> Self {
        let file = match vect_perf::RotatingFile::open(dir, "perf", PERF_LOG_CAP) {
            Ok(f) => Some(f),
            Err(err) => {
                tracing::warn!(error = %err, dir = %dir.display(), "perf.log not opened — timing reports go to the console only");
                None
            }
        };
        Self { file: Mutex::new(file), warned: AtomicBool::new(false) }
    }

    /// Отчёт: строка человеку — в консоль, обе — в файл.
    pub(crate) fn write(&self, report: &vect_perf::PerfReport, lang: vect_perf::Lang) {
        let human = report.human_line(lang);
        tracing::info!(target: "vect_ui::perf", "{human}");
        let machine = report.machine_line();
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = file.as_mut()
            && let Err(err) = f.append(&[&human, &machine])
        {
            *file = None;
            if !self.warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(error = %err, "perf.log write failed — timing reports go to the console only");
            }
        }
    }
}

/// Слушать отчёты процесса: консоль и `logs/perf.log` (зовётся из `run` —
/// тесты `App` файлов рядом с тест-бинарником не пишут).
pub(crate) fn install() {
    let log = PerfLog::open(&crate::logs::default_logs_dir());
    vect_perf::add_listener(move |r| log.write(r, lang()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> vect_perf::PerfReport {
        vect_perf::PerfReport {
            phase: vect_perf::Phase::Open,
            image: "kernel32.dll".into(),
            sha: None,
            outcome: vect_perf::Outcome::Completed,
            wall: std::time::Duration::from_millis(120),
            cpu: None,
            peak_private: None,
            detail: vect_perf::Detail::Open(vect_perf::OpenStats {
                file_size: Some(2048),
                parsed: None,
            }),
        }
    }

    #[test]
    fn the_file_gets_both_lines_in_the_interface_language() {
        let dir = std::env::temp_dir().join(format!("vect-ui-perf-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = PerfLog::open(&dir);
        log.write(&report(), lang_of(Locale::Ru));
        log.write(&report(), lang_of(Locale::En));
        let text = std::fs::read_to_string(dir.join("perf.log")).expect("perf.log");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert_eq!(lines[0], "kernel32.dll: открыт за 120 мс (2,0 КБ)");
        assert!(lines[1].starts_with("perf v=1 phase=open image=kernel32.dll "), "{}", lines[1]);
        assert_eq!(lines[2], "kernel32.dll: opened in 120 ms (2.0 KB)");
        assert_eq!(lines[3], lines[1]);
        let _ = std::fs::remove_dir_all(dir);
    }
}
