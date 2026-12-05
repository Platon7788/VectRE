//! LOG-1: отчёты о времени анализа в программе — строка человеку на языке
//! интерфейса в консоль (журнал, цель `vect_ui::perf`) и два файла в `logs`
//! каталога приложения (там же, где автосохранение консоли и `panic-*.log`):
//! `perf.log` для людей — отчёт блоком строк, и `perf-machine.log` —
//! машинными строками, для сравнения прогонов разных версий.
//! Файлы пишутся всегда, независимо от автосохранения консоли. Ротация у
//! каждого по [`PERF_LOG_CAP`]: сам файл и предыдущий (`perf.1.log`).
//!
//! Машинную строку в консоль кладёт сам `vect_perf::publish` (цель
//! `vect_perf`, фильтр кольца её пропускает).

use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, PoisonError};

use vect_perf::LocalTime;

use crate::i18n::Locale;

/// Предел каждого файла — 2–3 тысячи отчётов.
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

/// Писатель обоих файлов: отчёт — сразу на поток публикации (фаза кончается
/// раз в секунды, запись — сотни байт).
pub(crate) struct PerfLog(Mutex<Files>);

struct Files {
    people: Option<vect_perf::RotatingFile>,
    machine: Option<vect_perf::RotatingFile>,
    /// Когда запущена программа, пока этого нет в файле: блок о запуске
    /// пишется с первым отчётом — язык интерфейса к нему уже известен.
    started: Option<Option<LocalTime>>,
}

impl PerfLog {
    /// Файлы `dir/perf.log` и `dir/perf-machine.log`; какой не открылся — тот
    /// не пишется (одно предупреждение).
    pub(crate) fn open(dir: &Path) -> Self {
        let open = |stem| match vect_perf::RotatingFile::open(dir, stem, PERF_LOG_CAP) {
            Ok(f) => Some(f),
            Err(err) => {
                tracing::warn!(error = %err, dir = %dir.display(), "{stem}.log not opened — its timing reports go to the console only");
                None
            }
        };
        Self(Mutex::new(Files {
            people: open("perf"),
            machine: open("perf-machine"),
            started: Some(LocalTime::now()),
        }))
    }

    /// Отчёт: строка человеку — в консоль, блок и машинная строка — в файлы.
    pub(crate) fn write(&self, report: &vect_perf::PerfReport, lang: vect_perf::Lang) {
        tracing::info!(target: "vect_ui::perf", "{}", report.human_line(lang));
        let mut files = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let start = files
            .started
            .take()
            .map(|at| vect_perf::start_block("VectRE", &vect_perf::build_info(), at, lang));
        let block = report.block(LocalTime::now(), lang);
        // Строка блока кончается переводом строки: ещё один — пустая за ним.
        let blocks: Vec<&str> = start.iter().chain([&block]).map(String::as_str).collect();
        append(&mut files.people, &blocks);
        append(&mut files.machine, &[&report.machine_line()]);
    }
}

/// Дописать; после ошибки файл больше не пишется.
fn append(file: &mut Option<vect_perf::RotatingFile>, text: &[&str]) {
    if let Some(f) = file
        && let Err(err) = f.append(text)
    {
        tracing::warn!(error = %err, file = %f.path().display(), "write failed — timing reports go to the console only");
        *file = None;
    }
}

/// Слушать отчёты процесса (зовётся из `run` — тесты `App` файлов рядом с
/// тест-бинарником не пишут).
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
    fn people_get_blocks_and_scripts_get_lines() {
        let dir = std::env::temp_dir().join(format!("vect-ui-perf-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = PerfLog::open(&dir);
        log.write(&report(), lang_of(Locale::Ru));
        log.write(&report(), lang_of(Locale::En));
        let people = std::fs::read_to_string(dir.join("perf.log")).expect("perf.log");
        let machine = std::fs::read_to_string(dir.join("perf-machine.log")).expect("machine");
        let _ = std::fs::remove_dir_all(dir);
        let blocks: Vec<&str> = people.split_terminator("\n\n").collect();
        let [start, ru, en] = blocks[..] else { panic!("{people}") };
        assert!(start.starts_with("══ ") && start.contains("Запуск VectRE "), "{people}");
        assert!(ru.contains(" ── kernel32.dll ── Открытие ──"), "{people}");
        assert!(ru.contains("\n   Время            120 мс\n"), "{people}");
        assert!(en.contains(" ── kernel32.dll ── Opening ──"), "{people}");
        assert!(people.ends_with("\n\n") && !people.contains("perf v="), "{people}");
        let lines: Vec<&str> = machine.lines().collect();
        assert_eq!(lines.len(), 2, "{machine}");
        assert!(lines[0].starts_with("perf v=5 phase=open image=kernel32.dll "), "{machine}");
    }
}
