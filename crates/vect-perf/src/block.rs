//! Отчёт блоком строк — для файла, который читает человек: черта с датой,
//! файлом и фазой, под ней по одному значению в строке. Отчёты нескольких
//! вкладок идут вперемешку, поэтому блок понятен сам по себе.

use std::cmp::Reverse;
use std::fmt::Write as _;

use crate::build::BuildInfo;
use crate::human::{
    bytes, cpu_label, decimal, duration, functions, group, kind_name, phase_name, reason,
    source_name,
};
use crate::report::{Detail, ImageKind, Outcome, PerfReport, Phase};
use crate::{CpuScope, Lang};

/// Длина черты. Длинное имя файла её растягивает, но не дальше [`MAX_LINE`].
const RULE: usize = 72;
/// Строки длиннее в блоке нет.
const MAX_LINE: usize = 100;
/// Столбец значений; в блоке с длинными подписями он правее.
const VALUES: usize = 20;

/// Местное время этой машины.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: u16,
    pub month: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
}

impl LocalTime {
    /// `None` — вне Windows и без фичи `measure`.
    #[must_use]
    pub fn now() -> Option<Self> {
        crate::sys::local_time()
    }

    fn text(self, lang: Lang) -> String {
        let Self { year, month, day, hour, minute, second } = self;
        let date = match lang {
            Lang::En => format!("{year:04}-{month:02}-{day:02}"),
            Lang::Ru => format!("{day:02}.{month:02}.{year:04}"),
        };
        format!("{date} {hour:02}:{minute:02}:{second:02}")
    }
}

fn pick(lang: Lang, en: &'static str, ru: &'static str) -> &'static str {
    match lang {
        Lang::En => en,
        Lang::Ru => ru,
    }
}

/// Строки блока: подпись и значение.
#[derive(Default)]
struct Rows(Vec<(String, String)>);

impl Rows {
    fn add(&mut self, label: &str, value: String) {
        self.0.push((format!("   {}", capital(label)), value));
    }

    /// Часть значения над ней.
    fn part(&mut self, label: &str, value: String) {
        self.0.push((format!("     {label}"), value));
    }
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}

/// `── дата ── файл ── фаза ───`, строки и пустая строка за ними.
fn block(line: char, titles: &[String], rows: &Rows) -> String {
    let mut out = String::new();
    for title in titles {
        let _ = write!(out, "{line}{line} {title} ");
    }
    let rest = RULE.saturating_sub(out.chars().count()).max(2);
    out.extend(std::iter::repeat_n(line, rest));
    out.push('\n');
    let label = rows.0.iter().map(|(label, _)| label.chars().count() + 2).max();
    let column = label.unwrap_or(0).max(VALUES);
    for (label, value) in &rows.0 {
        let _ = writeln!(out, "{label:column$}{value}");
    }
    out
}

/// Имя файла в черте: без знаков, ломающих строку, и не длиннее `max`.
fn title(image: &str, max: usize) -> String {
    let mut chars = image.chars().map(|c| if c.is_control() { '?' } else { c });
    let mut out: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        out.pop();
        out.push('…');
    }
    out
}

/// Блок о запуске программы `name`: версия и сборка, чьи отчёты идут ниже.
#[must_use]
pub fn start_block(name: &str, build: &BuildInfo, at: Option<LocalTime>, lang: Lang) -> String {
    let mut titles: Vec<String> = at.map(|t| t.text(lang)).into_iter().collect();
    titles.push(format!("{} {name} {}", pick(lang, "Start of", "Запуск"), build.version));
    let mut rows = Rows::default();
    rows.add(pick(lang, "build", "сборка"), format!("{}, {}", build.label(), build.profile));
    block('═', &titles, &rows)
}

impl PerfReport {
    /// Отчёт блоком строк (см. модуль); кончается переводом строки.
    #[must_use]
    pub fn block(&self, at: Option<LocalTime>, lang: Lang) -> String {
        let phase = capital(phase_name(self.phase, lang));
        let mut titles: Vec<String> = at.map(|t| t.text(lang)).into_iter().collect();
        // Черта и два пробела у каждой части, черта в конце.
        let taken = titles.iter().chain([&phase]).map(|t| t.chars().count() + 4).sum::<usize>();
        titles.push(title(&self.image, MAX_LINE - taken - 4 - 2));
        titles.push(phase);
        block('─', &titles, &self.rows(lang))
    }

    fn rows(&self, lang: Lang) -> Rows {
        let mut rows = Rows::default();
        let done = self.outcome == Outcome::Completed;
        if !done {
            rows.add(pick(lang, "outcome", "итог"), reason(self.outcome, lang).to_owned());
        }
        rows.add(pick(lang, "time", "время"), duration(self.active(), lang));
        let number = |n: usize| group(n as u64, lang);
        let found = pick(lang, "found", "найдено");
        let analysed = pick(lang, "analysed", "разобрано");
        match &self.detail {
            Detail::Open(o) => {
                if let Some(size) = o.file_size {
                    rows.add(pick(lang, "size", "размер"), bytes(size, lang));
                }
                if let Some(p) = &o.parsed {
                    let bits = pick(lang, "-bit", " бит");
                    let kind = format!("{}, {}{bits}", kind_name(p.kind, lang), p.bits);
                    rows.add(pick(lang, "format", "формат"), kind);
                    if p.kind == ImageKind::Pe {
                        rows.add(pick(lang, "sections", "секции"), number(p.sections));
                    } else {
                        rows.add(pick(lang, "regions", "регионы"), number(p.sections));
                        rows.add(pick(lang, "modules", "модули"), number(p.modules));
                        rows.part(pick(lang, "read from disk", "с диска"), number(p.disk_modules));
                    }
                }
            }
            Detail::Discovery(d) if done => {
                rows.add(found, functions(d.functions, lang));
                if d.cached {
                    let index = pick(lang, "project index", "индекс проекта");
                    rows.add(pick(lang, "source", "источник"), index.to_owned());
                }
                let mut sources = d.sources.map_or_else(Vec::new, |s| s.rows().to_vec());
                sources.retain(|&(_, n)| n > 0);
                sources.sort_by_key(|&(_, n)| Reverse(n));
                for (source, n) in sources {
                    rows.part(source_name(source, lang), number(n));
                }
            }
            Detail::Discovery(_) => {}
            Detail::Walk(w) => {
                let of = pick(lang, "of", "из");
                let all = functions(w.done + w.failed, lang);
                let all = if done { all } else { format!("{all} {of} {}", number(w.total)) };
                rows.add(analysed, all);
                if w.failed > 0 {
                    rows.part(pick(lang, "failed", "с ошибкой"), number(w.failed));
                }
                if let Some(v) = self.fn_per_s() {
                    let unit = pick(lang, "fn/s", "фн/с");
                    let speed = format!("{} {unit}", decimal(v, 1, lang));
                    rows.add(pick(lang, "speed", "скорость"), speed);
                }
                if !w.paused.is_zero() {
                    rows.add(pick(lang, "paused", "пауза"), duration(w.paused, lang));
                }
            }
            Detail::Session(s) => {
                let parts = [
                    (Phase::Open, s.open),
                    (Phase::Discovery, s.discovery),
                    (Phase::Autoanalyze, (s.autoanalyze_runs > 0).then_some(s.autoanalyze_active)),
                ];
                for (phase, time) in parts {
                    if let Some(time) = time {
                        rows.part(phase_name(phase, lang), duration(time, lang));
                    }
                }
                if let Some(n) = s.functions {
                    rows.add(found, functions(n, lang));
                }
                if s.autoanalyze_runs > 0 {
                    rows.add(analysed, functions(s.autoanalyzed, lang));
                }
                if let Some(cpu) = s.pool_cpu {
                    rows.add(cpu_label(CpuScope::Pool, lang), duration(cpu, lang));
                }
            }
        }
        if let Some(cpu) = self.cpu {
            rows.add(cpu_label(cpu.scope, lang), duration(cpu.time, lang));
        }
        if let Some(peak) = self.peak_private {
            rows.add(pick(lang, "memory (peak)", "память (пик)"), bytes(peak, lang));
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::{Cpu, DiscoveryStats, SourceCounts};

    const AT: LocalTime =
        LocalTime { year: 2026, month: 12, day: 4, hour: 14, minute: 32, second: 15 };

    fn discovery(image: &str) -> PerfReport {
        let sources =
            SourceCounts { calls: 19_411, exports: 11_541, scan: 29_747, ..Default::default() };
        PerfReport {
            phase: Phase::Discovery,
            image: image.to_owned(),
            sha: None,
            outcome: Outcome::Completed,
            wall: Duration::from_millis(4_600),
            cpu: Some(Cpu { time: Duration::from_millis(4_400), scope: CpuScope::Thread }),
            peak_private: Some(1_825_361_100),
            detail: Detail::Discovery(DiscoveryStats {
                functions: sources.total(),
                cached: false,
                sources: Some(sources),
            }),
        }
    }

    #[test]
    fn a_report_is_a_block_with_the_largest_source_first() {
        let text = discovery("Engine.dll").block(Some(AT), Lang::Ru).replace('\u{a0}', " ");
        let want = "\
── 04.12.2026 14:32:15 ── Engine.dll ── Поиск функций ──────────────────
   Время            4,6 с
   Найдено          60 699 функций
     поиск прологов 29 747
     вызовы         19 411
     экспорты       11 541
   CPU потока       4,4 с
   Память (пик)     1,7 ГБ
";
        assert_eq!(text.lines().next(), want.lines().next());
        let squeeze = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(squeeze(&text), squeeze(want));
        let column = |l: &str, value: &str| l.find(value).map(|i| l[..i].chars().count());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(column(lines[1], "4,6"), column(lines[3], "29 747"), "{text}");
        assert!(text.ends_with("ГБ\n"));
    }

    #[test]
    fn a_stopped_walk_says_why_and_how_far_it_came() {
        let walk = crate::WalkStats {
            paused: Duration::from_secs(20),
            done: 10,
            failed: 2,
            cancelled: 88,
            total: 100,
        };
        let report = PerfReport {
            phase: Phase::Autoanalyze,
            outcome: Outcome::TabClosed,
            wall: Duration::from_secs(32),
            detail: Detail::Walk(walk),
            ..discovery("a.exe")
        };
        let text = report.block(Some(AT), Lang::En);
        assert!(text.starts_with("── 2026-12-04 14:32:15 ── a.exe ── Autoanalysis ──"), "{text}");
        for (label, value) in [
            ("   Outcome ", "tab closed"),
            ("   Time ", "12.0 s"),
            ("   Analysed ", "12 functions of 100"),
            ("     failed ", "2"),
            ("   Speed ", "1.0 fn/s"),
            ("   Paused ", "20.0 s"),
        ] {
            let found = text.lines().any(|l| l.starts_with(label) && l.ends_with(value));
            assert!(found, "{label}{value}\n{text}");
        }
    }

    #[test]
    fn no_line_is_longer_than_the_limit_or_broken_by_a_file_name() {
        let report = discovery(&format!("a\n{}.dll", "очень длинное имя ".repeat(20)));
        for lang in [Lang::Ru, Lang::En] {
            let text = report.block(Some(AT), lang);
            assert_eq!(text.lines().count(), 8, "{text}");
            assert!(text.lines().all(|l| l.chars().count() <= MAX_LINE), "{text}");
        }
    }

    #[test]
    fn the_start_block_names_the_build() {
        let build = BuildInfo::new("0.1.0", Some("1d743bd"), false);
        let text = start_block("VectRE", &build, Some(AT), Lang::Ru);
        assert!(text.starts_with("══ 04.12.2026 14:32:15 ══ Запуск VectRE 0.1.0 ══"), "{text}");
        assert!(text.ends_with("1d743bd, release\n"), "{text}");
    }
}
