//! Строка отчёта человеку — на языке программы (RU/EN).
//!
//! Числа — с разделителем разрядов (EN — запятая, RU — неразрывный пробел
//! U+00A0, как у локали ru-RU Windows; узкий U+202F шрифты интерфейса
//! покрывают не все), дробь — точка / запятая. Длительности: меньше секунды —
//! мс, меньше минуты — секунды с десятой, дальше — минуты и секунды, часы и
//! минуты. Размеры — по 1024, как у Проводника («1,1 ГБ»).

use std::fmt::Write as _;
use std::time::Duration;

use crate::report::{CpuScope, Detail, ImageKind, Outcome, PerfReport, Phase, SourceKey};

/// Язык строки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    #[default]
    En,
    Ru,
}

/// Целое с разделителем разрядов.
#[must_use]
pub fn group(n: u64, lang: Lang) -> String {
    let sep = match lang {
        Lang::En => ',',
        Lang::Ru => '\u{a0}',
    };
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 * 2);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

/// Дробное с `digits` знаками и разделителем языка.
#[must_use]
pub fn decimal(v: f64, digits: usize, lang: Lang) -> String {
    let s = format!("{v:.digits$}");
    let (int, frac) = s.split_once('.').map_or((s.as_str(), None), |(i, f)| (i, Some(f)));
    let neg = int.starts_with('-');
    let int_digits = int.trim_start_matches('-');
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    out.push_str(
        &int_digits.parse::<u64>().map_or_else(|_| int_digits.to_owned(), |n| group(n, lang)),
    );
    if let Some(f) = frac {
        out.push(match lang {
            Lang::En => '.',
            Lang::Ru => ',',
        });
        out.push_str(f);
    }
    out
}

/// Длительность.
#[must_use]
pub fn duration(d: Duration, lang: Lang) -> String {
    let (ms, s, min, h) = match lang {
        Lang::En => ("ms", "s", "min", "h"),
        Lang::Ru => ("мс", "с", "мин", "ч"),
    };
    let millis = d.as_millis();
    if millis < 1_000 {
        return format!("{millis} {ms}");
    }
    let secs = d.as_secs_f64();
    // «59,96 с» печатается как «60,0 с»: переход к минутам — по округлённому.
    if secs < 59.95 {
        return format!("{} {s}", decimal(secs, 1, lang));
    }
    let total = d.as_secs() + u64::from(d.subsec_millis() >= 500);
    if total < 3_600 {
        return format!("{} {min} {} {s}", total / 60, total % 60);
    }
    let minutes = (total + 30) / 60;
    format!("{} {h} {} {min}", minutes / 60, minutes % 60)
}

/// Размер по 1024: до 10 единиц — с десятой.
#[must_use]
pub fn bytes(n: u64, lang: Lang) -> String {
    let units: [&str; 5] = match lang {
        Lang::En => ["B", "KB", "MB", "GB", "TB"],
        Lang::Ru => ["Б", "КБ", "МБ", "ГБ", "ТБ"],
    };
    if n < 1024 {
        return format!("{n} {}", units[0]);
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < units.len() {
        v /= 1024.0;
        u += 1;
    }
    let text = if v < 9.95 { decimal(v, 1, lang) } else { group(v.round() as u64, lang) };
    format!("{text} {}", units[u])
}

/// Форма существительного после числа (RU: 1 функция, 2 функции, 5 функций).
fn noun(
    n: usize,
    lang: Lang,
    en: (&'static str, &'static str),
    ru: [&'static str; 3],
) -> &'static str {
    match lang {
        Lang::En => {
            if n == 1 {
                en.0
            } else {
                en.1
            }
        }
        Lang::Ru => {
            let (d10, d100) = (n % 10, n % 100);
            if d10 == 1 && d100 != 11 {
                ru[0]
            } else if (2..=4).contains(&d10) && !(12..=14).contains(&d100) {
                ru[1]
            } else {
                ru[2]
            }
        }
    }
}

fn count(n: usize, lang: Lang, en: (&'static str, &'static str), ru: [&'static str; 3]) -> String {
    format!("{} {}", group(n as u64, lang), noun(n, lang, en, ru))
}

pub(crate) fn functions(n: usize, lang: Lang) -> String {
    count(n, lang, ("function", "functions"), ["функция", "функции", "функций"])
}

pub(crate) fn phase_name(p: Phase, lang: Lang) -> &'static str {
    match (p, lang) {
        (Phase::Open, Lang::En) => "opening",
        (Phase::Open, Lang::Ru) => "открытие",
        (Phase::Discovery, Lang::En) => "discovery",
        (Phase::Discovery, Lang::Ru) => "поиск функций",
        (Phase::Autoanalyze, Lang::En) => "autoanalysis",
        (Phase::Autoanalyze, Lang::Ru) => "автоанализ",
        (Phase::Census, Lang::En) => "census",
        (Phase::Census, Lang::Ru) => "перепись",
        (Phase::SsaCensus, Lang::En) => "SSA census",
        (Phase::SsaCensus, Lang::Ru) => "перепись SSA",
        (Phase::Session, Lang::En) => "session",
        (Phase::Session, Lang::Ru) => "сеанс",
    }
}

pub(crate) fn reason(o: Outcome, lang: Lang) -> &'static str {
    match (o, lang) {
        (Outcome::Completed, Lang::En) => "completed",
        (Outcome::Completed, Lang::Ru) => "завершено",
        (Outcome::Failed, Lang::En) => "failed",
        (Outcome::Failed, Lang::Ru) => "ошибка",
        (Outcome::Cancelled, Lang::En) => "cancelled",
        (Outcome::Cancelled, Lang::Ru) => "отмена",
        (Outcome::TabClosed, Lang::En) => "tab closed",
        (Outcome::TabClosed, Lang::Ru) => "вкладка закрыта",
        (Outcome::AppExit, Lang::En) => "app exit",
        (Outcome::AppExit, Lang::Ru) => "выход из программы",
        (Outcome::Restarted, Lang::En) => "restarted",
        (Outcome::Restarted, Lang::Ru) => "перезапуск",
    }
}

pub(crate) fn kind_name(k: ImageKind, lang: Lang) -> &'static str {
    match (k, lang) {
        (ImageKind::Pe, _) => "PE",
        (ImageKind::Dump, Lang::En) => "dump",
        (ImageKind::Dump, Lang::Ru) => "дамп",
    }
}

pub(crate) fn source_name(k: SourceKey, lang: Lang) -> &'static str {
    match (k, lang) {
        (SourceKey::Pdata, _) => ".pdata",
        (SourceKey::Pdb, _) => "PDB",
        (SourceKey::Exports, Lang::En) => "exports",
        (SourceKey::Exports, Lang::Ru) => "экспорты",
        (SourceKey::Entry, Lang::En) => "entry",
        (SourceKey::Entry, Lang::Ru) => "вход",
        (SourceKey::Loader, Lang::En) => "loader tables",
        (SourceKey::Loader, Lang::Ru) => "таблицы загрузчика",
        (SourceKey::User, Lang::En) => "user",
        (SourceKey::User, Lang::Ru) => "пользователь",
        (SourceKey::Pointers, Lang::En) => "pointers",
        (SourceKey::Pointers, Lang::Ru) => "указатели",
        (SourceKey::Crt, Lang::En) => "CRT helpers",
        (SourceKey::Crt, Lang::Ru) => "помощники CRT",
        (SourceKey::Map, Lang::En) => "rdex function map",
        (SourceKey::Map, Lang::Ru) => "карта функций rdex",
        (SourceKey::Scan, Lang::En) => "prologue scan",
        (SourceKey::Scan, Lang::Ru) => "поиск прологов",
        (SourceKey::Holes, Lang::En) => "uncalled prologues",
        (SourceKey::Holes, Lang::Ru) => "невызываемые прологи",
        (SourceKey::Calls, Lang::En) => "calls",
        (SourceKey::Calls, Lang::Ru) => "вызовы",
    }
}

pub(crate) fn cpu_label(scope: CpuScope, lang: Lang) -> &'static str {
    match (scope, lang) {
        (CpuScope::Pool, Lang::En) => "pool CPU",
        (CpuScope::Pool, Lang::Ru) => "CPU пула",
        (CpuScope::Thread, Lang::En) => "thread CPU",
        (CpuScope::Thread, Lang::Ru) => "CPU потока",
        (CpuScope::Process, Lang::En) => "process CPU",
        (CpuScope::Process, Lang::Ru) => "CPU процесса",
    }
}

fn peak_label(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "peak memory",
        Lang::Ru => "пик памяти",
    }
}

fn word_in(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "in",
        Lang::Ru => "за",
    }
}

fn word_after(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "after",
        Lang::Ru => "через",
    }
}

/// «, pool CPU 5 min 12 s, peak memory 1.1 GB» — что известно.
fn push_costs(out: &mut String, r: &PerfReport, lang: Lang) {
    if let Some(c) = r.cpu {
        let _ = write!(out, ", {} {}", cpu_label(c.scope, lang), duration(c.time, lang));
    }
    if let Some(p) = r.peak_private {
        let _ = write!(out, ", {} {}", peak_label(lang), bytes(p, lang));
    }
}

impl PerfReport {
    /// Строка человеку на языке `lang`.
    #[must_use]
    pub fn human_line(&self, lang: Lang) -> String {
        let mut out = format!("{}: ", self.image);
        let done = self.outcome == Outcome::Completed;
        // Фаза не завершена: «автоанализ — вкладка закрыта через 12,0 с: …».
        if !done && self.phase != Phase::Session {
            let _ = write!(
                out,
                "{} — {} {} {}",
                phase_name(self.phase, lang),
                reason(self.outcome, lang),
                word_after(lang),
                duration(self.wall, lang)
            );
        }
        match &self.detail {
            Detail::Open(o) => {
                if done {
                    let opened = match lang {
                        Lang::En => "opened in",
                        Lang::Ru => "открыт за",
                    };
                    let _ = write!(out, "{opened} {}", duration(self.wall, lang));
                }
                let mut parts: Vec<String> = Vec::new();
                if let Some(p) = &o.parsed {
                    parts.push(kind_name(p.kind, lang).to_owned());
                    parts.push(match lang {
                        Lang::En => format!("{}-bit", p.bits),
                        Lang::Ru => format!("{} бит", p.bits),
                    });
                }
                if let Some(size) = o.file_size {
                    parts.push(bytes(size, lang));
                }
                if let Some(p) = &o.parsed {
                    match p.kind {
                        ImageKind::Pe => parts.push(count(
                            p.sections,
                            lang,
                            ("section", "sections"),
                            ["секция", "секции", "секций"],
                        )),
                        ImageKind::Dump => {
                            parts.push(count(
                                p.sections,
                                lang,
                                ("region", "regions"),
                                ["регион", "региона", "регионов"],
                            ));
                            parts.push(count(
                                p.modules,
                                lang,
                                ("module", "modules"),
                                ["модуль", "модуля", "модулей"],
                            ));
                            let disk = group(p.disk_modules as u64, lang);
                            parts.push(match lang {
                                Lang::En => format!("{disk} read from disk"),
                                Lang::Ru => format!("{disk} с диска"),
                            });
                        }
                    }
                }
                if !parts.is_empty() {
                    let _ = write!(out, " ({})", parts.join(", "));
                }
            }
            Detail::Discovery(d) => {
                if done && d.cached {
                    let _ = match lang {
                        Lang::En => write!(
                            out,
                            "{} loaded from the project index in {}",
                            functions(d.functions, lang),
                            duration(self.wall, lang)
                        ),
                        Lang::Ru => write!(
                            out,
                            "{} из индекса проекта за {}",
                            functions(d.functions, lang),
                            duration(self.wall, lang)
                        ),
                    };
                } else if done {
                    let _ = match lang {
                        Lang::En => write!(
                            out,
                            "discovery found {} in {}",
                            functions(d.functions, lang),
                            duration(self.wall, lang)
                        ),
                        Lang::Ru => write!(
                            out,
                            "поиск функций — {} за {}",
                            functions(d.functions, lang),
                            duration(self.wall, lang)
                        ),
                    };
                    if let Some(s) = d.sources {
                        let parts: Vec<String> = s
                            .rows()
                            .into_iter()
                            .filter(|(_, n)| *n > 0)
                            .map(|(k, n)| {
                                format!("{} {}", source_name(k, lang), group(n as u64, lang))
                            })
                            .collect();
                        if !parts.is_empty() {
                            let _ = write!(out, " ({})", parts.join(", "));
                        }
                    }
                }
            }
            Detail::Walk(w) => {
                let processed = w.done + w.failed;
                if done {
                    let _ = write!(
                        out,
                        "{} — {} {} {}",
                        phase_name(self.phase, lang),
                        functions(processed, lang),
                        word_in(lang),
                        duration(self.active(), lang)
                    );
                } else {
                    let of = match lang {
                        Lang::En => "of",
                        Lang::Ru => "из",
                    };
                    let _ = write!(
                        out,
                        ": {} {of} {}",
                        functions(processed, lang),
                        group(w.total as u64, lang)
                    );
                }
                if let Some(v) = self.fn_per_s() {
                    let unit = match lang {
                        Lang::En => "fn/s",
                        Lang::Ru => "фн/с",
                    };
                    let _ = write!(out, " ({} {unit})", decimal(v, 1, lang));
                }
                if !w.paused.is_zero() {
                    let paused = match lang {
                        Lang::En => "paused",
                        Lang::Ru => "пауза",
                    };
                    let _ = write!(out, ", {paused} {}", duration(w.paused, lang));
                }
                if w.failed > 0 {
                    let failed = match lang {
                        Lang::En => "failed",
                        Lang::Ru => "с ошибкой",
                    };
                    let _ = write!(out, ", {failed} {}", group(w.failed as u64, lang));
                }
                push_costs(&mut out, self, lang);
                return out;
            }
            Detail::Session(s) => {
                let head = match (self.outcome, lang) {
                    (Outcome::AppExit, Lang::En) => "session ended (app exit) after",
                    (Outcome::AppExit, Lang::Ru) => "сеанс завершён (выход из программы) через",
                    (_, Lang::En) => "tab closed after",
                    (_, Lang::Ru) => "вкладка закрыта через",
                };
                let _ = write!(out, "{head} {}", duration(self.wall, lang));
                let mut parts: Vec<String> = Vec::new();
                if let Some(o) = s.open {
                    parts.push(format!("{} {}", phase_name(Phase::Open, lang), duration(o, lang)));
                }
                if let Some(d) = s.discovery {
                    let mut p =
                        format!("{} {}", phase_name(Phase::Discovery, lang), duration(d, lang));
                    if let Some(n) = s.functions {
                        let _ = write!(p, " ({})", functions(n, lang));
                    }
                    parts.push(p);
                }
                if s.autoanalyze_runs > 0 {
                    parts.push(format!(
                        "{} {} {} {}",
                        phase_name(Phase::Autoanalyze, lang),
                        functions(s.autoanalyzed, lang),
                        word_in(lang),
                        duration(s.autoanalyze_active, lang)
                    ));
                }
                if let Some(c) = s.pool_cpu {
                    parts.push(format!(
                        "{} {}",
                        cpu_label(CpuScope::Pool, lang),
                        duration(c, lang)
                    ));
                }
                if let Some(p) = self.peak_private {
                    parts.push(format!("{} {}", peak_label(lang), bytes(p, lang)));
                }
                if !parts.is_empty() {
                    let _ = write!(out, " — {}", parts.join(", "));
                }
                return out;
            }
        }
        out
    }
}
