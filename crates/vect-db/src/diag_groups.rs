//! Диагностики образа группами (LST-4, владелец 2026-10-02): поток
//! одинаковых заметок (`PE1011` на каждую секцию модуля) — одна группа с
//! числом и списком, с уровнем по реестру rdex.
//!
//! Строки [`crate::image_diagnostics`] — текст `vect-image` и rdex как есть
//! (`<где>: <код>: <фраза>`, `heap walk: <код> …`, `… (PE0070; …`). Группа —
//! по паре «где + код»: «где» — то, что стоит перед кодом, если код идёт в
//! форме `код: фраза` (`image load`, `relocation directory of Engine.dll at
//! 0x10000000`), иначе пусто, и группа — по коду. Строка без кода — своя
//! группа. Разбор по коду, без выбора по коду: новый код rdex попадает в
//! группу и получает уровень без правки здесь.
//!
//! **Уровень** — по реестру rdex через фасад: код `PE1xxx` из
//! `LoadNote::CODES` — послабление загрузчика Windows ([`DiagLevel::Info`]);
//! код `PE0xxx` — по строке реестра (`Refusal::registry_entry`): только
//! `Note` — `Info`, только `Refused` — [`DiagLevel::Error`], прочее —
//! [`DiagLevel::Warn`]. Код, которого реестр не знает, и строка без кода —
//! по своей таблице [`OWN_LEVELS`], иначе `Warn`: о неизвестном лучше
//! сказать громче. Отказ читателя семян целиком
//! ([`vect_image::SEEDS_REFUSED`]) — `Error` при любом коде.

#[cfg(test)]
mod tests;

use std::sync::OnceLock;

use rdex::facts::{LoadNote, Refusal, Severity};

use crate::{Db, ImageInput};

/// Уровень диагностики для показа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagLevel {
    /// Результат полон: послабление загрузчика или находка.
    Info,
    /// Результат неполон и сказано, чего нет.
    Warn,
    /// Читатель отказал целиком (директория не прочитана).
    Error,
}

impl DiagLevel {
    /// Все уровни по возрастанию.
    pub const ALL: [Self; 3] = [Self::Info, Self::Warn, Self::Error];

    /// Слово для текста, JSON и MCP (не переводится).
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Одна группа диагностик образа.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DiagGroup {
    pub level: DiagLevel,
    /// Код rdex (`PE1011`); `None` — строка без кода.
    pub code: Option<String>,
    /// Где: текст перед кодом (`image load`, `relocation directory of X at
    /// 0x…`); пусто — код не в форме `код: фраза` или строки без кода.
    pub context: String,
    /// О чём каждая строка (первое имя в обратных кавычках — секция,
    /// модуль), без повторов, в порядке строк; пусто — имён нет.
    pub subjects: Vec<String>,
    /// Строки группы как есть, в порядке образа.
    pub lines: Vec<String>,
    /// Что это значит для анализа — короткая фраза (своя таблица или имя
    /// кода в реестре rdex); `None` — одна строка говорит сама.
    pub meaning: Option<String>,
}

/// Сколько имён показывает [`DiagGroup::summary`].
const SUBJECTS_SHOWN: usize = 6;

impl DiagGroup {
    /// Сколько строк в группе.
    #[must_use]
    pub fn count(&self) -> usize {
        self.lines.len()
    }

    /// Одна строка о группе: у одиночной — сама строка; у группы — код,
    /// число, где и [`Self::detail`]:
    /// `PE1011 ×10 (image load): .text, .rdata, … — <смысл>`.
    #[must_use]
    pub fn summary(&self) -> String {
        if self.count() == 1 {
            return self.lines[0].clone();
        }
        let mut out = self.code.clone().unwrap_or_default();
        out.push_str(&format!(" ×{}", self.count()));
        if !self.context.is_empty() {
            out.push_str(&format!(" ({})", self.context));
        }
        out.push_str(": ");
        out.push_str(&self.detail());
        out
    }

    /// Группа без кода, числа и «где»: имена и что это значит
    /// (`.text, .rdata, … — <смысл>`); у одиночной — сама строка.
    #[must_use]
    pub fn detail(&self) -> String {
        if self.count() == 1 {
            return self.lines[0].clone();
        }
        let mut out = String::new();
        if !self.subjects.is_empty() {
            let shown: Vec<&str> =
                self.subjects.iter().take(SUBJECTS_SHOWN).map(String::as_str).collect();
            out.push_str(&shown.join(", "));
            if self.subjects.len() > SUBJECTS_SHOWN {
                out.push_str(&format!(", … +{}", self.subjects.len() - SUBJECTS_SHOWN));
            }
            out.push_str(" — ");
        }
        match &self.meaning {
            Some(m) => out.push_str(m),
            // Без своей фразы — первая строка группы образцом.
            None => out.push_str(&format!("first: {}", self.lines[0])),
        }
        out
    }
}

/// Счёт строк диагностики по уровням.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiagCounts {
    pub info: usize,
    pub warn: usize,
    pub error: usize,
    pub groups: usize,
}

impl DiagCounts {
    /// Всего строк.
    #[must_use]
    pub fn total(&self) -> usize {
        self.info + self.warn + self.error
    }

    /// Самый высокий уровень, что есть; `None` — диагностик нет.
    #[must_use]
    pub fn worst(&self) -> Option<DiagLevel> {
        [(self.error, DiagLevel::Error), (self.warn, DiagLevel::Warn), (self.info, DiagLevel::Info)]
            .into_iter()
            .find(|(n, _)| *n > 0)
            .map(|(_, l)| l)
    }

    /// `12 in 3 group(s): 10 info, 2 warn` — уровни с нулём не пишутся.
    #[must_use]
    pub fn text(&self) -> String {
        let mut parts = Vec::new();
        for (n, level) in [
            (self.error, DiagLevel::Error),
            (self.warn, DiagLevel::Warn),
            (self.info, DiagLevel::Info),
        ] {
            if n > 0 {
                parts.push(format!("{n} {}", level.key()));
            }
        }
        format!("{} in {} group(s): {}", self.total(), self.groups, parts.join(", "))
    }
}

/// Счёт по группам.
#[must_use]
pub fn diagnostic_counts(groups: &[DiagGroup]) -> DiagCounts {
    let mut c = DiagCounts { groups: groups.len(), ..DiagCounts::default() };
    for g in groups {
        let n = g.count();
        match g.level {
            DiagLevel::Info => c.info += n,
            DiagLevel::Warn => c.warn += n,
            DiagLevel::Error => c.error += n,
        }
    }
    c
}

/// Группы диагностик образа ([`crate::image_diagnostics`]) и, у PE, карты
/// данных образа ([`crate::data_map_diagnostics`], F21: `PE0244`…`PE0262` и
/// любой новый код rdex — тем же разбором, без выбора по коду) — см. модуль.
/// У PE запрос строит карту данных (раз на образ, общий memo с листингом и
/// MCP `data_map`); баннер листинга её не ждёт — он группирует только
/// [`crate::image_diagnostics`].
///
/// F22: у PE — и строки восстановления типов ([`crate::type_diagnostics`]:
/// `PE0046` `Degraded`, отказ rdex). Карта данных PE и так берёт типы
/// модуля, так что лишней работы нет.
#[salsa::tracked(returns(ref))]
pub fn image_diagnostic_groups(db: &dyn Db, img: ImageInput) -> Vec<DiagGroup> {
    let mut lines = crate::image_diagnostics(db, img).clone();
    lines.extend(crate::data_map_diagnostics(db, img).iter().cloned());
    lines.extend(crate::type_diagnostics(db, img).iter().cloned());
    group_diagnostics(&lines)
}

/// Строки → группы. Порядок: уровень по убыванию, внутри — по первой
/// строке группы в образе (тот же порядок на каждом прогоне).
#[must_use]
pub fn group_diagnostics(lines: &[String]) -> Vec<DiagGroup> {
    let mut groups: Vec<DiagGroup> = Vec::new();
    // Ключ → индекс группы; групп десятки, линейный поиск по ключу дешевле
    // таблицы с семенем и не зависит от порядка хеша.
    let mut keys: Vec<(String, Option<String>)> = Vec::new();
    for line in lines {
        let parsed = parse_line(line);
        let key = match &parsed.code {
            Some(code) => (parsed.context.clone(), Some(code.clone())),
            None => (line.clone(), None),
        };
        let at = match keys.iter().position(|k| *k == key) {
            Some(i) => i,
            None => {
                keys.push(key);
                groups.push(DiagGroup {
                    level: DiagLevel::Info,
                    code: parsed.code.clone(),
                    context: parsed.context.clone(),
                    subjects: Vec::new(),
                    lines: Vec::new(),
                    meaning: parsed.code.as_deref().and_then(meaning_of),
                });
                groups.len() - 1
            }
        };
        let g = &mut groups[at];
        // Уровень группы — самой громкой строки: отказ не прячется за
        // предупреждением с тем же кодом.
        g.level = g.level.max(level_of(parsed.code.as_deref(), line));
        if let Some(s) = subject_of(line)
            && !g.subjects.iter().any(|x| x == s)
        {
            g.subjects.push(s.to_owned());
        }
        g.lines.push(line.clone());
    }
    // Устойчивая сортировка: внутри уровня — порядок первой строки.
    groups.sort_by_key(|g| std::cmp::Reverse(g.level));
    groups
}

/// Уровень одной строки (тот же, что у её группы).
#[must_use]
pub fn diagnostic_level(line: &str) -> DiagLevel {
    level_of(parse_line(line).code.as_deref(), line)
}

struct Parsed {
    code: Option<String>,
    context: String,
}

/// Код rdex в строке (`PE` и четыре цифры, не часть слова) и «где» перед ним.
fn parse_line(line: &str) -> Parsed {
    let b = line.as_bytes();
    let mut i = 0;
    while let Some(off) = line[i..].find("PE") {
        let at = i + off;
        let end = at + 6;
        let digits = b.get(at + 2..end).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
        let left_ok = at == 0 || !b[at - 1].is_ascii_alphanumeric();
        let right_ok = b.get(end).is_none_or(|c| !c.is_ascii_alphanumeric());
        if digits && left_ok && right_ok {
            let code = line[at..end].to_owned();
            let context = if b.get(end) == Some(&b':') {
                line[..at].trim_end().trim_end_matches(':').trim_end().to_owned()
            } else {
                String::new()
            };
            return Parsed { code: Some(code), context };
        }
        i = at + 2;
    }
    Parsed { code: None, context: String::new() }
}

/// Первое имя в обратных кавычках (`` section `.text` ``).
fn subject_of(line: &str) -> Option<&str> {
    let start = line.find('`')? + 1;
    let len = line[start..].find('`')?;
    (len > 0).then(|| &line[start..start + len])
}

/// Коды `PE0001`..`PE0999` строками на весь процесс: `Refusal::new` хочет
/// `&'static str`, а код из текста — не он (одна аллокация на процесс).
fn registry_code(code: &str) -> Option<&'static str> {
    static CODES: OnceLock<Vec<&'static str>> = OnceLock::new();
    let n: usize = code.strip_prefix("PE0")?.parse().ok()?;
    let codes = CODES.get_or_init(|| {
        (0..1000).map(|i| &*Box::leak(format!("PE{i:04}").into_boxed_str())).collect()
    });
    codes.get(n).copied()
}

fn level_of(code: Option<&str>, line: &str) -> DiagLevel {
    // Читатель отказал целиком: код причины (если он есть) бывает и у
    // неполного ответа, а ответа здесь нет вовсе.
    if line.contains(vect_image::SEEDS_REFUSED) {
        return DiagLevel::Error;
    }
    if let Some(code) = code {
        if LoadNote::CODES.contains(&code) {
            return DiagLevel::Info;
        }
        if let Some(entry) =
            registry_code(code).and_then(|c| Refusal::note("", "", c).registry_entry())
        {
            let s = entry.severities;
            return if s.iter().all(|x| *x == Severity::Note) {
                DiagLevel::Info
            } else if s.iter().all(|x| *x == Severity::Refused) {
                DiagLevel::Error
            } else {
                DiagLevel::Warn
            };
        }
    }
    OWN_LEVELS.iter().find(|(part, _)| line.contains(part)).map_or(DiagLevel::Warn, |x| x.1)
}

/// Строки без кода реестра, уровень которых известен: часть строки →
/// уровень. Прочее без кода — `Warn`.
pub const OWN_LEVELS: &[(&str, DiagLevel)] = &[
    // Дамп: модуль без страниц заголовков прочитан с диска — rdex сверил
    // файл с записью дампа; результат полон (EXT-1).
    ("module(s) read from their image on disk", DiagLevel::Info),
    // R30.2 (FACTS 21): нагрузка записи каталога отладки только в файле
    // (`DebugPayload::FileOnly`, старые `NB10`) — загрузчик её не
    // отображает; ключ PDB берётся из прочих записей.
    ("is only in the file", DiagLevel::Info),
    // RGN-3: файл региона лежит в папке дампа — совет, не изъян образа;
    // ответ «база» сильнее имени файла — так велел пользователь.
    ("RGN0036:", DiagLevel::Info),
    ("RGN0037:", DiagLevel::Info),
    // F22: директория, которую rdex не читает для машины модуля: `.pdata`
    // PE32+ не AMD64 (ARM64; `PeExceptionError::UnsupportedMachine`), типы
    // не x86/AMD64 (`PeRttiError::UnsupportedMachine`). Не изъян модуля.
    (vect_image::NOT_THIS_MACHINE, DiagLevel::Info),
];

/// Свои фразы о смысле кода для анализа; иначе — общая фраза для
/// послаблений `PE1xxx` или имя кода в реестре rdex.
const OWN_MEANINGS: &[(&str, &str)] = &[
    (
        "PE1011",
        "SizeOfRawData not a multiple of the sector; mapped to the end of the sector, as the \
         loader does — analysis unaffected",
    ),
    // Q1 (владелец 2026-12-02): предупреждение, не отказ — семена прочитаны,
    // но funclet-ы функций с безымянным обработчиком могут отсутствовать.
    (
        "PE0032",
        "C++ handler coverage unknown — exception handlers without a name or a known code \
         shape; C++ funclet seeds of their functions may be missing",
    ),
];

fn meaning_of(code: &str) -> Option<String> {
    if let Some((_, m)) = OWN_MEANINGS.iter().find(|(c, _)| *c == code) {
        return Some((*m).to_owned());
    }
    if LoadNote::CODES.contains(&code) {
        return Some("accepted as the Windows loader accepts it — analysis unaffected".to_owned());
    }
    registry_code(code)
        .and_then(|c| Refusal::note("", "", c).registry_entry())
        .map(|e| e.name.to_owned())
}
