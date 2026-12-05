//! Модель текста C одного снимка: тело за баннером, начала строк, адрес
//! каждой строки (меньший из её спанов B4), обратная карта адрес → строка,
//! имена символов по спанам печати (C-SPAN, [`super::spans`]) и имена
//! вызываемых — запасной путь для имён без спана. Считается раз на снимок
//! функции (ключ — образ, RVA, номер снимка [`FunctionSnapshot::seq`]).

use super::spans;
use super::tokens::{block_state_after, is_ident};
use crate::view::FunctionSnapshot;

/// Строка начинается внутри `/* … */` (старший бит начала строки).
const IN_BLOCK: u32 = 1 << 31;
/// Строка без адреса (нет спана).
const NO_ADDR: u64 = u64::MAX;

/// Ключ модели: образ, RVA функции, номер снимка.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CKey {
    pub image_id: u64,
    pub rva: u64,
    pub seq: u64,
}

/// Модель текста C одного снимка (см. модуль).
#[derive(Debug, Default)]
pub(crate) struct CModel {
    pub key: Option<CKey>,
    /// Байт баннера в `snap.c` — тело начинается за ним.
    body_start: usize,
    /// Начала строк тела (от `body_start`), [`IN_BLOCK`] — бит строки,
    /// начатой внутри блочного комментария.
    starts: Vec<u32>,
    /// Первая строка печати диагностик (`  diagnostics:`).
    pub(super) diag_from: Option<u32>,
    /// Адрес строки — меньший из её спанов, [`NO_ADDR`] — нет спана.
    line_addr: Vec<u64>,
    /// `(адрес, строка)` по возрастанию — адрес → строка C.
    by_addr: Vec<(u64, u32)>,
    /// Имена вызываемых (перекрёстки снимка) → адрес, по имени: запасной
    /// путь для имён без спана.
    names: Vec<(Box<str>, u64)>,
    /// C-SPAN: имена символов по спанам печати.
    pub(super) symbols: spans::Symbols,
    /// `done = false` печати: разбор кончился раньше функции.
    pub partial: bool,
    /// Nothing is missing, but digits of floating-point numbers may differ.
    pub approximate: bool,
    pub truncated: Option<super::CTruncated>,
}

impl CModel {
    /// Модель снимка `snap` функции `addr`/`name` образа.
    #[must_use]
    pub(crate) fn new(key: CKey, snap: &FunctionSnapshot, addr: u64, name: &str) -> Self {
        let _prof = prof_core::profile_scope!("c_view::model");
        let c = snap.c.as_str();
        let mut body_start = 0usize;
        let mut banner = "";
        for _ in 0..snap.c_header_lines {
            match c[body_start..].find('\n') {
                Some(i) => {
                    if banner.is_empty() {
                        banner = &c[body_start..body_start + i];
                    }
                    body_start += i + 1;
                }
                None => {
                    body_start = c.len();
                    break;
                }
            }
        }
        let body = &c[body_start..];
        let mut starts = Vec::with_capacity(body.len() / 32 + 1);
        let mut diag_from = None;
        let mut in_block = false;
        let mut at = 0usize;
        while at < body.len() {
            let end = body[at..].find('\n').map_or(body.len(), |i| at + i);
            let line = &body[at..end];
            let n = starts.len() as u32;
            if diag_from.is_none() && line.starts_with("  diagnostics:") {
                diag_from = Some(n);
            }
            starts.push(at as u32 | if in_block { IN_BLOCK } else { 0 });
            in_block = block_state_after(line, in_block);
            at = end + 1;
        }
        let mut line_addr = vec![NO_ADDR; starts.len()];
        let mut by_addr = Vec::new();
        for span in &snap.spans {
            let Some(i) = (span.line as usize).checked_sub(1).filter(|&i| i < starts.len()) else {
                continue;
            };
            for &a in &span.addrs {
                line_addr[i] = line_addr[i].min(a);
                by_addr.push((a, i as u32));
            }
        }
        by_addr.sort_unstable();
        by_addr.dedup_by_key(|p| p.0);
        let mut names: Vec<(Box<str>, u64)> = snap
            .xrefs_to
            .iter()
            .chain(snap.xrefs_from.iter())
            .filter(|x| !x.name.is_empty())
            .map(|x| (x.name.as_str().into(), x.addr))
            .collect();
        if !name.is_empty() {
            names.push((name.into(), addr));
        }
        names.sort_unstable();
        names.dedup_by(|a, b| a.0 == b.0);
        let symbols = spans::Symbols::new(&snap.c_symbols, starts.len());
        Self {
            key: Some(key),
            body_start,
            starts,
            diag_from,
            line_addr,
            by_addr,
            names,
            symbols,
            partial: banner.ends_with("(partial)"),
            approximate: banner.ends_with("(approximate)"),
            truncated: snap.c_truncated,
        }
    }

    /// Строк тела.
    #[must_use]
    pub(crate) fn line_count(&self) -> usize {
        self.starts.len()
    }

    /// Тело текста C снимка (за баннером) — документ редактора.
    #[must_use]
    pub(crate) fn body<'a>(&self, c: &'a str) -> &'a str {
        c.get(self.body_start..).unwrap_or("")
    }

    /// Байт начала строки `i` в теле.
    #[must_use]
    pub(super) fn line_start(&self, i: usize) -> Option<usize> {
        self.starts.get(i).map(|&s| (s & !IN_BLOCK) as usize)
    }

    /// Текст строки `i` тела `body` (без перевода строки) и бит «внутри
    /// `/* */`».
    pub(super) fn line<'a>(&self, body: &'a str, i: usize) -> Option<(&'a str, bool)> {
        let s = *self.starts.get(i)?;
        let start = (s & !IN_BLOCK) as usize;
        let end = match self.starts.get(i + 1) {
            Some(&n) => (n & !IN_BLOCK) as usize - 1,
            None => body.len(),
        };
        let text = body.get(start..end.max(start))?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        Some((text.strip_suffix('\r').unwrap_or(text), s & IN_BLOCK != 0))
    }

    /// Строка `i` — печать диагностик (после `  diagnostics:`).
    #[must_use]
    pub(super) fn is_diagnostic(&self, i: usize) -> bool {
        self.diag_from.is_some_and(|d| i as u32 >= d)
    }

    /// Адрес строки `i` (меньший из спанов).
    #[must_use]
    pub(crate) fn line_addr(&self, i: usize) -> Option<u64> {
        self.line_addr.get(i).copied().filter(|&a| a != NO_ADDR)
    }

    /// Строка C, чей спан содержит `addr`, а без точного — строка
    /// ближайшего меньшего адреса функции.
    #[must_use]
    pub(crate) fn line_of_addr(&self, addr: u64) -> Option<usize> {
        let (lo, hi) = (self.by_addr.first()?.0, self.by_addr.last()?.0);
        if addr < lo || addr > hi.saturating_add(16) {
            return None;
        }
        let i = self.by_addr.partition_point(|p| p.0 <= addr);
        Some(self.by_addr[i.checked_sub(1)?].1 as usize)
    }

    /// Комментарий строки `i` — комментарий её инструкции: у строки есть
    /// адрес и это не печать диагностик.
    #[must_use]
    pub(crate) fn can_comment(&self, i: usize) -> bool {
        self.line_addr(i).is_some() && !self.is_diagnostic(i)
    }

    /// Байт, которые держит модель (замер памяти панели).
    #[must_use]
    #[cfg(test)]
    pub(crate) fn heap_bytes(&self) -> usize {
        use std::mem::size_of;
        self.starts.capacity() * 4
            + self.line_addr.capacity() * 8
            + self.by_addr.capacity() * size_of::<(u64, u32)>()
            + self.names.iter().map(|(n, _)| n.len() + size_of::<(Box<str>, u64)>()).sum::<usize>()
            + self.symbols.heap_bytes()
    }

    /// Имён символов со спаном печати.
    #[must_use]
    pub(crate) fn symbol_spans(&self) -> usize {
        self.symbols.len()
    }

    pub(super) fn name_addr(&self, name: &str) -> Option<u64> {
        let i = self.names.binary_search_by(|(n, _)| (**n).cmp(name)).ok()?;
        Some(self.names[i].1)
    }

    /// LST-1: ещё имена → адрес — имена для C вызываемых (`Foo::bar`,
    /// `TArray<int>::Add`), как их печатает текст C.
    #[must_use]
    pub(crate) fn with_names(mut self, more: impl IntoIterator<Item = (String, u64)>) -> Self {
        self.names.extend(more.into_iter().map(|(n, a)| (n.into_boxed_str(), a)));
        self.names.sort_unstable();
        self.names.dedup_by(|a, b| a.0 == b.0);
        self
    }

    /// Самое длинное известное имя, с которого начинается `text`, — длиннее
    /// токена `ident` (демангл с `<…>`, `~`, `operator=` токенайзер целиком
    /// не берёт). Имя кончается на границе слова.
    pub(super) fn longest_name_at(&self, text: &str, ident: usize) -> Option<(usize, u64)> {
        let head = &text[..ident];
        let start = self.names.partition_point(|(n, _)| **n < *head);
        self.names[start..]
            .iter()
            .take_while(|(n, _)| n.starts_with(head))
            .filter(|(n, _)| {
                n.len() > ident
                    && text.starts_with(&**n)
                    && !text.as_bytes().get(n.len()).is_some_and(|&c| is_ident(c))
            })
            .map(|(n, a)| (n.len(), *a))
            .max_by_key(|&(len, _)| len)
    }
}
