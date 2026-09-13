//! Поиск байт по шаблону — по страницам базы, чтобы патчи были видны.
//!
//! Не запрос: результат зависит от шаблона, а шаблон — не вход базы. Поиск
//! идёт по исполняемым секциям, потому что страницы — это они; байты
//! берутся из `Page::bytes`, а не из `Image`, и потому [`patch`] виден
//! поиску сразу.
//!
//! [`patch`]: crate::patch

use std::str::FromStr;

use crate::{Db, HALO, ImageInput};

/// Шаблон байт: `Some(b)` — ровно `b`, `None` — любой байт.
///
/// Текстовая форма — токены через пробел: `??` или ровно две hex-цифры:
/// `"48 8b ?? 05"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern(Vec<Option<u8>>);

/// Почему текст не шаблон.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("empty pattern")]
    Empty,
    /// Токен, который не `??` и не две hex-цифры.
    #[error("bad token {0:?}: expected two hex digits or ??")]
    BadToken(String),
    /// Длиннее [`Pattern::MAX_LEN`]: совпадение через границу страницы
    /// видно только в нахлёсте, а нахлёст — `HALO` байт.
    #[error("pattern of {0} bytes is longer than {max} bytes", max = Pattern::MAX_LEN)]
    TooLong(usize),
}

impl Pattern {
    /// Наибольшая длина шаблона: `HALO + 1` — столько байт подряд
    /// гарантированно хранит одна страница от любого своего адреса, и
    /// совпадение, начавшееся на странице, целиком лежит в её байтах.
    pub const MAX_LEN: usize = HALO + 1;

    pub fn as_slice(&self) -> &[Option<u8>] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn matches(&self, window: &[u8]) -> bool {
        window.len() >= self.0.len()
            && self.0.iter().zip(window).all(|(p, b)| p.is_none_or(|p| p == *b))
    }
}

impl FromStr for Pattern {
    type Err = PatternError;

    fn from_str(s: &str) -> Result<Self, PatternError> {
        let mut out = Vec::new();
        for tok in s.split_whitespace() {
            if tok == "??" {
                out.push(None);
            } else if tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.push(Some(u8::from_str_radix(tok, 16).expect("two hex digits")));
            } else {
                return Err(PatternError::BadToken(tok.to_owned()));
            }
        }
        if out.is_empty() {
            return Err(PatternError::Empty);
        }
        if out.len() > Self::MAX_LEN {
            return Err(PatternError::TooLong(out.len()));
        }
        Ok(Self(out))
    }
}

/// Адреса всех совпадений `pattern` в исполняемых секциях `img` — по
/// возрастанию, с наложениями.
///
/// Страница за страницей: совпадение засчитывается странице, *владеющей*
/// его первым байтом (`addr < page.end`), а хвост читается из её нахлёста
/// — поэтому совпадение через границу страниц находится ровно один раз.
/// Секции идут в порядке таблицы образа, и он не обязан быть по адресу, —
/// поэтому находки сортируются перед возвратом, а не полагаются на обход.
/// `img` — как у [`PageSource`](crate::PageSource): страницы сегодня одни
/// на базу, и `img` здесь ради подписи, одинаковой с запросами.
pub fn find_bytes(db: &dyn Db, img: ImageInput, pattern: &Pattern) -> Vec<u64> {
    let mut out = Vec::new();
    let map = db.pages();
    for section in img.parsed(db).sections().iter().filter(|s| s.executable) {
        let mut at = section.start;
        while at < section.end {
            let Some(page) = map.page_at(at) else { break };
            let (start, end) = (page.start(db), page.end(db));
            let bytes = page.bytes(db);
            let owned = usize::try_from(end - start).expect("page fits in usize");
            for off in 0..owned.min(bytes.len()) {
                if pattern.matches(&bytes[off..]) {
                    out.push(start + off as u64);
                }
            }
            at = end;
        }
    }
    out.sort_unstable();
    out
}
