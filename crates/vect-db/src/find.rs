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
    /// Одни `??`: такой шаблон совпадает с каждым байтом кода.
    #[error("pattern has no concrete byte")]
    NoConcreteByte,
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
        if out.iter().all(Option::is_none) {
            return Err(PatternError::NoConcreteByte);
        }
        Ok(Self(out))
    }
}

/// Больше находок [`find_bytes`] не собирает: однобайтовый шаблон по
/// коду многомегабайтного образа дал бы миллионы адресов, а клиенту
/// нужны страницы по сотням.
pub const MAX_FIND_HITS: usize = 100_000;

/// Адреса совпадений `pattern` в исполняемых секциях `img` — по
/// возрастанию, с наложениями, не больше [`MAX_FIND_HITS`] (первые по
/// адресу).
///
/// Страница за страницей: совпадение засчитывается странице, *владеющей*
/// его первым байтом (`addr < page.end`), а хвост читается из её нахлёста
/// — поэтому совпадение через границу страниц находится ровно один раз.
/// `img` — как у [`PageSource`](crate::PageSource): страницы сегодня одни
/// на базу, и `img` здесь ради подписи, одинаковой с запросами.
pub fn find_bytes(db: &dyn Db, img: ImageInput, pattern: &Pattern) -> Vec<u64> {
    scan_code(db, img, pattern.len(), MAX_FIND_HITS, |w| pattern.matches(w))
}

/// Окна по `n` байт в исполняемых секциях — **из страниц** (патчи видны),
/// по возрастанию адреса; `pred` решает, находка ли окно. Не больше
/// `limit` находок — дальше не сканирует. Окно через границу страниц
/// любой длины собирается из соседних страниц (нахлёст — лишь быстрый путь).
pub(crate) fn scan_code(
    db: &dyn Db,
    img: ImageInput,
    n: usize,
    limit: usize,
    pred: impl Fn(&[u8]) -> bool,
) -> Vec<u64> {
    let mut out = Vec::new();
    if n == 0 || limit == 0 {
        return out;
    }
    let map = db.pages();
    let mut sections: Vec<(u64, u64)> = img
        .parsed(db)
        .sections()
        .iter()
        .filter(|s| s.executable)
        .map(|s| (s.start, s.end))
        .collect();
    // Таблица PE не обязана идти по адресу, а предел — «первые по адресу».
    sections.sort_unstable();
    let mut stitch: Vec<u8> = Vec::with_capacity(n);
    for (sec_start, sec_end) in sections {
        let mut at = sec_start;
        while at < sec_end {
            let Some(page) = map.page_at(at) else { break };
            let (start, end) = (page.start(db), page.end(db));
            let bytes = page.bytes(db);
            let owned = usize::try_from(end - start).map_or(bytes.len(), |o| o.min(bytes.len()));
            for off in 0..owned {
                let hit = match bytes.get(off..off + n) {
                    Some(w) => pred(w),
                    None => {
                        // Хвост длиннее нахлёста: добрать с соседних страниц.
                        stitch.clear();
                        stitch.extend_from_slice(&bytes[off..]);
                        let mut next = start + bytes.len() as u64;
                        while stitch.len() < n {
                            let Some(p) = map.page_at(next) else { break };
                            let pb = p.bytes(db);
                            let o = usize::try_from(next - p.start(db)).unwrap_or(usize::MAX);
                            let Some(rest) = pb.get(o..) else { break };
                            let take = (n - stitch.len()).min(rest.len());
                            if take == 0 {
                                break;
                            }
                            stitch.extend_from_slice(&rest[..take]);
                            next += take as u64;
                        }
                        stitch.len() == n && pred(&stitch)
                    }
                };
                if hit {
                    out.push(start + off as u64);
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
            at = end;
        }
    }
    out
}
