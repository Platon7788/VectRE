//! Курсор пагинации: непрозрачная строка из места следующей страницы и
//! версии списка.
//!
//! Версия — число патчей слота (и смен seed'ов) на момент выдачи: после
//! `patch` список функций (и находок `find_bytes`) может стать другим, и
//! курсор от прежней версии отвергается — агент перечитывает с начала.
//! `strings` от патча не зависит, но курсор у него тот же: одно правило
//! проще двух.
//!
//! Место — смещение в списке (`functions`, `strings`) или адрес, с
//! которого `find_bytes` продолжает скан (RV-H 22: страница не сканирует
//! образ заново). Итог, посчитанный первой страницей `find_bytes` (число
//! находок и «обрезано»), едет в курсоре: следующие страницы его не
//! пересчитывают.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

/// Почему курсор не принят. Текст — в `invalid_params`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CursorError {
    #[error("bad cursor: {0:?}")]
    Malformed(String),
    #[error("stale cursor: the image was patched since it was issued; start over without a cursor")]
    Stale,
    #[error("bad cursor: offset {0} is past the end of the list")]
    PastEnd(usize),
    #[error("limit must be at least 1, got 0")]
    ZeroLimit,
}

/// Что несёт курсор.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    /// Начало следующей страницы: смещение в списке или адрес скана.
    pub pos: u64,
    /// Версия списка при выдаче.
    pub version: u64,
    /// Итог первой страницы (`find_bytes`): число находок и «обрезано».
    pub total: Option<(usize, bool)>,
}

impl Cursor {
    pub fn at(pos: u64, version: u64) -> Self {
        Self { pos, version, total: None }
    }

    /// Непрозрачная строка курсора.
    pub fn encode(&self) -> String {
        let total = match self.total {
            Some((n, truncated)) => format!("{n}{}", if truncated { "+" } else { "" }),
            None => "-".to_owned(),
        };
        B64.encode(format!("{}:{}:{total}", self.pos, self.version))
    }

    /// Курсор из строки; `Malformed` — не наш курсор.
    pub fn decode(cursor: &str) -> Result<Self, CursorError> {
        let bad = || CursorError::Malformed(cursor.to_owned());
        let raw = B64.decode(cursor).map_err(|_| bad())?;
        let s = String::from_utf8(raw).map_err(|_| bad())?;
        let mut parts = s.split(':');
        let (Some(pos), Some(version), Some(total), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad());
        };
        let total = match total {
            "-" => None,
            t => {
                let (n, truncated) = match t.strip_suffix('+') {
                    Some(n) => (n, true),
                    None => (t, false),
                };
                Some((n.parse().map_err(|_| bad())?, truncated))
            }
        };
        Ok(Self {
            pos: pos.parse().map_err(|_| bad())?,
            version: version.parse().map_err(|_| bad())?,
            total,
        })
    }

    /// Курсор из аргумента инструмента при версии списка `version`:
    /// `None` — первая страница; курсор другой версии —
    /// [`CursorError::Stale`].
    pub fn resume(cursor: Option<&str>, version: u64) -> Result<Option<Self>, CursorError> {
        let Some(c) = cursor else { return Ok(None) };
        let c = Self::decode(c)?;
        if c.version != version {
            return Err(CursorError::Stale);
        }
        Ok(Some(c))
    }
}

/// Страница списка `items`: элементы `[offset, offset + limit)` и курсор
/// следующей страницы, если она есть. Без курсора — с начала; курсор
/// другой версии — [`CursorError::Stale`]; `limit == 0` —
/// [`CursorError::ZeroLimit`]: пустая страница с курсором на то же место
/// — петля для клиента, идущего по `next_cursor`.
pub fn page<T: Clone>(
    items: &[T],
    cursor: Option<&str>,
    limit: usize,
    version: u64,
) -> Result<(Vec<T>, Option<String>), CursorError> {
    if limit == 0 {
        return Err(CursorError::ZeroLimit);
    }
    let offset = match Cursor::resume(cursor, version)? {
        None => 0,
        Some(c) => {
            let offset = usize::try_from(c.pos).unwrap_or(usize::MAX);
            if offset > items.len() {
                return Err(CursorError::PastEnd(offset));
            }
            offset
        }
    };
    let end = offset.saturating_add(limit).min(items.len());
    let next = (end < items.len()).then(|| Cursor::at(end as u64, version).encode());
    Ok((items[offset..end].to_vec(), next))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(offset: u64, version: u64) -> String {
        Cursor::at(offset, version).encode()
    }

    #[test]
    fn a_cursor_round_trips_and_garbage_is_malformed() {
        assert_eq!(Cursor::decode(&encode(500, 3)), Ok(Cursor::at(500, 3)));
        assert_eq!(Cursor::decode(&encode(0, 0)), Ok(Cursor::at(0, 0)));
        let totalled = Cursor { pos: 0x1400_0100, version: 2, total: Some((100_000, true)) };
        assert_eq!(Cursor::decode(&totalled.encode()), Ok(totalled));
        let exact = Cursor { total: Some((7, false)), ..totalled };
        assert_eq!(Cursor::decode(&exact.encode()), Ok(exact));
        assert!(matches!(Cursor::decode("not base64!"), Err(CursorError::Malformed(_))));
        assert!(matches!(Cursor::decode(&B64.encode("12")), Err(CursorError::Malformed(_))));
        assert!(matches!(Cursor::decode(&B64.encode("a:b:-")), Err(CursorError::Malformed(_))));
        assert!(matches!(Cursor::decode(&B64.encode("1:2:x")), Err(CursorError::Malformed(_))));
        assert!(matches!(Cursor::decode(&B64.encode("1:2:-:3")), Err(CursorError::Malformed(_))));
    }

    #[test]
    fn pages_walk_the_list_and_a_foreign_version_is_stale() {
        let items: Vec<u32> = (0..7).collect();
        let (first, next) = page(&items, None, 3, 1).unwrap();
        assert_eq!(first, [0, 1, 2]);
        let (second, next) = page(&items, next.as_deref(), 3, 1).unwrap();
        assert_eq!(second, [3, 4, 5]);
        let (third, next) = page(&items, next.as_deref(), 3, 1).unwrap();
        assert_eq!(third, [6]);
        assert_eq!(next, None);

        let (all, next) = page(&items, None, 100, 1).unwrap();
        assert_eq!(all.len(), 7);
        assert_eq!(next, None);

        assert_eq!(page(&items, Some(&encode(3, 0)), 3, 1), Err(CursorError::Stale));
        assert_eq!(page(&items, Some(&encode(8, 1)), 3, 1), Err(CursorError::PastEnd(8)));
        // Смещение ровно в конец — пустая последняя страница, не ошибка.
        assert_eq!(page(&items, Some(&encode(7, 1)), 3, 1), Ok((vec![], None)));
    }

    #[test]
    fn a_zero_limit_is_refused_instead_of_looping() {
        let items: Vec<u32> = (0..7).collect();
        assert_eq!(page(&items, None, 0, 1), Err(CursorError::ZeroLimit));
        assert_eq!(page(&items, Some(&encode(3, 1)), 0, 1), Err(CursorError::ZeroLimit));
        assert_eq!(CursorError::ZeroLimit.to_string(), "limit must be at least 1, got 0");
    }
}
