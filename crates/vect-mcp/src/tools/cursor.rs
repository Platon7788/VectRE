//! Курсор пагинации: непрозрачная строка из смещения и версии списка.
//!
//! Версия — число патчей слота на момент выдачи: после `patch` список
//! функций (и находок `find_bytes`) может стать другим, и курсор от прежней
//! версии отвергается — агент перечитывает с начала. `strings` от патча не
//! зависит, но курсор у него тот же: одно правило проще двух.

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

/// Курсор для страницы, начинающейся со смещения `offset`, при версии
/// списка `version`.
pub fn encode(offset: usize, version: u64) -> String {
    B64.encode(format!("{offset}:{version}"))
}

/// Смещение и версия из курсора; `Malformed` — не наш курсор.
pub fn decode(cursor: &str) -> Result<(usize, u64), CursorError> {
    let bad = || CursorError::Malformed(cursor.to_owned());
    let raw = B64.decode(cursor).map_err(|_| bad())?;
    let s = String::from_utf8(raw).map_err(|_| bad())?;
    let (offset, version) = s.split_once(':').ok_or_else(bad)?;
    Ok((offset.parse().map_err(|_| bad())?, version.parse().map_err(|_| bad())?))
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
    let offset = match cursor {
        None => 0,
        Some(c) => {
            let (offset, seen) = decode(c)?;
            if seen != version {
                return Err(CursorError::Stale);
            }
            if offset > items.len() {
                return Err(CursorError::PastEnd(offset));
            }
            offset
        }
    };
    let end = offset.saturating_add(limit).min(items.len());
    let next = (end < items.len()).then(|| encode(end, version));
    Ok((items[offset..end].to_vec(), next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_round_trips_and_garbage_is_malformed() {
        assert_eq!(decode(&encode(500, 3)), Ok((500, 3)));
        assert_eq!(decode(&encode(0, 0)), Ok((0, 0)));
        assert!(matches!(decode("not base64!"), Err(CursorError::Malformed(_))));
        assert!(matches!(decode(&B64.encode("12")), Err(CursorError::Malformed(_))));
        assert!(matches!(decode(&B64.encode("a:b")), Err(CursorError::Malformed(_))));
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
