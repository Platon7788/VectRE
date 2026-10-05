//! Курсор пагинации: непрозрачная строка из места следующей страницы и
//! версии списка.
//!
//! Версия — число патчей слота (и смен seed'ов) на момент выдачи: после
//! `patch` список функций (и находок `find_bytes`) может стать другим, и
//! курсор от прежней версии отвергается — агент перечитывает с начала.
//! `strings` от патча не зависит, но курсор у него тот же: одно правило
//! проще двух.
//!
//! Курсор привязан к запросу, который его выдал (RV-H 33): инструмент,
//! образ и нормализованные аргументы, влияющие на список (`scope`, например
//! `find_bytes/img1/48 8b ?? 05`). Курсор чужого запроса — отказ с тем,
//! для чего он выдан: прежде смещение от `functions` молча листало
//! `strings`, а курсор одного образа — другой.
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
    #[error("limit must be at most {max}, got {got}", max = super::MAX_LIMIT)]
    LimitTooLarge { got: usize },
    #[error("cursor was issued for {issued}, not for {here}; start over without a cursor")]
    Foreign { issued: String, here: String },
}

/// Что несёт курсор.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    /// Чей курсор: инструмент, образ и аргументы, от которых зависит
    /// список (`functions/img1`, `strings/img1/min_len=5`).
    pub scope: String,
    /// Начало следующей страницы: смещение в списке или адрес скана.
    pub pos: u64,
    /// Версия списка при выдаче.
    pub version: u64,
    /// Итог первой страницы (`find_bytes`): число находок и «обрезано».
    pub total: Option<(usize, bool)>,
}

impl Cursor {
    pub fn at(scope: &str, pos: u64, version: u64) -> Self {
        Self { scope: scope.to_owned(), pos, version, total: None }
    }

    /// Непрозрачная строка курсора.
    pub fn encode(&self) -> String {
        let total = match self.total {
            Some((n, truncated)) => format!("{n}{}", if truncated { "+" } else { "" }),
            None => "-".to_owned(),
        };
        B64.encode(format!("{}:{}:{total}:{}", self.pos, self.version, self.scope))
    }

    /// Курсор из строки; `Malformed` — не наш курсор.
    pub fn decode(cursor: &str) -> Result<Self, CursorError> {
        let bad = || CursorError::Malformed(cursor.to_owned());
        let raw = B64.decode(cursor).map_err(|_| bad())?;
        let s = String::from_utf8(raw).map_err(|_| bad())?;
        // Область — последней: в аргументах бывает `:`.
        let mut parts = s.splitn(4, ':');
        let (Some(pos), Some(version), Some(total), Some(scope)) =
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
            scope: scope.to_owned(),
            pos: pos.parse().map_err(|_| bad())?,
            version: version.parse().map_err(|_| bad())?,
            total,
        })
    }

    /// Курсор из аргумента инструмента с областью `scope` при версии списка
    /// `version`: `None` — первая страница; курсор другой области —
    /// [`CursorError::Foreign`], другой версии — [`CursorError::Stale`].
    pub fn resume(
        cursor: Option<&str>,
        scope: &str,
        version: u64,
    ) -> Result<Option<Self>, CursorError> {
        let Some(c) = cursor else { return Ok(None) };
        let c = Self::decode(c)?;
        if c.scope != scope {
            return Err(CursorError::Foreign { issued: c.scope, here: scope.to_owned() });
        }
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
    scope: &str,
    limit: usize,
    version: u64,
) -> Result<(Vec<T>, Option<String>), CursorError> {
    if limit == 0 {
        return Err(CursorError::ZeroLimit);
    }
    let offset = match Cursor::resume(cursor, scope, version)? {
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
    let next = (end < items.len()).then(|| Cursor::at(scope, end as u64, version).encode());
    Ok((items[offset..end].to_vec(), next))
}

/// Область курсора ([`cursor::Cursor::scope`]): инструмент, образ и
/// аргументы, от которых зависит список.
pub(super) fn scope_of(tool: &str, image: &str, args: &str) -> String {
    if args.is_empty() { format!("{tool}/{image}") } else { format!("{tool}/{image}/{args}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: &str = "functions/img1";

    fn encode(offset: u64, version: u64) -> String {
        Cursor::at(HERE, offset, version).encode()
    }

    #[test]
    fn a_cursor_round_trips_and_garbage_is_malformed() {
        assert_eq!(Cursor::decode(&encode(500, 3)), Ok(Cursor::at(HERE, 500, 3)));
        assert_eq!(Cursor::decode(&encode(0, 0)), Ok(Cursor::at(HERE, 0, 0)));
        let totalled = Cursor {
            scope: "find_bytes/img2/48 8b ?? 05".to_owned(),
            pos: 0x1400_0100,
            version: 2,
            total: Some((100_000, true)),
        };
        assert_eq!(Cursor::decode(&totalled.encode()), Ok(totalled.clone()));
        let exact = Cursor { total: Some((7, false)), scope: "a:b".to_owned(), ..totalled };
        assert_eq!(Cursor::decode(&exact.encode()), Ok(exact));
        assert!(matches!(Cursor::decode("not base64!"), Err(CursorError::Malformed(_))));
        assert!(matches!(Cursor::decode(&B64.encode("12")), Err(CursorError::Malformed(_))));
        assert!(matches!(Cursor::decode(&B64.encode("a:b:-:x")), Err(CursorError::Malformed(_))));
        assert!(matches!(Cursor::decode(&B64.encode("1:2:x:x")), Err(CursorError::Malformed(_))));
        assert!(matches!(Cursor::decode(&B64.encode("1:2:-")), Err(CursorError::Malformed(_))));
    }

    #[test]
    fn pages_walk_the_list_and_a_foreign_version_is_stale() {
        let items: Vec<u32> = (0..7).collect();
        let (first, next) = page(&items, None, HERE, 3, 1).unwrap();
        assert_eq!(first, [0, 1, 2]);
        let (second, next) = page(&items, next.as_deref(), HERE, 3, 1).unwrap();
        assert_eq!(second, [3, 4, 5]);
        let (third, next) = page(&items, next.as_deref(), HERE, 3, 1).unwrap();
        assert_eq!(third, [6]);
        assert_eq!(next, None);

        let (all, next) = page(&items, None, HERE, 100, 1).unwrap();
        assert_eq!(all.len(), 7);
        assert_eq!(next, None);

        assert_eq!(page(&items, Some(&encode(3, 0)), HERE, 3, 1), Err(CursorError::Stale));
        assert_eq!(page(&items, Some(&encode(8, 1)), HERE, 3, 1), Err(CursorError::PastEnd(8)));
        // Смещение ровно в конец — пустая последняя страница, не ошибка.
        assert_eq!(page(&items, Some(&encode(7, 1)), HERE, 3, 1), Ok((vec![], None)));
    }

    /// RV-H 33: курсор другого инструмента, образа или аргументов — отказ
    /// с тем, для чего он выдан, а не чужая страница.
    #[test]
    fn a_cursor_of_another_query_is_refused() {
        let items: Vec<u32> = (0..7).collect();
        let (_, next) = page(&items, None, HERE, 3, 1).unwrap();
        for other in ["strings/img1/min_len=5", "functions/img2", "find_bytes/img1/48 8b"] {
            let e = page(&items, next.as_deref(), other, 3, 1).unwrap_err();
            assert_eq!(
                e,
                CursorError::Foreign { issued: HERE.to_owned(), here: other.to_owned() },
                "{other}"
            );
            assert!(e.to_string().starts_with("cursor was issued for functions/img1, not for "));
        }
    }

    #[test]
    fn a_zero_limit_is_refused_instead_of_looping() {
        let items: Vec<u32> = (0..7).collect();
        assert_eq!(page(&items, None, HERE, 0, 1), Err(CursorError::ZeroLimit));
        assert_eq!(page(&items, Some(&encode(3, 1)), HERE, 0, 1), Err(CursorError::ZeroLimit));
        assert_eq!(CursorError::ZeroLimit.to_string(), "limit must be at least 1, got 0");
    }
}
