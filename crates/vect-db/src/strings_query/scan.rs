//! Сканер строк по байтам отрезка (STR-1, дизайн 2026-10-05 §6.3).
//!
//! Скан находит только строки **с терминатором** и с **выравниванием своего
//! вида**: без этого любые 4 печатных байта таблицы или кода — «строка»
//! (F17, §6.1). Строки в коде, короткие и с иероглифами без каны — по
//! ссылке из кода (STR-2, `by_ref`), не здесь.
//!
//! - **8-битный проход:** печатные ASCII и `\t \n \r`, плюс корректные
//!   многобайтные UTF-8 (без overlong, суррогатов, выше U+10FFFF), конец —
//!   `\0`. Есть хоть одна многобайтная — [`StringKind::Utf8`], иначе
//!   [`StringKind::Ascii`]. Байт 0x80–0xFF вне UTF-8 (ANSI-кодовые
//!   страницы) рвёт строку — его разбирает проход ANSI.
//! - **UTF-16:** только чётные адреса, конец — `0x0000`, суррогатные пары
//!   собираются. Байты читаются и как LE, и как BE; одни и те же байты
//!   латиницы в «чужом» порядке — правдоподобный CJK (`N\0` → U+4E00), так
//!   что BE принимается только целиком ASCII и только там, где он ASCII
//!   больше, чем LE; латиница LE со сдвигом на байт (U+XX00 подряд) — шум.
//! - **UTF-32LE:** адреса кратны 4, конец — `0x00000000`.
//!
//! Что считать текстом — `plausible` ([`Rules::SCAN`]).

use super::plausible::{
    Rules, ascii_pair, ascii_share, ascii_text, byte_poor_ideographs, narrow_pairs, plausible,
    shifted_ascii, text_char,
};
use super::{FoundString, MIN_LEN, StringKind};

/// Байт отрезка `bytes` под индексом `i`; за концом — ноль, если за отрезком
/// идут нули (`zero_after`), иначе нет байта.
pub(super) fn at(bytes: &[u8], zero_after: bool, i: usize) -> Option<u8> {
    match bytes.get(i) {
        Some(&b) => Some(b),
        None if zero_after => Some(0),
        None => None,
    }
}

/// Длина корректной многобайтной UTF-8 последовательности с `i` (2–4) и её
/// символ; `None` — не UTF-8.
pub(super) fn utf8_seq(bytes: &[u8], i: usize) -> Option<(usize, char)> {
    let b0 = *bytes.get(i)?;
    let n = match b0 {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    let seq = bytes.get(i..i + n)?;
    let c = std::str::from_utf8(seq).ok()?.chars().next()?;
    Some((n, c))
}

/// 8-битный проход: ASCII и UTF-8 с терминатором `\0`.
pub(super) fn scan_8bit(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let (mut chars, mut multi) = (0usize, false);
        loop {
            match bytes.get(i) {
                Some(&b) if ascii_text(b) => {
                    i += 1;
                    chars += 1;
                }
                Some(&b) if b >= 0x80 => match utf8_seq(bytes, i) {
                    Some((n, c)) if text_char(c) => {
                        i += n;
                        chars += 1;
                        multi = true;
                    }
                    _ => break,
                },
                _ => break,
            }
        }
        if chars == 0 {
            i += 1;
            continue;
        }
        let terminated = at(bytes, zero_after, i) == Some(0);
        if terminated && chars >= MIN_LEN {
            // Только проверенные UTF-8 последовательности и ASCII.
            let text = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            if !multi || plausible(&text, false, &Rules::SCAN) {
                out.push(FoundString {
                    addr: base + start as u64,
                    kind: if multi { StringKind::Utf8 } else { StringKind::Ascii },
                    bytes: (i - start) as u32,
                    text,
                });
            }
        }
        // Конец строки — не её середина: следующий поиск с байта за ней.
        i = i.max(start + 1);
    }
}

/// Декодер 16-битных единиц: LE или BE.
fn unit16(bytes: &[u8], zero_after: bool, i: usize, be: bool) -> Option<u16> {
    let (a, b) = (at(bytes, zero_after, i)?, at(bytes, zero_after, i + 1)?);
    Some(if be { u16::from_be_bytes([a, b]) } else { u16::from_le_bytes([a, b]) })
}

/// Итог попытки прочесть строку с позиции: строка (текст и байты без
/// терминатора) или сколько байт можно пропустить — до единицы, на которой
/// текст оборвался. Пропуск держит скан линейным: длинный текст без
/// терминатора не перечитывается с каждой следующей единицы.
pub(super) enum Try {
    Found(String, usize),
    Skip(usize),
}

/// Строка UTF-16 с `i` в одном порядке байт по правилам `r`.
pub(super) fn utf16_at(bytes: &[u8], zero_after: bool, i: usize, be: bool, r: &Rules) -> Try {
    let mut text = String::new();
    let mut j = i;
    loop {
        let Some(u) = unit16(bytes, zero_after, j, be) else {
            return Try::Skip((j - i).max(2));
        };
        if u == 0 {
            break;
        }
        let pair = (0xD800..0xDC00).contains(&u);
        let c = if pair {
            match unit16(bytes, zero_after, j + 2, be) {
                Some(lo) if (0xDC00..0xE000).contains(&lo) => char::from_u32(
                    0x10000 + ((u32::from(u) - 0xD800) << 10) + (u32::from(lo) - 0xDC00),
                ),
                _ => None,
            }
        } else {
            char::from_u32(u32::from(u))
        };
        match c.filter(|&c| text_char(c)) {
            Some(c) => {
                text.push(c);
                j += if pair { 4 } else { 2 };
            }
            None => return Try::Skip((j - i).max(2)),
        }
    }
    let n = j - i;
    // Строка, где ASCII большинство, с не-ASCII головой — хвост узкого текста,
    // приклеенный к широкой (`"abc\0"` перед `L"C:\…"` читается
    // `L"扡cC:\…"`): не принять, а перечитать с настоящего начала. Голова —
    // сплошь пары печатных байт: следующая ASCII-единица — последний знак
    // узкой строки и её NUL (`c\0`), её тоже за голову.
    // Начало, данное ссылкой, не перечитывается.
    if !r.anchored
        && let Some(skip) = narrow_head(&text, be, true)
    {
        return Try::Skip(skip);
    }
    if text.chars().count() >= r.min_len
        && plausible(&text, true, r)
        && !shifted_ascii(&text)
        && !narrow_pairs(&text)
        && !byte_poor_ideographs(&text)
    {
        Try::Found(text, n)
    } else if !r.anchored
        && let Some(skip) = narrow_head(&text, be, false)
    {
        // Неправдоподобный текст с той же головой из хвоста узкой строки
        // (`"abc\0"` перед тамильской `L"…"` читается `扡c` + тамильский) —
        // перечитать с конца головы, а не пропустить всё прочитанное.
        Try::Skip(skip)
    } else {
        Try::Skip(n + 2)
    }
}

/// Единица с `j` — знак текста вне суррогатов (не ноль): из такой цепочки
/// чтение с любой её единицы идёт до той же точки обрыва.
fn plain_text_unit(bytes: &[u8], zero_after: bool, j: usize, be: bool) -> bool {
    unit16(bytes, zero_after, j, be).is_some_and(|u| {
        u != 0 && !(0xD800..0xE000).contains(&u) && char::from_u32(u.into()).is_some_and(text_char)
    })
}

/// Конец «мёртвого» отрезка одного порядка байт: `utf16_at` с `i` оборвал
/// текст через `k` байт на не-тексте, и все единицы до обрыва — простые знаки
/// (без суррогатов). Тогда чтение с любой единицы `[i, i + k)` оборвётся там
/// же: `Skip` до той же точки, и читать заново не нужно. `None` — обрыв не
/// такой (терминатор, правдоподобие, голова узкой строки).
fn dead_end(bytes: &[u8], zero_after: bool, i: usize, k: usize, be: bool) -> Option<usize> {
    let end = i + k;
    let broke = !plain_text_unit(bytes, zero_after, end, be)
        && unit16(bytes, zero_after, end, be) != Some(0);
    (broke && (i..end).step_by(2).all(|j| plain_text_unit(bytes, zero_after, j, be))).then_some(end)
}

/// UTF-16LE/BE по чётным адресам. `base` — адрес `bytes[0]`.
///
/// Линеен: обрыв одного порядка байт на длинном отрезке «знаков» (код,
/// таблицы читаются как CJK) запоминается ([`dead_end`]), и с каждой
/// следующей единицы того же отрезка он не перечитывается — пропуск другого
/// порядка мог быть короче, и прежде скан шёл по 2 байта, читая отрезок
/// заново (на секции кода в 848 КиБ — 3,4 с, на папке дампа — часы).
pub(super) fn scan_utf16(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    let mut i = usize::from(!base.is_multiple_of(2));
    let (mut dead_le, mut dead_be) = (0usize, 0usize);
    while i + 1 < bytes.len() {
        let read = |be: bool, dead: &mut usize| {
            if i < *dead {
                return Try::Skip(*dead - i);
            }
            let r = utf16_at(bytes, zero_after, i, be, &Rules::SCAN);
            if let Try::Skip(k) = r
                && k > 2
                && let Some(end) = dead_end(bytes, zero_after, i, k, be)
            {
                *dead = end;
            }
            r
        };
        let le = read(false, &mut dead_le);
        let be = read(true, &mut dead_be);
        // Перед BE — ноль (терминатор прошлой строки, выравнивание) или
        // начало отрезка: LE со сдвигом на байт и есть BE по чётному адресу
        // (`N\0o\0t\0e\0` с нечётного — `\0o\0t\0e…` с чётного), но перед ней
        // стоит буква, а не ноль. BE скана — только целиком ASCII: настоящие
        // BE-строки в образах Windows редки, а байты LE в обратном порядке
        // читаются правдоподобными «буквами»; BE не латиницей — по ссылке.
        let be_start = i == 0 || bytes[i - 1] == 0;
        let pick = match (le, be) {
            (Try::Found(l, _), Try::Found(b, bn))
                if be_start && b.is_ascii() && ascii_share(&b) > ascii_share(&l) =>
            {
                Ok((b, bn, StringKind::Utf16Be))
            }
            (Try::Found(l, ln), _) => Ok((l, ln, StringKind::Utf16Le)),
            (Try::Skip(_), Try::Found(b, bn)) if be_start && b.is_ascii() => {
                Ok((b, bn, StringKind::Utf16Be))
            }
            (Try::Skip(a), Try::Found(..)) => Err(a.max(2) & !1),
            // Обрыв в одном порядке — не обрыв в другом: пропуск до
            // ближнего из двух, чётный.
            (Try::Skip(a), Try::Skip(b)) => Err(a.min(b).max(2) & !1),
        };
        match pick {
            Ok((text, n, kind)) => {
                out.push(FoundString { addr: base + i as u64, kind, bytes: n as u32, text });
                // За строкой и её терминатором.
                i += n + 2;
            }
            Err(skip) => i += skip,
        }
    }
}

/// Текст UTF-32LE с `i` до терминатора и его байты без терминатора;
/// `None` — текст оборвался раньше (байт за концом — `Err` с длиной до
/// обрыва, чтобы скан не перечитывал его с каждой единицы).
pub(super) fn utf32_text(
    bytes: &[u8],
    zero_after: bool,
    i: usize,
) -> Result<(String, usize), usize> {
    let unit = |j: usize| -> Option<u32> {
        let mut b = [0u8; 4];
        for (k, slot) in b.iter_mut().enumerate() {
            *slot = at(bytes, zero_after, j + k)?;
        }
        Some(u32::from_le_bytes(b))
    };
    let (mut j, mut text) = (i, String::new());
    loop {
        match unit(j) {
            Some(0) => return Ok((text, j - i)),
            Some(u) => match char::from_u32(u).filter(|&c| text_char(c)) {
                Some(c) => {
                    text.push(c);
                    j += 4;
                }
                None => return Err(j - i),
            },
            None => return Err(j - i),
        }
    }
}

/// UTF-32LE по адресам, кратным 4.
pub(super) fn scan_utf32(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    let mut i = ((4 - base % 4) % 4) as usize;
    while i + 3 < bytes.len() {
        let n = match utf32_text(bytes, zero_after, i) {
            Ok((text, n)) => {
                if text.chars().count() >= MIN_LEN
                    && plausible(&text, true, &Rules::SCAN)
                    && !byte_poor_ideographs(&text)
                {
                    out.push(FoundString {
                        addr: base + i as u64,
                        kind: StringKind::Utf32Le,
                        bytes: n as u32,
                        text,
                    });
                }
                n
            }
            Err(n) => n,
        };
        // Обрыв или терминатор — с единицы за ними: текст без конца не
        // перечитывается.
        i += n + 4;
    }
}

/// Спор толкований одних байт, затем «один диапазон — одна строка»:
///
/// 1. Широкая строка, где ASCII **не** большинство, на байтах найденной
///    8-битной — та же узкая строка, прочитанная парами (`(n` → `渨`): ASCII
///    в данных несравнимо чаще, побеждает 8-битная. (Хвост узкой строки,
///    приклеенный к широкой, отрезает уже сканер — `utf16_at`.)
///    Кроме письмён, у которых старший байт единицы — табуляция, перевод
///    строки или возврат каретки (деванагари, бенгальский — `0x09`,
///    гурмукхи и гуджарати — `0x0A`, малаялам и сингальский — `0x0D`): их
///    узкое прочтение — мусор через байт (`9`, TAB, `?`, TAB, …), и
///    правдоподобная широкая строка побеждает.
/// 2. [`drop_contained`].
pub(super) fn resolve(v: &mut Vec<FoundString>) {
    let mut narrow: Vec<(u64, u64)> = v
        .iter()
        .filter(|s| s.kind.unit() == 1)
        .map(|s| (s.addr, s.addr + u64::from(s.bytes)))
        .collect();
    narrow.sort_unstable();
    // 8-битные строки не пересекаются друг с другом (один проход по отрезку):
    // с `[lo, hi)` может пересечься только последняя из начавшихся до `hi`.
    let overlaps = |lo: u64, hi: u64| {
        let i = narrow.partition_point(|&(a, _)| a < hi);
        i > 0 && narrow[i - 1].1 > lo
    };
    v.retain(|s| {
        s.kind.unit() == 1
            || ascii_share(&s.text) >= 500
            || control_high(s)
            || !overlaps(s.addr, s.addr + u64::from(s.bytes))
    });
    drop_contained(v);
}

/// Широкая строка UTF-16LE, у каждой не-ASCII единицы которой старший байт
/// — `0x09`, `0x0A` или `0x0D` (см. [`resolve`]).
fn control_high(s: &FoundString) -> bool {
    let mut any = false;
    s.kind == StringKind::Utf16Le
        && s.text.chars().filter(|c| !c.is_ascii()).all(|c| {
            any = true;
            matches!(u32::from(c) >> 8, 0x09 | 0x0A | 0x0D)
        })
        && any
}

/// Байт не-ASCII головы широкой строки, где ASCII большинство (см.
/// `utf16_at`); `None` — головы нет или строка не такая.
fn narrow_head(text: &str, be: bool, ascii_majority: bool) -> Option<usize> {
    if ascii_majority && ascii_share(text) < 500 {
        return None;
    }
    // Голова — только пары печатных байт: `©` в «© 2024» — часть строки.
    let head = text.find(|c: char| c.is_ascii()).filter(|&h| h > 0)?;
    if !text[..head].chars().all(ascii_pair) || text[head..].chars().count() <= MIN_LEN {
        return None;
    }
    let head = head + 1;
    let kind = if be { StringKind::Utf16Be } else { StringKind::Utf16Le };
    Some(kind.encode(&text[..head]).len())
}

/// Один диапазон байт — одна строка: строка, целиком лежащая внутри более
/// длинной (по байтам), выпадает. `v` — по возрастанию адреса.
pub(super) fn drop_contained(v: &mut Vec<FoundString>) {
    v.sort_by(|a, b| a.addr.cmp(&b.addr).then(b.bytes.cmp(&a.bytes)));
    let mut out: Vec<FoundString> = Vec::with_capacity(v.len());
    let mut reach = 0u64;
    for s in v.drain(..) {
        let end = s.addr + u64::from(s.bytes);
        if !out.is_empty() && end <= reach {
            continue;
        }
        reach = reach.max(end);
        out.push(s);
    }
    *v = out;
}
