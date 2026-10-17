//! Сканер строк по байтам отрезка (STR-1, дизайн 2026-10-05 §6.3).
//!
//! Скан находит только строки **с терминатором** и с **выравниванием своего
//! вида**: без этого любые 4 печатных байта таблицы или кода — «строка»
//! (F17, §6.1). Строки без терминатора и в коде — по ссылке из кода
//! (STR-2), не здесь.
//!
//! - **8-битный проход:** печатные ASCII и `\t \n \r`, плюс корректные
//!   многобайтные UTF-8 (без overlong, суррогатов, выше U+10FFFF), конец —
//!   `\0`. Есть хоть одна многобайтная — [`StringKind::Utf8`], иначе
//!   [`StringKind::Ascii`]. Байт 0x80–0xFF вне UTF-8 (ANSI-кодовые
//!   страницы) рвёт строку — STR-2.
//! - **UTF-16:** только чётные адреса, конец — `0x0000`, суррогатные пары
//!   собираются. Байты читаются и как LE, и как BE; одни и те же байты
//!   латиницы в «чужом» порядке — правдоподобный CJK (`N\0` → U+4E00), так
//!   что BE принимается только целиком ASCII и только там, где он ASCII
//!   больше, чем LE; латиница LE со сдвигом на байт (U+XX00 подряд) — шум.
//! - **UTF-32LE:** адреса кратны 4, конец — `0x00000000`.
//!
//! Символ «текстовый»: не управляющий (кроме `\t \n \r`), не суррогат, не
//! из частной области и не «нехарактер» Unicode. Многобуквенные письменности
//! (≥ 3 разных, не считая общих знаков) — признак мусора, не строки.

use super::{FoundString, StringKind};

/// Наименьшая длина строки скана в символах: три печатных байта подряд
/// встречаются в коде и таблицах слишком часто.
pub const MIN_LEN: usize = 4;

/// Байт — текст 8-битной строки: печатный ASCII или `\t \n \r`.
fn ascii_text(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

/// Символ — текст строки (любого вида).
pub(super) fn text_char(c: char) -> bool {
    let u = u32::from(c);
    if u < 0x80 {
        return ascii_text(u as u8);
    }
    !(c.is_control()
        || combining(u)
        || u == 0xFEFF
        || (0xFFF0..=0xFFFF).contains(&u)
        || (0xE000..=0xF8FF).contains(&u)
        || (0xF0000..=0x10FFFF).contains(&u)
        || (0xFDD0..=0xFDEF).contains(&u)
        || (u & 0xFFFE) == 0xFFFE)
}

/// Комбинирующий знак (диакритика над предыдущей буквой): в найденном
/// тексте строки от него только шум, в данных — частый случайный юнит.
fn combining(u: u32) -> bool {
    matches!(
        u,
        0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0x2DE0..=0x2DFF
            | 0xFE20..=0xFE2F
    )
}

/// Грубая письменность символа для правдоподобности: `None` — общие знаки
/// (ASCII не-буквы, пробелы, пунктуация, символы и эмодзи).
fn script(c: char) -> Option<u8> {
    let u = u32::from(c);
    Some(match u {
        _ if c.is_ascii_alphabetic() => 0,
        0x00C0..=0x024F | 0x1E00..=0x1EFF => 0, // латиница с диакритикой
        0x0370..=0x03FF => 1,
        0x0400..=0x052F => 2,
        0x0530..=0x058F => 3,
        0x0590..=0x05FF => 4,
        0x0600..=0x06FF | 0x0750..=0x077F => 5,
        0x0900..=0x097F => 6,
        0x0E00..=0x0E7F => 7,
        0x10A0..=0x10FF => 8,
        0x3040..=0x30FF | 0x31F0..=0x31FF => 9, // кана — с иероглифами одна
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF => 9,
        0x1100..=0x11FF | 0xAC00..=0xD7AF => 10,
        _ if c.is_alphabetic() => OTHER_LETTERS,
        _ => return None,
    })
}

/// [`script`] прочих букв (не из таблицы).
const OTHER_LETTERS: u8 = 11;

/// Текст правдоподобен: есть хоть одна буква или цифра (четыре знака
/// пунктуации подряд в данных — шум, не строка) и не больше двух
/// письменностей. Широкая строка (`wide`: UTF-16/32) без ASCII-букв и цифр
/// строже — одна известная
/// письменность, кроме неё только пробел и пунктуация (ASCII, общая, CJK,
/// полноширинная): случайные 16-битные единицы разбросаны по всему BMP, и
/// четыре знака одной письменности подряд с терминатором — редкость.
fn plausible(text: &str, wide: bool) -> bool {
    if !text.chars().any(char::is_alphanumeric) {
        return false;
    }
    if wide && !text.chars().any(|c| c.is_ascii_alphanumeric()) {
        return single_script(text);
    }
    let mut seen = [false; 12];
    let mut n = 0;
    for c in text.chars() {
        if let Some(s) = script(c)
            && !std::mem::replace(&mut seen[usize::from(s)], true)
        {
            n += 1;
            if n > 2 {
                return false;
            }
        }
    }
    true
}

/// Одна известная письменность (не «прочие буквы»), кроме неё — пробел и
/// пунктуация.
fn single_script(text: &str) -> bool {
    let mut only: Option<u8> = None;
    for c in text.chars() {
        let u = u32::from(c);
        match script(c) {
            Some(s) if s < OTHER_LETTERS => {
                if only.is_some_and(|o| o != s) {
                    return false;
                }
                only = Some(s);
            }
            Some(_) => return false,
            None if c == ' '
                || c.is_ascii_punctuation()
                || (0x2000..=0x206F).contains(&u)
                || (0x3000..=0x303F).contains(&u)
                || (0xFF00..=0xFFEF).contains(&u) => {}
            None => return false,
        }
    }
    only.is_some()
}

/// Латиница UTF-16, прочитанная со сдвигом на байт: у каждой не-ASCII
/// единицы младший байт нулевой (`N`,0,`o`,0 по нечётному адресу,
/// прочитанные по чётному, — U+4E41 U+6F00 …). У настоящего текста таких
/// кодовых точек (U+XX00) — одна из 256; больше половины — сдвиг, не строка.
/// Только единицы BMP: у знаков за суррогатной парой (😀 U+1F600) младший
/// байт кодовой точки о сдвиге ничего не говорит.
fn shifted_ascii(text: &str) -> bool {
    let (mut wide, mut zero_low) = (0usize, 0usize);
    for c in text.chars().filter(|c| !c.is_ascii() && u32::from(*c) <= 0xFFFF) {
        wide += 1;
        zero_low += usize::from(u32::from(c) & 0xFF == 0);
    }
    wide >= 2 && zero_low * 2 > wide
}

/// Строка UTF-16BE принимается, только если она целиком ASCII: настоящие
/// BE-строки в образах Windows редки, а байты LE в обратном порядке (и LE
/// со сдвигом на байт) читаются правдоподобными «буквами». BE не латиницей —
/// по ссылке (STR-2).
fn be_ascii(text: &str) -> bool {
    text.is_ascii()
}

/// Доля ASCII в тексте (для выбора LE/BE), в тысячных.
fn ascii_share(text: &str) -> u32 {
    let (mut a, mut n) = (0u32, 0u32);
    for c in text.chars() {
        n += 1;
        a += u32::from(c.is_ascii());
    }
    if n == 0 { 0 } else { a * 1000 / n }
}

/// Байт отрезка `bytes` под индексом `i`; за концом — ноль, если за отрезком
/// идут нули (`zero_after`), иначе нет байта.
fn at(bytes: &[u8], zero_after: bool, i: usize) -> Option<u8> {
    match bytes.get(i) {
        Some(&b) => Some(b),
        None if zero_after => Some(0),
        None => None,
    }
}

/// Длина корректной многобайтной UTF-8 последовательности с `i` (2–4) и её
/// символ; `None` — не UTF-8.
fn utf8_seq(bytes: &[u8], i: usize) -> Option<(usize, char)> {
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
            if !multi || plausible(&text, false) {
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
enum Try {
    Found(String, usize),
    Skip(usize),
}

/// Строка UTF-16 с `i` в одном порядке байт.
fn utf16_at(bytes: &[u8], zero_after: bool, i: usize, be: bool) -> Try {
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
    if text.chars().count() >= MIN_LEN && plausible(&text, true) && !shifted_ascii(&text) {
        Try::Found(text, n)
    } else {
        Try::Skip(n + 2)
    }
}

/// UTF-16LE/BE по чётным адресам. `base` — адрес `bytes[0]`.
pub(super) fn scan_utf16(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    let mut i = usize::from(base % 2 != 0);
    while i + 1 < bytes.len() {
        let le = utf16_at(bytes, zero_after, i, false);
        let be = utf16_at(bytes, zero_after, i, true);
        let pick = match (le, be) {
            (Try::Found(l, _), Try::Found(b, bn))
                if be_ascii(&b) && ascii_share(&b) > ascii_share(&l) =>
            {
                Ok((b, bn, StringKind::Utf16Be))
            }
            (Try::Found(l, ln), _) => Ok((l, ln, StringKind::Utf16Le)),
            (Try::Skip(_), Try::Found(b, bn)) if be_ascii(&b) => Ok((b, bn, StringKind::Utf16Be)),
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

/// UTF-32LE по адресам, кратным 4.
pub(super) fn scan_utf32(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    let mut i = ((4 - base % 4) % 4) as usize;
    let unit = |j: usize| -> Option<u32> {
        let mut b = [0u8; 4];
        for (k, slot) in b.iter_mut().enumerate() {
            *slot = at(bytes, zero_after, j + k)?;
        }
        Some(u32::from_le_bytes(b))
    };
    while i + 3 < bytes.len() {
        let (mut j, mut text) = (i, String::new());
        let terminated = loop {
            match unit(j) {
                Some(0) => break true,
                Some(u) => match char::from_u32(u).filter(|&c| text_char(c)) {
                    Some(c) => {
                        text.push(c);
                        j += 4;
                    }
                    None => break false,
                },
                None => break false,
            }
        };
        if terminated && text.chars().count() >= MIN_LEN && plausible(&text, true) {
            out.push(FoundString {
                addr: base + i as u64,
                kind: StringKind::Utf32Le,
                bytes: (j - i) as u32,
                text,
            });
        }
        // Обрыв или терминатор — с единицы за ними: текст без конца не
        // перечитывается.
        i = j + 4;
    }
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
