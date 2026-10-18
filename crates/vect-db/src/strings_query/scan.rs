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
        // Плоскости 3–16: неназначенные, теги, частные — в строках их нет,
        // а в UTF-32 из шума выпадают постоянно (U+40001, U+80001).
        || u >= 0x30000
        || (0xFDD0..=0xFDEF).contains(&u)
        || (u & 0xFFFE) == 0xFFFE)
}

/// Комбинирующий знак (диакритика над предыдущей буквой): в найденном
/// тексте строки от него только шум, в данных — частый случайный юнит.
fn combining(u: u32) -> bool {
    matches!(
        u,
        0x0300..=0x036F
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0x2DE0..=0x2DFF
            | 0xFE20..=0xFE2F
    )
}

/// Одиночная буква не-ASCII письменности, вклеенная в чужой текст: рядом нет
/// буквы той же письменности, зато есть буква или цифра другой (`h0Ç`,
/// армянское `ՠ` в `A4ՠY`, `砒j`). В словах буквы идут подряд; однобуквенное
/// слово между пробелами (`и`, `в`) — не вклеенное; латиница с диакритикой
/// — та же письменность, что ASCII (`café`).
fn isolated_letter(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let at = |i: Option<usize>| i.and_then(|i| chars.get(i)).copied();
    chars.iter().enumerate().any(|(i, &c)| {
        let Some(s) = script(c).filter(|_| !c.is_ascii() && c.is_alphabetic()) else {
            return false;
        };
        let sides = [at(i.checked_sub(1)), at(Some(i + 1))];
        let kin = sides.iter().flatten().any(|&n| script(n) == Some(s));
        let foreign = sides.iter().flatten().any(|&n| n.is_alphanumeric() && script(n) != Some(s));
        // Латиница с диакритикой — внутри слова: `é` в `café`; `Ĉ` между
        // `=` и `\r` — шум.
        (!kin && foreign) || (s == 0 && !kin)
    })
}

/// Строка, где ASCII большинство, с не-ASCII знаками — без единого
/// ASCII-слова из трёх букв подряд (`ZĄiJ`, `Z†ir`, `Z௰iB`): структура с
/// байтами-буквами, а не текст («InstallShield 自動抽出 Exe», «© 2024 Contoso»).
fn ascii_without_words(text: &str) -> bool {
    if ascii_share(text) < 500 || text.is_ascii() {
        return false;
    }
    let mut run = 0;
    for c in text.chars() {
        run = if c.is_ascii_alphabetic() { run + 1 } else { 0 };
        if run >= 3 {
            return false;
        }
    }
    true
}

/// Восточноазиатский текст без ASCII правдоподобен, только если в нём есть
/// кана (японский: U+3040–U+30FF — 1/256 BMP, две подряд случайно не
/// набираются) или
/// пробел между словами (корейский). Иероглифы и слоги хангыля — треть BMP,
/// шум таблиц и картинок читается ими постоянно (`袈袈躈`); чистый китайский
/// и корейский без пробела скан теряет — их найдёт ссылка из кода (STR-2).
fn east_asian_textlike(text: &str) -> bool {
    // Кана — хотя бы две: одиночная (часто маленькая `ょ` в конце) случайно
    // выпадает и из шума.
    let kana = text.chars().filter(|&c| (0x3040..=0x30FF).contains(&u32::from(c))).count();
    kana >= 2 || text.contains(' ')
}

/// Грубая письменность символа для правдоподобности: `None` — общие знаки
/// (ASCII не-буквы, пробелы, пунктуация, символы и эмодзи).
fn script(c: char) -> Option<u8> {
    let u = u32::from(c);
    Some(match u {
        _ if c.is_ascii_alphabetic() => 0,
        0x00C0..=0x024F | 0x1E00..=0x1EFF => 0, // латиница с диакритикой
        0x0370..=0x03FF => 1,
        // Кириллица — основной блок с Ё: расширения (U+0460–U+052F) в
        // строках образов не встречаются, а из таблиц выпадают (`ԃԅԅԅ`).
        0x0401..=0x0451 => 2,
        0x0530..=0x058F => 3,
        0x0590..=0x05FF => 4,
        0x0600..=0x06FF | 0x0750..=0x077F => 5,
        0x0900..=0x097F => 6,
        0x0E00..=0x0E7F => 7,
        0x10A0..=0x10FF => 8,
        // Кана (и полуширинная) — с иероглифами одна письменность.
        0x3040..=0x30FF | 0x31F0..=0x31FF | 0xFF65..=0xFF9F => CJK,
        // Полноширинная латиница — латиница.
        0xFF21..=0xFF3A | 0xFF41..=0xFF5A => 0,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF => CJK,
        0x1100..=0x11FF | 0xAC00..=0xD7AF => HANGUL,
        _ if c.is_alphabetic() => OTHER_LETTERS,
        _ => return None,
    })
}

/// [`script`]: иероглифы с каной, хангыль, прочие буквы (не из таблицы).
const CJK: u8 = 9;
const HANGUL: u8 = 10;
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
    if !text.chars().any(char::is_alphanumeric)
        || !text.chars().all(known_char)
        || isolated_letter(text)
        || lone_script(text)
        || text.chars().any(|c| script(c) == Some(OTHER_LETTERS))
        || glued_scripts(text)
        || long_repeat(text)
        || ascii_without_words(text)
    {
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

/// Знак, который бывает в строках: буква, цифра, пробел или знак из
/// известных блоков пунктуации и символов; вне BMP — только эмодзи. Всё
/// прочее (неназначенные U+D7A8, модификаторы `˄`, огласовки, исторические
/// письма плоскости 1) в данных выпадает из шума, а в строках не бывает.
fn known_char(c: char) -> bool {
    let u = u32::from(c);
    if c.is_ascii() || c.is_whitespace() {
        return true;
    }
    if u > 0xFFFF {
        return (0x1F000..=0x1FAFF).contains(&u);
    }
    c.is_alphanumeric()
        || matches!(
            u,
            0x00A0..=0x00AC | 0x00AE..=0x00BF
                | 0x00D7
                | 0x00F7
                | 0x2000..=0x206F
                | 0x20A0..=0x20CF
                | 0x2100..=0x214F
                | 0x2190..=0x22FF
                | 0x2460..=0x24FF
                | 0x2500..=0x27BF
                | 0x3000..=0x303F
                | 0xFF00..=0xFFEF
        )
}

/// Одинокая не-латинская письменность: её буквы ни разу не стоят по две
/// подряд (`堙` в конце ASCII, `ӯ` среди латиницы). Однобуквенное слово в
/// тексте той же письменности (`и` рядом с «кириллицы») — не одинокое.
fn lone_script(text: &str) -> bool {
    let mut letters = [false; 12];
    let mut run = [false; 12];
    let mut prev: Option<u8> = None;
    for c in text.chars() {
        let s = script(c).filter(|&s| s != 0 && c.is_alphabetic());
        if let Some(s) = s {
            letters[usize::from(s)] = true;
            if prev == Some(s) {
                run[usize::from(s)] = true;
            }
        }
        prev = s;
    }
    letters.iter().zip(run).any(|(&l, r)| l && !r)
}

/// ASCII-буква или цифра вплотную к не-латинской букве (`꒰0退`, `N瀄`,
/// `HHHظ`): в смешанном тексте между ними пробел или знак препинания
/// («InstallShield 自動抽出», «Файл: report»).
fn glued_scripts(text: &str) -> bool {
    let non_latin = |c: char| c.is_alphabetic() && !c.is_ascii() && script(c) != Some(0);
    let chars: Vec<char> = text.chars().collect();
    chars.windows(2).any(|w| {
        (w[0].is_ascii_alphanumeric() && non_latin(w[1]))
            || (non_latin(w[0]) && w[1].is_ascii_alphanumeric())
    })
}

/// Буква или цифра четыре раза подряд и больше (`HHHHHHHH`, `ЄЄЄЄЄ`) —
/// таблица, а не текст.
fn long_repeat(text: &str) -> bool {
    let mut prev = None;
    let mut n = 0;
    for c in text.chars() {
        n = if Some(c) == prev { n + 1 } else { 1 };
        prev = Some(c);
        if n >= 4 && c.is_alphanumeric() {
            return true;
        }
    }
    false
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
    match only {
        Some(CJK | HANGUL) => east_asian_textlike(text),
        // Латиница без единой ASCII-буквы (`āĀĀā`) — не текст.
        Some(0) => false,
        Some(_) => true,
        None => false,
    }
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

/// Иероглифы и хангыль из узкого набора байт: картинки и таблицы (`袈袈躈`
/// — U+8888 U+8888 U+8E88) читаются знаками, собранными из 3–7 байт на
/// десяток единиц; у текста байты разнообразны («漢字かな交じり文» — 0,81
/// различных, «谢谢你们» — 0,75, шум — 0,39–0,63; порог 0,65). Только единицы CJK и
/// хангыля (U+1100 и выше): у алфавитов старший байт один на всю строку, и
/// признак о них ничего не говорит.
fn byte_poor_ideographs(text: &str) -> bool {
    let mut bytes = [false; 256];
    let (mut units, mut distinct) = (0usize, 0usize);
    for c in text.chars().filter(|&c| matches!(script(c), Some(CJK | HANGUL))) {
        let u = u32::from(c);
        if u > 0xFFFF {
            continue;
        }
        units += 1;
        for b in [u & 0xFF, u >> 8] {
            distinct += usize::from(!std::mem::replace(&mut bytes[b as usize], true));
        }
    }
    units >= 3 && distinct * 100 <= units * 2 * 65
}

/// Единица UTF-16 из двух печатных ASCII-байт (`se` → U+6573 `敳`).
fn ascii_pair(c: char) -> bool {
    let u = u32::from(c);
    let printable = |b: u32| (0x20..=0x7E).contains(&b);
    u <= 0xFFFF && printable(u & 0xFF) && printable(u >> 8)
}

/// Узкий текст, прочитанный парами байт: короткие узкие литералы подряд
/// (`"set\0cur\0end"` → `敳 t 畣 r 湥 d`) — единицы из двух печатных байт
/// вперемешку с одиночными ASCII (последний знак узкой строки и её NUL), и
/// таких «пар» не меньше половины. Чистый CJK без ASCII так не выглядит (у
/// каны U+30xx старший байт `0x30` печатен — её этим признаком не судить), у
/// кириллицы старший байт `0x04` не печатен.
fn narrow_pairs(text: &str) -> bool {
    let (mut n, mut pairs, mut ascii) = (0usize, 0usize, 0usize);
    for c in text.chars() {
        n += 1;
        pairs += usize::from(ascii_pair(c));
        ascii += usize::from(c.is_ascii());
    }
    ascii > 0 && pairs > 0 && pairs * 2 >= n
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
    (a * 1000).checked_div(n).unwrap_or(0)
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
    // Строка, где ASCII большинство, с не-ASCII головой — хвост узкого текста,
    // приклеенный к широкой (`"abc\0"` перед `L"C:\…"` читается
    // `L"扡cC:\…"`): не принять, а перечитать с настоящего начала. Голова —
    // сплошь пары печатных байт: следующая ASCII-единица — последний знак
    // узкой строки и её NUL (`c\0`), её тоже за голову.
    if let Some(skip) = narrow_head(&text, be) {
        return Try::Skip(skip);
    }
    if text.chars().count() >= MIN_LEN
        && plausible(&text, true)
        && !shifted_ascii(&text)
        && !narrow_pairs(&text)
        && !byte_poor_ideographs(&text)
    {
        Try::Found(text, n)
    } else {
        Try::Skip(n + 2)
    }
}

/// UTF-16LE/BE по чётным адресам. `base` — адрес `bytes[0]`.
pub(super) fn scan_utf16(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    let mut i = usize::from(!base.is_multiple_of(2));
    while i + 1 < bytes.len() {
        let le = utf16_at(bytes, zero_after, i, false);
        let be = utf16_at(bytes, zero_after, i, true);
        // Перед BE — ноль (терминатор прошлой строки, выравнивание) или
        // начало отрезка: LE со сдвигом на байт и есть BE по чётному адресу
        // (`N\0o\0t\0e\0` с нечётного — `\0o\0t\0e…` с чётного), но перед ней
        // стоит буква, а не ноль.
        let be_start = i == 0 || bytes[i - 1] == 0;
        let pick = match (le, be) {
            (Try::Found(l, _), Try::Found(b, bn))
                if be_start && be_ascii(&b) && ascii_share(&b) > ascii_share(&l) =>
            {
                Ok((b, bn, StringKind::Utf16Be))
            }
            (Try::Found(l, ln), _) => Ok((l, ln, StringKind::Utf16Le)),
            (Try::Skip(_), Try::Found(b, bn)) if be_start && be_ascii(&b) => {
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
        if terminated
            && text.chars().count() >= MIN_LEN
            && plausible(&text, true)
            && !byte_poor_ideographs(&text)
        {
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

/// Спор толкований одних байт, затем «один диапазон — одна строка»:
///
/// 1. Широкая строка, где ASCII **не** большинство, на байтах найденной
///    8-битной — та же узкая строка, прочитанная парами (`(n` → `渨`): ASCII
///    в данных несравнимо чаще, побеждает 8-битная. (Хвост узкой строки,
///    приклеенный к широкой, отрезает уже сканер — `utf16_at`.)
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
            || !overlaps(s.addr, s.addr + u64::from(s.bytes))
    });
    drop_contained(v);
}

/// Байт не-ASCII головы широкой строки, где ASCII большинство (см.
/// `utf16_at`); `None` — головы нет или строка не такая.
fn narrow_head(text: &str, be: bool) -> Option<usize> {
    if ascii_share(text) < 500 {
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
