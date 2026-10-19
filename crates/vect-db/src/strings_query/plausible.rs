//! Правдоподобность текста строки (STR-1, STR-2): какой знак — текст, к
//! какой письменности он относится и какие сочетания знаков — шум таблиц и
//! кода, а не строка.
//!
//! Символ «текстовый»: не управляющий (кроме `\t \n \r`), не суррогат, не
//! из частной области и не «нехарактер» Unicode. Многобуквенные письменности
//! (≥ 3 разных, не считая общих знаков) — признак мусора, не строки.
//!
//! Правила двух строгостей ([`Rules`]): скан ищет строки без подсказки, где
//! они начинаются, и строг; строка по ссылке кода (STR-2) — начало дано
//! ссылкой, и часть признаков «случайно выпало из шума» к ней не относится.

/// Наименьшая длина строки скана в символах: три печатных байта подряд
/// встречаются в коде и таблицах слишком часто.
pub const MIN_LEN: usize = 4;

/// Строгость правил текста.
#[derive(Debug, Clone, Copy)]
pub(super) struct Rules {
    /// Наименьшая длина в знаках.
    pub min_len: usize,
    /// Начало строки дано ссылкой: голова из пар печатных байт (хвост
    /// узкой строки перед широкой) — не повод перечитать с другого места.
    pub anchored: bool,
    /// Иероглифы и хангыль без каны и пробела правдоподобны.
    pub bare_east_asian: bool,
    /// Текст без единой буквы и цифры (`"\n"`, `", "`) правдоподобен.
    pub symbols_only: bool,
}

impl Rules {
    /// Скан STR-1.
    pub const SCAN: Self =
        Self { min_len: MIN_LEN, anchored: false, bare_east_asian: false, symbols_only: false };

    /// По ссылке кода (STR-2) с наименьшей длиной `min_len`.
    pub const fn referenced(min_len: usize) -> Self {
        Self { min_len, anchored: true, bare_east_asian: true, symbols_only: true }
    }
}

/// Байт — текст 8-битной строки: печатный ASCII или `\t \n \r`.
pub(super) fn ascii_text(b: u8) -> bool {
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
        (!kin && foreign) || (s == LATIN && !kin)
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
/// набираются) или пробел между словами (корейский). Иероглифы и слоги
/// хангыля — треть BMP, шум таблиц и картинок читается ими постоянно
/// (`袈袈躈`); чистый китайский и корейский без пробела скан теряет — их
/// находит ссылка из кода ([`Rules::bare_east_asian`]).
fn east_asian_textlike(text: &str) -> bool {
    // Кана — хотя бы две: одиночная (часто маленькая `ょ` в конце) случайно
    // выпадает и из шума.
    let kana = text.chars().filter(|&c| (0x3040..=0x30FF).contains(&u32::from(c))).count();
    kana >= 2 || text.contains(' ')
}

/// Письменность латиницы (ASCII, с диакритикой, полноширинная).
pub(super) const LATIN: u8 = 0;
/// [`script`]: иероглифы с каной, хангыль.
pub(super) const CJK: u8 = 9;
pub(super) const HANGUL: u8 = 10;
/// [`script`] прочих букв (не из таблицы).
const OTHER_LETTERS: u8 = 31;
/// Письменностей в [`script`] (с «прочими»).
const SCRIPTS: usize = OTHER_LETTERS as usize + 1;

/// Блоки Unicode письменностей вне латиницы, кириллицы, CJK и хангыля:
/// у каждой — свой номер; знак блока (и цифра, и пунктуация) — этой
/// письменности, как в STR-1. Буквы одной письменности подряд, одна
/// письменность в широкой строке без ASCII — те же правила, что у тайского
/// и иврита. Блоки, чьи единицы — частые малые числа таблиц (мьянма
/// U+10xx, монгольский U+18xx, канадское слоговое, чероки, и U+A0xx), и
/// расширения грузинского сюда не входят: их «текст» на System32 — таблицы
/// смещений (STR-2, замер).
const BLOCKS: &[(u32, u32, u8)] = &[
    (0x0370, 0x03FF, 1), // греческий
    (0x0530, 0x058F, 3), // армянский
    (0x0590, 0x05FF, 4), // иврит
    (0x0600, 0x06FF, 5), // арабский
    (0x0750, 0x077F, 5),
    (0x0700, 0x074F, 11), // сирийский
    (0x0780, 0x07BF, 12), // тана
    (0x0900, 0x097F, 6),  // деванагари
    (0x0980, 0x09FF, 13), // бенгальский
    (0x0A00, 0x0A7F, 14), // гурмукхи
    (0x0A80, 0x0AFF, 15), // гуджарати
    (0x0B00, 0x0B7F, 16), // ория
    (0x0B80, 0x0BFF, 17), // тамильский
    (0x0C00, 0x0C7F, 18), // телугу
    (0x0C80, 0x0CFF, 19), // каннада
    (0x0D00, 0x0D7F, 20), // малаялам
    (0x0D80, 0x0DFF, 21), // сингальский
    (0x0E00, 0x0E7F, 7),  // тайский
    (0x0E80, 0x0EFF, 22), // лаосский
    (0x0F00, 0x0FFF, 23), // тибетский
    (0x10A0, 0x10FF, 8),  // грузинский
    (0x1200, 0x139F, 25), // эфиопский
    (0x1780, 0x17FF, 28), // кхмерский
];

/// Грубая письменность символа для правдоподобности: `None` — общие знаки
/// (ASCII не-буквы, пробелы, пунктуация, символы и эмодзи).
pub(super) fn script(c: char) -> Option<u8> {
    let u = u32::from(c);
    Some(match u {
        _ if c.is_ascii_alphabetic() => LATIN,
        0x00C0..=0x024F | 0x1E00..=0x1EFF => LATIN, // латиница с диакритикой
        // Кириллица — основной блок с Ё: расширения (U+0460–U+052F) в
        // строках образов не встречаются, а из таблиц выпадают (`ԃԅԅԅ`).
        0x0401..=0x0451 => 2,
        // Кана (и полуширинная) — с иероглифами одна письменность.
        0x3040..=0x30FF | 0x31F0..=0x31FF | 0xFF65..=0xFF9F => CJK,
        // Полноширинная латиница — латиница.
        0xFF21..=0xFF3A | 0xFF41..=0xFF5A => LATIN,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF => CJK,
        0x1100..=0x11FF | 0xAC00..=0xD7AF => HANGUL,
        _ => match BLOCKS.iter().find(|&&(lo, hi, _)| (lo..=hi).contains(&u)) {
            Some(&(_, _, s)) => s,
            None if c.is_alphabetic() => OTHER_LETTERS,
            None => return None,
        },
    })
}

/// Текст правдоподобен: есть хоть одна буква или цифра (четыре знака
/// пунктуации подряд в данных — шум, не строка; по ссылке — можно) и не
/// больше двух письменностей. Широкая строка (`wide`: UTF-16/32) без
/// ASCII-букв и цифр строже — одна известная письменность, кроме неё
/// только пробел и пунктуация (ASCII, общая, CJK, полноширинная): случайные
/// 16-битные единицы разбросаны по всему BMP, и четыре знака одной
/// письменности подряд с терминатором — редкость.
pub(super) fn plausible(text: &str, wide: bool, r: &Rules) -> bool {
    let alnum = text.chars().any(char::is_alphanumeric);
    if !(alnum || (r.symbols_only && !text.trim().is_empty()))
        || !text.chars().all(known_char)
        || isolated_letter(text)
        || lone_script(text)
        || text.chars().any(|c| script(c) == Some(OTHER_LETTERS))
        || glued_scripts(text)
        || long_repeat(text)
        || ascii_without_words(text)
        || stray_mark(text)
        || (wide && ascending_units(text))
    {
        return false;
    }
    if wide && alnum && !text.chars().any(|c| c.is_ascii_alphanumeric()) {
        return single_script(text, r);
    }
    let mut seen = [false; SCRIPTS];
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
        // Знаки письменностей из таблицы, которые не буквы, но без которых
        // текста нет (`्` в «हिन्दी», тон `้` в «ข้อความ»); знак не после
        // буквы своей письменности отсекает `stray_mark`.
        || mark(u)
}

/// Вирамы и тоновые / надстрочные знаки письменностей таблицы, которые
/// Unicode не считает буквами.
fn mark(u: u32) -> bool {
    matches!(
        u,
        0x093C | 0x094D | 0x09BC | 0x09CD | 0x0A3C | 0x0A4D | 0x0ABC | 0x0ACD | 0x0B3C | 0x0B4D
            | 0x0BCD | 0x0C4D | 0x0CBC | 0x0CCD | 0x0D3B | 0x0D3C | 0x0D4D | 0x0DCA
            | 0x0E47..=0x0E4E
            | 0x0EC8..=0x0ECD
            | 0x0F82..=0x0F84
            | 0x17C9..=0x17D3
    )
}

/// Знак ([`mark`]) не сразу после буквы или знака своей письменности:
/// у текста знак стоит над буквой, у таблицы — где придётся.
fn stray_mark(text: &str) -> bool {
    let mut prev: Option<char> = None;
    for c in text.chars() {
        if mark(u32::from(c))
            && !prev.is_some_and(|p| {
                (p.is_alphabetic() || mark(u32::from(p))) && script(p) == script(c)
            })
        {
            return true;
        }
        prev = Some(c);
    }
    false
}

/// Не меньше пяти не-ASCII знаков, и их кодовые точки не убывают
/// (`U+A000 U+A010 U+A018 …`, `U+129C U+12B4 U+12D0 …`): таблица смещений
/// или диапазонов, прочитанная широкой строкой. У слова пять букв в порядке
/// кодов — одна из 120.
fn ascending_units(text: &str) -> bool {
    let mut n = 0;
    let mut prev = 0u32;
    for c in text.chars().filter(|c| !c.is_ascii()) {
        let u = u32::from(c);
        if u < prev {
            return false;
        }
        prev = u;
        n += 1;
    }
    n >= 5
}

/// Одинокая не-латинская письменность: её буквы ни разу не стоят по две
/// подряд (`堙` в конце ASCII, `ӯ` среди латиницы). Однобуквенное слово в
/// тексте той же письменности (`и` рядом с «кириллицы») — не одинокое.
fn lone_script(text: &str) -> bool {
    let mut letters = [false; SCRIPTS];
    let mut run = [false; SCRIPTS];
    let mut prev: Option<u8> = None;
    for c in text.chars() {
        let s = script(c).filter(|&s| s != LATIN && c.is_alphabetic());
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
    let non_latin = |c: char| c.is_alphabetic() && !c.is_ascii() && script(c) != Some(LATIN);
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
fn single_script(text: &str, r: &Rules) -> bool {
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
        Some(CJK | HANGUL) => r.bare_east_asian || east_asian_textlike(text),
        // Латиница без единой ASCII-буквы (`āĀĀā`) — не текст.
        Some(LATIN) => false,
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
pub(super) fn shifted_ascii(text: &str) -> bool {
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
pub(super) fn byte_poor_ideographs(text: &str) -> bool {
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
pub(super) fn ascii_pair(c: char) -> bool {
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
pub(super) fn narrow_pairs(text: &str) -> bool {
    let (mut n, mut pairs, mut ascii) = (0usize, 0usize, 0usize);
    for c in text.chars() {
        n += 1;
        pairs += usize::from(ascii_pair(c));
        ascii += usize::from(c.is_ascii());
    }
    ascii > 0 && pairs > 0 && pairs * 2 >= n
}

/// Доля ASCII в тексте (для выбора LE/BE), в тысячных.
pub(super) fn ascii_share(text: &str) -> u32 {
    let (mut a, mut n) = (0u32, 0u32);
    for c in text.chars() {
        n += 1;
        a += u32::from(c.is_ascii());
    }
    (a * 1000).checked_div(n).unwrap_or(0)
}
