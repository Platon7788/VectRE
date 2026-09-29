//! Запросы по образу, а не по функции: импорты и строки.
//!
//! Оба читают только `ImageInput.parsed` — вход `HIGH`, — и потому после
//! патча даже не перепроверяются: патч меняет страницы кода, а не образ.
//! Строки поэтому ищутся по образу, не по страницам: страницы — только
//! исполняемые секции, а строки живут в `.rdata` и `.data`.

pub use vect_image::Import;

use crate::{Db, ImageInput};

/// Кодировка найденной строки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringKind {
    Ascii,
    Utf16,
}

/// Найденная строка: адрес первого байта, кодировка и текст — только
/// печатные ASCII (`0x20..=0x7e`), без терминатора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundString {
    pub addr: u64,
    pub kind: StringKind,
    pub text: String,
}

/// Наименьшая длина строки, которую стоит показывать: три печатных байта
/// подряд встречаются в коде и таблицах слишком часто.
pub const MIN_LEN: usize = 4;

/// Импорты образа по возрастанию адреса IAT — `Image::imports`.
#[salsa::tracked(returns(ref))]
pub fn imports(db: &dyn Db, img: ImageInput) -> Vec<Import> {
    let _prof = prof_core::profile_scope!("db::imports", category = "db");
    img.parsed(db).imports_slice().to_vec()
}

/// Строки образа по всем секциям, по возрастанию адреса.
///
/// ASCII — run печатных байт длиной ≥ [`MIN_LEN`], оканчивающийся `\0`
/// или концом run (непечатный байт, конец секции); UTF-16LE — run пар
/// `(печатный, 0x00)` длиной ≥ [`MIN_LEN`], с обоих чётных и нечётных
/// смещений. Один проход по каждой секции, оба вида сразу.
///
/// UTF-16 строка `"Note"` — байты `N\0o\0t\0e\0` — как ASCII не читается:
/// каждый ASCII-run в ней длиной 1. А ASCII строка UTF-16 run не образует:
/// у неё нет нулей через байт. Пересечений между видами нет.
///
/// F12 (rdex 12): секция читается отрезками байт, которые образ держит
/// ([`vect_image::Image::stretches`]), не плоским буфером: в заполнении
/// нулями строк нет (ноль не печатный, пара `(0, 0)` — не символ UTF-16),
/// а байт за концом отрезка, если там нули, — ноль (последняя пара UTF-16,
/// чей `0x00` лежит в хвосте секции). Ответ тот же, что у плоского скана.
#[salsa::tracked(returns(ref))]
pub fn strings(db: &dyn Db, img: ImageInput) -> Vec<FoundString> {
    let _prof = prof_core::profile_scope!("db::strings", category = "db");
    let image = img.parsed(db);
    let mut out = Vec::new();
    for section in image.sections() {
        for stretch in image.stretches(section.start, section.end - section.start) {
            scan_ascii(stretch.addr, &stretch.bytes, &mut out);
            scan_utf16(stretch.addr, &stretch.bytes, stretch.zero_after > 0, &mut out);
        }
    }
    out.sort_by_key(|s| s.addr);
    out
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

/// Runs печатных байт длиной ≥ `MIN_LEN`.
fn scan_ascii(base: u64, bytes: &[u8], out: &mut Vec<FoundString>) {
    let mut i = 0;
    while i < bytes.len() {
        if !printable(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && printable(bytes[i]) {
            i += 1;
        }
        if i - start >= MIN_LEN {
            out.push(FoundString {
                addr: base + start as u64,
                kind: StringKind::Ascii,
                // Только печатные ASCII — `from_utf8` не может не удаться.
                text: String::from_utf8_lossy(&bytes[start..i]).into_owned(),
            });
        }
    }
}

/// Runs пар `(печатный, 0x00)` длиной ≥ `MIN_LEN` — с любого смещения:
/// строка UTF-16 не обязана лежать по чётному адресу секции. `zero_after` —
/// за `bytes` идут нули (заполнение нулями секции): последняя пара может
/// взять свой `0x00` оттуда.
fn scan_utf16(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    let pair_at = |i: usize| {
        i < bytes.len() && printable(bytes[i]) && bytes.get(i + 1).map_or(zero_after, |&b| b == 0)
    };
    let mut i = 0;
    while i < bytes.len() {
        if !pair_at(i) {
            i += 1;
            continue;
        }
        let start = i;
        while pair_at(i) {
            i += 2;
        }
        let n = (i - start) / 2;
        if n >= MIN_LEN {
            let text = bytes[start..i.min(bytes.len())]
                .iter()
                .step_by(2)
                .map(|&b| char::from(b))
                .collect();
            out.push(FoundString { addr: base + start as u64, kind: StringKind::Utf16, text });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_runs_end_at_a_zero_or_a_nonprintable_and_short_ones_are_dropped() {
        let mut out = Vec::new();
        scan_ascii(0x1000, b"abc\0hello\0wor\x01ld!!\xff", &mut out);
        assert_eq!(
            out,
            [
                FoundString { addr: 0x1004, kind: StringKind::Ascii, text: "hello".into() },
                FoundString { addr: 0x100e, kind: StringKind::Ascii, text: "ld!!".into() },
            ]
        );
    }

    #[test]
    fn utf16_runs_are_read_from_any_offset_and_the_ascii_pass_ignores_them() {
        let bytes = b"\x01N\0o\0t\0e\0p\0\0\0ab\0";
        let mut out = Vec::new();
        scan_utf16(0x2000, bytes, false, &mut out);
        assert_eq!(
            out,
            [FoundString { addr: 0x2001, kind: StringKind::Utf16, text: "Notep".into() }]
        );
        let mut ascii = Vec::new();
        scan_ascii(0x2000, bytes, &mut ascii);
        assert!(ascii.is_empty());
    }
}
