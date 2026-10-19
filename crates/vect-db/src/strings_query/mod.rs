//! Строки образа (STR-1, дизайн 2026-10-05 §6): виды, сканер и запрос.
//!
//! Скан ([`scan`]) идёт только по **неисполняемым** секциям: x86-опкоды
//! печатны слишком часто, и «строки» кода были главным мусором окна строк
//! (F17, §6.1). Строки в коде и без терминатора найдёт ссылка из кода
//! (STR-2). Секция читается отрезками байт, которые образ держит
//! ([`vect_image::Image::stretches`]): в заполнении нулями строк нет, а
//! терминатор строки может лежать в нулях за концом отрезка.

mod scan;
#[cfg(test)]
mod tests;

pub use scan::MIN_LEN;

use crate::{Db, ImageInput};

/// Кодировка найденной строки. Новые виды (ANSI с кодовой страницей,
/// с длиной, UE2 — STR-2) добавляются без поломки потребителей: окно строк
/// и MCP берут вид из данных.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[non_exhaustive]
pub enum StringKind {
    /// Печатные 7-битные и `\t \n \r`.
    Ascii,
    /// UTF-8 хотя бы с одной многобайтной последовательностью.
    Utf8,
    /// UTF-16LE по чётному адресу.
    Utf16Le,
    /// UTF-16BE по чётному адресу (побеждает LE, только если правдоподобнее).
    Utf16Be,
    /// UTF-32LE по адресу, кратному 4.
    Utf32Le,
}

impl StringKind {
    /// Байт в единице кодировки (ширина терминатора).
    #[must_use]
    pub fn unit(self) -> u64 {
        match self {
            Self::Ascii | Self::Utf8 => 1,
            Self::Utf16Le | Self::Utf16Be => 2,
            Self::Utf32Le => 4,
        }
    }

    /// Текст в байты этой кодировки (без терминатора): обратное к скану.
    #[must_use]
    pub fn encode(self, text: &str) -> Vec<u8> {
        match self {
            Self::Ascii | Self::Utf8 => text.as_bytes().to_vec(),
            Self::Utf16Le => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            Self::Utf16Be => text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            Self::Utf32Le => text.chars().flat_map(|c| u32::from(c).to_le_bytes()).collect(),
        }
    }
}

/// Найденная строка: адрес первого байта, кодировка, текст и его длина в
/// байтах (без терминатора: терминатор — [`StringKind::unit`] нулей сразу
/// за ним).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FoundString {
    pub addr: u64,
    pub kind: StringKind,
    /// Байт текста без терминатора.
    pub bytes: u32,
    pub text: String,
}

impl FoundString {
    /// Байт вместе с терминатором.
    #[must_use]
    pub fn full_bytes(&self) -> u64 {
        u64::from(self.bytes) + self.kind.unit()
    }
}

/// Строки образа по неисполняемым секциям, по возрастанию адреса; один
/// диапазон байт — одна строка. Это строки окна «Строки» и MCP `strings`.
#[salsa::tracked(returns(ref))]
pub fn strings(db: &dyn Db, img: ImageInput) -> Vec<FoundString> {
    let _prof = prof_core::profile_scope!("db::strings", category = "db");
    let image = img.parsed(db);
    all_strings(db, img).iter().filter(|s| !image.is_executable(s.addr)).cloned().collect()
}

/// Строки скана по **всем** секциям, исполняемым тоже — для листинга:
/// строка в коде (UTF-16 за функцией, `/MERGE:.rdata=.text`, Delphi)
/// показывается там, только если на неё есть ссылка или она широкая
/// (правило листинга `DataIndex::listed` в vect-ui) — «в коде только по
/// ссылке» дизайна §6.3; окно строк и MCP `strings` берут [`strings`]. Поиск
/// и метки строк (`string_labels`) — по этому списку.
#[salsa::tracked(returns(ref))]
pub fn all_strings(db: &dyn Db, img: ImageInput) -> Vec<FoundString> {
    crate::cache::serve::<crate::cache::products::Strings>(db, img, 0, || {
        all_strings_compute(db, img)
    })
}

/// Тело [`all_strings`] — без кэша (CAS-1).
pub(crate) fn all_strings_compute(db: &dyn Db, img: ImageInput) -> Vec<FoundString> {
    let _prof = prof_core::profile_scope!("db::all_strings", category = "db");
    let image = img.parsed(db);
    let mut out = Vec::new();
    for section in image.sections() {
        for stretch in image.stretches(section.start, section.end - section.start) {
            scan_stretch(stretch.addr, &stretch.bytes, stretch.zero_after > 0, &mut out);
        }
    }
    scan::resolve(&mut out);
    out
}

/// Все проходы скана по одному отрезку. `zero_after` — за отрезком нули
/// (терминатор может лежать там).
pub(crate) fn scan_stretch(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    scan::scan_8bit(base, bytes, zero_after, out);
    scan::scan_utf16(base, bytes, zero_after, out);
    scan::scan_utf32(base, bytes, zero_after, out);
}
