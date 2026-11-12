//! Строки образа (STR-1, дизайн 2026-10-05 §6): виды, сканер и запрос.
//!
//! Скан ([`scan`]) идёт только по **неисполняемым** секциям: x86-опкоды
//! печатны слишком часто, и «строки» кода были главным мусором окна строк
//! (F17, §6.1). Секция читается отрезками байт, которые образ держит
//! ([`vect_image::Image::stretches`]): в заполнении нулями строк нет, а
//! терминатор строки может лежать в нулях за концом отрезка.
//!
//! Строки в коде, короткие, иероглифы без каны и BE не латиницей находит
//! ссылка (STR-2, [`referenced_strings`]): запрос ниже `data_refs`, ему
//! нужна discovery — окно строк, MCP `strings` без ссылок и первый экран
//! листинга его не ждут. Скан и ссылки вместе — [`listing_strings`] (для
//! тех, кто и так ждёт функций: листинг проанализированного образа, поиск,
//! `Ctrl+G`).

mod by_ref;
mod plausible;
mod scan;
#[cfg(test)]
mod tests;

pub use by_ref::string_at_reference;
pub use plausible::MIN_LEN;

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

/// Строки по ссылкам кода и слотов-указателей, которых скан не нашёл
/// ([`all_strings`]), по возрастанию адреса (правила — модуль `by_ref`).
#[salsa::tracked(returns(ref))]
pub fn referenced_strings(db: &dyn Db, img: ImageInput) -> Vec<FoundString> {
    crate::cache::serve::<crate::cache::products::RefStrings>(db, img, 0, || {
        by_ref::referenced_compute(db, img)
    })
}

/// Тело [`referenced_strings`] — без кэша (CAS-1).
pub(crate) fn referenced_compute(db: &dyn Db, img: ImageInput) -> Vec<FoundString> {
    by_ref::referenced_compute(db, img)
}

/// Порядок слияния скана и строк по ссылке: `(по ссылке ли, индекс)` по
/// адресу; строки скана, которые вытеснил хвост по ссылке (голова — данные
/// перед литералом, на неё не ссылается никто), выпадают. Один порядок у
/// [`listing_strings`] и `listing_string_labels`.
pub(crate) fn listing_order(scan: &[FoundString], by_ref: &[FoundString]) -> Vec<(bool, usize)> {
    let gone = by_ref::superseded(scan, by_ref);
    let mut out = Vec::with_capacity(scan.len() + by_ref.len());
    let (mut i, mut j) = (0, 0);
    while i < scan.len() || j < by_ref.len() {
        if j < by_ref.len() && scan.get(i).is_none_or(|s| by_ref[j].addr < s.addr) {
            out.push((true, j));
            j += 1;
        } else {
            if !gone[i] {
                out.push((false, i));
            }
            i += 1;
        }
    }
    out
}

/// Скан ([`all_strings`]) и строки по ссылке ([`referenced_strings`]) одним
/// списком по адресу — строки листинга проанализированного образа, поиска
/// и имён `Ctrl+G` ([`listing_order`]). Строки не пересекаются.
#[salsa::tracked(returns(ref))]
pub fn listing_strings(db: &dyn Db, img: ImageInput) -> Vec<FoundString> {
    let scan = all_strings(db, img);
    let by_ref = referenced_strings(db, img);
    listing_order(scan, by_ref)
        .into_iter()
        .map(|(r, i)| if r { by_ref[i].clone() } else { scan[i].clone() })
        .collect()
}

/// Строки окна «Строки» и MCP `strings` после анализа: скан вне кода
/// ([`strings`]), строки по ссылке ([`referenced_strings`]) и строки скана в
/// исполняемых секциях, на начало которых ссылаются (`.ncg0` `Engine.dll`,
/// `/MERGE:.rdata=.text`), — по адресу. Второе значение — у каждой строки,
/// найдена ли она ссылкой (не сканом вне кода).
#[salsa::tracked(returns(ref))]
pub fn strings_with_refs(db: &dyn Db, img: ImageInput) -> Vec<(FoundString, bool)> {
    let image = img.parsed(db);
    let code_refs = crate::data_refs(db, img);
    let ptr_refs = crate::data_pointer_refs(db, img);
    let referenced = |a: u64| code_refs.is_target(a) || ptr_refs.is_target(a);
    listing_strings(db, img)
        .iter()
        .filter_map(|s| {
            let scan = all_strings(db, img).binary_search_by_key(&s.addr, |x| x.addr).is_ok();
            let exec = image.is_executable(s.addr);
            match (scan, exec) {
                (true, false) => Some((s.clone(), false)),
                (true, true) => referenced(s.addr).then(|| (s.clone(), true)),
                (false, _) => Some((s.clone(), true)),
            }
        })
        .collect()
}

/// Все проходы скана по одному отрезку. `zero_after` — за отрезком нули
/// (терминатор может лежать там).
pub(crate) fn scan_stretch(base: u64, bytes: &[u8], zero_after: bool, out: &mut Vec<FoundString>) {
    scan::scan_8bit(base, bytes, zero_after, out);
    scan::scan_utf16(base, bytes, zero_after, out);
    scan::scan_utf32(base, bytes, zero_after, out);
}
