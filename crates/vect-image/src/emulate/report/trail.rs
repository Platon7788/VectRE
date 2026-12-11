//! След прогона (W1): вызовы API по порядку с аргументами и ответом и
//! записанные диапазоны памяти со строкой, найденной в их байтах. Для
//! реверсера это главное после прогона расшифровщика: что он звал и что
//! положил в память.
//!
//! Длинные векторы rdex урезаются здесь: первые [`MAX_CALL_LOG`] вызовов и
//! первые [`MAX_WRITE_LIST`] диапазонов, остальное — счётчиком `*_cut`.
//! Имена и строки из гостя проходят [`GuestText`].

use rdex::facts::{ApiCalled, Author, CallModel, WriteRegion, Written};

use crate::GuestText;

/// Вызовов в журнале отчёта, не больше.
pub const MAX_CALL_LOG: usize = 256;
/// Записанных диапазонов в списке отчёта, не больше.
pub const MAX_WRITE_LIST: usize = 64;
/// Байт диапазона, сохранённых для просмотра, не больше.
pub const MAX_WRITE_BYTES: usize = 256;
/// Аргументов вызова в журнале: rdex кладёт восемь слотов, не зная, сколько
/// их у API; четыре — регистровые слоты Win64.
const ARGS_SHOWN: usize = 4;
/// Самая короткая строка, которую стоит назвать.
const MIN_STRING: usize = 4;

/// Один вызов API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedCall {
    pub step: u64,
    pub call_site: u64,
    pub name: GuestText,
    /// Первая библиотека, из которой имя импортировано.
    pub library: Option<GuestText>,
    /// Первые слоты аргументов, как они легли.
    pub args: Vec<u64>,
    /// Кто ответил: `shim`, `world`, `unchecked`, … (snake case).
    pub model: &'static str,
    pub returned: Option<u64>,
    /// `captured`: the dump's own code the call ran, the target its import
    /// slot held when the process was dumped.
    pub captured: Option<u64>,
}

/// Один записанный диапазон.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenRange {
    pub va: u64,
    pub len: u64,
    /// Где: `heap`, `image`, `own_frame`, `buffer`, … (snake case).
    pub region: &'static str,
    /// Секция образа, если диапазон в образе.
    pub section: Option<String>,
    /// Номер буфера-аргумента (с нуля), если диапазон в нём.
    pub buffer: Option<u16>,
    /// Первые [`MAX_WRITE_BYTES`] байт диапазона, как они легли в конце.
    pub bytes: Vec<u8>,
    /// Кто писал последним: `guest`, `api` (ответ на вызов) или
    /// `exception` (доставка исключения: запись, контекст, кадр диспетчера).
    pub by: &'static str,
    pub freed: bool,
    pub rewritten: bool,
    /// Самая длинная строка в байтах (`ascii:` или `utf16:`), от
    /// четырёх символов.
    pub text: Option<GuestText>,
}

pub(super) fn call(c: &ApiCalled) -> LoggedCall {
    LoggedCall {
        step: c.step,
        call_site: c.call_site,
        name: GuestText::new(&c.name),
        library: c.libraries.first().map(|l| GuestText::new(l)),
        args: c.args.iter().take(ARGS_SHOWN).copied().collect(),
        model: model(&c.answered),
        returned: c.returned,
        captured: match c.answered {
            CallModel::Captured { target, .. } => Some(target),
            _ => None,
        },
    }
}

pub(super) fn written(w: &Written, section: &dyn Fn(u32) -> Option<String>) -> WrittenRange {
    let (section, buffer) = match w.region {
        WriteRegion::Image { rva, .. } => (section(rva), None),
        WriteRegion::Buffer { index, .. } => (None, Some(index)),
        _ => (None, None),
    };
    WrittenRange {
        va: w.va,
        len: w.bytes.len() as u64,
        region: region(&w.region),
        section,
        buffer,
        bytes: w.bytes.iter().take(MAX_WRITE_BYTES).copied().collect(),
        by: author(&w.by),
        freed: w.freed,
        rewritten: w.rewritten,
        text: string_in(&w.bytes),
    }
}

fn model(m: &CallModel) -> &'static str {
    match m {
        CallModel::Shim => "shim",
        CallModel::Unmodelled => "unmodelled",
        CallModel::CrtContract { .. } => "crt_contract",
        CallModel::Unchecked { .. } => "unchecked",
        CallModel::Dispatcher => "dispatcher",
        CallModel::World => "world",
        CallModel::Captured { .. } => "captured",
        _ => "unrecognised",
    }
}

fn region(r: &WriteRegion) -> &'static str {
    match r {
        WriteRegion::OwnFrame => "own_frame",
        WriteRegion::ArgumentArea => "argument_area",
        WriteRegion::Image { .. } => "image",
        WriteRegion::Heap => "heap",
        WriteRegion::Teb => "teb",
        WriteRegion::Peb => "peb",
        WriteRegion::Scratch { .. } => "scratch",
        WriteRegion::Buffer { .. } => "buffer",
        _ => "unrecognised",
    }
}

fn author(a: &Author) -> &'static str {
    match a {
        Author::Guest => "guest",
        Author::Api => "api",
        Author::Exception => "exception",
        _ => "unrecognised",
    }
}

/// Самая длинная строка ASCII или UTF-16LE в `bytes`; при равной длине —
/// ASCII.
fn string_in(bytes: &[u8]) -> Option<GuestText> {
    let printable = |b: u8| b == b' ' || b.is_ascii_graphic();
    let ascii = longest_run(bytes, 1, |u| printable(u[0]));
    let wide = [longest_run(bytes, 2, |u| printable(u[0]) && u[1] == 0), {
        let (start, n) =
            longest_run(bytes.get(1..).unwrap_or(&[]), 2, |u| printable(u[0]) && u[1] == 0);
        (start + 1, n)
    }]
    .into_iter()
    .max_by_key(|&(_, n)| n)
    .unwrap_or((0, 0));
    let (kind, text): (&str, String) = if ascii.1 >= wide.1 && ascii.1 >= MIN_STRING {
        ("ascii", bytes[ascii.0..ascii.0 + ascii.1].iter().map(|&b| char::from(b)).collect())
    } else if wide.1 >= MIN_STRING {
        let units = &bytes[wide.0..wide.0 + wide.1 * 2];
        ("utf16", units.as_chunks::<2>().0.iter().map(|u| char::from(u[0])).collect())
    } else {
        return None;
    };
    Some(GuestText::line(&format!("{kind}:\"{text}\"")))
}

/// Самый длинный ряд единиц по `width` байт, подряд принятых `ok`:
/// (смещение в байтах, длина в единицах).
fn longest_run(bytes: &[u8], width: usize, ok: impl Fn(&[u8]) -> bool) -> (usize, usize) {
    let (mut best, mut run) = ((0, 0), 0);
    for (i, unit) in bytes.chunks_exact(width).enumerate() {
        run = if ok(unit) { run + 1 } else { 0 };
        if run > best.1 {
            best = ((i + 1 - run) * width, run);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::string_in;

    #[test]
    fn the_longest_ascii_or_wide_string_is_named() {
        let s = |b: &[u8]| string_in(b).map(|t| t.display());
        assert_eq!(s(b"\x01\x02hello world\x00\xff"), Some("ascii:\"hello world\"".to_owned()));
        assert_eq!(s(b"h\0e\0l\0l\0o\0\0\0"), Some("utf16:\"hello\"".to_owned()));
        assert_eq!(s(b"\x00h\0i\0!\0"), None);
        assert_eq!(s(b"\x00abc\x00"), None);
        assert_eq!(s(b""), None);
        // Нечётное начало строки UTF-16 тоже находится.
        assert_eq!(s(b"\xffk\0e\0y\0s\0"), Some("utf16:\"keys\"".to_owned()));
    }
}
