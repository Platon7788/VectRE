//! Что лежит по адресу вне инструкций функций — для листинга: строки,
//! указатели, слоты импортов, данные, на которые ссылается код, и имена
//! для всего этого по правилам IDA (`aHelloWorld`, `off_X`, `dword_X`,
//! `unk_X`), а также подсказки для комментариев инструкций (`; "text"`,
//! класс RTTI).
//!
//! Источник строк — тот же запрос `vect_db::strings`, что у окна «Поиск»
//! и «Строки»: что нашёл поиск, то листинг и показывает. В исполняемых
//! секциях (у защищённых образов — вся секция `.ncg0`) строка правило
//! строже: ей нужен терминатор и либо UTF-16, либо ≥ 8 символов, либо
//! ссылка из кода, — иначе `push 44434241h` (`hABCD`) посреди
//! неразобранного кода стал бы строкой. Код, доказанный discovery
//! (инструкции CFG функций), всегда главнее: эти правила касаются только
//! промежутков между инструкциями функций.
//!
//! Здесь только модель — без egui и без salsa; строки листинга собирают
//! `worker::build_chunk` и `line_build`.

use std::collections::{BTreeMap, BTreeSet};

use vect_db::{DataRefKind, DataRefs, FoundString, StringKind};
use vect_image::Image;

use crate::listing_doc::DocSection;

/// Строка в исполняемой секции без ссылки из кода и не UTF-16 — не короче
/// этого (см. модульный комментарий).
const EXEC_ASCII_MIN: usize = 8;
/// Длина текста подсказки `; "…"` до обрезки.
const HINT_MAX_CHARS: usize = 80;
/// Сколько ссылок перечислять в `DATA XREF:` до «…».
const XREF_SHOWN: usize = 2;

/// Всё, что листингу нужно знать о данных образа для одного чанка.
pub(crate) struct DataIndex<'a> {
    pub image: &'a Image,
    pub sections: &'a [DocSection],
    /// `vect_db::strings`, по возрастанию адреса.
    pub strings: &'a [FoundString],
    /// `vect_db::string_labels` — имя каждой строки, в том же порядке.
    pub string_labels: &'a [String],
    /// Слот IAT → `dll!name` (как `worker::import_labels`).
    pub imports: &'a BTreeMap<u64, String>,
    /// Ссылки кода на данные (`vect_db::data_refs`); `None` до конца
    /// discovery — тогда и меток `dword_`/`off_` нет.
    pub refs: Option<&'a DataRefs>,
    /// Функции (отсортированы) и их имена — для `DATA XREF: f+10h` и имён
    /// целей указателей.
    pub funcs: &'a [u64],
    pub names: &'a BTreeMap<u64, String>,
    /// Цели переходов/таблиц внутри функций, у которых есть строка
    /// `loc_X:` (или будет в своём чанке).
    pub code_labels: &'a BTreeSet<u64>,
    /// Ширина указателя образа в байтах.
    pub ptr: usize,
}

/// Имя цели для операнда или указателя.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TargetName {
    /// Функция (`sub_X` или имя): symbol_ref.
    Function(String),
    /// Метка блока внутри функции (`loc_X`): label_ref.
    Label(String),
    /// Строка (`aHello`, `aHello+4`): string_ref.
    Str(String),
    /// Слот импорта (`MessageBoxW`).
    Import(String),
    /// Данные (`off_X`, `dword_X`, `unk_X`).
    Data(String),
}

impl DataIndex<'_> {
    pub fn section_of(&self, addr: u64) -> Option<&DocSection> {
        self.sections.iter().find(|s| (s.start..s.end).contains(&addr))
    }

    pub fn in_sections(&self, addr: u64) -> bool {
        self.section_of(addr).is_some()
    }

    fn executable(&self, addr: u64) -> bool {
        self.section_of(addr).is_some_and(|s| s.executable)
    }

    /// Значение ширины `width` (1, 2, 4, 8) по адресу, little-endian.
    pub fn value_at(&self, addr: u64, width: usize) -> Option<u64> {
        let b = self.image.bytes_at(addr, width)?;
        let mut v = [0u8; 8];
        v[..width].copy_from_slice(b);
        Some(u64::from_le_bytes(v))
    }

    /// Байт на символ строки.
    pub fn unit(s: &FoundString) -> u64 {
        if s.kind == StringKind::Utf16 { 2 } else { 1 }
    }

    /// Длина текста строки в байтах, без терминатора.
    pub fn text_bytes(s: &FoundString) -> u64 {
        s.text.len() as u64 * Self::unit(s)
    }

    /// За текстом строки — нулевой символ её ширины.
    pub fn terminated(&self, s: &FoundString) -> bool {
        let unit = Self::unit(s);
        self.image
            .bytes_at(s.addr + Self::text_bytes(s), unit as usize)
            .is_some_and(|b| b.iter().all(|&c| c == 0))
    }

    /// Длина строки в байтах вместе с терминатором (если он есть).
    pub fn full_bytes(&self, s: &FoundString) -> u64 {
        Self::text_bytes(s) + if self.terminated(s) { Self::unit(s) } else { 0 }
    }

    fn referenced(&self, addr: u64) -> bool {
        self.refs.is_some_and(|r| r.is_target(addr))
    }

    /// Показывает ли листинг строку `s` строкой (правила — в модульном
    /// комментарии).
    pub fn listed(&self, s: &FoundString) -> bool {
        if !self.executable(s.addr) {
            return true;
        }
        self.terminated(s)
            && (s.kind == StringKind::Utf16
                || s.text.len() >= EXEC_ASCII_MIN
                || self.referenced(s.addr))
    }

    /// Имя строки (`aHello`, `aHello_0`) — из `vect_db::string_labels`.
    /// `s` — элемент [`Self::strings`].
    pub fn string_name(&self, s: &FoundString) -> String {
        let i = (std::ptr::from_ref(s) as usize).wrapping_sub(self.strings.as_ptr() as usize)
            / size_of::<FoundString>();
        self.string_labels.get(i).cloned().unwrap_or_else(|| vect_db::string_label(&s.text, s.addr))
    }

    /// Показываемая строка, начинающаяся ровно на `addr`.
    pub fn string_at(&self, addr: u64) -> Option<&FoundString> {
        let i = self.strings.partition_point(|s| s.addr < addr);
        self.strings[i..].iter().take_while(|s| s.addr == addr).find(|s| self.listed(s))
    }

    /// Показываемая строка, внутри текста (или терминатора) которой лежит
    /// `addr`, но не на её начале; со смещением.
    pub fn string_containing(&self, addr: u64) -> Option<(&FoundString, u64)> {
        let i = self.strings.partition_point(|s| s.addr < addr);
        // Строки двух видов могут перекрываться (UTF-16 с нечётного адреса
        // и ASCII рядом) — достаточно пары ближайших.
        self.strings[..i]
            .iter()
            .rev()
            .take(4)
            .find(|s| addr < s.addr + self.full_bytes(s) && self.listed(s))
            .map(|s| (s, addr - s.addr))
    }

    /// Начало ближайшей показываемой строки в `(after, before)`.
    pub fn next_string_start(&self, after: u64, before: u64) -> Option<u64> {
        let i = self.strings.partition_point(|s| s.addr <= after);
        self.strings[i..]
            .iter()
            .take_while(|s| s.addr < before)
            .find(|s| self.listed(s))
            .map(|s| s.addr)
    }

    /// Ближайшая цель ссылки кода в `(after, before)`.
    pub fn next_ref_target(&self, after: u64, before: u64) -> Option<u64> {
        self.refs.and_then(|r| r.next_target(after, before))
    }

    /// Слот импорта по адресу: короткое имя (`MessageBoxW`) и полное
    /// (`user32.dll!MessageBoxW`).
    pub fn import_at(&self, addr: u64) -> Option<(&str, &str)> {
        let full = self.imports.get(&addr)?;
        let short = full.rsplit_once('!').map_or(full.as_str(), |(_, n)| n);
        Some((short, full))
    }

    /// Имя функции по началу — пользовательское или `sub_X`.
    fn function_name(&self, addr: u64) -> Option<String> {
        if let Some(n) = self.names.get(&addr) {
            return Some(n.clone());
        }
        self.funcs.binary_search(&addr).is_ok().then(|| format!("sub_{addr:X}"))
    }

    /// Похоже ли значение слота на указатель, который листинг покажет
    /// `offset`: цель — функция, метка, строка, слот импорта или данные, на
    /// которые ссылается код.
    pub fn pointer_target(&self, value: u64) -> Option<TargetName> {
        if value == 0 || !self.in_sections(value) {
            return None;
        }
        if let Some(n) = self.function_name(value) {
            return Some(TargetName::Function(n));
        }
        if self.code_labels.contains(&value) {
            return Some(TargetName::Label(format!("loc_{value:X}")));
        }
        self.data_name(value)
    }

    /// Имя данных по адресу для операнда инструкции или цели указателя:
    /// слот импорта, строка (или смещение в ней), данные со ссылкой кода.
    pub fn data_name(&self, addr: u64) -> Option<TargetName> {
        if let Some((short, _)) = self.import_at(addr) {
            return Some(TargetName::Import(short.to_owned()));
        }
        if let Some(s) = self.string_at(addr) {
            return Some(TargetName::Str(self.string_name(s)));
        }
        if let Some((s, off)) = self.string_containing(addr) {
            return Some(TargetName::Str(format!("{}+{off:X}h", self.string_name(s))));
        }
        if self.referenced(addr) {
            return Some(TargetName::Data(self.data_label(addr)));
        }
        None
    }

    /// Метка данных, на которые ссылается код (не строки и не импорта):
    /// `off_X` — если там указатель ширины образа внутрь секций, иначе по
    /// ширине доступа (`dword_X`), иначе `unk_X`.
    pub fn data_label(&self, addr: u64) -> String {
        let size = self.refs.map_or(0, |r| r.access_size(addr));
        if (size == 0 || usize::from(size) == self.ptr)
            && addr.is_multiple_of(self.ptr as u64)
            && self.value_at(addr, self.ptr).is_some_and(|v| v != 0 && self.in_sections(v))
        {
            return format!("off_{addr:X}");
        }
        format!("{}{addr:X}", vect_db::sized_prefix(size))
    }

    /// Ширина доступа кода к адресу, если она — ширина директивы
    /// (`db`/`dw`/`dd`/`dq`).
    pub fn access_width(&self, addr: u64) -> Option<usize> {
        let size = self.refs.map_or(0, |r| r.access_size(addr));
        matches!(size, 1 | 2 | 4 | 8).then_some(usize::from(size))
    }

    pub fn is_ref_target(&self, addr: u64) -> bool {
        self.referenced(addr)
    }

    /// Подсказка к инструкции, ссылающейся на `addr`: текст строки,
    /// класс RTTI-дескриптора, строка за указателем. `None` — сказать
    /// нечего сверх того, что покажет операнд.
    pub fn hint_of(&self, addr: u64) -> Option<String> {
        let string_hint = |s: &FoundString| {
            let text = demangled_or(&s.text);
            Some(quote(&text))
        };
        if let Some(s) = self.string_at(addr) {
            return string_hint(s);
        }
        if let Some(class) = self.rtti_type_at(addr) {
            return Some(format!("{class} RTTI Type Descriptor"));
        }
        // Указатель на строку: `mov eax, off_X` → `; "text"`.
        if self.refs.is_some_and(|r| {
            r.to(addr)
                .iter()
                .any(|x| x.kind == DataRefKind::Access && usize::from(x.size) == self.ptr)
        }) && let Some(v) = self.value_at(addr, self.ptr)
            && let Some(s) = self.string_at(v)
        {
            return string_hint(s);
        }
        None
    }

    /// `TypeDescriptor` MSVC по адресу: `{pVFTable, spare, name[]}`, имя
    /// — `.?AV…@@` через два указателя. Демангл — rdex.
    pub fn rtti_type_at(&self, addr: u64) -> Option<String> {
        let name_at = addr.checked_add(2 * self.ptr as u64)?;
        let s = self.string_at(name_at).or_else(|| {
            let i = self.strings.partition_point(|s| s.addr < name_at);
            self.strings.get(i).filter(|s| s.addr == name_at)
        })?;
        if !s.text.starts_with(".?A") {
            return None;
        }
        vect_db::demangle(&s.text)
    }

    /// Комментарий строки данных: демангл имени (для строк-имён) и
    /// `DATA XREF: f+10h ↑o` по первым ссылкам кода.
    pub fn item_comment(&self, addr: u64, text: Option<&str>) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        if let Some(t) = text
            && let Some(d) = vect_db::demangle(t)
        {
            parts.push(d);
        }
        if let Some(class) = self.rtti_type_at(addr) {
            parts.push(format!("{class} RTTI Type Descriptor"));
        }
        if let Some(x) = self.xref_text(addr) {
            parts.push(x);
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }

    /// `DATA XREF: sub_X+1Ah ↑o, main+4h ↓r (+3)`.
    pub fn xref_text(&self, addr: u64) -> Option<String> {
        let refs = self.refs?.to(addr);
        if refs.is_empty() {
            return None;
        }
        let mut out = String::from("DATA XREF: ");
        for (i, r) in refs.iter().take(XREF_SHOWN).enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let dir = if r.from < addr { '\u{2191}' } else { '\u{2193}' };
            let kind = match r.kind {
                DataRefKind::Offset => 'o',
                DataRefKind::Access => 'r',
            };
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!("{} {dir}{kind}", self.where_is(r.from)),
            );
        }
        if refs.len() > XREF_SHOWN {
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(" (+{})", refs.len() - XREF_SHOWN),
            );
        }
        Some(out)
    }

    /// `имя+смещение` для адреса кода.
    fn where_is(&self, addr: u64) -> String {
        let i = self.funcs.partition_point(|&a| a <= addr);
        match i.checked_sub(1).map(|i| self.funcs[i]) {
            Some(f) => {
                let name = self.function_name(f).unwrap_or_else(|| format!("sub_{f:X}"));
                if f == addr { name } else { format!("{name}+{:X}h", addr - f) }
            }
            None => format!("{addr:X}"),
        }
    }
}

/// Текст строки для комментария — демангл, если это имя.
fn demangled_or(text: &str) -> String {
    vect_db::demangle(text).unwrap_or_else(|| text.to_owned())
}

/// `"text"` с C-экранированием `"` и `\`, обрезанный до
/// [`HINT_MAX_CHARS`] символов с `…`.
pub(crate) fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(HINT_MAX_CHARS) + 4);
    out.push('"');
    for (i, c) in text.chars().enumerate() {
        if i == HINT_MAX_CHARS {
            out.push('…');
            break;
        }
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_escapes_and_truncates() {
        assert_eq!(quote(r#"a"b\c"#), r#""a\"b\\c""#);
        let long = "x".repeat(HINT_MAX_CHARS + 5);
        let q = quote(&long);
        assert!(q.ends_with("…\""), "{q}");
        assert_eq!(q.chars().count(), HINT_MAX_CHARS + 3);
    }
}
