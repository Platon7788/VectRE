//! Что лежит по адресу вне инструкций функций — для листинга: строки,
//! указатели, слоты импортов, данные, на которые ссылается код или другие
//! данные, структуры RTTI и vftable'ы, `UNWIND_INFO`, и имена для всего
//! этого по правилам IDA (`aHelloWorld`, `off_X`, `dword_X`, `unk_X`,
//! `??_7Foo@@6B@`), а также подсказки для комментариев инструкций
//! (`; "text"`, класс RTTI).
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
//! **Имя адреса — функция глобальных фактов**, не того, какой чанк его
//! рисует: операнд `offset unk_X` в одном чанке и строка `unk_X` в другом
//! получают имя из одного и того же [`DataIndex::data_name`]. Всякий адрес,
//! который называет ссылка (кода — `vect_db::data_refs`, данных —
//! `vect_db::data_pointer_refs`), получает в своём чанке строку с этим
//! именем (метка данных или `loc_X:` перед инструкцией).
//!
//! Здесь только модель — без egui и без salsa; строки листинга собирают
//! `chunk_build` и `line_build`.

use std::collections::{BTreeMap, BTreeSet};

use vect_db::{DataRef, DataRefKind, DataRefs, FoundString, LayoutItems, LayoutKind, StringKind};
use vect_image::Image;

use crate::i18n::{Key, Locale};
use crate::listing_doc::DocSection;

/// F21: подсказка строки данных с типом в чанке — адрес и строка карты
/// данных; текст на языке интерфейса собирается при показе (UI-4,
/// [`DataIndex::typed_tip`]).
pub(crate) type ChunkTip = (u64, vect_db::DataTypeRow);

mod xref;

pub(crate) use xref::{ItemComment, XrefRef, xref_comments};

/// Строка в исполняемой секции без ссылки из кода и не UTF-16 — не короче
/// этого (см. модульный комментарий).
const EXEC_ASCII_MIN: usize = 8;
/// Длина текста подсказки `; "…"` до обрезки.
const HINT_MAX_CHARS: usize = 80;

/// Всё, что листингу нужно знать о данных образа для одного чанка.
pub(crate) struct DataIndex<'a> {
    pub image: &'a Image,
    /// Секции по возрастанию начала (поиск — двоичный: у дампа их 10^5).
    pub sections: &'a [DocSection],
    /// `vect_db::strings`, по возрастанию адреса.
    pub strings: &'a [FoundString],
    /// `vect_db::string_labels` — имя каждой строки, в том же порядке.
    pub string_labels: &'a [String],
    /// Слот IAT → `dll!name` (как `worker::import_labels`).
    pub imports: &'a BTreeMap<u64, String>,
    /// Ссылки кода на данные (`vect_db::data_refs`); `None` до конца
    /// discovery — тогда и меток `dword_`/`off_` по коду нет.
    pub refs: Option<&'a DataRefs>,
    /// Ссылки данных на данные по релокациям (`vect_db::data_pointer_refs`)
    /// — факт о байтах, есть и до discovery.
    pub ptr_refs: &'a DataRefs,
    /// Поля-RVA x64 модуля чанка (`vect_db::rva_refs_near`: RTTI, `.pdata`).
    pub rva_refs: Option<&'a DataRefs>,
    /// Слоты-указатели по релокациям (`vect_db::pointer_relocations`), по
    /// возрастанию.
    pub relocs: &'a [u64],
    /// vftable'ы и структуры RTTI модуля чанка (`vect_db::layout_near`).
    pub layout: Option<&'a LayoutItems>,
    /// `UNWIND_INFO` x64 (`vect_db::unwind_infos`), по возрастанию.
    pub unwind: &'a [u64],
    /// Функции (отсортированы) и их имена — для `DATA XREF: f+10h` и имён
    /// целей указателей.
    pub funcs: &'a [u64],
    pub names: &'a BTreeMap<u64, String>,
    /// Цели переходов/таблиц внутри функций, у которых есть строка
    /// `loc_X:` (или будет в своём чанке).
    pub code_labels: &'a BTreeSet<u64>,
    /// Начало инструкции CFG какой-нибудь функции (не только чанка):
    /// ссылка туда — `loc_X`, и чанк цели ставит перед ней метку.
    pub code_at: &'a dyn Fn(u64) -> bool,
    /// Ширина указателя образа в байтах.
    pub ptr: usize,
    /// LST-1: режим показа имён — имена структур rdex (`??_7Foo@@6B@`);
    /// `imports` и `names` приходят уже в нём.
    pub display: vect_db::NameDisplay,
    /// LST-2: сколько ссылок `XREF` показывать у элемента (настройка
    /// «Листинг»).
    pub xref_cap: usize,
    /// F21: карта данных модуля чанка (`vect_db::module_data_types`) — только
    /// если она уже построена (`worker::data_maps`): чанк её не ждёт.
    pub data_types: Option<&'a vect_db::DataTypes>,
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
    /// Данные (`off_X`, `dword_X`, `unk_X`, `??_7Foo@@6B@`).
    Data(String),
}

/// Секция, содержащая `addr`, в отсортированном по началу срезе.
pub(crate) fn section_in(sections: &[DocSection], addr: u64) -> Option<&DocSection> {
    let i = sections.partition_point(|s| s.start <= addr).checked_sub(1)?;
    sections.get(i).filter(|s| addr < s.end)
}

impl DataIndex<'_> {
    pub fn section_of(&self, addr: u64) -> Option<&DocSection> {
        section_in(self.sections, addr)
    }

    pub fn in_sections(&self, addr: u64) -> bool {
        self.section_of(addr).is_some()
    }

    pub fn executable(&self, addr: u64) -> bool {
        self.section_of(addr).is_some_and(|s| s.executable)
    }

    /// Значение ширины `width` (1, 2, 4, 8) по адресу, little-endian.
    pub fn value_at(&self, addr: u64, width: usize) -> Option<u64> {
        let b = self.image.bytes_at(addr, width)?;
        let mut v = [0u8; 8];
        v[..width].copy_from_slice(&b);
        Some(u64::from_le_bytes(v))
    }

    /// Байт в единице кодировки строки (ширина терминатора).
    pub fn unit(s: &FoundString) -> u64 {
        s.kind.unit()
    }

    /// Длина текста строки в байтах, без терминатора — из скана (UTF-8 и
    /// суррогаты — не «символ × ширина»).
    pub fn text_bytes(s: &FoundString) -> u64 {
        u64::from(s.bytes)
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

    /// Ссылается ли на адрес код или слот данных.
    fn referenced(&self, addr: u64) -> bool {
        self.ptr_refs.is_target(addr)
            || self.refs.is_some_and(|r| r.is_target(addr))
            || self.rva_refs.is_some_and(|r| r.is_target(addr))
    }

    /// Ссылки на ровно этот адрес — кода и данных, по адресу источника.
    pub fn refs_to(&self, addr: u64) -> Vec<DataRef> {
        let mut out: Vec<DataRef> = self.ptr_refs.to(addr).to_vec();
        for r in [self.refs, self.rva_refs].into_iter().flatten() {
            out.extend_from_slice(r.to(addr));
        }
        out.sort_by_key(|r| (r.from, r.kind));
        out.dedup_by_key(|r| r.from);
        out
    }

    /// Показывает ли листинг строку `s` строкой (правила — в модульном
    /// комментарии).
    pub fn listed(&self, s: &FoundString) -> bool {
        if !self.executable(s.addr) {
            return true;
        }
        self.terminated(s)
            && (!matches!(s.kind, StringKind::Ascii | StringKind::Utf8)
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

    /// Ближайшая цель ссылки (кода или данных) в `(after, before)`.
    pub fn next_ref_target(&self, after: u64, before: u64) -> Option<u64> {
        [self.refs, Some(self.ptr_refs), self.rva_refs]
            .into_iter()
            .flatten()
            .filter_map(|r| r.next_target(after, before))
            .min()
    }

    /// Слот-указатель по релокации.
    pub fn is_reloc(&self, addr: u64) -> bool {
        self.relocs.binary_search(&addr).is_ok()
    }

    /// Начало `UNWIND_INFO`.
    pub fn is_unwind(&self, addr: u64) -> bool {
        self.unwind.binary_search(&addr).is_ok()
    }

    /// Слот импорта по адресу: короткое имя (`MessageBoxW`) и полное
    /// (`user32.dll!MessageBoxW`).
    pub fn import_at(&self, addr: u64) -> Option<(&str, &str)> {
        let full = self.imports.get(&addr)?;
        // Модуль `!` не содержит, демангл — может (`operator!=`).
        let short = full.split_once('!').map_or(full.as_str(), |(_, n)| n);
        Some((short, full))
    }

    /// Имя функции по началу — пользовательское или `sub_X`.
    fn function_name(&self, addr: u64) -> Option<String> {
        if let Some(n) = self.names.get(&addr) {
            return Some(n.clone());
        }
        self.funcs.binary_search(&addr).is_ok().then(|| format!("sub_{addr:X}"))
    }

    /// Имя цели указателя или операнда-адреса: функция, метка кода или
    /// [`Self::data_name`]. `None` — адрес ничем не назван.
    pub fn pointer_target(&self, value: u64) -> Option<TargetName> {
        if value == 0 || !self.in_sections(value) {
            return None;
        }
        if let Some(n) = self.function_name(value) {
            return Some(TargetName::Function(n));
        }
        self.data_name(value)
    }

    /// F21: элемент карты данных на `addr`, который листинг рисует строкой с
    /// типом: глобал (заголовочный, класса, по искажённому имени) или
    /// структура заголовка — с именем или типом.
    pub fn typed_at(&self, addr: u64) -> Option<&vect_db::DataTypeRow> {
        self.data_types?.starting_at(addr).iter().find(|r| {
            matches!(r.kind, "global" | "structure") && (r.label().is_some() || r.ty.is_some())
        })
    }

    /// F21: подсказка строки элемента карты данных на языке `loc` (UI-4):
    /// заголовок `вид тип — ступень`, затем строки имени, доказательства и
    /// откуда значение. UI-POP: доказательство и значение — словами языка
    /// интерфейса по виду (`proof_kinds`, `value`); текст rdex — только
    /// приглушённой цитатой и только если среди видов есть незнакомый
    /// (`other`): ни одного английского слова в русской подсказке, кроме
    /// имён и кода.
    pub fn typed_tip(
        row: &vect_db::DataTypeRow,
        loc: Locale,
    ) -> (String, Vec<(egui_listing::HintKind, String)>) {
        use egui_listing::HintKind;
        let kind = match row.kind {
            "global" => loc.t(Key::TypedKindGlobal),
            "structure" => loc.t(Key::TypedKindStructure),
            other => other,
        };
        let tier = match row.tier.as_str() {
            "proven" => loc.t(Key::TypedTierProven),
            "inferred" => loc.t(Key::TypedTierInferred),
            "candidate" => loc.t(Key::TypedTierCandidate),
            other => other,
        };
        let ty = row.ty.as_deref().unwrap_or("");
        let title = format!("{kind} {ty} — {tier}");
        let mut lines = Vec::new();
        let name =
            |n: &str, from: Key| format!("{}: {n} ({})", loc.t(Key::TypedTipName), loc.t(from));
        if let Some(n) = &row.name {
            lines.push((HintKind::Text, name(n, Key::TypedTipFromArtifact)));
        } else if let Some(n) = row.conventional {
            lines.push((HintKind::Text, name(n, Key::TypedTipFromConvention)));
        }
        let mut kinds: Vec<&str> = Vec::new();
        for k in row.proof_kinds.iter().filter_map(|k| proof_key(k)).map(|k| loc.t(k)) {
            if !kinds.contains(&k) {
                kinds.push(k);
            }
        }
        if !kinds.is_empty() {
            let mut text = format!("{}: {}", loc.t(Key::TypedTipProof), kinds.join("; "));
            if row.proofs_more > 0 {
                let more = loc.t(Key::TypedProofMore).replace("{n}", &row.proofs_more.to_string());
                text.push_str(&format!(" ({more})"));
            }
            lines.push((HintKind::Text, text));
        }
        if row.proof_kinds.iter().any(|k| proof_key(k).is_none()) {
            let quote = loc.t(Key::TypedProofRdexQuote).replace("{text}", &row.proof);
            lines.push((HintKind::Dim, quote));
        }
        let value_key = match row.value {
            "file" => Key::TypedValueFile,
            "zero-fill" => Key::TypedValueZeroFill,
            "dump=file" => Key::TypedValueDumpEqualsFile,
            "dump≠file" => Key::TypedValueDumpDiffers,
            "not-captured" => Key::TypedValueNotCaptured,
            "memory" => Key::TypedValueMemory,
            _ => Key::TypedValueOther,
        };
        let mut value = format!("{}: {}", loc.t(Key::TypedTipValue), loc.t(value_key));
        if let Some(w) = row.word {
            value.push_str(&format!(" = {w:#x}"));
        }
        lines.push((HintKind::Text, value));
        (title, lines)
    }

    /// Имя структуры rdex в режиме показа.
    pub fn shown(&self, raw: &str) -> String {
        vect_db::shown_name(raw, self.display).into_owned()
    }

    /// Имя данных (или кода внутри функции) по адресу: пользовательское,
    /// метка `loc_X`, слот импорта, структура rdex (`??_R4Foo@@6B@`),
    /// строка (или смещение в ней), `unwind_X`, данные со ссылкой.
    pub fn data_name(&self, addr: u64) -> Option<TargetName> {
        if let Some(n) = self.names.get(&addr) {
            return Some(TargetName::Data(n.clone()));
        }
        if self.code_labels.contains(&addr) || (self.executable(addr) && (self.code_at)(addr)) {
            return Some(TargetName::Label(format!("loc_{addr:X}")));
        }
        if let Some((short, _)) = self.import_at(addr) {
            return Some(TargetName::Import(short.to_owned()));
        }
        if let Some(item) = self.layout.and_then(|l| l.at(addr)) {
            return Some(TargetName::Data(self.shown(&item.symbol)));
        }
        if let Some(name) = self.typed_at(addr).and_then(vect_db::DataTypeRow::label) {
            return Some(TargetName::Data(self.shown(name)));
        }
        if let Some(s) = self.string_at(addr) {
            return Some(TargetName::Str(self.string_name(s)));
        }
        if let Some((s, off)) = self.string_containing(addr) {
            return Some(TargetName::Str(format!("{}+{off:X}h", self.string_name(s))));
        }
        if self.is_unwind(addr) {
            return Some(TargetName::Data(format!("unwind_{addr:X}")));
        }
        if self.referenced(addr) {
            return Some(TargetName::Data(self.data_label(addr)));
        }
        None
    }

    /// Метка адреса, на который ссылаются (не строки, не импорта, не
    /// структуры rdex): `off_X` — если там указатель ширины образа внутрь
    /// секций, иначе по ширине доступа кода (`dword_X`), иначе `unk_X`.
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

    /// Имя, под которым строка данных на `addr` видна в листинге (метка
    /// её строки) — то же, что [`Self::data_name`] даёт ссылке на неё.
    pub fn item_label(&self, addr: u64) -> Option<String> {
        match self.data_name(addr)? {
            TargetName::Str(n) | TargetName::Data(n) | TargetName::Import(n)
                if !n.contains('+') =>
            {
                Some(n)
            }
            _ => None,
        }
    }

    /// Ширина доступа кода к адресу, если она — ширина директивы
    /// (`db`/`dw`/`dd`/`dq`).
    pub fn access_width(&self, addr: u64) -> Option<usize> {
        let size = self.refs.map_or(0, |r| r.access_size(addr));
        matches!(size, 1 | 2 | 4 | 8).then_some(usize::from(size))
    }

    /// Адрес — в коде (метка блока или инструкция в исполняемой секции).
    pub fn is_code(&self, addr: u64) -> bool {
        self.code_labels.contains(&addr) || (self.executable(addr) && (self.code_at)(addr))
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
        if let Some(d) = self.layout_comment(addr) {
            return Some(d);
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

    /// Демангл имени структуры rdex на `addr` (`const Foo::`vftable'`).
    pub fn layout_comment(&self, addr: u64) -> Option<String> {
        let item = self.layout?.at(addr)?;
        Some(vect_db::demangle(&item.symbol).unwrap_or_else(|| match item.kind {
            LayoutKind::VTable => "vftable".to_owned(),
            _ => item.symbol.clone(),
        }))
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

    /// Комментарий строки данных — по строке листинга на часть, как у
    /// IDA: демангл имени (строки-имени, структуры rdex, класса
    /// дескриптора), затем `DATA XREF: …` ([`xref::xref_comments`]: по
    /// строке на ссылку, не больше [`Self::xref_cap`], у последней показанной
    /// ` ...`, если есть ещё; каждая ведёт к месту ссылки). Первый элемент
    /// идёт в комментарий самой строки, прочие — строками-продолжениями.
    pub fn item_comments(&self, addr: u64, text: Option<&str>) -> Vec<ItemComment> {
        let mut head: Vec<String> = Vec::new();
        if let Some(t) = text
            && let Some(d) = vect_db::demangle(t)
        {
            head.push(d);
        }
        if let Some(d) = self.layout_comment(addr) {
            head.push(d);
        } else if let Some(class) = self.rtti_type_at(addr) {
            head.push(format!("{class} RTTI Type Descriptor"));
        }
        let mut out = Vec::new();
        if !head.is_empty() {
            out.push(ItemComment::plain(head.join(" · ")));
        }
        out.extend(self.xref_lines(addr));
        out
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

/// UI-POP: ключ перевода вида доказательства rdex (`vect_db::proof_kind`);
/// `None` — вид, которого этот VectRE не знает (`other`): подсказка
/// показывает текст rdex цитатой.
fn proof_key(kind: &str) -> Option<Key> {
    Some(match kind {
        "receiver_class" => Key::TypedProofReceiverClass,
        "rtti_hierarchy" => Key::TypedProofRttiHierarchy,
        "vtable_subobject" => Key::TypedProofVtableSubobject,
        "vtable_slot" => Key::TypedProofVtableSlot,
        "thunk_followed" => Key::TypedProofThunkFollowed,
        "jump_stub_followed" => Key::TypedProofJumpStubFollowed,
        "import_stub" => Key::TypedProofImportStub,
        "subobject_unresolved" => Key::TypedProofSubobjectUnresolved,
        "ambiguous_vtable" => Key::TypedProofAmbiguousVtable,
        "slot_shape_only" => Key::TypedProofSlotShapeOnly,
        "xfg_match" => Key::TypedProofXfgMatch,
        "cfg_valid" => Key::TypedProofCfgValid,
        "observed_in_dump" => Key::TypedProofObservedInDump,
        "export_name" => Key::TypedProofExportName,
        "symbol_name" => Key::TypedProofSymbolName,
        "vptr_store" => Key::TypedProofVptrStore,
        "constructor_store" => Key::TypedProofConstructorStore,
        "pogo_group" => Key::TypedProofPogoGroup,
        "relocation" => Key::TypedProofRelocation,
        "header_stated" => Key::TypedProofHeaderStated,
        "rtti_object" => Key::TypedProofRttiObject,
        "pointer_table_scan" => Key::TypedProofPointerTableScan,
        "jump_table_dispatch" => Key::TypedProofJumpTableDispatch,
        "code_reference" => Key::TypedProofCodeReference,
        "pointer_reference" => Key::TypedProofPointerReference,
        "string_terminator" => Key::TypedProofStringTerminator,
        "access_width" => Key::TypedProofAccessWidth,
        "crt_consumer" => Key::TypedProofCrtConsumer,
        "crt_bracket" => Key::TypedProofCrtBracket,
        "crt_emulation_certificate" => Key::TypedProofCrtEmulationCertificate,
        "init_final_store" => Key::TypedProofInitFinalStore,
        "init_constructor_summary" => Key::TypedProofInitConstructorSummary,
        "init_atexit_destructor" => Key::TypedProofInitAtexitDestructor,
        "init_atexit_call" => Key::TypedProofInitAtexitCall,
        "init_census_global" => Key::TypedProofInitCensusGlobal,
        "atexit_decoded_entry" => Key::TypedProofAtexitDecodedEntry,
        _ => return None,
    })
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

    #[test]
    fn section_in_is_a_binary_search() {
        let s = |name: &str, start, end| DocSection {
            name: name.into(),
            start,
            end,
            executable: false,
        };
        let secs = [s("a", 0x1000, 0x2000), s("b", 0x3000, 0x4000)];
        assert_eq!(section_in(&secs, 0x1FFF).map(|s| s.name.as_str()), Some("a"));
        assert!(section_in(&secs, 0x2000).is_none());
        assert_eq!(section_in(&secs, 0x3000).map(|s| s.name.as_str()), Some("b"));
        assert!(section_in(&secs, 0x4000).is_none());
    }
}
