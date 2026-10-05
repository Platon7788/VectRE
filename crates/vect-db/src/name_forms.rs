//! Формы имени для показа (LST-1): короткая как у IDA, полный демангл и
//! сырое имя — одно имя считается раз на процесс.
//!
//! Только показ: ключи, `.vectre`, ответы MCP по ключам — всегда сырое имя
//! (UND-1: «на тексте демангла ничего не хранится»). Короткая форма — то,
//! что IDA показывает в списке функций при «short names»
//! (`UConstantColor::GetColor(float)`): без возвращаемого типа, соглашения о
//! вызове, доступа, `const` у `this` и слов `class`/`struct`/`enum`,
//! `unsigned int` → `uint`; собирается из структуры демангла rdex
//! (`rdex::facts::msvc_structured`, фасад 13), а где структуры нет
//! (RTTI, `vftable`, отказ rdex) — из полного текста теми же правилами.

mod kind;
mod short;
mod std_names;
#[cfg(test)]
mod tests;
mod text;

use std::borrow::Cow;
use std::sync::{Arc, Mutex, PoisonError};

use vect_ir::ImageHashMap;

pub use kind::{SymbolClass, export_names_data, symbol_class};

/// Как показывать имена (настройка UI, LST-1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum NameDisplay {
    /// `Class::method(args)` — как список функций IDA (умолчание).
    #[default]
    Short,
    /// Весь демангл: доступ, возвращаемый тип, соглашение, `const`.
    Full,
    /// Сырое имя, как в образе.
    Mangled,
}

impl NameDisplay {
    /// Все режимы в порядке переключателя настроек.
    pub const ALL: [Self; 3] = [Self::Short, Self::Full, Self::Mangled];

    /// Слово настройки в `VectRE.app` (не переводится).
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Full => "full",
            Self::Mangled => "mangled",
        }
    }

    /// Обратное к [`Self::key`]; незнакомое слово — `None`.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.key() == key)
    }
}

/// Демангл одного имени: полный текст, короткая форма и имя без
/// параметров (для выражений C: `Foo::bar`, не `Foo::bar(int)(a1)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameForms {
    pub full: String,
    pub short: String,
    pub bare: String,
}

impl NameForms {
    /// Форма для режима; `raw` — сырое имя (режим [`NameDisplay::Mangled`]).
    #[must_use]
    pub fn shown<'a>(&'a self, raw: &'a str, mode: NameDisplay) -> &'a str {
        match mode {
            NameDisplay::Short => &self.short,
            NameDisplay::Full => &self.full,
            NameDisplay::Mangled => raw,
        }
    }
}

/// Самое длинное имя, которое отдаём демангеру (как [`crate::demangle`]).
const NAME_MAX: usize = 1024;

/// Сколько имён держит кэш, прежде чем начать заново: ~200 байт на имя —
/// десятки МиБ у потолка; у самого большого дампа владельца ~80k имён.
const CACHE_CAP: usize = 1 << 19;

/// Кэш форм: раз на имя на процесс (UI, пул воркера и MCP делят его).
/// Шарды — чтобы пул автоанализа не стоял в одном замке.
static CACHE: [Mutex<Option<Shard>>; 16] = [const { Mutex::new(None) }; 16];

/// Один шард кэша: сырое имя → формы (`None` — не демангл).
type Shard = ImageHashMap<Box<str>, Option<Arc<NameForms>>>;

/// Похоже ли имя на искажённое: только такие идут демангеру.
#[must_use]
pub fn looks_mangled(name: &str) -> bool {
    name.len() <= NAME_MAX
        && (name.starts_with('?')
            || name.starts_with(".?A")
            || name.starts_with("_Z")
            || name.starts_with("_R"))
}

/// Формы имени, `None` — не искажённое имя или демангер отказал (такое имя
/// во всех режимах показывается как есть). Считается раз на имя.
#[must_use]
pub fn name_forms(name: &str) -> Option<Arc<NameForms>> {
    if !looks_mangled(name) {
        return None;
    }
    let shard = &CACHE[shard_of(name)];
    if let Some(hit) = shard.lock().unwrap_or_else(PoisonError::into_inner).as_ref()
        && let Some(forms) = hit.get(name)
    {
        return forms.clone();
    }
    // Демангл — вне замка: соседние имена шарда не ждут.
    let forms = short::forms_of(name).map(Arc::new);
    let mut guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
    let map = guard.get_or_insert_with(ImageHashMap::default);
    if map.len() >= CACHE_CAP / CACHE.len() {
        map.clear();
    }
    map.insert(name.into(), forms.clone());
    forms
}

fn shard_of(name: &str) -> usize {
    // Хвост имени различает соседей лучше начала (`?…@@`); шард — не ключ
    // таблицы, враждебный образ им ничего не выигрывает.
    let b = name.as_bytes();
    let mix = b.len() ^ usize::from(b[b.len() / 2]) ^ usize::from(b[b.len() - 1]) << 3;
    mix % CACHE.len()
}

/// Имя в режиме `mode`: искажённое — его форма, прочее — как есть.
#[must_use]
pub fn shown_name(name: &str, mode: NameDisplay) -> Cow<'_, str> {
    if mode == NameDisplay::Mangled {
        return Cow::Borrowed(name);
    }
    match name_forms(name) {
        Some(forms) => Cow::Owned(forms.shown(name, mode).to_owned()),
        None => Cow::Borrowed(name),
    }
}

/// Имя для текста C: без параметров (`Foo::bar`), сырое в режиме
/// [`NameDisplay::Mangled`].
#[must_use]
pub fn c_name(name: &str, mode: NameDisplay) -> Cow<'_, str> {
    if mode == NameDisplay::Mangled {
        return Cow::Borrowed(name);
    }
    match name_forms(name) {
        Some(forms) => Cow::Owned(forms.bare.clone()),
        None => Cow::Borrowed(name),
    }
}

/// Совпадает ли имя по любой своей форме: `hit` спрашивают о сыром имени,
/// затем о короткой и полной (поиск, фильтр, `Ctrl+G` — LST-1).
pub fn any_form(name: &str, mut hit: impl FnMut(&str) -> bool) -> bool {
    if hit(name) {
        return true;
    }
    name_forms(name).is_some_and(|f| hit(&f.short) || hit(&f.full))
}
