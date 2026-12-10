//! User-visible Russian/English strings for the VectRE GUI.
//!
//! A [`Locale`] plus [`Key`] table — no i18n crate. Default is
//! [`Locale::Ru`]: the operator-facing language of this tree. Missing or
//! unknown `[application] language` values fall back to that default.
//!
//! Lookups are cheap and happen every frame, so changing the language in
//! Settings repaints chrome on the next frame without a restart. Tray
//! menu labels (Windows) are built at process start and need a restart.

use std::fmt;

/// Строит [`Key`], `Key::ALL` (только тесты) и `Key::pair` из одной таблицы
/// `Имя => ("ru", "en")` в `i18n/keys.rs` — в её порядке, доки и атрибуты
/// строки уходят на вариант. Строка без одного из переводов не совпадает с
/// образцом (ошибка компиляции), а ключ, которого нет в `ALL`, невозможен:
/// перечисление, `ALL` и `pair` — один список.
macro_rules! keys {
    ($($(#[$attr:meta])* $name:ident => ($ru:literal, $en:literal $(,)?)),* $(,)?) => {
        /// One user-visible chrome / analysis string.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Key {
            $($(#[$attr])* $name,)*
        }

        impl Key {
            /// Every key — used to assert both tables are complete and non-empty.
            #[cfg(test)]
            pub const ALL: &'static [Key] = &[$(Self::$name),*];

            /// `(ru, en)` pair so a missing translation is a compile error.
            pub(super) const fn pair(self) -> (&'static str, &'static str) {
                match self {
                    $(Self::$name => ($ru, $en),)*
                }
            }
        }
    };
}

// После `keys!`: область видимости `macro_rules!` текстовая.
// Таблица ключей — темы: `keys_tables` (таблицы, копирование, UI-4),
// `keys_notices` (уведомления, меню hex/графа)
// и `keys_windows` (окна, вкладки, черновики) дописывают строки к основной
// `keys` через `table_keys!(main_keys)` → `export_keys!` (`keys_export`,
// экспорт таблиц) → `place_keys!` (`keys_places`, где лежат файлы, APPDIR)
// → `sample_keys!` (`keys_samples`, сохранённый анализ образца, SCR-2)
// → `edit_keys!` (`keys_edits`, отказы имён и «Сохранить»,
// FIX-RN) → `heap_keys!` (`keys_heaps`, окно «Кучи») →
// `notice_keys!` → `window_keys!`.
#[macro_use]
mod keys_windows;
#[macro_use]
mod keys_notices;
#[macro_use]
mod keys_emulate_view;
#[macro_use]
mod keys_emulate;
#[macro_use]
mod keys_heaps;
#[macro_use]
mod keys_edits;
#[macro_use]
mod keys_samples;
#[macro_use]
mod keys_places;
#[macro_use]
mod keys_export;
#[macro_use]
mod keys_tables;
mod keys;
#[cfg(test)]
mod tests;

pub use keys::Key;

/// UI language persisted as `[application] language` (`"ru"` / `"en"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    /// Default. Matches the existing Russian analysis chrome.
    #[default]
    Ru,
    En,
}

impl Locale {
    /// Stable code written to `VectRE.app`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Ru => "ru",
            Self::En => "en",
        }
    }

    /// Parse a persisted code. Unknown values are `None` so the caller
    /// can fall back to [`Locale::Ru`].
    #[must_use]
    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "ru" => Some(Self::Ru),
            "en" => Some(Self::En),
            _ => None,
        }
    }

    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Ru, Self::En]
    }

    /// Native name in the language picker — not translated, so the
    /// operator can always find their language.
    #[must_use]
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::Ru => "Русский",
            Self::En => "English",
        }
    }

    #[must_use]
    pub const fn t(self, key: Key) -> &'static str {
        match self {
            Self::Ru => key.ru(),
            Self::En => key.en(),
        }
    }

    /// `{n} image(s) · overlay` / `{n} образ(а|ов) · overlay`.
    #[must_use]
    pub fn library_images(self, n: usize) -> String {
        match self {
            Self::En => {
                let word = if n == 1 { "image" } else { "images" };
                format!("{n} {word} · overlay")
            }
            Self::Ru => {
                let word = ru_plural(n, "образ", "образа", "образов");
                format!("{n} {word} · overlay")
            }
        }
    }

    /// `{n} sample(s)` / `{n} семпл(а|ов)` — хаб проекта.
    #[must_use]
    pub fn samples_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} {}", if n == 1 { "sample" } else { "samples" }),
            Self::Ru => format!("{n} {}", ru_plural(n, "семпл", "семпла", "семплов")),
        }
    }

    /// `{n} entry/entries` / `{n} запис(ь|и|ей)`.
    #[must_use]
    pub fn console_entries(self, n: usize) -> String {
        match self {
            Self::En => {
                let word = if n == 1 { "entry" } else { "entries" };
                format!("{n} {word}")
            }
            Self::Ru => {
                let word = ru_plural(n, "запись", "записи", "записей");
                format!("{n} {word}")
            }
        }
    }
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Key {
    #[must_use]
    pub const fn ru(self) -> &'static str {
        self.pair().0
    }

    #[must_use]
    pub const fn en(self) -> &'static str {
        self.pair().1
    }
}

/// Russian plural: 1 / 21 → one; 2–4 / 22–24 → few; else many.
/// 11–14 are always many.
fn ru_plural(n: usize, one: &'static str, few: &'static str, many: &'static str) -> &'static str {
    let n100 = n % 100;
    let n10 = n % 10;
    if (11..=14).contains(&n100) {
        many
    } else if n10 == 1 {
        one
    } else if (2..=4).contains(&n10) {
        few
    } else {
        many
    }
}
