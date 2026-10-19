//! Строки таблиц вида: вкладка-образ, функции, импорты, экспорты, типы, строки, перекрёстки, поиск.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use vect_db::{NameDisplay, NameForms};
use vect_print::folded_function_name;
use vect_project::ImageKind;

#[cfg(doc)]
use super::ViewState;
use super::rva_of;

/// Вкладка рабочей поверхности — один образ, не функция.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageTab {
    pub image_id: u64,
    pub name: String,
    pub path: PathBuf,
    pub kind: ImageKind,
    pub bits: u32,
    pub base: u64,
    /// VA точки входа образа. `None` до `Msg::Opened` / `Msg::Functions`,
    /// у dump/PE без entry — тоже `None`. Раньше жил в
    /// `App.image_entry: HashMap<u64, Option<u64>>` — параллельная карта,
    /// которую надо было вручную синхронизировать с `ImageTab` (D4-D2 в
    /// аудите 2026-09-23: любой не тот `insert/remove` — drift). Теперь
    /// принадлежит `ImageTab` рядом с `bits`/`base`; `remove_image_tab`
    /// уносит всё разом.
    pub entry: Option<u64>,
    /// SHA-256 of file bytes as stored in `.vectre` (or computed for scratch).
    pub sha256: [u8; 32],
}

impl ImageTab {
    pub fn from_path(image_id: u64, path: &Path, kind: ImageKind) -> Self {
        Self::from_path_with_hash(image_id, path, kind, [0u8; 32])
    }

    pub fn from_path_with_hash(
        image_id: u64,
        path: &Path,
        kind: ImageKind,
        sha256: [u8; 32],
    ) -> Self {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        Self {
            image_id,
            name,
            path: path.to_path_buf(),
            kind,
            bits: 0,
            base: 0,
            entry: None,
            sha256,
        }
    }

    /// First 8 hex chars of the stored digest (for lists).
    pub fn short_sha(&self) -> String {
        self.sha256[..4].iter().map(|b| format!("{b:02x}")).collect::<String>()
    }

    pub fn has_stored_hash(&self) -> bool {
        self.sha256 != [0u8; 32]
    }

    /// VA точки входа образа — `None`, если entry не задана (dump/PE без
    /// `AddressOfEntryPoint`, либо `Msg::Opened` ещё не пришёл).
    #[must_use]
    pub fn entry_va(&self) -> Option<u64> {
        self.entry
    }
}

/// Строка таблицы Функций: имя и старт текущего образа. Длины нет с A11
/// (владелец: «от неё особо толку нет») — вместе с ней ушли заполнение из
/// `.pdata` / снимков и отдельная версия длин; сегмента нет с A8 — он
/// виден в колонке адреса листинга, таблица его не показывала.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionRow {
    pub addr: u64,
    pub rva: u64,
    pub name: String,
    /// Разрядность образа (32 / 64) — ширина VA в колонке «Старт»: строка
    /// печатает свои ячейки сама (`egui_vtable::TableRow::cell` контекста
    /// таблицы не получает). Воркер ставит её из заголовков образа
    /// ([`Self::with_bits`]), [`ViewState`] держит её равной разрядности
    /// вкладки (та же, что у листинга и Сегментов); без образа
    /// [`Self::folded`] судит по адресам.
    pub bits: u32,
    /// Имя без overlay проекта ([`vect_db::plain_function_names`]), пока overlay
    /// его заменяет; `None` — overlay нет, `name` и есть это имя. Снятый
    /// overlay (reload после undo или удаления имени через MCP) возвращает
    /// его — прежде строка откатывалась к `sub_…`, и экспорт / PDB-имя
    /// пропадали до повторного открытия образа (RV-H H3).
    pub unnamed: Option<String>,
    /// LST-1: формы `name`, если оно искажённое (`vect_db::name_forms`, раз
    /// на имя; список целиком строит воркер); показ — [`Self::shown`].
    pub forms: Option<Arc<NameForms>>,
}

/// One PE import: IAT VA, optional ordinal, resolved name, source DLL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRow {
    pub iat_addr: u64,
    pub ordinal: Option<u16>,
    pub name: String,
    pub library: String,
    /// Отложенный импорт (`/DELAYLOAD`, `Import::delay`) — в дереве с меткой.
    pub delay: bool,
    /// Модуль дампа, чья это таблица импорта (`Import::importer`, R2); у PE
    /// `None`. Дерево группирует по паре (импортёр, библиотека).
    pub importer: Option<String>,
}

/// One PE export. `is_entry` marks the image entry point (`[main entry]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRow {
    /// Главное имя слота (первое по таблице имён, F14).
    pub name: String,
    /// Остальные имена того же слота (`ExportedSymbol::aliases`, F14): в
    /// колонке имени — через ` = `, фильтр находит строку и по ним.
    pub aliases: Vec<String>,
    pub addr: u64,
    pub ordinal: u16,
    pub is_entry: bool,
}

/// Kind of a Local Types row — only real arena structs, not a fake typedef list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTypeKind {
    Struct,
}

/// One Local Types row: name, size, pre-rendered C definition from `vect-print`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeRow {
    pub id: u32,
    pub name: String,
    pub size: u32,
    pub kind: LocalTypeKind,
    pub definition: String,
}

/// Строка окна «Строки» (B6): VA, сегмент, длина (в байтах), кодировка,
/// текст. Получается из `vect_db::strings` (salsa memo), сегмент — имя секции,
/// в которой лежит адрес.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrRow {
    pub addr: u64,
    pub segment: String,
    /// Длина в байтах кодировки (`FoundString::bytes`). Терминатор не входит.
    pub len: u64,
    pub kind: vect_db::StringKind,
    pub text: String,
    /// STR-2: найдена ссылкой кода или слота (короткая, в коде, иероглифы
    /// без каны), а не сканом вне кода.
    pub by_ref: bool,
}

/// Кодовый xref текущей функции: имя + RVA. Данных (dw в .rdata) нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrefRow {
    pub addr: u64,
    pub rva: u64,
    pub name: String,
}

/// Находка поиска: адрес, вид, секция, полный текст, содержащая функция
/// (RVA), если есть. Строка таблицы окна поиска
/// ([`crate::search_window`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub addr: u64,
    pub rva: u64,
    pub kind: vect_db::HitKind,
    /// Имя секции (у дампа — модуля региона); общий `Arc` на секцию.
    pub section: std::sync::Arc<str>,
    pub text: String,
    pub func_rva: Option<u64>,
}

impl FunctionRow {
    /// Overlay передаётся уже выбранным по `(image_id, rva)`, не по VA.
    /// `plain` — имя без overlay, свёрнутое воркером
    /// ([`vect_db::plain_function_names`]: экспорт ?? PDB ?? rdex ?? …, то же,
    /// что у `vectre functions`, MG-1); `None` — своего имени нет, `sub_…`.
    pub fn folded(addr: u64, image_base: u64, overlay: Option<&str>, plain: Option<&str>) -> Self {
        let rva = rva_of(addr, image_base);
        // Без образа — по адресам, как `App::va_bits` без пробы: за
        // `u32::MAX` только 64-битный образ.
        let bits = if addr.max(image_base) > u64::from(u32::MAX) { 64 } else { 32 };
        let plain = folded_function_name(addr, None, plain, None, None);
        let (name, unnamed) = match overlay.map(str::trim).filter(|s| !s.is_empty()) {
            Some(own) => (own.to_owned(), Some(plain)),
            None => (plain, None),
        };
        let forms = vect_db::name_forms(&name);
        Self { addr, rva, name, bits, unnamed, forms }
    }

    /// Имя в режиме показа (LST-1): искажённое — форма режима, прочее —
    /// как есть.
    #[must_use]
    pub fn shown(&self, mode: NameDisplay) -> &str {
        self.forms.as_deref().map_or(self.name.as_str(), |f| f.shown(&self.name, mode))
    }

    /// Совпадает ли имя по любой форме — сырой, короткой, полной.
    pub fn any_form(&self, mut hit: impl FnMut(&str) -> bool) -> bool {
        hit(&self.name) || self.forms.as_deref().is_some_and(|f| hit(&f.short) || hit(&f.full))
    }

    /// Названа ли функция `name` (точно) — любой формой и именем для C
    /// (`Ctrl+G` листинга и hex, LST-1).
    #[must_use]
    pub fn is_named(&self, name: &str) -> bool {
        self.any_form(|n| n == name) || self.forms.as_deref().is_some_and(|f| f.bare == name)
    }

    /// Пересчитать формы после смены `name`.
    pub(super) fn refresh_forms(&mut self) {
        self.forms = vect_db::name_forms(&self.name);
    }

    /// Имя overlay поверх имени без него (см. [`Self::unnamed`]); `None` —
    /// overlay снят.
    /// Пустое (после `trim`) имя — тоже «снят»: пустого имени строка не
    /// показывает никогда (F27).
    pub(super) fn set_overlay(&mut self, overlay: Option<&str>) {
        match overlay.map(str::trim).filter(|s| !s.is_empty()) {
            Some(own) => {
                if self.unnamed.is_none() {
                    self.unnamed = Some(std::mem::take(&mut self.name));
                }
                self.name = own.to_owned();
            }
            None => {
                if let Some(plain) = self.unnamed.take() {
                    self.name = plain;
                }
            }
        }
        self.refresh_forms();
    }

    /// Разрядность образа из его заголовков (см. поле `bits`).
    #[must_use]
    pub fn with_bits(mut self, bits: u32) -> Self {
        self.bits = bits;
        self
    }
}

/// Фоновая работа ещё идёт, либо снимок уже здесь, либо отказ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadState<T> {
    Loading,
    Ready(T),
    Failed(String),
}
