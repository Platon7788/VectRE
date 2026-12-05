//! Семена функций образа — лениво, при первом вопросе (CAS-1b).
//!
//! Таблицы загрузчика (TLS-callbacks, `GuardCFFunctionTable`,
//! `GuardEHContinuationTable`, `GuardLongJumpTargetTable`, `SEHandlerTable`,
//! `__try`-scope funclets) и таблицы указателей rdex — то, до чего обходу от
//! вызовов не дойти самому. Таблицы указателей — самая дорогая часть
//! открытия PE (mshtml: ~1 с из ~1,1 с, R39 rdex). Их спрашивает только
//! вычисление, а у переоткрытия с кэшем анализа (CAS-1) ответы продуктов уже
//! лежат в кэше — открытие их не ждёт. Директории, из которых семена
//! читаются, прочитаны при открытии (`PeDirectories`, IMG-5): второго чтения
//! файла нет.
//!
//! Отказы читателей семян — строки [`Image::seed_diagnostics_with`], не
//! [`Image::diagnostics`] (их ещё нет при открытии); `vect_db` добавляет их
//! к диагностике образа.

use std::sync::OnceLock;

use super::{Image, Inner};
use crate::cancel::{Cancel, Cancelled};
use crate::seeds::{self, SeedEntry, merge_seeds};

/// Семена образа: известные при открытии и прочитанные лениво.
#[derive(Default)]
pub(super) struct Seeds {
    /// Затравки паспорта дампера и начала регионов кода (RGN-2) — известны
    /// при открытии, по возрастанию адреса. Адрес, который назвала таблица
    /// загрузчика PE, остаётся за ней.
    pub(super) extra: Vec<SeedEntry>,
    /// PE-файл из папки дампа (путь, база и размер модуля): его затравки
    /// паспорта читаются с семенами, не при открытии (F24).
    pub(super) module_file: Option<(std::path::PathBuf, u64, u64)>,
    /// Одно открытие её папки: затравки паспорта и соседи — лениво.
    pub(super) folder: OnceLock<crate::snapshot::passport::FolderRead>,
    read: OnceLock<Read>,
}

struct Read {
    items: Vec<SeedEntry>,
    notes: Vec<String>,
}

impl Image {
    /// Семена функций: таблицы загрузчика и указателей (PE), затравки
    /// паспорта и начала регионов (папка дампа). У минидампа — пусто.
    /// Первый вопрос читает таблицы (без отмены — [`Self::seed_entries_with`]).
    pub fn seed_entries(&self) -> &[SeedEntry] {
        self.seed_entries_with(&Cancel::none()).unwrap_or(&[])
    }

    /// Семена, известные уже при открытии, — затравки паспорта дампера
    /// (из его файла рядом с образом) и начала регионов кода папки. Без
    /// чтения таблиц: ими ключ кэша анализа учитывает файл паспорта.
    pub fn open_seeds(&self) -> &[SeedEntry] {
        &self.seeds.extra
    }

    /// [`Self::seed_entries`] с пробой отмены: поднятая проба —
    /// [`Cancelled`], ничего не запомнено, следующий вопрос читает заново.
    ///
    /// # Errors
    /// Проба `cancel` поднята.
    pub fn seed_entries_with(&self, cancel: &Cancel) -> Result<&[SeedEntry], Cancelled> {
        Ok(&self.seeds_read(cancel)?.items)
    }

    /// Что сказали читатели семян rdex (отказы, заметки) — по строке.
    ///
    /// # Errors
    /// Проба `cancel` поднята.
    pub fn seed_diagnostics_with(&self, cancel: &Cancel) -> Result<&[String], Cancelled> {
        Ok(&self.seeds_read(cancel)?.notes)
    }

    fn seeds_read(&self, cancel: &Cancel) -> Result<&Read, Cancelled> {
        if let Some(r) = self.seeds.read.get() {
            return Ok(r);
        }
        let mut read = match (&self.inner, &self.pe_directories) {
            (Inner::Pe(pe), Some(dirs)) => {
                let parsed = dirs.parsed(pe);
                let loader = seeds::seeds_of_pe(&parsed, dirs, cancel)?;
                let pointer = seeds::pointer_table_seeds_of_pe(&parsed, dirs, cancel)?;
                let mut notes = loader.refused;
                notes.extend(pointer.refused);
                let tables = merge_seeds(loader.items, pointer.items);
                Read { items: merge_seeds(tables, self.seeds.extra.clone()), notes }
            }
            _ => Read { items: self.seeds.extra.clone(), notes: Vec::new() },
        };
        // Затравки паспорта PE-файла из папки дампа: адрес, который уже
        // назвала таблица загрузчика PE, остаётся за ней.
        if let Some(p) = self.module_passport() {
            read.items = merge_seeds(std::mem::take(&mut read.items), p.seeds.clone());
            read.notes.push(p.note.clone());
        }
        // Два потока, спросившие разом, считают одно и то же: остаётся первое.
        Ok(self.seeds.read.get_or_init(|| read))
    }
}
