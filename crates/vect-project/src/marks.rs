//! Схема 6: маркеры и закладки листинга (`egui-listing`: `M` — цвет и
//! подпись строки, `Ctrl+B` — закладка, слоты `Ctrl+Alt+1..9`). Ключ —
//! `(image_id, rva)`, как у комментариев; уходят вместе с образом
//! ([`cascade`]). Журнала правок и происхождения у них нет: это пометки
//! человека для навигации, не знания об образе — отмены виджет не ведёт.

use super::*;

/// (image_id, rva) → (цвет RGBA big-endian, подпись) — маркер строки.
pub(crate) const LISTING_MARKS: TableDefinition<(u64, u64), (u32, &str)> =
    TableDefinition::new("listing_marks");
/// (image_id, rva) → (слот 0–9, подпись) — закладка строки.
pub(crate) const LISTING_BOOKMARKS: TableDefinition<(u64, u64), (Option<u8>, &str)> =
    TableDefinition::new("listing_bookmarks");

/// Маркер строки листинга.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingMark {
    /// Цвет `[r, g, b, a]` (как его отдаёт `Color32::to_array`).
    pub rgba: [u8; 4],
    pub label: String,
}

/// Закладка строки листинга.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingBookmark {
    /// Быстрый слот (`Alt+цифра`), если назначен.
    pub slot: Option<u8>,
    /// Подпись для списка закладок.
    pub label: String,
}

/// Маркеры и закладки одного образа: `rva` → запись.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListingMarks {
    pub marks: BTreeMap<u64, ListingMark>,
    pub bookmarks: BTreeMap<u64, ListingBookmark>,
}

/// Таблицы схемы 6 — явно (создание файла и миграция 5 → 6).
pub(crate) fn create_tables(txn: &WriteTransaction) -> Result<(), Error> {
    txn.open_table(LISTING_MARKS).map_err(Error::from_redb)?;
    txn.open_table(LISTING_BOOKMARKS).map_err(Error::from_redb)?;
    Ok(())
}

/// Строки образа `image_id` — прочь (в транзакции удаления образа).
pub(crate) fn cascade(txn: &WriteTransaction, image_id: u64) -> Result<(), Error> {
    let mut marks = txn.open_table(LISTING_MARKS).map_err(Error::from_redb)?;
    marks.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    let mut bookmarks = txn.open_table(LISTING_BOOKMARKS).map_err(Error::from_redb)?;
    bookmarks.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    Ok(())
}

impl Project {
    /// Маркер `mark` на строках `rvas` образа (`None` — снять) — одной
    /// транзакцией: порция массового действия виджета ложится целиком.
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn set_listing_marks(
        &self,
        image_id: u64,
        rvas: &[u64],
        mark: Option<&ListingMark>,
    ) -> Result<(), Error> {
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        {
            let mut table = txn.open_table(LISTING_MARKS).map_err(Error::from_redb)?;
            for &rva in rvas {
                match mark {
                    Some(m) => {
                        let value = (u32::from_be_bytes(m.rgba), m.label.as_str());
                        table.insert((image_id, rva), value).map_err(Error::from_redb)?
                    }
                    None => table.remove((image_id, rva)).map_err(Error::from_redb)?,
                };
            }
        }
        txn.commit().map_err(Error::from_redb)
    }

    /// Закладка строки `rva` образа (`None` — снять).
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn set_listing_bookmark(
        &self,
        image_id: u64,
        rva: u64,
        bookmark: Option<&ListingBookmark>,
    ) -> Result<(), Error> {
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        {
            let mut table = txn.open_table(LISTING_BOOKMARKS).map_err(Error::from_redb)?;
            match bookmark {
                Some(b) => table
                    .insert((image_id, rva), (b.slot, b.label.as_str()))
                    .map_err(Error::from_redb)?,
                None => table.remove((image_id, rva)).map_err(Error::from_redb)?,
            };
        }
        txn.commit().map_err(Error::from_redb)
    }

    /// Маркеры и закладки образа. Нет записей / таблиц (схема до 6) —
    /// пусто.
    pub fn listing_marks_of_image(&self, image_id: u64) -> Result<ListingMarks, Error> {
        let txn = self.read()?;
        let mut out = ListingMarks::default();
        if !Self::live_ids(&txn)?.contains(&image_id) {
            return Ok(out);
        }
        match txn.open_table(LISTING_MARKS) {
            Ok(table) => {
                for entry in table.range(image_range(image_id)).map_err(Error::from_redb)? {
                    let (k, v) = entry.map_err(Error::from_redb)?;
                    let (rgba, label) = v.value();
                    let mark = ListingMark { rgba: rgba.to_be_bytes(), label: label.to_owned() };
                    out.marks.insert(k.value().1, mark);
                }
            }
            Err(TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(Error::from_redb(e)),
        }
        match txn.open_table(LISTING_BOOKMARKS) {
            Ok(table) => {
                for entry in table.range(image_range(image_id)).map_err(Error::from_redb)? {
                    let (k, v) = entry.map_err(Error::from_redb)?;
                    let (slot, label) = v.value();
                    let bookmark = ListingBookmark { slot, label: label.to_owned() };
                    out.bookmarks.insert(k.value().1, bookmark);
                }
            }
            Err(TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(Error::from_redb(e)),
        }
        Ok(out)
    }
}
