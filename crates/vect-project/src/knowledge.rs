//! Схема 5 (SCR-1, дизайн 2026-10-05 §8.1): знания пользователя об образе
//! сверх имён и комментариев — кодовая страница строк образа
//! (`encoding_policy`, для STR) и имена классов (`class_names`, ключ
//! `class_key` из `vect_db::class_key_hex`, для CLS). Таблицы ключуются
//! образом и уходят вместе с ним ([`cascade`]); журнала правок у них пока нет
//! — их первые потребители (окна STR и CLS) заведут правку с отменой и
//! происхождением вместе с UI.

use super::*;

/// image_id → кодовая страница строк образа (метка `encoding_rs`, напр.
/// `windows-1251`); нет записи — оценка по частотам (STR).
pub(crate) const ENCODING_POLICY: TableDefinition<u64, &str> =
    TableDefinition::new("encoding_policy");
/// (image_id, class_key hex) → имя класса, данное пользователем.
pub(crate) const CLASS_NAMES: TableDefinition<(u64, &str), &str> =
    TableDefinition::new("class_names");

/// Таблицы схемы 5, которые заводятся явно (создание файла и миграция
/// 4 → 5): читатель новой схемы не гадает, «нет таблицы» это или «пусто».
pub(crate) fn create_tables(txn: &WriteTransaction) -> Result<(), Error> {
    txn.open_table(ENCODING_POLICY).map_err(Error::from_redb)?;
    txn.open_table(CLASS_NAMES).map_err(Error::from_redb)?;
    txn.open_table(region_policy::REGION_POLICY).map_err(Error::from_redb)?;
    origin::create_tables(txn)
}

/// Строки образа `image_id` во всех таблицах знаний — прочь (в транзакции
/// удаления образа).
pub(crate) fn cascade(txn: &WriteTransaction, image_id: u64) -> Result<(), Error> {
    let mut enc = txn.open_table(ENCODING_POLICY).map_err(Error::from_redb)?;
    enc.remove(image_id).map_err(Error::from_redb)?;
    let mut classes = txn.open_table(CLASS_NAMES).map_err(Error::from_redb)?;
    classes.retain(|(id, _), _| id != image_id).map_err(Error::from_redb)?;
    let mut regions = txn.open_table(region_policy::REGION_POLICY).map_err(Error::from_redb)?;
    regions.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    Ok(())
}

/// Строки образов, которых нет в `live`, — прочь (миграция 4 → 5: сборки
/// схемы 4 не чистили `region_policy` при удалении образа).
pub(crate) fn drop_orphans(txn: &WriteTransaction, live: &BTreeSet<u64>) -> Result<(), Error> {
    let mut regions = txn.open_table(region_policy::REGION_POLICY).map_err(Error::from_redb)?;
    regions.retain(|(id, _), _| live.contains(&id)).map_err(Error::from_redb)?;
    Ok(())
}

impl Project {
    /// Кодовая страница строк образа: `Some(метка)` пишет, `None` (или
    /// пустая метка) снимает. `Ok(true)` — запись сменилась.
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn set_encoding_policy(&self, image_id: u64, label: Option<&str>) -> Result<bool, Error> {
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        let changed;
        {
            let mut table = txn.open_table(ENCODING_POLICY).map_err(Error::from_redb)?;
            let label = label.map(str::trim).filter(|l| !l.is_empty());
            let old = table.get(image_id).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
            changed = old.as_deref() != label;
            match label {
                Some(l) => table.insert(image_id, l).map_err(Error::from_redb)?,
                None => table.remove(image_id).map_err(Error::from_redb)?,
            };
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(changed)
    }

    /// Кодовая страница строк образа; нет записи / таблицы — `None`.
    pub fn encoding_policy(&self, image_id: u64) -> Result<Option<String>, Error> {
        let txn = self.read()?;
        if !Self::live_ids(&txn)?.contains(&image_id) {
            return Ok(None);
        }
        let table = match txn.open_table(ENCODING_POLICY) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::from_redb(e)),
        };
        Ok(table.get(image_id).map_err(Error::from_redb)?.map(|v| v.value().to_owned()))
    }

    /// Имя класса `class_key` образа: пустое (после `trim`) снимает.
    /// `Ok(true)` — запись сменилась.
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn set_class_name(
        &self,
        image_id: u64,
        class_key: &str,
        name: &str,
    ) -> Result<bool, Error> {
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        let changed;
        {
            let mut table = txn.open_table(CLASS_NAMES).map_err(Error::from_redb)?;
            let name = name.trim();
            let key = (image_id, class_key);
            let old = table.get(key).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
            changed = old.as_deref() != Some(name).filter(|n| !n.is_empty());
            if name.is_empty() {
                table.remove(key).map_err(Error::from_redb)?;
            } else {
                table.insert(key, name).map_err(Error::from_redb)?;
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(changed)
    }

    /// Имена классов образа: `class_key` → имя. Нет записей / таблицы —
    /// пустая карта.
    pub fn class_names_of_image(&self, image_id: u64) -> Result<BTreeMap<String, String>, Error> {
        let txn = self.read()?;
        if !Self::live_ids(&txn)?.contains(&image_id) {
            return Ok(BTreeMap::new());
        }
        let table = match txn.open_table(CLASS_NAMES) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(e) => return Err(Error::from_redb(e)),
        };
        let mut out = BTreeMap::new();
        let rows = match image_id.checked_add(1) {
            Some(next) => table.range((image_id, "")..(next, "")),
            None => table.range((image_id, "")..),
        }
        .map_err(Error::from_redb)?;
        for entry in rows {
            let (k, v) = entry.map_err(Error::from_redb)?;
            out.insert(k.value().1.to_owned(), v.value().to_owned());
        }
        Ok(out)
    }
}
