//! MEM-1b: решения пользователя об областях кода (дизайн 2026-10-05 §2.7e)
//! — `include` / `exclude` области, которую классификатор правдоподобия
//! (`vect_db::region_plausibility`) решил иначе; `auto` — записи нет.
//! Таблица `region_policy` проекта или хранилища образца (SCR-1, тот же
//! формат), ключ `(образ, RVA начала области)`, значение — слово решения.
//! Схема 5 заводит её явно и чистит при удалении образа
//! ([`crate::knowledge`]); файл схемы 4 без неё читается как «решений нет».

use super::*;

pub(crate) const REGION_POLICY: TableDefinition<(u64, u64), &str> =
    TableDefinition::new("region_policy");

impl Project {
    /// Решение об области с началом `rva` образа `image_id`: `"include"` /
    /// `"exclude"` пишутся, `"auto"` (или пусто) снимает запись. `Ok(true)` —
    /// запись сменилась.
    ///
    /// Образа `image_id` нет в `images` — [`Error::MissingPath`].
    pub fn set_region_policy(&self, image_id: u64, rva: u64, policy: &str) -> Result<bool, Error> {
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        let changed;
        {
            let mut table = txn.open_table(REGION_POLICY).map_err(Error::from_redb)?;
            let key = (image_id, rva);
            let old = table.get(key).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
            let auto = policy.is_empty() || policy == "auto";
            changed = if auto { old.is_some() } else { old.as_deref() != Some(policy) };
            if auto {
                table.remove(key).map_err(Error::from_redb)?;
            } else {
                table.insert(key, policy).map_err(Error::from_redb)?;
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(changed)
    }

    /// Решения образа: RVA начала области → слово. Нет записей / таблицы —
    /// пустая карта.
    pub fn region_policies_of_image(&self, image_id: u64) -> Result<BTreeMap<u64, String>, Error> {
        Ok(self
            .text_rows(REGION_POLICY, Some(image_id))?
            .into_iter()
            .map(|((_, rva), p)| (rva, p))
            .collect())
    }
}
