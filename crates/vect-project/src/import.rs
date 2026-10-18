//! Импорт знаний пользователя об образе (SCR-2, дизайн 2026-10-05 §8.1):
//! имена, комментарии, seed'ы и решения об областях из одного файла — в
//! образ другого (хранилище образца → проект при «В проект», проект →
//! хранилище, когда образец уходит из проекта).
//!
//! **Правила.** Одна транзакция: импорт целиком или ничего. Значение,
//! которое уже есть в цели (непустое имя или комментарий, решение об
//! области), **не перезаписывается** — цель самодостаточна, импорт только
//! дополняет; другое значение считается в [`ImportReport::kept`]. Каждая
//! перенесённая правка — строка журнала `ops` с происхождением `origin`
//! ([`crate::origin::import`]): её видно у элемента, и
//! [`Project::undo_origin`] откатывает импорт целиком. Решения об областях
//! журнала не имеют (как и их правка из UI) — переносятся только туда, где
//! решения нет.

use super::origin::{ItemKind, owner_in, record};
use super::region_policy::REGION_POLICY;
use super::samples::Knowledge;
use super::*;

/// Что сделал [`Project::import_knowledge`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub names: usize,
    pub comments: usize,
    pub seeds: usize,
    pub regions: usize,
    /// В цели уже было другое значение — оставлено как есть.
    pub kept: usize,
}

impl ImportReport {
    /// Перенесено элементов.
    #[must_use]
    pub fn imported(&self) -> usize {
        self.names + self.comments + self.seeds + self.regions
    }
}

impl Project {
    /// Знания образа `image_id`: имена, комментарии, seed'ы, решения об
    /// областях (ключи — RVA).
    ///
    /// # Errors
    /// Ошибка чтения.
    pub fn image_knowledge(&self, image_id: u64) -> Result<Knowledge, Error> {
        Ok(Knowledge {
            names: self.names_of_image(image_id)?,
            comments: self.comments_of_image(image_id)?,
            seeds: self.user_functions_of_image(image_id)?,
            regions: self.region_policies_of_image(image_id)?,
        })
    }

    /// Дополнить образ `image_id` знаниями `from` с происхождением `origin`
    /// (см. модуль). Образа нет — [`Error::MissingPath`].
    ///
    /// # Errors
    /// Ошибка записи, нет образа.
    pub fn import_knowledge(
        &self,
        image_id: u64,
        from: &Knowledge,
        origin: &str,
    ) -> Result<ImportReport, Error> {
        let txn = self.write()?;
        require_image(&txn, image_id)?;
        let mut report = ImportReport::default();
        for (kind, def, op, rows) in [
            (ItemKind::Name, OVERLAY, KIND_RENAME, &from.names),
            (ItemKind::Comment, COMMENTS, KIND_COMMENT, &from.comments),
        ] {
            for (&rva, value) in rows {
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                let key = (image_id, rva);
                let mut values = txn.open_table(def).map_err(Error::from_redb)?;
                let old = values.get(key).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
                if let Some(old) = old.filter(|o| !o.is_empty()) {
                    report.kept += usize::from(old != value);
                    continue;
                }
                let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
                let seq = next_seq(&ops)?;
                ops.insert(seq, (op, image_id, rva, None, value)).map_err(Error::from_redb)?;
                values.insert(key, value).map_err(Error::from_redb)?;
                drop((values, ops));
                let okey = (kind.code(), image_id, rva);
                let owner = owner_in(&txn, okey)?;
                record(&txn, seq, okey, origin, owner.as_ref())?;
                match kind {
                    ItemKind::Name => report.names += 1,
                    _ => report.comments += 1,
                }
            }
        }
        for &rva in &from.seeds {
            let key = (image_id, rva);
            let mut table = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
            if table.get(key).map_err(Error::from_redb)?.is_some() {
                continue;
            }
            let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
            let seq = next_seq(&ops)?;
            ops.insert(seq, (KIND_USER_FUNC, image_id, rva, None, "1"))
                .map_err(Error::from_redb)?;
            table.insert(key, 1u8).map_err(Error::from_redb)?;
            drop((table, ops));
            let okey = (ItemKind::Seed.code(), image_id, rva);
            let owner = owner_in(&txn, okey)?;
            record(&txn, seq, okey, origin, owner.as_ref())?;
            report.seeds += 1;
        }
        if report.seeds > 0 {
            // Seed'ы — вход discovery: сохранённый список функций устарел.
            let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
            index.remove(image_id).map_err(Error::from_redb)?;
        }
        {
            let mut table = txn.open_table(REGION_POLICY).map_err(Error::from_redb)?;
            for (&rva, policy) in &from.regions {
                if policy.is_empty() || policy == "auto" {
                    continue;
                }
                let key = (image_id, rva);
                let old = table.get(key).map_err(Error::from_redb)?.map(|v| v.value().to_owned());
                match old {
                    Some(old) => report.kept += usize::from(old != *policy),
                    None => {
                        table.insert(key, policy.as_str()).map_err(Error::from_redb)?;
                        report.regions += 1;
                    }
                }
            }
        }
        if report.imported() == 0 {
            // Нечего писать — без ревизии и без строки журнала.
            txn.abort().map_err(Error::from_redb)?;
            return Ok(report);
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(report)
    }
}
