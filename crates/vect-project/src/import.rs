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
//! решения нет; так же — кодовая страница, имена классов, маркеры и закладки.

use super::origin::{ItemKind, owner_in, record};
use super::samples::Knowledge;
use super::*;

/// Что сделал [`Project::import_knowledge`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub names: usize,
    pub comments: usize,
    pub seeds: usize,
    pub regions: usize,
    /// Кодовая страница, имена классов, маркеры, закладки и PDB.
    pub other: usize,
    /// В цели уже было другое значение — оставлено как есть.
    pub kept: usize,
    /// В цели указан другой PDB — оставлен он. Не в `kept`: человек запись не
    /// правит, и переносу остального это не мешает.
    pub other_pdb: bool,
}

impl std::ops::AddAssign for ImportReport {
    fn add_assign(&mut self, r: Self) {
        self.names += r.names;
        self.comments += r.comments;
        self.seeds += r.seeds;
        self.regions += r.regions;
        self.other += r.other;
        self.kept += r.kept;
        self.other_pdb |= r.other_pdb;
    }
}

impl ImportReport {
    /// Перенесено элементов.
    #[must_use]
    pub fn imported(&self) -> usize {
        self.names + self.comments + self.seeds + self.regions + self.other
    }
}

impl Project {
    /// Знания образа `image_id` — все ([`Knowledge`]).
    ///
    /// # Errors
    /// Ошибка чтения.
    pub fn image_knowledge(&self, image_id: u64) -> Result<Knowledge, Error> {
        Ok(Knowledge {
            names: self.names_of_image(image_id)?,
            comments: self.comments_of_image(image_id)?,
            seeds: self.user_functions_of_image(image_id)?,
            regions: self.region_policies_of_image(image_id)?,
            encoding: self.encoding_policy(image_id)?,
            class_names: self.class_names_of_image(image_id)?,
            marks: self.listing_marks_of_image(image_id)?,
            pdb: self
                .image(image_id)?
                .and_then(|r| r.pdb.filter(|p| *p != r.path.with_extension("pdb"))),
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
        self.import(image_id, from, origin, false)
    }

    /// [`Self::import_knowledge`], но целиком или ничего: в цели хоть одно
    /// другое значение (`kept > 0`) — цель не меняется вовсе.
    ///
    /// # Errors
    /// Ошибка записи, нет образа.
    pub fn import_all_knowledge(
        &self,
        image_id: u64,
        from: &Knowledge,
        origin: &str,
    ) -> Result<ImportReport, Error> {
        self.import(image_id, from, origin, true)
    }

    fn import(
        &self,
        image_id: u64,
        from: &Knowledge,
        origin: &str,
        all: bool,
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
        knowledge::import(&txn, image_id, from, &mut report)?;
        if let Some(pdb) = &from.pdb {
            self.import_pdb(&txn, image_id, pdb, &mut report)?;
        }
        if report.imported() == 0 || (all && report.kept > 0) {
            // Нечего писать (или не всё) — без ревизии и без строки журнала.
            txn.abort().map_err(Error::from_redb)?;
            return Ok(report);
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(report)
    }

    /// PDB образа — в его запись, если там своего нет (соседний `<имя>.pdb` — не
    /// свой: он находится сам).
    fn import_pdb(
        &self,
        txn: &WriteTransaction,
        image_id: u64,
        pdb: &Path,
        report: &mut ImportReport,
    ) -> Result<(), Error> {
        let mut images = txn.open_table(IMAGES).map_err(Error::from_redb)?;
        let row = {
            let row = images.get(image_id).map_err(Error::from_redb)?;
            let Some(row) = row else { return Ok(()) };
            let (path, kind, old, sha) = row.value();
            let beside = self.resolve(path).with_extension("pdb");
            if let Some(old) = old.map(|old| self.resolve(old)).filter(|old| *old != beside) {
                report.other_pdb = old != pdb;
                return Ok(());
            }
            (path.to_owned(), kind.to_owned(), sha.to_vec())
        };
        let (path, kind, sha) = &row;
        let value = (path.as_str(), kind.as_str(), Some(images::path_utf8(pdb)?), sha.as_slice());
        images.insert(image_id, value).map_err(Error::from_redb)?;
        report.other += 1;
        Ok(())
    }
}
