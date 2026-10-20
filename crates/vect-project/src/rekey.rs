//! F24: перенос записи образа папки дампа со старого ключа на новый
//! (`vect_image::SnapshotKeys`: `legacy` — ключ до F24, `key` — ключ rdex
//! `V2`). Знания пользователя привязаны к id записи, не к ключу, — меняются
//! только sha256 записи `images` и sha256 в штампе сохранённого индекса
//! функций (иначе индекс честно устарел бы и анализ пошёл бы заново).
//!
//! Хранилище образца переносится файлом ([`crate::samples::resolve`]),
//! запись проекта — на месте ([`Project::adopt_legacy_key`]).

use super::*;

impl Project {
    /// Запись `image_id` с sha256 `old` — под sha256 `new`, вместе со
    /// штампом её индекса функций, одной транзакцией. Запись с другим
    /// sha256 не трогается: `Ok(false)`.
    ///
    /// # Errors
    /// Ошибка redb или битая запись.
    pub(crate) fn rekey_image(&self, image_id: u64, old: &[u8; 32], new: &[u8; 32]) -> Result<bool, Error> {
        let txn = self.write()?;
        {
            let mut images = txn.open_table(IMAGES).map_err(Error::from_redb)?;
            let row = images.get(image_id).map_err(Error::from_redb)?.map(|g| {
                let (path, kind, pdb, sha) = g.value();
                (path.to_owned(), kind.to_owned(), pdb.map(str::to_owned), sha.to_vec())
            });
            let Some((path, kind, pdb, sha)) = row else { return Ok(false) };
            if sha.as_slice() != old.as_slice() {
                return Ok(false);
            }
            images
                .insert(image_id, (path.as_str(), kind.as_str(), pdb.as_deref(), new.as_slice()))
                .map_err(Error::from_redb)?;
            let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
            let raw = index.get(image_id).map_err(Error::from_redb)?.map(|g| g.value().to_owned());
            if let Some(raw) = raw
                && let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(stamp) = v.get_mut("stamp").and_then(|s| s.as_object_mut())
                && stamp.get("sha256").and_then(|s| s.as_str()) == Some(hex(old).as_str())
            {
                stamp.insert("sha256".into(), serde_json::Value::String(hex(new)));
                let text = serde_json::to_string(&v)
                    .map_err(|e| Error::NotAVectre(format!("function index: {e}")))?;
                index.insert(image_id, text.as_str()).map_err(Error::from_redb)?;
            }
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(true)
    }

    /// F24: запись проекта для образа `image` — по его ключу, а у папки дампа
    /// и по ключу до F24: такая запись переносится под новый ключ на месте
    /// (имена, комментарии, seed'ы и индекс функций остаются за ней). Нет
    /// записи — `Ok(None)`.
    ///
    /// # Errors
    /// Ошибка redb.
    pub fn adopt_legacy_key(&self, image: &PreparedImage) -> Result<Option<u64>, Error> {
        let records = self.images()?;
        if let Some(r) = records.iter().find(|r| r.sha256 == image.sha256()) {
            return Ok(Some(r.id));
        }
        let Some(old) = image.legacy_sha256() else { return Ok(None) };
        let Some(r) = records.iter().find(|r| r.sha256 == old && r.kind == ImageKind::Snapshot)
        else {
            return Ok(None);
        };
        Ok(self.rekey_image(r.id, &old, &image.sha256())?.then_some(r.id))
    }
}
