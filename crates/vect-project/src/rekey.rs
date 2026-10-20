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
    pub(crate) fn rekey_image(
        &self,
        image_id: u64,
        old: &[u8; 32],
        new: &[u8; 32],
    ) -> Result<bool, Error> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples::{self, store_path};

    const OLD: [u8; 32] = [0x11; 32];
    const NEW: [u8; 32] = [0x22; 32];

    fn dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("vect-project-rekey-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Образ папки дампа с ключом `sha256` и ключом до F24 `legacy`.
    fn folder_image(sha256: [u8; 32], legacy: Option<[u8; 32]>) -> PreparedImage {
        PreparedImage::snapshot_for_test("D:/dumps/app_dump", sha256, legacy)
    }

    /// Хранилище под ключом `sha256` с именем `name` по RVA 0x1000.
    fn store_with(samples_dir: &Path, sha256: [u8; 32], name: &str) -> PathBuf {
        let path = store_path(samples_dir, &sha256);
        let p = samples::ensure(&path, &folder_image(sha256, None)).unwrap();
        p.rename_function(p.sample_image_id().unwrap(), 0x1000, name).unwrap();
        path
    }

    fn name_in(path: &Path, sha256: [u8; 32]) -> Option<String> {
        let p = Project::open(path).unwrap();
        p.check_sample(&sha256).unwrap();
        p.name_of(p.sample_image_id().unwrap(), 0x1000).unwrap()
    }

    #[test]
    fn only_the_old_store_moves_under_the_new_key_with_its_knowledge() {
        let d = dir("only-v1");
        let old = store_with(&d, OLD, "kept");
        let r = samples::resolve(&d, &folder_image(NEW, Some(OLD))).unwrap();
        assert_eq!(r.path, store_path(&d, &NEW));
        assert!(r.note.as_deref().is_some_and(|n| n.contains("moved")), "{:?}", r.note);
        assert!(!old.exists(), "the old file goes after the new one is in place");
        assert_eq!(name_in(&r.path, NEW).as_deref(), Some("kept"));
        let leftovers: Vec<_> = std::fs::read_dir(r.path.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temporary file left");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_the_new_store_is_taken_as_it_is() {
        let d = dir("only-v2");
        let new = store_with(&d, NEW, "v2");
        let r = samples::resolve(&d, &folder_image(NEW, Some(OLD))).unwrap();
        assert_eq!((r.path.as_path(), r.note.as_deref()), (new.as_path(), None));
        assert_eq!(name_in(&new, NEW).as_deref(), Some("v2"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn with_both_stores_the_new_one_is_used_and_the_old_one_is_left_alone() {
        let d = dir("both");
        let old = store_with(&d, OLD, "v1");
        let new = store_with(&d, NEW, "v2");
        let r = samples::resolve(&d, &folder_image(NEW, Some(OLD))).unwrap();
        assert_eq!(r.path, new);
        assert!(r.note.as_deref().is_some_and(|n| n.contains("two sample stores")), "{:?}", r.note);
        assert_eq!(name_in(&new, NEW).as_deref(), Some("v2"));
        assert_eq!(name_in(&old, OLD).as_deref(), Some("v1"), "the old store is not touched");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_project_record_under_the_old_key_is_adopted_in_place() {
        let d = dir("project");
        let p = Project::create(&d.join("p.vectre")).unwrap();
        let id = p.add_prepared(&folder_image(OLD, None)).unwrap();
        p.rename_function(id, 0x1000, "kept").unwrap();
        assert_eq!(p.adopt_legacy_key(&folder_image(NEW, None)).unwrap(), None, "no legacy key");
        assert_eq!(p.adopt_legacy_key(&folder_image(NEW, Some(OLD))).unwrap(), Some(id));
        assert_eq!(p.image(id).unwrap().unwrap().sha256, NEW);
        assert_eq!(p.name_of(id, 0x1000).unwrap().as_deref(), Some("kept"));
        assert_eq!(p.images().unwrap().len(), 1, "no second record");
        drop(p);
        let _ = std::fs::remove_dir_all(&d);
    }
}
