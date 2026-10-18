//! Сохранённый индекс функций образа и его штамп (из чего посчитан).

use super::*;

/// Одна строка сохранённого индекса функций (не CFG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIndexRow {
    pub rva: u64,
    pub addr: u64,
    pub name: String,
}

/// Снимок индекса функций образа в `.vectre`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIndex {
    pub bits: u32,
    pub base: u64,
    pub entry: Option<u64>,
    pub rows: Vec<FunctionIndexRow>,
    /// Отпечаток фактов rdex, из которых посчитан список
    /// (`vect_db::discovery_facts`, P7.4): тот, кто читает индекс, сверяет
    /// его с отпечатком свежеоткрытого образа — обновление rdex, поменявшее
    /// семена или директории при том же файле, делает индекс устаревшим.
    /// Запись без поля (до P7.4) — пустая строка: не совпадёт ни с чем.
    #[serde(default)]
    pub facts: String,
}

/// Версия штампа индекса. 2 — размер/mtime/seed'ы сняты при анализе
/// ([`IndexSource`]), не при сохранении; записи версии 1 (штамп времени
/// сохранения) устарели все: файл, пересобранный при открытой вкладке,
/// получал новый размер/mtime рядом со старым списком. 3 — в штампе версия
/// анализатора (F10, SCR-1): индекс, посчитанный другим алгоритмом
/// обнаружения при тех же байтах, устарел; записи версии 2 (без поля)
/// устарели все — каким алгоритмом они посчитаны, неизвестно.
const STAMP_VERSION: u32 = 3;

/// Из чего посчитан сохранённый [`FunctionIndex`]: sha256 образа (из
/// `images`), размер и mtime файла **на момент анализа**, хеш
/// пользовательских seed'ов анализа. Любое расхождение при чтении — индекс
/// устарел, `Ok(None)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IndexStamp {
    #[serde(default)]
    v: u32,
    sha256: String,
    file_len: u64,
    file_mtime_ns: Option<u128>,
    /// Идентичность файла при анализе (HASH-1): замена переименованием
    /// файлом того же размера и mtime — другой файл. Штамп до HASH-1 — без
    /// поля: сверяются только размер и mtime.
    #[serde(default)]
    file_id: Option<FileId>,
    seeds: String,
    /// Байты анализа известны как `sha256`: тогда сдвиг размера/mtime
    /// (копия, touch) решается хешем файла. Иначе сдвиг — сразу устарел:
    /// файл мог быть пересобран до анализа и возвращён после.
    #[serde(default)]
    content_verified: bool,
    /// Версия обнаружения VectRE, посчитавшего индекс
    /// (`vect_analysis::DISCOVERY_ANALYZER`, F10). Другая у читающего —
    /// индекс устарел.
    #[serde(default)]
    analyzer: String,
}

#[derive(Serialize, Deserialize)]
struct StampedIndex {
    stamp: IndexStamp,
    index: FunctionIndex,
}

/// Из чего анализ посчитал список функций (16): снимается **до** чтения
/// образа — файл, изменённый во время или после анализа, тогда не совпадёт
/// с этим отпечатком, и индекс честно устареет. Едет от анализа к
/// [`Project::set_function_index`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexSource {
    file: FileMeta,
    seeds: String,
    content: Option<[u8; 32]>,
    analyzer: String,
}

impl IndexSource {
    /// Отпечаток файла `path` и seed'ов, с которыми его будут анализировать
    /// обнаружением версии `analyzer` (`vect_analysis::DISCOVERY_ANALYZER`).
    ///
    /// # Errors
    /// `stat` файла не удался.
    pub fn capture(path: &Path, seeds: &[u64], analyzer: &str) -> std::io::Result<Self> {
        Ok(Self {
            file: FileMeta::of(path)?,
            seeds: seeds_hash(seeds),
            content: None,
            analyzer: analyzer.to_owned(),
        })
    }

    /// Вызывающий ручается: байты с отпечатком [`Self::file`] хешируются в
    /// `sha256` (проверено хешем при том же размере/mtime).
    #[must_use]
    pub fn with_content(mut self, sha256: [u8; 32]) -> Self {
        self.content = Some(sha256);
        self
    }

    #[must_use]
    pub fn file(&self) -> FileMeta {
        self.file
    }
}

impl Project {
    /// Сохранить индекс функций образа (после discovery / автоанализа).
    ///
    /// Штамп — из `source`, снятого **при анализе** ([`IndexSource::capture`]
    /// до чтения образа), и sha256 записи образа. [`Self::function_index`]
    /// отдаёт индекс только при совпадении. Файл образа здесь не читается.
    /// Нет такого образа — ошибка.
    pub fn set_function_index(
        &self,
        image_id: u64,
        index: &FunctionIndex,
        source: &IndexSource,
    ) -> Result<(), Error> {
        let rec = self
            .image(image_id)?
            .ok_or_else(|| Error::MissingPath(format!("image id {image_id}")))?;
        let stamp = IndexStamp {
            v: STAMP_VERSION,
            sha256: hex(&rec.sha256),
            file_len: source.file.len,
            file_mtime_ns: source.file.mtime_ns,
            file_id: source.file.id,
            seeds: source.seeds.clone(),
            content_verified: source.content == Some(rec.sha256),
            analyzer: source.analyzer.clone(),
        };
        let json = serde_json::to_string(&StampedIndex { stamp, index: index.clone() })
            .map_err(|e| Error::NotAVectre(format!("function_index encode: {e}")))?;
        let txn = self.write()?;
        {
            let mut table = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
            table.insert(image_id, json.as_str()).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Прочитать индекс функций; `Ok(None)`, если его не сохраняли или он
    /// устарел: образ удалён, sha256 образа другой, файл на диске изменился
    /// (размер/mtime другие и хеш не сошёлся), seed'ы пользователя другие,
    /// индекс посчитан другой версией обнаружения (`analyzer` — версия
    /// читающего, F10), запись старого формата без штампа.
    ///
    /// Сочетание [`Self::function_index_candidate`] →
    /// [`IndexCandidate::check_file`] → [`Self::confirm_function_index`] под
    /// одним открытием: хеш файла (если размер/mtime сдвинулись) — под
    /// замком. Делящие файл с другими зовут эти три шага сами.
    pub fn function_index(
        &self,
        image_id: u64,
        analyzer: &str,
    ) -> Result<Option<FunctionIndex>, Error> {
        let Some(candidate) = self.function_index_candidate(image_id, analyzer)? else {
            return Ok(None);
        };
        match candidate.check_file() {
            Some(checked) => self.confirm_function_index(checked),
            None => Ok(None),
        }
    }

    /// Есть ли у образа сохранённый индекс функций (любого штампа).
    pub fn has_function_index(&self, image_id: u64) -> Result<bool, Error> {
        Ok(self.function_index_raw(image_id)?.is_some())
    }

    /// Шаг 1 (под замком, дёшево): сохранённый индекс, чей штамп сходится
    /// с записью образа, текущими seed'ами и версией обнаружения
    /// `analyzer`. Файл образа не читается.
    pub fn function_index_candidate(
        &self,
        image_id: u64,
        analyzer: &str,
    ) -> Result<Option<IndexCandidate>, Error> {
        let Some(raw) = self.function_index_raw(image_id)? else {
            return Ok(None);
        };
        // Запись без штампа (schema 3) или со штампом прежней версии — не
        // наша, не ошибка.
        let Ok(stamped) = serde_json::from_str::<StampedIndex>(&raw) else {
            return Ok(None);
        };
        if stamped.stamp.v != STAMP_VERSION || stamped.stamp.analyzer != analyzer {
            return Ok(None);
        }
        let Some(rec) = self.image(image_id)? else {
            return Ok(None);
        };
        if stamped.stamp.sha256 != hex(&rec.sha256)
            || stamped.stamp.seeds != seeds_hash(&self.user_functions_of_image(image_id)?)
        {
            return Ok(None);
        }
        Ok(Some(IndexCandidate {
            image_id,
            path: rec.path,
            raw,
            stamp: stamped.stamp,
            index: stamped.index,
        }))
    }

    /// Шаг 3 (под замком, дёшево): запись индекса и seed'ы не сменились с
    /// шага 1 — индекс годен.
    pub fn confirm_function_index(
        &self,
        checked: CheckedIndex,
    ) -> Result<Option<FunctionIndex>, Error> {
        let CheckedIndex(candidate) = checked;
        let still = self.function_index_raw(candidate.image_id)?.as_deref()
            == Some(candidate.raw.as_str())
            && self.image(candidate.image_id)?.is_some()
            && candidate.stamp.seeds
                == seeds_hash(&self.user_functions_of_image(candidate.image_id)?);
        Ok(still.then_some(candidate.index))
    }

    fn function_index_raw(&self, image_id: u64) -> Result<Option<String>, Error> {
        let txn = self.read()?;
        if !Self::live_ids(&txn)?.contains(&image_id) {
            return Ok(None);
        }
        let table = match txn.open_table(FUNCTION_INDEX) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(Error::from_redb(e)),
        };
        Ok(table.get(image_id).map_err(Error::from_redb)?.map(|v| v.value().to_owned()))
    }
}

/// Кандидат индекса функций (шаг 1 [`Project::function_index`]): штамп
/// сошёлся с записью образа и seed'ами; осталось сверить файл на диске.
#[derive(Debug, Clone)]
pub struct IndexCandidate {
    image_id: u64,
    path: PathBuf,
    raw: String,
    stamp: IndexStamp,
    index: FunctionIndex,
}

/// Кандидат, чей файл на диске совпал со штампом (шаг 2).
#[derive(Debug, Clone)]
pub struct CheckedIndex(IndexCandidate);

impl IndexCandidate {
    /// Шаг 2 — **без** открытого проекта: размер/mtime (и идентичность,
    /// HASH-1: замена переименованием — другой файл) совпали со
    /// штампом — годен; сдвинулись (копия, touch, замена) — решает хеш содержимого,
    /// если байты анализа известны ([`IndexSource::with_content`]); иначе
    /// устарел. `None` — устарел.
    #[must_use]
    pub fn check_file(self) -> Option<CheckedIndex> {
        let meta = FileMeta::of(&self.path).ok()?;
        let analysed = FileMeta {
            len: self.stamp.file_len,
            mtime_ns: self.stamp.file_mtime_ns,
            id: self.stamp.file_id,
        };
        let same_file = meta.same_file_as(&analysed);
        if !same_file {
            if !self.stamp.content_verified {
                return None;
            }
            let sha = hash_file(&self.path).ok()?;
            if hex(&sha) != self.stamp.sha256 {
                return None;
            }
        }
        Some(CheckedIndex(self))
    }
}

/// Стабильный (между сборками) хеш множества seed'ов: sha256 от `rva` LE.
fn seeds_hash(rvas: &[u64]) -> String {
    let mut h = Sha256::new();
    for rva in rvas {
        h.update(rva.to_le_bytes());
    }
    let digest: [u8; 32] = h.finalize().into();
    hex(&digest[..8])
}
