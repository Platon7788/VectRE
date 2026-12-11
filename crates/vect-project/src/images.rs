//! Образы проекта: запись, перенос между проектами, удаление, хеш файла.

use super::*;

impl Project {
    /// Записать путь образа и optional PDB: [`prepare_image`] (хеш файла)
    /// и [`Self::add_prepared`] подряд. Хеш многогигабайтного дампа — секунды,
    /// и всё это время проект заперт: тот, кто делит файл с другими (UI,
    /// MCP), зовёт [`prepare_image`] до открытия проекта.
    pub fn add_image(&self, path: &Path, pdb: Option<&Path>) -> Result<u64, Error> {
        self.add_prepared(&prepare_image(path, pdb)?)
    }

    /// Записать подготовленный образ ([`prepare_image`]) — одна короткая
    /// транзакция, без чтения файла образа.
    ///
    /// Сырой регион без ответа «база и разрядность» — отказ: такую запись не
    /// прочитать.
    pub fn add_prepared(&self, image: &PreparedImage) -> Result<u64, Error> {
        let ids = self.add_prepared_many(std::slice::from_ref(image))?;
        ids.first().copied().ok_or_else(|| Error::NotAVectre("no image id written".into()))
    }

    /// Записать подготовленные образы одной транзакцией (одна фиксация на
    /// диск на всех), номера — в порядке `images`. Сырой регион без ответа
    /// — отказ всей записи: проверяйте [`PreparedImage::recordable`] до.
    ///
    /// # Errors
    /// Сырой регион без ответа; запись проекта не удалась.
    pub fn add_prepared_many(&self, images: &[PreparedImage]) -> Result<Vec<u64>, Error> {
        for image in images {
            image.recordable()?;
        }
        let txn = self.write()?;
        let mut ids = Vec::with_capacity(images.len());
        for image in images {
            let kind = image.kind.record_text(image.region);
            ids.push(insert_image(&txn, &image.path, &kind, image.pdb.as_deref(), &image.sha256)?);
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(ids)
    }

    /// Файл образа `image_id` теперь — `image`: записывается его путь. Только то
    /// же содержимое: знания образа — о нём.
    ///
    /// # Errors
    /// Нет образа; у файла другое содержимое.
    pub fn relocate_image(&self, image_id: u64, image: &PreparedImage) -> Result<(), Error> {
        let record = self
            .image(image_id)?
            .ok_or_else(|| Error::MissingPath(format!("image id {image_id}")))?;
        if record.sha256 != image.sha256 {
            return Err(Error::MissingPath(format!(
                "{}: other contents than image #{image_id} of the project",
                image.path
            )));
        }
        // PDB, лежавший рядом с прежним файлом, — не особый.
        let pdb = record.pdb.filter(|pdb| *pdb != record.path.with_extension("pdb"));
        let pdb = pdb.as_deref().map(path_utf8).transpose()?;
        let kind = record.kind.record_text(record.region);
        let txn = self.write()?;
        samples::refuse_store(&txn)?;
        {
            let mut table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
            let row = (image.path.as_str(), kind.as_str(), pdb, record.sha256.as_slice());
            table.insert(image_id, row).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)
    }

    /// Всё, что проект знает об образе: запись, знания человека
    /// ([`samples::Knowledge`]) и сохранённый индекс функций — для переноса в другой проект
    /// ([`Self::import_image`]). Журнал undo не переносится: это история
    /// правок этого проекта. Нет образа — [`Error::MissingPath`].
    pub fn export_image(&self, image_id: u64) -> Result<ImageBundle, Error> {
        let record = self
            .image(image_id)?
            .ok_or_else(|| Error::MissingPath(format!("image id {image_id}")))?;
        let index = {
            let txn = self.read()?;
            let table = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
            table.get(image_id).map_err(Error::from_redb)?.map(|v| v.value().to_owned())
        };
        Ok(ImageBundle {
            path: path_utf8(&record.path)?.to_owned(),
            kind: record.kind,
            pdb: record.pdb.as_deref().map(path_utf8).transpose()?.map(str::to_owned),
            sha256: record.sha256,
            region: record.region,
            knowledge: self.image_knowledge(image_id)?,
            index,
        })
    }

    /// Новый образ с аннотациями `bundle` — одна транзакция: либо всё, либо
    /// ничего. Id — новый (из счётчика этого проекта). Файл образа не
    /// читается: запись (путь, вид, PDB, sha256) — как в исходном проекте.
    pub fn import_image(&self, bundle: &ImageBundle) -> Result<u64, Error> {
        let txn = self.write()?;
        let kind = bundle.kind.record_text(bundle.region);
        let id = insert_image(&txn, &bundle.path, &kind, bundle.pdb.as_deref(), &bundle.sha256)?;
        {
            let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
            for (rva, name) in &bundle.knowledge.names {
                overlay.insert((id, *rva), name.as_str()).map_err(Error::from_redb)?;
            }
            let mut comments = txn.open_table(COMMENTS).map_err(Error::from_redb)?;
            for (rva, text) in &bundle.knowledge.comments {
                comments.insert((id, *rva), text.as_str()).map_err(Error::from_redb)?;
            }
            let mut seeds = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
            for rva in &bundle.knowledge.seeds {
                seeds.insert((id, *rva), 1u8).map_err(Error::from_redb)?;
            }
            // Штамп индекса — sha256 записи, размер/mtime файла и seed'ы: всё
            // это переехало как есть, штамп остаётся верным.
            if let Some(index) = &bundle.index {
                let mut table = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
                table.insert(id, index.as_str()).map_err(Error::from_redb)?;
            }
        }
        // Образ новый: занятых мест нет, отчёт не нужен.
        knowledge::import(&txn, id, &bundle.knowledge, &mut ImportReport::default())?;
        txn.commit().map_err(Error::from_redb)?;
        Ok(id)
    }

    /// Удалить образ и **всё** его: overlay имён, комментарии, seed'ы,
    /// кэш функций и записи журнала (откатывать их некуда). Одна транзакция.
    /// Id не переиспользуется (`meta.next_image_id`).
    ///
    /// Missing `image_id` → [`Error::MissingPath`].
    ///
    /// Из хранилища образца запись не уходит: оно — сохранённый анализ, не
    /// проект.
    pub fn remove_image(&self, image_id: u64) -> Result<(), Error> {
        let txn = self.write()?;
        samples::refuse_store(&txn)?;
        {
            let mut table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
            if table.remove(image_id).map_err(Error::from_redb)?.is_none() {
                return Err(Error::MissingPath(format!("image id {image_id}")));
            }
        }
        cascade_delete(&txn, image_id)?;
        txn.commit().map_err(Error::from_redb)?;
        Ok(())
    }

    /// Список образов, как лежит в redb. Потерянный файл на диске не стирает запись.
    pub fn images(&self) -> Result<Vec<ImageRecord>, Error> {
        let txn = self.read()?;
        let table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(Error::from_redb)? {
            let (k, v) = entry.map_err(Error::from_redb)?;
            let id = k.value();
            let (stored_path, kind, pdb, sha) = v.value();
            let sha256: [u8; 32] = sha
                .try_into()
                .map_err(|_| Error::NotAVectre(format!("image {id}: sha256 is not 32 bytes")))?;
            out.push(self.record(id, stored_path, kind, pdb, sha256)?);
        }
        Ok(out)
    }

    /// Одна запись `images`; нет такого id — `Ok(None)`.
    pub fn image(&self, image_id: u64) -> Result<Option<ImageRecord>, Error> {
        let txn = self.read()?;
        let table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
        let Some(guard) = table.get(image_id).map_err(Error::from_redb)? else {
            return Ok(None);
        };
        let (stored_path, kind, pdb, sha) = guard.value();
        let sha256: [u8; 32] = sha
            .try_into()
            .map_err(|_| Error::NotAVectre(format!("image {image_id}: sha256 is not 32 bytes")))?;
        Ok(Some(self.record(image_id, stored_path, kind, pdb, sha256)?))
    }

    /// Запись `images` из строки таблицы. RGN-3: ответ сырого региона
    /// запоминается для пути в процессе, если своего у процесса ещё нет
    /// (`vect_image::remember_recorded_region`) — открытие образа записи по
    /// пути (вкладка, MCP, CLI) берёт его. Процесс держит один ответ на
    /// путь: тот же файл, открытый с другим ответом раньше, остаётся с ним
    /// (хеш файла тогда не сойдётся с записью — предупреждение «файл
    /// изменился»).
    fn record(
        &self,
        id: u64,
        stored_path: &str,
        kind: &str,
        pdb: Option<&str>,
        sha256: [u8; 32],
    ) -> Result<ImageRecord, Error> {
        let (kind, region) = ImageKind::parse(kind)?;
        let path = self.resolve(stored_path);
        if let Some(p) = region {
            vect_image::remember_recorded_region(&path, p);
        }
        Ok(ImageRecord { id, path, kind, pdb: pdb.map(|p| self.resolve(p)), sha256, region })
    }
}

/// Образ, подготовленный к записи в проект: канонический путь, вид, PDB,
/// sha256 байтов. Готовится **без** открытого проекта ([`prepare_image`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedImage {
    path: String,
    kind: ImageKind,
    pdb: Option<String>,
    sha256: [u8; 32],
    /// RGN-3: ответ сырого региона (в запись вместе с видом).
    region: Option<vect_image::RegionParams>,
}

impl PreparedImage {
    /// Можно ли записать образ: у сырого региона нужен ответ «база и
    /// разрядность» — без него запись не прочитать.
    ///
    /// # Errors
    /// Сырой регион без ответа.
    pub fn recordable(&self) -> Result<(), Error> {
        if self.kind == ImageKind::Region && self.region.is_none() {
            return Err(Error::MissingPath(format!(
                "{}: the base and bitness of this raw region are not known",
                self.path
            )));
        }
        Ok(())
    }

    /// Образ, уже захешированный вызывающим (вкладка GUI знает путь, вид и
    /// sha256 с открытия): файл не читается — вызывающий ручается за хеш.
    ///
    /// # Errors
    /// Путь не UTF-8.
    ///
    /// Сырой регион (RGN-3) берёт ответ, известный процессу для пути (имя
    /// файла или `vect_image::remember_region`).
    pub fn known(path: &Path, kind: ImageKind, sha256: [u8; 32]) -> Result<Self, Error> {
        let region = match (kind, vect_image::raw_region(path)) {
            (ImageKind::Region, vect_image::RawRegion::Region(spec)) => Some(spec.params),
            _ => None,
        };
        Ok(Self { path: path_utf8(path)?.to_owned(), kind, pdb: None, sha256, region })
    }

    /// Образ записи `record` другого файла (проекта) — целиком как записан: файл
    /// образа не нужен (перенесён, диск отключён).
    ///
    /// # Errors
    /// Путь не UTF-8.
    pub fn of_record(record: &ImageRecord) -> Result<Self, Error> {
        Ok(Self {
            path: path_utf8(&record.path)?.to_owned(),
            kind: record.kind,
            pdb: record.pdb.as_deref().map(path_utf8).transpose()?.map(str::to_owned),
            sha256: record.sha256,
            region: record.region,
        })
    }

    /// RGN-3: ответ сырого региона; у прочих `None`.
    #[must_use]
    pub fn region(&self) -> Option<vect_image::RegionParams> {
        self.region
    }

    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    #[must_use]
    pub fn kind(&self) -> ImageKind {
        self.kind
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        Path::new(&self.path)
    }

    /// NOMIGR-R2: `record` — запись той же папки дампа (путь сверил
    /// вызывающий, [`crate::same_image_path`]) с другим ключом: папку
    /// захватили заново (ключ — по содержимому) или запись сделала прежняя
    /// сборка (`V1` до F24). Отказ «remove it first»: вторая запись
    /// разделила бы знания образца надвое (DUP-1), а переключать ключ —
    /// легаси. Прочее — `Ok`.
    ///
    /// # Errors
    /// [`Error::SameFolderOtherKey`].
    pub fn check_same_folder_key(&self, record: &ImageRecord) -> Result<(), Error> {
        if self.kind != ImageKind::Snapshot
            || record.kind != ImageKind::Snapshot
            || record.sha256 == self.sha256
        {
            return Ok(());
        }
        Err(Error::SameFolderOtherKey(format!(
            "{}: the project already holds this dump folder path as #{} with different contents \
             or key; remove it first",
            self.path, record.id
        )))
    }
}

/// Проверить и захешировать образ для [`Project::add_prepared`]: sha256 —
/// потоково (файл целиком в память не читается); путь — канонический
/// (см. [`canonical_path`]). Проект не нужен — звать до его открытия.
///
/// Сетевой путь или устройство здесь не отвергается — это политика
/// вызывающего (`vect_perf::recorded_path`); UI может добавлять образы с
/// сетевого диска осознанно.
///
/// # Errors
/// Нет файла, не PE / minidump, путь не UTF-8, нет PDB.
pub fn prepare_image(path: &Path, pdb: Option<&Path>) -> Result<PreparedImage, Error> {
    let shown = path.display().to_string();
    // RGN-1: папка дампа (каталог или её манифест) — образ-каталог.
    let folder = vect_image::snapshot_folder(path);
    let path = folder.as_deref().unwrap_or(path);
    let canon = canonical_path(path).map_err(|e| Error::MissingPath(format!("{shown}: {e}")))?;
    let path_s = path_utf8(&canon)?.to_owned();
    let sniffed =
        hash_and_sniff(&canon).map_err(|e| Error::MissingPath(format!("{shown}: {e}")))?;
    let (sha256, kind, region) = match sniffed {
        Sniffed::Image { sha256, kind, region } => (sha256, kind, region),
        Sniffed::Unknown => return Err(Error::NotAnImage(shown)),
        Sniffed::NeedsRegionAnswer { file_sha256 } => {
            return Err(Error::RegionNeedsParams { why: needs_answer(&canon), file_sha256 });
        }
    };
    let pdb = match pdb {
        Some(p) => {
            if !p.is_file() {
                return Err(Error::MissingPath(p.display().to_string()));
            }
            let canon = canonical_path(p)
                .map_err(|e| Error::MissingPath(format!("{}: {e}", p.display())))?;
            Some(path_utf8(&canon)?.to_owned())
        }
        None => None,
    };
    Ok(PreparedImage { path: path_s, kind, pdb, sha256, region })
}

/// Фраза отказа `RGN0030` для сырого файла без ответа — та же, что у
/// открытия образа (`vect_image`).
fn needs_answer(path: &Path) -> String {
    match vect_image::Image::open_path(path) {
        Err(e @ vect_image::ImageError::RegionNeedsParams(_)) => e.to_string(),
        _ => format!("RGN0030: {} needs a base and a bitness", path.display()),
    }
}

/// sha256 файла потоком (буфер 1 МиБ) — без чтения файла в память целиком;
/// у папки дампа (RGN-1) — её ключ.
///
/// # Errors
/// Ошибка чтения файла.
///
/// Сырой файл без ответа (RGN-3) — ошибка: ключа без базы нет.
pub fn hash_file(path: &Path) -> std::io::Result<[u8; 32]> {
    match hash_and_sniff(path)? {
        Sniffed::Image { sha256, .. } => Ok(sha256),
        Sniffed::Unknown => {
            Err(std::io::Error::other(format!("not a PE or minidump: {}", path.display())))
        }
        Sniffed::NeedsRegionAnswer { .. } => Err(std::io::Error::other(needs_answer(path))),
    }
}

/// Образ со всеми аннотациями проекта ([`Project::export_image`]) — для
/// переноса в другой проект одной транзакцией ([`Project::import_image`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageBundle {
    path: String,
    kind: ImageKind,
    pdb: Option<String>,
    sha256: [u8; 32],
    region: Option<vect_image::RegionParams>,
    pub knowledge: samples::Knowledge,
    /// Сохранённый индекс функций со штампом, как лежит.
    index: Option<String>,
}

impl ImageBundle {
    #[must_use]
    pub fn path(&self) -> &Path {
        Path::new(&self.path)
    }

    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    #[must_use]
    pub fn kind(&self) -> ImageKind {
        self.kind
    }
}

/// Строка `images` + продвинутый `meta.next_image_id` в транзакции `txn`;
/// `kind` — строка вида записи (`ImageKind::record_text`).
fn insert_image(
    txn: &WriteTransaction,
    path: &str,
    kind: &str,
    pdb: Option<&str>,
    sha256: &[u8; 32],
) -> Result<u64, Error> {
    samples::refuse_store(txn)?;
    let mut table = txn.open_table(IMAGES).map_err(Error::from_redb)?;
    let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
    let stored_next = meta.get(KEY_NEXT_IMAGE_ID).map_err(Error::from_redb)?.map(|v| v.value());
    // Защита от рассинхрона (ручная правка): не ниже `last + 1`.
    let after_last = match table.last().map_err(Error::from_redb)? {
        Some((k, _)) => {
            k.value().checked_add(1).ok_or_else(|| Error::NotAVectre("image id overflow".into()))?
        }
        None => 1,
    };
    let id = stored_next.unwrap_or(1).max(after_last);
    let next = id.checked_add(1).ok_or_else(|| Error::NotAVectre("image id overflow".into()))?;
    meta.insert(KEY_NEXT_IMAGE_ID, next).map_err(Error::from_redb)?;
    table.insert(id, (path, kind, pdb, sha256.as_slice())).map_err(Error::from_redb)?;
    Ok(id)
}

/// Все per-image таблицы: строки `image_id` прочь (в той же транзакции).
fn cascade_delete(txn: &WriteTransaction, image_id: u64) -> Result<(), Error> {
    let mut overlay = txn.open_table(OVERLAY).map_err(Error::from_redb)?;
    overlay.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    let mut comments = txn.open_table(COMMENTS).map_err(Error::from_redb)?;
    comments.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    let mut seeds = txn.open_table(USER_FUNCTIONS).map_err(Error::from_redb)?;
    seeds.retain_in(image_range(image_id), |_, _| false).map_err(Error::from_redb)?;
    let mut index = txn.open_table(FUNCTION_INDEX).map_err(Error::from_redb)?;
    index.remove(image_id).map_err(Error::from_redb)?;
    // Журнал ключуется seq: undo по удалённому образу воскресил бы его
    // строки под мёртвым id — такие записи уходят вместе с образом.
    let mut ops = txn.open_table(OPS).map_err(Error::from_redb)?;
    let mut seqs = Vec::new();
    for entry in ops.iter().map_err(Error::from_redb)? {
        let (k, v) = entry.map_err(Error::from_redb)?;
        if v.value().1 == image_id {
            seqs.push(k.value());
        }
    }
    ops.retain(|_, (_, id, _, _, _)| id != image_id).map_err(Error::from_redb)?;
    knowledge::cascade(txn, image_id)?;
    marks::cascade(txn, image_id)?;
    origin::cascade(txn, image_id, &seqs)
}

pub(crate) fn path_utf8(path: &Path) -> Result<&str, Error> {
    path.to_str().ok_or_else(|| Error::NotAnImage(format!("path is not UTF-8: {}", path.display())))
}

fn sniff_kind(bytes: &[u8]) -> Option<ImageKind> {
    if bytes.starts_with(MINIDUMP_MAGIC) {
        Some(ImageKind::Minidump)
    } else if bytes.starts_with(PE_MAGIC) {
        Some(ImageKind::Pe)
    } else {
        None
    }
}

/// Что [`hash_and_sniff`] узнал о пути.
enum Sniffed {
    Image {
        sha256: [u8; 32],
        kind: ImageKind,
        region: Option<vect_image::RegionParams>,
    },
    /// Не PE, не минидамп, не папка дампа и не регион.
    Unknown,
    /// RGN-3: сырой файл без ответа; хеш его байтов — для поиска ответа.
    NeedsRegionAnswer {
        file_sha256: [u8; 32],
    },
}

/// sha256 файла потоком (буфер 1 МиБ, не весь файл) и вид по магии; у
/// папки дампа (RGN-1) — ключ папки (`vect_image::snapshot_identity`); у
/// сырого региона (RGN-3) — его ключ (`vect_image::region_identity`).
fn hash_and_sniff(path: &Path) -> std::io::Result<Sniffed> {
    if vect_image::snapshot_folder(path).is_some() {
        let sha256 = vect_image::snapshot_identity(path).map_err(std::io::Error::other)?;
        return Ok(Sniffed::Image { sha256, kind: ImageKind::Snapshot, region: None });
    }
    let raw = vect_image::raw_region(path);
    let (file_sha256, kind) = stream_hash(path)?;
    Ok(match raw {
        vect_image::RawRegion::Region(spec) => Sniffed::Image {
            sha256: vect_image::region_identity(&file_sha256, spec.params),
            kind: ImageKind::Region,
            region: Some(spec.params),
        },
        vect_image::RawRegion::NeedsAnswer => Sniffed::NeedsRegionAnswer { file_sha256 },
        vect_image::RawRegion::NotRaw => match kind {
            Some(kind) => Sniffed::Image { sha256: file_sha256, kind, region: None },
            None => Sniffed::Unknown,
        },
    })
}

/// sha256 байтов файла потоком и вид по магии.
pub(crate) fn stream_hash(path: &Path) -> std::io::Result<([u8; 32], Option<ImageKind>)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut head: Vec<u8> = Vec::with_capacity(MINIDUMP_MAGIC.len());
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if head.len() < MINIDUMP_MAGIC.len() {
            let want = (MINIDUMP_MAGIC.len() - head.len()).min(n);
            head.extend_from_slice(&buf[..want]);
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize().into(), sniff_kind(&head)))
}
