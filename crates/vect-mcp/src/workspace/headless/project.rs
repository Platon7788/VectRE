//! Проект `.vectre` отдельного сервера: файл на одну транзакцию, кэш
//! overlay и seed'ов, записи в проект.

use vect_perf::recorded_path::{LocalPath, asked_path, is_own_file, recorded_path, shown_path};

use super::stamp_watch::StampWatch;
use super::*;

/// Открыть `.vectre` на запись, пока его держит другой владелец (UI):
/// частые попытки и заявка ожидания (RV-D 4) — писатель UI уступает файл
/// после текущего задания, а не держит его пачками, в щели между которыми
/// повторы почти не попадали. Звать из блокирующего потока.
fn open_project(path: &Path) -> Result<Held, vect_project::Error> {
    open_patiently(path, false, PEER_WAIT)
}

/// То же на чтение: общий замок, файл не меняется (файл другой схемы —
/// отказ).
fn open_project_read(path: &Path) -> Result<Held, vect_project::Error> {
    open_patiently(path, true, PEER_WAIT)
}

/// Размер, mtime и идентичность `.vectre` ([`FileMeta`]): изменились — кто-то
/// (UI, другой процесс) записал в проект или заменил файл переименованием
/// (HASH-1), кэш overlay устарел.
type FileStamp = FileMeta;

fn stamp_of(path: &Path) -> Option<FileStamp> {
    FileMeta::of(path).ok()
}

/// Что сервер помнит об открытом `.vectre`: путь и кэш прочитанного.
pub(super) struct OpenProject {
    path: PathBuf,
    cache: Option<ProjectCache>,
    /// MCP-1: уведомления ФС о файле — штамп не читается, пока тихо.
    watch: Option<Arc<StampWatch>>,
}

impl OpenProject {
    fn new(path: &Path, cache: Option<ProjectCache>) -> Self {
        Self { path: path.to_path_buf(), cache, watch: StampWatch::start(path) }
    }
}

/// Снимок таблиц проекта, сверяемый по [`FileStamp`].
#[derive(Clone)]
struct ProjectCache {
    path: Arc<Path>,
    stamp: Option<FileStamp>,
    images: Arc<[ImageRecord]>,
    names: Arc<BTreeMap<u64, Arc<BTreeMap<u64, String>>>>,
    seeds: Arc<BTreeMap<u64, Vec<u64>>>,
    /// MCP-2: решения об областях кода по образу (ключ → слово).
    regions: Arc<BTreeMap<u64, BTreeMap<u64, String>>>,
    /// Ключ слота → id образа в проекте: сопоставление пути может стоить
    /// `canonicalize`, и на каждый `functions` его не повторяем.
    ids: Arc<Mutex<BTreeMap<PathBuf, Option<u64>>>>,
}

impl ProjectCache {
    fn read(
        project: &Project,
        path: &Path,
        stamp: Option<FileStamp>,
    ) -> Result<Self, vect_project::Error> {
        let images: Arc<[ImageRecord]> = project.images()?.into();
        let mut names: BTreeMap<u64, BTreeMap<u64, String>> = BTreeMap::new();
        for ((id, rva), name) in project.names()? {
            names.entry(id).or_default().insert(rva, name);
        }
        let names = names.into_iter().map(|(id, m)| (id, Arc::new(m))).collect();
        let mut regions = BTreeMap::new();
        for r in images.iter() {
            let words = project.region_policies_of_image(r.id)?;
            if !words.is_empty() {
                regions.insert(r.id, words);
            }
        }
        Ok(Self {
            path: Arc::from(path),
            stamp,
            images,
            names: Arc::new(names),
            seeds: Arc::new(project.user_functions()?),
            regions: Arc::new(regions),
            ids: Arc::default(),
        })
    }

    fn id_of(&self, slot: &ImageSlot) -> Option<u64> {
        if let Some(&id) = self.ids.lock().unwrap_or_else(PoisonError::into_inner).get(&slot.key) {
            return id;
        }
        // Вне замка: `record_is` может звать `canonicalize`.
        let id = self.images.iter().find(|r| record_is(&r.path, &slot.key)).map(|r| r.id);
        self.ids.lock().unwrap_or_else(PoisonError::into_inner).insert(slot.key.clone(), id);
        id
    }
}

impl Headless {
    fn project_state(&self) -> std::sync::MutexGuard<'_, Option<OpenProject>> {
        self.project.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(in crate::workspace) fn project_path(&self) -> Option<PathBuf> {
        self.project_state().as_ref().map(|p| p.path.clone())
    }

    pub(in crate::workspace) fn with_project<T>(
        &self,
        f: impl FnOnce(&Project) -> Result<T, ProjectFailure>,
    ) -> Result<T, ProjectFailure> {
        let path = self.project_path().ok_or(ProjectFailure::NoProject)?;
        let out = {
            let project = open_project(&path)?;
            f(&project)
        };
        self.invalidate(&path);
        out
    }

    /// Одно чтение открытого проекта (общий замок, файл не меняется).
    fn read_project<T>(
        &self,
        f: impl FnOnce(&Project) -> Result<T, ProjectFailure>,
    ) -> Result<T, ProjectFailure> {
        let path = self.project_path().ok_or(ProjectFailure::NoProject)?;
        let project = open_project_read(&path)?;
        f(&project)
    }

    /// Запись в проект об образе слота: `f` получает его запись (`None` — в
    /// проекте его нет) в той же сессии, что и пишет. Чей это путь, решает
    /// [`record_is`] — оно может ждать диск (отключённый сетевой диск — десятки
    /// секунд), поэтому спрашивается **без** открытого проекта; под замком
    /// сверяется только, что список записей тот же.
    fn with_slot_record<T>(
        &self,
        slot: &ImageSlot,
        f: impl FnOnce(&Project, Option<&ImageRecord>) -> Result<T, ProjectFailure>,
    ) -> Result<T, ProjectFailure> {
        let mut f = Some(f);
        loop {
            let seen = self.project_cache()?.ok_or(ProjectFailure::NoProject)?.images;
            let record = seen.iter().find(|r| record_is(&r.path, &slot.key));
            let done = self.with_project(|p| {
                if p.images()?[..] != seen[..] {
                    return Ok(None);
                }
                f.take().map(|f| f(p, record)).transpose()
            })?;
            // Список поправил другой процесс — кэш сброшен, сверить новый.
            if let Some(done) = done {
                return Ok(done);
            }
        }
    }

    fn invalidate(&self, path: &Path) {
        if let Some(p) = self.project_state().as_mut()
            && p.path == path
        {
            p.cache = None;
        }
    }

    /// Свежий кэш проекта: файл не менялся — из памяти, иначе одно открытие
    /// и чтение таблиц. `Ok(None)` — проекта нет. Не прочитался (файл занят
    /// дольше паузы повторов) — старый кэш, если он есть. Блокирующий.
    fn project_cache(&self) -> Result<Option<ProjectCache>, ProjectFailure> {
        let (path, cached, watch) = match self.project_state().as_ref() {
            None => return Ok(None),
            Some(p) => (p.path.clone(), p.cache.clone(), p.watch.clone()),
        };
        // MCP-1: о файле ни события, сверка свежая — штамп не читаем.
        if cached.is_some() && watch.as_ref().is_some_and(|w| w.quiet()) {
            return Ok(cached);
        }
        if let Some(w) = &watch {
            w.arm();
        }
        let stamp = stamp_of(&path);
        if let Some(c) = &cached
            && stamp.is_some()
            && c.stamp == stamp
        {
            return Ok(cached);
        }
        let fresh = open_project_read(&path).and_then(|p| ProjectCache::read(&p, &path, stamp));
        match fresh {
            Ok(cache) => {
                if let Some(p) = self.project_state().as_mut()
                    && p.path == path
                {
                    p.cache = Some(cache.clone());
                }
                Ok(Some(cache))
            }
            Err(e) => match cached {
                Some(stale) => {
                    if let Some(w) = &watch {
                        w.soil();
                    }
                    tracing::warn!(project = %path.display(), %e, "using cached project tables");
                    Ok(Some(stale))
                }
                None => Err(e.into()),
            },
        }
    }

    pub(in crate::workspace) fn overlay_for(
        &self,
        slot: &ImageSlot,
    ) -> Result<Option<Arc<BTreeMap<u64, String>>>, ProjectFailure> {
        let Some(cache) = self.project_cache()? else {
            // SCR-2: без проекта — хранилище образца (если каталог задан).
            return self.store_overlay(slot);
        };
        let id = cache.id_of(slot);
        let seeds = id.and_then(|id| cache.seeds.get(&id)).map(Vec::as_slice).unwrap_or(&[]);
        slot.set_user_seeds(seeds);
        // MCP-2: решения об областях кода — те же, что у GUI и `vectre --project`.
        let none = BTreeMap::new();
        slot.set_region_policy(id.and_then(|id| cache.regions.get(&id)).unwrap_or(&none));
        Ok(Some(id.and_then(|id| cache.names.get(&id).cloned()).unwrap_or_default()))
    }

    /// MCP-2: имена и комментарии образа слота в открытом проекте с
    /// происхождением (`owners`); `Ok(None)` — проекта нет, образа нет в
    /// проекте — пусто. Блокирующий.
    pub(in crate::workspace) fn knowledge(
        &self,
        slot: &ImageSlot,
    ) -> Result<Option<crate::workspace::Knowledge>, ProjectFailure> {
        use crate::workspace::Knowledge;
        let Some(cache) = self.project_cache()? else {
            // SCR-2: без проекта — хранилище образца (если каталог задан).
            return self.store_knowledge(slot);
        };
        let Some(record) =
            cache.id_of(slot).and_then(|id| cache.images.iter().find(|r| r.id == id))
        else {
            return Ok(Some(Knowledge::default()));
        };
        // The current project may have changed after selecting an ID. Open
        // the cached project's own path, then verify the complete record in
        // that handle before using its ID, including after a file replacement.
        let project = open_project_read(&cache.path)?;
        if project.image(record.id)?.as_ref() != Some(record) {
            return Err(ProjectFailure::Refused(
                "project image changed while reading annotations".into(),
            ));
        }
        let (dump, base) = (slot.image().is_dump(), slot.image().base());
        Ok(Some(super::store::read_knowledge(&project, record.id, dump, base)?))
    }

    /// Записать образ слота в открытый проект (если его там нет) и
    /// поставить его seed'ы. `Ok(None)` — проекта нет.
    pub(super) fn register(&self, slot: &ImageSlot) -> Result<Option<u64>, ProjectFailure> {
        if self.project_path().is_none() {
            return Ok(None);
        }
        // Пути сверяются без открытого проекта.
        let records = self.read_project(|p| Ok(p.images()?))?;
        let id = match records.into_iter().find(|r| record_is(&r.path, &slot.key)) {
            // NOMIGR-R2: запись папки дампа по пути — та, только если ключ
            // тот же (ключ папки — из кэша слота, хеш раз на штамп).
            Some(r) if r.kind == vect_project::ImageKind::Snapshot => {
                self.prepared(slot)?.check_same_folder_key(&r)?;
                r.id
            }
            Some(r) => r.id,
            None => {
                // Хеш образа — без открытого проекта (RV-D 15): многогигабайтный
                // дамп хешируется секунды, UI за это время не должен ждать файл.
                let sidecar = slot.key.with_extension("pdb");
                let pdb = is_own_file(&sidecar).then_some(sidecar.as_path());
                let prepared = prepare_image(&slot.key, pdb)?;
                self.with_slot_record(slot, |p, found| match found {
                    // Кто-то записал его, пока мы хешировали.
                    Some(r) => {
                        prepared.check_same_folder_key(r)?;
                        Ok(r.id)
                    }
                    // Та же папка дампа (ключ — содержимое) под другим путём
                    // записи — та же запись.
                    None => match p.images()?.into_iter().find(|r| {
                        r.kind == vect_project::ImageKind::Snapshot && r.sha256 == prepared.sha256()
                    }) {
                        Some(r) => Ok(r.id),
                        None => Ok(p.add_prepared(&prepared)?),
                    },
                })?
            }
        };
        self.overlay_for(slot)?;
        Ok(Some(id))
    }

    /// Id образа слота в открытом проекте и запись `write` — одна сессия
    /// проекта ([`Self::with_slot_record`]): никакого окна между «нашли id» и
    /// «записали» (проект не сменится посреди).
    pub(in crate::workspace) fn write_for_slot<T>(
        &self,
        slot: &ImageSlot,
        write: impl FnOnce(&Project, u64, u64) -> Result<T, vect_project::Error>,
        addr: u64,
    ) -> Result<T, ProjectFailure> {
        // SCR-2: без проекта — в хранилище образца (каталога нет — `NoProject`).
        if self.project_path().is_none() {
            return self.write_store(slot, write, addr);
        }
        self.with_slot_record(slot, |p, found| {
            let id = found
                .map(|r| r.id)
                .ok_or_else(|| ProjectFailure::NotInProject { path: slot.path.clone() })?;
            // База — из открытого образа, не чтением файла заново.
            let image = slot.image();
            Ok(write(p, id, input_annotation_key(addr, image.base(), kind_of(image)))?)
        })
    }

    pub(in crate::workspace) fn rename_overlay(
        &self,
        image_id: u64,
        addr: u64,
        name: &str,
    ) -> Result<(), ProjectFailure> {
        let rva = self.rva_of_record(image_id, addr)?;
        self.with_project(|p| {
            Self::require_image(p, image_id)?;
            p.rename_function(image_id, rva, name)?;
            Ok(())
        })
    }

    pub(in crate::workspace) fn set_comment_overlay(
        &self,
        image_id: u64,
        addr: u64,
        text: &str,
    ) -> Result<(), ProjectFailure> {
        let rva = self.rva_of_record(image_id, addr)?;
        self.with_project(|p| {
            Self::require_image(p, image_id)?;
            p.set_comment(image_id, rva, text)?;
            Ok(())
        })
    }

    /// RVA адреса `addr` образа `image_id` проекта. RV-D 18: запись
    /// читается в одной короткой сессии, база (возможно, разбором файла
    /// образа — секунды на большом дампе) — **без** открытого проекта;
    /// запись идёт второй короткой сессией. Id образа не переиспользуется,
    /// так что запись между сессиями не может стать другой.
    fn rva_of_record(&self, image_id: u64, addr: u64) -> Result<u64, ProjectFailure> {
        self.rva_of_record_with(image_id, addr, |rec| self.base_of_record(rec))
    }

    pub(super) fn rva_of_record_with(
        &self,
        image_id: u64,
        addr: u64,
        base_of: impl FnOnce(&ImageRecord) -> Result<u64, ProjectFailure>,
    ) -> Result<u64, ProjectFailure> {
        let rec = self.read_project(|p| Self::require_image(p, image_id))?;
        Ok(input_annotation_key(addr, base_of(&rec)?, rec.kind))
    }

    fn require_image(p: &Project, image_id: u64) -> Result<ImageRecord, ProjectFailure> {
        p.image(image_id)?.ok_or_else(|| {
            ProjectFailure::Vectre(vect_project::Error::MissingPath(format!("image id {image_id}")))
        })
    }

    fn base_of_record(&self, rec: &ImageRecord) -> Result<u64, ProjectFailure> {
        if let Some(slot) =
            self.list().into_iter().map(|(_, s)| s).find(|s| record_is(&rec.path, &s.key))
        {
            return Ok(slot.image().base());
        }
        let path = recorded_path(&rec.path).map_err(|why| {
            ProjectFailure::Refused(format!(
                "the path recorded in the project is not opened: {why}; `open` the file first: {}",
                shown_path(&rec.path)
            ))
        })?;
        let image = Image::open_path(&path)
            .map_err(|e| vect_project::Error::NotAnImage(format!("{}: {e}", rec.path.display())))?;
        Ok(image.base())
    }

    pub(in crate::workspace) fn project_close(&self) -> bool {
        let closed = self.project_state().take().is_some();
        if closed {
            for (_, slot) in self.list() {
                slot.set_user_seeds(&[]);
            }
        }
        closed
    }

    pub(in crate::workspace) fn project_open(
        &self,
        path: &Path,
    ) -> Result<ProjectInfo, ProjectFailure> {
        let path = &*project_file(path)?;
        let shown = path.to_string_lossy().into_owned();
        let same = self.project_state().as_ref().is_some_and(|p| paths_eq(&p.path, path));
        if !same {
            // Проверить, что это проект, — и отпустить.
            let stamp = stamp_of(path);
            let cache = ProjectCache::read(&*open_project_read(path)?, path, stamp)?;
            *self.project_state() = Some(OpenProject::new(path, Some(cache)));
        }
        self.sync_open_images()?;
        let images = self.project_cache()?.map_or(0, |c| c.images.len());
        Ok(ProjectInfo { path: shown, images })
    }

    pub(in crate::workspace) fn project_save(
        &self,
        path: &Path,
    ) -> Result<ProjectInfo, ProjectFailure> {
        let path = &*project_file(path)?;
        let shown = path.to_string_lossy().into_owned();
        let same = self.project_state().as_ref().is_some_and(|p| paths_eq(&p.path, path));
        if !same {
            if path.exists() {
                // Проверить, что это проект (файл другой схемы — отказ),
                // без записи.
                drop(open_project_read(path)?);
            } else {
                drop(Project::create(path)?);
            }
            *self.project_state() = Some(OpenProject::new(path, None));
        }
        let mut failed = Vec::new();
        for (_, slot) in self.list() {
            if let Err(e) = self.register(&slot) {
                failed.push(format!("{}: {e}", slot.path));
            }
        }
        if !failed.is_empty() {
            return Err(ProjectFailure::Vectre(vect_project::Error::NotAVectre(format!(
                "saving {shown}: {}",
                failed.join("; ")
            ))));
        }
        let images = self.project_cache()?.map_or(0, |c| c.images.len());
        Ok(ProjectInfo { path: shown, images })
    }

    /// Seed'ы проекта — во все открытые образы (после смены проекта).
    fn sync_open_images(&self) -> Result<(), ProjectFailure> {
        for (_, slot) in self.list() {
            self.overlay_for(&slot)?;
        }
        Ok(())
    }
}

/// Путь `.vectre`, названный агентом: только обычный локальный.
fn project_file(path: &Path) -> Result<LocalPath, ProjectFailure> {
    asked_path(path)
        .map_err(|_| ProjectFailure::NotAFile { path: path.to_string_lossy().into_owned() })
}

#[cfg(test)]
mod stamp_test;
