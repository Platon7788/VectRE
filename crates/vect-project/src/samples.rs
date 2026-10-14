//! Хранилище образца (SCR-1, дизайн 2026-10-05 §8.1): знания пользователя
//! об образце без проекта — имена, комментарии, seed'ы, решения об областях —
//! в `.vectre` того же формата с **одной** записью `images`, по пути
//! [`store_path`] в каталоге `samples` под каталогом артефактов
//! (`vect_perf::locations`, один на все хосты).
//!
//! **Сохранность при сбое — без отдельной таблицы ожидания.** Каждая правка
//! — своя транзакция redb с `Durability::Immediate` (как в проекте: журнал
//! `ops` и есть журнал правок), так что подтверждённая правка переживает
//! убийство процесса, а неподтверждённая не оставляет следа. Отдельная
//! таблица `PENDING` с переносом по «Сохранить» (первый набросок дизайна)
//! исходила из того, что правки имён ждут кнопки — в коде они не ждут с
//! B9a; она добавила бы третье состояние («на диске, но не сохранено»),
//! которое должен был бы сливать каждый читатель (GUI, MCP, CLI), и не
//! уменьшила бы окно потерь (оно — очередь писателя, не файл). Вердикт и
//! что его перевернёт — checkpoint, «SCR-1».
//!
//! **Создание — атомарно.** Файл собирается рядом под временным именем и
//! появляется под своим жёсткой ссылкой (`hard_link` не заменяет
//! существующий файл): сбой посреди создания не оставляет полуфайла под
//! именем хранилища, а два хоста, создающие его одновременно, получают
//! один и тот же файл.

use super::*;

/// Путь хранилища образца с sha256 `sha256` в каталоге `samples_dir`
/// (`vect_perf::locations::samples_dir` — один на все хосты):
/// `<samples_dir>/<sha256[0..2]>/<sha256>.vectre` (подкаталог по первому
/// байту — не тысячи файлов в одном каталоге).
#[must_use]
pub fn store_path(samples_dir: &Path, sha256: &[u8; 32]) -> PathBuf {
    let h = hex(sha256);
    samples_dir.join(&h[..2]).join(format!("{h}.vectre"))
}

/// Знания хранилища образца ([`Project::sample_knowledge`]): ключи — RVA
/// (ключ аннотации, [`annotation_key`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Knowledge {
    pub names: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
    pub seeds: Vec<u64>,
}

impl Knowledge {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.comments.is_empty() && self.seeds.is_empty()
    }
}

/// Открыть хранилище образца `image` по пути `path` на запись; нет файла —
/// создать (атомарно, см. модуль). Файл держит другой владелец —
/// [`Error::Locked`]; файл — хранилище другого образца или проект с
/// несколькими образами — [`Error::NotAVectre`].
///
/// # Errors
/// Ввод-вывод, замок, чужой файл.
pub fn ensure(path: &Path, image: &PreparedImage) -> Result<Project, Error> {
    create(path, image)?;
    let project = Project::open(path)?;
    project.check_sample(&image.sha256())?;
    Ok(project)
}

/// Создать хранилище образца `image` по пути `path`, если его нет
/// (атомарно, см. модуль); есть — ничего. Кто держит файл открытым с
/// терпением к чужому замку (писатель GUI), открывает его сам и сверяет
/// образец ([`Project::check_sample`]).
///
/// # Errors
/// Ввод-вывод, ошибка сборки файла.
pub fn create(path: &Path, image: &PreparedImage) -> Result<(), Error> {
    if path.is_file() {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(Error::Io)?;
    }
    // Имя временного файла — своё у каждого создателя: часы Windows грубые,
    // два потока одного процесса получали одно и то же время (найдено
    // `cargo xtask check`: «файл существует» / «не найден»).
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut name = path.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(format!(".{}-{n}-{nanos}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    let built = (|| {
        let project = Project::create(&tmp)?;
        project.add_prepared(image)?;
        project.mark_sample_store()
    })();
    let linked = built.and_then(|()| match std::fs::hard_link(&tmp, path) {
        Ok(()) => Ok(()),
        // Другой хост создал его раньше — берём его.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(Error::Io(e)),
    });
    let _ = std::fs::remove_file(&tmp);
    linked
}

impl Project {
    /// Пометить файл хранилищем образца (`meta.sample_store = 1`).
    fn mark_sample_store(&self) -> Result<(), Error> {
        let txn = self.write()?;
        {
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SAMPLE_STORE, 1).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)
    }

    /// Файл — хранилище образца, не проект.
    ///
    /// # Errors
    /// Ошибка чтения redb.
    pub fn is_sample_store(&self) -> Result<bool, Error> {
        let txn = self.read()?;
        let meta = match txn.open_table(META) {
            Ok(t) => t,
            Err(TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(e) => return Err(Error::from_redb(e)),
        };
        Ok(meta.get(KEY_SAMPLE_STORE).map_err(Error::from_redb)?.is_some_and(|v| v.value() == 1))
    }

    /// Id единственного образа хранилища образца. Образов не один —
    /// [`Error::NotAVectre`].
    ///
    /// # Errors
    /// Ошибка чтения или не одна запись `images`.
    pub fn sample_image_id(&self) -> Result<u64, Error> {
        match self.images()?.as_slice() {
            [one] => Ok(one.id),
            other => Err(Error::NotAVectre(format!(
                "a sample store holds exactly one sample, this file holds {}",
                other.len()
            ))),
        }
    }

    /// Хранилище — того образца, чей sha256 `sha256`; иначе
    /// [`Error::NotAVectre`].
    ///
    /// # Errors
    /// Ошибка чтения, не одна запись `images`, другой образец.
    pub fn check_sample(&self, sha256: &[u8; 32]) -> Result<(), Error> {
        let id = self.sample_image_id()?;
        match self.image(id)? {
            Some(rec) if rec.sha256 == *sha256 => Ok(()),
            _ => Err(Error::NotAVectre(format!(
                "the sample store holds another sample, not {}",
                hex(sha256)
            ))),
        }
    }

    /// Знания единственного образа хранилища: имена, комментарии, seed'ы.
    ///
    /// # Errors
    /// Ошибка чтения или не одна запись `images`.
    pub fn sample_knowledge(&self) -> Result<Knowledge, Error> {
        let id = self.sample_image_id()?;
        Ok(Knowledge {
            names: self.names_of_image(id)?,
            comments: self.comments_of_image(id)?,
            seeds: self.user_functions_of_image(id)?,
        })
    }
}

/// RGN-3: где лежит ответ «база и разрядность» для сырого региона без
/// имени `region_…` — по sha256 его байтов (ответ знают до базы, а ключ
/// хранилища образца без базы не посчитать):
/// `<samples_dir>/regions/<sha256>.txt`, текст — `RegionParams::to_text`.
/// Один на все хосты, как хранилища образцов.
#[must_use]
pub fn region_answer_path(samples_dir: &Path, file_sha256: &[u8; 32]) -> PathBuf {
    samples_dir.join("regions").join(format!("{}.txt", hex(file_sha256)))
}

/// Запомненный ответ для байтов `file_sha256`; нет файла или он не той
/// формы — `None` (спросить снова).
#[must_use]
pub fn load_region_answer(
    samples_dir: &Path,
    file_sha256: &[u8; 32],
) -> Option<vect_image::RegionParams> {
    let text = std::fs::read_to_string(region_answer_path(samples_dir, file_sha256)).ok()?;
    vect_image::RegionParams::parse_text(&text)
}

/// Записать ответ для байтов `file_sha256` (заменяет прежний): временный
/// файл рядом и переименование — читатель видит старый ответ или новый,
/// не половину.
///
/// # Errors
/// Ввод-вывод.
pub fn save_region_answer(
    samples_dir: &Path,
    file_sha256: &[u8; 32],
    params: vect_image::RegionParams,
) -> std::io::Result<()> {
    let path = region_answer_path(samples_dir, file_sha256);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&tmp, params.to_text())?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// sha256 байтов файла потоком (буфер 1 МиБ) — ключ запомненного ответа
/// сырого региона ([`load_region_answer`]), когда файл уже открыт с ответом
/// и спросить нужно снова.
///
/// # Errors
/// Ввод-вывод.
pub fn file_sha256(path: &Path) -> std::io::Result<[u8; 32]> {
    super::images::stream_hash(path).map(|(sha, _)| sha)
}
