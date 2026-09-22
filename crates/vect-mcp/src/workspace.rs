//! Открытые образы сервера: по одной базе на образ, снимки для чтения,
//! мьютекс для патча.
//!
//! Правило, на котором держится конкурентность (спек F §5, §9): **снимок
//! живёт только внутри одного `spawn_blocking` и никогда не ждёт мьютекса
//! `db`**. `patch` берёт `&mut Database`, а под ним — `zalsa_mut` salsa,
//! который блокируется, пока жив хоть один другой клон базы, отменяя его
//! запросы. Читатель ловит отмену ([`vect_db::catch_cancelled`]), отпускает
//! снимок и повторяет чтение на новой ревизии — клиент видит только ответ.
//! Снимок берётся *в блокирующем потоке*: если в этот момент идёт патч,
//! ждёт мьютекса блокирующий поток, а не исполнитель tokio.
//!
//! Протокол 2026-07-28 сессий не имеет, и SDK обслуживает его без
//! состояния, — поэтому открытые образы живут в сервере ([`Workspace`]) и
//! общие для всех клиентов.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, OpenError, PatchError};
use vect_image::Image;
use vect_project::{Project, overlay_rva};

/// Идентификатор открытого образа — `img1`, `img2`, … на время жизни
/// сервера. Повторный `open` того же файла возвращает тот же идентификатор.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageId(pub String);

impl ImageId {
    fn from_number(n: u32) -> Self {
        ImageId(format!("img{n}"))
    }

    fn number(&self) -> Option<u32> {
        self.0.strip_prefix("img")?.parse().ok()
    }
}

impl fmt::Display for ImageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Ошибка `open`. Тексты — те же, что печатает `vectre` через `anyhow`
/// (`reading {path}: …` / `parsing {path}: …`): у сервера и командной строки
/// один голос.
#[derive(Debug, thiserror::Error)]
pub enum OpenFailure {
    #[error("reading {path}: {source}")]
    Read { path: String, source: std::io::Error },
    #[error("parsing {path}: {source}")]
    Parse { path: String, source: OpenError },
    /// Сетевой путь (`\\host\share\…`), устройство (`CON`, `\\.\pipe\…`)
    /// или каталог: см. [`Workspace::open`].
    #[error(
        "{path}: сетевые пути и устройства не открываются, каталоги тоже — только обычный файл"
    )]
    NotAFile { path: String },
}

/// Ошибка чтения на снимке — то, что не ошибка ядра.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    /// Клиент отменил запрос (`notifications/cancelled`) до того, как снимок
    /// ответил; ответа по спеку MCP не будет.
    #[error("request cancelled")]
    Cancelled,
    /// Замыкание запаниковало в блокирующем потоке. Сервер продолжает жить;
    /// текст паники — для диагностики.
    #[error("the query panicked: {0}")]
    Panicked(String),
    /// Патчи отменяли снимок `N` попыток подряд. Предел нужен, потому что
    /// `rmcp` не роняет будущее обработчика при отмене, а рабочее
    /// пространство общее для всех клиентов: без предела один читатель
    /// под непрерывным потоком чужих патчей крутился бы вечно.
    #[error("запрос отменялся патчами {0} раз подряд")]
    Starved(usize),
}

/// Сколько раз [`ImageSlot::with_db`] повторяет `f` после отмены патчем,
/// прежде чем сдаться с [`ReadError::Starved`].
pub const MAX_ATTEMPTS: usize = 8;

/// Что сделал `patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchOutcome {
    /// Сколько байт записано (длина патча; патч без изменений тоже считается
    /// применённым — адрес проверен, байты те же).
    pub applied: usize,
}

/// Сколько запросов исполнилось заново — по именам `cfg` и `vir_ssa`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reexecuted {
    pub cfg: usize,
    pub vir_ssa: usize,
}

/// Запись журнала патчей образа.
///
/// `reexecuted_since` — **с момента патча до момента вопроса**, а не в момент
/// патча: сразу после `patch` ни один запрос не исполняется (salsa ленива),
/// и число растёт по мере того, как читатели спрашивают базу снова. Это то,
/// что исполнил *любой* читатель после патча, включая первые счёты никогда
/// не считавшихся запросов, — «пересчётом» оно становится только после
/// прогрева. Ворота 3 читают его после `ssa` всех функций.
///
/// Счёт приблизительный с двух сторон, и обе — в большую сторону. Читатель,
/// чей запрос закончился *до* патча, отдаёт имена в журнал уже после того,
/// как патч, отпустив базу, записал себя: `take_executed` под замком `db`
/// сужает это окно (всё, что было в буфере на момент патча, патчу не
/// принадлежит), но не закрывает — имена, снятые читателем с буфера до
/// патча и донесённые до журнала после, ложатся на счёт патча. И снимок,
/// который патч отменил посреди запроса, уже сообщил `WillExecute` того
/// запроса, в котором его застали: повтор на новой ревизии исполняет его
/// снова, и журнал считает его дважды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPatch {
    pub addr: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    pub reexecuted_since: Reexecuted,
}

/// Патч в журнале: байты и позиция в `Ledger::executed`, с которой считать
/// пересчёты.
struct PatchRecord {
    addr: u64,
    old: Vec<u8>,
    new: Vec<u8>,
    executed_at: usize,
}

/// Журнал слота — под **одним** мьютексом. Патчи и исполнившиеся запросы
/// читаются и пишутся всегда вместе; два замка дали бы порядок захвата,
/// который надо помнить, а перепутанный порядок — взаимную блокировку между
/// читателем, заканчивающим `with_db`, и патчем, держащим `db`.
#[derive(Default)]
struct Ledger {
    patches: Vec<PatchRecord>,
    /// Имена исполнившихся запросов (`Database::take_executed`) после
    /// каждого `with_db` — пока есть хоть один патч, которому это считать.
    executed: Vec<String>,
}

impl Ledger {
    fn record(&mut self, names: Vec<String>) {
        // Считать не от чего: без патчей журнал не рос бы никому на пользу.
        if !self.patches.is_empty() {
            self.executed.extend(names);
        }
    }
}

/// Открытый образ: база, разобранный образ, журнал патчей.
pub struct ImageSlot {
    /// Путь, как его дал клиент, — ровно то, что `vectre` печатает в
    /// заголовках. Идентичность файла — по [`Self::key`].
    pub path: String,
    key: PathBuf,
    /// Разобранный образ — тот же `Arc`, что в `ImageInput.parsed`; читается
    /// без базы и без замка.
    image: Arc<Image>,
    /// `Arc` — чтобы блокирующее замыкание [`Self::with_db`] взяло снимок
    /// само, не заставляя исполнитель tokio ждать мьютекса во время патча.
    db: Arc<Mutex<(Database, ImageInput)>>,
    /// `Arc` — чтобы блокирующее замыкание [`Self::with_db`] записало
    /// исполнившиеся запросы само, до возврата: будущее, уроненное отменой,
    /// уже не вернётся, а имена, снятые `take_executed` с общего буфера,
    /// иначе пропали бы вместе с ним — и `reexecuted_since` недосчитал бы.
    ledger: Arc<Mutex<Ledger>>,
}

impl fmt::Debug for ImageSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageSlot")
            .field("path", &self.path)
            .field("bits", &self.bits())
            .field("patches", &self.patch_count())
            .finish_non_exhaustive()
    }
}

impl ImageSlot {
    fn open(path: &Path, key: PathBuf) -> Result<Self, OpenFailure> {
        let shown = path.to_string_lossy().into_owned();
        let pdb = vect_db::sidecar_pdb(path);
        let (db, img) = vect_db::open_path_with_pdb(path, pdb.as_deref())
            .map_err(|source| OpenFailure::Parse { path: shown.clone(), source })?;
        let image = img.parsed(&db).clone();
        Ok(ImageSlot {
            path: shown,
            key,
            image,
            db: Arc::new(Mutex::new((db, img))),
            ledger: Arc::new(Mutex::new(Ledger::default())),
        })
    }

    /// Разобранный образ: разрядность, база, точка входа, секции — без
    /// базы и без замка.
    pub fn image(&self) -> &Image {
        &self.image
    }

    pub fn bits(&self) -> u32 {
        self.image.bits()
    }

    /// Выполнить `f` на снимке в `spawn_blocking`. Если патч отменил снимок
    /// посреди запроса, `f` повторяется на новом снимке — не больше
    /// [`MAX_ATTEMPTS`] раз, дальше [`ReadError::Starved`]; `ct` — токен
    /// запроса MCP: проверяется перед каждой попыткой (замыкание, которому
    /// нужны проверки *внутри* долгого цикла, клонирует `ct` себе само).
    ///
    /// После `f` снимок отдаёт `take_executed()` в журнал слота — в том же
    /// блокирующем потоке, уже отпустив снимок, — так [`Self::patches`]
    /// знает, что пересчиталось после каждого патча, даже если будущее
    /// `with_db` уронено, не дождавшись ответа.
    pub async fn with_db<T>(
        &self,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
    {
        let f = Arc::new(f);
        for _ in 0..MAX_ATTEMPTS {
            if ct.is_cancelled() {
                return Err(ReadError::Cancelled);
            }
            let f = f.clone();
            let db = self.db.clone();
            let ledger = self.ledger.clone();
            let out = tokio::task::spawn_blocking(move || {
                let (db, img) = {
                    let g = db.lock().unwrap_or_else(|e| e.into_inner());
                    (g.0.clone(), g.1)
                };
                let out = vect_db::catch_cancelled(|| f(&db, img));
                // Буфер общий для всех клонов: сюда попадает и то, что
                // исполнили соседние снимки, — счётчик пересчётов от этого
                // только честнее.
                let executed = db.take_executed();
                // Снимок — прочь до замка журнала: патч, держащий `db` и
                // ждущий снимки, не должен видеть нас с журналом в руках.
                drop(db);
                if !executed.is_empty() {
                    ledger.lock().unwrap_or_else(|e| e.into_inner()).record(executed);
                }
                out
            })
            .await
            .map_err(|e| ReadError::Panicked(panic_text(e)))?;
            if let Some(v) = out {
                return Ok(v);
            }
            // Патч отменил снимок — повторяем на новой ревизии.
        }
        Err(ReadError::Starved(MAX_ATTEMPTS))
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Записать `bytes` по адресу `addr` под мьютексом базы. Блокируется,
    /// пока живые снимки не отпустят базу (salsa отменяет их запросы), —
    /// звать из `spawn_blocking`, не с исполнителя tokio.
    pub fn patch(&self, addr: u64, bytes: &[u8]) -> Result<PatchOutcome, PatchError> {
        let mut g = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let old = old_bytes(&g.0, addr, bytes.len());
        vect_db::patch(&mut g.0, addr, bytes)?;
        // `take_executed` под тем же замком: всё, что исполнилось до патча,
        // патчу не принадлежит.
        let before = g.0.take_executed();
        let mut ledger = self.ledger();
        ledger.record(before);
        let executed_at = ledger.executed.len();
        ledger.patches.push(PatchRecord {
            addr,
            old: old.unwrap_or_default(),
            new: bytes.to_vec(),
            executed_at,
        });
        Ok(PatchOutcome { applied: bytes.len() })
    }

    /// Журнал патчей в порядке применения, с числом пересчётов после каждого
    /// (см. [`AppliedPatch`]).
    pub fn patches(&self) -> Vec<AppliedPatch> {
        let ledger = self.ledger();
        ledger
            .patches
            .iter()
            .map(|p| {
                let mut since = Reexecuted::default();
                for name in ledger.executed.get(p.executed_at..).unwrap_or_default() {
                    match name.split('(').next().unwrap_or("") {
                        "cfg" => since.cfg += 1,
                        "vir_ssa" => since.vir_ssa += 1,
                        _ => {}
                    }
                }
                AppliedPatch {
                    addr: p.addr,
                    old: p.old.clone(),
                    new: p.new.clone(),
                    reexecuted_since: since,
                }
            })
            .collect()
    }

    pub fn patch_count(&self) -> usize {
        self.ledger().patches.len()
    }

    /// Версия списка для курсора страницы — число патчей, **звать из
    /// замыкания [`Self::with_db`]**, пока снимок жив. Там она точна:
    /// [`Self::patch`] пишет запись в журнал под замком `db`, поэтому всё,
    /// что легло до клона снимка, уже в журнале; а новый патч, пока снимок
    /// жив, не ложится — `zalsa_mut` ждёт, когда отпустят все клоны, и
    /// запись появится только после конца замыкания. Прочитанная до снимка
    /// (на исполнителе) версия могла отстать от данных на патч, легший в
    /// промежутке, — страница новых данных со старым штампом, который
    /// следующий запрос отверг бы как `stale`. Ждёт только замок журнала,
    /// короткий; замка `db` здесь нет — порядок `db` → `ledger` не нарушен.
    pub fn version(&self) -> u64 {
        self.patch_count() as u64
    }
}

/// Байты, которые сейчас лежат по `addr` (со страницы-владельца; `None`,
/// если адрес не в коде или патч не помещается в страницу — тогда и сам
/// `patch` откажет).
fn old_bytes(db: &Database, addr: u64, len: usize) -> Option<Vec<u8>> {
    use vect_db::Db as _;
    let page = db.pages().page_at(addr)?;
    let off = usize::try_from(addr - page.start(db)).ok()?;
    page.bytes(db).get(off..off.checked_add(len)?).map(<[u8]>::to_vec)
}

fn panic_text(e: tokio::task::JoinError) -> String {
    if !e.is_panic() {
        return e.to_string();
    }
    let payload = e.into_panic();
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Сетевой путь или устройство — по одному только тексту пути, без
/// ввода-вывода: префикс не диск (`\\host\share`, `//host/share`,
/// `\\?\UNC\…`, `\\.\pipe\…`, `\\?\GLOBALROOT\…`) или имя DOS-устройства
/// (`CON`, `NUL`, `COM1`…`COM9`, `LPT1`…`LPT9`, с расширением или без —
/// `con.txt` тоже консоль).
fn paths_eq(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

fn is_share_or_device(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    if let Some(Component::Prefix(p)) = path.components().next()
        && !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        s => {
            s.len() == 4
                && (s.starts_with("COM") || s.starts_with("LPT"))
                && s.as_bytes()[3].is_ascii_digit()
                && s.as_bytes()[3] != b'0'
        }
    }
}

/// Открытый `.vectre` рабочего пространства: overlay имён и список образов.
struct OpenProject {
    path: PathBuf,
    inner: Project,
}

/// Сводка открытого или сохранённого проекта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectInfo {
    pub path: String,
    pub images: usize,
}

/// Ошибка `project_open` / `project_save`.
#[derive(Debug, thiserror::Error)]
pub enum ProjectFailure {
    #[error(
        "{path}: сетевые пути и устройства не открываются, каталоги тоже — только обычный файл"
    )]
    NotAFile { path: String },
    #[error("{0}")]
    Vectre(#[from] vect_project::Error),
}

/// Открытые образы сервера.
#[derive(Default)]
pub struct Workspace {
    images: RwLock<BTreeMap<u32, Arc<ImageSlot>>>,
    next_id: AtomicU32,
    project: Mutex<Option<OpenProject>>,
}

impl Workspace {
    pub fn new() -> Self {
        Self::default()
    }

    /// Открыть образ: прочитать файл, разобрать, завести базу. Тот же файл
    /// (по каноническому пути) — тот же идентификатор и та же база, с её
    /// патчами; `path` слота остаётся тем, каким его дали в первый раз.
    ///
    /// Открывается только обычный файл на локальном диске. Сетевой путь
    /// (`\\host\share\…`) отвергается **до** `canonicalize`: тот сам
    /// открывает файл, и для чужого хоста это SMB-сессия с NTLM-ответом
    /// пользователя сервера — утечка хеша по одному аргументу `open`.
    /// Устройство (`CON`, `\\.\pipe\…`) отвергается до `read`: чтение
    /// с него держало бы блокирующий поток вечно. Каталог — просто не файл.
    pub fn open(&self, path: &Path) -> Result<(ImageId, Arc<ImageSlot>), OpenFailure> {
        let shown = path.to_string_lossy().into_owned();
        let not_a_file = || OpenFailure::NotAFile { path: shown.clone() };
        if is_share_or_device(path) {
            return Err(not_a_file());
        }
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        // Сетевой диск (`Z:` → `\\?\UNC\…`) и ссылка на устройство видны
        // только в канонической форме.
        if is_share_or_device(&key) {
            return Err(not_a_file());
        }
        let meta = std::fs::metadata(&key)
            .map_err(|source| OpenFailure::Read { path: shown.clone(), source })?;
        if !meta.is_file() {
            return Err(not_a_file());
        }
        if let Some(found) = self.find(&key) {
            return Ok(found);
        }
        // Чтение и разбор — вне замка: kernel32 разбирается не мгновенно.
        let slot = Arc::new(ImageSlot::open(path, key.clone())?);
        let mut images = self.images.write().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = images
            .iter()
            .find(|(_, s)| s.key == key)
            .map(|(n, s)| (ImageId::from_number(*n), s.clone()))
        {
            // Кто-то открыл тот же файл, пока мы читали: его база старше,
            // наша — лишняя.
            return Ok(found);
        }
        let n = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        images.insert(n, slot.clone());
        drop(images);
        self.register_image(path);
        Ok((ImageId::from_number(n), slot))
    }

    /// Overlay-имя: `addr` как у CLI (часто PDB VA). Ключ в redb — RVA.
    pub fn rename_overlay(
        &self,
        image_id: u64,
        addr: u64,
        name: &str,
    ) -> Result<(), ProjectFailure> {
        let g = self.project.lock().unwrap_or_else(|e| e.into_inner());
        let p = g.as_ref().ok_or_else(|| {
            ProjectFailure::Vectre(vect_project::Error::NotAVectre("no project open".into()))
        })?;
        let rec =
            p.inner.images()?.into_iter().find(|img| img.id == image_id).ok_or_else(|| {
                ProjectFailure::Vectre(vect_project::Error::NotAVectre(format!(
                    "no image {image_id}"
                )))
            })?;
        let image = Image::open_path(&rec.path)
            .map_err(|e| vect_project::Error::NotAnImage(format!("{}: {e}", rec.path.display())))?;
        let rva = overlay_rva(addr, image.base());
        p.inner.rename_function(image_id, rva, name)?;
        Ok(())
    }

    /// Overlay-комментарий: тот же контракт, что у [`Self::rename_overlay`].
    /// Пустой `text` — удалить (`Project::set_comment` пишет маркер удаления
    /// в журнал OPS, `undo` вернёт).
    pub fn set_comment_overlay(
        &self,
        image_id: u64,
        addr: u64,
        text: &str,
    ) -> Result<(), ProjectFailure> {
        let g = self.project.lock().unwrap_or_else(|e| e.into_inner());
        let p = g.as_ref().ok_or_else(|| {
            ProjectFailure::Vectre(vect_project::Error::NotAVectre("no project open".into()))
        })?;
        let rec =
            p.inner.images()?.into_iter().find(|img| img.id == image_id).ok_or_else(|| {
                ProjectFailure::Vectre(vect_project::Error::NotAVectre(format!(
                    "no image {image_id}"
                )))
            })?;
        let image = Image::open_path(&rec.path)
            .map_err(|e| vect_project::Error::NotAnImage(format!("{}: {e}", rec.path.display())))?;
        let rva = overlay_rva(addr, image.base());
        p.inner.set_comment(image_id, rva, text)?;
        Ok(())
    }

    /// `image_id` открытого `.vectre` для файла по пути, если есть. Нет
    /// проекта или файла в нём — `None`. Инструменты `rename` / `set_comment`
    /// зовут это, чтобы связать MCP-id (`img1`) с id проекта (SHA-256 hash).
    pub fn project_image_id_of_path(&self, image_path: &Path) -> Option<u64> {
        let g = self.project.lock().unwrap_or_else(|e| e.into_inner());
        let p = g.as_ref()?;
        p.inner.images().ok()?.into_iter().find(|i| paths_eq(&i.path, image_path)).map(|i| i.id)
    }

    /// Overlay одного образа, если проект открыт. Нет совпадения пути — пустая карта.
    pub fn overlay_table(&self, image_path: &Path) -> Option<BTreeMap<u64, String>> {
        let g = self.project.lock().unwrap_or_else(|e| e.into_inner());
        let p = g.as_ref()?;
        let id = p.inner.images().ok().and_then(|imgs| {
            imgs.into_iter().find(|i| paths_eq(&i.path, image_path)).map(|i| i.id)
        });
        match id {
            Some(id) => Some(p.inner.names_of_image(id).unwrap_or_default()),
            None => Some(BTreeMap::new()),
        }
    }

    /// Закрыть открытый `.vectre` (redb single-writer lock отпускается).
    /// Идёт без параметров: рабочее пространство держит только один
    /// проект за раз. `false` — проект и так не был открыт.
    pub fn project_close(&self) -> bool {
        let mut g = self.project.lock().unwrap_or_else(|e| e.into_inner());
        g.take().is_some()
    }

    /// Открыть существующий `.vectre`. Потерянный path образа — диагностика, не wipe.
    pub fn project_open(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        self.guard_project_path(path)?;
        let shown = path.to_string_lossy().into_owned();
        let mut g = self.project.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_ref().is_some_and(|p| paths_eq(&p.path, path)) {
            let images =
                g.as_ref().map(|p| p.inner.images().map(|i| i.len()).unwrap_or(0)).unwrap_or(0);
            return Ok(ProjectInfo { path: shown, images });
        }
        let inner = Project::open(path)?;
        let images = inner.images()?.len();
        *g = Some(OpenProject { path: path.to_path_buf(), inner });
        Ok(ProjectInfo { path: shown, images })
    }

    /// Создать или открыть `.vectre` и дописать открытые образы рабочего пространства.
    pub fn project_save(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        self.guard_project_path(path)?;
        let shown = path.to_string_lossy().into_owned();
        {
            let mut g = self.project.lock().unwrap_or_else(|e| e.into_inner());
            if !g.as_ref().is_some_and(|p| paths_eq(&p.path, path)) {
                let inner =
                    if path.exists() { Project::open(path)? } else { Project::create(path)? };
                *g = Some(OpenProject { path: path.to_path_buf(), inner });
            }
        }
        for (_, slot) in self.list() {
            self.register_image(Path::new(&slot.path));
        }
        let images = self
            .project
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|p| p.inner.images().ok())
            .map(|i| i.len())
            .unwrap_or(0);
        Ok(ProjectInfo { path: shown, images })
    }

    fn guard_project_path(&self, path: &Path) -> Result<(), ProjectFailure> {
        let shown = path.to_string_lossy().into_owned();
        if is_share_or_device(path) {
            return Err(ProjectFailure::NotAFile { path: shown });
        }
        Ok(())
    }

    fn register_image(&self, path: &Path) {
        let mut g = self.project.lock().unwrap_or_else(|e| e.into_inner());
        let Some(project) = g.as_mut() else {
            return;
        };
        let already = project
            .inner
            .images()
            .ok()
            .is_some_and(|imgs| imgs.iter().any(|i| paths_eq(&i.path, path)));
        if already {
            return;
        }
        let sidecar = path.with_extension("pdb");
        let pdb = sidecar.is_file().then_some(sidecar.as_path());
        let _ = project.inner.add_image(path, pdb);
    }

    fn find(&self, key: &Path) -> Option<(ImageId, Arc<ImageSlot>)> {
        self.images
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, s)| s.key == key)
            .map(|(n, s)| (ImageId::from_number(*n), s.clone()))
    }

    /// Закрыть образ; `false`, если такого нет. Идущие на нём чтения
    /// доживают на своих снимках — база освобождается с последним из них.
    pub fn close(&self, id: &ImageId) -> bool {
        let Some(n) = id.number() else { return false };
        self.images.write().unwrap_or_else(|e| e.into_inner()).remove(&n).is_some()
    }

    pub fn get(&self, id: &ImageId) -> Option<Arc<ImageSlot>> {
        let n = id.number()?;
        self.images.read().unwrap_or_else(|e| e.into_inner()).get(&n).cloned()
    }

    /// Открытые образы по возрастанию идентификатора.
    pub fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        self.images
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(n, s)| (ImageId::from_number(*n), s.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::is_share_or_device;

    #[test]
    fn shares_and_devices_are_told_apart_from_files_by_the_path_alone() {
        for bad in [
            r"\\attacker\share\x.exe",
            r"//attacker/share/x.exe",
            r"\\?\UNC\attacker\share\x.exe",
            r"\\.\pipe\x",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\x.exe",
            "CON",
            "con.txt",
            r"C:\x\NUL",
            "COM1",
            "lpt9.exe",
        ] {
            assert!(is_share_or_device(Path::new(bad)), "{bad}");
        }
        for ok in [
            r"C:\Windows\System32\notepad.exe",
            r"\\?\C:\Windows\System32\notepad.exe",
            "notepad.exe",
            "console.exe",
            "COM10",
            "COM0",
            "lpt",
        ] {
            assert!(!is_share_or_device(Path::new(ok)), "{ok}");
        }
    }
}
