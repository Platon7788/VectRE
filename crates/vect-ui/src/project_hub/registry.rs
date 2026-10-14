//! Реестр свободных семплов — файлов, которые не входят ни в один проект:
//! открытые без проекта, убранные из проекта, добавленные в хабе.
//!
//! Лежит рядом с `VectRE.app` (портативно, как настройки) в
//! `VectRE.samples.json`: `{"version":1,"samples":[{"path",…}]}`. Чтение
//! никогда не роняет UI: нет файла — пустой реестр. Битый файл (RV-D 25)
//! не стирается следующим сохранением: он переименовывается в
//! `…json.corrupt-<unix-время>` и об этом говорит хаб
//! ([`FreeRegistry::problem`]); не удалось отложить его или прочитать
//! файл вовсе (права, диск) — реестр в этой сессии на диск не пишется.
//! Запись атомарная (временный файл + rename).
//!
//! **Несколько экземпляров** (RV-H H3). Каждый экземпляр VectRE держит свой
//! реестр в памяти; прежде сохранение писало его целиком — и второй
//! экземпляр стирал то, что первый добавил или убрал после его запуска.
//! Теперь реестр копит свои изменения (добавить, убрать, дописать
//! вид/хэш) и сохраняет их как «прочитать — применить — записать» под
//! замком файла `VectRE.samples.json.lock` (`File::lock`, ждёт другого
//! писателя): чужие добавления и удаления сохраняются, свои ложатся
//! поверх. После сохранения в памяти — то, что записано (свои и чужие
//! изменения); [`FreeRegistry::refresh`] перечитывает файл тем же путём
//! (хаб зовёт его при показе). Файл замка остаётся рядом — удалять его
//! небезопасно, пока другой экземпляр может его ждать.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vect_project::ImageKind;

use super::model::{FreeEntry, SampleMeta, same_path};

pub const FILE_NAME: &str = "VectRE.samples.json";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct FileV1 {
    version: u32,
    #[serde(default)]
    samples: Vec<EntryV1>,
}

#[derive(Serialize, Deserialize)]
struct EntryV1 {
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(default)]
    added: u64,
}

/// Что случилось с файлом реестра при чтении (показывает хаб).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// Файл был битым и отложен под этим именем; реестр начат заново.
    Corrupt { kept_as: PathBuf },
    /// Файл не прочитан или битый файл не отложен: реестр на диск не
    /// пишется, чтобы не затереть его.
    Unreadable { error: String },
}

/// Реестр в памяти + куда он пишется (`None` — тесты, без диска).
#[derive(Debug, Default)]
pub struct FreeRegistry {
    path: Option<PathBuf>,
    entries: Vec<FreeEntry>,
    /// Изменения этого экземпляра, ещё не записанные в файл: при записи
    /// они применяются к тому, что в файле сейчас, а не заменяют его.
    pending: Vec<Op>,
    version: u64,
    problem: Option<Problem>,
}

/// Одно изменение реестра — то, что сохранение применяет к файлу.
#[derive(Debug, Clone)]
enum Op {
    Add(FreeEntry),
    Remove(PathBuf),
    Learn { path: PathBuf, kind: Option<ImageKind>, sha256: Option<[u8; 32]> },
}

impl Op {
    /// Применить к списку; `true` — список изменился.
    fn apply(&self, entries: &mut Vec<FreeEntry>) -> bool {
        match self {
            Self::Add(entry) => {
                match entries.iter_mut().find(|e| same_path(&e.meta.path, &entry.meta.path)) {
                    Some(e) => learn_into(e, entry.meta.kind, entry.meta.sha256),
                    None => {
                        entries.push(entry.clone());
                        true
                    }
                }
            }
            Self::Remove(path) => {
                let before = entries.len();
                entries.retain(|e| !same_path(&e.meta.path, path));
                entries.len() != before
            }
            Self::Learn { path, kind, sha256 } => entries
                .iter_mut()
                .find(|e| same_path(&e.meta.path, path))
                .is_some_and(|e| learn_into(e, *kind, *sha256)),
        }
    }
}

/// Дописать неизвестные вид/хэш; известные не перезаписываются.
fn learn_into(e: &mut FreeEntry, kind: Option<ImageKind>, sha256: Option<[u8; 32]>) -> bool {
    let mut changed = false;
    if e.meta.kind.is_none() && kind.is_some() {
        e.meta.kind = kind;
        changed = true;
    }
    if e.meta.sha256.is_none() && sha256.is_some() {
        e.meta.sha256 = sha256;
        changed = true;
    }
    changed
}

impl FreeRegistry {
    /// Путь по умолчанию: рядом с `VectRE.app` (каталог приложения).
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        crate::settings::store::path().map(|p| p.with_file_name(FILE_NAME))
    }

    /// Прочитать реестр `path` (ошибки — пустой реестр и [`Self::problem`]).
    #[must_use]
    pub fn load(path: Option<PathBuf>) -> Self {
        let (entries, problem) = match path.as_deref().map(read_entries) {
            None => (Vec::new(), None),
            Some(Ok(entries)) => (entries, None),
            Some(Err(problem)) => (Vec::new(), Some(problem)),
        };
        Self { path, entries, pending: Vec::new(), version: 0, problem }
    }

    /// Файл реестра при чтении оказался битым или нечитаемым.
    #[must_use]
    pub fn problem(&self) -> Option<&Problem> {
        self.problem.as_ref()
    }

    #[must_use]
    pub fn entries(&self) -> &[FreeEntry] {
        &self.entries
    }

    /// Растёт на каждое изменение.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Применить своё изменение к памяти и запомнить его для файла.
    fn change(&mut self, op: Op) -> bool {
        let changed = op.apply(&mut self.entries);
        if changed {
            self.pending.push(op);
            self.version += 1;
        }
        changed
    }

    /// Добавить; `false` — уже есть (метаданные дополняются).
    pub fn add(&mut self, entry: FreeEntry) -> bool {
        let known = self.entries.iter().any(|e| same_path(&e.meta.path, &entry.meta.path));
        self.change(Op::Add(entry));
        !known
    }

    pub fn remove(&mut self, path: &Path) -> bool {
        self.change(Op::Remove(path.to_path_buf()))
    }

    /// Дописать вычисленные вид/хэш. `true` — что-то изменилось.
    pub fn learn(
        &mut self,
        path: &Path,
        kind: Option<ImageKind>,
        sha256: Option<[u8; 32]>,
    ) -> bool {
        self.change(Op::Learn { path: path.to_path_buf(), kind, sha256 })
    }

    /// Записать свои изменения в файл (без пути — ничего): под замком
    /// прочитать файл, применить к нему изменения этого экземпляра,
    /// записать; в памяти — записанное (с изменениями других экземпляров).
    ///
    /// # Errors
    /// Файл не читается (изменения остаются несохранёнными — следующее
    /// сохранение повторит их), ошибка записи/переименования временного
    /// файла, замок не взят.
    pub fn save(&mut self) -> std::io::Result<()> {
        self.sync(true)
    }

    /// Перечитать файл (изменения других экземпляров) — свои несохранённые
    /// изменения остаются поверх. Без пути — ничего.
    ///
    /// # Errors
    /// Файл не читается или замок не взят; память не меняется.
    pub fn refresh(&mut self) -> std::io::Result<()> {
        self.sync(false)
    }

    fn sync(&mut self, write: bool) -> std::io::Result<()> {
        let Some(path) = self.path.clone() else {
            if write {
                self.pending.clear();
            }
            return Ok(());
        };
        if let Some(Problem::Unreadable { error }) = &self.problem {
            return Err(std::io::Error::other(format!(
                "{}: not read at startup ({error}) — not overwritten",
                path.display()
            )));
        }
        // SET-1: каталога приложения ещё нет (первый запуск, ничего не
        // сохранено): читать нечего, а замок рядом с файлом не создать —
        // «Обновить» хаба показывал «os error 3». Запись каталог создаёт.
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
        if write
            && !self.pending.is_empty()
            && let Some(dir) = dir
        {
            std::fs::create_dir_all(dir)?;
        }
        let _lock = if dir.is_none_or(Path::exists) { Some(lock_registry(&path)?) } else { None };
        let mut merged = match read_entries(&path) {
            Ok(entries) => entries,
            Err(Problem::Corrupt { kept_as }) => {
                // Испорчен после нашего запуска: отложен, как при чтении.
                self.problem = Some(Problem::Corrupt { kept_as });
                Vec::new()
            }
            Err(Problem::Unreadable { error }) => {
                return Err(std::io::Error::other(format!("{}: {error}", path.display())));
            }
        };
        for op in &self.pending {
            op.apply(&mut merged);
        }
        if write && !self.pending.is_empty() {
            write_entries(&path, &merged)?;
            self.pending.clear();
        }
        if merged != self.entries {
            self.entries = merged;
            self.version += 1;
        }
        Ok(())
    }
}

/// Замок реестра: `<файл>.lock`, исключительный на время чтения-записи.
/// Ждёт, пока другой экземпляр допишет свой (запись — миллисекунды).
fn lock_registry(path: &Path) -> std::io::Result<std::fs::File> {
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

fn read_entries(path: &Path) -> Result<Vec<FreeEntry>, Problem> {
    let text = match std::fs::read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            tracing::warn!(path = %path.display(), %e, "free-sample registry not read");
            return Err(Problem::Unreadable { error: e.to_string() });
        }
    };
    let file: FileV1 = match serde_json::from_slice(&text) {
        Ok(f) => f,
        Err(e) => {
            // Не стирать: отложить, чтобы следующее сохранение писало в
            // чистое место, а битое можно было разобрать руками.
            return match set_aside(path, unix_secs()) {
                Ok(kept_as) => {
                    tracing::warn!(
                        path = %path.display(),
                        kept_as = %kept_as.display(),
                        %e,
                        "free-sample registry is corrupt; set aside"
                    );
                    Err(Problem::Corrupt { kept_as })
                }
                Err(re) => {
                    tracing::warn!(path = %path.display(), %e, %re, "corrupt registry kept in place");
                    Err(Problem::Unreadable { error: format!("{e}; not set aside: {re}") })
                }
            };
        }
    };
    if file.version > VERSION {
        tracing::warn!(
            version = file.version,
            "free-sample registry is newer; reading known fields"
        );
    }
    let mut out: Vec<FreeEntry> = Vec::with_capacity(file.samples.len());
    for e in file.samples {
        if e.path.trim().is_empty() {
            continue;
        }
        let path = PathBuf::from(e.path);
        if out.iter().any(|x| same_path(&x.meta.path, &path)) {
            continue;
        }
        out.push(FreeEntry {
            meta: SampleMeta {
                path,
                kind: e.kind.as_deref().and_then(parse_kind),
                sha256: e.sha256.as_deref().and_then(parse_sha),
            },
            added: e.added,
        });
    }
    Ok(out)
}

/// Отложить битый файл как `<файл>.corrupt-<secs>` (занято — с суффиксом
/// `-N`). Имя занимается той же операцией ФС, что и переименование
/// ([`crate::project_writer::rename_no_clobber`], RV-H H5): «свободно?» и
/// `rename` порознь дали бы второму экземпляру VectRE (или чужому файлу с
/// тем же именем) быть молча заменённым.
fn set_aside(path: &Path, secs: u64) -> std::io::Result<PathBuf> {
    let base = format!("{}.corrupt-{secs}", path.display());
    for n in 0..1000u32 {
        let candidate =
            if n == 0 { PathBuf::from(&base) } else { PathBuf::from(format!("{base}-{n}")) };
        match crate::project_writer::rename_no_clobber(path, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{base}-*: all taken")))
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn write_entries(path: &Path, entries: &[FreeEntry]) -> std::io::Result<()> {
    let file = FileV1 {
        version: VERSION,
        samples: entries
            .iter()
            .map(|e| EntryV1 {
                path: e.meta.path.to_string_lossy().into_owned(),
                kind: e.meta.kind.map(|k| k.as_str().to_owned()),
                sha256: e.meta.sha256.map(|s| hex(&s)),
                added: e.added,
            })
            .collect(),
    };
    let text = serde_json::to_string_pretty(&file).map_err(std::io::Error::other)?;
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

fn parse_kind(s: &str) -> Option<ImageKind> {
    match s {
        "pe" => Some(ImageKind::Pe),
        "minidump" => Some(ImageKind::Minidump),
        "snapshot" => Some(ImageKind::Snapshot),
        "region" => Some(ImageKind::Region),
        _ => None,
    }
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_sha(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("vectre-free-{tag}-{nanos}.json"))
    }

    fn entry(path: &str, sha: Option<[u8; 32]>) -> FreeEntry {
        FreeEntry {
            meta: SampleMeta { path: path.into(), kind: Some(ImageKind::Minidump), sha256: sha },
            added: 42,
        }
    }

    /// SET-1: каталога приложения ещё нет — «Обновить» не ошибка, первая
    /// запись создаёт каталог.
    #[test]
    fn a_missing_app_dir_refreshes_clean_and_the_first_save_creates_it() {
        let dir = temp("no-app-dir").with_extension("");
        let path = dir.join("free_samples.json");
        let mut r = FreeRegistry::load(Some(path.clone()));
        r.refresh().expect("nothing to read is not an error");
        assert!(!dir.exists(), "a refresh creates nothing");
        assert!(r.add(entry("C:/bin/a.dmp", None)));
        r.save().expect("the save makes the directory");
        assert_eq!(FreeRegistry::load(Some(path)).entries().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_file_is_an_empty_registry() {
        let r = FreeRegistry::load(Some(temp("missing")));
        assert!(r.entries().is_empty());
        assert!(FreeRegistry::load(None).entries().is_empty());
    }

    #[test]
    fn save_and_load_round_trip() {
        let path = temp("roundtrip");
        let mut r = FreeRegistry::load(Some(path.clone()));
        assert!(r.add(entry("C:/bin/a.dmp", Some([0xab; 32]))));
        assert!(r.add(entry("C:/bin/b.exe", None)));
        assert!(!r.add(entry("C:/bin/b.exe", None)), "no duplicates");
        r.save().expect("save");
        let back = FreeRegistry::load(Some(path.clone()));
        assert_eq!(back.entries(), r.entries());
        cleanup(&path);
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    fn paths(r: &FreeRegistry) -> Vec<String> {
        let mut out: Vec<String> =
            r.entries().iter().map(|e| e.meta.path.to_string_lossy().into_owned()).collect();
        out.sort();
        out
    }

    /// RV-H H3: two instances each saved their whole registry — the second
    /// save erased what the first had added or removed since the second
    /// started. Now each save applies its own changes to the file as it is.
    #[test]
    fn two_instances_keep_each_others_additions_and_removals() {
        let path = temp("two");
        let mut seed = FreeRegistry::load(Some(path.clone()));
        seed.add(entry("C:/bin/old.exe", None));
        seed.add(entry("C:/bin/gone.exe", None));
        seed.save().expect("seed");

        let mut a = FreeRegistry::load(Some(path.clone()));
        let mut b = FreeRegistry::load(Some(path.clone()));
        assert!(a.add(entry("C:/bin/a.exe", None)));
        assert!(a.remove(Path::new("C:/bin/gone.exe")));
        a.save().expect("a");
        assert!(b.add(entry("C:/bin/b.exe", None)));
        assert!(b.learn(Path::new("C:/bin/old.exe"), None, Some([9; 32])));
        b.save().expect("b");

        let want = ["C:/bin/a.exe", "C:/bin/b.exe", "C:/bin/old.exe"];
        assert_eq!(paths(&FreeRegistry::load(Some(path.clone()))), want);
        assert_eq!(paths(&b), want, "b sees a's changes after its save");
        let back = FreeRegistry::load(Some(path.clone()));
        let old = back.entries().iter().find(|e| e.meta.path == Path::new("C:/bin/old.exe"));
        assert_eq!(old.and_then(|e| e.meta.sha256), Some([9; 32]));

        // a learns of b's addition by refreshing, without writing.
        let v = a.version();
        a.refresh().expect("refresh");
        assert_eq!(paths(&a), want);
        assert!(a.version() > v, "the hub rebuilds on the change");
        cleanup(&path);
    }

    /// Many writers at once (threads standing in for instances): no update
    /// is lost.
    #[test]
    fn concurrent_saves_lose_nothing() {
        let path = temp("concurrent");
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let mut r = FreeRegistry::load(Some(path));
                    for i in 0..10 {
                        r.add(entry(&format!("C:/bin/t{t}-{i}.exe"), None));
                        r.save().expect("save");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("writer");
        }
        assert_eq!(FreeRegistry::load(Some(path.clone())).entries().len(), 80);
        cleanup(&path);
    }

    #[test]
    fn a_corrupt_file_reads_as_empty_and_bad_fields_are_dropped() {
        let path = temp("corrupt");
        std::fs::write(&path, "{ not json").expect("write");
        let r = FreeRegistry::load(Some(path.clone()));
        assert!(r.entries().is_empty());
        if let Some(Problem::Corrupt { kept_as }) = r.problem() {
            let _ = std::fs::remove_file(kept_as);
        }
        std::fs::write(
            &path,
            r#"{"version":1,"samples":[{"path":"a.exe","kind":"elf","sha256":"zz"},{"path":""}]}"#,
        )
        .expect("write");
        let r = FreeRegistry::load(Some(path.clone()));
        assert_eq!(r.entries().len(), 1);
        assert_eq!(r.entries()[0].meta.kind, None);
        assert_eq!(r.entries()[0].meta.sha256, None);
        let _ = std::fs::remove_file(path);
    }

    /// RV-D 25: битый реестр не стирается следующим сохранением — он
    /// отложен байт в байт, хаб знает об этом, новый реестр пишется рядом.
    #[test]
    fn a_corrupt_registry_is_set_aside_not_overwritten() {
        let path = temp("set-aside");
        std::fs::write(&path, "{ half a registry").expect("write");
        let mut r = FreeRegistry::load(Some(path.clone()));
        let Some(Problem::Corrupt { kept_as }) = r.problem().cloned() else {
            panic!("the corruption is reported: {:?}", r.problem());
        };
        assert_eq!(std::fs::read_to_string(&kept_as).expect("kept"), "{ half a registry");
        assert!(r.add(entry("C:/bin/new.exe", None)));
        r.save().expect("a fresh registry is written next to the kept one");
        assert_eq!(FreeRegistry::load(Some(path.clone())).entries().len(), 1);
        assert_eq!(std::fs::read_to_string(&kept_as).expect("kept"), "{ half a registry");
        cleanup(&path);
        let _ = std::fs::remove_file(&kept_as);
    }

    /// Имя для битого файла уже занято (прошлый сбой в ту же секунду) —
    /// занятое не заменяется, берётся следующее.
    #[test]
    fn setting_aside_never_replaces_an_earlier_kept_file() {
        let path = temp("aside-taken");
        std::fs::write(&path, "new corrupt").expect("write");
        let taken = PathBuf::from(format!("{}.corrupt-7", path.display()));
        std::fs::write(&taken, "old corrupt").expect("write");
        let kept = set_aside(&path, 7).expect("set aside");
        assert_eq!(kept, PathBuf::from(format!("{}.corrupt-7-1", path.display())));
        assert_eq!(std::fs::read_to_string(&taken).expect("old"), "old corrupt");
        assert_eq!(std::fs::read_to_string(&kept).expect("new"), "new corrupt");
        assert!(!path.exists());
        let _ = std::fs::remove_file(&taken);
        let _ = std::fs::remove_file(&kept);
    }

    /// Нечитаемый (не битый) файл не перезаписывается вовсе.
    #[test]
    fn an_unreadable_registry_is_never_saved_over() {
        let path = temp("unreadable");
        // Каталог на месте файла: чтение падает не с NotFound.
        std::fs::create_dir_all(&path).expect("dir");
        let mut r = FreeRegistry::load(Some(path.clone()));
        assert!(matches!(r.problem(), Some(Problem::Unreadable { .. })), "{:?}", r.problem());
        r.add(entry("C:/bin/x.exe", None));
        assert!(r.save().is_err(), "the unread file is not overwritten");
        let _ = std::fs::remove_dir(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn remove_and_learn_bump_the_version() {
        let mut r = FreeRegistry::load(None);
        r.add(entry("/x", None));
        let v = r.version();
        assert!(r.learn(Path::new("/x"), None, Some([1; 32])));
        assert!(!r.learn(Path::new("/x"), None, Some([2; 32])), "known hash is kept");
        assert!(r.remove(Path::new("/x")));
        assert!(!r.remove(Path::new("/x")));
        assert_eq!(r.version(), v + 2);
        assert_eq!(parse_sha(&hex(&[7; 32])), Some([7; 32]));
    }
}
