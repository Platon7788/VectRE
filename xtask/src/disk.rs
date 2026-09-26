//! Страж диска для `cargo xtask check|gates|measure` (RV-F1).
//!
//! `target/debug` дорастал до 50–70 ГБ за полдня, и D: трижды за 26.09
//! упирался в ноль посреди сборки (LNK1201/1318/1140) — упавший линковщик
//! выглядит как поломка кода. Перед каждым шагом xtask смотрит свободное
//! место на томе каталога `target`:
//!
//! - не ниже мягкого порога ([`SOFT_ENV`], 25 ГБ) — ничего не делает;
//! - ниже — чистит кэши **только своего** `<repo>/target`: сначала
//!   `*/incremental` целиком, потом вытесненные артефакты `*/deps` (см.
//!   [`superseded`]), самые старые первыми, пока место не вернётся выше
//!   мягкого порога;
//! - если и после чистки ниже жёсткого минимума ([`HARD_ENV`], 8 ГБ) —
//!   отказ с томом, свободным местом и тем, что занимает `target`.
//!
//! Чего страж не трогает никогда: ничего вне `<repo>/target` (другой
//! `CARGO_TARGET_DIR` — только проверка порогов, без чистки), каталоги
//! `build/`, `.fingerprint/`, поднятые в корень профиля бинарники и
//! профиль, чью блокировку сборки держит другой `cargo` (см. [`sweep`]).
//!
//! Почему «вытесненный» — по времени, а не по точному графу: имя артефакта
//! `<крейт>-<хэш>` — это конфигурация юнита (профиль, фичи, версии
//! зависимостей, rustc), а не исходники; правка кода перезаписывает тот же
//! файл. Новый хэш того же крейта и вида — новая конфигурация (смена
//! `Cargo.lock`, фич, тулчейна); старый остаётся живым, только если другая
//! команда ещё собирает старую конфигурацию (например, `-p` с другим
//! объединением фич). Точного списка живых юнитов cargo на stable не даёт
//! (`--unit-graph` — nightly), время доступа NTFS ненадёжно. Поэтому
//! удаляются только не-новейшие хэши группы, от старых к новым и лишь до
//! возврата выше порога; ошибка стоит одной пересборки юнита — cargo видит
//! пропавший выход и собирает его заново, неверного результата не бывает.
//!
//! `CARGO_INCREMENTAL=0` для ворот не ставится: ворота — release, где
//! инкрементальная сборка и так выключена (`target/release/incremental` после
//! полного прогона ворот 26.09 — 0 байт). Для `check` (debug) не ставится
//! тоже: флаг входит в отпечаток профиля, и каждый переход между `xtask
//! check` и обычным `cargo test` пересобирал бы все крейты воркспейса —
//! дороже и по времени, и по месту, чем сам кэш, который страж и так чистит
//! под давлением.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use anyhow::bail;

/// Мягкий порог, ГБ: ниже — чистка своих кэшей.
pub const SOFT_ENV: &str = "VECTRE_DISK_SOFT_GB";
/// Жёсткий минимум, ГБ: ниже и после чистки — отказ.
pub const HARD_ENV: &str = "VECTRE_DISK_HARD_GB";
const SOFT_DEFAULT_GB: u64 = 25;
const HARD_DEFAULT_GB: u64 = 8;
const GB: u64 = 1 << 30;

/// Где свободное место относительно порогов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Не ниже мягкого порога.
    Ok,
    /// Ниже мягкого, не ниже жёсткого: чистить, но работать можно.
    Low,
    /// Ниже жёсткого минимума.
    Critical,
}

pub fn classify(free: u64, soft: u64, hard: u64) -> Level {
    if free < hard {
        Level::Critical
    } else if free < soft {
        Level::Low
    } else {
        Level::Ok
    }
}

/// Пороги из окружения (целые ГБ). Мягкий не ниже жёсткого.
pub fn thresholds(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<(u64, u64)> {
    let read = |name: &str, default: u64| -> anyhow::Result<u64> {
        match get(name) {
            None => Ok(default),
            Some(s) => s
                .trim()
                .parse::<u64>()
                .map_err(|e| anyhow::anyhow!("{name}={s:?}: whole gigabytes expected ({e})")),
        }
    };
    let soft = read(SOFT_ENV, SOFT_DEFAULT_GB)?;
    let hard = read(HARD_ENV, HARD_DEFAULT_GB)?;
    Ok((soft.max(hard) * GB, hard * GB))
}

/// Один файл в `deps`: имя, размер, время изменения.
#[derive(Debug, Clone)]
pub struct DepFile {
    pub name: String,
    pub size: u64,
    pub mtime: SystemTime,
}

/// Юнит сборки — все файлы одного `<крейт>-<хэш>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub krate: String,
    pub hash: String,
    pub kind: &'static str,
    pub files: Vec<String>,
    pub size: u64,
    pub mtime: SystemTime,
}

/// `lib<крейт>-<хэш16>.<расш>` / `<крейт>-<хэш16>.<расш>` → (крейт, хэш,
/// расширение с точкой или пустое). Остальное — не артефакт юнита.
fn parse_dep_name(name: &str) -> Option<(&str, &str, &str)> {
    let (stem, ext) = match name.find('.') {
        Some(i) => name.split_at(i),
        None => (name, ""),
    };
    let dash = stem.rfind('-')?;
    let (krate, hash) = (&stem[..dash], &stem[dash + 1..]);
    if hash.len() != 16 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) || krate.is_empty() {
        return None;
    }
    let krate = krate.strip_prefix("lib").filter(|_| is_lib_ext(ext)).unwrap_or(krate);
    Some((krate, hash, ext))
}

fn is_lib_ext(ext: &str) -> bool {
    matches!(ext, ".rlib" | ".rmeta" | ".a" | ".so" | ".dylib")
}

/// Вид юнита по его выходам: библиотека, исполняемый файл (бинарь или
/// тест), динамическая библиотека (proc-macro), прочее.
fn unit_kind(exts: &[&str]) -> &'static str {
    if exts.iter().any(|e| matches!(*e, ".rlib" | ".rmeta")) {
        "lib"
    } else if exts.iter().any(|e| *e == ".exe" || e.is_empty()) {
        "exe"
    } else if exts.iter().any(|e| matches!(*e, ".dll" | ".so" | ".dylib")) {
        "dylib"
    } else {
        "other"
    }
}

/// Юниты `deps`, вытесненные более новым хэшем того же крейта и вида, —
/// самые старые первыми. Новейший юнит группы не попадает сюда никогда.
pub fn superseded(files: &[DepFile]) -> Vec<Unit> {
    let mut units: BTreeMap<(&str, &str), Unit> = BTreeMap::new();
    for f in files {
        let Some((krate, hash, _)) = parse_dep_name(&f.name) else { continue };
        let u = units.entry((krate, hash)).or_insert_with(|| Unit {
            krate: krate.to_owned(),
            hash: hash.to_owned(),
            kind: "",
            files: Vec::new(),
            size: 0,
            mtime: SystemTime::UNIX_EPOCH,
        });
        u.files.push(f.name.clone());
        u.size += f.size;
        u.mtime = u.mtime.max(f.mtime);
    }
    let mut groups: BTreeMap<(String, &'static str), Vec<Unit>> = BTreeMap::new();
    for mut u in units.into_values() {
        let exts: Vec<&str> =
            u.files.iter().filter_map(|n| parse_dep_name(n)).map(|(_, _, e)| e).collect();
        u.kind = unit_kind(&exts);
        groups.entry((u.krate.clone(), u.kind)).or_default().push(u);
    }
    let mut out = Vec::new();
    for (_, mut g) in groups {
        // Новейший — последний; при равном времени порядок по хэшу, чтобы
        // выбор не зависел от порядка каталога.
        g.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.hash.cmp(&b.hash)));
        g.pop();
        out.extend(g);
    }
    out.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.krate.cmp(&b.krate)));
    out
}

/// Каталоги профилей в `target`: `target/<p>` и `target/<triple>/<p>`, у
/// которых есть `deps` или `incremental`.
pub fn profile_dirs(target: &Path) -> Vec<PathBuf> {
    let is_profile = |p: &Path| p.join("deps").is_dir() || p.join("incremental").is_dir();
    let mut out = Vec::new();
    for e in fs::read_dir(target).into_iter().flatten().flatten() {
        let p = e.path();
        if !is_real_dir(&p) {
            continue;
        }
        if is_profile(&p) {
            out.push(p);
        } else {
            for e in fs::read_dir(&p).into_iter().flatten().flatten() {
                let q = e.path();
                if is_real_dir(&q) && is_profile(&q) {
                    out.push(q);
                }
            }
        }
    }
    out.sort();
    out
}

fn is_real_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// Байт в дереве (без перехода по ссылкам).
pub fn tree_size(p: &Path) -> u64 {
    let Ok(m) = fs::symlink_metadata(p) else { return 0 };
    if !m.is_dir() {
        return m.len();
    }
    fs::read_dir(p).into_iter().flatten().flatten().map(|e| tree_size(&e.path())).sum()
}

fn dep_files(deps: &Path) -> Vec<DepFile> {
    let mut out = Vec::new();
    for e in fs::read_dir(deps).into_iter().flatten().flatten() {
        let Ok(m) = e.metadata() else { continue };
        if !m.is_file() {
            continue;
        }
        out.push(DepFile {
            name: e.file_name().to_string_lossy().into_owned(),
            size: m.len(),
            mtime: m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        });
    }
    out
}

/// Блокировки сборки cargo в каталоге профиля. Пока они у нас, ни один
/// `cargo` не пишет и не читает этот профиль; если хоть одну держит
/// другой процесс — профиль занят, его не трогаем.
struct ProfileLock(Vec<fs::File>);

impl ProfileLock {
    fn try_acquire(profile: &Path) -> Option<Self> {
        let mut held = Vec::new();
        for name in [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"] {
            let p = profile.join(name);
            if !p.is_file() {
                continue;
            }
            let f = fs::OpenOptions::new().read(true).write(true).open(&p).ok()?;
            f.try_lock().ok()?;
            held.push(f);
        }
        Some(Self(held))
    }
}

impl Drop for ProfileLock {
    fn drop(&mut self) {
        for f in &self.0 {
            let _ = f.unlock();
        }
    }
}

/// Что сделала чистка.
#[derive(Debug, Default)]
pub struct Swept {
    /// Путь → байт (по размеру файлов; жёсткие ссылки места не вернут).
    pub removed: Vec<(PathBuf, u64)>,
    /// Профили, занятые другим `cargo`.
    pub busy: Vec<PathBuf>,
}

/// Чистка своего `target`: `incremental` всех свободных профилей, затем
/// вытесненные юниты `deps` от старых к новым, пока `free()` не станет
/// `>= goal`. `free` спрашивается после каждого удаления — вернувшееся
/// место считает том, а не сумма размеров (поднятые бинарники — жёсткие
/// ссылки на файлы `deps`).
pub fn sweep(target: &Path, goal: u64, mut free: impl FnMut() -> u64) -> Swept {
    let mut swept = Swept::default();
    let mut locks = Vec::new();
    let mut profiles = Vec::new();
    for p in profile_dirs(target) {
        match ProfileLock::try_acquire(&p) {
            Some(l) => {
                locks.push(l);
                profiles.push(p);
            }
            None => swept.busy.push(p),
        }
    }
    let inside = |p: &Path| p.starts_with(target) && p != target;

    for prof in &profiles {
        let inc = prof.join("incremental");
        for e in fs::read_dir(&inc).into_iter().flatten().flatten() {
            let p = e.path();
            assert!(inside(&p), "sweep left the target dir: {}", p.display());
            let size = tree_size(&p);
            let gone = if is_real_dir(&p) { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
            if gone.is_ok() {
                swept.removed.push((p, size));
            }
        }
    }

    let mut units: Vec<(PathBuf, Unit)> = Vec::new();
    for prof in &profiles {
        let deps = prof.join("deps");
        units.extend(superseded(&dep_files(&deps)).into_iter().map(|u| (deps.clone(), u)));
    }
    units.sort_by_key(|u| u.1.mtime);
    for (deps, unit) in units {
        if free() >= goal {
            break;
        }
        for name in &unit.files {
            let p = deps.join(name);
            assert!(inside(&p), "sweep left the target dir: {}", p.display());
            let size = fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
            if fs::remove_file(&p).is_ok() {
                swept.removed.push((p, size));
            }
        }
    }
    drop(locks);
    swept
}

/// Свободное для текущего пользователя место на томе `path`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut avail = 0u64;
    // SAFETY: `wide` — строка с нулём в конце, живёт до конца вызова;
    // выходной указатель — на локальную `u64`, остальные два — null (API их
    // допускает).
    let ok = unsafe {
        GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut())
    };
    (ok != 0).then_some(avail)
}

#[cfg(not(windows))]
pub fn free_space(path: &Path) -> Option<u64> {
    // `df -Pk`: POSIX-формат, вторая строка, четвёртое поле — свободные КБ.
    let out = Command::new("df").arg("-Pk").arg(path).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let kb: u64 = text.lines().nth(1)?.split_whitespace().nth(3)?.parse().ok()?;
    Some(kb * 1024)
}

/// Том пути для сообщений: `D:\` или `/`.
fn volume_of(path: &Path) -> String {
    match path.components().next() {
        Some(Component::Prefix(p)) => {
            let s = p.as_os_str().to_string_lossy();
            format!("{}\\", s.trim_start_matches(r"\\?\"))
        }
        _ => "/".to_owned(),
    }
}

/// `\\?\D:\x` → `D:\x`; прочее как есть.
fn plain(p: PathBuf) -> PathBuf {
    let stripped = p
        .to_str()
        .and_then(|s| s.strip_prefix(r"\\?\"))
        .filter(|rest| rest.as_bytes().get(1) == Some(&b':'))
        .map(PathBuf::from);
    stripped.unwrap_or(p)
}

/// Каталог сборки по `cargo metadata` (учитывает `CARGO_TARGET_DIR` и
/// конфиг пользователя); при ошибке — `<repo>/target`.
pub fn target_dir(cargo: &str, root: &Path) -> PathBuf {
    let out = Command::new(cargo)
        .current_dir(root)
        .args(["metadata", "--no-deps", "--format-version", "1", "--offline"])
        .output();
    out.ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
        .and_then(|v| v.get("target_directory")?.as_str().map(PathBuf::from))
        .unwrap_or_else(|| root.join("target"))
}

fn gb(b: u64) -> String {
    format!("{:.1} GB", b as f64 / GB as f64)
}

/// Страж: вызывается перед каждым шагом `check`/`gates`/`measure`.
pub struct Guard {
    target: PathBuf,
    /// Чистить можно только `<repo>/target`.
    own: bool,
    soft: u64,
    hard: u64,
}

impl Guard {
    pub fn new(cargo: &str, root: &Path) -> anyhow::Result<Self> {
        let (soft, hard) = thresholds(|k| std::env::var(k).ok())?;
        let target = target_dir(cargo, root);
        fs::create_dir_all(&target)?;
        // Канонический путь без `\\?\` у обычного диска — для сравнения и
        // для читаемых сообщений.
        let canon = |p: &Path| plain(fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
        let target = canon(&target);
        let own = target == canon(&root.join("target"));
        Ok(Self { target, own, soft, hard })
    }

    /// Проверка перед шагом. `Err` — места меньше жёсткого минимума.
    pub fn ensure(&self) -> anyhow::Result<()> {
        let Some(free) = free_space(&self.target) else {
            eprintln!(
                "warning: disk guard: free space on {} is unknown — guard is off",
                volume_of(&self.target)
            );
            return Ok(());
        };
        if classify(free, self.soft, self.hard) == Level::Ok {
            return Ok(());
        }
        let vol = volume_of(&self.target);
        println!(
            "disk guard: {} free on {vol} (soft threshold {}, {SOFT_ENV})",
            gb(free),
            gb(self.soft)
        );
        let mut now = free;
        if self.own {
            let s = sweep(&self.target, self.soft, || free_space(&self.target).unwrap_or(0));
            let bytes: u64 = s.removed.iter().map(|r| r.1).sum();
            now = free_space(&self.target).unwrap_or(now);
            println!(
                "disk guard: removed {} entries ({}) from {}; {} free now",
                s.removed.len(),
                gb(bytes),
                self.target.display(),
                gb(now)
            );
            for b in &s.busy {
                println!("disk guard: {} is in use by another cargo — left alone", b.display());
            }
        } else {
            println!(
                "disk guard: target dir {} is not this repo's target/ — not cleaning it",
                self.target.display()
            );
        }
        if classify(now, self.soft, self.hard) == Level::Critical {
            bail!("{}", self.refusal(&vol, now));
        }
        Ok(())
    }

    fn refusal(&self, vol: &str, free: u64) -> String {
        let mut msg = format!(
            "disk guard: only {} free on {vol}, below the hard minimum {} ({HARD_ENV}).\n\
             {} occupies {}:",
            gb(free),
            gb(self.hard),
            self.target.display(),
            gb(tree_size(&self.target))
        );
        for p in profile_dirs(&self.target) {
            for sub in ["deps", "incremental", "build"] {
                let size = tree_size(&p.join(sub));
                if size > 0 {
                    msg += &format!("\n  {:<48} {:>10}", p.join(sub).display(), gb(size));
                }
            }
        }
        msg += "\nThe rest of the volume is outside VectRE — free space there (other \
                 repos' target/ dirs, temp) or run `cargo clean` here; the guard never \
                 deletes outside this repo's target/.";
        msg
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;

    #[test]
    fn levels() {
        assert_eq!(classify(30 * GB, 25 * GB, 8 * GB), Level::Ok);
        assert_eq!(classify(25 * GB, 25 * GB, 8 * GB), Level::Ok);
        assert_eq!(classify(25 * GB - 1, 25 * GB, 8 * GB), Level::Low);
        assert_eq!(classify(8 * GB, 25 * GB, 8 * GB), Level::Low);
        assert_eq!(classify(8 * GB - 1, 25 * GB, 8 * GB), Level::Critical);
        // Пороги из окружения: по умолчанию, свои, мягкий не ниже жёсткого.
        assert_eq!(thresholds(|_| None).unwrap(), (25 * GB, 8 * GB));
        let env = |k: &str| Some(if k == SOFT_ENV { "3" } else { "5" }.to_owned());
        assert_eq!(thresholds(env).unwrap(), (5 * GB, 5 * GB));
        assert!(thresholds(|_| Some("lots".into())).is_err());
    }

    #[test]
    fn dep_names() {
        assert_eq!(
            parse_dep_name("libvect_db-0123456789abcdef.rlib"),
            Some(("vect_db", "0123456789abcdef", ".rlib"))
        );
        assert_eq!(
            parse_dep_name("vect_db-0123456789abcdef.exe"),
            Some(("vect_db", "0123456789abcdef", ".exe"))
        );
        // `lib` — часть имени, если это не библиотека: `libc` как тест-exe.
        assert_eq!(
            parse_dep_name("libc-0123456789abcdef.d"),
            Some(("libc", "0123456789abcdef", ".d"))
        );
        assert_eq!(
            parse_dep_name("serde_derive-0123456789abcdef.dll.lib"),
            Some(("serde_derive", "0123456789abcdef", ".dll.lib"))
        );
        assert_eq!(parse_dep_name("vect_ui.dll"), None);
        assert_eq!(parse_dep_name("x-0123.rlib"), None);
        assert_eq!(parse_dep_name("x-0123456789abcdeg.rlib"), None);
    }

    fn file(name: &str, size: u64, age_h: u64) -> DepFile {
        DepFile {
            name: name.to_owned(),
            size,
            mtime: SystemTime::UNIX_EPOCH + Duration::from_secs(10_000_000 - age_h * 3600),
        }
    }

    #[test]
    fn superseded_keeps_the_newest_of_each_crate_and_kind() {
        let files = [
            // vect_db, библиотека: три конфигурации, живая — новейшая (A).
            file("libvect_db-aaaaaaaaaaaaaaaa.rlib", 10, 1),
            file("libvect_db-aaaaaaaaaaaaaaaa.rmeta", 1, 1),
            file("vect_db-aaaaaaaaaaaaaaaa.d", 1, 1),
            file("libvect_db-bbbbbbbbbbbbbbbb.rlib", 20, 5),
            file("vect_db-bbbbbbbbbbbbbbbb.d", 1, 5),
            file("libvect_db-cccccccccccccccc.rlib", 30, 50),
            // vect_db, тест-exe старше библиотеки — другой вид, остаётся.
            file("vect_db-dddddddddddddddd.exe", 40, 100),
            file("vect_db-dddddddddddddddd.pdb", 40, 100),
            // Единственный юнит крейта — не трогается, как бы стар ни был.
            file("libsolo-eeeeeeeeeeeeeeee.rlib", 5, 1000),
            // proc-macro: две версии.
            file("derive-ffffffffffffffff.dll", 3, 2),
            file("derive-ffffffffffffffff.dll.lib", 1, 2),
            file("derive-1111111111111111.dll", 3, 9),
            file("derive-1111111111111111.pdb", 2, 9),
            // Не артефакт юнита.
            file("stray.txt", 99, 2000),
        ];
        let got: Vec<(String, String, u64, usize)> = superseded(&files)
            .into_iter()
            .map(|u| (u.krate, u.hash, u.size, u.files.len()))
            .collect();
        assert_eq!(
            got,
            [
                ("vect_db".into(), "cccccccccccccccc".into(), 30, 1),
                ("derive".into(), "1111111111111111".into(), 5, 2),
                ("vect_db".into(), "bbbbbbbbbbbbbbbb".into(), 21, 2),
            ],
            "oldest first; the newest of each (crate, kind) and lone units survive"
        );
    }

    /// Чистка на настоящем каталоге: удаляет `incremental`, вытесненное в
    /// `deps` от старого к новому до цели, и ничего вне `target`.
    #[test]
    fn sweep_stays_inside_target_and_stops_at_the_goal() {
        let base = std::env::temp_dir().join(format!("xtask-disk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let target = base.join("target");
        let outside = base.join("keep.rlib");
        let deps = target.join("debug").join("deps");
        let inc = target.join("debug").join("incremental").join("vect_db-x").join("s-1");
        fs::create_dir_all(&deps).unwrap();
        fs::create_dir_all(&inc).unwrap();
        fs::write(inc.join("dep-graph.bin"), [0u8; 64]).unwrap();
        fs::write(&outside, b"x").unwrap();
        let old = SystemTime::now() - Duration::from_secs(3 * 86_400);
        let mid = SystemTime::now() - Duration::from_secs(86_400);
        let put = |name: &str, t: SystemTime| {
            let p = deps.join(name);
            fs::write(&p, [0u8; 16]).unwrap();
            fs::File::options().write(true).open(&p).unwrap().set_modified(t).unwrap();
        };
        put("liba-0000000000000001.rlib", old);
        put("liba-0000000000000002.rlib", mid);
        put("liba-0000000000000003.rlib", SystemTime::now());
        put("libb-0000000000000001.rlib", mid);
        put("libb-0000000000000002.rlib", SystemTime::now());
        fs::write(target.join("debug").join("vectre.exe"), b"x").unwrap();
        let target = fs::canonicalize(&target).unwrap();

        // Цель достигается после первого удалённого юнита `deps`.
        let mut calls = 0;
        let s = sweep(&target, 1, || {
            calls += 1;
            if calls > 1 { 1 } else { 0 }
        });
        let removed: Vec<String> = s
            .removed
            .iter()
            .map(|(p, _)| p.strip_prefix(&target).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(
            removed,
            ["debug/incremental/vect_db-x", "debug/deps/liba-0000000000000001.rlib"]
        );
        assert!(s.busy.is_empty());
        assert!(deps.join("liba-0000000000000002.rlib").is_file());
        assert!(deps.join("libb-0000000000000001.rlib").is_file());
        assert!(target.join("debug").join("vectre.exe").is_file());
        assert!(outside.is_file());

        // Без цели — всё вытесненное; новейшие остаются.
        let s = sweep(&target, 1, || 0);
        assert_eq!(s.removed.len(), 2);
        let mut left: Vec<String> = fs::read_dir(&deps)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["liba-0000000000000003.rlib", "libb-0000000000000002.rlib"]);
        assert!(outside.is_file());

        // Профиль, чью блокировку держит «другой cargo», не трогается.
        put("libb-0000000000000009.rlib", old);
        let lock = fs::File::create(target.join("debug").join(".cargo-lock")).unwrap();
        lock.lock().unwrap();
        let s = sweep(&target, 1, || 0);
        assert!(s.removed.is_empty());
        assert_eq!(s.busy, [target.join("debug")]);
        lock.unlock().unwrap();
        assert!(deps.join("libb-0000000000000009.rlib").is_file());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn volume_names() {
        if cfg!(windows) {
            assert_eq!(volume_of(Path::new(r"\\?\D:\x\target")), r"D:\");
            assert_eq!(volume_of(Path::new(r"C:\x")), r"C:\");
            assert_eq!(plain(PathBuf::from(r"\\?\D:\x")), PathBuf::from(r"D:\x"));
            assert_eq!(plain(PathBuf::from(r"\\?\UNC\h\s")), PathBuf::from(r"\\?\UNC\h\s"));
        }
        assert!(free_space(&std::env::temp_dir()).is_some_and(|b| b > 0));
    }
}
