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
//!   отказ с томом, свободным местом и тем, что занимает `target`;
//! - независимо от свободного места: если сам `target` больше предела
//!   ([`CAP_ENV`], 75 ГБ — владелец 2026-11-10, было 40; `0` — без предела), чистятся вытесненные юниты
//!   `deps`, пока он не станет не больше предела (EXT-1: `target` дорастал
//!   до 50–70 ГБ и тогда, когда на томе ещё было место, — и отнимал его у
//!   соседних репозиториев). `incremental` на этой ступени не трогается: это
//!   живой кэш (старые сессии rustc убирает сам), а не рост, и снос на
//!   каждом шаге пересобирал бы его каждый раз;
//! - если и без вытесненного `target` больше предела — вторая ступень
//!   (TGT-1): `incremental` всех свободных профилей (перед воротами это
//!   кэш `debug`, ~10 ГБ); не хватило и её — отказ перед шагом с разбивкой
//!   по профилям: остались живые артефакты, и `cargo clean` (или больший
//!   [`CAP_ENV`]) решает человек. Раньше страж в этом месте предупреждал и
//!   шёл дальше — `target` дорастал до 85 ГБ.
//!
//! Предел держится прежде всего размером живого набора (TGT-1, замер
//! 2026-10-10, `du` с чистого `target`): `cargo xtask check` был 68 ГБ, из
//! них 38 ГБ — PDB: полная отладочная информация всего графа в каждом из
//! ~240 тестовых exe. Профиль `test` теперь только с таблицами строк
//! (`Cargo.toml`) — `check` 35 ГБ. Ворота сверху добавляют ~8–11 ГБ
//! release: пик прогона `check` + `gates` 42–43 ГБ, и перед поздними
//! воротами срабатывает вторая ступень (снос `incremental` `debug`, ~10 ГБ)
//! — после неё и в конце ~31 ГБ. Размер `target` страж считает по файлам —
//! поднятые в корень профиля бинарники (жёсткие ссылки на `deps`) входят
//! дважды, оценка с запасом (~2 ГБ).
//!
//! Чего страж не трогает никогда: ничего вне `<repo>/target` (другой
//! `CARGO_TARGET_DIR` — только проверка порогов, без чистки), каталоги
//! `build/`, `.fingerprint/`, исполняемые юниты `deps` моложе
//! [`EXE_RETAIN_WINDOW`] со всеми спутниками, поднятые в корень профиля бинарники и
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
//! удаляются только не-новейшие хэши, от старых к новым и лишь до возврата
//! выше порога. Исполняемые юниты моложе [`EXE_RETAIN_WINDOW`] (6 ч)
//! сохраняются даже при свободной блокировке: `cargo test` освобождает её
//! после сборки, до конца очереди тестов, и удалённый exe уже не будет
//! пересобран этой командой; старше окна — вытесняются, иначе удержание
//! держало бы `target` выше потолка бессрочно.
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
use std::time::{Duration, SystemTime};

use anyhow::bail;

/// Мягкий порог, ГБ: ниже — чистка своих кэшей.
pub const SOFT_ENV: &str = "VECTRE_DISK_SOFT_GB";
/// Жёсткий минимум, ГБ: ниже и после чистки — отказ.
pub const HARD_ENV: &str = "VECTRE_DISK_HARD_GB";
/// Предел размера своего `target`, ГБ: больше — чистка до предела; `0` —
/// предела нет.
pub const CAP_ENV: &str = "VECTRE_TARGET_CAP_GB";
const SOFT_DEFAULT_GB: u64 = 25;
const HARD_DEFAULT_GB: u64 = 8;
const CAP_DEFAULT_GB: u64 = 75;
const GB: u64 = 1 << 30;
/// Вытесненный исполняемый юнит моложе этого окна не удаляется: его может
/// ещё запустить очередь тестов другого `cargo test`, отпустившего
/// блокировку сборки. Старше — удаляется, как неисполняемый.
const EXE_RETAIN_WINDOW: Duration = Duration::from_secs(6 * 3600);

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

/// Что страж делает перед шагом ([`decide`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// Свободное место относительно порогов.
    pub level: Level,
    /// Свой `target` больше предела [`CAP_ENV`].
    pub over_cap: bool,
}

impl Decision {
    /// Чистить свой `target`: мало места на томе или он сам больше предела.
    pub fn sweep(self) -> bool {
        self.level != Level::Ok || self.over_cap
    }
}

/// Решение стража: `free` — свободно на томе, `size` — размер своего
/// `target` (`None` — не мерили: чужой каталог сборки или предела нет),
/// `cap` — предел (`None` — нет).
pub fn decide(free: u64, size: Option<u64>, soft: u64, hard: u64, cap: Option<u64>) -> Decision {
    let over_cap = matches!((size, cap), (Some(size), Some(cap)) if size > cap);
    Decision { level: classify(free, soft, hard), over_cap }
}

/// Целые ГБ из переменной `name`; нет переменной — `default`.
fn read_gb(get: &impl Fn(&str) -> Option<String>, name: &str, default: u64) -> anyhow::Result<u64> {
    match get(name) {
        None => Ok(default),
        Some(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("{name}={s:?}: whole gigabytes expected ({e})")),
    }
}

/// Пороги из окружения (целые ГБ). Мягкий не ниже жёсткого.
pub fn thresholds(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<(u64, u64)> {
    let soft = read_gb(&get, SOFT_ENV, SOFT_DEFAULT_GB)?;
    let hard = read_gb(&get, HARD_ENV, HARD_DEFAULT_GB)?;
    Ok((soft.max(hard) * GB, hard * GB))
}

/// Предел размера `target` из окружения (целые ГБ, байтами); `0` —
/// предела нет.
pub fn target_cap(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<u64>> {
    let cap = read_gb(&get, CAP_ENV, CAP_DEFAULT_GB)?;
    Ok((cap > 0).then_some(cap * GB))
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

/// Блокировки сборки cargo в каталоге профиля. Если хоть одну держит
/// другой процесс — профиль занят, его не трогаем. Свободная блокировка
/// не означает пустую очередь запуска `cargo test`.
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
    /// Вытесненные исполняемые юниты, сохранённые для возможной очереди тестов.
    pub retained_executables: usize,
}

impl Swept {
    /// Удалено байт (по размерам файлов).
    pub fn bytes(&self) -> u64 {
        self.removed.iter().map(|r| r.1).sum()
    }
}

/// Чистка своего `target`: при `incremental` — `*/incremental` всех
/// свободных профилей, затем вытесненные неисполняемые юниты `deps` от старых к новым,
/// пока `enough(удалено байт)` не ответит `true`. Спрашивается перед каждым
/// юнитом; у стража это «свободное место вернулось выше мягкого порога» (его
/// считает том, а не сумма размеров: поднятые бинарники — жёсткие ссылки на
/// файлы `deps`) и «`target` без удалённого — не больше предела».
pub fn sweep(target: &Path, incremental: bool, mut enough: impl FnMut(u64) -> bool) -> Swept {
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

    for prof in profiles.iter().filter(|_| incremental) {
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
    let now = SystemTime::now();
    for prof in &profiles {
        let deps = prof.join("deps");
        for unit in superseded(&dep_files(&deps)) {
            // Inspect outputs too: one hash may also have a library companion.
            let executable = unit.files.iter().any(|name| {
                parse_dep_name(name).is_some_and(|(_, _, ext)| ext == ".exe" || ext.is_empty())
            });
            // Очередь тестов чужого `cargo test` живёт часы, не дни: старше
            // окна исполняемый юнит вытесняется, как любой другой, — иначе
            // удержание держало бы target выше потолка бессрочно (INT-1).
            let recent = now.duration_since(unit.mtime).is_ok_and(|age| age < EXE_RETAIN_WINDOW)
                || unit.mtime > now;
            if executable && recent {
                swept.retained_executables += 1;
            } else {
                units.push((deps.clone(), unit));
            }
        }
    }
    units.sort_by_key(|u| u.1.mtime);
    for (deps, unit) in units {
        if enough(swept.bytes()) {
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
    /// Предел размера своего `target` ([`CAP_ENV`]); `None` — нет.
    cap: Option<u64>,
}

impl Guard {
    pub fn new(cargo: &str, root: &Path) -> anyhow::Result<Self> {
        let (soft, hard) = thresholds(|k| std::env::var(k).ok())?;
        let cap = target_cap(|k| std::env::var(k).ok())?;
        let target = target_dir(cargo, root);
        fs::create_dir_all(&target)?;
        // Канонический путь без `\\?\` у обычного диска — для сравнения и
        // для читаемых сообщений.
        let canon = |p: &Path| plain(fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
        let target = canon(&target);
        let own = target == canon(&root.join("target"));
        Ok(Self { target, own, soft, hard, cap })
    }

    /// Проверка перед шагом. `Err` — места меньше жёсткого минимума.
    pub fn ensure(&self) -> anyhow::Result<()> {
        let free = free_space(&self.target);
        if free.is_none() {
            eprintln!(
                "warning: disk guard: free space on {} is unknown — only the target size cap applies",
                volume_of(&self.target)
            );
        }
        // Размер меряется только у своего `target` и только при пределе:
        // чужой каталог сборки страж не чистит, и мерить его незачем.
        let size = (self.own && self.cap.is_some()).then(|| tree_size(&self.target));
        let decision = decide(free.unwrap_or(u64::MAX), size, self.soft, self.hard, self.cap);
        if !decision.sweep() {
            return Ok(());
        }
        let vol = volume_of(&self.target);
        if let (Level::Low | Level::Critical, Some(free)) = (decision.level, free) {
            println!(
                "disk guard: {} free on {vol} (soft threshold {}, {SOFT_ENV})",
                gb(free),
                gb(self.soft)
            );
        }
        if let (true, Some(size), Some(cap)) = (decision.over_cap, size, self.cap) {
            println!(
                "disk guard: {} occupies {}, above the cap {} ({CAP_ENV})",
                self.target.display(),
                gb(size),
                gb(cap)
            );
        }
        let mut now = free;
        if self.own {
            // `incremental` — только при нехватке места (см. модуль).
            let incremental = decision.level != Level::Ok;
            let s = sweep(&self.target, incremental, |removed| {
                let space_back = free_space(&self.target).is_none_or(|f| f >= self.soft);
                let within_cap = match (size, self.cap) {
                    (Some(size), Some(cap)) => size.saturating_sub(removed) <= cap,
                    _ => true,
                };
                space_back && within_cap
            });
            now = free_space(&self.target).or(now);
            let left = size.map(|size| format!(", target ~{}", gb(size.saturating_sub(s.bytes()))));
            println!(
                "disk guard: removed {} entries ({}) from {}; {} free now{}",
                s.removed.len(),
                gb(s.bytes()),
                self.target.display(),
                now.map_or_else(|| "unknown".to_owned(), gb),
                left.unwrap_or_default()
            );
            for b in &s.busy {
                println!("disk guard: {} is in use by another cargo — left alone", b.display());
            }
            if s.retained_executables > 0 {
                println!(
                    "disk guard: retained {} executable units — cargo may still have queued tests",
                    s.retained_executables
                );
            }
            if let (Some(size), Some(cap)) = (size, self.cap)
                && size.saturating_sub(s.bytes()) > cap
            {
                self.over_cap_after_sweep(cap)?;
            }
        } else {
            println!(
                "disk guard: target dir {} is not this repo's target/ — not cleaning it",
                self.target.display()
            );
        }
        if let Some(now) = now
            && classify(now, self.soft, self.hard) == Level::Critical
        {
            bail!("{}", self.refusal(&vol, now));
        }
        Ok(())
    }

    /// TGT-1: вытесненное убрано, а `target` всё ещё больше предела — вторая
    /// ступень: `incremental` всех свободных профилей (кэш: стоит только
    /// времени следующей сборки тронутых крейтов). Не хватило и её — отказ
    /// перед шагом: остались живые артефакты (текущие юниты, исполняемые
    /// моложе окна, профили, занятые другим `cargo`), а их страж не трогает.
    fn over_cap_after_sweep(&self, cap: u64) -> anyhow::Result<()> {
        let s = sweep(&self.target, true, |_| true);
        let size = tree_size(&self.target);
        println!(
            "disk guard: still above the cap — removed incremental caches of idle profiles \
             ({} entries, {}); target ~{}",
            s.removed.len(),
            gb(s.bytes()),
            gb(size)
        );
        if size <= cap {
            return Ok(());
        }
        let mut msg = format!(
            "disk guard: {} occupies {} even without superseded units and incremental \
             caches — above the cap {} ({CAP_ENV}):{}",
            self.target.display(),
            gb(size),
            gb(cap),
            self.breakdown()
        );
        for b in &s.busy {
            msg += &format!("\n  {} is in use by another cargo — left alone", b.display());
        }
        msg += &format!(
            "\nWhat is left is live: run `cargo clean` (or `cargo clean --profile <p>`) \
             when no cargo uses this target, or raise {CAP_ENV} (`0` — no cap)."
        );
        bail!(msg)
    }

    /// `deps`/`incremental`/`build` каждого профиля — для отказов.
    fn breakdown(&self) -> String {
        let mut msg = String::new();
        for p in profile_dirs(&self.target) {
            for sub in ["deps", "incremental", "build"] {
                let size = tree_size(&p.join(sub));
                if size > 0 {
                    msg += &format!("\n  {:<48} {:>10}", p.join(sub).display(), gb(size));
                }
            }
        }
        msg
    }

    fn refusal(&self, vol: &str, free: u64) -> String {
        let mut msg = format!(
            "disk guard: only {} free on {vol}, below the hard minimum {} ({HARD_ENV}).\n\
             {} occupies {}:{}",
            gb(free),
            gb(self.hard),
            self.target.display(),
            gb(tree_size(&self.target)),
            self.breakdown()
        );
        msg += "\nThe rest of the volume is outside VectRE — free space there (other \
                 repos' target/ dirs, temp) or run `cargo clean` here; the guard never \
                 deletes outside this repo's target/.";
        msg
    }
}

#[cfg(test)]
mod tests;
