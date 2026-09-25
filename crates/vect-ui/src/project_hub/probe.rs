//! Файловые пробы хаба на своём потоке: есть ли файл, размер, вид по
//! магии, sha256 свободного семпла, `*.vectre` в каталоге проектов. UI-поток
//! диска не касается: тысячи `metadata` и хэш гигабайтного дампа идут
//! здесь, результаты забираются пачкой в начале кадра.
//!
//! Сетевые пути и устройства ([`vect_project::is_share_or_device`]) не
//! трогаются вовсе — «неизвестно», а не SMB-сессия ради значка в списке.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use sha2::{Digest, Sha256};
use vect_project::ImageKind;

use super::model::path_key;

/// Больше этого хэш свободного семпла в фоне не считается.
const HASH_LIMIT: u64 = 1 << 30;

/// Что узнали о файле.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    /// `None` — не проверялось (сетевой путь).
    pub exists: Option<bool>,
    pub size: Option<u64>,
    pub kind: Option<ImageKind>,
    pub sha256: Option<[u8; 32]>,
}

enum Req {
    Stat { path: PathBuf, hash: bool },
    Scan(PathBuf),
}

enum Resp {
    Stat(PathBuf, FileStat),
    Scan(PathBuf, Vec<PathBuf>),
}

/// Фоновый пробник. Поток поднимается при первом запросе.
#[derive(Default)]
pub struct Prober {
    chan: Option<(Sender<Req>, Receiver<Resp>)>,
    requested: HashSet<String>,
    stats: HashMap<String, FileStat>,
    scans: HashMap<String, Vec<PathBuf>>,
    scan_requested: HashSet<String>,
    version: u64,
}

impl std::fmt::Debug for Prober {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prober")
            .field("stats", &self.stats.len())
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl Prober {
    /// Растёт, когда пришли новые результаты.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub fn stat(&self, path: &Path) -> Option<&FileStat> {
        self.stats.get(&path_key(path))
    }

    /// `*.vectre` каталога, если скан уже пришёл.
    #[must_use]
    pub fn scanned(&self, dir: &Path) -> Option<&[PathBuf]> {
        self.scans.get(&path_key(dir)).map(Vec::as_slice)
    }

    /// Всё забыть (кнопка «Обновить»).
    pub fn reset(&mut self) {
        self.requested.clear();
        self.stats.clear();
        self.scans.clear();
        self.scan_requested.clear();
        self.version += 1;
    }

    /// Попросить пробу `path` (один раз на путь). `hash` — считать sha256.
    pub fn want(&mut self, ctx: &egui::Context, path: &Path, hash: bool) {
        if self.requested.insert(path_key(path)) {
            self.send(ctx, Req::Stat { path: path.to_path_buf(), hash });
        }
    }

    pub fn want_scan(&mut self, ctx: &egui::Context, dir: &Path) {
        if self.scan_requested.insert(path_key(dir)) {
            self.send(ctx, Req::Scan(dir.to_path_buf()));
        }
    }

    fn send(&mut self, ctx: &egui::Context, req: Req) {
        if self.chan.is_none() {
            let (req_tx, req_rx) = mpsc::channel::<Req>();
            let (resp_tx, resp_rx) = mpsc::channel::<Resp>();
            let ctx = ctx.clone();
            let spawned = std::thread::Builder::new()
                .name("vect-ui-hub-probe".into())
                .spawn(move || run(&req_rx, &resp_tx, &ctx));
            if let Err(err) = spawned {
                tracing::warn!(%err, "hub probe thread not started");
                return;
            }
            self.chan = Some((req_tx, resp_rx));
        }
        if let Some((tx, _)) = &self.chan {
            let _ = tx.send(req);
        }
    }

    /// Забрать готовые результаты. Возвращает пришедшие пробы (для
    /// дописывания хэшей в реестр).
    pub fn poll(&mut self) -> Vec<(PathBuf, FileStat)> {
        let mut got = Vec::new();
        let Some((_, rx)) = &self.chan else {
            return got;
        };
        while let Ok(resp) = rx.try_recv() {
            match resp {
                Resp::Stat(path, stat) => {
                    self.stats.insert(path_key(&path), stat);
                    got.push((path, stat));
                }
                Resp::Scan(dir, found) => {
                    self.scans.insert(path_key(&dir), found);
                }
            }
            self.version += 1;
        }
        got
    }

    #[cfg(test)]
    pub fn insert_for_test(&mut self, path: &Path, stat: FileStat) {
        self.requested.insert(path_key(path));
        self.stats.insert(path_key(path), stat);
        self.version += 1;
    }
}

fn run(rx: &Receiver<Req>, tx: &Sender<Resp>, ctx: &egui::Context) {
    while let Ok(req) = rx.recv() {
        let resp = match req {
            Req::Stat { path, hash } => {
                let stat = stat_file(&path, hash);
                Resp::Stat(path, stat)
            }
            Req::Scan(dir) => {
                let found = scan_dir(&dir);
                Resp::Scan(dir, found)
            }
        };
        if tx.send(resp).is_err() {
            return;
        }
        // Будим UI не на каждый файл, а когда очередь опустела.
        if matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            ctx.request_repaint();
        }
    }
}

/// Проба одного файла.
#[must_use]
pub fn stat_file(path: &Path, hash: bool) -> FileStat {
    let unknown = FileStat { exists: None, size: None, kind: None, sha256: None };
    if vect_project::is_share_or_device(path) {
        return unknown;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return FileStat { exists: Some(false), ..unknown };
    };
    if !meta.is_file() {
        return FileStat { exists: Some(false), ..unknown };
    }
    let size = meta.len();
    let Ok(mut file) = std::fs::File::open(path) else {
        return FileStat { exists: Some(true), size: Some(size), ..unknown };
    };
    let mut head = [0u8; 4];
    let n = read_full(&mut file, &mut head);
    let kind = if head[..n].starts_with(b"MDMP") {
        Some(ImageKind::Minidump)
    } else if head[..n].starts_with(b"MZ") {
        Some(ImageKind::Pe)
    } else {
        None
    };
    let sha256 = (hash && size <= HASH_LIMIT && kind.is_some())
        .then(|| {
            let mut hasher = Sha256::new();
            hasher.update(&head[..n]);
            let mut buf = vec![0u8; 1 << 20];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break Some(hasher.finalize().into()),
                    Ok(k) => hasher.update(&buf[..k]),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break None,
                }
            }
        })
        .flatten();
    FileStat { exists: Some(true), size: Some(size), kind, sha256 }
}

fn read_full(file: &mut std::fs::File, buf: &mut [u8]) -> usize {
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    n
}

/// `*.vectre` непосредственно в `dir` (без обхода вглубь), по имени.
#[must_use]
pub fn scan_dir(dir: &Path) -> Vec<PathBuf> {
    if vect_project::is_share_or_device(dir) {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("vectre"))
                && p.is_file()
        })
        .collect();
    out.sort_by_key(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!("vectre-probe-{tag}-{nanos}"));
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    #[test]
    fn stat_reports_missing_kind_size_and_hash() {
        let dir = temp_dir("stat");
        let missing = stat_file(&dir.join("nope.exe"), true);
        assert_eq!(missing.exists, Some(false));
        let pe = dir.join("a.exe");
        std::fs::write(&pe, b"MZ\x90\x00rest").expect("write");
        let s = stat_file(&pe, true);
        assert_eq!(s.exists, Some(true));
        assert_eq!(s.size, Some(8));
        assert_eq!(s.kind, Some(ImageKind::Pe));
        let want: [u8; 32] = Sha256::digest(b"MZ\x90\x00rest").into();
        assert_eq!(s.sha256, Some(want));
        assert_eq!(stat_file(&pe, false).sha256, None);
        let txt = dir.join("t.txt");
        std::fs::write(&txt, b"hi").expect("write");
        assert_eq!(stat_file(&txt, true).kind, None);
        assert_eq!(stat_file(&txt, true).sha256, None, "not an image — not hashed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn scan_finds_vectre_files_only() {
        let dir = temp_dir("scan");
        std::fs::write(dir.join("b.vectre"), b"").expect("write");
        std::fs::write(dir.join("A.VECTRE"), b"").expect("write");
        std::fs::write(dir.join("c.exe"), b"").expect("write");
        std::fs::create_dir_all(dir.join("d.vectre")).expect("dir");
        let found: Vec<String> = scan_dir(&dir)
            .iter()
            .map(|p| p.file_name().unwrap_or_default().to_string_lossy().into_owned())
            .collect();
        assert_eq!(found, ["A.VECTRE", "b.vectre"]);
        assert!(scan_dir(&dir.join("absent")).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn network_paths_are_not_touched() {
        let s = stat_file(Path::new(r"\\host\share\a.exe"), true);
        assert_eq!(s.exists, None);
    }
}
