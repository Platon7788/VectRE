//! Хранилище образца (SCR-1): путь по sha256, атомарное создание (в том
//! числе двумя потоками сразу), чужой образец — отказ, переоткрытие отдаёт
//! имена и комментарии; убийство процесса посреди правок — 0 потерь
//! подтверждённых правок.

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use vect_project::{Error, ImageKind, PreparedImage, Project, samples};

fn tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("vect-samples-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample(dir: &Path, tail: &[u8]) -> PreparedImage {
    let img = dir.join(format!("s{}.dmp", tail.len()));
    let mut bytes = b"MDMP".to_vec();
    bytes.extend_from_slice(tail);
    std::fs::write(&img, bytes).unwrap();
    vect_project::prepare_image(&img, None).unwrap()
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() { out.extend(files_in(&p)) } else { out.push(p) }
    }
    out
}

#[test]
fn the_store_path_is_keyed_by_sha256() {
    let sha = [0xabu8; 32];
    let p = samples::store_path(Path::new("X"), &sha);
    let hex = "ab".repeat(32);
    assert_eq!(p, Path::new("X").join("ab").join(format!("{hex}.vectre")));
}

#[test]
fn reopening_a_sample_restores_its_names_and_comments() {
    let dir = tmp_dir("reopen");
    let _g = Guard(dir.clone());
    let image = sample(&dir, b"\0\0");
    let store = samples::store_path(&dir.join("samples"), &image.sha256());
    {
        let p = samples::ensure(&store, &image).unwrap();
        assert!(p.is_sample_store().unwrap());
        let id = p.sample_image_id().unwrap();
        p.rename_function(id, 0x1000, "decrypt_config").unwrap();
        p.set_comment(id, 0x1004, "key schedule").unwrap();
    }
    // Новое «открытие образца»: тот же sha256 — тот же файл.
    let again = samples::store_path(&dir.join("samples"), &image.sha256());
    let p = Project::open_read(&again).unwrap();
    let k = p.sample_knowledge().unwrap();
    assert_eq!(k.names.get(&0x1000).map(String::as_str), Some("decrypt_config"));
    assert_eq!(k.comments.get(&0x1004).map(String::as_str), Some("key schedule"));
    drop(p);
    // `ensure` открывает существующий и не трогает знания.
    let p = samples::ensure(&again, &image).unwrap();
    assert_eq!(p.sample_knowledge().unwrap().names.len(), 1);
    drop(p);
    let leftovers: Vec<_> =
        files_in(&dir).into_iter().filter(|f| f.to_string_lossy().ends_with(".tmp")).collect();
    assert!(leftovers.is_empty(), "no temp files left: {leftovers:?}");
}

#[test]
fn a_store_of_another_sample_is_refused() {
    let dir = tmp_dir("other");
    let _g = Guard(dir.clone());
    let a = sample(&dir, b"\0");
    let b = sample(&dir, b"\0\0\0");
    let store = samples::store_path(&dir.join("samples"), &a.sha256());
    drop(samples::ensure(&store, &a).unwrap());
    match samples::ensure(&store, &b) {
        Err(Error::NotAVectre(msg)) => assert!(msg.contains("another sample"), "{msg}"),
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn two_hosts_creating_one_store_get_one_file() {
    let dir = tmp_dir("race");
    let _g = Guard(dir.clone());
    let image = sample(&dir, b"\0\0");
    let store = samples::store_path(&dir.join("samples"), &image.sha256());
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let (store, image) = (store.clone(), image.clone());
            std::thread::spawn(move || {
                loop {
                    match samples::ensure(&store, &image) {
                        Ok(p) => return p.sample_image_id().unwrap(),
                        Err(e) if e.is_locked() => std::thread::sleep(Duration::from_millis(5)),
                        Err(e) => panic!("{e}"),
                    }
                }
            })
        })
        .collect();
    let ids: Vec<u64> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(ids.iter().all(|&id| id == ids[0]));
    let stores: Vec<_> =
        files_in(&dir.join("samples")).into_iter().filter(|f| f.extension().is_some()).collect();
    assert_eq!(stores, vec![store]);
}

#[test]
fn a_known_image_needs_no_rehash() {
    let p = PreparedImage::known(Path::new(r"C:\x\a.exe"), ImageKind::Pe, [1; 32]).unwrap();
    assert_eq!(p.sha256(), [1; 32]);
    assert_eq!(p.kind(), ImageKind::Pe);
}

/// Ребёнок [`a_killed_writer_loses_no_acknowledged_edit`]: правки подряд,
/// каждая — своя транзакция; после подтверждения — строка `ack N`.
const CHILD_ENV: &str = "VECTRE_SCR1_KILL_CHILD";

#[test]
fn kill_child_writer() {
    let Some(store) = std::env::var_os(CHILD_ENV) else { return };
    let img = PathBuf::from(std::env::var_os("VECTRE_SCR1_KILL_IMAGE").unwrap());
    let image = vect_project::prepare_image(&img, None).unwrap();
    let p = samples::ensure(Path::new(&store), &image).unwrap();
    let id = p.sample_image_id().unwrap();
    for i in 0..u64::MAX {
        if i % 2 == 0 {
            p.rename_function(id, 0x1000 + i, &format!("fn_{i}")).unwrap();
        } else {
            p.set_comment(id, 0x1000 + i, &format!("note {i}")).unwrap();
        }
        println!("ack {i}");
    }
}

/// Приёмка SCR-1: процесс убит (`TerminateProcess` / SIGKILL) посреди
/// потока правок — файл открывается, и каждая правка, о которой процесс
/// успел сказать «записано», на месте.
#[test]
fn a_killed_writer_loses_no_acknowledged_edit() {
    if std::env::var_os(CHILD_ENV).is_some() {
        return;
    }
    let dir = tmp_dir("kill");
    let _g = Guard(dir.clone());
    let image = sample(&dir, b"\0\0");
    let store = samples::store_path(&dir.join("samples"), &image.sha256());
    for round in 0..3u64 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["kill_child_writer", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, &store)
            .env("VECTRE_SCR1_KILL_IMAGE", image.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut acked: Option<u64> = None;
        let want = 40 + round * 37;
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        while acked.is_none_or(|a| a < want) && Instant::now() < deadline {
            let Some(Ok(line)) = lines.next() else { break };
            if let Some(n) = line.strip_prefix("ack ") {
                acked = n.trim().parse().ok();
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let acked = acked.expect("the child acknowledged edits before the kill");
        // Открытие на запись чинит незакрытый файл (как после сбоя).
        let p = Project::open(&store).unwrap();
        let k = p.sample_knowledge().unwrap();
        for i in 0..=acked {
            if i % 2 == 0 {
                assert_eq!(k.names.get(&(0x1000 + i)), Some(&format!("fn_{i}")), "round {round}");
            } else {
                assert_eq!(
                    k.comments.get(&(0x1000 + i)),
                    Some(&format!("note {i}")),
                    "round {round}"
                );
            }
        }
        drop(p);
        let (names, comments) = (k.names.len(), k.comments.len());
        eprintln!(
            "round {round}: killed after ack {acked}; on disk {names} names, {comments} comments"
        );
    }
}
