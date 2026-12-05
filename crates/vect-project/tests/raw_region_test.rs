//! RGN-3: один файл сырого региона — образец: вид `region`, sha256 — ключ
//! региона (байты, база, разрядность, код/данные), ответ — в записи и
//! переживает переоткрытие проекта и перенос в другой проект; ответ без
//! проекта — по sha256 байтов в каталоге хранилищ.

use std::path::PathBuf;

use sha2::{Digest, Sha256};
use vect_image::{RegionParams, forget_region, region_answer, region_identity, remember_region};
use vect_project::{Error, ImageKind, PreparedImage, Project, hash_file, prepare_image, samples};

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vect-project-rgn3-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[test]
fn a_named_region_is_a_sample_keyed_by_its_bytes_and_place() {
    let d = dir("named");
    let bytes = vec![0x90u8; 0x1000];
    let path = d.join("region_0000000006CD0000_00001000_RX.bin");
    std::fs::write(&path, &bytes).unwrap();
    let prepared = prepare_image(&path, None).unwrap();
    let params = RegionParams { base: 0x6CD_0000, bits: 32, code: true };
    assert_eq!(prepared.kind(), ImageKind::Region);
    assert_eq!(prepared.region(), Some(params));
    assert_eq!(prepared.sha256(), region_identity(&sha(&bytes), params));
    assert_eq!(hash_file(&path).unwrap(), prepared.sha256());

    // Те же байты по другой базе — другой образец.
    let moved = d.join("region_0000000007000000_00001000_RX.bin");
    std::fs::write(&moved, &bytes).unwrap();
    assert_ne!(prepare_image(&moved, None).unwrap().sha256(), prepared.sha256());

    let project = d.join("p.vectre");
    let id = Project::create(&project).unwrap().add_prepared(&prepared).unwrap();
    let p = Project::open(&project).unwrap();
    let rec = p.image(id).unwrap().unwrap();
    assert_eq!((rec.kind, rec.region), (ImageKind::Region, Some(params)));
    drop(p);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_unnamed_bin_needs_an_answer_that_the_record_keeps() {
    let d = dir("answer");
    let bytes = b"\x55\x8b\xec\x5d\xc3".repeat(100);
    let path = d.join("piece.bin");
    std::fs::write(&path, &bytes).unwrap();
    match prepare_image(&path, None) {
        Err(Error::RegionNeedsParams { why, file_sha256 }) => {
            assert!(why.contains("RGN0030"), "{why}");
            assert_eq!(file_sha256, sha(&bytes), "the bytes' hash, for the answer lookup");
        }
        other => panic!("{:?}", other.map(|p| p.kind())),
    }
    assert!(hash_file(&path).is_err(), "no key without a base");
    // Не `.bin` — не регион: прежний отказ.
    let txt = d.join("notes.txt");
    std::fs::write(&txt, b"hello").unwrap();
    assert!(matches!(prepare_image(&txt, None), Err(Error::NotAnImage(_))));

    let params = RegionParams { base: 0x1_4000_0000, bits: 64, code: false };
    remember_region(&path, params);
    let prepared = prepare_image(&path, None).unwrap();
    assert_eq!(prepared.sha256(), region_identity(&sha(&bytes), params));
    let project = d.join("p.vectre");
    let id = Project::create(&project).unwrap().add_prepared(&prepared).unwrap();
    // Другой процесс ответа не знает: его приносит запись проекта.
    forget_region(&path);
    let p = Project::open(&project).unwrap();
    let rec = p.images().unwrap().into_iter().find(|r| r.id == id).unwrap();
    assert_eq!(rec.region, Some(params));
    assert_eq!(region_answer(&path), Some(params), "reading the record remembers the answer");
    assert_eq!(hash_file(&path).unwrap(), rec.sha256, "the index stamp sees the same key");

    // Перенос в другой проект — с ответом.
    let bundle = p.export_image(id).unwrap();
    let other = d.join("q.vectre");
    let q = Project::create(&other).unwrap();
    let moved = q.import_image(&bundle).unwrap();
    assert_eq!(q.image(moved).unwrap().unwrap().region, Some(params));
    drop((p, q));
    forget_region(&path);
    let _ = std::fs::remove_dir_all(&d);
}

/// Список образов не трогает путь региона (диск отключён, чужая сеть): ответ
/// записан по тексту пути и служит файлу, когда тот появился.
#[test]
fn a_record_answers_for_a_file_that_appears_after_it_was_read() {
    let d = dir("late");
    let path = d.join("late.bin");
    std::fs::write(&path, [0xC3; 64]).unwrap();
    let params = RegionParams { base: 0x7000_0000, bits: 32, code: true };
    remember_region(&path, params);
    let project = d.join("p.vectre");
    let record = prepare_image(&path, None).unwrap();
    Project::create(&project).unwrap().add_prepared(&record).unwrap();
    forget_region(&path);
    std::fs::remove_file(&path).unwrap();
    Project::open_read(&project).unwrap().images().unwrap();
    std::fs::write(&path, [0xC3; 64]).unwrap();
    assert_eq!(region_answer(&path), Some(params));

    // Без ответа запись региона не пишется: её не прочитать.
    let other = d.join("gone.bin");
    let gone = PreparedImage::known(&other, ImageKind::Region, [3; 32]).unwrap();
    assert!(Project::open(&project).unwrap().add_prepared(&gone).is_err());
    assert_eq!(Project::open(&project).unwrap().images().unwrap().len(), 1);
    forget_region(&path);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_answer_without_a_project_is_kept_by_the_bytes_hash() {
    let d = dir("store");
    let key = sha(b"some bytes");
    assert_eq!(samples::load_region_answer(&d, &key), None);
    let a = RegionParams { base: 0x40_0000, bits: 32, code: true };
    samples::save_region_answer(&d, &key, a).unwrap();
    assert_eq!(samples::load_region_answer(&d, &key), Some(a));
    let b = RegionParams { base: 0x50_0000, bits: 64, code: false };
    samples::save_region_answer(&d, &key, b).unwrap();
    assert_eq!(samples::load_region_answer(&d, &key), Some(b), "a new answer replaces the old");
    std::fs::write(samples::region_answer_path(&d, &key), "garbage").unwrap();
    assert_eq!(samples::load_region_answer(&d, &key), None, "a broken file asks again");
    let _ = std::fs::remove_dir_all(&d);
}
