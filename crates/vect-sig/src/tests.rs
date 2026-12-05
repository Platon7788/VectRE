//! Сквозные тесты базы на пакетах-фикстурах: импорт, поиск, поколения,
//! уплотнение, порча, отказ пакета.

use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use crate::{
    Body, Family, ImportOptions, Query, Relation, SigDb, compact, import, pack_dirs, verify,
};

pub(crate) fn scratch(name: &str) -> PathBuf {
    let nanos = vect_cas::now_nanos();
    let dir = std::env::temp_dir()
        .join("vect-sig-tests")
        .join(format!("{name}-{}-{nanos:x}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a scratch dir");
    dir
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn zst(b: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(b, ruzstd::encoding::CompressionLevel::Fastest)
}

/// Пакет-фикстура: строки записей (и связи FID) → каталог пакета.
pub(crate) fn write_pack(
    corpus: &Path,
    family: Family,
    id: &str,
    arch: &str,
    binfmt: &str,
    lines: &[String],
    relations: Option<(&[u64], &[u64])>,
) -> PathBuf {
    let dir = corpus.join("packs").join(family.name()).join(id);
    std::fs::create_dir_all(&dir).unwrap();
    let body: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(dir.join("records.jsonl.zst"), zst(body.as_bytes())).unwrap();
    let rel = relations.map_or(serde_json::Value::Null, |(sup, inf)| {
        let text: String = sup
            .iter()
            .map(|k| format!("{{\"kind\":\"superior\",\"key\":\"0x{k:016x}\"}}\n"))
            .chain(
                inf.iter().map(|k| format!("{{\"kind\":\"inferior\",\"key\":\"0x{k:016x}\"}}\n")),
            )
            .collect();
        std::fs::write(dir.join("relations.jsonl.zst"), zst(text.as_bytes())).unwrap();
        serde_json::json!({"file": "relations.jsonl.zst", "superior": sup.len(),
            "inferior": inf.len(), "sha256": sha(text.as_bytes())})
    });
    let bits = if arch == "x64" { 64 } else { 32 };
    let m = serde_json::json!({
        "schema": "vectre-sigpack/2", "pack_id": id, "family": family.name(),
        "record_schema": format!("{}/2", family.name()),
        "target": {"arch": arch, "bits": bits, "endian": "le", "os": "windows",
            "binfmt": binfmt, "abi": "msvc", "env": "user"},
        "library": {"name": id, "version": "1.0", "component": null, "variant": null},
        "toolchain": null,
        "provenance": {"kind": if family == Family::Raw { "built" } else { "imported" }},
        "license": {"spdx": "MIT", "redistributable": family != Family::Raw, "notes": null},
        "content": {"file": "records.jsonl.zst", "records": lines.len(),
            "sha256": sha(body.as_bytes()), "compressed_bytes": 0, "relations": rel},
        "quality": {}, "ext": {}
    });
    std::fs::write(dir.join("manifest.json"), serde_json::to_string_pretty(&m).unwrap()).unwrap();
    dir
}

fn raw_line(name: &str, alias: Option<&str>) -> String {
    let aliases = alias.map_or_else(String::new, |a| format!("\"{a}\""));
    format!(
        r#"{{"name":"{name}","demangled":null,"kind":"function","aliases":[{aliases}],"object":"a.obj","section":".text$mn","size":3,"align":16,"bytes":"kJDD","relocs":[{{"off":0,"size":1,"type":"rel8","target":"x","target_kind":"function"}}],"callees":[],"flags":[]}}"#
    )
}

fn fid_line(name: &str, full: u64, specific: u64) -> String {
    format!(
        r#"{{"name":"{name}","demangled":"d","code_unit_size":10,"full_hash":"0x{full:016x}","specific_hash":"0x{specific:016x}","specific_hash_additional_size":7,"parent_hashes":[],"child_hashes":["0x{full:016x}"],"library":{{"family":"VS","version":"2019","variant":null}},"domain_path":"a.obj","flags":[]}}"#
    )
}

fn flirt_line(name: &str) -> String {
    format!(
        r#"{{"name":"{name}","demangled":null,"pattern":"8b..","pattern_len":2,"crc_len":0,"crc16":"0x0000","total_len":2,"tail":[],"publics":[{{"name":"{name}","off":0}}],"refs":[],"flags":[]}}"#
    )
}

fn bnsig_line(name: &str) -> String {
    format!(
        r#"{{"name":"{name}","demangled":null,"pattern":"8b00","mask":"ff00","pattern_offset":0,"callees":[],"is_bridge":false,"flags":[]}}"#
    )
}

/// Корпус из четырёх семейств, x64 и x86, плюс пакет ELF.
fn corpus(root: &Path) -> PathBuf {
    let c = root.join("corpus");
    // FID: 3000 записей (несколько блоков записей и индекса), общий full у
    // каждой десятой (серии в индексе).
    let fid: Vec<String> = (0..3000u64)
        .map(|i| fid_line(&format!("?f{i}@@YAXXZ"), if i % 10 == 0 { 0xabc } else { i << 20 }, i))
        .collect();
    write_pack(
        &c,
        Family::GhidraFid,
        "fid-a-windows-x64",
        "x64",
        "pe",
        &fid,
        Some((&[1, 5], &[9])),
    );
    write_pack(
        &c,
        Family::Raw,
        "zlib-windows-x64",
        "x64",
        "pe",
        &[raw_line("inflate", Some("inflate_alias")), raw_line("deflate", None)],
        None,
    );
    write_pack(
        &c,
        Family::Raw,
        "zlib-windows-x86",
        "x86",
        "pe",
        &[raw_line("_inflate", None)],
        None,
    );
    write_pack(
        &c,
        Family::Flirt,
        "flirt-windows-x86",
        "x86",
        "pe",
        &[flirt_line("PowerOf10")],
        None,
    );
    write_pack(&c, Family::Bnsig, "bnsig-windows-x86", "x86", "pe", &[bnsig_line("FTC_New")], None);
    write_pack(&c, Family::Raw, "zlib-linux-x64", "x64", "elf", &[raw_line("inflate", None)], None);
    c
}

#[test]
fn an_imported_corpus_answers_by_name_and_fid_hashes_and_verifies() {
    let root = scratch("import");
    let c = corpus(&root);
    let db = root.join("sigdb");
    let rep = import(&db, &c, &ImportOptions::default()).unwrap();
    assert_eq!((rep.seen, rep.off_target, rep.imported, rep.records), (6, 1, 5, 3005));
    assert!(rep.refused.is_empty(), "{:?}", rep.refused);
    assert_eq!(rep.generation, 1);
    // x64: fid, raw; x86: raw, flirt, bnsig.
    assert_eq!(rep.segments.len(), 5);

    let s = SigDb::open(&db).unwrap();
    assert!(s.warnings().is_empty());
    assert_eq!(s.records(), 3005);
    let found = s.find(Some("x64"), Query::Name("inflate_alias"));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].record.name, "inflate");
    let pack = s.pack(found[0].hit, &found[0].record).unwrap();
    assert_eq!(
        (pack.id.as_str(), pack.provenance.as_str(), pack.redistributable),
        ("zlib-windows-x64", "built", false)
    );
    assert!(s.find(Some("x86"), Query::Name("inflate")).is_empty());
    assert_eq!(s.find(None, Query::Name("PowerOf10")).len(), 1);
    assert_eq!(s.find(None, Query::Name("FTC_New")).len(), 1);

    let series = s.find(Some("x64"), Query::FidFull(0xabc));
    assert_eq!(series.len(), 300);
    assert!(
        series.iter().all(|f| matches!(f.record.body, Body::GhidraFid { full_hash: 0xabc, .. }))
    );
    let hits = s.hits(Some("x64"), Query::FidFull(0xabc));
    assert_eq!(hits.len(), 300);
    assert_eq!(s.records_at(&hits), series);
    assert!(s.hits(Some("x86"), Query::FidFull(0xabc)).is_empty());
    let one = s.find(Some("x64"), Query::FidSpecific(1234));
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].record.name, "?f1234@@YAXXZ");
    assert!(s.find(Some("x64"), Query::FidFull(0xdead)).is_empty());
    assert!(s.has_relation(Some("x64"), Relation::Superior, 5));
    assert!(!s.has_relation(Some("x64"), Relation::Superior, 9));
    assert!(s.has_relation(None, Relation::Inferior, 9));

    let v = verify(&db).unwrap();
    assert_eq!((v.records, v.unindexed, v.warnings.len()), (3005, 0, 0));

    // Всё, что лежит в корпусе, равно тому, что отдаёт база (по порядку).
    for dir in pack_dirs(&c).iter().filter(|d| !d.ends_with("zlib-linux-x64")) {
        let p = crate::Pack::open(dir).unwrap();
        for rec in p.records(0).unwrap() {
            let got = s.find(Some(&p.info.arch), Query::Name(&rec.name));
            assert!(
                got.iter().any(|f| f.record.body == rec.body && f.record.flags == rec.flags),
                "{}",
                rec.name
            );
        }
    }

    // Всех целей — и ELF.
    let all =
        import(&db, &c, &ImportOptions { all_targets: true, ..ImportOptions::default() }).unwrap();
    assert_eq!((all.imported, all.already, all.generation), (1, 5, 2));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_new_pack_is_a_new_generation_that_an_open_reader_refreshes_into_and_compact_merges() {
    let root = scratch("generation");
    let c = corpus(&root);
    let db = root.join("sigdb");
    import(&db, &c, &ImportOptions::default()).unwrap();
    let mut reader = SigDb::open(&db).unwrap();
    assert_eq!(import(&db, &c, &ImportOptions::default()).unwrap().imported, 0);
    assert!(!reader.refresh().unwrap());

    write_pack(
        &c,
        Family::Raw,
        "zstd-windows-x64",
        "x64",
        "pe",
        &[raw_line("ZSTD_compress", None)],
        None,
    );
    let rep = import(&db, &c, &ImportOptions::default()).unwrap();
    assert_eq!((rep.imported, rep.generation), (1, 2));
    assert!(reader.find(None, Query::Name("ZSTD_compress")).is_empty());
    assert!(reader.refresh().unwrap());
    assert_eq!(reader.find(None, Query::Name("ZSTD_compress")).len(), 1);
    assert_eq!(reader.segments().len(), 6);

    let before: Vec<_> = ["inflate", "ZSTD_compress", "deflate"]
        .iter()
        .map(|n| reader.find(Some("x64"), Query::Name(n))[0].record.clone())
        .collect();
    let cr = compact(&db).unwrap();
    assert_eq!((cr.merged, cr.into, cr.generation), (2, 1, 3));
    assert!(reader.refresh().unwrap());
    assert_eq!(reader.segments().len(), 5);
    let after: Vec<_> = ["inflate", "ZSTD_compress", "deflate"]
        .iter()
        .map(|n| reader.find(Some("x64"), Query::Name(n))[0].clone())
        .collect();
    for (b, a) in before.iter().zip(&after) {
        assert_eq!((&b.name, &b.body), (&a.record.name, &a.record.body));
    }
    let packs =
        after.iter().map(|f| reader.pack(f.hit, &f.record).unwrap().id.clone()).collect::<Vec<_>>();
    assert_eq!(packs, ["zlib-windows-x64", "zstd-windows-x64", "zlib-windows-x64"]);
    assert_eq!(verify(&db).unwrap().unindexed, 0);
    // Слитые сегменты удалены с диска, в каталоге — только манифест,
    // замок и сегменты манифеста.
    let files = std::fs::read_dir(&db).unwrap().count();
    assert_eq!(files, 2 + reader.segments().len());

    let rb = import(&db, &c, &ImportOptions { rebuild: true, ..ImportOptions::default() }).unwrap();
    assert_eq!((rb.imported, rb.generation), (6, 4));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_damaged_pack_is_refused_and_the_rest_imports() {
    let root = scratch("refused");
    let c = corpus(&root);
    let bad =
        write_pack(&c, Family::Raw, "bad-windows-x64", "x64", "pe", &[raw_line("bad", None)], None);
    let m = std::fs::read_to_string(bad.join("manifest.json")).unwrap();
    std::fs::write(bad.join("manifest.json"), m.replace("\"records\": 1", "\"records\": 2"))
        .unwrap();
    let odd = write_pack(
        &c,
        Family::Raw,
        "odd-windows-x64",
        "x64",
        "pe",
        &[raw_line("odd", None).replace("\"flags\"", "\"new\":1,\"flags\"")],
        None,
    );
    let db = root.join("sigdb");
    let rep = import(&db, &c, &ImportOptions::default()).unwrap();
    assert_eq!(rep.imported, 5);
    let why: Vec<_> = rep.refused.iter().map(|(d, w)| (d.clone(), w.clone())).collect();
    assert_eq!(why.len(), 2, "{why:?}");
    assert!(why.iter().any(|(d, w)| d == &bad && w.contains("1 lines, 2 in manifest")));
    assert!(why.iter().any(|(d, w)| d == &odd && w.contains("new")));
    let s = SigDb::open(&db).unwrap();
    assert!(s.find(None, Query::Name("bad")).is_empty());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_flipped_byte_skips_its_segment_or_fails_its_read_never_a_wrong_answer() {
    let root = scratch("corrupt");
    let c = corpus(&root);
    let db = root.join("sigdb");
    import(&db, &c, &ImportOptions::default()).unwrap();
    let m = crate::Manifest::read(&db).unwrap();
    let fid = m.segments.iter().find(|s| s.family == "ghidra-fid").unwrap();
    let path = db.join(&fid.file);
    let clean = std::fs::read(&path).unwrap();
    let truth = SigDb::open(&db).unwrap().find(Some("x64"), Query::FidFull(0xabc));
    let mut wrong = 0;
    for i in (0..clean.len()).step_by((clean.len() / 300).max(1)) {
        let mut b = clean.clone();
        b[i] ^= 0x40;
        std::fs::write(&path, &b).unwrap();
        let s = SigDb::open(&db).unwrap();
        // Другие сегменты отвечают всегда.
        assert_eq!(s.find(Some("x64"), Query::Name("deflate")).len(), 1);
        // Порченый сегмент — пропуск при открытии или при чтении: пусто,
        // но не другой ответ.
        let got = s.find(Some("x64"), Query::FidFull(0xabc));
        wrong += usize::from(!got.is_empty() && got != truth);
    }
    assert_eq!(wrong, 0);
    std::fs::write(&path, &clean).unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn readers_on_other_threads_never_fail_while_the_writer_publishes() {
    let root = scratch("readers");
    let c = corpus(&root);
    let db = root.join("sigdb");
    import(&db, &c, &ImportOptions::default()).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let readers: Vec<_> = (0..3)
            .map(|_| {
                s.spawn(|| {
                    let mut db_r = SigDb::open(&db).unwrap();
                    let mut rounds = 0;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        db_r.refresh().unwrap();
                        assert!(db_r.warnings().is_empty(), "{:?}", db_r.warnings());
                        assert_eq!(db_r.find(Some("x64"), Query::Name("inflate")).len(), 1);
                        rounds += 1;
                    }
                    rounds
                })
            })
            .collect();
        for i in 0..6 {
            write_pack(
                &c,
                Family::Raw,
                &format!("p{i}-windows-x64"),
                "x64",
                "pe",
                &[raw_line(&format!("n{i}"), None)],
                None,
            );
            import(&db, &c, &ImportOptions::default()).unwrap();
            if i % 2 == 1 {
                compact(&db).unwrap();
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for r in readers {
            assert!(r.join().unwrap() > 0);
        }
    });
    std::fs::remove_dir_all(&root).unwrap();
}

/// Имена файлов в манифестах выбрал автор пакета или базы. Манифест здесь —
/// только текст: на диск такой не пишется.
#[test]
fn a_manifest_names_files_of_its_own_folder_only() {
    let dir = Path::new(r"C:\received");
    let pack = |records: &str, relations: &str, arch: &str| {
        let text = serde_json::json!({
            "schema": "vectre-sigpack/2", "pack_id": "p", "family": "raw", "record_schema": "raw/2",
            "target": {"arch": arch, "bits": 64, "endian": "le", "os": "windows", "binfmt": "pe"},
            "library": {"name": "p"}, "provenance": {"kind": "built"},
            "license": {"spdx": "MIT", "redistributable": true},
            "content": {"file": records, "records": 1, "sha256": "",
                "relations": {"file": relations, "sha256": ""}}
        });
        crate::pack::Pack::parse(dir, &text.to_string()).map(drop).map_err(|e| e.to_string())
    };
    let base = |file: &str| {
        let text = serde_json::json!({
            "schema": crate::manifest::SCHEMA, "generation": 1,
            "segments": [{"file": file, "family": "raw", "arch": "x64", "endian": "le", "bits": 64,
                "records": 1, "bytes": 1, "epoch": "", "format_ver": 1, "norm_ver": 1,
                "priority": 1, "redistributable": true, "packs": []}]
        });
        crate::Manifest::parse(dir, &text.to_string()).map(drop).map_err(|e| e.to_string())
    };
    assert_eq!(pack("a.zst", "b.zst", "x64"), Ok(()));
    assert_eq!(base("a.vsig"), Ok(()));
    for bad in [r"\\host\share\a.vsig", "//host/a.vsig", r"C:\a.vsig", r"..\a.vsig", "a.vsig:s"] {
        assert!(pack(bad, "b.zst", "x64").is_err(), "records {bad}");
        assert!(pack("a.zst", bad, "x64").is_err(), "relations {bad}");
        assert!(pack("a.zst", "b.zst", bad).is_err(), "arch {bad}");
        assert!(base(bad).is_err(), "segment {bad}");
    }
    assert!(base("manifest.json").is_err(), "only segments are read and deleted");
}

/// База с сегментами `raw` архитектуры `arch` под именами `files`.
fn received(root: &Path, arch: &str, files: &[&str], generation: u64) -> PathBuf {
    let db = root.join("sigdb");
    std::fs::create_dir_all(&db).unwrap();
    let segments = files.iter().enumerate().map(|(n, file)| {
        let pack = write_pack(
            &root.join(format!("p{n}")),
            Family::Raw,
            &format!("pack-{n}"),
            "x64",
            "pe",
            &[raw_line(&format!("f{n}"), None)],
            None,
        );
        let pack = crate::Pack::open(&pack).unwrap();
        let path = db.join(file);
        let mut b = crate::build::Builder::new(&path, Family::Raw, arch, "le", 64).unwrap();
        b.add_pack(pack.info.clone());
        for record in pack.records(0).unwrap() {
            b.push(&record).unwrap();
        }
        crate::import::entry((*file).to_owned(), &b.finish().unwrap().unwrap())
    });
    let manifest =
        crate::Manifest { generation, segments: segments.collect(), ..Default::default() };
    manifest.write(&db).unwrap();
    db
}

/// Архитектура сегмента присланной базы стоит в имени нового: слияние не
/// выходит из папки базы.
#[test]
fn merging_a_received_database_writes_in_its_folder_only() {
    let root = scratch("received-arch");
    let db = received(&root, r"..\out", &["a.vsig", "b.vsig"], 1);
    let refused = compact(&db).map(drop).unwrap_err().to_string();
    let outside: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("out"))
        .collect();
    assert!(refused.contains("is not the name of a segment") && outside.is_empty(), "{refused}");
    std::fs::remove_dir_all(&root).unwrap();
}

/// Присланный манифест называет сегмент другими буквами или именем, которое
/// займёт следующий импорт: живой сегмент остаётся.
#[test]
fn an_import_keeps_every_listed_segment_of_a_received_database() {
    let root = scratch("received-names");
    let db = received(&root, "x64", &["x64-raw-G2-1.vsig", "other.vsig"], 1);
    std::fs::rename(db.join("other.vsig"), db.join("OTHER.vsig")).unwrap();
    import(&db, &corpus(&root), &ImportOptions::default()).unwrap();
    let s = SigDb::open(&db).unwrap();
    assert!(s.warnings().is_empty(), "{:?}", s.warnings());
    for name in ["f0", "f1", "inflate"] {
        assert_eq!(s.find(Some("x64"), Query::Name(name)).len(), 1, "{name}");
    }
    drop(s);
    let mut twice = crate::Manifest::read(&db).unwrap();
    let mut again = twice.segments[0].clone();
    again.file = again.file.to_ascii_uppercase().replace(".VSIG", ".vsig");
    twice.segments.push(again);
    twice.write(&db).unwrap();
    assert!(crate::Manifest::read(&db).unwrap_err().to_string().contains("listed twice"));
    std::fs::remove_dir_all(&root).unwrap();

    let root = scratch("received-generation");
    let db = received(&root, "x64", &["a.vsig"], u64::MAX);
    let refused = import(&db, &corpus(&root), &ImportOptions::default()).map(drop);
    assert!(refused.unwrap_err().to_string().contains("is the last one"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[cfg(windows)]
#[path = "../../vect-perf/tests/common/odd_link.rs"]
mod odd_link;

/// На место `at` — ссылка, которую правило не пропускает; сам файл или папка —
/// рядом с `root`.
#[cfg(windows)]
fn replace_with_link(root: &Path, at: &Path) -> bool {
    let real = root.join("moved");
    std::fs::rename(at, &real).unwrap();
    odd_link::odd_link(&real, at)
}

/// Корпус могли прислать: по ссылке из него не идут ни за папкой, ни за
/// манифестом, ни за записями пакета.
#[cfg(windows)]
#[test]
fn a_link_out_of_a_received_corpus_is_not_followed() {
    let levels = ["packs", "packs/raw", "packs/raw/p", "packs/raw/p/manifest.json"];
    for (n, level) in levels.into_iter().enumerate() {
        let root = scratch(&format!("corpus-link-{n}"));
        let c = root.join("corpus");
        let pack = write_pack(&c, Family::Raw, "p", "x64", "pe", &[raw_line("f", None)], None);
        assert_eq!(pack_dirs(&c), std::slice::from_ref(&pack));
        if !replace_with_link(&root, &c.join(level)) {
            return;
        }
        assert!(pack_dirs(&c).is_empty(), "{level}");
        // Папка самого пакета: её назвал пользователь, манифест — нет.
        assert!(level != levels[3] || pack_dirs(&pack).is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
    let root = scratch("records-link");
    let pack = write_pack(&root, Family::Raw, "p", "x64", "pe", &[raw_line("f", None)], None);
    assert!(replace_with_link(&root, &pack.join("records.jsonl.zst")));
    assert!(crate::Pack::open(&pack).unwrap().records(0).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

/// То же для базы: её манифест, замок и сегменты.
#[cfg(windows)]
#[test]
fn a_link_out_of_a_received_database_is_not_followed() {
    for file in ["a.vsig", "manifest.json", ".lock"] {
        let root = scratch("database-link");
        let db = received(&root, "x64", &["a.vsig"], 1);
        std::fs::write(db.join(".lock"), b"").unwrap();
        assert!(SigDb::open(&db).unwrap().warnings().is_empty());
        if !replace_with_link(&root, &db.join(file)) {
            return;
        }
        let refused = match file {
            "a.vsig" => SigDb::open(&db).unwrap().warnings().first().map(|w| w.why.clone()),
            "manifest.json" => crate::Manifest::read(&db).err().map(|e| e.to_string()),
            _ => crate::manifest::WriterLock::acquire(&db).err().map(|e| e.to_string()),
        };
        assert!(refused.is_some_and(|why| why.contains("file of this folder")), "{file}");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
