//! Ворота `cache_versions` (CAS-1, дизайн 2026-10-05 §9.4): дайджест
//! каждого продукта кэша по всему корпусу пинуется в
//! `xtask/cache_digests.txt` вместе с версией продукта.
//!
//! - дайджест сменился, версия нет — провал «подними версию продукта» (в
//!   `vect-db/src/cache/products.rs`): ответ продукта при тех же входах
//!   другой, и сегменты прежних сборок для него — ложь;
//! - версия сменилась — провал «перезапиши пин»: `VECTRE_CACHE_DIGESTS_RECORD=1
//!   cargo test -p vect-db --release --test cache_versions` (причину — в
//!   сообщение коммита).
//!
//! Эпоха включает отпечаток кода анализа (`ANALYZER_BUILD`), поэтому
//! забытая версия кэш этой сборки не портит; ворота делают её видимой —
//! для CAS-2 (общие сегменты между сборками) и как запись «ответ сменился».

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use sha2::{Digest as _, Sha256};
use vect_db::cache::product_digests;
use vect_db::{ANALYSIS_STACK, PRODUCTS, open_path_with_sidecar};

/// Декомпиляций на бинарь — как у `cache_gate`.
const DECOMPILES: usize = 16;

fn pin_path() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../xtask/cache_digests.txt")
}

/// `продукт → (версия, дайджест)` из файла пина.
fn read_pin() -> BTreeMap<String, (u32, String)> {
    let text = std::fs::read_to_string(pin_path()).unwrap_or_default();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some((f.first()?.to_string(), (f.get(1)?.parse().ok()?, f.get(2)?.to_string())))
        })
        .collect()
}

#[test]
fn every_product_digest_is_pinned_with_its_version() {
    let pairs = common::corpus::corpus_pairs();
    if pairs.is_empty() {
        return;
    }
    let now: BTreeMap<String, (u32, String)> = std::thread::Builder::new()
        .stack_size(ANALYSIS_STACK)
        .spawn(move || {
            let mut acc: BTreeMap<&'static str, (u32, Sha256)> = BTreeMap::new();
            for (exe, _) in &pairs {
                let (mut db, img) = open_path_with_sidecar(exe, &vect_image::Cancel::none())
                    .expect("a corpus binary opens");
                db.set_telemetry(false);
                let name = exe.file_name().unwrap().to_string_lossy().into_owned();
                for d in product_digests(&db, img, DECOMPILES) {
                    let e = acc.entry(d.name).or_insert_with(|| (d.version, Sha256::new()));
                    e.1.update(name.as_bytes());
                    e.1.update(d.sha256.as_bytes());
                }
            }
            acc.into_iter()
                .map(|(k, (v, h))| {
                    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                    (k.to_owned(), (v, hex))
                })
                .collect()
        })
        .unwrap()
        .join()
        .unwrap_or_else(|p| std::panic::resume_unwind(p));
    assert_eq!(now.len(), PRODUCTS.len());

    if std::env::var_os("VECTRE_CACHE_DIGESTS_RECORD").is_some() {
        let mut out = vec![
            "# cache_versions: дайджест каждого продукта кэша анализа по корпусу (CAS-1).".to_owned(),
            "# продукт версия sha256 — пишет VECTRE_CACHE_DIGESTS_RECORD=1 cargo test -p vect-db --release --test cache_versions.".to_owned(),
        ];
        out.extend(now.iter().map(|(k, (v, h))| format!("{k} {v} {h}")));
        std::fs::write(pin_path(), out.join("\n") + "\n").expect("write the pin");
        return;
    }
    let pin = read_pin();
    let mut failures = Vec::new();
    for (name, (version, digest)) in &now {
        match pin.get(name) {
            None => failures.push(format!("{name}: not pinned — record the pin")),
            Some((v, d)) if v == version && d != digest => failures.push(format!(
                "{name}: the answer changed but the version is still {v} — raise the product \
                 version in vect-db/src/cache/products.rs, then record the pin"
            )),
            Some((v, d)) if v != version => failures.push(format!(
                "{name}: version {v} -> {version} (digest {}) — record the pin",
                if d == digest { "same" } else { "changed" }
            )),
            Some(_) => {}
        }
    }
    for name in pin.keys().filter(|k| !now.contains_key(*k)) {
        failures.push(format!("{name}: pinned but no longer a product — record the pin"));
    }
    assert!(
        failures.is_empty(),
        "{}\n(VECTRE_CACHE_DIGESTS_RECORD=1 rewrites xtask/cache_digests.txt)",
        failures.join("\n")
    );
}
