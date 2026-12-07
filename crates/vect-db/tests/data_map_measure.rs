//! F21: цена карты данных модуля (rdex K3, FACTS 21) в VectRE — запрос
//! `vect_db::module_data_types` на большом дампе владельца: время на модуль,
//! строк проекции, оценка памяти проекции, пик частной памяти процесса;
//! строки диагностики карты по кодам (среди них `PE0262` — захваченный
//! модуль расходится с файлом на диске).
//!
//! ```text
//! cargo xtask measure data_map_measure
//! VECTRE_DATAMAP_DUMP=<путь .dmp> VECTRE_DATAMAP_MODULES=all|<имя,имя…>
//! ```
//!
//! Дамп — ключ `VECTRE_DATAMAP_DUMP` (`vect_image::test_input::local_input`;
//! у владельца — `L2.bin_2268_state.dmp` L2Reborn, 1,5 ГиБ, дамп, на котором
//! мерил rdex в HANDOFF); модули по умолчанию — `L2.bin`, `Engine.dll`,
//! `Core.dll` и самый большой модуль дампа. Замер, не гейт: числа — в
//! отчёте пачки и чекпоинте. Дамп только читается.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

use vect_db::{ModuleBase, module_data_types};
use vect_perf::{CpuSource, PhaseMeter};

/// Байт проекции: строки и их текст (оценка снизу: без хвостов ёмкости).
fn projection_bytes(t: &vect_db::DataTypes) -> usize {
    let text: usize = t
        .rows
        .iter()
        .map(|r| {
            r.tier.len()
                + r.proof.len()
                + r.ty.as_ref().map_or(0, String::len)
                + r.name.as_ref().map_or(0, String::len)
        })
        .sum();
    t.rows.len() * (size_of::<vect_db::DataTypeRow>() + 4) + text
}

#[test]
#[ignore = "measurement on the owner's dump: cargo xtask measure data_map_measure"]
fn data_map_cost_on_a_large_dump() {
    let Some(path) =
        vect_image::test_input::local_input_or_missing("VECTRE_DATAMAP_DUMP", "process dump")
    else {
        return;
    };
    let path = PathBuf::from(path);
    if !vect_image::test_input::present(&path) {
        return;
    }
    let total = PhaseMeter::start(CpuSource::Process);
    let t = Instant::now();
    let (db, img) = vect_db::open_path(&path).expect("the dump opens");
    let opened = t.elapsed();
    let t = Instant::now();
    let set = vect_db::dump_module_set(&db, img);
    let set_ms = t.elapsed().as_millis();
    let set_len = set.as_ref().map(|r| r.as_ref().map_or(0, |s| s.modules.len()));
    eprintln!(
        "DATAMAP open {:.2} s, module set {set_ms} ms ({set_len:?} modules)",
        opened.as_secs_f64()
    );
    let image = img.parsed(&db);
    let modules: Vec<(String, u64, u64)> = image
        .modules()
        .iter()
        .map(|m| {
            let name = m.name.rsplit_once(['/', '\\']).map_or(m.name.as_str(), |(_, n)| n);
            (name.to_owned(), m.base, m.size)
        })
        .collect();
    let wanted = std::env::var("VECTRE_DATAMAP_MODULES").unwrap_or_default();
    let largest = modules.iter().max_by_key(|m| m.2).map(|m| m.0.clone()).unwrap_or_default();
    let pick: Vec<&(String, u64, u64)> = if wanted == "all" {
        modules.iter().collect()
    } else {
        let names: Vec<String> = if wanted.is_empty() {
            vec!["L2.bin".into(), "Engine.dll".into(), "Core.dll".into(), largest]
        } else {
            wanted.split(',').map(str::to_owned).collect()
        };
        names.iter().filter_map(|n| modules.iter().find(|m| m.0.eq_ignore_ascii_case(n))).collect()
    };
    let mut codes: BTreeMap<String, usize> = BTreeMap::new();
    let mut held = 0usize;
    let mut slowest = (0u128, String::new());
    for (name, base, size) in pick {
        let before = vect_perf::governor::private_now().unwrap_or(0);
        let phase = PhaseMeter::start(CpuSource::Thread);
        let t = Instant::now();
        let types = module_data_types(&db, img, ModuleBase::new(&db, *base));
        let ms = t.elapsed().as_millis();
        let peak = phase.finish().peak_private.unwrap_or(0).saturating_sub(before);
        let bytes = projection_bytes(types);
        held += bytes;
        if ms > slowest.0 {
            slowest = (ms, name.clone());
        }
        let mut here: BTreeMap<String, usize> = BTreeMap::new();
        for line in &types.diagnostics {
            let code = line
                .split(": ")
                .find(|p| {
                    p.len() == 6
                        && p.starts_with("PE")
                        && p[2..].bytes().all(|c| c.is_ascii_digit())
                })
                .unwrap_or("-");
            *here.entry(code.to_owned()).or_default() += 1;
            *codes.entry(code.to_owned()).or_default() += 1;
        }
        eprintln!(
            "DATAMAP {name:<24} {:>7.1} MiB  door {:<11} {ms:>7} ms  rows {:>8}  projection {:>6.1} MiB  phase peak +{} MiB  {}  codes {here:?}",
            *size as f64 / 1048576.0,
            types.door.unwrap_or("-"),
            types.rows.len(),
            bytes as f64 / 1048576.0,
            peak >> 20,
            types.status,
        );
        for line in types.diagnostics.iter().filter(|l| l.contains("PE0262")) {
            eprintln!("DATAMAP   {line}");
        }
    }
    let m = total.finish();
    eprintln!(
        "DATAMAP total {:.1} s, process peak private {} MiB, projections held {:.1} MiB, slowest {} ({} ms), codes {codes:?}",
        m.wall.as_secs_f64(),
        m.peak_private.unwrap_or(0) >> 20,
        held as f64 / 1048576.0,
        slowest.1,
        slowest.0,
    );
}
