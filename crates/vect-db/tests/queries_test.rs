//! Запросы против ядер, позванных напрямую.
//!
//! Реальные образы — как в `pages_test`: тест пропускается, если файла нет на
//! хосте. 64-битный notepad даёт `.pdata`-границы, 32-битный — нет; оба режима
//! проходят одним и тем же набором. Смысл набора — один: запрос отдаёт ровно
//! то, что отдало бы ядро над `Image` с теми же входами, — по `PartialEq`, а не
//! по счётчикам; и второй вызов запроса берётся из кэша, а не считается заново.

use vect_analysis::{build_ssa, discover_functions, lift_function, recover_cfg, run_passes};
use vect_db::queries::{Function, cfg, function_bounds, functions, vir_low, vir_ssa, vir_ssa_raw};
use vect_db::{Database, ImageInput, open};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

const IMAGES: &[&str] = &[r"C:\Windows\System32\notepad.exe", r"C:\Windows\SysWOW64\notepad.exe"];

/// Сколько первых функций сверять по CFG, VIR-Low и SSA.
const SAMPLE: usize = 50;

fn each_image(mut check: impl FnMut(&str, Database, ImageInput)) {
    for path in IMAGES {
        if !std::path::Path::new(path).exists() {
            eprintln!("skipping {path}: not present on this host");
            continue;
        }
        let (db, img) = open(&std::fs::read(path).unwrap()).unwrap();
        check(path, db, img);
    }
}

/// Входы ядер, построенные так же, как их строит `vect-cli` (и запросы).
struct Direct {
    dis: Disassembler,
    seeds: Vec<u64>,
    bounds: Vec<(u64, u64)>,
}

impl Direct {
    fn of(image: &Image) -> Self {
        let dis = Disassembler::new(image.bits()).unwrap();
        let bounds = image.function_bounds().iter().map(|b| (b.start, b.end)).collect();
        let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
        seeds.extend(image.entry_point());
        Self { dis, seeds, bounds }
    }

    fn limit(&self, entry: u64) -> Option<u64> {
        self.bounds.iter().find(|(b, _)| *b == entry).map(|(_, e)| *e)
    }
}

#[test]
fn functions_and_bounds_agree_with_the_cores() {
    each_image(|path, db, img| {
        let image: &Image = img.parsed(&db);
        let direct = Direct::of(image);
        assert_eq!(function_bounds(&db, img), &direct.bounds, "{path}");
        let expected = discover_functions(image, &direct.dis, &direct.seeds, &direct.bounds);
        assert!(!expected.is_empty(), "{path}: no functions found");
        assert_eq!(functions(&db, img), &expected, "{path}");
    });
}

#[test]
fn cfg_vir_low_and_vir_ssa_agree_with_the_cores_on_the_first_functions() {
    each_image(|path, db, img| {
        let image: &Image = img.parsed(&db);
        let direct = Direct::of(image);
        let lifter = X86Lifter::new(image.bits());
        let started = std::time::Instant::now();
        let sample: Vec<u64> = functions(&db, img).iter().copied().take(SAMPLE).collect();
        assert_eq!(sample.len(), SAMPLE, "{path}");
        let mut ssa_ok = 0usize;
        for entry in sample {
            let f = Function::new(&db, entry);
            let expected_cfg = recover_cfg(image, &direct.dis, entry, direct.limit(entry));
            assert_eq!(cfg(&db, img, f), &expected_cfg, "{path}: cfg of {entry:#x}");
            let expected_low = lift_function(image, &direct.dis, &expected_cfg, &lifter);
            assert_eq!(vir_low(&db, img, f), &expected_low, "{path}: vir_low of {entry:#x}");
            let expected_raw = build_ssa(&expected_low, &expected_cfg, &lifter.layout());
            assert_eq!(
                vir_ssa_raw(&db, img, f),
                &expected_raw,
                "{path}: vir_ssa_raw of {entry:#x}"
            );
            let expected_ssa = expected_raw.map(|mut ssa| {
                run_passes(&mut ssa);
                ssa
            });
            assert_eq!(vir_ssa(&db, img, f), &expected_ssa, "{path}: vir_ssa of {entry:#x}");
            ssa_ok += usize::from(expected_ssa.is_ok());
        }
        eprintln!("{path}: {SAMPLE} functions, {ssa_ok} with SSA, in {:?}", started.elapsed());
    });
}

#[test]
fn a_second_call_is_served_from_the_cache() {
    each_image(|path, db, img| {
        let entry = functions(&db, img)[0];
        let f = Function::new(&db, entry);
        vir_ssa(&db, img, f);
        let first = db.take_executed();
        assert!(first.iter().any(|n| n.starts_with("vir_ssa(")), "{path}: {first:?}");
        vir_ssa(&db, img, f);
        let second = db.take_executed();
        assert!(second.is_empty(), "{path}: recomputed {second:?}");
    });
}

#[test]
fn a_function_is_interned_by_its_entry() {
    each_image(|path, db, img| {
        let entry = functions(&db, img)[0];
        assert_eq!(Function::new(&db, entry), Function::new(&db, entry), "{path}");
        assert_ne!(Function::new(&db, entry), Function::new(&db, entry + 1), "{path}");
        assert_eq!(Function::new(&db, entry).entry(&db), entry, "{path}");
    });
}
