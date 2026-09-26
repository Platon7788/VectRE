//! Путь `vect-db`: открыть образ (PE из байтов или сгенерированный дамп по
//! пути), discovery, CFG первых функций, раскладка данных листинга
//! (`pointer_relocations`, `data_pointer_refs`, `section_index`,
//! `layout_near`).
//!
//! Бюджет: вход — не больше [`MAX_INPUT`] байт (discovery большого образа —
//! секунды, фаззер ждал бы их на каждом входе), CFG — первых
//! [`CFG_FUNCTIONS`] функций, раскладка — у первых адресов. Запуск —
//! с `-timeout` и `-rss_limit_mb` (`cargo xtask fuzz`): вход, на котором
//! этот бюджет не укладывается во время, — находка, а не шум.

#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use vect_db::queries::{Function, cfg, functions};

const MAX_INPUT: usize = 256 << 10;
const CFG_FUNCTIONS: usize = 8;

fn scratch() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::temp_dir().join(format!("vect-image-fuzz-db-{}.dmp", std::process::id()))
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let opened = match data.split_first() {
        Some((&0xD0, rest)) => {
            let Ok(dump) = vect_image_fuzz::many_regions_dump(&mut Unstructured::new(rest)) else {
                return;
            };
            if std::fs::write(scratch(), &dump).is_err() {
                return;
            }
            vect_db::open_path(scratch())
        }
        _ => vect_db::open(data),
    };
    let Ok((db, img)) = opened else { return };
    let found = functions(&db, img);
    for &f in found.iter().take(CFG_FUNCTIONS) {
        let _ = cfg(&db, img, Function::new(&db, f)).len();
    }
    let _ = vect_db::pointer_relocations(&db, img).sites.len();
    let _ = vect_db::data_pointer_refs(&db, img);
    let index = vect_db::section_index(&db, img);
    for s in index.iter().take(4) {
        let _ = vect_db::section_at(index, s.start);
        let _ = vect_db::layout_near(&db, img, s.start).map(|l| l.all().len());
    }
    if let Some(&f) = found.first() {
        let _ = vect_db::layout_near(&db, img, f);
    }
    drop(db);
});
