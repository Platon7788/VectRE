//! R8: долгие чтения образа останавливаются пробой [`Cancel`] — отказом
//! [`ImageError::Cancelled`] / [`Cancelled`], не частичным результатом; без
//! пробы (и с пробой, которая молчит) — тот же образ, что у двери без
//! опций.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::minidump::*;
use vect_image::{Cancel, Cancelled, Image, ImageError};

fn corpus(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    if path.is_file() {
        Some(path)
    } else {
        vect_image::test_input::missing(format_args!("{} is not built", path.display()));
        None
    }
}

/// Проба, считающая вопросы; с `fire_at` — «стоп» начиная с этого вопроса
/// (1 — первый).
fn counting(fire_at: Option<usize>) -> (Cancel, Arc<AtomicUsize>) {
    let asks = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&asks);
    let cancel = Cancel::with_probe(Arc::new(move || {
        let n = seen.fetch_add(1, Ordering::Relaxed) + 1;
        fire_at.is_some_and(|at| n >= at)
    }));
    (cancel, asks)
}

/// Всё, что открытие PE читает через двери rdex с пробой.
fn facts_of(image: &Image) -> String {
    format!(
        "{:?}\n{:?}\n{:?}\n{:?}",
        image.seed_entries(),
        image.exports_slice(),
        image.function_bounds_slice(),
        image.diagnostics()
    )
}

#[test]
fn a_silent_probe_opens_the_same_image_and_is_asked_inside_rdex() {
    // lua-x64-O2: `.pdata` есть — таблицы указателей и scope/C++-семена идут.
    let Some(path) = corpus("lua-x64-O2.exe") else { return };
    let plain = Image::open_path(&path).expect("open");
    let (cancel, _) = counting(None);
    let probed = Image::open_path_with(&path, &cancel).expect("a silent probe cancels nothing");
    // CAS-1b: семена читаются лениво — тоже с пробой, и та же проба молчит.
    let (cancel, asks) = counting(None);
    let seeds = probed.seed_entries_with(&cancel).expect("a silent probe").to_vec();
    assert_eq!(seeds, plain.seed_entries(), "no probe, no change (R8 contract 1)");
    assert_eq!(facts_of(&plain), facts_of(&probed), "no probe, no change (R8 contract 1)");
    // Наших проверок между шагами — две; остальное спрашивает rdex.
    assert!(asks.load(Ordering::Relaxed) > 10, "rdex asked {} times", asks.load(Ordering::Relaxed));
}

#[test]
fn a_probe_raised_mid_open_refuses_the_whole_open() {
    let Some(path) = corpus("lua-x64-O2.exe") else { return };
    // Открытие: стоп на первом же вопросе — отказ целиком.
    let (cancel, _) = counting(Some(1));
    assert!(matches!(Image::open_path_with(&path, &cancel), Err(ImageError::Cancelled)));
    // Семена (CAS-1b, лениво): стоп на каждом вопросе, от первого до
    // последнего, — только отказ или все семена (стоп после конца работы —
    // не ошибка, контракт 3), никогда — часть семян; отказ не запоминается.
    let full = facts_of(&Image::open_path(&path).expect("open"));
    let (cancel, asks) = counting(None);
    Image::open_path(&path).expect("open").seed_entries_with(&cancel).expect("silent");
    let total = asks.load(Ordering::Relaxed);
    let mut refused = 0;
    for at in [1, 2, 3, total / 2, total.saturating_sub(1).max(1), total] {
        let image = Image::open_path(&path).expect("open");
        let (cancel, _) = counting(Some(at));
        if image.seed_entries_with(&cancel) == Err(Cancelled) {
            refused += 1;
        }
        assert_eq!(facts_of(&image), full, "stop at ask {at} of {total}");
    }
    assert!(refused >= 4, "a stop before the last ask refuses the seeds ({refused} of 6)");
    assert_eq!(ImageError::Cancelled.to_string(), "opening was cancelled");
}

/// R17.2: типы модуля — без карты функций; отмена — отказ, а не «типы без
/// vtable'ов».
#[test]
fn a_cancelled_type_recovery_is_a_refusal_not_types_without_vtables() {
    let Some(path) = corpus("lua-x64-O2.exe") else { return };
    let image = Image::open_path(&path).expect("open");
    let plain = image.module_types(image.base(), &Cancel::none()).expect("no probe");
    let plain = plain.expect("the image is its own module");
    let (cancel, asks) = counting(None);
    let probed = image.module_types(image.base(), &cancel).expect("silent probe");
    assert_eq!(probed.as_ref(), Some(&plain), "no probe, no change");
    let total = asks.load(Ordering::Relaxed);
    assert!(total > 1, "rdex asked {total} times");
    let (cancel, _) = counting(Some(total / 2));
    assert_eq!(image.module_types(image.base(), &cancel), Err(Cancelled));
    // Не модуль образа — `None`, без вопросов к пробе.
    let (cancel, _) = counting(Some(1));
    assert_eq!(image.module_types(image.base() + 1, &cancel), Ok(None));
    // У PE карты модуля дампа нет: структуры без RTTI даёт общая карта.
    assert!(matches!(image.dump_module_map(image.base(), None, &Cancel::none()), Ok(None)));

    let map = image.function_map(&Cancel::none()).expect("no probe").expect("a PE has a map");
    let (cancel, _) = counting(Some(2));
    assert_eq!(image.function_map(&cancel), Err(Cancelled));
    assert!(!map.functions().is_empty());
}

#[test]
fn a_raised_probe_refuses_a_dump_open_and_its_module_reads() {
    const PAYLOAD: &[u8] = b"vect-minidump-payload";
    let dump =
        minidump_with_ranges(&[(0x0001_4000_1000, PAYLOAD)], 0x0001_4000_0000, 0x2000, "app.exe");
    let file = DumpFile::write(&dump);
    let (cancel, _) = counting(Some(1));
    assert!(matches!(Image::open_path_with(&file.0, &cancel), Err(ImageError::Cancelled)));
    let image = Image::open_path_with(&file.0, &counting(None).0).expect("a silent probe");
    assert_eq!(image.bytes_at(0x0001_4000_1000, PAYLOAD.len()).as_deref(), Some(PAYLOAD));
    let (cancel, _) = counting(Some(1));
    assert_eq!(image.pointer_relocations(&cancel).map(|r| r.sites.len()), Err(Cancelled));
    assert!(image.pointer_relocations(&Cancel::none()).is_ok());
}
