//! F17 (rdex K1, фасад 17): кучи захваченного процесса — [`Image::dump_heaps`].
//!
//! Три состояния не смешиваются: PE — «не дамп» (не пустой список), дамп —
//! обойдён (отказы rdex внутри ответа), поднятая проба — `Cancelled`. Отказы
//! и заметки обхода — строками диагностики по коду rdex.

mod common;
mod pe_fixture;

use std::sync::Arc;

use common::minidump::{DumpFile, minidump_with_modules};
use vect_image::{Cancel, Cancelled, HeapWalk, Image, heap_diagnostics};

/// Дамп без нитей и без `ntdll`: обходить нечего, и rdex говорит почему.
fn bare_dump() -> DumpFile {
    let base = 0x7FF6_0000_0000u64;
    let page = vec![0u8; 0x1000];
    DumpFile::write(&minidump_with_modules(&[(base, &page)], &[(base, 0x1000, r"C:\app.exe")]))
}

#[test]
fn a_pe_file_has_no_heaps_and_says_so() {
    let image = Image::open(&pe_fixture::x64().build()).expect("valid PE");
    assert_eq!(image.dump_heaps(&Cancel::none()), Ok(HeapWalk::NotADump));
    assert!(HeapWalk::NotADump.heaps().is_none());
}

#[test]
fn a_dump_without_a_process_environment_is_walked_with_refusals() {
    let dump = bare_dump();
    let image = Image::open_path(&dump.0).expect("open dump");
    let walk = image.dump_heaps(&Cancel::none()).expect("not cancelled");
    let heaps = walk.heaps().expect("a dump is walked");
    assert!(heaps.heaps.is_empty(), "{:?}", heaps.heaps);
    assert!(!heaps.refusals.is_empty(), "rdex names why there is no heap");
    // Один и тот же ответ на повтор: обход детерминирован.
    assert_eq!(image.dump_heaps(&Cancel::none()), Ok(walk.clone()));

    let lines = heap_diagnostics(heaps);
    assert!(!lines.is_empty());
    // Строка на пару (мир, код), а не на отказ.
    let mut keys: Vec<(u64, &str)> =
        heaps.refusals.iter().map(|(w, r)| (vect_image::width_bits(*w), r.code())).collect();
    keys.sort_unstable();
    keys.dedup();
    assert!(heaps.notes.is_empty(), "{:?}", heaps.notes);
    assert_eq!(lines.len(), keys.len(), "{lines:?}");
    for (line, (bits, code)) in lines.iter().zip(&keys) {
        let head = format!("heap walk, {bits}-bit world: {code}");
        assert!(line.starts_with(&head), "{line:?} vs {head:?}");
        assert!(code.starts_with("PE01"), "{code}");
    }
}

#[test]
fn a_raised_probe_cancels_the_walk_instead_of_answering_part_of_it() {
    let dump = bare_dump();
    let image = Image::open_path(&dump.0).expect("open dump");
    let stop = Cancel::with_probe(Arc::new(|| true));
    assert_eq!(image.dump_heaps(&stop), Err(Cancelled));
    // Отмена не портит образ: без пробы обход тот же, что всегда.
    assert!(image.dump_heaps(&Cancel::none()).expect("walked").heaps().is_some());
}
