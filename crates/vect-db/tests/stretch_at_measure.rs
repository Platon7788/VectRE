//! F12 (rdex 12, FUZZ-F1): что даёт `MemoryTrait::stretch_at` пути дампа
//! VectRE. Своих реализаций `MemoryTrait` у VectRE нет: память дампа —
//! `MinidumpMemory` rdex (и вид с образами с диска, тоже rdex), и обе
//! отвечают `stretch_at`. Замер A/B: та же память как есть и за обёрткой,
//! которая `stretch_at` не пересылает (ответ по умолчанию `Unknown` — так
//! читала бы память, не знающая о нём: страница за страницей).
//!
//! Вход — синтетический дамп: модуль с заголовком, объявляющим
//! `SizeOfImage` почти 1 ГиБ, из которого захвачены две страницы. Так
//! выглядит модуль дампа, у которого писатель не снял почти ничего.
//!
//! ```text
//! cargo xtask measure stretch_at_measure
//! ```
//!
//! Замер, не гейт: таблица на stderr, числа — в плане F12 (чекпоинт).

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;

use std::time::{Duration, Instant};

use rdex::facts::{
    MemoryRegionRef, MemoryTrait, MinidumpLoader, PeImage, Permission, ProcessTrait as _,
};
use vect_image::{Cancel, Image};

/// Память, которая про `stretch_at` не знает: всё остальное — как у
/// обёрнутой.
struct NoStretch<'a>(&'a dyn MemoryTrait);

impl MemoryTrait for NoStretch<'_> {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.0.find_region(addr)
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.0.permissions(addr)
    }
    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        unreachable!("the measurement only reads")
    }
    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        unreachable!("the measurement only reads")
    }
    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        unreachable!("the measurement only reads")
    }
}

const BASE: u64 = 0x0001_4000_0000;
/// Почти `MAX_IMAGE_SIZE` (1 ГиБ): столько объявляет заголовок.
const DECLARED: u32 = 0x3FF0_0000;
/// Смещение `SizeOfImage` в фикстуре x64.
const SIZE_OF_IMAGE_AT: usize = 0x98 + 0x38;

fn best_of<T>(runs: usize, mut f: impl FnMut() -> T) -> (Duration, T) {
    let mut best = Duration::MAX;
    let mut last = None;
    for _ in 0..runs {
        let t = Instant::now();
        let out = f();
        best = best.min(t.elapsed());
        last = Some(out);
    }
    (best, last.expect("at least one run"))
}

#[test]
#[ignore = "measurement: cargo xtask measure stretch_at_measure"]
fn stretch_at_on_the_dump_path() {
    let mut file = pe_fixture::x64().build();
    pe_fixture::write32(&mut file, SIZE_OF_IMAGE_AT, DECLARED);
    let mut header = file[..0x400].to_vec();
    header.resize(0x1000, 0);
    let text = vec![0xC3u8; 0x1000];
    let dump = minidump::DumpFile::write(&minidump::minidump_with_ranges(
        &[(BASE, &header), (BASE + 0x1000, &text)],
        BASE,
        DECLARED,
        r"C:\declares-a-gigabyte.dll",
    ));
    let loader = MinidumpLoader::load(&dump.0).expect("rdex accepts the dump");
    let memory = loader.create_memory().expect("memory");
    let memory: &dyn MemoryTrait = &*memory;
    let blind = NoStretch(memory);

    eprintln!("dump: module declares SizeOfImage = {DECLARED:#x}, 2 pages captured");
    eprintln!("{:<44} {:>12} {:>14}", "door", "stretch_at", "Unknown (A/B)");
    let (a, pe) = best_of(3, || PeImage::from_mapped_memory(memory, BASE));
    let (b, pe_blind) = best_of(1, || PeImage::from_mapped_memory(&blind, BASE));
    eprintln!("{:<44} {:>12.3?} {:>14.3?}", "PeImage::from_mapped_memory", a, b);
    let held = pe.as_ref().map(|p| p.image().bytes_present()).unwrap_or(0);
    let held_blind = pe_blind.as_ref().map(|p| p.image().bytes_present()).unwrap_or(0);
    eprintln!("{:<44} {:>12} {:>14}", "  bytes present in the image", held, held_blind);
    assert_eq!(pe.is_ok(), pe_blind.is_ok(), "the same answer either way");

    let (a, t) = best_of(3, || rdex::facts::recover_types_from_memory_typed(memory, BASE, None));
    let (b, t_blind) =
        best_of(1, || rdex::facts::recover_types_from_memory_typed(&blind, BASE, None));
    eprintln!("{:<44} {:>12.3?} {:>14.3?}", "recover_types_from_memory_typed", a, b);
    assert_eq!(t.is_ok(), t_blind.is_ok(), "the same answer either way");

    // VectRE's own path over the same dump (the memory as rdex gives it).
    let (open, image) = best_of(3, || Image::open_path(&dump.0).expect("the dump opens"));
    let (relocs, _) = best_of(3, || image.pointer_relocations(&Cancel::none()));
    let (types, _) = best_of(3, || image.module_types(BASE, &Cancel::none()));
    let (strings, n) = best_of(3, || image.stretches(BASE, u64::from(DECLARED)).len());
    eprintln!("{:<44} {:>12.3?}", "Image::open_path", open);
    eprintln!("{:<44} {:>12.3?}", "Image::pointer_relocations (from memory)", relocs);
    eprintln!("{:<44} {:>12.3?}", "Image::module_types (types from memory)", types);
    eprintln!("{:<44} {:>12.3?}  ({n} stretches)", "Image::stretches over the module", strings);
}
