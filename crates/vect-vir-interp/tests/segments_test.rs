//! Сегменты: байты образа под оверлеем записей.
//!
//! Чтение идёт оверлей → сегмент → «не отображено»; запись — в оверлей,
//! если адрес в записываемом сегменте или на странице `map`, иначе отказ
//! `ReadOnly`. Байты образа сами не меняются никогда — они `Arc<[u8]>`,
//! общие для всех машин одного образа.

use std::sync::Arc;
use vect_ir::Varnode;
use vect_vir_interp::{InterpError, Machine, Segment};

#[test]
fn a_mapped_segment_reads_the_image_bytes_and_writes_go_to_the_overlay() {
    let mut m = Machine::new(512);
    m.map_segment(Segment { base: 0x1000, bytes: Arc::from(&[1u8, 2, 3, 4][..]), writable: true });
    assert_eq!(m.read(&Varnode::ram(0x1002, 1)).unwrap(), 3);
    m.write(&Varnode::ram(0x1002, 1), 9).unwrap();
    assert_eq!(m.read(&Varnode::ram(0x1002, 1)).unwrap(), 9);
    assert_eq!(m.overlay().get(&0x1002), Some(&9));
    assert_eq!(
        m.read(&Varnode::ram(0x1003, 1)).unwrap(),
        4,
        "untouched byte still comes from the image"
    );
}

#[test]
fn a_read_only_segment_refuses_writes_and_the_page_map_still_works() {
    let mut m = Machine::new(512);
    m.map_segment(Segment { base: 0x2000, bytes: Arc::from(&[0xAAu8; 16][..]), writable: false });
    assert_eq!(m.write(&Varnode::ram(0x2000, 1), 1), Err(InterpError::ReadOnly { addr: 0x2000 }));
    m.map(0x3000, 4);
    m.write(&Varnode::ram(0x3001, 1), 7).unwrap();
    assert_eq!(m.read(&Varnode::ram(0x3001, 1)).unwrap(), 7);
    assert!(matches!(
        m.read(&Varnode::ram(0x4000, 1)),
        Err(InterpError::Unmapped { addr: 0x4000 })
    ));
}

#[test]
fn a_multibyte_read_may_straddle_overlay_and_image() {
    let mut m = Machine::new(512);
    m.map_segment(Segment {
        base: 0x1000,
        bytes: Arc::from(&[0x11u8, 0x22, 0x33, 0x44][..]),
        writable: true,
    });
    m.write(&Varnode::ram(0x1001, 1), 0xEE).unwrap();
    assert_eq!(m.read(&Varnode::ram(0x1000, 4)).unwrap(), 0x4433EE11);
}

#[test]
fn a_page_over_a_read_only_segment_wins_and_a_refused_write_is_atomic() {
    // Страница `map` поверх read-only сегмента: страница записываема, как
    // и раньше, — оракул кладёт свою страницу, не спрашивая образ.
    let mut m = Machine::new(512);
    m.map_segment(Segment { base: 0x2000, bytes: Arc::from(&[0xAAu8; 16][..]), writable: false });
    m.map(0x2000, 4);
    m.write(&Varnode::ram(0x2000, 4), 0x0403_0201).unwrap();
    assert_eq!(m.read(&Varnode::ram(0x2000, 4)).unwrap(), 0x0403_0201);
    // Запись, задевающая read-only байт за страницей, отказывает целиком:
    // ни один байт страницы не тронут.
    assert_eq!(
        m.write(&Varnode::ram(0x2002, 4), 0xFFFF_FFFF),
        Err(InterpError::ReadOnly { addr: 0x2004 })
    );
    assert_eq!(m.read(&Varnode::ram(0x2000, 4)).unwrap(), 0x0403_0201);
    // Читается образ и за краем страницы.
    assert_eq!(m.read(&Varnode::ram(0x200f, 1)).unwrap(), 0xAA);
    // Байт сразу за сегментом не отображён.
    assert_eq!(m.read(&Varnode::ram(0x2010, 1)), Err(InterpError::Unmapped { addr: 0x2010 }));
}

#[test]
fn segments_are_found_by_binary_search_in_any_mapping_order() {
    let mut m = Machine::new(512);
    m.map_segment(Segment { base: 0x9000, bytes: Arc::from(&[9u8; 4][..]), writable: true });
    m.map_segment(Segment { base: 0x1000, bytes: Arc::from(&[1u8; 4][..]), writable: true });
    m.map_segment(Segment { base: 0x5000, bytes: Arc::from(&[5u8; 4][..]), writable: false });
    assert_eq!(m.read(&Varnode::ram(0x1003, 1)).unwrap(), 1);
    assert_eq!(m.read(&Varnode::ram(0x5000, 1)).unwrap(), 5);
    assert_eq!(m.read(&Varnode::ram(0x9002, 1)).unwrap(), 9);
    assert_eq!(m.read(&Varnode::ram(0x1004, 1)), Err(InterpError::Unmapped { addr: 0x1004 }));
    assert_eq!(m.read(&Varnode::ram(0x4fff, 1)), Err(InterpError::Unmapped { addr: 0x4fff }));
    assert_eq!(m.write(&Varnode::ram(0x5001, 1), 0), Err(InterpError::ReadOnly { addr: 0x5001 }));
}

#[test]
#[should_panic(expected = "overlaps")]
fn an_overlapping_segment_is_refused_loudly() {
    // `assert!`, не `debug_assert!`: враждебный образ с наложенными
    // секциями не должен молча читаться не из того сегмента и в release.
    let mut m = Machine::new(512);
    m.map_segment(Segment { base: 0x1000, bytes: Arc::from(&[0u8; 0x10][..]), writable: true });
    m.map_segment(Segment { base: 0x1008, bytes: Arc::from(&[0u8; 0x10][..]), writable: true });
}

// ── Ленивая память (рулинг B0-R3) ────────────────────────────────────────

#[test]
fn without_the_flag_an_unknown_address_is_unmapped_as_before() {
    let mut m = Machine::new(512);
    assert!(!m.lazy_memory());
    assert_eq!(m.read(&Varnode::ram(0x5000, 1)), Err(InterpError::Unmapped { addr: 0x5000 }));
    assert_eq!(m.write(&Varnode::ram(0x5000, 1), 1), Err(InterpError::Unmapped { addr: 0x5000 }));
}

#[test]
fn a_lazy_read_is_deterministic_and_differs_across_addresses() {
    let mut a = Machine::new(512);
    a.set_lazy_memory(true);
    let mut b = Machine::new(512);
    b.set_lazy_memory(true);
    let word = Varnode::ram(0x5000, 8);
    assert_eq!(a.read(&word).unwrap(), b.read(&word).unwrap(), "две машины — одна выдумка");
    assert_eq!(a.read(&word).unwrap(), a.read(&word).unwrap(), "повторное чтение — то же слово");
    assert_ne!(a.read(&word).unwrap(), a.read(&Varnode::ram(0x5008, 8)).unwrap());
    // Слово — те же байты, что и побайтно: выдумка по адресу байта.
    let lo = a.read(&Varnode::ram(0x5000, 1)).unwrap();
    assert_eq!(a.read(&word).unwrap() & 0xFF, lo);
    assert_eq!(
        lo,
        u64::from(vect_vir_interp::clobber::synthetic_mem(0x5000)),
        "та же функция, что и снаружи"
    );
    assert!(a.overlay().is_empty(), "чтение выдумки не кладёт байт в оверлей");
}

#[test]
fn a_lazy_write_lands_in_the_overlay_and_is_read_back() {
    let mut m = Machine::new(512);
    m.set_lazy_memory(true);
    m.write(&Varnode::ram(0x6000, 4), 0xDEAD_BEEF).unwrap();
    assert_eq!(m.read(&Varnode::ram(0x6000, 4)).unwrap(), 0xDEAD_BEEF);
    assert_eq!(m.overlay().len(), 4, "ровно записанные байты");
    // Соседний байт — по-прежнему выдумка, не ноль.
    assert_eq!(
        m.read(&Varnode::ram(0x6004, 1)).unwrap(),
        u64::from(vect_vir_interp::clobber::synthetic_mem(0x6004))
    );
}

#[test]
fn a_read_only_segment_refuses_writes_even_with_lazy_memory() {
    let mut m = Machine::new(512);
    m.set_lazy_memory(true);
    m.map_segment(Segment { base: 0x2000, bytes: Arc::from(&[0xAAu8; 16][..]), writable: false });
    assert_eq!(m.read(&Varnode::ram(0x2000, 1)).unwrap(), 0xAA, "сегмент, а не выдумка");
    assert_eq!(m.write(&Varnode::ram(0x2000, 1), 1), Err(InterpError::ReadOnly { addr: 0x2000 }));
}

/// RV-F3: `[rcx]` при `rcx = -1` (состояние оракула «единицы») — слово через
/// `u64::MAX`. С ленивой памятью адрес идёт по модулю 2^64, как адресная
/// арифметика x86, и обе машины оракула 2 видят одни и те же байты; без неё
/// (оракул 1) — прежний отказ.
#[test]
fn a_lazy_access_across_the_top_of_the_address_space_wraps() {
    let top = Varnode::ram(u64::MAX - 1, 8);
    let mut m = Machine::new(512);
    m.set_lazy_memory(true);
    let want = (0..8u64).fold(0u64, |w, i| {
        w | u64::from(vect_vir_interp::clobber::synthetic_mem((u64::MAX - 1).wrapping_add(i)))
            << (i * 8)
    });
    assert_eq!(m.read(&top).unwrap(), want, "байты за u64::MAX — с адреса 0");
    m.write(&top, 0x1122_3344_5566_7788).unwrap();
    assert_eq!(m.read(&top).unwrap(), 0x1122_3344_5566_7788);
    assert_eq!(m.read(&Varnode::ram(0, 1)).unwrap(), 0x66, "третий байт слова лёг по адресу 0");
    assert_eq!(m.overlay().len(), 8);

    let mut strict = Machine::new(512);
    assert_eq!(strict.read(&top), Err(InterpError::Unmapped { addr: u64::MAX - 1 }));
    assert_eq!(strict.write(&top, 1), Err(InterpError::Unmapped { addr: u64::MAX - 1 }));
}
