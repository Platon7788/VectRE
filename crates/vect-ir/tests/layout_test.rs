use vect_ir::{RegisterLayout, Varnode};

fn layout() -> RegisterLayout {
    // Два общих слота по 8, два флага по 1, один широкий по 16.
    RegisterLayout::new(
        vec![
            Varnode::reg(0, 8),
            Varnode::reg(8, 8),
            Varnode::reg(16, 1),
            Varnode::reg(17, 1),
            Varnode::reg(32, 16),
        ],
        vec![Varnode::reg(16, 1), Varnode::reg(17, 1)],
    )
}

#[test]
fn a_sub_register_resolves_to_its_containing_slot() {
    let l = layout();
    assert_eq!(l.slot_of(Varnode::reg(0, 1)), Some(Varnode::reg(0, 8))); // al
    assert_eq!(l.slot_of(Varnode::reg(1, 1)), Some(Varnode::reg(0, 8))); // ah
    assert_eq!(l.slot_of(Varnode::reg(8, 4)), Some(Varnode::reg(8, 8))); // ecx
    assert_eq!(l.slot_of(Varnode::reg(32, 8)), Some(Varnode::reg(32, 16))); // xmm low
}

#[test]
fn a_slot_is_its_own_slot_and_a_temp_is_its_own_slot() {
    let l = layout();
    assert_eq!(l.slot_of(Varnode::reg(8, 8)), Some(Varnode::reg(8, 8)));
    assert_eq!(l.slot_of(Varnode::temp(48, 2)), Some(Varnode::temp(48, 2)));
}

#[test]
fn a_varnode_outside_every_slot_or_straddling_two_has_none() {
    let l = layout();
    assert_eq!(l.slot_of(Varnode::reg(100, 8)), None);
    assert_eq!(l.slot_of(Varnode::reg(4, 8)), None); // 4..12 через границу 8
    assert_eq!(l.slot_of(Varnode::constant(5, 8)), None);
    assert_eq!(l.slot_of(Varnode::ram(0x1000, 8)), None);
}

#[test]
fn flags_are_the_slots_the_lifter_marked() {
    let l = layout();
    assert!(l.is_flag(Varnode::reg(16, 1)));
    assert!(!l.is_flag(Varnode::reg(0, 8)));
}

#[test]
#[should_panic]
fn overlapping_slots_are_a_programming_error() {
    RegisterLayout::new(vec![Varnode::reg(0, 8), Varnode::reg(4, 8)], vec![]);
}
