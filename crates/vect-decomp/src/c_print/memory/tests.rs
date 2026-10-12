//! Interval grouping keeps holes out of storage and handles hostile offsets.
use super::*;

#[test]
fn touching_accesses_share_addressable_storage_without_covering_far_away_holes() {
    let slots = BTreeMap::from([(-16, 8), (-8, 4), (i64::MAX - 1, 8)]);
    let taken = BTreeSet::from([-16, i64::MAX - 1]);
    let mut memory = Memory::default();
    memory.build(&slots, &taken);
    assert_eq!(memory.areas.len(), 2);
    assert_eq!((memory.areas[0].start, memory.areas[0].size), (-16, 12));
    assert_eq!((memory.areas[1].start, memory.areas[1].size), (i64::MAX - 1, 8));
    assert_eq!(memory.at(-8, 4).unwrap().1, 8);
    assert!(memory.at(0, 1).is_none());
    assert!(memory.at(-9, 8).is_none());
}

#[test]
fn a_width_change_requires_backing_even_without_a_second_start_offset() {
    let mut memory = Memory::default();
    memory.access(-8, 1);
    memory.access(-8, 4);
    memory.build(&BTreeMap::from([(-8, 4)]), &BTreeSet::new());
    assert!(memory.backed(-8));
    assert!(memory.at(-8, 4).is_some());
}
