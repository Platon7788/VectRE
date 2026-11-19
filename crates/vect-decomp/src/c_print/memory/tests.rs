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

/// Two escaped addresses in one area with different tops: the area claims
/// the lower one, so the check never defines bytes past the lower escape's
/// top (the save slot it stops under) after a call.
#[test]
fn an_area_merging_two_escapes_claims_the_lower_top() {
    // -40 stops under a save at -16; a slot crossing it (-24..-8) joins the
    // escape at -12, whose object reaches the return address.
    let slots = BTreeMap::from([(-40, 8), (-24, 16), (-12, 8)]);
    let taken = BTreeSet::from([-40, -12]);
    let mut memory = Memory::default();
    memory.escape_tops(BTreeMap::from([(-40, Top::Frame(-16)), (-12, Top::Frame(0))]));
    memory.build(&slots, &taken);
    assert_eq!(memory.areas.len(), 1);
    assert_eq!((memory.areas[0].start, memory.areas[0].size), (-40, 40));
    assert_eq!(memory.areas[0].top, Some(-16));
    assert!(!memory.areas[0].extent);
}

/// An extent-only escape (no known top) merged with a real-top one: the
/// callee getting it may write past any top, so the area claims none.
#[test]
fn an_area_with_an_extent_only_escape_claims_no_top() {
    let slots = BTreeMap::from([(-40, 8), (-24, 16), (-12, 8)]);
    let taken = BTreeSet::from([-40, -12]);
    let mut memory = Memory::default();
    memory.escape_tops(BTreeMap::from([(-40, Top::Frame(-16)), (-12, Top::Extent(-4))]));
    memory.build(&slots, &taken);
    assert_eq!(memory.areas.len(), 1);
    assert_eq!(memory.areas[0].top, None);
    assert!(memory.areas[0].extent);
}
