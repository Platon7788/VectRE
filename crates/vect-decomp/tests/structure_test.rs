//! `structure` (B3): типы дерева регионов и пустое дерево.

use vect_decomp::Structured;

#[test]
fn an_empty_structured_has_no_regions_and_equals_another_empty() {
    let a = Structured::empty();
    let b = Structured::empty();
    assert!(a.regions.is_empty());
    assert!(a.root.is_none());
    assert!(a.labels.is_empty());
    assert_eq!(a, b);
}
