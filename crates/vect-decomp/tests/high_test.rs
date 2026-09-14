//! `high` (B2, задача 1): типы VIR-High и пустой `HighFunc`.

use vect_decomp::high::HighFunc;

#[test]
fn an_empty_high_has_no_blocks_and_equals_another_empty() {
    let a = HighFunc::empty();
    let b = HighFunc::empty();
    assert_eq!(a, b);
    assert!(a.blocks.is_empty());
    assert!(a.vars.is_empty());
}
