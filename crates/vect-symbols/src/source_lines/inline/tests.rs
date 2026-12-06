use super::*;

fn procedure(start: u32, end: u32, live: bool) -> Scope {
    Scope { start, end, kind: ScopeKind::Procedure { parent: None, terminator: S_END, live } }
}

fn site(start: u32, end: u32, parent: u32, id: u32) -> Scope {
    Scope { start, end, kind: ScopeKind::Site { parent: Some(parent), id } }
}

fn names() -> BTreeMap<u32, String> {
    [
        (0x1000, "zed"),
        (0x1001, "alpha"),
        (0x1002, "wrong"),
        (0x0fff, "primitive"),
        (0x8000_1000, "cross_module"),
    ]
    .into_iter()
    .map(|(id, name)| (id, name.to_owned()))
    .collect()
}

#[test]
fn nested_confirmed_sites_sort_and_dedup_without_unresolved_ids() {
    let scopes = [
        procedure(4, 120, true),
        site(16, 110, 4, 0x1000),
        site(28, 40, 16, 0x1001),
        site(48, 52, 16, 0x1001),
        site(56, 60, 16, 0x0fff),
        site(64, 68, 16, 0x8000_1000),
        site(72, 76, 16, 0x1855),
    ];
    let ends = BTreeMap::from([
        (40, S_INLINESITE_END),
        (52, S_INLINESITE_END),
        (60, S_INLINESITE_END),
        (68, S_INLINESITE_END),
        (76, S_INLINESITE_END),
        (110, S_INLINESITE_END),
        (120, S_END),
    ]);
    assert_eq!(site_names(&scopes, &ends, &names()), ["alpha", "zed"]);
}

#[test]
fn site_requires_actual_native_scope_and_typed_end() {
    let good = site(20, 40, 4, 0x1000);
    for (proc, end) in [
        (procedure(4, 60, false), S_END),
        (procedure(4, 30, true), S_END),
        (procedure(4, 60, true), S_INLINESITE_END),
    ] {
        let ends = BTreeMap::from([(40, S_INLINESITE_END), (proc.end, end)]);
        assert!(site_names(&[proc, good], &ends, &names()).is_empty());
    }
    let proc = procedure(4, 60, true);
    let ends = BTreeMap::from([(40, S_END), (60, S_END)]);
    assert!(site_names(&[proc, good], &ends, &names()).is_empty());
    let future = site(16, 32, 24, 0x1000);
    let ends = BTreeMap::from([(32, S_INLINESITE_END), (60, S_END)]);
    assert!(site_names(&[proc, future], &ends, &names()).is_empty());
}

#[test]
fn crossed_parents_and_shared_ends_do_not_create_facts() {
    let proc = procedure(4, 100, true);
    let outer = site(16, 72, 4, 0x1000);
    let misplaced = site(28, 52, 4, 0x1002);
    let ends = BTreeMap::from([(52, S_INLINESITE_END), (72, S_INLINESITE_END), (100, S_END)]);
    assert_eq!(site_names(&[proc, outer, misplaced], &ends, &names()), ["zed"]);
    let shared = site(28, 72, 16, 0x1002);
    assert!(site_names(&[proc, outer, shared], &ends, &names()).is_empty());
}

#[test]
fn inlinees_count_must_match_raw_record_before_pdb2_parse() {
    let good = [0x68, 0x11, 1, 0, 0, 0, 0, 0x10, 0, 0];
    assert!(check_inlinees(&good).is_ok());
    assert!(matches!(check_inlinees(&good[..5]), Err(Error::UnexpectedEof)));
    assert!(matches!(check_inlinees(&good[..9]), Err(Error::InvalidStreamLength(_))));

    let mut bad = good;
    bad[2..6].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(check_inlinees(&bad), Err(Error::InvalidStreamLength(_))));
}
