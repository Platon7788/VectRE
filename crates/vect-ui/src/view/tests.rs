use super::*;

fn tab(id: u64, base: u64) -> ImageTab {
    ImageTab {
        image_id: id,
        name: "foo.exe".into(),
        path: PathBuf::from("foo.exe"),
        kind: ImageKind::Pe,
        bits: 64,
        base,
        entry: None,
        sha256: [0u8; 32],
    }
}

fn ready_rows(v: &ViewState, image_id: u64) -> &[FunctionRow] {
    match v.functions_of(image_id) {
        Some(LoadState::Ready(rows)) => rows,
        other => panic!("expected Ready rows, got {other:?}"),
    }
}

/// F14: `mod!name` с псевдонимом экспорта (второе имя слота) выбирает
/// функцию слота на вкладке модуля: строка функций знает главное имя,
/// псевдоним — из имён экспортов воркера (`Msg::DataNames`).
#[test]
fn click_import_by_an_export_alias_selects_the_slot_function() {
    let base = 0x1400_0000;
    let mut v = ViewState::new();
    let mut bar = tab(2, base);
    bar.name = "bar.dll".into();
    bar.path = PathBuf::from("bar.dll");
    v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base), bar]);
    v.set_functions(1, vec![FunctionRow::folded(base + 0x1000, base, None, Some("main"))], None);
    v.set_functions(
        2,
        vec![
            FunctionRow::folded(base + 0x1000, base, None, Some("DllMain")),
            FunctionRow::folded(base + 0x2000, base, None, Some("Alpha")),
        ],
        None,
    );
    assert!(!v.click_import("bar.dll!Beta"), "no export names yet");
    let names = crate::listing_source::DataNames::new(
        Vec::new(),
        vec![("Alpha".into(), base + 0x2000), ("Beta".into(), base + 0x2000)],
    );
    v.set_data_names(2, std::sync::Arc::new(names));
    assert!(v.click_import("bar.dll!Beta"));
    assert_eq!(v.current_tab(), Some(2));
    assert_eq!(v.current_rva(), Some(0x2000));
    assert_eq!(v.current_row().unwrap().name, "Alpha", "the row keeps the primary name");
    v.forget_image(2);
    assert!(v.data_names_of(2).is_none());
}

/// LST-1: импорт показан в режиме имён — короткой формой в листинге
/// (перегрузки различает список параметров), именем без параметров в C,
/// полной формой — и всё равно ведёт на свою функцию модуля.
#[test]
fn click_import_by_a_demangled_form_selects_the_overload() {
    let base = 0x1400_0000;
    let mut v = ViewState::new();
    let mut core = tab(2, base);
    core.name = "Core.dll".into();
    core.path = PathBuf::from("Core.dll");
    v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base), core]);
    let (ctor_w, ctor_s) = ("??0FString@@QAE@PBG@Z", "??0FString@@QAE@ABV0@@Z");
    v.set_functions(
        2,
        vec![
            FunctionRow::folded(base + 0x1000, base, None, Some(ctor_s)),
            FunctionRow::folded(base + 0x2000, base, None, Some(ctor_w)),
        ],
        None,
    );
    let listing = "call ds:dword_1  Core.dll!FString::FString(ushort const *)";
    assert!(v.click_import(listing));
    assert_eq!(v.current_rva(), Some(0x2000), "the overload of the listing text");
    assert!(v.click_import("Core.dll!FString::FString(&v1, L\"x\");"), "C: the bare name");
    let full = "Core.dll!public: __thiscall FString::FString(unsigned short const *)";
    assert!(v.click_import(full));
    assert_eq!(v.current_rva(), Some(0x2000));
    assert!(v.click_import(&format!("Core.dll!{ctor_s}")));
    assert_eq!(v.current_rva(), Some(0x1000));
}

#[test]
fn function_rows_take_the_bitness_of_their_tab_when_it_is_known() {
    // Строки печатают VA сами: их разрядность — разрядность вкладки, а
    // не догадка по адресам (образ x86 весь ниже 4 GiB и наоборот).
    let mut v = ViewState::default();
    let base = 0x40_0000;
    let row = FunctionRow::folded(base + 0x1000, base, None, None);
    assert_eq!(row.bits, 32, "below 4 GiB the guess is 32");
    assert_eq!(row.clone().with_bits(64).bits, 64);

    // Вкладка с известной разрядностью правит строки при их приходе…
    v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base)]);
    v.set_functions(1, vec![row.clone()], None);
    assert_eq!(ready_rows(&v, 1)[0].bits, 64, "the tab says 64");

    // …а разрядность, пришедшая позже строк (проба после частичного
    // списка), правит уже лежащие строки. Неизвестная (0) — нет.
    let mut v = ViewState::default();
    let mut unknown = tab(2, base);
    unknown.bits = 0;
    v.set_project(PathBuf::from("foo.vectre"), vec![unknown]);
    v.set_functions_partial(2, vec![row]);
    assert_eq!(ready_rows(&v, 2)[0].bits, 32, "no tab bitness → the guess stays");
    v.set_image_meta(2, 0, base);
    assert_eq!(ready_rows(&v, 2)[0].bits, 32);
    v.set_image_meta(2, 64, base);
    assert_eq!(ready_rows(&v, 2)[0].bits, 64, "meta after rows restamps them");
}

#[test]
fn a_snapshot_leaves_the_functions_rows_and_their_version_alone_and_a_rename_bumps_it() {
    // The rows version is what the Functions index keys on; an autoanalyze
    // lands one snapshot after another and must not re-sort the table on
    // every frame. Only the list itself (rename, reload) bumps it.
    let mut v = ViewState::default();
    let base = 0x1_4000_0000;
    v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base)]);
    let rows = vec![
        FunctionRow::folded(base + 0x1000, base, None, None),
        FunctionRow::folded(base + 0x2000, base, None, None),
    ];
    v.set_functions(1, rows.clone(), None);
    let rows_v = v.functions_version(1);
    assert!(rows_v > 0, "set_functions bumps the rows version");
    let map_v = v.snapshots_version();

    v.set_snapshot(1, 0x2000, FunctionSnapshot { listing: "l".into(), ..Default::default() });
    assert_eq!(ready_rows(&v, 1), rows.as_slice(), "the rows are untouched");
    assert_eq!(v.functions_version(1), rows_v, "…and so is their version");
    assert_ne!(v.snapshots_version(), map_v, "the snapshot map moved");

    assert!(v.rename_function(1, 0x1000, "parse"));
    assert!(v.functions_version(1) > rows_v, "rename bumps the rows version");
    assert_eq!(ready_rows(&v, 1)[0].name, "parse");
    assert_eq!(ready_rows(&v, 1)[0].bits, 64, "the bits survive a rename");
}

/// RV-H H3 (5): a dump's base is its first module; functions below it
/// (modules below the first, JIT, unpacked regions) each keep a key of
/// their own. `saturating_sub` collapsed them all onto RVA 0: the row
/// lookup picked one of them, a rename named all of them after a reload,
/// a comment or a user function landed at the base.
#[test]
fn functions_below_a_dumps_base_keep_their_own_keys() {
    let base = 0x7ff6_0000_0000u64;
    let (low_b, low_a, high) = (0x0000_0200_1000u64, 0x7ff5_1000_0000u64, base + 0x1000);
    let mut v = ViewState::default();
    let mut t = tab(1, base);
    t.kind = ImageKind::Minidump;
    v.set_project(PathBuf::from("d.vectre"), vec![t]);
    let rows: Vec<FunctionRow> = [low_b, low_a, high]
        .into_iter()
        .map(|a| FunctionRow::folded(a, base, None, None))
        .collect();
    v.set_functions(1, rows.clone(), None);
    let keys: BTreeSet<u64> = rows.iter().map(|r| r.rva).collect();
    assert_eq!(keys.len(), 3, "three functions, three keys");
    assert!(!keys.contains(&0), "nothing is keyed at the base");
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(va_of(row.rva, base), row.addr);
        assert_eq!(v.row_index(1, row.rva), Some(i), "{:#x}", row.addr);
        assert!(v.select_function(row.rva));
        assert_eq!(v.current_row().map(|r| r.addr), Some(row.addr));
    }
    assert_eq!(rva_text(rva_of(low_a, base)), format!("-{:X}", base - low_a));
    assert_eq!(rva_text(0x1000), "1000");

    // A rename names that one function, in the rows and in the overlay.
    assert!(v.rename_function(1, rva_of(low_a, base), "jit_a"));
    let names: Vec<&str> = ready_rows(&v, 1).iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, [format!("sub_{low_b:X}").as_str(), "jit_a", &format!("sub_{high:X}")]);
    assert_eq!(
        v.overlay_of_image(1).into_iter().collect::<Vec<_>>(),
        [(rva_of(low_a, base), "jit_a".to_owned())]
    );
    // A reload from disk lands on the right rows too.
    v.replace_overlay(0, [((1, rva_of(low_b, base)), "mod_b".to_owned())].into());
    let names: Vec<&str> = ready_rows(&v, 1).iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["mod_b", &format!("sub_{low_a:X}"), &format!("sub_{high:X}")]);

    // A comment below the base survives the tab closing (back to a key)
    // and reopening (key → the same VA).
    assert!(v.set_comment(1, low_a + 4, "jit stub"));
    v.remove_image_tab(1);
    assert_eq!(v.pending_comments_len(), 1);
    let mut t = tab(1, base);
    t.kind = ImageKind::Minidump;
    v.push_image(t);
    v.set_image_meta(1, 64, base);
    assert_eq!(v.comment(1, low_a + 4), Some("jit stub"));
    assert_eq!(v.comment(1, base), None);

    // Make function below the base: its own key, not the base's.
    v.set_functions(1, rows, None);
    assert!(v.add_user_function_row(1, low_a + 0x100));
    let row = v.row_at_addr(1, low_a + 0x100).expect("the user row").clone();
    assert_eq!(row.rva, rva_of(low_a + 0x100, base));
    assert_eq!(v.row_index(1, row.rva).map(|i| ready_rows(&v, 1)[i].addr), Some(row.addr));
}

/// RV-H H3: an overlay removed on disk (undo, a name cleared through
/// MCP) gives the row back its export / PDB name, not `sub_…`.
#[test]
fn a_removed_overlay_restores_the_export_name() {
    let base = 0x1_4000_0000;
    let mut v = ViewState::default();
    v.push_image(tab(1, base));
    let rows = vec![
        FunctionRow::folded(base + 0x1000, base, Some("mine"), Some("CreateFileW")),
        FunctionRow::folded(base + 0x2000, base, None, Some("pdb_name")),
    ];
    v.set_functions(1, rows, None);
    v.set_overlay_name(1, 0x1000, "mine");
    assert!(v.rename_function(1, 0x2000, "renamed"));
    let names = |v: &ViewState| -> Vec<String> {
        ready_rows(v, 1).iter().map(|r| r.name.clone()).collect()
    };
    assert_eq!(names(&v), ["mine", "renamed"]);
    v.replace_overlay(0, [((1, 0x2000), "again".to_owned())].into());
    assert_eq!(names(&v), ["CreateFileW", "again"]);
    v.replace_overlay(0, BTreeMap::new());
    assert_eq!(names(&v), ["CreateFileW", "pdb_name"]);
    // F27: an empty name anywhere is «no overlay», never an empty row.
    v.replace_overlay(0, [((1, 0x2000), "again".to_owned())].into());
    v.replace_overlay(0, [((1, 0x2000), " ".to_owned())].into());
    assert_eq!(names(&v), ["CreateFileW", "pdb_name"]);
    v.set_overlay_name(1, 0x1000, "");
    assert!(v.rename_function(1, 0x2000, "x") && v.rename_function(1, 0x2000, ""));
    assert_eq!(names(&v), ["CreateFileW", "pdb_name"]);
    assert!(v.overlay_of_image(1).is_empty());
}

/// MG-4: an agent names (or un-names) a function before its row arrived —
/// the rows the worker folded with the older overlay get it on arrival.
#[test]
fn a_name_given_before_the_rows_lands_on_them() {
    let base = 0x1_4000_0000;
    let mut v = ViewState::default();
    v.push_image(tab(1, base));
    assert!(v.set_function_name(1, 0x1000, "early"));
    assert!(!v.set_function_name(1, 0x1000, " early "), "the same name is no change");
    v.set_overlay_name(1, 0x3000, "stale");
    assert!(v.set_function_name(1, 0x3000, ""), "a clear is a change");
    let rows = vec![
        FunctionRow::folded(base + 0x1000, base, None, Some("plain")),
        FunctionRow::folded(base + 0x3000, base, Some("stale"), Some("p3")),
    ];
    v.set_functions(1, rows, None);
    let names = |v: &ViewState| -> Vec<String> {
        ready_rows(v, 1).iter().map(|r| r.name.clone()).collect()
    };
    assert_eq!(names(&v), ["early", "p3"]);
    // With a row: the row itself, no later fix-up.
    assert!(v.set_function_name(1, 0x1000, ""));
    assert_eq!(names(&v), ["plain", "p3"]);
    assert!(v.unrowed_names.is_empty());
}

/// RV-H H4 (6): discovery batches append in place — the work is the
/// batch, not the list so far (was 64·(1+2+…+k): 323 200 rows walked for
/// 100 batches, 2.7·10⁷ for mshtml's 1 159). Rows stay sorted, take the
/// tab's bitness, and a name given before its row lands on it.
#[test]
fn discovery_batches_cost_the_batch_not_the_list() {
    let base = 0x1400_0000;
    let mut v = ViewState::new();
    let mut t = tab(1, base);
    t.bits = 32;
    v.set_project(PathBuf::from("b.vectre"), vec![t]);
    assert!(v.set_function_name(1, 64 * 70 * 0x10 + 0x10, "early"));
    let row = |i: u64| FunctionRow::folded(base + 0x10 + i * 0x10, base, None, None);
    for b in 0..100u64 {
        v.extend_functions_partial(1, (b * 64..(b + 1) * 64).map(row).collect());
    }
    assert!(v.row_work <= 2 * 6_400, "rows walked: {}", v.row_work);
    let rows = ready_rows(&v, 1);
    assert_eq!(rows.len(), 6_400);
    assert!(rows.is_sorted_by_key(|r| r.addr));
    assert!(rows.iter().all(|r| r.bits == 32));
    assert_eq!(rows[64 * 70].name, "early");
    assert!(v.unrowed_names.is_empty());
    assert!(!v.functions_final(1), "still partial");
    // A late out-of-order batch still leaves the rows sorted.
    v.extend_functions_partial(
        1,
        vec![row(10_000), FunctionRow::folded(base + 8, base, None, None)],
    );
    let rows = ready_rows(&v, 1);
    assert!(rows.is_sorted_by_key(|r| r.addr) && rows.len() == 6_402);
}

/// RV-H H4 (14): «проанализировано» ведётся по ходу — снимки не
/// пересчитывают строки (прежде каждый снимок автоанализа давал новую
/// версию карты и пересчёт всех строк на кадр), а счёт всегда равен
/// прямому перебору: строки со статусом Ready.
#[test]
fn the_analyzed_count_follows_snapshots_without_recounting_rows() {
    let base = 0x1400_0000;
    let mut v = ViewState::new();
    v.set_project(PathBuf::from("a.vectre"), vec![tab(1, base)]);
    let rows: Vec<FunctionRow> =
        (1..=2_000u64).map(|i| FunctionRow::folded(base + i * 0x10, base, None, None)).collect();
    v.set_functions(1, rows, None);
    let brute = |v: &ViewState| {
        ready_rows(v, 1)
            .iter()
            .filter(|r| v.nav_status_of(1, r.rva).is_some_and(|b| b.kind == NavStatusKind::Ready))
            .count()
    };
    let recounts = v.analyzed_recounts;
    let light = FunctionSnapshot { light: true, ..Default::default() };
    for i in 1..=500u64 {
        v.set_snapshot_loading(1, i * 0x10);
        v.set_snapshot(1, i * 0x10, light.clone());
    }
    v.set_snapshot_failed(1, 0x20, "boom");
    v.set_snapshot(1, 0x30, light.clone()); // twice Ready — counted once
    v.set_snapshot_loading(1, 0x40);
    v.clear_snapshot_if_loading(1, 0x40);
    v.set_snapshot(1, 0x9_9990, light.clone()); // no row there
    assert_eq!(v.analyzed_recounts, recounts, "no recount on snapshots");
    assert_eq!(v.analyzed_count(1), brute(&v));
    assert_eq!(v.analyzed_count(1), 498, "500 - failed 0x20 - loading 0x40");
    // The set of rows changes: the count follows.
    assert!(v.remove_user_function_row(1, base + 0x50));
    assert_eq!(v.analyzed_count(1), brute(&v));
    assert_eq!(v.analyzed_count(1), 497);
    v.forget_image(1);
    assert_eq!(v.analyzed_count(1), 0);
}

/// RV-H H4: the partial→final switch drops only the transient «image is
/// not loaded» failures; a Ready status whose light snapshot the LRU
/// evicted keeps its colour (it was dropped with them before).
#[test]
fn the_final_list_keeps_ready_statuses_of_evicted_snapshots() {
    let base = 0x1400_0000;
    let mut v = ViewState::new();
    v.set_project(PathBuf::from("e.vectre"), vec![tab(1, base)]);
    let rows = |n: u64| -> Vec<FunctionRow> {
        (1..=n).map(|i| FunctionRow::folded(base + i * 0x10, base, None, None)).collect()
    };
    v.set_functions_partial(1, rows(10));
    let light = FunctionSnapshot { light: true, ..Default::default() };
    v.set_snapshot(1, 0x10, light.clone());
    v.set_snapshot_failed(1, 0x20, "image is not loaded");
    // Evict 0x10's light snapshot: its nav status stays Ready (D2-B4).
    for i in 0..SNAPSHOTS_LIGHT_CAP as u64 {
        v.set_snapshot(2, i, light.clone());
    }
    assert!(v.snapshot_of(1, 0x10).is_none(), "evicted");
    v.set_functions(1, rows(10), None);
    assert!(
        v.nav_status_of(1, 0x10).is_some_and(|b| b.kind == NavStatusKind::Ready),
        "the evicted Ready keeps its status"
    );
    assert!(v.nav_status_of(1, 0x20).is_none(), "the transient failure is gone");
    assert_eq!(v.analyzed_count(1), 1);
}

/// RV-H H3 (18): a reload compares the pending comments once per image,
/// not a whole image range per comment. 60k comments of a closed tab:
/// the O(C²) version collected 3.6·10⁹ entries (minutes in debug), this
/// one sorts through them once.
#[test]
fn a_comment_reload_is_linear_in_the_comments() {
    let mut v = ViewState::default();
    v.set_project(PathBuf::from("c.vectre"), Vec::new());
    let many = |text: &str| -> BTreeMap<(u64, u64), String> {
        (0..60_000u64).map(|i| ((1, i * 4), text.to_owned())).collect()
    };
    let started = std::time::Instant::now();
    assert_eq!(v.replace_comments(0, many("a")), BTreeSet::from([1]));
    assert!(v.replace_comments(0, many("a")).is_empty(), "nothing changed");
    let mut one_more = many("a");
    one_more.insert((2, 0), "b".into());
    assert_eq!(v.replace_comments(0, one_more), BTreeSet::from([2]));
    assert_eq!(v.pending_comments_len(), 60_001);
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(10), "three reloads took {took:?}");
}

fn scratch(digest_byte: u8, name: &str) -> ImageTab {
    let digest = [digest_byte; 32];
    ImageTab {
        image_id: scratch_image_id(&digest),
        name: name.into(),
        path: PathBuf::from(name),
        kind: ImageKind::Pe,
        bits: 64,
        base: 0x1_4000_0000,
        entry: None,
        sha256: digest,
    }
}

#[test]
fn scratch_ids_come_from_the_digest_and_carry_the_scratch_bit() {
    let a = scratch_image_id(&[0x11; 32]);
    let b = scratch_image_id(&[0x22; 32]);
    assert_eq!(a, scratch_image_id(&[0x11; 32]), "same digest → same id");
    assert_ne!(a, b);
    assert!(is_scratch(a) && is_scratch(b));
    assert!(!is_scratch(1) && !is_scratch(0), "project ids are small redb numbers");
    assert_eq!(a & SCRATCH_ID_BASE, SCRATCH_ID_BASE);
    assert_eq!(scratch_image_id(&[0xff; 32]), SCRATCH_ID_BASE | (u64::MAX >> 1));
}

#[test]
fn a_second_scratch_image_is_added_not_substituted() {
    // Владелец 2026-09-18: второй брошенный модуль без проекта заменял
    // первый, и его анализ пропадал.
    let base = 0x1_4000_0000;
    let mut v = ViewState::default();
    let a = scratch(0xaa, "a.exe");
    let b = scratch(0xbb, "b.exe");
    v.add_scratch(a.clone());
    v.set_functions(
        a.image_id,
        vec![FunctionRow::folded(base + 0x1000, base, Some("alpha"), None)],
        None,
    );
    v.set_snapshot(
        a.image_id,
        0x1000,
        FunctionSnapshot { listing: "alpha list".into(), ..Default::default() },
    );

    v.add_scratch(b.clone());
    assert_eq!(v.images().len(), 2, "both samples are open");
    assert_eq!(v.images()[0].image_id, a.image_id);
    assert_eq!(v.images()[1].image_id, b.image_id);
    assert_eq!(v.current_tab(), Some(b.image_id), "the new sample is selected");
    assert!(v.library_collapsed(), "still no project");
    assert_eq!(ready_rows(&v, a.image_id)[0].name, "alpha", "the first sample keeps its functions");
    assert!(
        matches!(v.snapshot_of(a.image_id, 0x1000), Some(LoadState::Ready(_))),
        "…and its analysis"
    );
    assert!(v.select_tab(a.image_id));
    assert_eq!(v.current_rva(), Some(0x1000), "each tab keeps its own position");
}

#[test]
fn the_same_file_dropped_twice_selects_its_tab() {
    let mut v = ViewState::default();
    let a = scratch(0xaa, "a.exe");
    let b = scratch(0xbb, "b.exe");
    v.add_scratch(a.clone());
    v.add_scratch(b.clone());
    assert_eq!(v.current_tab(), Some(b.image_id));
    // Same digest, dropped from another path: no second tab, just select.
    let mut again = a.clone();
    again.path = PathBuf::from("copy/a.exe");
    v.add_scratch(again);
    assert_eq!(v.images().len(), 2, "no duplicate tab");
    assert_eq!(v.current_tab(), Some(a.image_id), "its existing tab is selected");
    assert_eq!(v.images()[0].path, PathBuf::from("a.exe"), "the open tab is left as is");
}

#[test]
fn opening_a_project_keeps_scratch_tabs() {
    let base = 0x1_4000_0000;
    let mut v = ViewState::default();
    let s = scratch(0xcc, "solo.exe");
    v.add_scratch(s.clone());
    v.set_functions(
        s.image_id,
        vec![FunctionRow::folded(base + 0x1000, base, Some("solo"), None)],
        None,
    );
    v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base), tab(2, base)]);
    let ids: Vec<u64> = v.images().iter().map(|i| i.image_id).collect();
    assert_eq!(ids, vec![s.image_id, 1, 2], "MP-1: the project's tabs join the open ones");
    assert_eq!(v.current_tab(), Some(1));
    assert!(!v.library_collapsed());
    assert_eq!(ready_rows(&v, s.image_id)[0].name, "solo", "the scratch analysis is kept");

    // A project with no working tabs yet (how the app opens one): the
    // scratch tab stays current instead of the workspace going empty.
    let mut v = ViewState::default();
    v.add_scratch(s.clone());
    v.set_project(PathBuf::from("foo.vectre"), Vec::new());
    assert_eq!(v.current_tab(), Some(s.image_id));
    assert_eq!(v.images().len(), 1);

    // Closing the project drops its tabs, not the session's scratch tabs.
    v.push_image(tab(1, base));
    assert_eq!(v.current_tab(), Some(1));
    assert_eq!(v.close_project(std::path::Path::new("foo.vectre")), Some(0));
    let ids: Vec<u64> = v.images().iter().map(|i| i.image_id).collect();
    assert_eq!(ids, vec![s.image_id]);
    assert_eq!(v.current_tab(), Some(s.image_id));
    assert!(v.library_collapsed());
}

#[test]
fn current_functions_with_id_pairs_the_rows_with_the_current_tab() {
    let mut v = ViewState::default();
    assert!(v.current_functions_with_id().is_none(), "no tab → nothing");
    let base = 0x1_4000_0000;
    v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base), tab(2, base)]);
    v.set_functions(2, vec![FunctionRow::folded(base + 0x1000, base, None, None)], None);
    assert!(v.current_functions_with_id().is_none(), "tab 1 has no rows yet");
    assert!(v.select_tab(2));
    let (id, state) = v.current_functions_with_id().expect("tab 2 rows");
    assert_eq!(id, 2);
    assert!(matches!(state, LoadState::Ready(rows) if rows.len() == 1));
}

// --- D2-B4: LRU + nav_status bitmap ------------------------------------

fn light_snap_with_kinds(kinds: u8) -> FunctionSnapshot {
    FunctionSnapshot { light: true, suspicious_kinds: kinds, ..Default::default() }
}

#[test]
fn nav_status_mirrors_snapshot_state_across_all_setters() {
    let mut v = ViewState::default();
    v.set_snapshot_loading(1, 0x1000);
    assert!(matches!(v.nav_status_of(1, 0x1000), Some(b) if b.kind == NavStatusKind::Loading));
    v.set_snapshot(1, 0x1000, light_snap_with_kinds(0b0101));
    let b = v.nav_status_of(1, 0x1000).expect("Ready mirrors");
    assert_eq!(b.kind, NavStatusKind::Ready);
    assert_eq!(b.suspicious_kinds, 0b0101, "suspicious_kinds propagate to nav_status");
    v.set_snapshot_failed(1, 0x1000, "boom");
    let b = v.nav_status_of(1, 0x1000).expect("Failed mirrors");
    assert_eq!(b.kind, NavStatusKind::Failed);
    assert_eq!(b.suspicious_kinds, 0);
}

#[test]
fn lru_evicts_the_oldest_light_snapshot_but_keeps_nav_status() {
    let mut v = ViewState::default();
    // Заполняем cap + 1 разными адресами.
    for i in 0..SNAPSHOTS_LIGHT_CAP {
        v.set_snapshot(1, i as u64 * 4, light_snap_with_kinds(0));
    }
    assert_eq!(v.snapshots_light_lru_len(), SNAPSHOTS_LIGHT_CAP, "LRU filled to cap");
    // Первый — самый старый — ещё в карте.
    assert!(v.snapshot_of(1, 0).is_some(), "oldest is present before overflow");
    // Ещё один — эвиктит первый.
    v.set_snapshot(1, SNAPSHOTS_LIGHT_CAP as u64 * 4, light_snap_with_kinds(0));
    assert_eq!(v.snapshots_light_lru_len(), SNAPSHOTS_LIGHT_CAP, "cap holds");
    assert!(v.snapshot_of(1, 0).is_none(), "oldest evicted from snapshots");
    assert!(
        v.nav_status_of(1, 0).is_some(),
        "…but nav_status survives — navigator keeps its Ready color"
    );
}

#[test]
fn a_full_snapshot_is_never_evicted_and_upgrades_kick_light_out_of_lru() {
    let mut v = ViewState::default();
    // Light сначала (в LRU), потом апгрейд до full — светлый уходит из LRU.
    v.set_snapshot(1, 0x1000, light_snap_with_kinds(0));
    assert_eq!(v.snapshots_light_lru_len(), 1);
    let full = FunctionSnapshot { light: false, ..Default::default() };
    v.set_snapshot(1, 0x1000, full);
    assert_eq!(v.snapshots_light_lru_len(), 0, "full upgrade removed from LRU");
    // Даже переполнив LRU другими light-функциями, full не эвиктится.
    for i in 1..=SNAPSHOTS_LIGHT_CAP + 5 {
        v.set_snapshot(1, i as u64 * 4, light_snap_with_kinds(0));
    }
    assert!(v.snapshot_of(1, 0x1000).is_some(), "full snapshot survives LRU pressure");
}

#[test]
fn rename_keeps_the_light_snapshot_and_nav_status() {
    // A light snapshot is a status only (no names): a rename keeps it,
    // its LRU slot and the navigator colour.
    let mut v = ViewState::default();
    let base = 0x1_4000_0000;
    v.push_image(tab(1, base));
    v.set_functions(1, vec![FunctionRow::folded(base + 0x1000, base, None, None)], None);
    v.set_snapshot(1, 0x1000, light_snap_with_kinds(0b0010));
    assert!(v.rename_function(1, 0x1000, "parse"));
    assert!(v.snapshot_of(1, 0x1000).is_some(), "the status snapshot stays");
    assert_eq!(v.snapshots_light_lru_len(), 1, "…in its LRU slot");
    let b = v.nav_status_of(1, 0x1000).expect("nav_status kept");
    assert_eq!(b.kind, NavStatusKind::Ready, "rename does not change analysis status");
    assert_eq!(b.suspicious_kinds, 0b0010, "suspicious_kinds survive rename");
}

/// RV-H H3 (17): a rename makes every full snapshot of the image stale —
/// the caller's C, its neighbours in the listing, its xrefs carry the
/// callee's name. The current one is asked again once and stays on
/// screen until the reprinted one arrives; a reprint that raced with
/// another rename is asked again too.
#[test]
fn a_rename_makes_every_full_snapshot_of_the_image_stale() {
    let mut v = ViewState::default();
    let base = 0x1_4000_0000;
    v.push_image(tab(1, base));
    let rows: Vec<FunctionRow> = [0x1000, 0x2000]
        .into_iter()
        .map(|r| FunctionRow::folded(base + r, base, None, None))
        .collect();
    v.set_functions(1, rows, None);
    let printed = |names_version| FunctionSnapshot {
        c: "sub_140002000();".into(),
        names_version,
        ..Default::default()
    };
    assert!(v.select_function(0x1000));
    v.set_snapshot(1, 0x1000, printed(v.names_version(1)));
    assert_eq!(v.needs_snapshot(), None, "printed with the current names");

    assert!(v.rename_function(1, 0x2000, "parse"), "the callee, not the shown function");
    assert_eq!(v.needs_snapshot(), Some((1, base + 0x1000, 0x1000)), "the caller reprints");
    assert!(v.has_displayable_snapshot(1, 0x1000), "the old text stays until then");
    v.mark_full_upgrade_pending(1, 0x1000);
    assert_eq!(v.needs_snapshot(), None, "asked once");

    let asked_with = v.names_version(1);
    assert!(v.rename_function(1, 0x2000, "parse2"), "renamed again while printing");
    v.set_snapshot(1, 0x1000, printed(asked_with));
    assert_eq!(v.needs_snapshot(), Some((1, base + 0x1000, 0x1000)), "a stale reprint");
    v.mark_full_upgrade_pending(1, 0x1000);
    v.set_snapshot(1, 0x1000, printed(v.names_version(1)));
    assert_eq!(v.needs_snapshot(), None);

    // A reload that changes a name on disk does the same.
    v.replace_overlay(0, [((1, 0x2000), "from_mcp".to_owned())].into());
    assert_eq!(v.needs_snapshot(), Some((1, base + 0x1000, 0x1000)));
}

#[test]
fn remove_image_tab_clears_nav_status_and_lru_for_that_image() {
    let mut v = ViewState::default();
    let base = 0x1_4000_0000;
    v.push_image(tab(1, base));
    v.push_image(tab(2, base));
    v.set_snapshot(1, 0x1000, light_snap_with_kinds(0));
    v.set_snapshot(2, 0x1000, light_snap_with_kinds(0));
    assert_eq!(v.snapshots_light_lru_len(), 2);
    v.remove_image_tab(1);
    assert_eq!(v.snapshots_light_lru_len(), 1, "only image 1 was purged from LRU");
    assert!(v.nav_status_of(1, 0x1000).is_none(), "nav_status of dropped image cleared");
    assert!(v.nav_status_of(2, 0x1000).is_some(), "…and untouched for the other image");
}

/// MG-5: подсветка агента — своя у каждой вкладки, по режимам, с
/// пределом (вышло бы больше — не тронута), клик пользователя её не
/// снимает, закрытие вкладки — снимает.
#[test]
fn the_agent_highlight_is_per_tab_and_survives_clicks() {
    use vect_mcp::HighlightMode as M;
    let mut v = ViewState::new();
    v.images = vec![tab(1, 0x1_4000_0000), tab(2, 0x1_4000_0000)];
    assert_eq!(v.set_agent_highlight(1, &[3, 1, 2, 2], M::Replace, 8), Ok(3));
    assert_eq!(v.set_agent_highlight(2, &[9], M::Add, 8), Ok(1));
    assert_eq!(v.set_agent_highlight(1, &[4], M::Add, 8), Ok(4));
    assert_eq!(v.set_agent_highlight(1, &[5, 6, 7, 8, 9], M::Add, 8), Err(9));
    assert_eq!(v.agent_highlight_count(1), 4, "an overflow changes nothing");
    assert_eq!(v.set_agent_highlight(1, &[1, 99], M::Clear, 8), Ok(3));
    v.select_listing(0x1_4000_1000);
    assert_eq!(
        v.agent_highlight(1).map(|s| s.iter().copied().collect::<Vec<_>>()),
        Some(vec![2, 3, 4]),
        "a user click leaves the agent highlight alone"
    );
    assert_eq!(v.agent_highlight_count(2), 1, "each tab has its own");
    assert_eq!(v.set_agent_highlight(2, &[], M::Clear, 8), Ok(0));
    assert!(v.agent_highlight(2).is_none());
    v.forget_image(1);
    assert_eq!(v.agent_highlight_count(1), 0, "a closed tab drops its highlight");
}

/// MEM-2 (INV-2 п. 3): полные снимки — LRU [`SNAPSHOTS_FULL_CAP`], текущий
/// снимок вкладки закреплён; под давлением памяти — только закреплённые.
#[test]
fn full_snapshots_are_capped_and_the_current_one_is_pinned() {
    let base = 0x1400_0000;
    let mut v = ViewState::new();
    v.set_project(PathBuf::from("a.vectre"), vec![tab(1, base)]);
    let rows: Vec<FunctionRow> =
        (1..=200u64).map(|i| FunctionRow::folded(base + i * 0x10, base, None, None)).collect();
    v.set_functions(1, rows, None);
    assert!(v.select_tab(1) || v.current_tab() == Some(1));
    assert!(v.select_function(0x10));
    let full = || FunctionSnapshot { light: false, ..Default::default() };
    for i in 1..=100u64 {
        v.set_snapshot(1, i * 0x10, full());
    }
    assert_eq!(v.full_snapshots(), SNAPSHOTS_FULL_CAP);
    assert!(v.has_displayable_snapshot(1, 0x10), "the current snapshot is pinned");
    assert!(!v.has_displayable_snapshot(1, 0x20), "the oldest unpinned one is evicted");
    assert!(
        matches!(v.nav_status_of(1, 0x20), Some(b) if b.kind == NavStatusKind::Ready),
        "an evicted snapshot keeps its navigator status"
    );
    assert!(v.has_displayable_snapshot(1, 100 * 0x10));

    v.shrink_full_snapshots(true);
    assert_eq!(v.full_snapshots(), 1, "under memory pressure only the pinned one stays");
    assert!(v.has_displayable_snapshot(1, 0x10));
    v.shrink_full_snapshots(false);
    v.set_snapshot(1, 0x30, full());
    assert_eq!(v.full_snapshots(), 2);
}
