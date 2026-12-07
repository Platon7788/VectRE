//! LST-1: режим имён в листинге, C и перекрёстках снимка — на корпусе с
//! искажёнными именами, подставленными картой имён App.

use super::*;
use vect_db::NameDisplay;

/// Весь текст строки: метка, мнемоника, операнды, комментарий.
fn line_text(l: &Line) -> String {
    let mut out = String::new();
    for t in l.prefix.iter().chain(&l.mnemonic).chain(&l.operands).chain(&l.comment) {
        out.push_str(&t.text);
        out.push(' ');
    }
    out
}

/// Слот корпуса после discovery и адреса `busy` и `main` (по PDB).
fn corpus() -> Option<(Opened, u64, u64)> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return None;
    }
    let pdb = path.with_extension("pdb");
    let slot = open_slot(&path, Some(&pdb), Arc::from(Vec::<u64>::new())).expect("corpus");
    let _ = functions_of(&slot.db, slot.img).clone();
    slot.functions_final.store(true, Ordering::Relaxed);
    slot.facts.mark_ready();
    let pdb_names = vect_db::pdb_names(&slot.db, slot.img).clone();
    let addr = |n: &str| *pdb_names.iter().find(|(_, x)| *x == n).map(|(a, _)| a).expect(n);
    Some((slot.clone(), addr("busy"), addr("main")))
}

/// Карта имён App с искажёнными именами: `busy` — `ns::busy(int)`, `main`
/// — `Foo::run(void)` (так их назвал бы экспорт или PDB C++).
fn mangled(busy: u64, main: u64) -> Arc<BTreeMap<u64, String>> {
    Arc::new(BTreeMap::from([
        (busy, "?busy@ns@@YAHH@Z".to_owned()),
        (main, "?run@Foo@@QEAAXXZ".to_owned()),
    ]))
}

#[test]
fn the_listing_header_and_code_xrefs_follow_the_name_mode() {
    let Some((slot, busy, main)) = corpus() else { return };
    let names = mangled(busy, main);
    let key = ListingDoc::chunk_key(busy);
    let header = |mode| {
        let (lines, _) =
            build_chunk(&slot, key, &names, &BTreeMap::new(), mode, Default::default());
        let at_busy: Vec<String> =
            lines.iter().filter(|l| l.address == Some(busy)).map(line_text).collect();
        at_busy.join("\n")
    };
    let short = header(NameDisplay::Short);
    assert!(short.contains("ns::busy(int)"), "the proc line: {short}");
    assert!(short.contains(" ns::busy("), "the signature names it for C: {short}");
    assert!(short.contains("Foo::run(void)+"), "CODE XREF by the caller's shown name: {short}");
    assert!(!short.contains("?busy@ns@@"), "{short}");
    let full = header(NameDisplay::Full);
    assert!(full.contains("int __cdecl ns::busy(int)"), "{full}");
    let raw = header(NameDisplay::Mangled);
    assert!(raw.contains("?busy@ns@@YAHH@Z") && raw.contains("?run@Foo@@QEAAXXZ+"), "{raw}");
}

#[test]
fn the_snapshot_prints_c_names_and_shows_xrefs_in_the_mode() {
    let Some((slot, busy, main)) = corpus() else { return };
    let names = mangled(busy, main);
    let mut report = |_: crate::analysis::AnalysisPhase, _: Option<f32>, _: String| {};
    let mut snap = |mode| {
        snapshot_of(&slot, main, None, None, false, &names, mode, false, &mut report)
            .expect("snapshot")
    };
    let short = snap(NameDisplay::Short);
    // C: имя без параметров, идентификатором C (C2) — `ns_busy(...)`, не
    // `ns::busy(int)(...)`; читаемое имя — в комментарии над объявлением.
    assert!(short.c.contains("ns_busy("), "{}", short.c);
    assert!(short.c.contains("/* ns::busy */"), "{}", short.c);
    assert!(!short.c.contains("ns::busy(") && !short.c.contains("?busy@"), "{}", short.c);
    let callee = short.xrefs_to.iter().find(|x| x.addr == busy).expect("main calls busy");
    assert_eq!(callee.name, "ns::busy(int)");
    let raw = snap(NameDisplay::Mangled);
    assert!(raw.c.contains("/* ?busy@ns@@YAHH@Z */"), "{}", raw.c);
    assert!(raw.c.contains("busy_ns_YAHH_Z("), "{}", raw.c);
    let callee = raw.xrefs_to.iter().find(|x| x.addr == busy).expect("main calls busy");
    assert_eq!(callee.name, "?busy@ns@@YAHH@Z");
}

/// LST-1: цена режима имён на большом образе — строки Функций (демангл
/// раз на имя, на потоке воркера), фильтр на нажатие и сортировка по имени.
/// Образ — ключ `VECTRE_LST_SAMPLE` (`vect_image::test_input::local_input`;
/// у владельца — `Engine.dll` дампа AdenLand).
#[test]
#[ignore = "release measurement: VECTRE_LST_SAMPLE=<image> cargo test -p vect-ui --features test-harness --release --lib -- --ignored lst1_names_measure --nocapture"]
fn lst1_names_measure() {
    use egui_vtable::{ColumnDef, TableRowCtx, TableState};

    use crate::view::FunctionRow;
    use crate::vtable::{FunctionsCtx, function_columns};

    let Some(path) =
        vect_image::test_input::local_input_or_missing("VECTRE_LST_SAMPLE", "large image")
    else {
        return;
    };
    let path = PathBuf::from(path);
    if !path.is_file() {
        eprintln!("skipping: {} not present", path.display());
        return;
    }
    let t = Instant::now();
    let slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("open");
    let found = functions_of(&slot.db, slot.img).clone();
    let base = slot.img.parsed(&slot.db).base();
    eprintln!("open + discovery: {:?}, {} functions", t.elapsed(), found.len());
    let t = Instant::now();
    let plain = vect_db::plain_function_names(&slot.db, slot.img, &found);
    eprintln!("plain names (fold): {:?}", t.elapsed());
    let names: Vec<String> = found
        .iter()
        .map(|a| plain.get(a).cloned().unwrap_or_else(|| format!("sub_{a:X}")))
        .collect();
    let t = Instant::now();
    let mangled = names.iter().filter(|n| vect_db::name_forms(n).is_some()).count();
    eprintln!("demangle every name once (cold cache): {:?}, {mangled} mangled", t.elapsed());
    let t = Instant::now();
    let rows: Vec<FunctionRow> = found
        .iter()
        .map(|&a| FunctionRow::folded(a, base, None, plain.get(&a).map(String::as_str)))
        .collect();
    eprintln!("rows (forms from the warm cache): {:?}", t.elapsed());

    let cols: [ColumnDef; 2] = function_columns(crate::i18n::Locale::En, 32);
    for mode in vect_db::NameDisplay::ALL {
        let ctx = FunctionsCtx { mode, loc: crate::i18n::Locale::En };
        let mut state = TableState::new();
        state.set_sort(Some((crate::vtable::FN_COL_NAME, true)));
        let t = Instant::now();
        let all = state.filtered_len_with(&rows, &ctx, 1, &cols);
        let sort = t.elapsed();
        let mut times = Vec::new();
        for (i, needle) in ["g", "ge", "get", "getc", "getco", "getcolor"].iter().enumerate() {
            state.set_filter(needle);
            let t = Instant::now();
            let n = state.filtered_len_with(&rows, &ctx, 1, &cols);
            times.push((needle, n, t.elapsed()));
            let _ = i;
        }
        eprintln!("{mode:?}: sort by name {sort:?} ({all} rows); filter keystrokes {times:?}");
    }
    // Как было до LST-1: сырое имя, без форм.
    let t = Instant::now();
    let n = rows
        .iter()
        .filter(|r| {
            crate::vtable::filter_matches(&r.name, "getcolor")
                || crate::vtable::hex_matches(r.addr, "getcolor")
                || crate::vtable::hex_matches(r.rva, "getcolor")
        })
        .count();
    eprintln!("before LST-1, raw-only filter pass: {:?} ({n} rows)", t.elapsed());
    let ctx = FunctionsCtx { mode: vect_db::NameDisplay::Short, loc: crate::i18n::Locale::En };
    let t = Instant::now();
    let n = rows.iter().filter(|r| r.matches(&ctx, "getcolor")).count();
    eprintln!("LST-1 filter pass (every form): {:?} ({n} rows)", t.elapsed());
}
