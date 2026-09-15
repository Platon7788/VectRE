//! Золотой вид `structure` на конструкторах `cond`/`loops`/`switch` (B3, задачи 4–5).
//! Дым: Od и хотя бы `cond-x64-O2` / `loops-x86-Od` / `switch-x64-O2`. Полная матрица — задача 6.

mod common;
use common::corpus::corpus_dir;

use vect_analysis::oracle2::seed_machine;
use vect_db::queries::{Function, image_map, vir_ssa};
use vect_db::{PageSource, high, open};
use vect_decomp::{
    Budget, DiagnosticKind, Profile, Region, RegionId, Structured, build_structure, eval_high,
    eval_structure, stmt_coverage,
};
use vect_symbols::pdb_functions;
use vect_vir_interp::states::states;

fn skip_seq(st: &Structured, id: RegionId) -> &Region {
    match st.region(id) {
        Region::Seq(xs) if xs.len() == 1 => skip_seq(st, xs[0]),
        r => r,
    }
}

fn addr_of(pdb: &[u8], base: u64, name: &str) -> u64 {
    pdb_functions(pdb, base)
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name}: not in the PDB"))
        .addr
}

fn walk_kinds(st: &Structured, mut pred: impl FnMut(&Region) -> bool) -> usize {
    let Some(root) = st.root else {
        return 0;
    };
    let mut stack = vec![root];
    let mut seen = std::collections::HashSet::new();
    let mut n = 0;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let r = st.region(id);
        if pred(r) {
            n += 1;
        }
        match r {
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                if let Some(e) = els {
                    stack.push(*e);
                }
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => stack.push(*body),
            Region::Switch { cases, default, .. } => {
                stack.extend(cases.iter().map(|(_, b)| *b));
                if let Some(d) = default {
                    stack.push(*d);
                }
            }
            _ => {}
        }
    }
    n
}

fn count_kind(st: &Structured, pred: impl Fn(&Region) -> bool) -> usize {
    walk_kinds(st, pred)
}

struct Opened {
    db: vect_db::Database,
    img: vect_db::ImageInput,
    pdb: Vec<u8>,
    base: u64,
}

fn open_corpus(name: &str) -> Opened {
    let exe = corpus_dir().join("build").join(name);
    let file = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = open(&file).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    Opened { db, img, pdb, base }
}

impl Opened {
    fn structure_of(&self, name: &str) -> Structured {
        let f = Function::new(&self.db, addr_of(&self.pdb, self.base, name));
        let h = high(&self.db, self.img, f);
        assert!(h.done, "{name}: {:?}", h.diagnostics);
        let ssa =
            vir_ssa(&self.db, self.img, f).as_ref().unwrap_or_else(|e| panic!("{name}: SSA: {e}"));
        let pages = PageSource::new(&self.db, self.img);
        let p = build_structure(
            &h.value,
            Some(ssa),
            Some(&pages),
            Budget::deterministic(Profile::Default),
        );
        assert!(
            p.done
                || p.diagnostics.iter().all(|d| matches!(
                    d.kind,
                    DiagnosticKind::IndirectUnresolved
                        | DiagnosticKind::Flattening
                        | DiagnosticKind::VmDispatcher
                        | DiagnosticKind::ExceptionFlow
                )),
            "{name}: {:?}",
            p.diagnostics
        );
        stmt_coverage(&h.value, &p.value).unwrap_or_else(|e| panic!("{name}: покрытие: {e}"));
        p.value
    }
}

fn assert_no_goto(name: &str, st: &Structured) {
    assert_eq!(count_kind(st, |r| matches!(r, Region::Goto(_))), 0, "{name}: {st:?}");
}

fn is_exit_arm(st: &Structured, id: RegionId) -> bool {
    match skip_seq(st, id) {
        Region::Seq(xs) => xs.iter().all(|&c| is_exit_arm(st, c)),
        Region::If { then, els, .. } => {
            is_exit_arm(st, *then) && els.is_none_or(|e| is_exit_arm(st, e))
        }
        Region::Return { .. }
        | Region::Break
        | Region::Continue
        | Region::Leaf(_)
        | Region::Goto(_) => true,
        _ => false,
    }
}

fn gold_root_has(st: &Structured, pred: impl Fn(&Region) -> bool) -> bool {
    let Some(root) = st.root else {
        return false;
    };
    fn rec(st: &Structured, id: RegionId, pred: &impl Fn(&Region) -> bool) -> bool {
        match skip_seq(st, id) {
            Region::Seq(xs) => {
                let xs = xs.clone();
                xs.iter().any(|&c| rec(st, c, pred))
            }
            Region::If { then, els: Some(e), .. } => {
                let then = *then;
                let e = *e;
                if pred(st.region(id)) {
                    return true;
                }
                let t_exit = is_exit_arm(st, then);
                let e_exit = is_exit_arm(st, e);
                let t_has = rec(st, then, pred);
                let e_has = rec(st, e, pred);
                matches!(
                    (t_exit, e_exit, t_has, e_has),
                    (true, false, _, true) | (false, true, true, _) | (false, false, true, true)
                )
            }
            r => pred(r),
        }
    }
    rec(st, root, &pred)
}

fn assert_kind(name: &str, st: &Structured, pred: impl Fn(&Region) -> bool, what: &str) {
    assert!(gold_root_has(st, pred), "{name}: нет {what}: {st:?}");
}

#[test]
fn cond_x64_od_is_if_without_goto() {
    let c = open_corpus("cond-x64-Od.exe");
    for name in ["sign", "classify", "nested", "in_range", "either", "both_or_neither"] {
        let st = c.structure_of(name);
        assert_no_goto(name, &st);
        assert_kind(name, &st, |r| matches!(r, Region::If { .. }), "If");
    }
}

#[test]
fn loops_x64_od_gold_kinds_without_goto() {
    let c = open_corpus("loops-x64-Od.exe");
    let sum_to = c.structure_of("sum_to");
    assert_no_goto("sum_to", &sum_to);
    assert_kind("sum_to", &sum_to, |r| matches!(r, Region::While { .. }), "While");

    let count_down = c.structure_of("count_down");
    assert_no_goto("count_down", &count_down);
    assert_kind("count_down", &count_down, |r| matches!(r, Region::DoWhile { .. }), "DoWhile");

    let product = c.structure_of("product");
    assert_no_goto("product", &product);
    assert_kind(
        "product",
        &product,
        |r| matches!(r, Region::For { .. } | Region::While { .. }),
        "For|While",
    );

    let collatz = c.structure_of("collatz");
    assert_no_goto("collatz", &collatz);
    assert_kind("collatz", &collatz, |r| matches!(r, Region::While { .. }), "While");

    for name in ["first_over", "sum_odd", "grid"] {
        let st = c.structure_of(name);
        assert_no_goto(name, &st);
        assert_kind(
            name,
            &st,
            |r| matches!(r, Region::For { .. } | Region::While { .. }),
            "For|While",
        );
    }
}

#[test]
fn cond_x64_o2_and_loops_x86_od_smoke() {
    let cond = open_corpus("cond-x64-O2.exe");
    let sign = cond.structure_of("sign");
    assert_no_goto("sign@O2", &sign);
    assert_kind("sign@O2", &sign, |r| matches!(r, Region::If { .. }), "If");

    let loops = open_corpus("loops-x86-Od.exe");
    let sum_to = loops.structure_of("sum_to");
    assert_no_goto("sum_to@x86", &sum_to);
    assert_kind("sum_to@x86", &sum_to, |r| matches!(r, Region::While { .. }), "While");
    let count_down = loops.structure_of("count_down");
    assert_no_goto("count_down@x86", &count_down);
    assert_kind("count_down@x86", &count_down, |r| matches!(r, Region::DoWhile { .. }), "DoWhile");
    let product = loops.structure_of("product");
    assert_no_goto("product@x86", &product);
    assert_kind(
        "product@x86",
        &product,
        |r| matches!(r, Region::For { .. } | Region::While { .. }),
        "For|While",
    );
}

#[test]
fn switch_x64_od_and_o2_are_switch_without_goto() {
    for bin in ["switch-x64-Od.exe", "switch-x64-O2.exe"] {
        let c = open_corpus(bin);
        for name in ["dense", "sparse", "fall", "ranges", "chained"] {
            let st = c.structure_of(name);
            assert_no_goto(&format!("{name}@{bin}"), &st);
            assert_kind(
                &format!("{name}@{bin}"),
                &st,
                |r| matches!(r, Region::Switch { .. }),
                "Switch",
            );
        }
    }
}

/// Таблица `dense` @ Od: 2″ Stop дерева vs High на 8 состояниях.
#[test]
fn switch_x64_od_dense_stop_agrees_on_eight_states() {
    let c = open_corpus("switch-x64-Od.exe");
    let f = Function::new(&c.db, addr_of(&c.pdb, c.base, "dense"));
    let h = high(&c.db, c.img, f);
    assert!(h.done, "dense: {:?}", h.diagnostics);
    let ssa = vir_ssa(&c.db, c.img, f).as_ref().unwrap_or_else(|e| panic!("dense: SSA: {e}"));
    let pages = PageSource::new(&c.db, c.img);
    let p =
        build_structure(&h.value, Some(ssa), Some(&pages), Budget::deterministic(Profile::Default));
    stmt_coverage(&h.value, &p.value).unwrap_or_else(|e| panic!("dense: покрытие: {e}"));
    let image = image_map(&c.db, c.img);
    for (i, st) in states().iter().take(8).enumerate() {
        let mut m_high = seed_machine(st, 64, Some(image));
        let mut m_tree = seed_machine(st, 64, Some(image));
        let high_stop = eval_high(&mut m_high, &h.value, ssa.entry_addr, ssa.end);
        let tree_stop = eval_structure(&mut m_tree, &p.value, &h.value, ssa.entry_addr, ssa.end);
        assert_eq!(
            high_stop.as_ref().ok(),
            tree_stop.as_ref().ok(),
            "dense Od #{i}: High {high_stop:?} дерево {tree_stop:?}"
        );
    }
}
