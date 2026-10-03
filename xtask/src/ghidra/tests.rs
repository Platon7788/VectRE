use std::path::Path;

use super::headless::headless_in;
use super::metrics::{GotoRate, count_gotos, count_lines};
use super::*;
use crate::compare::sets::Recall;
use crate::compare::truth::corpus_objects;

const FIXTURE: &str = include_str!("../../tests/fixtures/ghidra-export.json");

#[test]
fn the_export_parses_and_the_goto_rate_is_per_thousand_lines() {
    let e = Export::parse(FIXTURE).unwrap();
    assert_eq!(e.program, "sample.exe");
    assert_eq!(e.base, 0x140000000);
    assert_eq!(e.functions.len(), 4);
    assert_eq!(e.functions[1].name, "thunk_FUN_140001010");
    assert!(e.functions[1].thunk);
    assert_eq!(e.functions[3].ranges, vec![(0x140001100, 0x140001120), (0x140001130, 0x140001140)]);
    assert!(e.functions[3].covers(0x140001135));
    assert!(!e.functions[3].covers(0x140001125));
    // Тело 0x100..0x120 и 0x130..0x140 против PDB-длины 0x50 от 0x100:
    // покрыто 0x20 + 0x10.
    assert_eq!(e.functions[3].covered_of(0x140001100, 0x50), 0x30);

    let r = e.goto_rate();
    assert_eq!(r, GotoRate { functions: 3, ok: 2, with_goto: 1, gotos: 3, lines: 150 });
    assert_eq!(r.per_1000(), Some(20.0));
    assert_eq!(count_gotos("int f(void)\n{\n  goto L;\nL:\n  return 1;\n}\n"), 1);
    assert_eq!(count_gotos("  goto L; gotos;\n"), 1);
    assert_eq!(count_gotos("// goto L;\n/* goto */\n * goto\nint x;\n"), 0);
    assert_eq!(count_lines("a\n"), 2);
    assert_eq!(count_lines(""), 0);
    let mut ours = GotoRate::default();
    for c in ["int f(void)\n{\n  goto L;\nL:\n  return 1;\n}\n", "int g(void)\n{\n  return 1;\n}\n"]
    {
        ours.functions += 1;
        ours.ok += 1;
        let g = u64::from(count_gotos(c));
        ours.gotos += g;
        ours.lines += u64::from(count_lines(c));
        if g > 0 {
            ours.with_goto += 1;
        }
    }
    assert_eq!(ours.gotos, 1);
    assert_eq!(ours.with_goto, 1);
    assert!(ours.per_1000().unwrap() > 0.0);
    assert_eq!(e.decompiled_at(0x140001100).unwrap().error.as_deref(), Some("timeout"));
    assert_eq!(
        e.decompiled_at(0x140001000).unwrap().c.as_deref(),
        Some("int f(void)\n{\n  return 1;\n}\n")
    );
}

#[test]
fn the_comparison_counts_both_sides_and_recall_against_the_truth() {
    let e = Export::parse(FIXTURE).unwrap();
    let ghidra = e.addrs();
    let ours: BTreeSet<u64> = [0x140001000, 0x140001010, 0x140001200].into_iter().collect();
    let truth: BTreeSet<u64> =
        [0x140001000, 0x140001020, 0x140001100, 0x140001200].into_iter().collect();
    let c = Comparison::of(&ours, &ghidra, Some(&truth));
    assert_eq!(c.ours, 3);
    assert_eq!(c.theirs, 4);
    assert_eq!(c.both, 2);
    assert_eq!(c.ours_only, vec![0x140001200]);
    assert_eq!(c.theirs_only, vec![0x140001020, 0x140001100]);
    let ro = c.recall_ours.unwrap();
    assert_eq!((ro.hit, ro.total), (2, 4));
    assert_eq!(ro.misses, vec![0x140001020, 0x140001100]);
    let rg = c.recall_theirs.unwrap();
    assert_eq!((rg.hit, rg.total), (3, 4));
    assert_eq!(rg.misses, vec![0x140001200]);
    assert_eq!(Comparison::of(&ours, &ghidra, None).recall_ours, None);
    // Пустая правда — recall 1, а не деление на ноль.
    assert_eq!(Recall::of(&BTreeSet::new(), &ours).share(), 1.0);
}

#[test]
fn a_ghidra_install_is_found_explicitly_by_env_or_by_probing_and_the_newest_wins() {
    let tmp = std::env::temp_dir().join(format!("vectre-ghidra-probe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let mk = |name: &str| {
        let support = tmp.join(name).join("support");
        fs::create_dir_all(&support).unwrap();
        fs::write(headless_in(&tmp.join(name)), "").unwrap();
        tmp.join(name)
    };
    let old = mk("ghidra_11.3_PUBLIC");
    let new = mk("ghidra_12.1_PUBLIC");
    fs::create_dir_all(tmp.join("ghidra_13.0_PUBLIC")).unwrap(); // без support — не считается
    let bare = tmp.join("ghidra_9.0_PUBLIC");
    fs::create_dir_all(&bare).unwrap();

    let roots = vec![tmp.clone()];
    assert_eq!(find_headless(None, None, &roots), Some(headless_in(&new)));
    assert_eq!(find_headless(None, Some(old.to_str().unwrap()), &roots), Some(headless_in(&old)));
    assert_eq!(
        find_headless(Some(&old), Some(new.to_str().unwrap()), &roots),
        Some(headless_in(&old))
    );
    // Явный каталог без скрипта — не найдено, без отката на пробы.
    assert_eq!(find_headless(Some(&bare), None, &roots), None);
    // Переменная с мусором — откат на пробы.
    assert_eq!(find_headless(None, Some(bare.to_str().unwrap()), &roots), Some(headless_in(&new)));
    assert_eq!(find_headless(None, None, &[tmp.join("nowhere")]), None);
    fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn corpus_objects_are_named_from_the_exe_stem() {
    let objs = |s: &str| corpus_objects(Path::new(s));
    assert_eq!(
        objs("corpus/build/cond-x64-Od.exe"),
        Some(BTreeSet::from(["cond.obj".to_string()]))
    );
    assert!(objs("corpus/build/lua-x86-O2.exe").unwrap().contains("lvm.obj"));
    assert!(objs("corpus/build/traps-x64-Od.exe").unwrap().contains("pushret.obj"));
    assert_eq!(objs(r"C:\Windows\System32\notepad.exe"), None);
    assert_eq!(objs("corpus/build/nosuch-x64-Od.exe"), None);
}

#[test]
fn flags_are_parsed_and_the_exe_is_required() {
    let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let a = parse_args(&s(&[
        "a.exe", "--limit", "7", "--c", "--all", "--ghidra", "G", "--json", "j.json",
    ]))
    .unwrap();
    assert_eq!(a.exe, PathBuf::from("a.exe"));
    assert_eq!(a.limit, 7);
    assert!(a.with_c);
    assert!(a.all);
    assert!(!parse_args(&s(&["a.exe"])).unwrap().all);
    assert_eq!(a.ghidra.as_deref(), Some(Path::new("G")));
    assert_eq!(a.json.as_deref(), Some(Path::new("j.json")));
    assert!(parse_args(&s(&[])).is_err());
    assert!(parse_args(&s(&["a.exe", "--bogus"])).is_err());
    assert!(parse_args(&s(&["a.exe", "b.exe"])).is_err());
    assert!(parse_args(&s(&["a.exe", "--limit"])).is_err());
}
