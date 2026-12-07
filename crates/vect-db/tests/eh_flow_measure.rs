//! EH-FLOW E0 measure (`#[ignore]`, release): what the C++ exception note
//! costs on one large x86 image.
//!
//! Every function of the image with a CFG is decompiled the way the honesty
//! gate prints it (signatures warmed first, L2 evicted every 16 functions).
//! The test prints:
//!
//! - the totals: functions, with C, `done`, undefined reads in `done`;
//! - each EH note kind of the C view (`Cleanup`, `Try`, `Unreadable`; built
//!   in `vect_db`'s `exception_query` from rdex `x86_cxx_frame`): functions
//!   where `ExceptionFlow` is the only diagnostic, functions with other
//!   diagnostics too, and a histogram of those other kinds (functions per
//!   kind);
//! - for `Cleanup`, how far the inline-cleanup certificate
//!   (`exception_query/inline_cleanup.rs`) got: two public signs (a one-block
//!   CFG, its first gate; C with no `__vect_fs_base` left in it) and, since
//!   E2, its typed reason (`vect_db::cleanup_certificate`), each split by the
//!   outcome of the state proof;
//! - EH-FLOW E2: the outcome of the state proof (`vect_db::eh_states`):
//!   `Proven` or the refusal reason, per kind (`Cleanup`, `Try`), for
//!   functions whose only diagnostic is `ExceptionFlow` and for the others,
//!   with up to three examples (address and refusal) per reason. This is the E2 ceiling;
//!   E2 itself changes no C, so `done` stays as it was.
//!
//! Inputs, `vect_image::test_input::local_input` keys:
//!
//! - `VECTRE_EH_IMAGE` — the image (the owner's: `Engine.dll` of a game dump);
//! - `VECTRE_EH_LIST` — optional output TSV, one row per function:
//!   `va  done  eh-kind  diagnostic-kinds` (kind `-` when there is no note;
//!   kinds sorted, unique, comma-separated);
//! - `VECTRE_EH_BASE` — optional TSV of an earlier run. The test then prints
//!   the comparison: `done` transitions (`partial->done`, `done->partial`),
//!   per EH kind, and the diagnostic sets the moved functions had before
//!   (fixed) or have now (new partial). This replaces the throwaway `cmp.py`
//!   for the done/partial question; a text diff of the C itself is not kept.
//!
//! ```text
//! cargo xtask measure eh_flow_measure
//! VECTRE_EH_LIST=<before.tsv> cargo xtask measure eh_flow_measure   # on master
//! VECTRE_EH_BASE=<before.tsv> cargo xtask measure eh_flow_measure   # on the branch
//! ```

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Instant;

use vect_db::queries::{Function, cfg, functions};
use vect_decomp::DiagnosticKind;

#[test]
#[ignore = "measure: an image outside the corpus, release"]
fn eh_flow_measure() {
    std::thread::Builder::new()
        .stack_size(vect_db::ANALYSIS_STACK)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

/// EH note kind, from the stable comment the C view prints.
fn eh_kind(text: &str) -> &'static str {
    if text.contains("C++ EH: try/catch is not reconstructed") {
        "Try"
    } else if text.contains("C++ EH: on exception, cleanup") {
        "Cleanup"
    } else if text.contains("C++ EH: exception metadata unreadable") {
        "Unreadable"
    } else {
        "-"
    }
}

#[derive(Default)]
struct Kind {
    only_eh: usize,
    with_other: usize,
    done: usize,
    other: BTreeMap<String, usize>,
    one_block: usize,
    fs_hidden: usize,
    /// State proof outcome -> [EH-only, with other diagnostics].
    proof: BTreeMap<&'static str, [usize; 2]>,
    /// Cleanup certificate outcome -> [state proven, state refused].
    certificate: BTreeMap<&'static str, [usize; 2]>,
}

const EXAMPLES: usize = 3;

/// One TSV row: (done, eh kind, diagnostic kinds).
type Row = (bool, String, String);

fn run() {
    let t0 = Instant::now();
    let Some(path) = vect_image::test_input::local_input_or_missing("VECTRE_EH_IMAGE", "EH image")
    else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let (mut db, img) = vect_db::open_path_with_sidecar(&path, &vect_image::Cancel::none())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    db.set_decomp_working_set(std::num::NonZeroUsize::new(64).unwrap());
    let all = functions(&db, img).clone();
    vect_db::warm_signatures(&db, img, |_, _| true);
    println!("warm {:.1} s", t0.elapsed().as_secs_f64());

    let (mut total, mut with_c, mut done, mut lies) = (0usize, 0usize, 0usize, 0usize);
    let mut kinds: BTreeMap<&'static str, Kind> = BTreeMap::new();
    let mut rows: BTreeMap<u64, Row> = BTreeMap::new();
    let mut examples: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for (i, &addr) in all.iter().enumerate() {
        {
            let f = Function::new(&db, addr);
            let blocks = cfg(&db, img, f).len();
            if blocks == 0 {
                continue;
            }
            total += 1;
            let p = vect_db::decompile(&db, img, f);
            let text = &p.value.text;
            done += usize::from(p.done);
            with_c += usize::from(!text.is_empty());
            if p.done && vect_decomp::undefined_reads(text).is_ok_and(|r| !r.is_empty()) {
                lies += 1;
                println!("undefined read in done {addr:#x}");
            }
            let mut diags: Vec<String> =
                p.diagnostics.iter().map(|d| format!("{:?}", d.kind)).collect();
            diags.sort_unstable();
            diags.dedup();
            let kind = eh_kind(text);
            if kind != "-" {
                if !p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::ExceptionFlow) {
                    println!("EH note without ExceptionFlow {addr:#x}");
                }
                let k = kinds.entry(kind).or_default();
                let other: Vec<&String> = diags.iter().filter(|d| *d != "ExceptionFlow").collect();
                if other.is_empty() {
                    k.only_eh += 1;
                } else {
                    k.with_other += 1;
                }
                for d in other {
                    *k.other.entry(d.clone()).or_default() += 1;
                }
                k.done += usize::from(p.done);
                k.one_block += usize::from(blocks == 1);
                k.fs_hidden += usize::from(!text.contains("__vect_fs_base"));
                let states = vect_db::eh_states(&db, img, f);
                let proof = match &states {
                    Some(Ok(_)) => "Proven",
                    Some(Err(r)) => r.reason(),
                    None => "NoFrame",
                };
                let with_other = usize::from(
                    !p.diagnostics.iter().all(|d| d.kind == DiagnosticKind::ExceptionFlow),
                );
                k.proof.entry(proof).or_default()[with_other] += 1;
                if proof != "Proven" {
                    let seen = examples.entry(proof).or_default();
                    if seen.len() < EXAMPLES {
                        let why = states.and_then(Result::err);
                        seen.push(format!("{addr:#x} {why:?}"));
                    }
                }
                if kind == "Cleanup" {
                    let cert = match vect_db::cleanup_certificate(&db, img, f) {
                        Some(Ok(())) => "Certified",
                        Some(Err(r)) => r.reason(),
                        None => "NoFrame",
                    };
                    k.certificate.entry(cert).or_default()[usize::from(proof != "Proven")] += 1;
                }
            }
            rows.insert(addr, (p.done, kind.to_owned(), diags.join(",")));
        }
        if i % 16 == 0 {
            db.try_evict_l2();
        }
    }
    println!(
        "functions {total}, with C {with_c}, done {done}, undefined reads in done {lies}, {:.1} s",
        t0.elapsed().as_secs_f64()
    );
    for (name, k) in &kinds {
        println!(
            "EH {name}: only ExceptionFlow {}, with other diagnostics {}, done {}",
            k.only_eh, k.with_other, k.done
        );
        let mut hist: Vec<_> = k.other.iter().collect();
        hist.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let hist: Vec<String> = hist.iter().map(|(d, n)| format!("{d} {n}")).collect();
        println!("  other kinds (functions): {}", hist.join(", "));
        if *name == "Cleanup" {
            println!(
                "  certificate: one-block CFG {}, no __vect_fs_base in C {}",
                k.one_block, k.fs_hidden
            );
            println!("  certificate reason: state proven / refused");
            for (reason, [proven, refused]) in &k.certificate {
                println!("    {reason:<24} {proven:>7} {refused:>7}");
            }
        }
    }
    println!("E2 state proof (functions): Cleanup EH-only / other, Try EH-only / other");
    let mut outcomes: Vec<&'static str> =
        kinds.values().flat_map(|k| k.proof.keys().copied()).collect();
    outcomes.sort_unstable();
    outcomes.dedup();
    let cell = |kind: &str, outcome: &str| {
        kinds.get(kind).and_then(|k| k.proof.get(outcome)).copied().unwrap_or_default()
    };
    for outcome in &outcomes {
        let [c0, c1] = cell("Cleanup", outcome);
        let [t0, t1] = cell("Try", outcome);
        println!("  {outcome:<24} {c0:>7} {c1:>7} {t0:>7} {t1:>7}");
    }
    for (reason, seen) in &examples {
        println!("  e.g. {reason}: {}", seen.join("; "));
    }

    if let Some(out) = vect_image::test_input::local_input("VECTRE_EH_LIST") {
        let mut tsv = String::from("va\tdone\teh\tdiagnostics\n");
        for (va, (d, kind, diags)) in &rows {
            let _ = writeln!(tsv, "{va:#x}\t{d}\t{kind}\t{diags}");
        }
        std::fs::write(&out, tsv).unwrap_or_else(|e| panic!("{out}: {e}"));
        println!("list {out}");
    }
    if let Some(base) = vect_image::test_input::local_input("VECTRE_EH_BASE") {
        let text = std::fs::read_to_string(&base).unwrap_or_else(|e| panic!("{base}: {e}"));
        compare(&parse(&text), &rows);
    }
}

fn parse(tsv: &str) -> BTreeMap<u64, Row> {
    tsv.lines()
        .skip(1)
        .filter_map(|line| {
            let mut c = line.split('\t');
            let va = u64::from_str_radix(c.next()?.trim_start_matches("0x"), 16).ok()?;
            let done = c.next()? == "true";
            Some((va, (done, c.next()?.to_owned(), c.next().unwrap_or("").to_owned())))
        })
        .collect()
}

/// Print how `done` moved between an earlier run and this one.
fn compare(before: &BTreeMap<u64, Row>, after: &BTreeMap<u64, Row>) {
    let done = |m: &BTreeMap<u64, Row>| m.values().filter(|r| r.0).count();
    println!(
        "compare: functions {} -> {}, done {} -> {}",
        before.len(),
        after.len(),
        done(before),
        done(after)
    );
    let mut moves: BTreeMap<String, usize> = BTreeMap::new();
    let mut why: BTreeMap<String, usize> = BTreeMap::new();
    for (va, a) in before {
        let Some(b) = after.get(va) else { continue };
        if a.0 == b.0 {
            continue;
        }
        let (dir, diags) = if b.0 { ("partial->done", &a.2) } else { ("done->partial", &b.2) };
        *moves.entry(format!("{dir} eh {}", a.1)).or_default() += 1;
        *why.entry(format!("{dir}: {diags}")).or_default() += 1;
    }
    for (m, n) in &moves {
        println!("  {m}: {n}");
    }
    let mut why: Vec<_> = why.into_iter().collect();
    why.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (w, n) in why.iter().take(25) {
        println!("  {n} {w}");
    }
}
