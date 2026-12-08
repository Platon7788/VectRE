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
//!   E2 itself changes no C, so `done` stays as it was;
//! - EH-FLOW E3: the summary (`vect_db::eh_summary`, which carries E2's
//!   answer): functions proven whole, and per kind the unwind steps by
//!   outcome (`OnUnwind::kind`: `Destroy`, `DestroyThrough`, `Call`,
//!   `Delete`, `ConditionalCall`, `CallThenReturn`, `Nothing`, or the
//!   refusal) and the catch clauses by verdict (`NeverResumes` or why
//!   PARTIAL);
//! - EH-FLOW E4b: per kind, proven-whole functions by E2's bookkeeping
//!   answer and whether the C still shows FS; for those with named
//!   bookkeeping and FS shown, the reason the C table gives (`bookkeeping
//!   shown: …`, the pc masked) with up to three examples, and how many
//!   proven functions lost their `NonStack` claims to the escape check;
//! - EH-FLOW E12: per kind, functions whose state proof holds over a merged
//!   join;
//! - the unwind steps refused `StatesUnproven`, split by the function's E2
//!   refusal, with up to three function examples each;
//! - every function whose record place rdex left unknown, with what rdex
//!   read of its frame through `x86_cxx_frame_in` (handler, `FuncInfo`,
//!   handler target, prologue), the function map's evidence for its start,
//!   our CFG's blocks and its first 32 bytes;
//! - the unwind funclets rdex reads as `Body` (distinct funclets), grouped by
//!   shape: their first 24 bytes up to the first `jmp`/`ret` with every
//!   32-bit displacement, immediate and branch offset masked. The top 15
//!   shapes, with counts, two example RVAs and the first one's instructions
//!   (at most 12): what rdex could learn to classify;
//! - the calls a catch clause's path runs on past into another clause (rdex
//!   `FuncletExit::IntoClause`, every such exit of every clause): their
//!   targets with counts, and for the top 3 the target's first 96 bytes and
//!   instructions up to the first `ret` (at most 40): the throw the walk
//!   does not know as one that does not return.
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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Instant;

use iced_x86::{Decoder, DecoderOptions, FlowControl};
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

/// EH note kind, from the stable comment the C view prints. A proven note
/// (E4) is `Try` when it lists catch clauses, else `Cleanup`.
fn eh_kind(text: &str) -> &'static str {
    if text.contains("C++ EH: exception path proven") {
        if text.contains("C++ EH: catch (") { "Try" } else { "Cleanup" }
    } else if text.contains("C++ EH: try/catch is not reconstructed") {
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
    /// E3: functions whose summary is proven whole.
    summary_proven: usize,
    /// E3: unwind steps by outcome.
    unwind: BTreeMap<&'static str, usize>,
    /// E3: catch clauses by verdict.
    catches: BTreeMap<&'static str, usize>,
    /// E4b: proven-whole functions by E2's bookkeeping answer ("Named" or
    /// the gap) -> [no `__vect_fs_base` in C, still there].
    bookkeeping: BTreeMap<&'static str, [usize; 2]>,
    /// E4b: one-block cleanups the certificate proves whose C still shows FS.
    certified_shown: usize,
    /// E4b: named bookkeeping shown in C, by the table's reason.
    shown_why: BTreeMap<String, usize>,
    /// E4b: proven-whole functions where the escape check fired.
    escapes: usize,
    /// E12: functions whose state proof holds over a merged join.
    merged: usize,
    /// E3: `StatesUnproven` unwind steps by the function's E2 refusal.
    unproven_by: BTreeMap<&'static str, usize>,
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
    let mut unplaced: Vec<u64> = Vec::new();
    let mut bodies: BTreeSet<u64> = BTreeSet::new();
    let mut why_examples: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unproven_examples: BTreeMap<(&str, &'static str), Vec<u64>> = BTreeMap::new();
    let mut into_clause: Vec<u64> = Vec::new();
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
                let proven = text.contains("C++ EH: exception path proven");
                if !proven && !p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::ExceptionFlow)
                {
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
                let summary = vect_db::eh_summary(&db, img, f);
                let states = summary.as_ref().map(|s| s.states.clone());
                let proof = match &states {
                    Some(Ok(_)) => "Proven",
                    Some(Err(r)) => r.reason(),
                    None => "NoFrame",
                };
                if let Some(s) = &summary {
                    k.merged += usize::from(s.states.as_ref().is_ok_and(|e| !e.merged.is_empty()));
                    k.summary_proven += usize::from(s.proven());
                    if s.proven()
                        && let Ok(states) = &s.states
                    {
                        let named =
                            states.bookkeeping.as_ref().map_or_else(|g| g.reason(), |_| "Named");
                        let shown = usize::from(text.contains("__vect_fs_base"));
                        k.bookkeeping.entry(named).or_default()[shown] += 1;
                        k.escapes += usize::from(!states.escapes.is_empty());
                        if named == "Named" && shown == 1 {
                            let why = shown_why(text);
                            let seen = why_examples.entry(why.clone()).or_default();
                            if seen.len() < EXAMPLES {
                                seen.push(format!("{addr:#x}"));
                            }
                            *k.shown_why.entry(why).or_default() += 1;
                        }
                    }
                    for step in &s.unwind {
                        let outcome = match &step.action {
                            Ok(on) => on.kind(),
                            Err(r) => r.reason(),
                        };
                        *k.unwind.entry(outcome).or_default() += 1;
                        if matches!(step.action, Err(vect_db::UnwindRefusal::StatesUnproven)) {
                            *k.unproven_by.entry(proof).or_default() += 1;
                            let seen = unproven_examples.entry((kind, proof)).or_default();
                            if seen.len() < EXAMPLES && !seen.contains(&addr) {
                                seen.push(addr);
                            }
                        }
                        if let Err(vect_db::UnwindRefusal::UnwindBody { funclet }) = step.action {
                            bodies.insert(funclet);
                        }
                    }
                    for c in &s.catches {
                        let verdict =
                            c.verdict.as_ref().map_or_else(|p| p.reason(), |_| "NeverResumes");
                        *k.catches.entry(verdict).or_default() += 1;
                    }
                    let into = |c: &vect_db::CatchVerdict| {
                        matches!(
                            c.verdict,
                            Err(vect_db::CatchPartial::Exit {
                                exit: vect_db::ExitKind::IntoClause,
                                ..
                            })
                        )
                    };
                    if s.catches.iter().any(into) {
                        into_clause.push(addr);
                    }
                }
                if matches!(states, Some(Err(vect_db::EhRefusal::RecordPlaceUnknown { .. }))) {
                    unplaced.push(addr);
                }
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
                    // E4b must not lose what the one-block certificate hid.
                    if cert == "Certified" && text.contains("__vect_fs_base") {
                        println!("certified one-block cleanup with FS shown {addr:#x}");
                        k.certified_shown += 1;
                    }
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
            println!("  certified with FS shown {}", k.certified_shown);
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
    println!("E3 summary: functions proven whole, unwind steps, catch clauses (per kind)");
    for (name, k) in &kinds {
        println!("  {name}: proven whole {}", k.summary_proven);
        for (outcome, n) in &k.unwind {
            println!("    unwind {outcome:<22} {n:>7}");
        }
        for (verdict, n) in &k.catches {
            println!("    catch  {verdict:<22} {n:>7}");
        }
        for (refusal, n) in &k.unproven_by {
            let seen = unproven_examples.get(&(*name, *refusal)).map_or_else(String::new, |v| {
                v.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(", ")
            });
            println!("    StatesUnproven by {refusal:<22} {n:>7}  e.g. {seen}");
        }
        for (named, [hidden, shown]) in &k.bookkeeping {
            println!("    E4b bookkeeping {named:<14} FS hidden {hidden:>7}, FS shown {shown:>7}");
        }
        println!("    E4b escape check fired (proven whole) {:>7}", k.escapes);
        println!("    E12 state proof over a merged join    {:>7}", k.merged);
        let mut why: Vec<_> = k.shown_why.iter().collect();
        why.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        for (reason, n) in why {
            println!("    E4b shown because {reason:<48} {n:>7}");
        }
    }
    for (reason, seen) in &why_examples {
        println!("  e.g. shown because {reason}: {}", seen.join(", "));
    }
    dump_unplaced(&db, img, &unplaced);
    dump_bodies(&db, img, &bodies);
    dump_throws(&db, img, &into_clause);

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

/// What rdex read of each function whose record place it left unknown, for
/// its maintainers: the door is `x86_cxx_frame_in` with the image's
/// `CxxContext`, the one `vect_db` calls for every function with a CFG.
fn dump_unplaced(db: &vect_db::Database, img: vect_db::ImageInput, unplaced: &[u64]) {
    println!(
        "RecordPlaceUnknown frames ({}): x86_cxx_frame_in(image, rva, CxxContext)",
        unplaced.len()
    );
    let image = img.parsed(db);
    let Some(pe) = image.pe() else { return };
    let base = image.base();
    let helpers = vect_db::crt_helpers(db, img);
    let context = rdex::facts::CxxContext::new(pe, helpers.as_deref());
    let map = vect_db::function_map(db, img);
    for &va in unplaced {
        let rva = u32::try_from(va - base).unwrap_or(u32::MAX);
        println!("  {va:#x} (rva {rva:#x})");
        match rdex::facts::x86_cxx_frame_in(pe, rva, &context) {
            Ok(Some(frame)) => {
                println!(
                    "    handler_rva {:#x} func_info_rva {:#x} magic {:#x}",
                    frame.handler_rva, frame.func_info_rva, frame.magic
                );
                println!("    handler_target.via {:?}", frame.handler_target.via);
                println!("    prolog {:?}", frame.prolog);
            }
            other => println!("    frame {other:?}"),
        }
        let evidence = map.as_ref().and_then(|m| {
            m.functions().iter().find(|f| f.start == rva).map(|f| format!("{:?}", f.evidence))
        });
        println!(
            "    function map evidence {}",
            evidence.as_deref().unwrap_or("none (not an rdex start)")
        );
        let g = cfg(db, img, Function::new(db, va));
        let blocks: Vec<String> =
            g.blocks().map(|(_, b)| format!("{:#x}..{:#x}", b.start, b.end)).collect();
        println!("    cfg blocks {}", blocks.join(" "));
        let bytes = image
            .bytes_at(va, 32)
            .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" "));
        println!("    bytes {}", bytes.as_deref().unwrap_or("unreadable"));
    }
}

/// The calls before the `IntoClause` exits (see the module docs).
fn dump_throws(db: &vect_db::Database, img: vect_db::ImageInput, functions: &[u64]) {
    use rdex::facts::FuncletExit;
    const TOP: usize = 3;
    const BYTES: usize = 96;
    const LISTED: usize = 40;
    let image = img.parsed(db);
    let Some(pe) = image.pe() else { return };
    let base = image.base();
    let helpers = vect_db::crt_helpers(db, img);
    let context = rdex::facts::CxxContext::new(pe, helpers.as_deref());
    let decode = |va: u64| -> Option<iced_x86::Instruction> {
        let code = image.bytes_at(va, 15)?;
        let i = Decoder::with_ip(32, &code[..], va, DecoderOptions::NONE).decode();
        (!i.is_invalid()).then_some(i)
    };
    // Target ("rva 0x…", or the slot of `call [slot]`) -> exits.
    let mut targets: BTreeMap<String, (usize, Option<u64>)> = BTreeMap::new();
    let (mut exits, mut no_call) = (0usize, 0usize);
    for &va in functions {
        let rva = u32::try_from(va - base).unwrap_or(u32::MAX);
        let Ok(Some(frame)) = rdex::facts::x86_cxx_frame_in(pe, rva, &context) else { continue };
        for handler in frame.try_blocks.iter().flat_map(|b| &b.handlers) {
            let Some(walk) = &handler.funclet else { continue };
            for exit in &walk.exits {
                let FuncletExit::IntoClause { at, .. } = exit else { continue };
                exits += 1;
                // The instruction ending at `at`, read from the start of the
                // walked range that ends there.
                let Some(&(start, _)) = walk.extent.iter().find(|(s, e)| s < at && e >= at) else {
                    no_call += 1;
                    continue;
                };
                let (mut pc, end) = (base + u64::from(start), base + u64::from(*at));
                let mut last = None;
                while pc < end {
                    let Some(i) = decode(pc) else { break };
                    pc = i.next_ip();
                    last = Some(i);
                }
                let call = last.filter(|i| pc == end && i.flow_control() == FlowControl::Call);
                let Some(call) = call else {
                    no_call += 1;
                    continue;
                };
                let (key, body) = if call.op0_kind() == iced_x86::OpKind::Memory {
                    (format!("[{:#x}]", call.memory_displacement32()), None)
                } else {
                    let t = call.near_branch_target();
                    (format!("rva {:#x}", t - base), Some(t))
                };
                let slot = targets.entry(key).or_insert((0, body));
                slot.0 += 1;
            }
        }
    }
    let mut ranked: Vec<_> = targets.iter().collect();
    ranked.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(b.0)));
    println!(
        "IntoClause exits: {exits} in {} functions, {no_call} not after a call; call targets {}",
        functions.len(),
        targets.len()
    );
    for (key, (n, _)) in &ranked {
        println!("  {n:>7}  {key}");
    }
    for (key, (n, body)) in ranked.iter().take(TOP) {
        println!("  target {key} ({n} exits)");
        let Some(va) = *body else { continue };
        if let Some(bytes) = image.bytes_at(va, BYTES) {
            let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
            for row in hex.chunks(32) {
                println!("    {}", row.join(" "));
            }
        }
        let mut pc = va;
        for _ in 0..LISTED {
            let Some(i) = decode(pc) else {
                println!("    {pc:#x}: (undecodable)");
                break;
            };
            println!("    {pc:#x}: {i}");
            pc = i.next_ip();
            if i.flow_control() == FlowControl::Return {
                break;
            }
        }
    }
}

/// Shapes of the `Body` unwind funclets (see the module docs).
/// The reason the proven table gives for showing the bookkeeping
/// (`bookkeeping shown: …`), each `0x…` masked; `no reason printed` if none.
fn shown_why(text: &str) -> String {
    const MARK: &str = "/* C++ EH: bookkeeping shown: ";
    let Some(at) = text.find(MARK) else { return "no reason printed".to_owned() };
    let rest = &text[at + MARK.len()..];
    let line = rest.split(". */").next().unwrap_or(rest);
    line.split(' ')
        .map(|w| if w.starts_with("0x") { "0x…" } else { w })
        .collect::<Vec<_>>()
        .join(" ")
}

fn dump_bodies(db: &vect_db::Database, img: vect_db::ImageInput, bodies: &BTreeSet<u64>) {
    const KEY: usize = 24;
    const SHOWN: usize = 15;
    const LISTED: usize = 12;
    let image = img.parsed(db);
    let base = image.base();
    // Shape -> funclets with it.
    let mut shapes: BTreeMap<Vec<Option<u8>>, Vec<u64>> = BTreeMap::new();
    let mut listing: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for &va in bodies {
        let Some(code) = image.bytes_at(va, 64) else { continue };
        let mut decoder = Decoder::with_ip(32, &code[..], va, DecoderOptions::NONE);
        let mut key: Vec<Option<u8>> = Vec::new();
        let mut text = Vec::new();
        while decoder.can_decode() && text.len() < LISTED {
            let start = decoder.position();
            let i = decoder.decode();
            if i.is_invalid() {
                text.push("(undecodable)".to_owned());
                break;
            }
            let offsets = decoder.get_constant_offsets(&i);
            let mut masked: Vec<Option<u8>> =
                code[start..start + i.len()].iter().map(|&b| Some(b)).collect();
            let mut mask = |at: usize, size: usize| {
                if size == 4 {
                    masked[at..at + 4].fill(None);
                }
            };
            if offsets.has_displacement() {
                mask(offsets.displacement_offset(), offsets.displacement_size());
            }
            if offsets.has_immediate() {
                mask(offsets.immediate_offset(), offsets.immediate_size());
            }
            key.extend(masked);
            text.push(format!("{:#x}: {i}", i.ip()));
            if matches!(i.flow_control(), FlowControl::UnconditionalBranch | FlowControl::Return) {
                break;
            }
        }
        key.truncate(KEY);
        shapes.entry(key).or_default().push(va);
        listing.insert(va, text);
    }
    let mut ranked: Vec<_> = shapes.iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
    println!("Body unwind funclets: {} distinct, {} shapes", bodies.len(), shapes.len());
    for (key, funclets) in ranked.into_iter().take(SHOWN) {
        let hex: Vec<String> =
            key.iter().map(|b| b.map_or_else(|| "??".to_owned(), |b| format!("{b:02x}"))).collect();
        let examples: Vec<String> =
            funclets.iter().take(2).map(|va| format!("rva {:#x}", va - base)).collect();
        println!("  {:>6}  {}  e.g. {}", funclets.len(), hex.join(" "), examples.join(", "));
        for line in &listing[&funclets[0]] {
            println!("          {line}");
        }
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
