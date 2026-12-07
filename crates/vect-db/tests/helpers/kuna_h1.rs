//! B1 H1: bound static analysis of ordinary generated test functions.

use std::collections::BTreeSet;
use std::time::Instant;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, Register};
use vect_analysis::SsaBuildError;
use vect_db::PageSource;
use vect_db::queries::{Function, cfg, functions, vir_low, vir_ssa};
use vect_decomp::{
    Budget, DiagnosticKind, HighFunc, Partial, Profile, Region, Structured, build_structure,
};
use vect_image::Image;
use vect_ir::Cfg;
use vect_perf::{CpuSource, PhaseMeter, governor};

use super::structure_pe::{LOOP_DEPTH, Topology};
use super::{CLICK_MAX, KERNEL_MAX, PEAK_MAX, TIME_MAX};

struct Witness {
    blocks: usize,
    depth: usize,
    stack_addresses: BTreeSet<u64>,
}

/// Verify the decoded instructions of the recovered entry, not generator counters.
fn witness(image: &Image, graph: &Cfg, entry: u64, shape: Topology, n: usize) -> Witness {
    assert_eq!(graph.entry().map(|b| graph.block(b).start), Some(entry));
    let mut branches = Vec::new();
    let mut jumps = 0;
    let mut diamonds = 0;
    let mut calls = Vec::new();
    let mut stack_addresses = BTreeSet::new();
    for (_, block) in graph.blocks() {
        let len = usize::try_from(block.end - block.start).expect("owned block extent");
        let bytes = image.bytes_at(block.start, len).expect("mapped fixture block");
        let decoder = Decoder::with_ip(64, &bytes, block.start, DecoderOptions::NONE);
        for insn in decoder {
            assert!(!insn.is_invalid(), "{shape:?} n={n}: invalid instruction at {:#x}", insn.ip());
            match insn.flow_control() {
                FlowControl::ConditionalBranch => {
                    branches.push((insn.near_branch_target(), insn.ip()));
                    if let [a, b] = block.succs.as_slice() {
                        let left = &graph.block(*a).succs;
                        let right = &graph.block(*b).succs;
                        if left.len() == 1 && left == right {
                            diamonds += 1;
                        }
                    }
                }
                FlowControl::UnconditionalBranch => jumps += 1,
                FlowControl::Call => calls.push(insn.near_branch_target()),
                _ => {}
            }
            if insn.mnemonic() == Mnemonic::Lea
                && insn.op0_register() == Register::RCX
                && insn.memory_base() == Register::RSP
            {
                let at = insn.memory_displacement64();
                assert!(at >= 32, "local stack address overlaps the Win64 home area");
                assert!(stack_addresses.insert(at), "reused stack address: {at:#x}");
            }
        }
    }

    let forward = || branches.iter().all(|&(target, at)| target > at);
    let mut depth = 0;
    match shape {
        Topology::Diamonds => {
            assert_eq!((branches.len(), jumps, diamonds), (n, n, n));
            assert!(forward() && calls.is_empty());
        }
        Topology::ConditionalChain => {
            assert_eq!(branches.len(), n);
            assert!(forward() && calls.is_empty() && jumps == 0);
            assert!(branches.iter().all(|b| b.0 == branches[0].0), "not one early-exit chain");
        }
        Topology::NestedLoops => {
            assert_eq!(branches.len(), n);
            assert!(calls.is_empty() && jumps == 0);
            // Proper nesting of the decoded [header, latch] intervals.
            branches.sort_unstable();
            let mut active = Vec::new();
            for (head, end) in branches {
                assert!(head < end, "loop latch is not a back edge");
                while active.last().is_some_and(|&old| old < head) {
                    active.pop();
                }
                assert!(active.last().is_none_or(|&old| end < old), "crossing loop intervals");
                active.push(end);
                depth = depth.max(active.len());
            }
            assert_eq!(depth, LOOP_DEPTH);
        }
        Topology::FrameAddresses => {
            assert!(branches.is_empty() && jumps == 0);
            assert_eq!(calls.len(), n);
            assert_eq!(stack_addresses.len(), n);
            assert!(calls[0] != entry && calls.iter().all(|&target| target == calls[0]));
        }
    }
    Witness { blocks: graph.len(), depth, stack_addresses }
}

fn opaque_reachable(tree: &Structured) -> (bool, bool) {
    let root = tree.root.expect("analysis must return a region root");
    let mut seen = vec![false; tree.regions.len()];
    let mut pending = vec![root];
    let (mut budget, mut other) = (false, false);
    while let Some(id) = pending.pop() {
        if std::mem::replace(&mut seen[id.index()], true) {
            continue;
        }
        match tree.region(id) {
            Region::Seq(xs) => pending.extend(xs),
            Region::If { then, els, .. } => {
                pending.push(*then);
                pending.extend(els);
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => {
                pending.push(*body);
            }
            Region::Switch { cases, default, .. } => {
                pending.extend(cases.iter().map(|(_, r)| *r));
                pending.extend(default);
            }
            Region::Goto(label) => pending.extend(tree.labels.get(label)),
            Region::Opaque { reason, .. } => {
                budget |= *reason == DiagnosticKind::BudgetExhausted;
                other |= *reason != DiagnosticKind::BudgetExhausted;
            }
            _ => {}
        }
    }
    (budget, other)
}

fn stage<T>(name: &str, phase: &str, work: impl FnOnce() -> T) -> T {
    let before = governor::private_now();
    let meter = PhaseMeter::start(CpuSource::Thread);
    let result = work();
    let measured = meter.finish();
    if let Some((before, peak)) = before.zip(measured.peak_private) {
        let delta = peak.saturating_sub(before);
        assert!(delta <= KERNEL_MAX, "{name}: {phase} added {delta} private bytes");
    } else if cfg!(windows) {
        panic!("{name}: {phase} private memory telemetry unavailable");
    }
    result
}

fn structure_status(
    name: &str,
    high: &Partial<HighFunc>,
    tree: &Partial<Structured>,
) -> &'static str {
    let high_budget: Vec<_> =
        high.diagnostics.iter().filter(|d| d.kind == DiagnosticKind::BudgetExhausted).collect();
    assert!(
        high.value.entry.is_some()
            && (high.done == high_budget.is_empty())
            && !high.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
        "{name}: no usable or budget-qualified High result: {:?}",
        high.diagnostics,
    );
    let (region_budget, other_opaque) = opaque_reachable(&tree.value);
    let budget = tree.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted);
    assert!(!tree.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{name}: refusal");
    assert!(
        high_budget.iter().all(|d| tree.diagnostics.contains(d)),
        "{name}: structure did not report the inherited High limit"
    );
    assert!(
        !other_opaque
            && if tree.done {
                !budget && !region_budget && high.done
            } else {
                budget && (region_budget || !high_budget.is_empty())
            },
        "{name}: done={} other opaque={other_opaque} budget region={region_budget}; {:?}",
        tree.done,
        tree.diagnostics,
    );
    match (tree.done, high_budget.is_empty(), region_budget) {
        (true, _, _) => "complete",
        (false, true, _) => "partial:structure-budget",
        (false, false, false) => "partial:high-budget",
        (false, false, true) => "partial:high+structure-budget",
    }
}

fn case(shape: Topology, n: u32) {
    let name = format!("{} n={n}", shape.name());
    let whole = PhaseMeter::start(CpuSource::Thread);
    let file = shape.build(n);
    let (db, img) = vect_db::open(&file).expect("constructed fixture opens");
    let image = img.parsed(&db);
    let entry = image.entry_point().expect("fixture entry");
    assert!(functions(&db, img).contains(&entry), "{name}: the entry was not discovered");
    let f = Function::new(&db, entry);
    let click = Instant::now();
    let graph = stage(&name, "cfg", || cfg(&db, img, f));
    let census = witness(image, graph, entry, shape, n as usize);

    let (status, high_blocks, frame_slots, ssa_limit) = match stage(&name, "ssa", || {
        vir_ssa(&db, img, f)
    }) {
        Ok(_) => {
            let mut frame_slots = None;
            if !census.stack_addresses.is_empty() {
                let frame = stage(&name, "frame", || vect_db::frame(&db, img, f));
                assert!(frame.done && frame.value.balanced, "{name}: {:?}", frame.diagnostics);
                assert_eq!(frame.value.calls.len(), n as usize, "{name}: retained frame calls");
                let sp = frame.value.calls[0].sp.expect("fixture call stack pointer");
                assert_eq!(sp.rem_euclid(16), 8, "{name}: misaligned Win64 calls");
                assert!(
                    frame.value.calls.iter().all(|c| c.sp == Some(sp)),
                    "{name}: inconsistent frame"
                );
                let actual: BTreeSet<_> = frame.value.slots.iter().map(|s| s.offset).collect();
                for &displacement in &census.stack_addresses {
                    let offset =
                        sp + i64::try_from(displacement).expect("owned stack displacement");
                    assert!(
                        offset < 0 && actual.contains(&offset),
                        "{name}: missing local slot at {offset}"
                    );
                }
                frame_slots = Some(census.stack_addresses.len());
            }
            let high = stage(&name, "high", || vect_db::high(&db, img, f));
            let tree = stage(&name, "structure", || vect_db::structure(&db, img, f));
            (structure_status(&name, high, tree), Some(high.value.blocks.len()), frame_slots, None)
        }
        Err(e @ SsaBuildError::TooLarge { ops, limit }) => {
            // This known upstream limit can prevent reaching High at all. The
            // public structure API reports it as a refusal, not a region result.
            let low = vir_low(&db, img, f);
            assert!(
                low.refused.is_empty() && *ops == low.ir.len(),
                "{name}: incomplete Low result"
            );
            assert!(
                *ops > *limit && *limit == vect_db::SSA_OPS_MAX,
                "{name}: inconsistent SSA cutoff"
            );
            let tree = stage(&name, "structure cutoff", || vect_db::structure(&db, img, f));
            assert!(!tree.done && tree.value.root.is_none() && tree.value.regions.is_empty());
            let [diag] = tree.diagnostics.as_slice() else {
                panic!("{name}: unexpected SSA cutoff result")
            };
            assert_eq!(diag.kind, DiagnosticKind::Refusal);
            assert_eq!(diag.addr, entry);
            assert_eq!(diag.message, e.to_string());
            ("partial:ssa-budget", None, None, Some((*ops, *limit)))
        }
        Err(e) => panic!("{name}: unexpected SSA refusal: {e}"),
    };
    let click = click.elapsed();
    let total = whole.finish();
    assert!(click <= CLICK_MAX, "{name}: click {click:?} > {CLICK_MAX:?}");
    assert!(total.wall <= TIME_MAX, "{name}: image {:?} > {TIME_MAX:?}", total.wall);
    if let Some(peak) = total.peak_private {
        assert!(peak <= PEAK_MAX, "{name}: peak {peak} private bytes > {PEAK_MAX}");
    } else if cfg!(windows) {
        panic!("{name}: image private memory telemetry unavailable");
    }
    eprintln!(
        "KUNA H1 {name}: cfg={} high={high_blocks:?} depth={} decoded_slots={} frame_slots={frame_slots:?} ssa_limit={ssa_limit:?} {status} click={click:?} wall={:?} peak_private_bytes={:?}",
        census.blocks,
        census.depth,
        census.stack_addresses.len(),
        total.wall,
        total.peak_private,
    );
}

fn structure_guard_witness() {
    const N: u32 = 8;
    let shape = Topology::ConditionalChain;
    let name = "structure-only budget witness";
    let file = shape.build(N);
    let (db, img) = vect_db::open(&file).expect("owned H1 witness opens");
    let image = img.parsed(&db);
    let entry = image.entry_point().expect("witness entry");
    assert!(functions(&db, img).contains(&entry));
    let f = Function::new(&db, entry);
    let graph = stage(name, "cfg", || cfg(&db, img, f));
    let native = witness(image, graph, entry, shape, N as usize);
    assert!(native.blocks > 1, "a single block would not exercise the witness");
    let ssa = stage(name, "ssa", || vir_ssa(&db, img, f)).as_ref().expect("complete SSA");
    let high = stage(name, "high", || vect_db::high(&db, img, f));
    assert!(high.done && high.diagnostics.is_empty(), "{name}: {:?}", high.diagnostics);
    let stock = stage(name, "default structure", || vect_db::structure(&db, img, f));
    assert_eq!(structure_status(name, high, stock), "complete");
    vect_decomp::stmt_coverage(&high.value, &stock.value).expect("stock statement coverage");
    // Use the same input and kernel as the production query. Only lower the
    // test call's region-operation budget, so no upstream cap can hide it.
    let pages = PageSource::new(&db, img);
    let limit = Budget { ops: 1, ..Budget::deterministic(Profile::Default) };
    let limited = stage(name, "limited structure", || {
        build_structure(&high.value, Some(ssa), Some(&pages), limit)
    });
    assert_eq!(structure_status(name, high, &limited), "partial:structure-budget");
    let [diag] = limited.diagnostics.as_slice() else {
        panic!("{name}: {:?}", limited.diagnostics)
    };
    assert_eq!(diag.kind, DiagnosticKind::BudgetExhausted);
    assert_ne!(diag.addr, entry, "the cut must be after the entry");
    assert!(graph.block_at(diag.addr).is_some_and(|id| graph.block(id).start == diag.addr));
    eprintln!(
        "KUNA H1 {name}: cfg={} high={} default=complete limited=partial:structure-budget cut-rva={:#x}",
        native.blocks,
        high.value.blocks.len(),
        diag.addr - image.base()
    );
}

pub(super) fn run() {
    structure_guard_witness();
    for n in [1_000, 10_000] {
        for shape in Topology::ALL {
            case(shape, n);
        }
    }
}
