//! Review 850a2460 #5: the iteration cap of a call-graph fixed point marks
//! every answer computed from the capped head, not the head alone.
//!
//! salsa calls `cycle_fn` on the head only; [`cap_cycle`] returns the head's
//! last provisional value, optimistic and not converged. The members of the
//! component computed from it would keep `done` with optimistic values
//! unless they mark themselves ([`mark_capped`] once a callee is
//! [`cycle_capped`]) — what `signature` and `summary` do. A ring of salsa
//! queries here that never converges forces the cap: every member ends
//! marked, and a ring that converges is marked nowhere.
//!
//! The production queries themselves: a database opened with a lowered cap
//! (`open_with_fixpoint_cap`) over a small image whose `f` and `g` call each
//! other and `d` calls `f` — every member's `signature` and `summary` and
//! the outside caller's end marked and not done, whichever is asked first;
//! under the default cap the same image is complete and marked nowhere.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use iced_x86::code_asm::*;
use vect_db::queries::{Function, functions};
use vect_db::{
    Database, ImageInput, cap_cycle, cycle_capped, mark_capped, open_with_fixpoint_cap, signature,
    summary,
};
use vect_decomp::Partial;

#[salsa::db]
#[derive(Clone, Default)]
struct Toy {
    storage: salsa::Storage<Self>,
}

#[salsa::db]
impl salsa::Database for Toy {}

/// A ring `0 → 1 → … → size-1 → 0`; `grows`: each member is one more than
/// its successor (no fixed point), or equal to it (one at once).
#[salsa::input]
struct Ring {
    size: u32,
    grows: bool,
}

/// The cap of the toy: far below salsa's own limit, cheap to reach.
const CAP: u32 = 4;

#[salsa::tracked(returns(ref), cycle_fn = step, cycle_initial = start)]
fn member(db: &dyn salsa::Database, ring: Ring, k: u32) -> Partial<u32> {
    let next = member(db, ring, (k + 1) % ring.size(db));
    let mut p = Partial::complete(next.value.saturating_add(u32::from(*ring.grows(db))));
    if cycle_capped(next) {
        mark_capped(&mut p, u64::from(k));
    }
    p
}

fn start(
    _db: &dyn salsa::Database,
    _id: salsa::Id,
    _previous: Option<&Partial<u32>>,
    _ring: Ring,
    _k: u32,
) -> Partial<u32> {
    Partial::complete(0)
}

fn step(
    _db: &dyn salsa::Database,
    cycle: &salsa::Cycle,
    last: &Partial<u32>,
    value: Partial<u32>,
    _ring: Ring,
    k: u32,
) -> Partial<u32> {
    cap_cycle(last, value, cycle.iteration(), CAP, u64::from(k))
}

#[test]
fn every_member_computed_from_a_capped_head_is_not_done() {
    let db = Toy::default();
    let ring = Ring::new(&db, 5, true);
    let answers: Vec<&Partial<u32>> = (0..5).map(|k| member(&db, ring, k)).collect();
    for (k, p) in answers.iter().enumerate() {
        assert!(!p.done && cycle_capped(p), "member {k}: {p:?}");
    }
}

#[test]
fn a_ring_that_converges_is_marked_nowhere() {
    let db = Toy::default();
    let ring = Ring::new(&db, 5, false);
    for k in 0..5 {
        let p = member(&db, ring, k);
        assert!(p.done && !cycle_capped(p), "member {k}: {p:?}");
    }
}

const ENTRY: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;

type Body = fn(&mut CodeAssembler, &[u64]) -> Result<(), IcedError>;

/// x64: `d` (the entry) calls `f`; `f` calls `g` on one path, `g` calls
/// `f` — a component `{f, g}` with a caller outside it. Function `i` at
/// `ENTRY + 0x40 * i`, each with its `.pdata` entry. `cap`: the database's
/// fixpoint cap, `None` the default.
fn ring(cap: Option<u32>) -> (Database, ImageInput, [u64; 3]) {
    let bodies: [Body; 3] = [
        |a, f| {
            a.sub(rsp, 0x28)?;
            a.call(f[1])?;
            a.add(rsp, 0x28)?;
            a.ret()
        },
        |a, f| {
            let mut out = a.create_label();
            a.sub(rsp, 0x28)?;
            a.test(ecx, ecx)?;
            a.je(out)?;
            a.dec(ecx)?;
            a.call(f[2])?;
            a.set_label(&mut out)?;
            a.add(rsp, 0x28)?;
            a.ret()
        },
        |a, f| {
            a.sub(rsp, 0x28)?;
            a.call(f[1])?;
            a.add(rsp, 0x28)?;
            a.ret()
        },
    ];
    let at = [ENTRY, ENTRY + 0x40, ENTRY + 0x80];
    let mut text: Vec<u8> = Vec::new();
    let mut pdata = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let mut a = CodeAssembler::new(64).unwrap();
        body(&mut a, &at).unwrap();
        let code = a.assemble(at[i]).unwrap();
        let off = 0x40 * i;
        assert!(text.len() <= off && code.len() <= 0x40, "function {i} does not fit");
        text.resize(off, 0xCC);
        text.extend(code);
        let begin_rva = pe_fixture::TEXT_RVA + off as u32;
        let end_rva = pe_fixture::TEXT_RVA + text.len() as u32;
        pdata.push(pe_fixture::RuntimeFunction { begin_rva, end_rva });
    }
    let pe = pe_fixture::x64().with_text(text).with_pdata(pdata).build();
    let (db, img) = match cap {
        Some(cap) => open_with_fixpoint_cap(&pe, cap).unwrap(),
        None => vect_db::open(&pe).unwrap(),
    };
    for a in at {
        assert!(functions(&db, img).contains(&a), "{a:#x} not found");
    }
    (db, img, at)
}

/// `done` and the cap's mark of `signature` and `summary` of each of
/// `d`, `f`, `g`, `first` asked first.
fn answers(cap: Option<u32>, first: usize) -> Vec<(String, bool, bool)> {
    let (db, img, at) = ring(cap);
    let order = [first, (first + 1) % 3, (first + 2) % 3];
    let name = ["d", "f", "g"];
    let mut out = Vec::new();
    for &k in &order {
        let s = signature(&db, img, Function::new(&db, at[k]));
        out.push((format!("signature {}", name[k]), s.done, cycle_capped(s)));
    }
    for &k in &order {
        let s = summary(&db, img, Function::new(&db, at[k]));
        out.push((format!("summary {}", name[k]), s.done, cycle_capped(s)));
    }
    out
}

#[test]
fn the_cap_hit_leaves_every_member_and_the_caller_outside_not_done() {
    // The cap at 0: the head's first step already returns its start.
    let mut wrong = Vec::new();
    for first in 0..3 {
        for (what, done, capped) in answers(Some(0), first) {
            if !(!done && capped) {
                wrong.push(format!("first {first}, {what}: done {done}, capped {capped}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn under_the_default_cap_the_ring_is_complete_and_marked_nowhere() {
    let mut wrong = Vec::new();
    for first in 0..3 {
        for (what, done, capped) in answers(None, first) {
            if !(done && !capped) {
                wrong.push(format!("first {first}, {what}: done {done}, capped {capped}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn a_database_with_another_cap_keeps_no_cache() {
    let (mut db, img, _) = ring(Some(0));
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("vectre-cycle-cap-{}", std::process::id()));
    let cache = vect_db::open_cache(&root, None).unwrap();
    let state = vect_db::enable_cache(&mut db, img, cache, [7; 32]);
    let _ = std::fs::remove_dir_all(&root);
    assert!(matches!(state, vect_db::CacheState::Unavailable(_)), "{state:?}");
}
