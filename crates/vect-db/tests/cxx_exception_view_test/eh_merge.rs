//! EH-FLOW E12: paths that join with different EH states. The state proof
//! keeps the join as a merged state (`EhStates::merged`): the state word is
//! read only at a throw point, a call under `/EHs`, and under `/EHa` also an
//! instruction that can fault. It refuses once a throw point, or a touch of
//! the state word other than a whole 4-byte store, runs under the merged
//! state.

use iced_x86::Instruction;
use vect_db::queries::Function;
use vect_db::{EhRefusal, EhStates};

use super::eh_states_neg::{code, patch};
use super::eh_summary::frame;
use super::{build, entry};

/// `FI_EHS_FLAG` of MSVC's `ehdata.h` (`/EHs`). The facade does not export
/// rdex's constant yet; the test names the documented value itself.
const FI_EHS_FLAG: u32 = 0x1;

const O2: [&str; 5] = ["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"];
const O2_EHA: [&str; 5] = ["/O2", "/GS-", "/Oy-", "/EHa", "/MT"];

fn states(bytes: &[u8], va: u64) -> Result<EhStates, EhRefusal> {
    let (db, img) = vect_db::open(bytes).expect("open the merge fixture");
    vect_db::eh_states(&db, img, Function::new(&db, va)).expect("an x86 C++ EH frame")
}

/// The fixture, its function and E2's proof, with the join: the first
/// instruction run under the merged state, and the one after it.
fn joined(flags: &[&str]) -> Option<(Vec<u8>, u64, EhStates, Instruction, Instruction)> {
    let (bytes, symbols) = build("eh_merge", 32, flags)?;
    let va = entry(&symbols, "eh_skip_try");
    let s = states(&bytes, va).expect("the state proof holds over the merged join");
    let &join = s.merged.first().expect("a join of two states before the epilogue");
    let body = code(&bytes, va);
    let at = body.iter().position(|i| i.ip() == join).expect("the join is an instruction");
    Some((bytes, va, s, body[at], body[at + 1]))
}

#[test]
fn a_skipped_try_body_joins_the_epilogue_with_a_merged_state() {
    let Some((_, _, s, join, _)) = joined(&O2) else { return };
    assert!(!s.state_at.contains_key(&join.ip()), "no state at the join");
    assert!(s.calls.keys().all(|pc| !s.merged.contains(pc)), "a call merged");
    assert!(s.unregistrations.iter().any(|&pc| s.merged.contains(&pc)), "{s:#?}");
    // `/EHa` stores the state on both paths: nothing joins merged there.
    let Some((bytes, symbols)) = build("eh_merge", 32, &O2_EHA) else { return };
    let eha = states(&bytes, entry(&symbols, "eh_skip_try")).expect("the /EHa proof");
    assert!(eha.merged.is_empty(), "{eha:#?}");
}

/// The `/EHs` fixture with its `FuncInfo`'s `EHFlags` cleared: the same
/// code, read as `/EHa`.
fn as_eha(bytes: &[u8], va: u64) -> Vec<u8> {
    let (rdex, base) = frame(bytes, va);
    assert_ne!(rdex.flags & FI_EHS_FLAG, 0, "an /EHs frame");
    // `EHFlags` is the ninth word of a magic-3 `FuncInfo`.
    let at = base + u64::from(rdex.func_info_rva) + 0x20;
    let (db, img) = vect_db::open(bytes).expect("open the merge fixture");
    let cleared = (rdex.flags & !FI_EHS_FLAG).to_le_bytes();
    let variant = patch(bytes, img.parsed(&db), at, at + 4, &cleared);
    assert_eq!(frame(&variant, va).0.flags & FI_EHS_FLAG, 0, "the flag cleared");
    variant
}

/// A load through a pointer at the join (`mov eax, [eax]`): it can fault.
/// Under `/EHa` a fault is a throw point, refused; under `/EHs` it is not.
#[test]
fn a_faulting_load_under_a_merged_state_is_refused_only_under_eha() {
    let Some((bytes, va, _, join, _)) = joined(&O2) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open the merge fixture");
    let load = patch(&bytes, img.parsed(&db), join.ip(), join.next_ip(), &[0x8b, 0x00]);
    let got = states(&load, va);
    // The restore then reads `next` from no register; whatever E2 says, it
    // is not the merged state at this load.
    assert!(
        !matches!(got, Err(EhRefusal::StateConflict { pc, .. }) if pc == join.ip()),
        "/EHs: {got:?}"
    );
    // The fixture read as `/EHa` keeps its proof: the restore's frame load
    // cannot fault. The load through `eax` can.
    let eha = states(&as_eha(&bytes, va), va);
    assert!(eha.as_ref().is_ok_and(|s| s.merged.contains(&join.ip())), "{eha:?}");
    let got = states(&as_eha(&load, va), va);
    assert!(
        matches!(got, Err(EhRefusal::StateConflict { pc, .. }) if pc == join.ip()),
        "/EHa: {got:?}"
    );
}

/// Instructions at the join that can fault, so under `/EHa` are refused:
/// a load below `ESP`'s push slot (`mov eax, [esp-8]`), a frame word below
/// the record while `ESP` is not exact (`mov eax, [ebp-0x80]`; `ESP` left
/// the frame's offsets at the call before the join), and a segment register
/// load (`mov ds, ax`). The pops after the join, from `ESP` up, and the
/// restore's load inside the record are not (the positive above).
#[test]
fn an_instruction_that_can_fault_under_a_merged_state_is_refused_under_eha() {
    let Some((bytes, va, _, join, next)) = joined(&O2) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open the merge fixture");
    let image = img.parsed(&db);
    for (end, new) in [
        (next.next_ip(), &[0x8b, 0x44, 0x24, 0xf8][..]),
        (join.next_ip(), &[0x8b, 0x45, 0x80][..]),
        (join.next_ip(), &[0x8e, 0xd8][..]),
    ] {
        let fault = patch(&bytes, image, join.ip(), end, new);
        let got = states(&as_eha(&fault, va), va);
        assert!(
            matches!(got, Err(EhRefusal::StateConflict { pc, .. }) if pc == join.ip()),
            "/EHa {new:x?}: {got:?}"
        );
    }
}

/// A call at the join (`call eax` over its first instruction): a throw point
/// with no one state.
#[test]
fn a_call_under_a_merged_state_is_refused() {
    let Some((bytes, va, _, join, _)) = joined(&O2) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open the merge fixture");
    let variant = patch(&bytes, img.parsed(&db), join.ip(), join.next_ip(), &[0xff, 0xd0]);
    assert!(
        matches!(states(&variant, va), Err(EhRefusal::StateConflict { pc, a, b }) if pc == join.ip() && a != b),
        "{:?}",
        states(&variant, va)
    );
}

/// A byte store of the state word at the join (`mov byte ptr [ebp-4], 1`):
/// its result depends on the state's upper bytes, which no path has alone.
#[test]
fn a_byte_store_under_a_merged_state_is_refused() {
    let Some((bytes, va, _, join, next)) = joined(&O2) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open the merge fixture");
    let variant =
        patch(&bytes, img.parsed(&db), join.ip(), next.next_ip(), &[0xc6, 0x45, 0xfc, 0x01]);
    assert!(
        matches!(states(&variant, va), Err(EhRefusal::StateConflict { pc, .. }) if pc == join.ip()),
        "{:?}",
        states(&variant, va)
    );
}
