//! EH-FLOW E4b: the C of a proven function hides exactly the bookkeeping the
//! state proof (E2) names per instruction: the inline registration (the head
//! read, the three words, the publish), each restore with its load of
//! `next`, and each state store. Nothing else; all or none.
//!
//! A kept access through a pointer cancels the projection unless E2 claims
//! its instruction cannot touch the record (`EhStates::disjoint`): a
//! pointer that holds no stack address is claimed, an index on a stack
//! address is not.

use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use vect_db::queries::Function;
use vect_db::{BookkeepingGap, EhStates, RecordDisjoint, RegistrationForm, eh_states};
use vect_decomp::c_print::{CBookkeeping, CBookkeepingAccess as Access};
use vect_image::Image;

use super::eh_states::state_writes;
use super::eh_states_neg::{code, patch};
use super::{build, entry};

const O2: [&str; 5] = ["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"];
/// Multi-block functions of `tests/fixtures/eh_flow.cpp` with the inline
/// form at /O2.
const INLINE: [&str; 3] = ["eh_branch_state", "eh_loop", "eh_multi_cleanup"];

fn proven(bytes: &[u8], va: u64) -> EhStates {
    let (db, img) = vect_db::open(bytes).expect("open fixture");
    let f = Function::new(&db, va);
    eh_states(&db, img, f).expect("C++ EH frame").expect("states proven")
}

fn key(keys: &[CBookkeeping], pc: u64) -> Option<Access> {
    keys.iter().find(|k| k.pc == pc).map(|k| k.access)
}

/// The state stores E2 proved, by address.
fn stores(image: &Image, states: &EhStates) -> Vec<u64> {
    state_writes(image, states).into_iter().map(|(i, _)| i.ip()).collect()
}

#[test]
fn proven_bookkeeping_is_named_per_instruction_and_hidden_in_c() {
    let Some((bytes, symbols)) = build("eh_flow", 32, &O2) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open fixture");
    let image = img.parsed(&db);
    for name in INLINE {
        let va = entry(&symbols, name);
        let states = proven(&bytes, va);
        assert_eq!(states.form, RegistrationForm::Inline, "{name}");
        let keys = states.bookkeeping.clone().unwrap_or_else(|g| panic!("{name}: {g:?}"));
        let writes = stores(image, &states);
        assert!(!writes.is_empty(), "{name}: the fixture stores states");
        for &pc in &writes {
            assert!(
                matches!(key(&keys, pc), Some(Access::FrameStore(_) | Access::FrameStoreByte(_))),
                "{name}: state store {pc:#x} in {keys:?}"
            );
        }
        for &pc in states.registrations.iter().chain(&states.unregistrations) {
            assert_eq!(key(&keys, pc), Some(Access::HeadStore), "{name}: {pc:#x}");
        }
        // The head read, three words, the publish; a load and a restore per
        // exit; the state stores. Nothing else.
        let exits = states.unregistrations.len();
        assert_eq!(keys.len(), 1 + 3 + 1 + 2 * exits + writes.len(), "{name}: {keys:?}");
        let printed = vect_db::decompile(&db, img, Function::new(&db, va));
        let c = &printed.value.text;
        assert!(c.contains("C++ EH: exception path proven"), "{name}:\n{c}");
        assert!(!c.contains("__vect_fs_base"), "{name}: the head stays hidden:\n{c}");
    }
}

/// /O1 /GS: `__EH_prolog3` builds the record. Its call does more than the
/// bookkeeping, so nothing is hidden.
#[test]
fn helper_form_keeps_its_bookkeeping_visible() {
    let Some((bytes, symbols)) = build("eh_flow", 32, &["/O1", "/GS", "/Oy-", "/EHsc", "/MT"])
    else {
        return;
    };
    let states = proven(&bytes, entry(&symbols, "eh_branch_state"));
    assert!(matches!(states.form, RegistrationForm::Helper { .. }));
    assert_eq!(states.bookkeeping, Err(BookkeepingGap::Helper));
}

/// A state store moved to a slot outside the record (`mov [ebp-4], 0` ->
/// `mov [ebp+8], 0`) is an ordinary store: E2 still proves the function
/// (the state stays -1), names every other store as bookkeeping, and the C
/// keeps this one.
#[test]
fn a_store_e2_did_not_prove_stays_visible() {
    let Some((bytes, symbols)) = build("eh_flow", 32, &O2) else { return };
    let va = entry(&symbols, "eh_branch_state");
    let (db, img) = vect_db::open(&bytes).expect("open fixture");
    let image = img.parsed(&db);
    let states = proven(&bytes, va);
    let (store, _) = state_writes(image, &states)
        .into_iter()
        .find(|(i, after)| *after == 0 && i.len() == 7)
        .expect("`mov dword ptr [ebp-4], 0`");
    let variant =
        patch(&bytes, image, store.ip(), store.next_ip(), &[0xc7, 0x45, 0x08, 0, 0, 0, 0]);
    let moved = proven(&variant, va);
    let keys = moved.bookkeeping.clone().expect("the rest is still bookkeeping");
    assert_eq!(key(&keys, store.ip()), None, "{keys:?}");
    let (db, img) = vect_db::open(&variant).expect("open variant");
    let left = stores(img.parsed(&db), &moved);
    assert!(!left.is_empty() && left.iter().all(|&pc| key(&keys, pc).is_some()), "{keys:?}");
    assert!(moved.calls.values().all(|&s| s == -1), "{:?}", moved.calls);
    let printed = vect_db::decompile(&db, img, Function::new(&db, va));
    let c = &printed.value.text;
    assert!(c.contains("C++ EH: exception path proven"), "{c}");
    assert!(!c.contains("__vect_fs_base"), "{c}");
    assert!(c.contains("s4 = 0;"), "the moved store is printed:\n{c}");
}

/// `eh_loop`'s `mov [ebp+8], esi` (3 bytes): the loop's store of its object.
fn object_store(bytes: &[u8], va: u64) -> Instruction {
    code(bytes, va)
        .into_iter()
        .find(|i| {
            i.mnemonic() == Mnemonic::Mov
                && i.len() == 3
                && i.op0_kind() == OpKind::Memory
                && i.memory_base() == Register::EBP
                && i.memory_index() == Register::None
                && i.memory_displacement32() == 8
                && i.op1_kind() == OpKind::Register
                && i.op1_register() == Register::ESI
        })
        .expect("`mov dword ptr [ebp+8], esi` in the loop")
}

/// The store patched to `bytes` (3, NOP-padded); its E2 claim, the C.
fn patched(code: &[u8]) -> Option<(Option<RecordDisjoint>, String)> {
    let (bytes, symbols) = build("eh_flow", 32, &O2)?;
    let va = entry(&symbols, "eh_loop");
    let store = object_store(&bytes, va);
    let (db, img) = vect_db::open(&bytes).expect("open fixture");
    let variant = patch(&bytes, img.parsed(&db), store.ip(), store.next_ip(), code);
    let states = proven(&variant, va);
    assert!(states.bookkeeping.is_ok(), "{:?}", states.bookkeeping);
    let claim = states.disjoint.get(&store.ip()).copied();
    let (db, img) = vect_db::open(&variant).expect("open variant");
    let printed = vect_db::decompile(&db, img, Function::new(&db, va));
    let c = printed.value.text.clone();
    assert!(c.contains("C++ EH: exception path proven"), "{c}");
    Some((claim, c))
}

/// `mov [eax], esi`: `EAX` holds `eh_trace`'s value, no stack address. E2
/// claims the store, and the C hides the bookkeeping around it.
#[test]
fn a_store_through_a_non_stack_pointer_keeps_the_bookkeeping_hidden() {
    let Some((claim, c)) = patched(&[0x89, 0x30]) else { return };
    assert_eq!(claim, Some(RecordDisjoint::NonStack));
    assert!(!c.contains("__vect_fs_base"), "{c}");
    assert!(
        c.contains("*(uint32_t *)"),
        "the store through the pointer is printed:
{c}"
    );
}

/// `mov [esp+eax], esi`: an unknown index on a stack address can reach the
/// record. E2 still proves the function (the index's constant part lies
/// below the record) but does not claim the store, and the C keeps every
/// bookkeeping access.
#[test]
fn a_store_that_can_reach_the_record_keeps_the_bookkeeping_visible() {
    let Some((claim, c)) = patched(&[0x89, 0x34, 0x04]) else { return };
    assert_eq!(claim, None);
    assert!(c.contains("__vect_fs_base"), "{c}");
}
