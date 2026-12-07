//! EH-FLOW E2: the proven EH state at every throw point of the E1 fixtures,
//! and the typed refusal of each mutation that breaks the proof.
//!
//! The expected state at each call of `eh_may_throw` is the exact state value
//! the source implies with MSVC's numbering (one state per constructed object
//! and per entered `try`, in source order; the unwind maps pinned by E1 show
//! it). The call sites come from the link map (`eh_may_throw`'s address).
//! The negatives are in `eh_states_neg.rs`.

use std::collections::BTreeMap;

use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use vect_db::queries::Function;
use vect_db::{EhRefusal, EhStates, RegistrationForm, Slot};
use vect_image::Image;

use super::negative::replace_instruction;
use super::{build, entry, instruction};

pub(super) type Built = (Vec<u8>, BTreeMap<String, u64>);

/// The state at each call of `eh_may_throw`, sorted, from the source.
const STATES: [(&str, &[i32]); 7] = [
    // a = 0, b = 1, c = 2: a; a b; a b c; a b
    ("eh_multi_cleanup", &[0, 1, 1, 2]),
    // a on one branch; none on the other; none after the join
    ("eh_branch_state", &[-1, -1, 0]),
    ("eh_loop", &[0]),
    ("eh_prolog_helper", &[0, 1]),
    // try = 0, t = 1 (to 0), the catches' state = 2
    ("eh_guard", &[1]),
    ("eh_catch_returns", &[0]),
    // in the try; after it
    ("eh_catch_select", &[-1, 0]),
];

pub(super) fn proof(bytes: &[u8], va: u64) -> Result<EhStates, EhRefusal> {
    let (db, img) = vect_db::open(bytes).expect("open EH-FLOW fixture");
    vect_db::eh_states(&db, img, Function::new(&db, va)).expect("an x86 C++ EH frame")
}

/// The states at the proven calls of `target`, sorted.
fn call_states(image: &Image, states: &EhStates, target: u64) -> Vec<i32> {
    let mut got: Vec<i32> = states
        .calls
        .iter()
        .filter(|&(&pc, _)| {
            instruction(image, pc).is_some_and(|i| i.near_branch_target() == target)
        })
        .map(|(_, &state)| state)
        .collect();
    got.sort_unstable();
    got
}

pub(super) fn check(flags: &[&str], noexcept: i32) -> Option<Built> {
    let (bytes, symbols) = build("eh_flow", 32, flags)?;
    let (db, img) = vect_db::open(&bytes).expect("open EH-FLOW fixture");
    let image = img.parsed(&db);
    let may_throw = entry(&symbols, "eh_may_throw");
    let mut cases: Vec<(&str, &[i32])> = STATES.to_vec();
    let noexcept = [noexcept];
    cases.push(("eh_noexcept", &noexcept));
    let mut wrong = Vec::new();
    for (func, want) in cases {
        let va = entry(&symbols, func);
        let states = match vect_db::eh_states(&db, img, Function::new(&db, va)) {
            Some(Ok(states)) => states,
            other => {
                let code = super::disassemble(image, va).join(
                    "
  ",
                );
                wrong.push(format!(
                    "{func}: {other:?}
  {code}"
                ));
                continue;
            }
        };
        let got = call_states(image, &states, may_throw);
        // E1 pins the helper for every function but `noexcept`.
        let helper = matches!(states.form, RegistrationForm::Helper { .. });
        let helper_ok = func == "eh_noexcept" || helper == flags.contains(&"/O1");
        let shape = !states.registrations.is_empty()
            && !states.unregistrations.is_empty()
            && states.calls.keys().all(|pc| states.state_at.contains_key(pc));
        if got != want || !shape || !helper_ok {
            wrong.push(format!("{func}: states {got:?} (want {want:?}), {states:?}"));
        }
    }
    assert!(wrong.is_empty(), "{flags:?}:\n{}", wrong.join("\n"));
    Some((bytes, symbols))
}

#[test]
fn eh_states_x86_o2_ehsc() {
    check(&["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"], -1);
}

#[test]
fn eh_states_x86_od_ehsc() {
    check(&["/Od", "/GS-", "/Oy-", "/EHsc", "/MT"], -1);
}

// /EHa gives `noexcept` a state for its object; /EHsc none.
#[test]
fn eh_states_x86_o2_eha() {
    check(&["/O2", "/GS-", "/Oy-", "/EHa", "/MT"], 0);
}

#[test]
fn eh_states_x86_od_eha() {
    check(&["/Od", "/GS-", "/Oy-", "/EHa", "/MT"], 0);
}

// Frame pointer omission allowed: MSVC still gives every C++ EH function an
// EBP frame (the funclets address the frame through it).
#[test]
fn eh_states_x86_o2_oy_ehsc() {
    check(&["/O2", "/GS-", "/Oy", "/EHsc", "/MT"], -1);
}

#[test]
fn eh_states_x86_o2_oy_eha() {
    check(&["/O2", "/GS-", "/Oy", "/EHa", "/MT"], 0);
}

/// `__EH_prolog3` / `__EH_prolog3_catch`: the frame comes from the rdex
/// `FrameHelper` effect of the helper.
#[test]
fn eh_states_x86_o1_gs_eh_prolog3() {
    check(&["/O1", "/GS", "/Oy-", "/EHsc", "/MT"], -1);
}

/// Instructions of `states.state_at` that write the state word with an
/// immediate; the state after each one.
pub(super) fn state_writes(image: &Image, states: &EhStates) -> Vec<(Instruction, i32)> {
    let disp = states.place.state_disp;
    states
        .state_at
        .keys()
        .filter_map(|&pc| {
            let i = instruction(image, pc)?;
            let write = i.op_count() == 2
                && i.op0_kind() == OpKind::Memory
                && i.memory_base() == Register::EBP
                && i.memory_index() == Register::None
                && i.memory_displacement32() as i32 == disp
                && matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Or | Mnemonic::And);
            let after = *states.state_at.get(&i.next_ip())?;
            (write && i.len() >= 3).then_some((i, after))
        })
        .collect()
}

#[test]
fn eh_states_refuse_each_mutation_with_its_reason() {
    let Some((bytes, symbols)) = check(&["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"], -1) else {
        return;
    };
    let (db, img) = vect_db::open(&bytes).expect("open EH-FLOW fixture");
    let image = img.parsed(&db);

    // The cleanup-only certificate takes one block alone; the state proof
    // does not need it.
    let multi = entry(&symbols, "eh_multi_cleanup");
    assert_eq!(
        vect_db::cleanup_certificate(&db, img, Function::new(&db, multi)),
        Some(Err(vect_db::CleanupRefusal::NotOneBlock))
    );
    let states = proof(&bytes, multi).expect("positive control");
    let writes = state_writes(image, &states);
    let (store, _) = *writes.first().expect("a state store in eh_multi_cleanup");
    let pc = store.ip();
    // [ebp-4] in the ModRM form `xx 45 fc`.
    for (case, opcode, want) in [
        ("state from a register", 0x89, EhRefusal::StateFromRegister { pc }),
        ("read of the state", 0x8b, EhRefusal::SlotRead { pc, slot: Slot::State }),
        ("state address escapes", 0x8d, EhRefusal::SlotEscape { pc }),
    ] {
        let variant = replace_instruction(&bytes, image, store, &[opcode, 0x45, 0xfc]);
        assert_eq!(proof(&variant, multi), Err(want), "{case} at {pc:#x}");
    }

    // A path that leaves without restoring the head.
    let restore = *states.unregistrations.first().expect("a restore");
    let restore = instruction(image, restore).unwrap();
    assert_eq!(restore.memory_segment(), Register::FS, "{restore}");
    let variant = replace_instruction(&bytes, image, restore, &[]);
    match proof(&variant, multi) {
        // The frame is released (or left) on the path of the removed restore.
        Err(EhRefusal::MissingRestore { pc }) => {
            assert!(pc > restore.ip(), "the exit after the removed restore");
            let mut at = instruction(image, pc).unwrap();
            for _ in 0..8 {
                if at.flow_control() != FlowControl::Next {
                    break;
                }
                at = instruction(image, at.next_ip()).unwrap();
            }
            assert_eq!(at.flow_control(), FlowControl::Return, "{pc:#x} leads to {at}");
        }
        other => panic!("no restore at {:#x}: {other:?}", restore.ip()),
    }

    // A state that is reset on one branch only: the join disagrees.
    let branch = entry(&symbols, "eh_branch_state");
    let states = proof(&bytes, branch).expect("positive control");
    let reset = state_writes(image, &states)
        .into_iter()
        .find(|&(i, after)| after == -1 && states.state_at[&i.ip()] != -1)
        .map(|(i, _)| i)
        .expect("the store that ends `a`'s state");
    let before = states.state_at[&reset.ip()];
    let variant = replace_instruction(&bytes, image, reset, &[]);
    match proof(&variant, branch) {
        Err(EhRefusal::StateConflict { a, b, .. }) => {
            let mut got = [a, b];
            got.sort_unstable();
            let mut want = [before, -1];
            want.sort_unstable();
            assert_eq!(got, want);
        }
        other => panic!("branch without reset at {:#x}: {other:?}", reset.ip()),
    }
}
