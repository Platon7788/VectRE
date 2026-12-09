//! EH-FLOW E11: a frame larger than a page, which x86 cl allocates with
//! `mov eax, N; call __chkstk` (rdex `CrtHelperKind::AllocaProbe`: `ESP`
//! down by exactly `EAX`). The state proof follows the probe, so the
//! frame's extent covers the locals and the destructor funclets' objects are
//! proven in it, not `OutsideFrame`. With `EAX` not a constant at the call
//! the probe's size is not known, and nothing below it is the frame's.

use iced_x86::{Instruction, Mnemonic, OpKind};
use vect_db::queries::Function;
use vect_db::{EhSummary, OnUnwind, UnwindRefusal};

use super::eh_states_neg::{code, patch};
use super::{build, entry};

const O2: [&str; 5] = ["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"];

fn summary(bytes: &[u8], va: u64) -> EhSummary {
    let (db, img) = vect_db::open(bytes).expect("open the probe fixture");
    vect_db::eh_summary(&db, img, Function::new(&db, va)).expect("an x86 C++ EH frame")
}

/// The `mov eax, imm32` the probe call takes its size from.
fn size_load(bytes: &[u8], va: u64) -> (Instruction, u32) {
    let body = code(bytes, va);
    let at = body
        .windows(2)
        .position(|w| {
            w[0].mnemonic() == Mnemonic::Mov
                && w[0].op0_register() == iced_x86::Register::EAX
                && w[0].op1_kind() == OpKind::Immediate32
                && w[0].len() == 5
                && w[1].mnemonic() == Mnemonic::Call
        })
        .expect("`mov eax, N; call __chkstk`");
    (body[at], body[at].immediate32())
}

#[test]
fn a_probed_frame_holds_its_unwind_objects() {
    let Some((bytes, symbols)) = build("eh_probe", 32, &O2) else { return };
    let va = entry(&symbols, "eh_probe_frame");
    let (_, size) = size_load(&bytes, va);
    assert!(size > 0x1000, "a frame larger than a page: {size:#x}");
    let s = summary(&bytes, va);
    let states = s.states.as_ref().expect("the state proof holds");
    let low = states.stack_low.expect("the frame's extent");
    assert!(low <= states.record - i32::try_from(size).unwrap(), "{low} vs {size:#x}");
    let objects = s
        .unwind
        .iter()
        .filter(|u| !matches!(u.action, Ok(OnUnwind::Nothing)))
        .inspect(|u| assert!(u.action.is_ok(), "state {}: {:?}", u.state, u.action))
        .count();
    assert!(objects >= 2, "two Tracers: {:#?}", s.unwind);
}

/// `mov eax, N` becomes `xor eax, eax; mov eax, [ebp+8]`: a known value
/// loaded, then overwritten before the call. The size is not known, and no
/// step whose object is a local (below the record) is proven. /O2 may put an
/// object in a dead argument's slot (`[ebp+8]`), above the return address:
/// that one is the frame's whatever the probe did.
#[test]
fn a_probe_of_unknown_size_proves_no_local_object() {
    let Some((bytes, symbols)) = build("eh_probe", 32, &O2) else { return };
    let va = entry(&symbols, "eh_probe_frame");
    let (load, _) = size_load(&bytes, va);
    let (db, img) = vect_db::open(&bytes).expect("open the probe fixture");
    let variant =
        patch(&bytes, img.parsed(&db), load.ip(), load.next_ip(), &[0x33, 0xc0, 0x8b, 0x45, 0x08]);
    let before = summary(&bytes, va);
    let after = summary(&variant, va);
    let mut locals = 0;
    for (b, a) in before.unwind.iter().zip(&after.unwind) {
        let disp = match &b.action {
            Ok(OnUnwind::Destroy { disp, .. } | OnUnwind::DestroyThrough { disp, .. }) => *disp,
            Ok(OnUnwind::Nothing) => continue,
            other => panic!("state {}: {other:?}", b.state),
        };
        if disp >= 8 {
            assert_eq!(a.action, b.action, "state {}: an argument slot", b.state);
            continue;
        }
        locals += 1;
        assert!(
            matches!(
                a.action,
                Err(UnwindRefusal::OutsideFrame { .. } | UnwindRefusal::StatesUnproven)
            ),
            "state {}: {:?}",
            a.state,
            a.action
        );
    }
    assert!(locals >= 1, "a local object: {:#?}", before.unwind);
    assert!(!after.proven());
}
