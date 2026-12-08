//! EH-FLOW E2 negatives: each byte mutation of a built fixture, and each
//! function of `tests/fixtures/eh_clobber.cpp`, breaks one rule of the state
//! proof and must give its exact typed refusal at the named instruction.
//!
//! Mutation sites are found in the code, not hard-coded: the prologue's head
//! read, the first plain local store of the registered body (a 7-byte `mov
//! dword ptr [ebp-d], imm32` followed by straight-line code, overwritten
//! together with what follows it), the restore and its load, the helper's
//! leave call.

use std::collections::BTreeMap;

use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use rdex::facts::{RecordBase, RecordGap};
use vect_db::queries::{Function, cfg};
use vect_db::{EhRefusal, EhStates, RegistrationFault, Slot};
use vect_image::Image;

use super::eh_states::{check, proof, state_writes};
use super::negative::file_range;
use super::{build, entry, instruction};

const O2: [&str; 5] = ["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"];
const NOP: u8 = 0x90;

/// A copy of `bytes` with `[start, end)` replaced by `new` and NOPs.
pub(super) fn patch(bytes: &[u8], image: &Image, start: u64, end: u64, new: &[u8]) -> Vec<u8> {
    let range = file_range(bytes, image, start, usize::try_from(end - start).unwrap());
    assert!(new.len() <= range.len(), "{} bytes into {start:#x}..{end:#x}", new.len());
    let mut variant = bytes.to_vec();
    variant[range.clone()].fill(NOP);
    variant[range.start..range.start + new.len()].copy_from_slice(new);
    variant
}

/// The instructions of the function at `va`, by address.
pub(super) fn code(bytes: &[u8], va: u64) -> Vec<Instruction> {
    let (db, img) = vect_db::open(bytes).expect("open fixture");
    let image = img.parsed(&db);
    let g = cfg(&db, img, Function::new(&db, va));
    let mut out = BTreeMap::new();
    for (_, b) in g.blocks() {
        let mut at = b.start;
        while at < b.end {
            let i = instruction(image, at).expect("decodable fixture");
            out.insert(at, i);
            at = i.next_ip();
        }
    }
    out.into_values().collect()
}

/// From `start`, registered straight-line instructions until `min` bytes:
/// the end of that span.
fn span(code: &[Instruction], states: &EhStates, start: u64, min: u64) -> u64 {
    let mut end = start;
    for i in code.iter().skip_while(|i| i.ip() < start) {
        if end - start >= min {
            break;
        }
        assert_eq!(i.ip(), end, "contiguous span from {start:#x}");
        assert!(states.state_at.contains_key(&i.ip()), "registered span at {:#x}", i.ip());
        assert_eq!(i.flow_control(), FlowControl::Next, "straight-line span: {i}");
        end = i.next_ip();
    }
    assert!(end - start >= min, "span of {min} bytes from {start:#x}");
    end
}

fn ebp_mem(i: &Instruction, disp: i32) -> bool {
    i.op_count() == 2
        && i.op0_kind() == OpKind::Memory
        && i.memory_base() == Register::EBP
        && i.memory_index() == Register::None
        && i.memory_displacement32() as i32 == disp
}

fn fs_head(i: &Instruction) -> bool {
    (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory)
        && i.memory_segment() == Register::FS
        && i.memory_displacement32() == 0
}

fn rel32(from_next: u64, to: u64) -> [u8; 4] {
    (to.wrapping_sub(from_next) as u32).to_le_bytes()
}

#[test]
fn eh_states_mutations_of_the_inline_form() {
    let Some((bytes, symbols)) = check(&O2, -1) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open fixture");
    let image = img.parsed(&db);
    let va = entry(&symbols, "eh_multi_cleanup");
    let states = proof(&bytes, va).expect("positive control");
    let code = code(&bytes, va);
    let place = states.place;
    let at = |pc: u64| *code.iter().find(|i| i.ip() == pc).expect("instruction");

    // Sites.
    let local = code
        .iter()
        .find(|i| {
            states.state_at.contains_key(&i.ip())
                && i.len() == 7
                && i.mnemonic() == Mnemonic::Mov
                && i.op1_kind() == OpKind::Immediate32
                && i.memory_base() == Register::EBP
                && (i.memory_displacement32() as i32) < place.next_disp
        })
        .expect("a plain local store in the registered body")
        .ip();
    let span10 = span(&code, &states, local, 10);
    let span16 = span(&code, &states, local, 16);
    let head_read = code.iter().find(|i| fs_head(i) && i.op0_kind() == OpKind::Register).unwrap();
    let push_head = at(head_read.next_ip());
    assert_eq!(push_head.mnemonic(), Mnemonic::Push);
    let registration = *states.registrations.first().unwrap();
    let after_registration = at(at(registration).next_ip());
    let restore = at(*states.unregistrations.first().unwrap());
    let load = code.iter().find(|i| {
        i.op0_kind() == OpKind::Register && {
            i.op1_kind() == OpKind::Memory
                && i.memory_base() == Register::EBP
                && i.memory_displacement32() as i32 == place.next_disp
        }
    });
    let load = load.expect("the load of next").ip();
    let between = code
        .iter()
        .find(|i| {
            i.ip() > load
                && i.ip() < restore.ip()
                && i.len() >= 2
                && !matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Pop)
        })
        .expect("an instruction between the load and the restore")
        .ip();
    let release = code
        .iter()
        .find(|i| {
            i.ip() > restore.ip()
                && i.mnemonic() == Mnemonic::Mov
                && i.op0_register() == Register::ESP
        })
        .expect("mov esp, ebp")
        .ip();
    let ret = code.iter().find(|i| i.flow_control() == FlowControl::Return).unwrap().ip();
    let writes = state_writes(image, &states);
    let (w0, _) = writes[0];
    let (byte_write, _) = *writes.iter().find(|(i, _)| i.len() == 4).expect("a byte state store");
    let first_call = *states.calls.keys().next().unwrap();
    let push_minus_one = code
        .iter()
        .find(|i| {
            i.ip() < registration
                && i.mnemonic() == Mnemonic::Push
                && i.op0_kind() == OpKind::Immediate8to32
                && i.immediate(0) as u32 == u32::MAX
        })
        .unwrap()
        .ip();
    let other = entry(&symbols, "eh_may_throw");

    let b = |x: i32| x.to_le_bytes()[0];
    let disp_next = b(place.next_disp);
    let w0_bytes = image.bytes_at(w0.ip(), w0.len()).unwrap().to_vec();
    let restore_bytes = image.bytes_at(restore.ip(), restore.len()).unwrap().to_vec();
    let byte_state = image.bytes_at(byte_write.ip(), 4).unwrap().to_vec();
    let out_of_range = i32::from(byte_state[3]) + 0x10;
    let old_state = states.state_at[&byte_write.ip()];
    let new_state = (old_state & !0xff) | out_of_range;
    let jmp = rel32(local + 5, other);
    // rdex's prolog fact ends at the push of the saved head: the publishing
    // `mov fs:[0], esp` and what follows it are the proof's alone. These
    // mutations keep the canonical pushes intact.
    let publish = at(registration);
    let sub = at(publish.next_ip());
    let third = at(sub.next_ip());
    assert_eq!((publish.len(), sub.len(), third.len()), (7, 3, 5), "{publish}; {sub}; {third}");
    let call_first = rel32(registration + 5, other);
    let mut early_store = vec![0xc6, 0x45, b(place.state_disp), 0x00];
    early_store.extend_from_slice(&image.bytes_at(registration, 7).unwrap());
    early_store.extend_from_slice(&image.bytes_at(sub.ip(), 3).unwrap());
    let after_call = at(first_call).next_ip();
    let after_call_end = span(&code, &states, after_call, 10);
    let loop_back = (local + 3).wrapping_sub(local + 16) as u8;
    let skip = u8::try_from(restore.next_ip() - (between + 2)).unwrap();

    let cases: Vec<(&str, Vec<u8>, EhRefusal)> = vec![
        // 1: string operations over their whole range.
        (
            "stosd's element straddles next",
            patch(&bytes, image, local, local + 7, &[0x8d, 0x7d, b(place.next_disp - 2), 0xab]),
            EhRefusal::SlotWrite { pc: local + 3, slot: Slot::Next },
        ),
        (
            "rep stosd with ECX = 8 covers the record",
            patch(&bytes, image, local, span10, &[0x8d, 0x7d, 0xe0, 0xb9, 8, 0, 0, 0, 0xf3, 0xab]),
            EhRefusal::SlotWrite { pc: local + 8, slot: Slot::Next },
        ),
        (
            "rep stosd with an unknown ECX",
            patch(&bytes, image, local, local + 7, &[0x8d, 0x7d, 0xe0, 0xf3, 0xab]),
            EhRefusal::UnboundedStringOp { pc: local + 3 },
        ),
        (
            "std while registered",
            patch(&bytes, image, local, local + 7, &[0xfd]),
            EhRefusal::DirectionFlag { pc: local },
        ),
        // 2: edges the CFG leaves out are exits. A `jmp` to another
        // function's entry is a tail call (no CFG edge on x86; on x64 a `jcc`
        // to a `.pdata` entry too); zero fill ends the CFG after a call that
        // the noreturn model does not prove noreturn.
        (
            "jmp to another function while registered",
            patch(&bytes, image, local, local + 7, &[0xe9, jmp[0], jmp[1], jmp[2], jmp[3]]),
            EhRefusal::MissingRestore { pc: local },
        ),
        (
            "zero bytes after a returning call",
            patch(&bytes, image, after_call, after_call_end, &[0; 10]),
            EhRefusal::MissingRestore { pc: after_call },
        ),
        // Past the prolog fact: a call before the publish, a state stored
        // before it, the head read while registered.
        (
            "a call in place of the publish",
            patch(
                &bytes,
                image,
                registration,
                publish.next_ip(),
                &[0xe8, call_first[0], call_first[1], call_first[2], call_first[3]],
            ),
            EhRefusal::CallBeforeRegistration { pc: registration },
        ),
        (
            "the state word changed before the publish",
            patch(&bytes, image, registration, third.next_ip(), &early_store),
            EhRefusal::BadRegistration {
                pc: registration + 4,
                fault: RegistrationFault::InitialState,
            },
        ),
        (
            "the head read while registered",
            patch(&bytes, image, local, local + 7, &[0x64, 0xa1, 0, 0, 0, 0]),
            EhRefusal::HeadAccess { pc: local },
        ),
        // 4: FS beyond the two recognised forms. A mutation of the prologue
        // itself is refused first by rdex's prologue fact (E.3): the record
        // is not where a known prologue puts it.
        (
            "call fs:[0C0h] before registration",
            patch(
                &bytes,
                image,
                head_read.ip(),
                push_head.next_ip(),
                &[0x64, 0xff, 0x15, 0xc0, 0, 0, 0],
            ),
            EhRefusal::RecordPlaceUnknown { reason: RecordGap::Unrecognized },
        ),
        (
            "FS write before registration",
            patch(&bytes, image, head_read.ip(), head_read.next_ip(), &[0x64, 0xa3, 4, 0, 0, 0]),
            EhRefusal::RecordPlaceUnknown { reason: RecordGap::Unrecognized },
        ),
        (
            "a write through the TEB's own address",
            patch(&bytes, image, local, span10, &[0x64, 0xa1, 0x18, 0, 0, 0, 0x89, 0x08]),
            EhRefusal::HeadAccess { pc: local + 6 },
        ),
        // 6: a ret after the restore with ESP not at its entry value.
        (
            "the frame is not released before ret",
            patch(&bytes, image, release, at(release).next_ip(), &[]),
            EhRefusal::StackMismatch { pc: ret },
        ),
        // 7: stack addresses that lose their offset.
        (
            "a loop pointer joins two frame offsets",
            patch(
                &bytes,
                image,
                local,
                span16,
                &[
                    0x8d, 0x45, 0xe0, 0xc7, 0, 0, 0, 0, 0, 0x83, 0xc0, 4, 0x3b, 0xc5, 0x75,
                    loop_back,
                ],
            ),
            EhRefusal::UnresolvedStackAccess { pc: local + 3 },
        ),
        (
            "lea of an indexed address inside the record",
            patch(
                &bytes,
                image,
                local,
                span10,
                &[0x8d, 0x44, 0x8d, disp_next, 0xc7, 0, 5, 0, 0, 0],
            ),
            EhRefusal::SlotEscape { pc: local },
        ),
        (
            "mov [ecx+ebp], 7",
            patch(&bytes, image, local, local + 7, &[0xc7, 0x04, 0x29, 7, 0, 0, 0]),
            EhRefusal::UnresolvedStackAccess { pc: local },
        ),
        // 8: the record's address passed on by push esp.
        (
            "push esp at the record",
            patch(&bytes, image, after_registration.ip(), after_registration.next_ip(), &[0x54]),
            EhRefusal::SlotEscape { pc: after_registration.ip() },
        ),
        // Each refusal reason the byte level can produce.
        (
            "a state store into the handler",
            patch(
                &bytes,
                image,
                w0.ip(),
                w0.next_ip(),
                &[w0_bytes[0], w0_bytes[1], b(place.handler_disp), 0, 0, 0, 0],
            ),
            EhRefusal::SlotWrite { pc: w0.ip(), slot: Slot::Handler },
        ),
        (
            "the restore writes fs:[4]",
            patch(
                &bytes,
                image,
                restore.ip(),
                restore.next_ip(),
                &[restore_bytes[0], restore_bytes[1], restore_bytes[2], 4, 0, 0, 0],
            ),
            EhRefusal::HeadAccess { pc: restore.ip() },
        ),
        (
            "jmp eax while registered",
            patch(&bytes, image, first_call, at(first_call).next_ip(), &[0xff, 0xe0]),
            EhRefusal::UnknownExit { pc: first_call },
        ),
        (
            "initial state 0 (not a prologue rdex knows)",
            patch(&bytes, image, push_minus_one, push_minus_one + 2, &[0x6a, 0x00]),
            EhRefusal::RecordPlaceUnknown { reason: RecordGap::Unrecognized },
        ),
        (
            "a branch over the restore",
            patch(&bytes, image, between, at(between).next_ip(), &[0x75, skip]),
            EhRefusal::PhaseConflict { pc: restore.next_ip() },
        ),
        (
            "a state store out of the unwind map",
            patch(
                &bytes,
                image,
                byte_write.ip(),
                byte_write.next_ip(),
                &[byte_state[0], byte_state[1], byte_state[2], out_of_range as u8],
            ),
            EhRefusal::StateOutOfRange { pc: byte_write.ip(), state: new_state },
        ),
        (
            "the saved next pushed instead of restored",
            patch(&bytes, image, restore.ip(), restore.next_ip(), &[0x51]),
            EhRefusal::ChainValueUse { pc: restore.ip() },
        ),
    ];
    let mut wrong = Vec::new();
    for (case, variant, want) in cases {
        let got = proof(&variant, va);
        if got.as_ref().err() != Some(&want) {
            wrong.push(format!("{case}: got {:?}, want {want:?}", got.map(|s| s.calls)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// 3: the leave helper reads the record through EBP; with another EBP it
/// restores the head from another frame.
#[test]
fn eh_states_mutation_of_the_helper_form() {
    let flags = ["/O1", "/GS", "/Oy-", "/EHsc", "/MT"];
    let Some((bytes, symbols)) = check(&flags, -1) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open fixture");
    let image = img.parsed(&db);
    let va = entry(&symbols, "eh_multi_cleanup");
    let states = proof(&bytes, va).expect("positive control");
    let code = code(&bytes, va);
    let leave = *states.unregistrations.first().unwrap();
    assert_eq!(instruction(image, leave).unwrap().near_branch_target(), symbols["__EH_epilog3"]);
    let store = code
        .iter()
        .rev()
        .find(|i| {
            i.ip() < leave
                && i.len() >= 2
                && i.op0_kind() == OpKind::Memory
                && i.memory_base() == Register::None
        })
        .expect("a global store before the leave call");
    // mov ebp, esp
    let variant = patch(&bytes, image, store.ip(), store.next_ip(), &[0x8b, 0xec]);
    assert_eq!(proof(&variant, va), Err(EhRefusal::MissingRestore { pc: leave }));
}

/// 5 and the review's `__aulldvrm`: a helper changes a register that held
/// the constant written to the state afterwards.
#[test]
fn eh_states_helpers_clobber_registers() {
    let Some((bytes, symbols)) = build("eh_clobber", 32, &O2) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open fixture");
    let probes = &vect_db::call_sp_effects(&db, img).direct;
    for (func, helper, probe) in
        [("eh_probe_clobber", "__chkstk", true), ("eh_divrem_clobber", "__aulldvrm", false)]
    {
        let va = entry(&symbols, func);
        let target = symbols[helper];
        assert_eq!(probes.contains_key(&target), probe, "{helper} as an alloca probe");
        let code = code(&bytes, va);
        let call = code
            .iter()
            .position(|i| i.near_branch_target() == target && i.mnemonic() == Mnemonic::Call)
            .unwrap_or_else(|| panic!("{func}: call {helper}"));
        let store = code[call + 1];
        assert!(ebp_mem(&store, -4), "{func}: {store}");
        assert_eq!(
            proof(&bytes, va),
            Err(EhRefusal::StateFromRegister { pc: store.ip() }),
            "{func}"
        );
    }
}

/// A hand-built frame without a frame pointer, as Engine.dll's
/// (`mov eax, fs:[0]; push -1; push handler; push eax; mov fs:[0], esp`),
/// over the body of `eh_multi_cleanup` (its handler, its `FuncInfo`): one
/// call in state 0. `pre` and `post` wrap it (a saved register).
fn fpo_frame(handler: u32, va: u64, may_throw: u64, pre: &[u8], post: &[u8]) -> (Vec<u8>, u64) {
    let mut code = pre.to_vec();
    code.extend_from_slice(&[0x64, 0xa1, 0, 0, 0, 0, 0x6a, 0xff, 0x68]);
    code.extend_from_slice(&handler.to_le_bytes());
    code.push(0x50);
    code.extend_from_slice(&[0x64, 0x89, 0x25, 0, 0, 0, 0]);
    // mov dword ptr [esp+8], 0; push 1; call eh_may_throw; add esp, 4
    code.extend_from_slice(&[0xc7, 0x44, 0x24, 0x08, 0, 0, 0, 0, 0x6a, 0x01, 0xe8]);
    let call = va + code.len() as u64 - 1;
    code.extend_from_slice(&rel32(call + 5, may_throw));
    code.extend_from_slice(&[0x83, 0xc4, 0x04]);
    // mov dword ptr [esp+8], -1; mov ecx, [esp]; mov fs:[0], ecx; add esp, 12
    code.extend_from_slice(&[0xc7, 0x44, 0x24, 0x08, 0xff, 0xff, 0xff, 0xff, 0x8b, 0x0c, 0x24]);
    code.extend_from_slice(&[0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x0c]);
    code.extend_from_slice(post);
    code.push(0xc3);
    (code, call)
}

/// The end of the code that is the function at `va`'s own: its
/// instructions, by its CFG, without a gap from the entry.
fn own_extent(code: &[Instruction], va: u64) -> u64 {
    let mut end = va;
    for i in code.iter().skip_while(|i| i.ip() < va) {
        if i.ip() != end {
            break;
        }
        end = i.next_ip();
    }
    end
}

/// E.6: a record placed from `ESP` at entry. The proof places it where the
/// fact says (entry `ESP` - 12, or - 16 under a saved register) and needs no
/// `EBP`; a registration elsewhere is refused. The frame is written over an
/// EH function of the fixture whose own code holds it, never past its end.
#[test]
fn eh_states_frame_without_frame_pointer() {
    let Some((bytes, symbols)) = check(&O2, -1) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open fixture");
    let image = img.parsed(&db);
    let may_throw = entry(&symbols, "eh_may_throw");
    // The longest frame below, the record copied twice over.
    let longest = fpo_frame(0, 0, 0, &[], &[]).0.len() as u64 + 12;
    let hosts = ["eh_multi_cleanup", "eh_guard", "eh_catch_select", "eh_loop", "eh_catch_returns"];
    let (va, host) = hosts
        .iter()
        .map(|name| (entry(&symbols, name), code(&bytes, entry(&symbols, name))))
        .find(|(va, host)| own_extent(host, *va) - va >= longest)
        .unwrap_or_else(|| panic!("no host of {longest} bytes of its own among {hosts:?}"));
    let room = own_extent(&host, va);
    let handler = host
        .iter()
        .find(|i| i.mnemonic() == Mnemonic::Push && i.op0_kind() == OpKind::Immediate32)
        .expect("push handler")
        .immediate32();
    let place = |code: &[u8]| {
        let end = va + code.len() as u64;
        assert!(end <= room, "{} bytes past the host's end {room:#x}", end - room);
        patch(&bytes, image, va, end, code)
    };
    for (pre, post, record) in [(&[][..], &[][..], -12), (&[0x56][..], &[0x5e][..], -16)] {
        let (code, call) = fpo_frame(handler, va, may_throw, pre, post);
        let variant = place(&code);
        let states = proof(&variant, va).unwrap_or_else(|e| panic!("record {record}: {e:?}"));
        assert_eq!(states.record, record);
        assert_eq!(states.place.base, RecordBase::EntryEsp);
        assert_eq!(states.place.next_disp, record);
        assert_eq!(states.calls, BTreeMap::from([(call, 0)]), "record {record}");
        // E3: the host's funclets address its objects from `EBP`, which a
        // frame without a frame pointer does not have.
        let (db, img) = vect_db::open(&variant).expect("open variant");
        let summary = vect_db::eh_summary(&db, img, Function::new(&db, va)).expect("a frame");
        assert!(!summary.unwind.is_empty());
        for step in &summary.unwind {
            assert_eq!(step.action, Err(vect_db::UnwindRefusal::NoFramePointer), "{step:?}");
        }
    }
    // The record pushed again below itself and that copy published: its
    // words are right, its place is not the fact's.
    let copy = [0xff, 0x74, 0x24, 0x08].repeat(3);
    let (mut code, _) = fpo_frame(handler, va, may_throw, &[], &[]);
    code.splice(14..14, copy);
    let variant = place(&code);
    assert_eq!(proof(&variant, va), Err(EhRefusal::LayoutMismatch { pc: va + 26 }));
}
