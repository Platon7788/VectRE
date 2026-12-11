use super::*;

const IMAGE: (u64, u64) = (0x2000_0000, 0x10_0000);

fn x86(abi: Convention, args: usize) -> CallShape {
    CallShape { bits: 32, abi, args, image: IMAGE, space: Space::Image }
}

/// Регистры x86 в момент остановки: каждый держит свою метку, ESP — стек.
fn x86_regs() -> Registers {
    let mut gpr: Vec<u64> = (0..8u8).map(|n| plain_sentinel(n) & 0xFFFF_FFFF).collect();
    gpr[SP] = 0x7FEF_EBB0;
    Registers { gpr, rip: 0x2000_1006, rflags: 0x246, sentinel_base: 0 }
}

fn unmapped(address: u64, kind: &'static str) -> Stop {
    Stop::UnmappedAccess { at: 0x2000_1006, address, kind }
}

#[test]
fn a_method_read_through_an_unset_ecx_is_named_with_thiscall() {
    // Engine.dll 0x20001006: mov edx,[ecx+0Ch], ECX = 0x5EED0100.
    let d = plain(&unmapped(0x5EED_010C, "read"), &x86_regs(), x86(Convention::Cdecl, 0))
        .expect("diagnosis");
    assert_eq!(
        d.cause,
        Cause::Unset {
            address: 0x5EED_010C,
            access: "read",
            slot: Slot::Register(1),
            offset: 0xC,
            via: Some(1),
            argument: None,
            certain: true,
        }
    );
    assert_eq!(d.hints, vec![Hint::Thiscall]);
}

#[test]
fn under_thiscall_an_unset_ecx_is_the_missing_object() {
    let d = plain(&unmapped(0x5EED_0108, "write"), &x86_regs(), x86(Convention::Thiscall, 0))
        .expect("diagnosis");
    let Cause::Unset { argument, .. } = d.cause else { panic!("{d:?}") };
    assert_eq!(argument, Some(1));
    assert_eq!(d.hints, vec![Hint::PassPointer { n: 1 }]);
}

#[test]
fn a_negative_offset_stays_with_its_register() {
    // [ecx-4]: 0x5EED00FC — не EAX+0xFC.
    let d = plain(&unmapped(0x5EED_00FC, "read"), &x86_regs(), x86(Convention::Fastcall, 0))
        .expect("diagnosis");
    let Cause::Unset { slot, offset, via, argument, .. } = d.cause else { panic!("{d:?}") };
    assert_eq!((slot, offset, via, argument), (Slot::Register(1), -4, Some(1), Some(1)));
}

#[test]
fn a_stack_word_past_the_arguments_is_the_next_argument() {
    // Слово 1 за нулём аргументов cdecl — второй аргумент; регистры —
    // не метки, слот выводится из адреса.
    let mut regs = x86_regs();
    regs.gpr = vec![0; 8];
    let d =
        plain(&unmapped(0x5EED_1100, "read"), &regs, x86(Convention::Cdecl, 0)).expect("diagnosis");
    let Cause::Unset { slot, offset, via, argument, certain, .. } = d.cause else {
        panic!("{d:?}")
    };
    assert_eq!(
        (slot, offset, via, argument, certain),
        (Slot::StackWord(1), 0, None, Some(2), false)
    );
    assert_eq!(d.hints, vec![Hint::PassPointer { n: 2 }]);
}

#[test]
fn a_register_derived_from_a_marker_is_followed() {
    // lea esi,[ecx+0Ch]; mov eax,[esi+4]: ESI = метка ECX + 0xC.
    let mut regs = x86_regs();
    regs.gpr[6] = 0x5EED_010C;
    regs.gpr[1] = 0;
    let d = plain(&unmapped(0x5EED_0110, "read"), &regs, x86(Convention::Stdcall, 1))
        .expect("diagnosis");
    let Cause::Unset { slot, offset, via, certain, .. } = d.cause else { panic!("{d:?}") };
    assert_eq!((slot, offset, via, certain), (Slot::Register(1), 0x10, Some(6), false));
    assert_eq!(d.hints, vec![Hint::Thiscall]);
}

#[test]
fn a_win64_register_argument_and_an_odd_register_are_told_apart() {
    let mut gpr: Vec<u64> = (0..16u8).map(plain_sentinel).collect();
    gpr[SP] = 0x14_FF00;
    let regs = Registers { gpr, rip: 0x1_4000_1000, rflags: 0x246, sentinel_base: 0 };
    let shape = CallShape {
        bits: 64,
        abi: Convention::Win64,
        args: 1,
        image: (0x1_4000_0000, 0x1000),
        space: Space::Image,
    };
    let at = plain_sentinel(2) + 8;
    let d = plain(&unmapped(at, "read"), &regs, shape).expect("diagnosis");
    assert_eq!(d.hints, vec![Hint::PassPointer { n: 2 }]);
    let at = plain_sentinel(3);
    let d = plain(&unmapped(at, "read"), &regs, shape).expect("diagnosis");
    assert_eq!(d.hints, vec![Hint::RegisterInput { register: 3 }]);
}

#[test]
fn null_and_foreign_addresses_are_named() {
    let regs = x86_regs();
    let shape = x86(Convention::Cdecl, 0);
    let d = plain(&unmapped(0x10, "read"), &regs, shape).expect("diagnosis");
    assert_eq!(d.cause, Cause::NullPointer { address: 0x10, access: "read" });
    let d = plain(&unmapped(0x1501_1840, "fetch"), &regs, shape).expect("diagnosis");
    assert_eq!(d.cause, Cause::OutsideImage { address: 0x1501_1840, access: "fetch" });
    assert_eq!(d.hints, vec![Hint::ProcessContext]);
}

#[test]
fn limits_suggest_a_tenfold_raise_up_to_the_ceiling() {
    let regs = x86_regs();
    let shape = x86(Convention::Cdecl, 0);
    let d = plain(&Stop::InstructionLimit { steps: 1000 }, &regs, shape).expect("diagnosis");
    assert_eq!(d.hints, vec![Hint::RaiseSteps { to: 10_000 }]);
    let ceiling = LimitResource::Instructions.ceiling();
    let d = plain(&Stop::InstructionLimit { steps: ceiling }, &regs, shape).expect("diagnosis");
    assert!(d.hints.is_empty());
}

#[test]
fn an_exception_is_named() {
    let stop = Stop::GuestException { code: 0xC000_0094, at: 0x2000_1000, depth: 0 };
    let d = plain(&stop, &x86_regs(), x86(Convention::Cdecl, 0)).expect("diagnosis");
    assert_eq!(d.cause, Cause::Exception { code: 0xC000_0094, name: Some("INT_DIVIDE_BY_ZERO") });
}

#[test]
fn a_return_has_no_diagnosis() {
    assert_eq!(plain(&Stop::Returned, &x86_regs(), x86(Convention::Cdecl, 0)), None);
}

fn plain(stop: &Stop, registers: &Registers, shape: CallShape) -> Option<Diagnosis> {
    diagnose(stop, registers, shape, None)
}

#[test]
fn a_call_into_another_module_hidden_by_handlers_is_named() {
    // Engine.dll 0x20046f40 calls Core.dll 0x150fafcc; the access violation
    // runs the function's own SEH handler until the engine stops.
    let stop = Stop::EngineStopped { at: 0x0747_0AD1, reason: "hook" };
    let d = diagnose(
        &stop,
        &x86_regs(),
        x86(Convention::Thiscall, 0),
        Some((0xC000_0005, 0x150F_AFD0)),
    )
    .expect("diagnosed");
    assert_eq!(d.cause, Cause::OutsideImage { address: 0x150F_AFD0, access: "fetch" });
    assert_eq!(d.hints, vec![Hint::ProcessContext]);
    // A fault inside the image says nothing more than the stop.
    assert!(
        diagnose(
            &stop,
            &x86_regs(),
            x86(Convention::Thiscall, 0),
            Some((0xC000_0005, 0x2000_1000))
        )
        .is_none()
    );
    assert!(plain(&stop, &x86_regs(), x86(Convention::Thiscall, 0)).is_none());
}

#[test]
fn a_handler_loop_outside_the_image_is_a_call_into_another_module() {
    // Engine.dll 0x20046f40 calls Core.dll 0x150fafcc; in a run of the PE
    // alone the fetch faults and the function's own SEH handler resumes
    // into it until rdex names the loop.
    let stop = Stop::HandlerLoop {
        code: 0xC000_0005,
        fault: 0x150F_AFD0,
        handler: 0x20AA_5A05,
        repeats: 4,
    };
    let d = plain(&stop, &x86_regs(), x86(Convention::Thiscall, 1)).expect("diagnosed");
    assert_eq!(d.cause, Cause::OutsideImage { address: 0x150F_AFD0, access: "fetch" });
    assert_eq!(d.hints, vec![Hint::ProcessContext]);
    // Inside the image, or in a dump's process, the loop itself is the cause.
    let inside = Stop::HandlerLoop {
        code: 0xC000_0005,
        fault: 0x2000_1000,
        handler: 0x20AA_5A05,
        repeats: 4,
    };
    let d = plain(&inside, &x86_regs(), x86(Convention::Thiscall, 1)).expect("diagnosed");
    assert_eq!(
        d.cause,
        Cause::HandlerLoop {
            code: 0xC000_0005,
            fault: 0x2000_1000,
            handler: 0x20AA_5A05,
            repeats: 4
        }
    );
    assert!(d.hints.is_empty());
    let process = CallShape { space: Space::Process, ..x86(Convention::Thiscall, 1) };
    let d = plain(&stop, &x86_regs(), process).expect("diagnosed");
    assert!(matches!(d.cause, Cause::HandlerLoop { fault: 0x150F_AFD0, .. }), "{d:?}");
    assert!(d.hints.is_empty());
}

#[test]
fn in_a_dump_process_an_unmapped_address_is_not_captured_memory() {
    let process = CallShape { space: Space::Process, ..x86(Convention::Thiscall, 1) };
    let d = plain(&unmapped(0x0DEA_0000, "read"), &x86_regs(), process).expect("diagnosed");
    assert_eq!(d.cause, Cause::NotCaptured { address: 0x0DEA_0000, access: "read" });
    assert!(d.hints.is_empty());
    let d = plain(&unmapped(0x24, "read"), &x86_regs(), process).expect("diagnosed");
    assert_eq!(d.cause, Cause::NullPointer { address: 0x24, access: "read" });
}

#[test]
fn a_moved_marker_is_read_after_the_runs_sentinel_base() {
    // A dump maps the plain markers' range, so rdex moved them by 16 MiB.
    let base = 0x0100_0000;
    let mut regs = x86_regs();
    for (n, value) in regs.gpr.iter_mut().enumerate() {
        if n != SP {
            *value += base;
        }
    }
    regs.sentinel_base = base;
    let at = (plain_sentinel(1) & 0xFFFF_FFFF) + base + 0x24;
    let d = plain(&unmapped(at, "read"), &regs, x86(Convention::Cdecl, 0)).expect("diagnosis");
    let Cause::Unset { slot, offset, via, certain, .. } = d.cause else { panic!("{d:?}") };
    assert_eq!((slot, offset, via, certain), (Slot::Register(1), 0x24, Some(1), true));
    assert_eq!(marker(at, 32, base), Some((Slot::Register(1), 0x24)));
    // Without the base, the moved value is no marker.
    assert_eq!(marker(at, 32, 0), None);
}
