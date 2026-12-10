//! End-to-end shared runner tests, using authored PE images only.
#![cfg(feature = "emulate")]

mod pe_fixture;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rdex::facts::{BudgetResource, CancelProbe};
use vect_image::Image;
use vect_image::emulate::budget::RequestedLimits;
use vect_image::emulate::report::{MAX_CALL_LOG, Quality, Section, Value};
use vect_image::emulate::{
    Argument, Outcome, Refusal, Request, Returned, Stop, run_file_bytes_with_limits, run_image,
    run_image_with_limits,
};

/// The stop of a run that did not return.
fn stop(outcome: &Outcome) -> Option<&Stop> {
    outcome.returned.is_none().then_some(&outcome.report.exact.stop)
}

/// What two runs of the same call share: everything but wall times.
fn same_run(a: &Outcome, b: &Outcome) {
    assert_eq!(a.returned, b.returned);
    assert_eq!(a.report.exact, b.report.exact);
    assert_eq!(a.report.stamp, b.report.stamp);
}

fn request(image: &Image, args: Vec<Argument>, steps: u64) -> Request {
    Request { entry: image.base() + u64::from(pe_fixture::TEXT_RVA), abi: None, args, steps }
}

#[test]
fn opened_pe_snapshot_returns_on_both_widths_without_mutation() {
    let cases = [
        (pe_fixture::x86(), &[0x8b, 0x44, 0x24, 4, 0x03, 0x44, 0x24, 8, 0xc3][..], "eax"),
        (pe_fixture::x64(), &[0x8b, 0xc1, 0x03, 0xc2, 0xc3][..], "rax"),
    ];
    for (fixture, code, expected_register) in cases {
        let mut file = fixture.with_text(code.to_vec()).build();
        let image = Image::open_bytes(&file).unwrap();
        let args = vec![Argument::Word(19), Argument::Word(23)];
        let call = request(&image, args, 128);
        let entry = call.entry;
        // The runner uses the parsed image, not its original file buffer.
        file.fill(0);
        let result = run_image(&image, call, None).unwrap();
        assert!(matches!(&result.returned, Some(Returned { register, value: 42, .. })
            if *register == expected_register));
        assert_eq!(result.report.exact.stop, Stop::Returned);
        assert_eq!(&*image.bytes_at(entry, code.len()).unwrap(), code);
    }
}

#[test]
fn return_buffer_is_projected_only_on_return() {
    // mov eax,[rdx]; mov [rcx],eax; ret
    let file = pe_fixture::x64().with_text(vec![0x8b, 0x02, 0x89, 0x01, 0xc3]).build();
    let image = Image::open_bytes(&file).unwrap();
    let args = || vec![Argument::Out(4), Argument::Buffer(vec![42, 0, 0, 0])];
    let Some(Returned { buffers, .. }) =
        run_image(&image, request(&image, args(), 128), None).unwrap().returned
    else {
        panic!("the function should return");
    };
    assert_eq!(buffers.len(), 2);
    assert_eq!((buffers[0].argument, buffers[0].len), (1, 4));
    assert_eq!(buffers[0].bytes, [42, 0, 0, 0]);
    let stopped = run_image(&image, request(&image, args(), 1), None).unwrap();
    assert!(matches!(stop(&stopped), Some(Stop::InstructionLimit { .. } | Stop::Budget { .. })));
}

#[test]
fn cancel_during_guest_loop_has_no_return_even_after_eax_is_set() {
    // mov eax,42; jmp $ — a value in EAX is not a result.
    let file = pe_fixture::x64().with_text(vec![0xb8, 42, 0, 0, 0, 0xeb, 0xfe]).build();
    let image = Image::open_bytes(&file).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    // The tiny import-free image takes at most a few setup polls. Wait for
    // repeated execution-hook polls without sleeping or racing a wall clock.
    let cancel: CancelProbe = Arc::new(move || observed.fetch_add(1, Ordering::Relaxed) >= 16);
    assert!(matches!(
        run_image(&image, request(&image, vec![], 100_000), Some(cancel)),
        Err(Refusal::Cancelled)
    ));
    assert!(calls.load(Ordering::Relaxed) > 16);
}

fn arithmetic_pe() -> (Vec<u8>, Image) {
    // Win64: mov eax,ecx; add eax,edx; ret.
    let bytes = pe_fixture::x64().with_text(vec![0x8b, 0xc1, 0x03, 0xc2, 0xc3]).build();
    let image = Image::open_bytes(&bytes).unwrap();
    (bytes, image)
}

#[test]
fn validated_defaults_and_a_lower_instruction_limit_use_the_same_real_pe() {
    let (bytes, image) = arithmetic_pe();
    let args = || vec![Argument::Word(19), Argument::Word(23)];
    let defaults = RequestedLimits::default().validate().unwrap();
    let call = request(&image, args(), defaults.instructions());
    let legacy = run_image(&image, call.clone(), None).unwrap();
    assert!(matches!(legacy.returned, Some(Returned { register: "rax", value: 42, .. })));
    same_run(&run_image_with_limits(&image, call.clone(), defaults, None).unwrap(), &legacy);
    same_run(&run_file_bytes_with_limits(bytes, call, defaults, None).unwrap(), &legacy);

    // The guest computes 42, but the limit still prevents a return.
    let lower =
        RequestedLimits { instructions: Some(2), ..RequestedLimits::default() }.validate().unwrap();
    let stopped = run_image_with_limits(&image, request(&image, args(), 2), lower, None).unwrap();
    assert!(matches!(
        stop(&stopped),
        Some(
            Stop::InstructionLimit { .. }
                | Stop::Budget { resource: BudgetResource::Instructions, .. }
        )
    ));
}

#[test]
fn lower_host_payload_limit_refuses_environment_setup_without_a_result() {
    let (_, image) = arithmetic_pe();
    let limit = RequestedLimits { host_payload_bytes: Some(1), ..RequestedLimits::default() }
        .validate()
        .unwrap();
    let call = request(&image, vec![Argument::Word(19), Argument::Word(23)], limit.instructions());
    assert!(matches!(
        run_image_with_limits(&image, call, limit, None),
        Err(Refusal::Budget {
            stage: "environment_setup",
            resource: BudgetResource::HostMemory,
            limit: 1,
            ..
        })
    ));
}

#[test]
fn a_request_cannot_change_validated_instructions_in_either_loader() {
    let (_, image) = arithmetic_pe();
    let lower =
        RequestedLimits { instructions: Some(2), ..RequestedLimits::default() }.validate().unwrap();
    let call = request(&image, vec![], 3);
    let expected = Err(Refusal::InstructionLimitMismatch { requested: 3, validated: 2 });
    assert_eq!(run_image_with_limits(&image, call.clone(), lower, None), expected);
    // Refuse the mismatch before attempting to interpret even invalid bytes.
    assert_eq!(run_file_bytes_with_limits(vec![0], call, lower, None), expected);
}

/// The report adds up, and says what it measured and what it counted.
#[test]
fn the_run_report_is_consistent_on_return_and_on_a_stop() {
    let (_, image) = arithmetic_pe();
    let args = || vec![Argument::Word(19), Argument::Word(23)];
    let returned = run_image(&image, request(&image, args(), 128), None).unwrap();
    let lower =
        RequestedLimits { instructions: Some(2), ..RequestedLimits::default() }.validate().unwrap();
    let stopped = run_image_with_limits(&image, request(&image, args(), 2), lower, None).unwrap();
    for run in [&returned, &stopped] {
        let e = &run.report.exact;
        assert_eq!(e.steps.total, e.steps.guest + e.steps.api, "{e:?}");
        assert_eq!(e.limits.steps.used, e.steps.total);
        assert_eq!(e.calls.total, e.calls.by_model.sum());
        assert_eq!(e.calls.total, e.calls.listed + e.calls.cut);
        assert_eq!(
            e.exceptions.handler_calls,
            e.exceptions.handlers.len() as u64 + e.exceptions.cut
        );
        assert!(e.coverage.distinct > 0 && e.coverage.in_code == e.coverage.distinct, "{e:?}");
        assert_eq!(e.registers.gpr.len(), 16);
        let rows = run.report.rows();
        for section in [Section::Verdict, Section::Steps, Section::Limits, Section::Registers] {
            assert!(rows.iter().any(|r| r.section == section), "{section:?}");
        }
        assert!(
            rows.iter().all(|r| (r.quality == Quality::Unknown) == (r.value == Value::Unknown)
                || r.key == "speed.steps_per_second")
        );
        for row in rows.iter().filter(|r| r.section == Section::Speed) {
            assert!(matches!(row.quality, Quality::Measured | Quality::Unknown), "{row:?}");
        }
    }
    assert_eq!(returned.report.exact.stop, Stop::Returned);
    assert_eq!(returned.report.exact.steps.total, 3);
    let reason = stopped.report.rows().into_iter().find(|r| r.key == "stop.reason").unwrap();
    assert_eq!(reason.value, Value::Text("instruction_limit".to_owned()));
    assert!(returned.report.timing.is_some(), "a run is measured");
}

/// A breakpoint no handler takes: the stop keeps its exception code and
/// site, and what the run wrote is counted.
#[test]
fn an_unhandled_exception_and_written_bytes_reach_the_report() {
    // mov [rcx],eax; int3
    let file = pe_fixture::x64().with_text(vec![0x89, 0x01, 0xcc]).build();
    let image = Image::open_bytes(&file).unwrap();
    let entry = image.base() + u64::from(pe_fixture::TEXT_RVA);
    let run = run_image(&image, request(&image, vec![Argument::Out(4)], 128), None).unwrap();
    assert!(run.returned.is_none());
    let e = &run.report.exact;
    match &e.stop {
        Stop::GuestException { code, at, .. } => {
            assert_eq!((*code, *at), (0x8000_0003, entry + 2), "{e:?}");
        }
        other => panic!("{other:?}"),
    }
    assert!(e.writes.ranges >= 1 && e.writes.bytes >= 4, "{e:?}");
    assert_eq!(e.writes.code_bytes, 0);
    let rows = run.report.rows();
    let reason = rows.iter().find(|r| r.key == "stop.reason").unwrap();
    assert_eq!(reason.value, Value::Text("guest_exception".to_owned()));
    assert!(rows.iter().any(|r| r.key == "stop.code" && r.value == Value::Hex(0x8000_0003)));
}

/// W1: what the guest wrote is listed by range, with the string found in
/// it — what a reverser reads after running a decryptor.
#[test]
fn a_string_the_guest_wrote_is_named_in_the_write_list() {
    // mov dword [rcx],'abcd'; mov dword [rcx+4],'efgh'; int3
    let code =
        vec![0xc7, 0x01, b'a', b'b', b'c', b'd', 0xc7, 0x41, 0x04, b'e', b'f', b'g', b'h', 0xcc];
    let file = pe_fixture::x64().with_text(code).build();
    let image = Image::open_bytes(&file).unwrap();
    let run = run_image(&image, request(&image, vec![Argument::Out(8)], 128), None).unwrap();
    let writes = &run.report.exact.writes;
    let named = writes.list.iter().filter_map(|w| w.text.as_ref()).map(|t| t.display());
    assert!(named.clone().any(|t| t == "ascii:\"abcdefgh\""), "{writes:?}");
    let rows = run.report.rows();
    assert!(
        rows.iter().any(|r| r.key == "writes.range" && r.value.display().contains("abcdefgh")),
        "{rows:#?}"
    );
}

/// W1: a real CRT entry calls imports on both widths; the call log holds
/// them in order, agrees with the counts and with `last`, and prints as
/// `calls.call` rows.
#[test]
fn the_call_log_of_a_real_crt_entry_agrees_with_the_counts_on_both_widths() {
    for name in ["strings-x64-O2.exe", "strings-x86-O2.exe"] {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
        let image = Image::open_path(&path).unwrap();
        let entry = image.entry_point().unwrap();
        let call = Request { entry, abi: None, args: vec![], steps: 1_000_000 };
        let run = run_image(&image, call, None).unwrap();
        let c = &run.report.exact.calls;
        assert!(c.listed >= 1, "{name}: {c:?}");
        assert_eq!(c.log.len() as u64, c.listed.min(MAX_CALL_LOG as u64), "{name}");
        assert_eq!(c.log_cut, c.listed.saturating_sub(MAX_CALL_LOG as u64), "{name}");
        assert!(c.log.windows(2).all(|w| w[0].step < w[1].step), "{name}: {c:?}");
        let (last, logged) = (c.last.as_ref().unwrap(), c.log.last().unwrap());
        assert_eq!(
            (last.step, last.call_site, &last.name),
            (logged.step, logged.call_site, &logged.name)
        );
        assert!(c.log.iter().any(|l| l.name.display() == "_initterm_e"), "{name}: {c:?}");
        let rows = run.report.rows();
        let shown = rows.iter().filter(|r| r.key == "calls.call").count();
        assert_eq!(shown, c.log.len(), "{name}");
    }
}
