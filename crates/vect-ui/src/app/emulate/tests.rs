use std::time::{Duration, Instant};

use vect_image::emulate::Returned;

use super::*;

fn request_from_agent(entry: u64) -> Arc<vect_mcp::EmulationProposal> {
    let limits = vect_image::emulate::budget::RequestedLimits {
        instructions: Some(12),
        ..Default::default()
    }
    .validate()
    .unwrap();
    let request = Request {
        entry,
        abi: Some(Convention::Win64),
        args: vec![
            vect_image::emulate::Argument::Word(19),
            vect_image::emulate::Argument::Word(23),
        ],
        steps: limits.instructions(),
    };
    Arc::new(vect_mcp::EmulationProposal::new(request, limits, "agent:test".into()))
}

fn dialog(code: &[u8], arguments: &str, steps: u64) -> Emulation {
    let bytes = crate::pe_fixture::x64().with_text(code.to_vec()).build();
    let image = Arc::new(Image::open_bytes(&bytes).unwrap());
    let target = Target {
        id: 1,
        entry: image.base() + u64::from(crate::pe_fixture::TEXT_RVA),
        image,
        label: "add.exe".into(),
        stop_at_unmodelled: false,
    };
    Emulation {
        dialog: Some(Dialog {
            target,
            abi: Convention::Win64,
            steps,
            arguments: arguments.into(),
            invalid: None,
            result: None,
            proposal: None,
            budget: RequestedLimits::default(),
        }),
        inflight: None,
        pending: None,
        views: Vec::new(),
        next_view: 0,
    }
}

fn wait_for_worker(state: &mut Emulation) {
    let until = Instant::now() + Duration::from_secs(8);
    while state.inflight.is_some() && Instant::now() < until {
        state.poll();
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(state.inflight.is_none(), "bounded worker never reported an outcome");
}

#[test]
fn the_gui_worker_only_returns_42_after_the_return_instruction() {
    // mov eax,ecx; add eax,edx; ret
    let code = [0x8b, 0xc1, 0x03, 0xc2, 0xc3];
    let ctx = egui::Context::default();
    let run = |steps| {
        let mut state = dialog(&code, "19\n23", steps);
        state.start(&ctx, Locale::En);
        assert!(state.inflight.is_some());
        wait_for_worker(&mut state);
        assert!(state.dialog.is_none(), "a finished run leaves the form for its window");
        let view = state.views.pop().expect("a result window");
        assert_eq!(view.request.steps, steps, "the window keeps the executed request");
        view.outcome().clone()
    };
    assert!(matches!(run(1000), Outcome { returned: Some(Returned { value: 42, .. }), .. }));
    assert!(matches!(run(2), Outcome { returned: None, .. }));
}

#[test]
fn invalid_input_stays_in_the_form_without_starting_a_worker() {
    let mut state = dialog(&[0xc3], "hex:a", 1000);
    state.start(&egui::Context::default(), Locale::En);
    assert!(state.inflight.is_none());
    assert_eq!(state.dialog.as_ref().unwrap().invalid.as_deref(), Some("Invalid argument 1"));
}

#[test]
fn an_oversized_paste_is_not_accepted_as_a_different_argument() {
    let mut state = dialog(&[0xc3], "", 1000);
    let ctx = egui::Context::default();
    let dialog = state.dialog.as_mut().unwrap();
    ctx.run_ui(egui::RawInput::default(), |ui| dialog.form(ui, Locale::En))
        .drop_without_applying_deltas();
    ctx.memory_mut(|mem| mem.request_focus(dialog.argument_widget_id()));
    let pasted = " ".repeat(MAX_INPUT_BYTES - 2) + "1234";
    let input = egui::RawInput { events: vec![egui::Event::Paste(pasted)], ..Default::default() };
    ctx.run_ui(input, |ui| dialog.form(ui, Locale::En)).drop_without_applying_deltas();
    assert!(
        dialog.arguments.ends_with('2') || dialog.arguments.ends_with('3'),
        "paste wasn't delivered"
    );
    assert_eq!(dialog.request(Locale::En).err().as_deref(), Some("Argument input is too large"));
}

#[test]
fn closing_the_source_requests_cancellation_and_drops_the_stale_result() {
    // An ordinary guest infinite loop; the test does not require the scheduler
    // to race it at a specific instruction. The slot stays busy until receipt.
    let mut state = dialog(&[0xeb, 0xfe], "", MAX_STEPS);
    state.start(&egui::Context::default(), Locale::En);
    let flag = Arc::clone(&state.inflight.as_ref().unwrap().cancel);
    state.forget_image(1);
    assert!(flag.load(Ordering::Relaxed));
    assert!(state.inflight.is_some(), "closing the tab is not worker completion");
    wait_for_worker(&mut state);
    assert!(state.dialog.is_none());
}

#[test]
fn reviewing_a_remote_request_cannot_start_execution_without_run() {
    let mut state = dialog(&[0x8b, 0xc1, 0x03, 0xc2, 0xc3], "", MAX_STEPS);
    let target = state.dialog.take().unwrap().target;
    let proposal = request_from_agent(target.entry);
    assert!(state.offer(target, 7, Arc::clone(&proposal)));
    assert!(proposal.is_pending());
    state.review_pending();
    assert!(state.dialog.is_some());
    assert_eq!(state.dialog.as_ref().unwrap().target.scope_label(Locale::En), "Tab 1 · add.exe");
    assert!(state.inflight.is_none(), "opening review already ran guest code");
    assert!(proposal.is_pending(), "opening review already approved the proposal");

    state.start(&egui::Context::default(), Locale::En);
    wait_for_worker(&mut state);
    assert!(!proposal.is_pending());
    let view = state.views.last().expect("a result window");
    assert!(view.by_agent);
    assert!(matches!(view.outcome(), Outcome { returned: Some(Returned { value: 42, .. }), .. }));
    // Повтор из окна — своя форма человека, не то же одобрение.
    let retry = retry_dialog(view, Retry::Edit);
    assert!(retry.proposal.is_none());
    assert_eq!(
        retry.arguments,
        "0x13
0x17"
    );
}

#[test]
fn a_closed_source_expires_a_pending_request_without_starting_a_worker() {
    let mut state = dialog(&[0xc3], "", MAX_STEPS);
    let target = state.dialog.take().unwrap().target;
    let proposal = request_from_agent(target.entry);
    assert!(state.offer(target, 7, Arc::clone(&proposal)));
    state.forget_image(1);
    assert!(!proposal.is_pending());
    assert!(state.pending.is_none());
    assert!(state.inflight.is_none());
}
