//! End-to-end shared runner tests, using authored PE images only.
#![cfg(feature = "emulate")]

mod pe_fixture;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rdex::facts::{CancelProbe, ProbeEnding};
use vect_image::Image;
use vect_image::emulate::{Argument, Outcome, Refusal, Request, run_image};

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
        assert!(matches!(result, Outcome::Returned { register, value: 42, .. }
            if register == expected_register));
        assert_eq!(&*image.bytes_at(entry, code.len()).unwrap(), code);
    }
}

#[test]
fn return_buffer_is_projected_only_on_return() {
    // mov eax,[rdx]; mov [rcx],eax; ret
    let file = pe_fixture::x64().with_text(vec![0x8b, 0x02, 0x89, 0x01, 0xc3]).build();
    let image = Image::open_bytes(&file).unwrap();
    let args = || vec![Argument::Out(4), Argument::Buffer(vec![42, 0, 0, 0])];
    let Outcome::Returned { buffers, .. } =
        run_image(&image, request(&image, args(), 128), None).unwrap()
    else {
        panic!("the function should return");
    };
    assert_eq!(buffers.len(), 2);
    assert_eq!((buffers[0].argument, buffers[0].len), (1, 4));
    assert_eq!(buffers[0].bytes, [42, 0, 0, 0]);
    assert!(matches!(
        run_image(&image, request(&image, args(), 1), None),
        Ok(Outcome::Stopped {
            ending: ProbeEnding::StepLimit { .. } | ProbeEnding::BudgetExhausted { .. },
            ..
        })
    ));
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
