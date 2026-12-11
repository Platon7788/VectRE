//! A function run in a dump's process: an authored x86 minidump with one
//! thread, its TEB, one module and an object in the dump's memory.
#![cfg(feature = "emulate")]

#[path = "common/minidump.rs"]
mod minidump;
mod pe_fixture;

use minidump::{DumpFile, PAGE_EXECUTE_READ, PAGE_READONLY, minidump_with_threads, put16};
use vect_image::Image;
use vect_image::emulate::budget::RequestedLimits;
use vect_image::emulate::report::{Cause, ProcessContext, Section, Value};
use vect_image::emulate::{
    Argument, Convention, DumpRun, Outcome, Refusal, Request, run_dump_with_limits,
};

const BASE: u64 = pe_fixture::PREFERRED_BASE_32;
const TEB: u64 = 0x7FFD_E000;
const OBJECT: u64 = 0x0050_0000;
const THREAD: u32 = 0x1234;
const PAGE_READWRITE: u32 = 0x04;

/// `mov eax, [ecx+4]` / `ret`: a method that reads a field of `this`.
const FIELD: &[u8] = &[0x8b, 0x41, 0x04, 0xc3];

/// The module as the loader mapped it: headers at the base, `.text` at its
/// RVA, each a page.
fn mapped_module(code: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let file = pe_fixture::x86().with_text(code.to_vec()).build();
    let mut headers = vec![0u8; 0x1000];
    headers[..pe_fixture::SIZE_OF_HEADERS as usize]
        .copy_from_slice(&file[..pe_fixture::SIZE_OF_HEADERS as usize]);
    let raw = pe_fixture::SIZE_OF_HEADERS as usize;
    let mut text = vec![0u8; 0x1000];
    text[..pe_fixture::FILE_ALIGNMENT as usize]
        .copy_from_slice(&file[raw..raw + pe_fixture::FILE_ALIGNMENT as usize]);
    (headers, text)
}

/// An x86 minidump: the module, an object whose field at +4 is 42, and
/// one thread whose TEB page names itself (`NtTib.Self`, +0x18) and
/// ends its SEH chain as a live thread does (`ExceptionList` = -1).
fn dump(threads: &[(u32, u64)]) -> Vec<u8> {
    let (headers, text) = mapped_module(FIELD);
    let mut teb = vec![0u8; 0x1000];
    teb[0x00..0x04].copy_from_slice(&u32::MAX.to_le_bytes());
    teb[0x18..0x1C].copy_from_slice(&(TEB as u32).to_le_bytes());
    teb[0x24..0x28].copy_from_slice(&THREAD.to_le_bytes());
    let mut object = vec![0u8; 0x1000];
    object[4..8].copy_from_slice(&42u32.to_le_bytes());
    let text_va = BASE + u64::from(pe_fixture::TEXT_RVA);
    let ranges: [(u64, &[u8]); 4] =
        [(OBJECT, &object), (BASE, &headers), (text_va, &text), (TEB, &teb)];
    let info = [
        (OBJECT, 0x1000, PAGE_READWRITE),
        (BASE, 0x1000, PAGE_READONLY),
        (text_va, 0x1000, PAGE_EXECUTE_READ),
        (TEB, 0x1000, PAGE_READWRITE),
    ];
    let modules = [(BASE, pe_fixture::SIZE_OF_IMAGE, r"X:\vect-fixture\game.dll")];
    let mut bytes = minidump_with_threads(&ranges, &modules, &info, threads);
    x86(&mut bytes);
    bytes
}

/// The system info stream says x86 (`PROCESSOR_ARCHITECTURE_INTEL`).
fn x86(bytes: &mut [u8]) {
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let directory = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let info = (0..count)
        .map(|i| directory + 12 * i)
        .find(|&at| {
            u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
                == minidump::SYSTEM_INFO_STREAM
        })
        .expect("system info");
    let rva = u32::from_le_bytes(bytes[info + 8..info + 12].try_into().unwrap()) as usize;
    put16(bytes, rva, 0);
}

fn method(args: Vec<Argument>) -> Request {
    Request {
        entry: BASE + u64::from(pe_fixture::TEXT_RVA),
        abi: Some(Convention::Thiscall),
        args,
        steps: 10_000,
    }
}

fn run(image: &Image, dump: DumpRun, request: Request) -> Result<Outcome, Refusal> {
    let limits = RequestedLimits { instructions: Some(request.steps), ..Default::default() }
        .validate()
        .expect("limits");
    run_dump_with_limits(image, dump, request, limits, None)
}

#[test]
fn a_method_reads_its_object_out_of_the_dumps_memory() {
    let file = DumpFile::write(&dump(&[(THREAD, TEB)]));
    let image = Image::open_path(&file.0).expect("open dump");
    assert_eq!(image.bits(), 32);
    let outcome =
        run(&image, DumpRun::default(), method(vec![Argument::Word(OBJECT)])).expect("run");
    let returned = outcome.returned.as_ref().unwrap_or_else(|| {
        panic!("stopped: {:?} {:?}", outcome.report.exact.stop, outcome.report.exact.diagnosis)
    });
    assert_eq!((returned.register, returned.value), ("eax", 42));
    assert_eq!(
        outcome.report.exact.process,
        Some(ProcessContext {
            thread: THREAD,
            teb: TEB,
            teb_proof: "listed",
            module_base: BASE,
            heaps: outcome.report.exact.process.map_or(0, |p| p.heaps),
        })
    );
    let rows = outcome.report.rows();
    let thread = rows.iter().find(|r| r.key == "process.thread").expect("thread row");
    assert_eq!(thread.section, Section::Verdict);
    assert_eq!(thread.value, Value::Count(u64::from(THREAD)));
    // The thread asked by id is the same thread.
    let asked = DumpRun { thread: Some(THREAD), ..Default::default() };
    let again = run(&image, asked, method(vec![Argument::Word(OBJECT)])).expect("run");
    assert_eq!(again.returned.map(|r| r.value), Some(42));
}

#[test]
fn memory_the_dump_did_not_capture_is_named_so() {
    let file = DumpFile::write(&dump(&[(THREAD, TEB)]));
    let image = Image::open_path(&file.0).expect("open dump");
    let outcome =
        run(&image, DumpRun::default(), method(vec![Argument::Word(0x0DEA_0000)])).expect("run");
    assert!(outcome.returned.is_none());
    let diagnosis = outcome.report.exact.diagnosis.expect("diagnosis");
    assert_eq!(diagnosis.cause, Cause::NotCaptured { address: 0x0DEA_0004, access: "read" });
    assert!(diagnosis.hints.is_empty(), "no process_context inside a process");
}

#[test]
fn a_dump_without_a_proven_thread_and_an_unknown_thread_are_refused_by_name() {
    let file = DumpFile::write(&dump(&[]));
    let image = Image::open_path(&file.0).expect("open dump");
    let request = method(vec![Argument::Word(OBJECT)]);
    assert_eq!(
        run(&image, DumpRun::default(), request.clone()).err(),
        Some(Refusal::NoProvenThread)
    );

    let file = DumpFile::write(&dump(&[(THREAD, TEB)]));
    let image = Image::open_path(&file.0).expect("open dump");
    let asked = DumpRun { thread: Some(7), ..Default::default() };
    let refusal = run(&image, asked, request).expect_err("refused");
    assert!(matches!(refusal, Refusal::ThreadRefused { thread: 7, .. }), "{refusal:?}");
}

#[test]
fn a_pe_file_is_not_a_dump() {
    let file = pe_fixture::x86().with_text(FIELD.to_vec()).build();
    let image = Image::open_bytes(&file).expect("open pe");
    let refusal = run(&image, DumpRun::default(), method(vec![Argument::Word(OBJECT)])).err();
    assert_eq!(refusal, Some(Refusal::NotADump));
}
