//! E1–E3: link-map evidence and the real common C view of MSVC x86 PE.

mod eh_flow;
mod eh_states;
mod eh_states_neg;
mod eh_summary;
mod normal_run;
#[path = "../oracle3/mod.rs"]
mod oracle3;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use vect_db::queries::Function;
use vect_decomp::DiagnosticKind;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(stem: &str, eh: &str, runtime: &str) -> Option<(Vec<u8>, BTreeMap<String, u64>)> {
    build(stem, 32, &["/O2", "/GS-", "/Oy-", eh, runtime])
}

/// Compile and link `tests/fixtures/<stem>.cpp` with MSVC for `bits` and
/// `flags`; the linked image and its link map (symbol → VA).
fn build(stem: &str, bits: u32, flags: &[&str]) -> Option<(Vec<u8>, BTreeMap<String, u64>)> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let Some(msvc) = oracle3::find_msvc(bits) else {
        vect_image::test_input::missing(format_args!("x{bits} MSVC for the C++ EH fixture"));
        return None;
    };
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("vectre-{stem}-{bits}-{}-{serial}", std::process::id()));
    fs::create_dir(&path).expect("create private compiler scratch directory");
    let dir = Scratch(path);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/{stem}.cpp"));
    let compiled = Command::new(&msvc.cl)
        .env_clear()
        .envs(&msvc.env)
        .env("TMP", &dir.0)
        .env("TEMP", &dir.0)
        .current_dir(&dir.0)
        .args(["/nologo", "/W4", "/WX", "/TP"])
        .args(flags)
        .args(["/Foeh.obj", "/Feeh.exe"])
        .arg(source)
        .args(["/link", "/MAP:eh.map", "/INCREMENTAL:NO", "/OPT:NOICF"])
        .output()
        .expect("run x86 MSVC");
    assert!(
        compiled.status.success(),
        "compile x{bits} C++ fixture {stem} {flags:?}:\n{}\n{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr),
    );
    let map = fs::read_to_string(dir.0.join("eh.map")).expect("compiler link map");
    let symbols = map
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let (section, name, addr) = (columns.next()?, columns.next()?, columns.next()?);
            section.split_once(':')?;
            Some((name.to_owned(), u64::from_str_radix(addr, 16).ok()?))
        })
        .collect();
    Some((fs::read(dir.0.join("eh.exe")).expect("compiled fixture"), symbols))
}

fn entry(symbols: &BTreeMap<String, u64>, name: &str) -> u64 {
    let prefix = format!("?{name}@@");
    symbols
        .iter()
        .find_map(|(symbol, &addr)| symbol.starts_with(&prefix).then_some(addr))
        .unwrap_or_else(|| panic!("{name} in the link map"))
}

#[test]
fn x86_try_catch_is_named_and_marked_incomplete_in_the_common_c_view() {
    let Some((bytes, symbols)) = fixture("cxx_exception_view", "/EHsc", "/MT") else { return };
    let (mut db, img) = vect_db::open(&bytes).expect("open fixture");
    let func = entry(&symbols, "eh_test_catch");
    let plain = entry(&symbols, "eh_test_plain");
    let image = img.parsed(&db);
    let base = image.base();
    assert_eq!(image.bits(), 32);
    let frame =
        rdex::facts::x86_cxx_frame(image.pe().unwrap(), u32::try_from(func - base).unwrap())
            .expect("valid FuncInfo")
            .expect("MSVC emitted C++ EH");
    let [try_block] = &frame.try_blocks[..] else { panic!("expected one try block: {frame:?}") };
    let mut witnesses: Vec<_> = symbols
        .iter()
        .filter(|(name, _)| name.starts_with("__catch$?eh_test_catch@@"))
        .map(|(_, &addr)| addr)
        .collect();
    witnesses.sort_unstable();
    assert_eq!(witnesses.len(), 2, "independent catch entries from the linker");
    let mut handlers: Vec<_> =
        try_block.handlers.iter().map(|h| base + u64::from(h.handler_rva)).collect();
    handlers.sort_unstable();
    assert_eq!(handlers, witnesses);

    let function = Function::new(&db, func);
    let default = vect_db::decompile(&db, img, function);
    const MARKER: &str = "C++ EH: try/catch is not reconstructed";
    assert!(
        default.value.text.contains(MARKER),
        "missing x86 try/catch note:\n{}",
        default.value.text
    );
    let names = BTreeMap::from([(func, "view_catch".to_owned())]);
    let named = vect_db::decompile_with_names(&db, img, function, Some(&names));
    for printed in [default, &named] {
        assert!(printed.value.text.contains(MARKER));
        assert!(!printed.done, "the exception edge is not reconstructed");
        assert!(printed.diagnostics.iter().any(|d| d.kind == DiagnosticKind::ExceptionFlow
            && d.addr == func
            && d.message.contains("try/catch")));
        for &handler in &witnesses {
            assert!(
                printed.value.text.contains(&format!("{handler:#x}")),
                "catch address {handler:#x}"
            );
        }
        let lines: Vec<_> = printed.value.text.lines().collect();
        assert!(!printed.value.spans.is_empty());
        for span in &printed.value.spans {
            let line = lines[span.line as usize - 1];
            assert!(span.col_end as usize <= line.len() + 1, "{span:?}: {line}");
        }
    }
    let no_eh = vect_db::decompile(&db, img, Function::new(&db, plain));
    assert!(!no_eh.value.text.contains(MARKER));
    // Code overlays do not change the immutable rdex PE. Do not retain an
    // unverified fact after even a patch to a different procedure.
    let before = img.parsed(&db).bytes_at(plain, 1).unwrap()[0];
    vect_db::patch(&mut db, plain, &[before ^ 1]).expect("patch owned in-memory fixture");
    let patched = vect_db::decompile(&db, img, Function::new(&db, func));
    assert!(!patched.value.text.contains(MARKER), "stale immutable PE metadata");
}

#[test]
fn x86_cleanup_hides_only_certified_bookkeeping_in_c() {
    let Some((bytes, symbols)) = fixture("cxx_cleanup_view", "/EHa", "/MD") else { return };
    let (db, img) = vect_db::open(&bytes).expect("open fixture");
    let image = img.parsed(&db);
    let base = image.base();
    let func = entry(&symbols, "eh_test_cleanup");
    let frame =
        rdex::facts::x86_cxx_frame(image.pe().unwrap(), u32::try_from(func - base).unwrap())
            .expect("valid FuncInfo")
            .expect("MSVC emitted cleanup registration");
    assert!(frame.try_blocks.is_empty(), "the authored destructor has no catch");
    let actual: Vec<_> = frame
        .unwind_map
        .iter()
        .filter_map(|u| u.action.action_rva())
        .map(|rva| base + u64::from(rva))
        .collect();
    let expected: Vec<_> = symbols
        .iter()
        .filter(|(name, _)| name.starts_with("__unwindfunclet$?eh_test_cleanup@@"))
        .map(|(_, &addr)| addr)
        .collect();
    assert_eq!(expected.len(), 1, "an independently recorded cleanup funclet");
    assert_eq!(actual, expected);

    let f = Function::new(&db, func);
    let function = disassemble(image, func);
    assert!(function.iter().all(|i| !i.contains("call ")), "{function:#?}");
    let cleanup = disassemble(image, actual[0]);
    let printed = vect_db::decompile(&db, img, f);
    assert!(
        printed.value.text.contains("C++ EH: on exception, cleanup"),
        "missing cleanup summary:\n{}\nnormal VA {func:#x}: {function:#?}\nfunclet: {cleanup:#?}",
        printed.value.text
    );
    assert!(printed.value.text.contains(&format!("{:#x}", actual[0])));
    let handler = base + u64::from(frame.handler_rva);
    let mut loader = instruction(image, handler).unwrap();
    for _ in 0..8 {
        if loader.mnemonic() != iced_x86::Mnemonic::Nop {
            break;
        }
        loader = instruction(image, loader.next_ip()).unwrap();
    }
    let jump = instruction(image, loader.next_ip()).unwrap();
    let info = base + u64::from(frame.func_info_rva);
    let map = image.bytes_at(info + 8, 4).unwrap();
    let unwind = u64::from(u32::from_le_bytes(map.as_ref().try_into().unwrap()));
    assert!(
        !printed.value.text.contains("__vect_fs_base"),
        "certified FS accesses should be elided:\n{}\n{function:#?}\n{cleanup:#?}\nhandler {handler:#x}: {loader}; {jump}\nfollow: {:?}\nimports: {:?}\ninfo {info:#x} RO={}; unwind {unwind:#x} RO={}",
        printed.value.text,
        instruction(image, jump.near_branch_target()).map(|i| i.to_string()),
        image.imports_slice().iter().filter(|i| i.dll.contains("RUNTIME")).collect::<Vec<_>>(),
        image.is_read_only(info, 36),
        image.is_read_only(unwind, frame.unwind_map.len() as u64 * 8)
    );
    assert!(printed.value.text.contains("return "));
    assert!(
        printed.value.text.contains("eh_sink")
            || printed.value.text.to_lowercase().contains(&format!("{:#x}", symbols["_eh_sink"]))
    );
    normal_run::check(&bytes, image, func, symbols["_eh_sink"], &printed.value.text);
}

/// E.4: the static runtime's `__CxxFrameHandler3` is rdex's forwarder body,
/// so the thunk is known to go to the C++ frame handler and the cleanup is
/// certified as with the import (before E.4 this frame kept its FS accesses).
#[test]
fn x86_cleanup_hides_registration_for_a_static_runtime_forwarder() {
    let Some((bytes, symbols)) = fixture("cxx_cleanup_view", "/EHa", "/MT") else { return };
    let (db, img) = vect_db::open(&bytes).expect("open linked fixture");
    let virt = entry(&symbols, "eh_test_cleanup");
    let f = Function::new(&db, virt);
    assert_eq!(vect_db::cleanup_certificate(&db, img, f), Some(Ok(())));
    let printed = vect_db::decompile(&db, img, f);
    assert!(printed.value.text.contains("C++ EH: on exception, cleanup"));
    assert!(!printed.value.text.contains("__vect_fs_base"), "{}", printed.value.text);
}

fn disassemble(image: &vect_image::Image, mut addr: u64) -> Vec<String> {
    let mut result = Vec::new();
    for _ in 0..96 {
        let Some(inst) = instruction(image, addr) else { break };
        result.push(format!("{addr:#x}: {inst}"));
        addr = inst.next_ip();
        if matches!(inst.flow_control(), FlowControl::Return | FlowControl::UnconditionalBranch) {
            break;
        }
    }
    result
}

fn instruction(image: &vect_image::Image, addr: u64) -> Option<iced_x86::Instruction> {
    let bytes = image.bytes_at(addr, 15)?;
    let i = Decoder::with_ip(32, &bytes, addr, DecoderOptions::NONE).decode();
    (!i.is_invalid()).then_some(i)
}

mod negative {
    use super::{entry, fixture, instruction};
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
    use object::{Object, ObjectSection};
    use rdex::facts::X86CxxFrame;
    use std::ops::Range;
    use vect_db::queries::Function;
    use vect_decomp::DiagnosticKind;
    use vect_image::Image;

    fn frame(image: &Image, va: u64) -> X86CxxFrame {
        rdex::facts::x86_cxx_frame(image.pe().unwrap(), u32::try_from(va - image.base()).unwrap())
            .expect("valid authored FuncInfo")
            .expect("authored C++ EH registration")
    }

    pub(super) fn file_range(bytes: &[u8], image: &Image, va: u64, len: usize) -> Range<usize> {
        let pe = object::File::parse(bytes).expect("compiler fixture PE");
        let range = pe
            .sections()
            .find_map(|section| {
                let delta = va.checked_sub(section.address())?;
                let (offset, raw_size) = section.file_range()?;
                let end = delta.checked_add(len as u64)?;
                if end > raw_size || end > section.size() {
                    return None;
                }
                Some(
                    usize::try_from(offset.checked_add(delta)?).ok()?
                        ..usize::try_from(offset.checked_add(end)?).ok()?,
                )
            })
            .unwrap_or_else(|| panic!("{va:#x} ({len} bytes) is not file-backed"));
        assert_eq!(&bytes[range.clone()], image.bytes_at(va, len).unwrap().as_ref());
        range
    }

    // Edit copies of the immutable image before open(). A VectRE code overlay
    // would suppress EH facts by itself and make these tests vacuous.
    pub(super) fn replace_instruction(
        bytes: &[u8],
        image: &Image,
        i: Instruction,
        prefix: &[u8],
    ) -> Vec<u8> {
        let range = file_range(bytes, image, i.ip(), i.len());
        assert!(prefix.len() <= range.len());
        let mut variant = bytes.to_vec();
        let edited = &mut variant[range];
        edited.fill(0x90);
        edited[..prefix.len()].copy_from_slice(prefix);
        variant
    }

    fn normal_instructions(image: &Image, va: u64) -> Vec<Instruction> {
        let mut va = va;
        let mut instructions = Vec::new();
        for _ in 0..96 {
            let i = instruction(image, va).expect("valid MSVC instruction");
            instructions.push(i);
            if i.flow_control() == FlowControl::Return {
                return instructions;
            }
            assert_eq!(i.flow_control(), FlowControl::Next, "authored body is straight-line: {i}");
            va = i.next_ip();
        }
        panic!("no return in the authored MSVC function");
    }

    fn ebp_memory(i: &Instruction, disp: i32) -> bool {
        i.memory_base() == Register::EBP
            && i.memory_index() == Register::None
            && i.memory_displacement32() as i32 == disp
    }

    fn cleanup_remains_visible(bytes: &[u8], func: u64, funclet: u64, case: &str) {
        let (db, img) = vect_db::open(bytes).expect("open fixture variant");
        let image = img.parsed(&db);
        let metadata = frame(image, func);
        assert!(metadata.try_blocks.is_empty(), "{case}");
        let actual: Vec<_> = metadata
            .unwind_map
            .iter()
            .filter_map(|u| u.action.action_rva())
            .map(|rva| image.base() + u64::from(rva))
            .collect();
        assert_eq!(actual, [funclet], "{case}: metadata must remain valid");
        let result = vect_db::decompile(&db, img, Function::new(&db, func));
        let text = &result.value.text;
        assert!(
            text.contains("C++ EH: on exception, cleanup")
                && text.contains(&format!("cleanup funclet {funclet:#x}")),
            "{case}: missing cleanup metadata in C:\n{text}"
        );
        assert!(text.contains("__vect_fs_base"), "{case}: visible FS access was erased:\n{text}");
        assert!(!result.done);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ExceptionFlow && d.addr == func)
        );
    }

    #[test]
    fn x86_cleanup_does_not_hide_unproven_registration() {
        let Some((bytes, symbols)) = fixture("cxx_cleanup_view", "/EHa", "/MD") else { return };
        let (db, img) = vect_db::open(&bytes).expect("open fixture");
        let image = img.parsed(&db);
        let func = entry(&symbols, "eh_test_cleanup");
        let funclet = symbols
            .iter()
            .find_map(|(name, &addr)| {
                name.starts_with("__unwindfunclet$?eh_test_cleanup@@").then_some(addr)
            })
            .expect("cleanup funclet from the linker map");
        let normal = normal_instructions(image, func);
        let stores: Vec<_> = normal
            .iter()
            .enumerate()
            .filter(|(_, i)| {
                i.mnemonic() == Mnemonic::Mov
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_segment() == Register::FS
                    && i.memory_displacement64() == 0
            })
            .collect();
        let [(_, publish), (restore_index, restore)] = stores.as_slice() else {
            panic!("expected publication and restoration of the x86 registration");
        };
        assert_eq!(publish.op1_register(), Register::ESP);
        assert_eq!(restore.op1_register(), Register::ECX);
        let original = vect_db::decompile(&db, img, Function::new(&db, func));
        assert!(!original.value.text.contains("__vect_fs_base"), "positive control: {original:?}");

        let no_restore = replace_instruction(&bytes, image, **restore, &[]);
        cleanup_remains_visible(&no_restore, func, funclet, "restoration absent");

        // A taken branch skips the head load and restoration; its fallthrough
        // still restores the original head before returning.
        let branch = normal[*restore_index - 2];
        let load = normal[*restore_index - 1];
        assert_eq!(branch.mnemonic(), Mnemonic::Add);
        assert!(ebp_memory(&load, -12));
        assert_eq!(load.next_ip(), restore.ip());
        let delta = i8::try_from(restore.next_ip() - (branch.ip() + 2)).unwrap();
        let bypass = replace_instruction(&bytes, image, branch, &[0x75, delta.to_ne_bytes()[0]]);
        let (bypass_db, bypass_img) = vect_db::open(&bypass).expect("open branch variant");
        let jcc = instruction(bypass_img.parsed(&bypass_db), branch.ip()).unwrap();
        assert_eq!(jcc.flow_control(), FlowControl::ConditionalBranch);
        assert_eq!(jcc.near_branch_target(), restore.next_ip());
        cleanup_remains_visible(&bypass, func, funclet, "one path bypasses restoration");

        let state = normal
            .iter()
            .copied()
            .find(|i| {
                i.mnemonic() == Mnemonic::Mov
                    && i.op0_kind() == OpKind::Memory
                    && i.op1_kind() == OpKind::Immediate32
                    && i.immediate32() == 0
                    && ebp_memory(i, -4)
            })
            .expect("store active state");
        // mov byte ptr [ebp-4],0, not the original full-dword state store.
        let narrow = replace_instruction(&bytes, image, state, &[0xc6, 0x45, 0xfc, 0]);
        cleanup_remains_visible(&narrow, func, funclet, "wrong state store width");

        let load_seed = instruction(image, publish.next_ip()).expect("first body instruction");
        assert!(ebp_memory(&load_seed, 8));
        assert_eq!(load_seed.mnemonic(), Mnemonic::Mov);
        assert_eq!(load_seed.op0_register(), Register::EAX);
        assert_eq!(load_seed.op1_kind(), OpKind::Memory);
        for (case, opcode, displacement) in [
            ("body reads state", 0x8b, 0xfc),
            ("body reads saved head", 0x8b, 0xf4),
            ("body derives a frame address in the registration", 0x8d, 0xfc),
        ] {
            let variant =
                replace_instruction(&bytes, image, load_seed, &[opcode, 0x45, displacement]);
            cleanup_remains_visible(&variant, func, funclet, case);
        }

        // This compiler's cleanup passes &saved to the out-of-line destructor.
        // Its independently identified funclet instead makes that existing
        // destructor read the state slot. The frame metadata itself is intact.
        let lea = instruction(image, funclet).expect("funclet entry instruction");
        assert_eq!(lea.mnemonic(), Mnemonic::Lea);
        assert_eq!(lea.op0_register(), Register::ECX);
        assert!(ebp_memory(&lea, 8));
        let raw = image.bytes_at(funclet, lea.len()).unwrap();
        let mut decoder = Decoder::with_ip(32, &raw, funclet, DecoderOptions::NONE);
        let decoded = decoder.decode();
        let offsets = decoder.get_constant_offsets(&decoded);
        assert_eq!(offsets.displacement_size(), 1);
        let mut mutated = raw.to_vec();
        mutated[offsets.displacement_offset()] = 0xfc;
        let alias = replace_instruction(&bytes, image, lea, &mutated);
        cleanup_remains_visible(&alias, func, funclet, "unwind funclet reads the state slot");
    }

    #[test]
    fn x86_catch_does_not_report_non_code_handler_entries() {
        let Some((bytes, symbols)) = fixture("cxx_exception_view", "/EHsc", "/MT") else { return };
        let (db, img) = vect_db::open(&bytes).expect("open fixture");
        let image = img.parsed(&db);
        let func = entry(&symbols, "eh_test_catch");
        let frame = frame(image, func);
        let read_va = |va| {
            let raw = image.bytes_at(va, 4).unwrap();
            u64::from(u32::from_le_bytes(raw.as_ref().try_into().unwrap()))
        };
        // The v3 x86 tables use absolute addresses. Verify that the pointer
        // chosen for the mutation really names a linker-recorded catch entry.
        let info = image.base() + u64::from(frame.func_info_rva);
        let try_map = read_va(info + 16);
        let handlers = read_va(try_map + 16);
        let catch_field = handlers + 12;
        let catch = read_va(catch_field);
        assert_eq!(catch, image.base() + u64::from(frame.try_blocks[0].handlers[0].handler_rva));
        assert!(
            symbols
                .iter()
                .any(|(name, &va)| name.starts_with("__catch$?eh_test_catch@@") && va == catch)
        );
        let field = file_range(&bytes, image, catch_field, 4);
        for (case, bad_va) in [("null", 0), ("metadata instead of code", info)] {
            let mut variant = bytes.clone();
            variant[field.clone()].copy_from_slice(&u32::try_from(bad_va).unwrap().to_le_bytes());
            let (variant_db, variant_img) = vect_db::open(&variant).expect("open catch variant");
            let result =
                vect_db::decompile(&variant_db, variant_img, Function::new(&variant_db, func));
            let text = &result.value.text;
            assert!(text.contains("C++ EH: exception metadata unreadable"), "{case}:\n{text}");
            assert!(!text.contains("C++ EH: try/catch is not reconstructed"), "{case}:\n{text}");
            assert!(!text.contains("C++ EH: typed catch entry"), "{case}:\n{text}");
            assert!(!text.contains("C++ EH: catch-all entry"), "{case}:\n{text}");
            assert!(!result.done);
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.kind == DiagnosticKind::ExceptionFlow && d.addr == func)
            );
        }
    }
}
