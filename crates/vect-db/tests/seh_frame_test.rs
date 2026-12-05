//! S1: a real x86 MSVC SEH prolog changes the caller's frame, not its ABI.

mod oracle3;

use std::ffi::OsString;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

use pdb2::{FallibleIterator, SymbolData};
use rdex::facts::FrameEffect;
use vect_analysis::StackEffect;
use vect_db::queries::{Function, stack_effect, vir_low};
use vect_db::{crt_helpers, frame, frame_facts, open_with_pdb};
use vect_ir::{OpCode, Space};
use vect_symbols::pdb_function_symbols;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("vectre-seh-frame-{}", std::process::id()));
        fs::create_dir(&path).expect("create private compiler scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn flag(prefix: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(prefix);
    arg.push(path);
    arg
}

/// Direct CodeView evidence from the source module, independent of VectRE's frame.
fn pdb_seen_offset(bytes: &[u8]) -> i64 {
    const CV_EBP: u16 = 22;
    let mut pdb = pdb2::PDB::open(Cursor::new(bytes)).unwrap();
    let dbi = pdb.debug_information().unwrap();
    let mut modules = dbi.modules().unwrap();
    let mut offsets = Vec::new();
    while let Some(module) = modules.next().unwrap() {
        if !module.object_file_name().ends_with("seh_frames.obj") {
            continue;
        }
        let info = pdb.module_info(&module).unwrap().expect("fixture has CodeView symbols");
        let mut symbols = info.symbols().unwrap();
        let mut seen = false;
        while let Some(s) = symbols.next().unwrap() {
            match s.parse() {
                Ok(SymbolData::Local(loc)) => seen = loc.name.to_string() == "seen",
                Ok(SymbolData::DefRangeFramePointerRelative(loc)) if seen => {
                    offsets.push(loc.offset)
                }
                Ok(SymbolData::DefRangeFramePointerRelativeFullScope(loc)) if seen => {
                    offsets.push(loc.offset)
                }
                Ok(SymbolData::DefRangeRegisterRelative(loc))
                    if seen && loc.base_register.0 == CV_EBP =>
                {
                    offsets.push(loc.offset_base_pointer);
                }
                Ok(SymbolData::RegisterRelative(loc))
                    if loc.register.0 == CV_EBP && loc.name.to_string() == "seen" =>
                {
                    offsets.push(loc.offset);
                }
                Ok(SymbolData::Procedure(_)) => seen = false,
                _ => {}
            }
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    assert_eq!(offsets.len(), 1, "one `seen` stack slot in the PDB: {offsets:?}");
    i64::from(offsets[0])
}

#[test]
fn x86_seh_helpers_balance_the_caller_frame() {
    let Some(msvc) = oracle3::find_msvc(32) else {
        vect_image::test_input::missing("x86 MSVC for the S1 fixture");
        return;
    };
    let scratch = Scratch::new();
    let exe = scratch.0.join("seh_frames.exe");
    let pdb = scratch.0.join("seh_frames.pdb");
    let listing = scratch.0.join("seh_frames.asm");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/seh_frames.c");
    let compiled = Command::new(&msvc.cl)
        .env_clear()
        .envs(&msvc.env)
        .env("TMP", &scratch.0)
        .env("TEMP", &scratch.0)
        .current_dir(&scratch.0)
        .args(["/nologo", "/TC", "/W4", "/WX", "/O1", "/Zi", "/MT", "/GS", "/FA"])
        .arg(flag("/Fo", &scratch.0.join("seh_frames.obj")))
        .arg(flag("/Fd", &scratch.0.join("compile.pdb")))
        .arg(flag("/Fe", &exe))
        .arg(flag("/Fa", &listing))
        .arg(source)
        .args([
            "/link",
            "/DEBUG:FULL",
            "/INCREMENTAL:NO",
            "/EXPORT:_SEH_prolog4",
            "/EXPORT:_SEH_epilog4",
            "/EXPORT:_SEH_prolog4_GS",
            "/EXPORT:_SEH_epilog4_GS",
        ])
        .arg(flag("/PDB:", &pdb))
        .output()
        .expect("run x86 MSVC");
    assert!(
        compiled.status.success(),
        "compile S1 fixture:\n{}\n{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr),
    );
    let bytes = fs::read(exe).expect("compiled fixture");
    let symbols = fs::read(pdb).expect("fixture PDB");
    let (db, img) = open_with_pdb(&bytes, Some(&symbols)).expect("open fixture and matching PDB");
    let image = img.parsed(&db);
    assert_eq!(image.bits(), 32);
    let entry = pdb_function_symbols(&symbols, image.base())
        .expect("read procedure symbols")
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == "structured")
        .expect("structured procedure in the PDB")
        .addr;
    let f = Function::new(&db, entry);
    let helpers = crt_helpers(&db, img).as_ref().expect("PE CRT facts");
    let low = vir_low(&db, img, f);
    let mut enter = false;
    let mut transfers = Vec::new();
    for (_, op) in low.ir.ops() {
        if !matches!(op.code, OpCode::Call | OpCode::Branch) {
            continue;
        }
        let Some(target) = op.inputs.first().filter(|v| v.space == Space::Const) else { continue };
        transfers.push(target.offset);
        let Some(helper) =
            helpers.frames.iter().find(|h| image.base() + u64::from(h.rva) == target.offset)
        else {
            continue;
        };
        enter |= matches!(helper.effect, FrameEffect::Enter(_));
    }
    assert!(
        enter,
        "expected a certified SEH prolog from {entry:#x}; targets {transfers:x?}, facts: {:?}",
        helpers.frames
    );
    // This compiler inlines the epilog. Its matching standalone helper is
    // still independently certified; it is not assumed to be a call here.
    let leave = helpers
        .frames
        .iter()
        .find(|h| matches!(h.effect, FrameEffect::Leave { .. }))
        .expect("standalone SEH epilog is certified");
    assert_eq!(
        stack_effect(&db, img, Function::new(&db, image.base() + u64::from(leave.rva))),
        StackEffect::Reshapes,
        "an actual helper body is never advertised as a normal ret N"
    );
    let listing = fs::read_to_string(listing).expect("compiler listing");
    let seen: i64 = listing
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("_seen$ = "))
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|offset| offset.parse().ok())
        .expect("compiler recorded the local EBP offset");
    assert_eq!(seen, pdb_seen_offset(&symbols), "listing and PDB describe the same slot");
    let answer = frame(&db, img, f);
    assert!(answer.value.balanced, "S1 caller stack must balance: {:?}", answer.diagnostics);
    assert_eq!(answer.value.purge, Some(0), "SEH helpers are not the caller's ret N");
    // Two pushes precede the helper; its new EBP is pre-call ESP + 4.
    assert!(
        answer.value.slots.iter().any(|slot| slot.offset == seen - 4 && slot.size == 4),
        "the recovered local must agree with the compiler's EBP-relative slot: {:?}",
        answer.value.slots
    );
    assert!(frame_facts(&db, img, f).sp_balanced, "the L1 path must agree with the L2 frame");

    let target = helpers
        .frames
        .iter()
        .filter(|h| matches!(h.effect, FrameEffect::Enter(_)))
        .map(|h| image.base() + u64::from(h.rva))
        .find(|va| transfers.contains(va))
        .expect("the analyzed caller used this prolog");
    // Reopen an owned fixture, then change code without changing its original
    // PE. The cached observation cannot certify the modified page.
    let (mut patched, pimg) = open_with_pdb(&bytes, Some(&symbols)).expect("open fixture copy");
    vect_db::patch(&mut patched, target, &[0xc3]).expect("replace a byte in the fixture copy");
    let pfn = Function::new(&patched, entry);
    let answer = frame(&patched, pimg, pfn);
    assert!(!answer.value.balanced, "patched helper must not prove a balanced frame");
    assert_eq!(stack_effect(&patched, pimg, pfn), StackEffect::Unknown);
}
