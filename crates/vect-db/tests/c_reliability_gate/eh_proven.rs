//! EH-FLOW E4: a multi-block x86 C++ EH function whose exception path is
//! proven comes out `done` with its registration bookkeeping still in the C.
//! That C is exact by execution, not by assumption: the original under
//! remu64 and the printed C compiled by MSVC (/Od and /O2) return the same
//! value, and both leave the thread's exception head as they found it.
//!
//! The fixture is `tests/fixtures/eh_flow.cpp` at /O2; the witnesses are
//! `eh_branch_state` (an object on one path only) and `eh_loop` (an object
//! per iteration), both of several blocks. (`eh_multi_cleanup` is proven too,
//! but its C is PARTIAL for a normal-path reason: an undefined call
//! argument.) Their callee `eh_may_throw` runs as the original machine code,
//! linked by address. The
//! printed C reads the head through `__vect_fs_base()`; the harness defines
//! it to point into the DATA page, whose word there is the head (`-1`, the
//! end of the chain), so the run reports it back.

use remu64::hooks::NoHooks;
use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{Engine, EngineMode, Permission, Register, RunStop};
use vect_db::queries::{Function, cfg};
use vect_db::{decompile, open, signature};
use vect_vir_interp::states::{DATA, PAGE, states};

use super::cxx_fixture::{build, entry};
use super::oracle3::coff::link;
use super::oracle3::{compile_opt, emit_c_fn_name, run_coff_with_pe};

const FLAGS: [&str; 5] = ["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"];
/// The head's word in the DATA page of the compiled run.
const HEAD: usize = 0x800;
const CHAIN_END: u32 = u32::MAX;
// The original's own pages, apart from the image.
const STACK_PAGE: u64 = 0x3_0000;
const ENTRY_SP: u64 = STACK_PAGE + 0xf00;
const RETURN_AT: u32 = 0x4_0000;
const FS_PAGE: u64 = 0x5_0000;
const FUEL: usize = 4096;

/// Each witness with arguments it does not throw for: `eh_may_throw` throws
/// at `eh_input + 1000` (`eh_input` is 0). `eh_branch_state` passes `x`,
/// `x + 7` and `eh_trace` or `x`; `eh_loop(n)` passes `0 .. n` (few, for the
/// fuel), and none for a negative `n`.
const WITNESSES: [(&str, &[u32]); 2] = [
    ("eh_branch_state", &[0, 1, 2, 11, 12_345, 0x8000_0000]),
    ("eh_loop", &[0, 1, 2, 7, 0x8000_0000]),
];

#[test]
fn x86_proven_eh_function_with_visible_bookkeeping_runs_exactly() {
    let Some((pe, symbols)) = build("eh_flow", 32, &FLAGS) else { return };
    for (name, args) in WITNESSES {
        witness(&pe, entry(&symbols, name), args);
    }
}

fn witness(pe: &[u8], va: u64, args: &[u32]) {
    let (db, img) = open(pe).unwrap();
    let image = img.parsed(&db);
    let f = Function::new(&db, va);
    assert!(cfg(&db, img, f).len() > 1, "the witness must have several blocks");
    assert!(signature(&db, img, f).done);
    let printed = decompile(&db, img, f);
    let c = &printed.value.text;
    assert!(printed.done, "{:?}\n{c}", printed.diagnostics);
    assert!(c.contains("C++ EH: exception path proven"), "{c}");
    assert!(c.contains("__vect_fs_base"), "the bookkeeping is visible:\n{c}");
    let provider =
        format!("\nuint64_t __vect_fs_base(void) {{ return {:#x}u; }}\n", DATA + HEAD as u64);
    let source = format!("{c}{provider}");
    // Callees stay the original machine code: `sub_<VA>` links to its VA.
    let callee = |name: &str| {
        let name = name.trim_start_matches('_').strip_prefix("sub_")?;
        u64::from_str_radix(name, 16).ok()
    };
    for opt in ["/Od", "/O2"] {
        let object = compile_opt(&source, 32, opt).unwrap_or_else(|e| panic!("{opt}: {e}\n{c}"));
        let coff = link(&[&object], &callee).unwrap_or_else(|e| panic!("{opt}: {e}"));
        let at = coff.symbol(&emit_c_fn_name(va)).unwrap();
        for &arg in args {
            let mut seed = states().remove(0);
            seed.gp[1] = u64::from(arg);
            seed.page[HEAD..HEAD + 4].copy_from_slice(&CHAIN_END.to_le_bytes());
            let original = run_original(image, va, arg, seed.flags);
            let (eax, data) = run_coff_with_pe(&coff, at, 32, &seed, pe)
                .unwrap_or_else(|e| panic!("{opt} {arg:#x}: {e}\n{c}"));
            assert_eq!(eax as u32, original, "{opt} {arg:#x}\n{c}");
            assert_eq!(data.len(), PAGE);
            assert_eq!(data, seed.page, "{opt} {arg:#x}: the head or DATA changed\n{c}");
        }
    }
}

/// The original under remu64 with a thread whose head is the chain's end;
/// its return value, after checking that the head is restored.
fn run_original(image: &vect_image::Image, entry: u64, arg: u32, flags: u64) -> u32 {
    let mut engine = Engine::<OwnedMemory>::new(EngineMode::Mode32);
    image.pe().expect("x86 PE").map_into(&mut engine.memory).expect("map the image");
    let data = Permission::READ | Permission::WRITE;
    engine.memory.map(STACK_PAGE, PAGE, data).expect("map the stack");
    engine.memory.map(FS_PAGE, PAGE, data).expect("map FS");
    engine.memory.write_u32(ENTRY_SP, RETURN_AT).expect("return address");
    engine.memory.write_u32(ENTRY_SP + 4, arg).expect("cdecl argument");
    engine.memory.write_u32(FS_PAGE, CHAIN_END).expect("exception head");
    engine.set_fs_base(FS_PAGE);
    engine.reg_write(Register::RSP, ENTRY_SP);
    engine.reg_write(Register::RFLAGS, flags);
    let stop = engine
        .emu_start_with_reason(entry, u64::from(RETURN_AT), 0, FUEL, &mut NoHooks)
        .expect("emulate the normal path");
    assert_eq!(stop, RunStop::Until, "original did not return for {arg:#x}");
    assert_eq!(engine.memory.read_u32(FS_PAGE).unwrap(), CHAIN_END, "head for {arg:#x}");
    engine.reg_read(Register::RAX) as u32
}
