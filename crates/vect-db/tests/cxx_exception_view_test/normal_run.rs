//! Compare the certified cleanup projection to the authored PE's normal return.

use remu64::hooks::NoHooks;
use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{Engine, EngineMode, Permission, Register, RunStop};
use vect_image::Image;
use vect_vir_interp::states::{PAGE, states};

use super::oracle3::{compile_opt, emit_c_fn_name, load_coff, run_coff_with_pe};

const STACK_PAGE: u64 = 0x3_0000;
const ENTRY_SP: u64 = STACK_PAGE + 0x7fc;
const RETURN_AT: u32 = 0x4_0000;
const FS_PAGE: u64 = 0x5_0000;
const CHAIN_END: u32 = u32::MAX;
const FUEL: usize = 256;

pub(super) fn check(bytes: &[u8], image: &Image, entry: u64, sink: u64, emitted: &str) {
    let object = compile_opt(emitted, 32, "/O2").expect("compile projected normal-path C");
    let coff = load_coff(&object).expect("load projected COFF");
    let projected_entry = coff.symbol(&emit_c_fn_name(entry)).expect("projected entry symbol");
    let mut seed = states().remove(0);

    for arg in [0u32, 1, 0x1234_5678, 0x8000_0000, u32::MAX] {
        seed.gp[1] = u64::from(arg);
        let original = run_original(image, entry, sink, arg, seed.flags);
        let expected = (7 ^ arg).wrapping_add(arg);
        assert_eq!(original, expected, "original normal return for {arg:#x}");
        let (projected, _) = run_coff_with_pe(&coff, projected_entry, 32, &seed, bytes)
            .unwrap_or_else(|e| panic!("projected normal return for {arg:#x}: {e}"));
        // The fixture reads the static sink after its destructor. The result
        // therefore also witnesses its ordinary write in the projected C.
        assert_eq!(projected as u32, original, "projected normal return for {arg:#x}");
    }
}

fn run_original(image: &Image, entry: u64, sink: u64, arg: u32, flags: u64) -> u32 {
    let mut engine = Engine::<OwnedMemory>::new(EngineMode::Mode32);
    image.pe().expect("x86 PE fixture").map_into(&mut engine.memory).expect("map authored PE");
    let data = Permission::READ | Permission::WRITE;
    engine.memory.map(STACK_PAGE, PAGE, data).expect("map guest stack");
    engine.memory.map(FS_PAGE, PAGE, data).expect("map guest FS");
    engine.memory.write_u32(ENTRY_SP, RETURN_AT).expect("write guest return address");
    engine.memory.write_u32(ENTRY_SP + 4, arg).expect("write cdecl argument");
    engine.memory.write_u32(FS_PAGE, CHAIN_END).expect("install original exception head");
    engine.set_fs_base(FS_PAGE);
    engine.reg_write(Register::RSP, ENTRY_SP);
    engine.reg_write(Register::RFLAGS, flags);

    let stop = engine
        .emu_start_with_reason(entry, u64::from(RETURN_AT), 0, FUEL, &mut NoHooks)
        .expect("emulate only the authored normal path");
    assert_eq!(stop, RunStop::Until, "guest did not reach return for {arg:#x}");
    assert_eq!(engine.reg_read(Register::RIP), u64::from(RETURN_AT));
    assert_eq!(engine.memory.read_u32(FS_PAGE).expect("read returned FS head"), CHAIN_END);
    assert_eq!(engine.memory.read_u32(sink).expect("read returned destructor sink"), arg);
    engine.reg_read(Register::RAX) as u32
}
