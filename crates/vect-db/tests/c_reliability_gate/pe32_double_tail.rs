//! A real PE32 thunk must not make compiled C reload a double through x87.
use super::oracle3::{compile_opt, emit_c_fn_name, find_msvc};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget};
use std::path::Path;
use vect_db::queries::Function;
use vect_db::{decompile, open_path_with_sidecar};

const CEIL_THUNK: u64 = 0x42c4a6;
const CEIL_IAT: [u8; 6] = [0xff, 0x25, 0xbc, 0xd0, 0x42, 0x00];

#[test]
fn pe32_double_tail_has_no_compiler_inserted_argument_transfer() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("PE32 double tail requires MSVC x86"));
        return;
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/lua-x86-O2.exe");
    if !path.is_file() || !path.with_extension("pdb").is_file() {
        vect_image::test_input::missing(format_args!("PE32 double tail requires the Lua PE/PDB"));
        return;
    }
    let (db, img) = open_path_with_sidecar(&path, &vect_image::Cancel::none()).unwrap();
    let native = std::fs::read(path).unwrap();
    let pe = object::File::parse(native.as_slice()).unwrap();
    assert_eq!(pe.architecture(), object::Architecture::I386);
    let text = pe.section_by_name(".text").unwrap();
    let i = usize::try_from(CEIL_THUNK - text.address()).unwrap();
    assert_eq!(&text.data().unwrap()[i..i + CEIL_IAT.len()], CEIL_IAT);

    let f = Function::new(&db, CEIL_THUNK);
    let c = decompile(&db, img, f);
    assert!(c.done, "{:?}\n{}", c.diagnostics, c.value.text);
    assert_eq!(vect_decomp::undefined_reads(&c.value.text), Ok(Vec::new()));
    let symbol = format!("_{}", emit_c_fn_name(CEIL_THUNK));
    // At default /O2, the old C value call put an FLD/FSTP in front of ceil.
    // Unlike the original JMP those instructions quiet a signaling NaN.
    for opt in ["/O2", "/Od"] {
        let coff = compile_opt(&c.value.text, 32, opt).unwrap_or_else(|e| panic!("{opt}: {e}"));
        check_jump(&coff, &symbol, "_ceil", opt, &c.value.text);
    }
}

#[test]
fn pe32_double_call_transfers_raw_words_without_calling_a_float_converter() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("PE32 double call requires MSVC x86"));
        return;
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/lua-x86-Od.exe");
    if !path.is_file() || !path.with_extension("pdb").is_file() {
        vect_image::test_input::missing(format_args!("PE32 double call requires the Lua PE/PDB"));
        return;
    }
    let addr = 0x4249c0;
    let (db, img) = open_path_with_sidecar(&path, &vect_image::Cancel::none()).unwrap();
    let c = decompile(&db, img, Function::new(&db, addr));
    assert!(c.done, "{:?}\n{}", c.diagnostics, c.value.text);
    assert_eq!(vect_decomp::undefined_reads(&c.value.text), Ok(Vec::new()));
    let caller = format!("_{}", emit_c_fn_name(addr));
    let wrapper = "___vect_pe32_raw_I4370B4";
    for opt in ["/Od", "/O2"] {
        let coff = compile_opt(&c.value.text, 32, opt).unwrap_or_else(|e| panic!("{opt}: {e}"));
        check_jump(&coff, wrapper, "_floor", opt, &c.value.text);
        check_first_call(&coff, &caller, wrapper, opt);
    }
}

#[test]
fn pe32_double_call_copies_a_typed_argument_at_its_address() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("PE32 mixed double call requires MSVC x86"));
        return;
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/lua-x86-Od.exe");
    if !path.is_file() || !path.with_extension("pdb").is_file() {
        vect_image::test_input::missing(format_args!(
            "PE32 mixed double call requires the Lua PE/PDB"
        ));
        return;
    }
    let (db, img) = open_path_with_sidecar(&path, &vect_image::Cancel::none()).unwrap();
    let c = decompile(&db, img, Function::new(&db, 0x41bdf0));
    assert!(c.done, "{:?}", c.diagnostics);
    assert_eq!(vect_decomp::undefined_reads(&c.value.text), Ok(Vec::new()));
    assert!(c.value.text.contains("__vect_pe32_raw_F436EA8(a2, __vect_pe32_bits_at(&a3))"));
    for opt in ["/Od", "/O2"] {
        let coff = compile_opt(&c.value.text, 32, opt).unwrap_or_else(|e| panic!("{opt}: {e}"));
        check_jump(&coff, "___vect_pe32_raw_F436EA8", "_sub_436EA8", opt, &c.value.text);
    }
}

fn check_first_call(raw: &[u8], caller: &str, wrapper: &str, opt: &str) {
    let obj = object::File::parse(raw).unwrap();
    let symbol = |name| obj.symbols().find(|s| s.name() == Ok(name)).unwrap();
    let (caller, wrapper) = (symbol(caller), symbol(wrapper));
    let sec = obj.section_by_index(caller.section_index().unwrap()).unwrap();
    let offset = caller.address() - sec.address();
    let bytes = sec.data().unwrap();
    let mut dec =
        Decoder::with_ip(32, &bytes[offset as usize..], caller.address(), DecoderOptions::NONE);
    let call = dec.iter().take(50).find(|i| i.mnemonic() == Mnemonic::Call).expect("first call");
    let lo = call.ip() - sec.address();
    let target = sec.relocations().find_map(|(at, r)| {
        if at <= lo || at >= lo + call.len() as u64 {
            return None;
        }
        let RelocationTarget::Symbol(id) = r.target() else { return None };
        Some(id)
    });
    let reaches_wrapper = target.map_or_else(
        || {
            call.op0_kind() == OpKind::NearBranch32
                && caller.section_index() == wrapper.section_index()
                && call.near_branch_target() == wrapper.address()
        },
        |id| id == wrapper.index(),
    );
    assert!(reaches_wrapper, "{opt}: first call is not the raw argument bridge: {call:?}");
}

fn check_jump(raw: &[u8], entry: &str, expected: &str, opt: &str, c: &str) {
    let obj = object::File::parse(raw).unwrap();
    let entry = obj
        .symbols()
        .find(|s| s.name() == Ok(entry))
        .unwrap_or_else(|| panic!("{opt}: missing {entry}\n{c}"));
    let section = obj.section_by_index(entry.section_index().unwrap()).unwrap();
    let offset = entry.address() - section.address();
    let mut dec =
        Decoder::new(32, &section.data().unwrap()[offset as usize..], DecoderOptions::NONE);
    let insn = dec.decode();
    let flow = insn.flow_control();
    assert!(
        insn.mnemonic() == Mnemonic::Jmp
            && matches!(flow, FlowControl::UnconditionalBranch | FlowControl::IndirectBranch),
        "{opt}: entry {insn:?}\n{c}"
    );
    let target = section.relocations().find_map(|(at, r)| {
        if at <= offset || at >= offset + insn.len() as u64 {
            return None;
        }
        let RelocationTarget::Symbol(id) = r.target() else { return None };
        obj.symbol_by_index(id).ok()
    });
    let target = target.expect("jump target has a symbol relocation");
    let named = if flow == FlowControl::UnconditionalBranch {
        target.name().ok()
    } else {
        let cell = obj.section_by_index(target.section_index().unwrap()).unwrap();
        let at = target.address() - cell.address();
        cell.relocations().find_map(|(offset, r)| {
            if offset != at {
                return None;
            }
            let RelocationTarget::Symbol(id) = r.target() else { return None };
            obj.symbol_by_index(id).ok().and_then(|s| s.name().ok())
        })
    };
    assert_eq!(named, Some(expected), "{opt}: entry {insn:?}\n{c}");
}
