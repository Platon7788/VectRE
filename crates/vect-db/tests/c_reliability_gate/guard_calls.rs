//! Calls through a pointer under Control Flow Guard. The check is the
//! compiler's, not the program's: the C has the call through the pointer and
//! nothing else, with its arguments.
use super::calls::differs;
use super::*;
use iced_x86::{Code, Instruction, MemoryOperand, Register};

/// Places in the text section, from its start.
const TARGET: u64 = 0x100;
const JUMP: u64 = 0x180;
const JUMP_TO_JUMP: u64 = 0x190;
const CHECK: u64 = 0x1A0;
const DISPATCH: u64 = 0x1B0;

/// Places in the next section: the load config and its two slots.
const CONFIG: u64 = pe_fixture::PDATA_RVA as u64;
const CHECK_SLOT: u64 = CONFIG + 0x180;
const DISPATCH_SLOT: u64 = CONFIG + 0x188;

type Asm = fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// `call [slot]` or `jmp [slot]` of x64, relative to `rip`.
fn through(a: &mut CodeAssembler, code: Code, slot: u64) -> Result<(), IcedError> {
    let at = (pe_fixture::PREFERRED_BASE_64 + slot) as i64;
    let slot = MemoryOperand::with_base_displ(Register::RIP, at);
    a.add_instruction(Instruction::with1(code, slot)?)
}

fn check32(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.call(dword_ptr((pe_fixture::PREFERRED_BASE_32 + CHECK_SLOT) as u32))
}

/// `out[1] = pointer(out, 5)`, the call itself by `call`.
fn caller64(
    a: &mut CodeAssembler,
    call: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Result<(), IcedError> {
    a.push(rbx)?;
    a.sub(rsp, 32)?;
    a.mov(rbx, rcx)?;
    a.mov(rax, ENTRY + TARGET)?;
    a.mov(qword_ptr(rbx + 32), rax)?;
    a.mov(edx, 5)?;
    call(a)?;
    a.mov(qword_ptr(rbx + 8), rax)?;
    a.add(rsp, 32)?;
    a.pop(rbx)?;
    a.ret()
}

fn target64(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(rax, qword_ptr(rcx))?;
    a.add(rax, rdx)?;
    a.ret()
}

/// The pointer in `edi`, the structure in `esi`, the result stored.
fn caller32(
    a: &mut CodeAssembler,
    call: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Result<(), IcedError> {
    a.push(esi)?;
    a.push(edi)?;
    a.mov(esi, dword_ptr(esp + 12))?;
    a.mov(eax, (ENTRY32 + TARGET) as u32)?;
    a.mov(dword_ptr(esi + 32), eax)?;
    a.mov(edi, dword_ptr(esi + 32))?;
    call(a)?;
    a.mov(dword_ptr(esi + 8), eax)?;
    a.pop(edi)?;
    a.pop(esi)?;
    a.ret()
}

const CASES: &[(&str, u32, Asm, Asm)] = &[
    (
        "x64 dispatch",
        64,
        |a| {
            caller64(a, |a| {
                a.mov(rcx, rbx)?;
                a.mov(rax, qword_ptr(rbx + 32))?;
                through(a, Code::Call_rm64, DISPATCH_SLOT)
            })
        },
        target64,
    ),
    (
        "x64 dispatch by a direct call",
        64,
        |a| {
            caller64(a, |a| {
                a.mov(rcx, rbx)?;
                a.mov(rax, qword_ptr(rbx + 32))?;
                a.call(ENTRY + JUMP_TO_JUMP)
            })
        },
        target64,
    ),
    (
        "x64 check",
        64,
        |a| {
            caller64(a, |a| {
                a.mov(rcx, qword_ptr(rbx + 32))?;
                through(a, Code::Call_rm64, CHECK_SLOT)?;
                a.mov(rax, rcx)?;
                a.mov(edx, 5)?;
                a.mov(rcx, rbx)?;
                a.call(rax)
            })
        },
        target64,
    ),
    (
        "x64 dispatch of a tail call",
        64,
        |a| {
            a.mov(rax, ENTRY + TARGET)?;
            a.mov(qword_ptr(rcx + 32), rax)?;
            a.mov(rax, qword_ptr(rcx + 32))?;
            a.mov(edx, 5)?;
            through(a, Code::Jmp_rm64, DISPATCH_SLOT)
        },
        target64,
    ),
    (
        "x86 cdecl",
        32,
        |a| {
            caller32(a, |a| {
                a.push(7)?;
                a.push(esi)?;
                a.mov(ecx, edi)?;
                check32(a)?;
                a.call(edi)?;
                a.add(esp, 8)
            })
        },
        |a| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mov(eax, dword_ptr(eax))?;
            a.add(eax, dword_ptr(esp + 8))?;
            a.ret()
        },
    ),
    (
        "x86 thiscall",
        32,
        |a| {
            caller32(a, |a| {
                a.push(7)?;
                a.mov(ecx, edi)?;
                check32(a)?;
                a.mov(ecx, esi)?;
                a.call(edi)
            })
        },
        |a| {
            a.mov(eax, dword_ptr(ecx))?;
            a.sub(eax, dword_ptr(esp + 4))?;
            a.ret_1(4)
        },
    ),
];

/// An image whose load config names the two slots, as a linked one does.
fn image(bits: u32, caller: Asm, target: Asm) -> Vec<u8> {
    let (fixture, base) = match bits {
        64 => (pe_fixture::x64(), pe_fixture::PREFERRED_BASE_64),
        _ => (pe_fixture::x86(), pe_fixture::PREFERRED_BASE_32),
    };
    let entry = base + u64::from(pe_fixture::TEXT_RVA);
    let mut text = Vec::new();
    let mut put = |at: u64, f: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let mut a = CodeAssembler::new(bits).unwrap();
        f(&mut a).unwrap();
        assert!(text.len() as u64 <= at);
        text.resize(at as usize, 0xCC);
        text.extend(a.assemble(entry + at).unwrap());
    };
    put(0, &caller);
    put(TARGET, &target);
    if bits == 64 {
        put(JUMP, &|a| through(a, Code::Jmp_rm64, DISPATCH_SLOT));
        put(JUMP_TO_JUMP, &|a| a.jmp(entry + JUMP));
        put(CHECK, &|a| a.ret());
        put(DISPATCH, &|a| a.jmp(rax));
    } else {
        put(CHECK, &|a| a.ret());
    }
    let mut pe = fixture.with_text(text).build();
    let config = (pe_fixture::SIZE_OF_HEADERS + pe_fixture::FILE_ALIGNMENT) as usize;
    let raw = |rva: u64| config + (rva - CONFIG) as usize;
    // `SizeOfOptionalHeader` ends with 16 directories of 8 bytes.
    let directory = 0x80 + 24 + if bits == 64 { 0x70 } else { 0x60 } + 10 * 8;
    pe_fixture::write32(&mut pe, directory, CONFIG as u32);
    pe_fixture::write32(&mut pe, directory + 4, 0x140);
    pe_fixture::write32(&mut pe, config, 0x140);
    if bits == 64 {
        pe_fixture::write64(&mut pe, config + 0x70, base + CHECK_SLOT);
        pe_fixture::write64(&mut pe, config + 0x78, base + DISPATCH_SLOT);
        pe_fixture::write64(&mut pe, raw(CHECK_SLOT), entry + CHECK);
        pe_fixture::write64(&mut pe, raw(DISPATCH_SLOT), entry + DISPATCH);
    } else {
        pe_fixture::write32(&mut pe, config + 0x48, (base + CHECK_SLOT) as u32);
        pe_fixture::write32(&mut pe, raw(CHECK_SLOT), (entry + CHECK) as u32);
    }
    pe
}

#[test]
fn the_check_is_no_part_of_the_text() {
    if !has_compiler() || find_msvc(32).is_none() {
        return;
    }
    let mut wrong = Vec::new();
    for &(name, bits, caller, target) in CASES {
        let pe = image(bits, caller, target);
        let entry = if bits == 64 { ENTRY } else { ENTRY32 };
        // What a tail call through a pointer takes, nothing shows.
        wrong.extend(differs(name, &pe, entry, bits, name.contains("tail")));
        let (db, img) = open(&pe).unwrap();
        let text = &decompile(&db, img, Function::new(&db, entry)).value.text;
        let thunk = format!("sub_{:X}", ENTRY + JUMP_TO_JUMP);
        if text.contains("guard") || text.contains(&thunk) {
            wrong.push(format!("{name}: the check is in the text\n{text}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
