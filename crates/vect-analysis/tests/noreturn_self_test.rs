//! `TerminateProcess` своего процесса не возвращается
//! (`vect_analysis::SelfTerminate`): формы обработчика сбоя `/GS` x86 и x64
//! и то, что под них подходить не должно.

use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, NoReturnTargets, SelfTerminate, recover_cfg_with, summarize};
use vect_disasm::Disassembler;

struct Image {
    base: u64,
    code: Vec<u8>,
}

impl CodeSource for Image {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.code.len()).then(|| std::borrow::Cow::Borrowed(&self.code[off..end]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.code.len() as u64).contains(&addr)
    }
}

const CODE32: u64 = 0x40_1000;
const GCP32: u64 = 0x40_8000;
const TP32: u64 = 0x40_8004;

fn x86(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Image {
    let mut a = CodeAssembler::new(32).expect("assembler");
    build(&mut a).expect("assembles");
    Image { base: CODE32, code: a.assemble(CODE32).expect("encodes") }
}

/// Возвращается ли функция с входом в начале `img` при данной модели.
fn returns(img: &Image, bits: u32, exits: &NoReturnTargets<'_>) -> bool {
    let dis = Disassembler::new(bits).expect("disassembler");
    summarize(img, &dis, img.base, None, exits).returns(&|_| false)
}

fn model<'a>(
    img: &'a Image,
    bits: u32,
    terminate: &'a [u64],
    current: &'a [u64],
) -> NoReturnTargets<'a> {
    NoReturnTargets {
        functions: &[],
        slots: &[],
        self_exit: Some(SelfTerminate {
            terminate,
            current_process: current,
            terminate_entries: &[],
            current_entries: &[],
            code: img,
            bits,
        }),
    }
}

#[test]
fn x86_raise_securityfailure_never_returns() {
    // `__raise_securityfailure` (user32, mshtml, Engine.dll).
    let img = x86(|a| {
        a.push(0xC000_0409u32)?;
        a.call(dword_ptr(GCP32 as u32))?;
        a.push(eax)?;
        a.call(dword_ptr(TP32 as u32))?;
        a.ret()
    });
    assert!(!returns(&img, 32, &model(&img, 32, &[TP32], &[GCP32])));
    // Без модели — возвращается, как прежде.
    assert!(returns(&img, 32, &NoReturnTargets { functions: &[], slots: &[], self_exit: None }));
    // CFG режет блок на вызове: `ret` за ним не читается.
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg_with(&img, &dis, CODE32, None, &model(&img, 32, &[TP32], &[GCP32]));
    let block = cfg.block(cfg.block_at(CODE32).unwrap());
    assert_eq!(block.end, CODE32 + img.code.len() as u64 - 1, "the block ends at the call");
}

#[test]
fn x86_pseudo_handle_never_returns_and_a_foreign_handle_returns() {
    let pseudo = x86(|a| {
        a.push(0u32)?;
        a.push(-1i32)?;
        a.call(dword_ptr(TP32 as u32))?;
        a.ret()
    });
    assert!(!returns(&pseudo, 32, &model(&pseudo, 32, &[TP32], &[GCP32])));
    // Чужой процесс: дескриптор из `esi`.
    let foreign = x86(|a| {
        a.push(1u32)?;
        a.push(esi)?;
        a.call(dword_ptr(TP32 as u32))?;
        a.ret()
    });
    assert!(returns(&foreign, 32, &model(&foreign, 32, &[TP32], &[GCP32])));
    // `eax` переписан между `GetCurrentProcess` и `push eax`.
    let clobbered = x86(|a| {
        a.call(dword_ptr(GCP32 as u32))?;
        a.mov(eax, dword_ptr(esi))?;
        a.push(eax)?;
        a.call(dword_ptr(TP32 as u32))?;
        a.ret()
    });
    assert!(returns(&clobbered, 32, &model(&clobbered, 32, &[TP32], &[GCP32])));
    // Та же форма, но ячейка — не `TerminateProcess`.
    let other = x86(|a| {
        a.call(dword_ptr(GCP32 as u32))?;
        a.push(eax)?;
        a.call(dword_ptr(TP32 as u32))?;
        a.ret()
    });
    assert!(returns(&other, 32, &model(&other, 32, &[TP32 + 8], &[GCP32])));
}

const CODE64: u64 = 0x1_8000_1000;
const GCP64: u64 = 0x1_8000_8000;
const TP64: u64 = 0x1_8000_8008;

/// x64 `__raise_securityfailure` user32 (System32) — хвостовой `jmp` через
/// эпилог; `handle` — байты записи `rcx`.
fn x64_tail(handle: &[u8]) -> Image {
    let rel = |slot: u64, next: u64| ((slot as i64 - next as i64) as i32).to_le_bytes();
    let mut c = vec![0x48, 0x83, 0xEC, 0x28]; // sub rsp, 28h
    c.extend([0xFF, 0x15]); // call [rip+GetCurrentProcess]
    let next = CODE64 + c.len() as u64 + 4;
    c.extend(rel(GCP64, next));
    c.extend(handle); // mov rcx, rax / mov rcx, rbx
    c.extend([0xBA, 0x09, 0x04, 0x00, 0xC0]); // mov edx, 0C0000409h
    c.extend([0x48, 0x83, 0xC4, 0x28]); // add rsp, 28h
    c.extend([0xFF, 0x25]); // jmp [rip+TerminateProcess]
    let next = CODE64 + c.len() as u64 + 4;
    c.extend(rel(TP64, next));
    c.push(0xCC);
    Image { base: CODE64, code: c }
}

#[test]
fn x64_tail_jump_to_terminate_process_of_the_current_process_never_returns() {
    let img = x64_tail(&[0x48, 0x8B, 0xC8]);
    assert!(!returns(&img, 64, &model(&img, 64, &[TP64], &[GCP64])));
    let alt = x64_tail(&[0x48, 0x89, 0xC1]);
    assert!(!returns(&alt, 64, &model(&alt, 64, &[TP64], &[GCP64])), "the other mov encoding");
    // `mov rcx, rbx` — дескриптор не от `GetCurrentProcess`.
    let foreign = x64_tail(&[0x48, 0x8B, 0xCB]);
    assert!(returns(&foreign, 64, &model(&foreign, 64, &[TP64], &[GCP64])));
}

/// kernelbase/ntdll: `push -1; call NtTerminateProcess` — прямой вызов
/// экспорта образа или переходника `jmp [slot]`.
#[test]
fn x86_direct_call_to_the_export_or_a_thunk_never_returns() {
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut target = a.create_label();
    a.push(0xC000_0409u32).unwrap();
    a.push(-1i32).unwrap();
    a.call(target).unwrap();
    a.ret().unwrap();
    a.set_label(&mut target).unwrap();
    a.jmp(dword_ptr(TP32 as u32)).unwrap();
    let r = a
        .assemble_options(CODE32, iced_x86::BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .unwrap();
    let at = r.label_ip(&target).unwrap();
    let img = Image { base: CODE32, code: r.inner.code_buffer };
    // Переходник в ячейку `TerminateProcess`.
    assert!(!returns(&img, 32, &model(&img, 32, &[TP32], &[GCP32])));
    // Экспорт образа с этим именем (ячейки нет).
    let entry = NoReturnTargets {
        functions: &[],
        slots: &[],
        self_exit: Some(SelfTerminate {
            terminate: &[],
            current_process: &[],
            terminate_entries: &[at],
            current_entries: &[],
            code: &img,
            bits: 32,
        }),
    };
    assert!(!returns(&img, 32, &entry));
    // Переходник в чужую ячейку — возвращается.
    assert!(returns(&img, 32, &model(&img, 32, &[TP32 + 8], &[GCP32])));
}
