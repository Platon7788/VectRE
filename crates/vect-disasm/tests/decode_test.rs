use iced_x86::code_asm::*;
use vect_disasm::{Disassembler, Flow};

const ORIGIN: u64 = 0x1_4000_1000;

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");
    f(&mut a).expect("assembles");
    a.assemble(ORIGIN).expect("encodes")
}

#[test]
fn a_plain_instruction_is_flow_next() {
    let code = assemble(|a| a.mov(rax, 1i64));
    let dis = Disassembler::new(64).expect("64 is a valid bitness");

    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.addr, ORIGIN);
    assert_eq!(d.len as usize, code.len());
    assert_eq!(d.flow, Flow::Next);
    assert_eq!(d.target, None);
}

#[test]
fn ret_is_a_return() {
    let code = assemble(|a| a.ret());
    let dis = Disassembler::new(64).expect("valid bitness");
    assert_eq!(dis.decode_at(&code, ORIGIN).flow, Flow::Return);
}

#[test]
fn a_conditional_branch_reports_its_target() {
    // jz +2 (на два байта вперёд от конца инструкции)
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut target = a.create_label();
    a.jz(target).expect("jz");
    a.nop().expect("nop");
    a.nop().expect("nop");
    a.set_label(&mut target).expect("label");
    a.ret().expect("ret");
    let code = a.assemble(ORIGIN).expect("encodes");

    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.flow, Flow::CondJump);
    assert_eq!(d.target, Some(ORIGIN + d.len as u64 + 2));
}

#[test]
fn a_direct_call_reports_its_target() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.ret().expect("ret");
    let code = a.assemble(ORIGIN).expect("encodes");

    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.flow, Flow::Call);
    assert!(d.target.is_some());
}

#[test]
fn an_indirect_call_has_no_static_target() {
    let code = assemble(|a| a.call(rax));
    let dis = Disassembler::new(64).expect("valid bitness");

    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.flow, Flow::IndirectCall);
    assert_eq!(d.target, None, "an indirect target is not statically known");
}

#[test]
fn garbage_decodes_as_invalid_with_a_nonzero_length() {
    let dis = Disassembler::new(64).expect("valid bitness");
    // 0xFF 0xFF — не образует валидной инструкции.
    let d = dis.decode_at(&[0xFF, 0xFF], ORIGIN);
    assert_eq!(d.flow, Flow::Invalid);
    assert!(d.len > 0, "an invalid instruction must still advance the cursor");
}

#[test]
fn an_empty_slice_is_invalid_rather_than_a_panic() {
    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&[], ORIGIN);
    assert_eq!(d.flow, Flow::Invalid);
}

#[test]
fn an_unsupported_bitness_is_an_error() {
    assert!(Disassembler::new(8).is_err());
}

#[test]
fn a_rep_string_instruction_is_a_conditional_jump_onto_itself() {
    // `rep movsb`: процессор держит RIP на инструкции, пока rcx не
    // обнулится. Для CFG это условный переход с целью в самой инструкции
    // и проваливанием дальше — ровно то, что означает `CondJump`.
    let code = assemble(|a| a.rep().movsb());
    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.flow, Flow::CondJump);
    assert_eq!(d.target, Some(ORIGIN));
}

#[test]
fn repne_scasb_and_repe_cmpsb_loop_onto_themselves_too() {
    for code in [assemble(|a| a.repne().scasb()), assemble(|a| a.repe().cmpsb())] {
        let d = Disassembler::new(64).unwrap().decode_at(&code, ORIGIN);
        assert_eq!((d.flow, d.target), (Flow::CondJump, Some(ORIGIN)));
    }
}

#[test]
fn an_f3_prefix_on_a_non_string_instruction_is_not_a_loop() {
    // `pause` (f3 90), `endbr64` (f3 0f 1e fa) и `rep ret` (f3 c3) несут
    // тот же байт и циклами не являются.
    let dis = Disassembler::new(64).unwrap();
    assert_eq!(dis.decode_at(&[0xF3, 0x90], ORIGIN).flow, Flow::Next);
    assert_eq!(dis.decode_at(&[0xF3, 0x0F, 0x1E, 0xFA], ORIGIN).flow, Flow::Next);
    assert_eq!(dis.decode_at(&[0xF3, 0xC3], ORIGIN).flow, Flow::Return);
}

#[test]
fn a_string_instruction_without_rep_is_plain_flow_next() {
    let code = assemble(|a| a.movsb());
    let d = Disassembler::new(64).unwrap().decode_at(&code, ORIGIN);
    assert_eq!((d.flow, d.target), (Flow::Next, None));
}

#[test]
fn an_address_sized_immediate_is_a_value_reference() {
    // x86: `push offset f` — так функция уходит аргументом в `lua_pcallk`.
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.push(0x0040_1230i32).expect("push imm32");
    let code = a.assemble(0x40_1000).expect("encodes");
    let d = Disassembler::new(32).expect("valid bitness").decode_at(&code, 0x40_1000);
    assert_eq!(d.value_ref, Some(0x40_1230));
    assert_eq!(d.mem_ref, None);

    // x64: `mov rcx, imm64` и `mov qword [rsp+8], imm32` (расширение знаком).
    let code = assemble(|a| a.mov(rcx, 0x1_4000_2000u64));
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert_eq!(d.value_ref, Some(0x1_4000_2000));
    let code = assemble(|a| a.mov(qword_ptr(rsp + 8), -1i32));
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert_eq!(d.value_ref, Some(u64::MAX), "sign-extended, as the processor sees it");
    assert_eq!(d.mem_ref, None, "[rsp+8] is relative to a register, not an address");
}

#[test]
fn lea_of_a_rip_relative_operand_is_a_value_not_a_memory_access() {
    // `lea rcx,[rip+1FF9h]` по ORIGIN длиной 7 байт указывает на ORIGIN+0x2000.
    let disp = (0x2000u32 - 7).to_le_bytes();
    let code = [&[0x48, 0x8D, 0x0D][..], &disp].concat();
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert_eq!(d.value_ref, Some(ORIGIN + 0x2000));
    assert_eq!(d.mem_ref, None);
    // Тот же операнд у `mov rcx,[rip+…]` — уже обращение к памяти.
    let code = [&[0x48, 0x8B, 0x0D][..], &disp].concat();
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert_eq!(d.value_ref, None);
    assert_eq!(d.mem_ref, Some(ORIGIN + 0x2000));
}

#[test]
fn an_indexed_absolute_table_access_names_the_table() {
    // x86: `call [table+eax*4]` — вызов по таблице указателей.
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.call(dword_ptr(eax * 4 + 0x40_3000)).expect("call [table+eax*4]");
    let code = a.assemble(0x40_1000).expect("encodes");
    let d = Disassembler::new(32).expect("valid bitness").decode_at(&code, 0x40_1000);
    assert_eq!(d.flow, Flow::IndirectCall);
    assert_eq!(d.mem_ref, Some(0x40_3000));
    assert_eq!(d.value_ref, None);
    // `mov eax,[ebp-8]` — от регистра: не адрес.
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.mov(eax, dword_ptr(ebp - 8)).expect("mov");
    let code = a.assemble(0x40_1000).expect("encodes");
    let d = Disassembler::new(32).expect("valid bitness").decode_at(&code, 0x40_1000);
    assert_eq!(d.mem_ref, None);
    // Ни `ret`, ни прямой `call` адресов операндами не называют.
    let code = assemble(|a| a.ret());
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert_eq!((d.value_ref, d.mem_ref), (None, None));
}

#[test]
fn a_two_register_table_access_reports_its_displacement() {
    // x64 `switch`: `mov ecx,[rdx+rax*4+5BF8h]`, где rdx — база образа.
    let code = assemble(|a| a.mov(ecx, dword_ptr(rdx + rax * 4 + 0x5BF8)));
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert_eq!(d.indexed_disp, Some(0x5BF8));
    assert_eq!((d.value_ref, d.mem_ref), (None, None));
    // Масштаб 8 — не таблица RVA; `[rcx+rax*8]` — доступ к таблице указателей
    // по регистру, чей адрес уже назвал `lea`.
    let code = assemble(|a| a.call(qword_ptr(rcx + rax * 8)));
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert_eq!(d.indexed_disp, None);
}

#[test]
fn a_segment_relative_operand_names_no_address() {
    // `mov eax,fs:[0]` (пролог SEH x86) и `mov rax,gs:[60h]` (PEB на x64):
    // смещение — от базы сегмента, не адрес образа. Ни `mem_ref`, ни
    // `indexed_disp` — иначе `sane_function` отбрасывал бы такую функцию за
    // «обращение по адресу 0».
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.mov(eax, dword_ptr(0).fs()).expect("mov eax,fs:[0]");
    let code = a.assemble(0x40_1000).expect("encodes");
    let d = Disassembler::new(32).expect("valid bitness").decode_at(&code, 0x40_1000);
    assert!(d.text.contains("fs:"), "{}", d.text);
    assert_eq!((d.value_ref, d.mem_ref, d.indexed_disp), (None, None, None), "{}", d.text);

    let code = assemble(|a| a.mov(rax, qword_ptr(0x60).gs()));
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert!(d.text.contains("gs:"), "{}", d.text);
    assert_eq!((d.value_ref, d.mem_ref, d.indexed_disp), (None, None, None), "{}", d.text);

    let code = assemble(|a| a.mov(ecx, dword_ptr(rax * 4 + 0x10).fs()));
    let d = Disassembler::new(64).expect("valid bitness").decode_at(&code, ORIGIN);
    assert_eq!((d.mem_ref, d.indexed_disp), (None, None), "{}", d.text);

    // Без префикса тот же операнд — обращение по абсолютному адресу.
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.mov(eax, dword_ptr(0x40_3000)).expect("mov eax,[403000h]");
    let code = a.assemble(0x40_1000).expect("encodes");
    let d = Disassembler::new(32).expect("valid bitness").decode_at(&code, 0x40_1000);
    assert_eq!(d.mem_ref, Some(0x40_3000));
}

#[test]
fn bits_is_the_mode_the_disassembler_was_made_with() {
    assert_eq!(Disassembler::new(32).expect("valid").bits(), 32);
    assert_eq!(Disassembler::new(64).expect("valid").bits(), 64);
}

#[test]
fn plausible_code_rejects_tables_and_padding_but_not_prologues() {
    let dis = Disassembler::new(32).expect("valid bitness");
    let image =
        |a: u64| (0x40_0000..0x50_0000).contains(&a) || (0x1000_0000..0x1006_0000).contains(&a);
    // Пролог x86 и `xor eax,eax; ret` — код.
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.push(ebp).expect("push");
    a.mov(ebp, esp).expect("mov");
    a.sub(esp, 0x40).expect("sub");
    a.mov(eax, dword_ptr(ebp + 8)).expect("mov");
    a.ret().expect("ret");
    assert!(dis.plausible_code(&a.assemble(0x40_1000).expect("encodes"), 0x40_1000, image));
    assert!(dis.plausible_code(&[0x33, 0xC0, 0xC3], 0x40_1000, image));
    // `mov eax,[ebp+0Ch]; mov [ebp-0Ch],eax` — блок `case` из lua x86 /Od:
    // отрицательное смещение от регистра — не адрес.
    assert!(dis.plausible_code(
        &[0x8B, 0x45, 0x0C, 0x89, 0x45, 0xF4, 0x8B, 0x4D, 0x08],
        0x41_1cb1,
        image
    ));
    // `movzx eax,byte [edi+6]; lea eax,[eax*4+10h]` — `lea` считает, а не
    // адресует (блок `case` из lua x86 /O2).
    assert!(dis.plausible_code(
        &[0x0F, 0xB6, 0x47, 0x06, 0x8D, 0x04, 0x85, 0x10, 0x00, 0x00, 0x00, 0xC3],
        0x40_ea04,
        image
    ));
    // `mov eax,[0x40A000]` — глобальная внутри образа; `mov eax,fs:[0]` —
    // сегментный, адрес не проверяется.
    assert!(dis.plausible_code(&[0xA1, 0x00, 0xA0, 0x40, 0x00, 0xC3], 0x40_1000, image));
    assert!(dis.plausible_code(&[0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0xC3], 0x40_1000, image));
    // Таблица указателей `F4 2A 00 10 | 00 00 00 10` (wintrust x86,
    // `0x10001000`): `hlt`, потом нули.
    assert!(!dis.plausible_code(
        &[0xF4, 0x2A, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10],
        0x1000_1000,
        image
    ));
    // Таблица RVA/малых чисел: нули через байт.
    assert!(!dis.plausible_code(
        &[0x10, 0x20, 0x00, 0x00, 0x30, 0x20, 0x00, 0x00],
        0x40_1000,
        image
    ));
    // Набивка `int3` между функциями — не начало функции.
    assert!(!dis.plausible_code(&[0xCC, 0xCC, 0x55, 0x8B, 0xEC], 0x40_1000, image));
    // GUID `{78C689AA-8E..-11D0-…}` из слитого `.rdata` wintrust x86:
    // `mov eax,imm32; mov ss,eax` — сегментный регистр.
    assert!(!dis.plausible_code(
        &[0xB8, 0xAA, 0x89, 0xC6, 0x78, 0x8E, 0xD0, 0x11, 0xB6],
        0x1000_4748,
        image
    ));
    // Ещё GUID: `aas`; опкод `82`; `scasb` без `rep`; `sbb dh,[0xD08E59DE]` вне образа.
    assert!(!dis.plausible_code(&[0x3F, 0x1D, 0xA6, 0x9B], 0x1000_4d78, image));
    assert!(!dis.plausible_code(&[0x82, 0xED, 0x39, 0x19], 0x1000_4d98, image));
    assert!(!dis.plausible_code(&[0xAE, 0x5F, 0x4D, 0x07], 0x1000_4da8, image));
    assert!(!dis.plausible_code(
        &[0x43, 0x1A, 0x35, 0xDE, 0x59, 0x8E, 0xD0, 0x11],
        0x1000_4db8,
        image
    ));
    // `shrd [ebx-51000EEEh],eax,49h` — смещение длиннее 24 бит и вне образа.
    assert!(!dis.plausible_code(
        &[0x0F, 0xAC, 0x83, 0x12, 0xF1, 0xFF, 0xAE, 0x49],
        0x1000_4dc8,
        image
    ));
    // Пусто — не код; обрезанная хвостовая инструкция — не улика.
    assert!(!dis.plausible_code(&[], 0x40_1000, image));
    assert!(
        dis.plausible_code(&[0x55, 0x8B, 0xEC, 0x81, 0xEC], 0x40_1000, image),
        "sub esp, imm32 cut"
    );
    assert!(!dis.plausible_code(&[0x81, 0xEC], 0x40_1000, image), "nothing whole decoded");
}

#[test]
fn odd_marks_what_a_compiler_never_emits() {
    let dis = Disassembler::new(32).expect("valid bitness");
    for (bytes, odd) in [
        (&[0x55u8][..], false),            // push ebp
        (&[0x8B, 0xEC], false),            // mov ebp,esp
        (&[0xCC], false),                  // int3 — после noreturn-вызова законен
        (&[0x37], true),                   // aaa
        (&[0x0E], true),                   // push cs
        (&[0x8E, 0xD0], true),             // mov ss,eax
        (&[0xC8, 0x12, 0x6D, 0x97], true), // enter
        (&[0xCA, 0x77, 0x91], true),       // retf imm16
        (&[0x82, 0xED, 0x39], true),       // opcode 82
        (&[0x00, 0x00], true),             // add [eax],al
        (&[0xF4], true),                   // hlt
        (&[0xAE], true),                   // scasb без rep
        (&[0xF2, 0xAE], false),            // repne scasb
        (&[0xE2, 0xFE], true),             // loop
    ] {
        assert_eq!(dis.decode_at(bytes, 0x40_1000).odd, odd, "{bytes:02x?}");
    }
}

/// ANA-3: `int3`, `int 29h` (`__fastfail`), `ud2` — ловушки, не косвенные
/// переходы; `jmp rax` — по-прежнему косвенный.
#[test]
fn traps_are_their_own_flow_and_end_the_block_without_falling_through() {
    let dis = Disassembler::new(64).expect("valid bitness");
    for bytes in [&[0xCC][..], &[0xCD, 0x29], &[0x0F, 0x0B]] {
        let d = dis.decode_at(bytes, ORIGIN);
        assert_eq!(d.flow, Flow::Trap, "{}", d.text);
        assert!(d.flow.terminates_block() && !d.flow.falls_through());
    }
    assert_eq!(dis.decode_at(&[0xFF, 0xE0], ORIGIN).flow, Flow::IndirectJump);
}

/// ANA-2: `decode_insn` — те же факты, что `decode_at`, без текста. Сверка
/// на каждом смещении среза кода с разными формами операндов (и мусора,
/// когда смещение попадает внутрь инструкции).
#[test]
fn decode_insn_agrees_with_decode_at_everywhere() {
    let code = assemble(|a| {
        a.push(rbp)?;
        a.mov(rbp, rsp)?;
        a.lea(rax, ptr(0x4000_1234u64))?;
        a.push(rax)?;
        a.push(0x0040_1000_i32)?;
        a.mov(rcx, ptr(rdx + rax * 4 + 0x2000))?;
        a.call(qword_ptr(rbx + 0x10))?;
        a.jmp(rax)?;
        a.int3()?;
        a.ud2()?;
        a.ret()
    });
    for bits in [64u32, 32] {
        let dis = Disassembler::new(bits).expect("valid bitness");
        for off in 0..code.len() {
            let at = ORIGIN + off as u64;
            let d = dis.decode_at(&code[off..], at);
            let i = dis.decode_insn(&code[off..], at);
            assert_eq!(
                (i.addr, i.len, i.flow, i.target, i.value_ref, i.mem_ref, i.indexed_disp, i.odd),
                (d.addr, d.len, d.flow, d.target, d.value_ref, d.mem_ref, d.indexed_disp, d.odd),
                "{bits}-bit at +{off}: {}",
                d.text
            );
            assert_eq!(i.next_addr(), d.next_addr());
            assert_eq!(i.is_push, d.text.split(' ').next() == Some("push"), "{}", d.text);
        }
    }
}

// FID-1: числовые поля инструкции — где в байтах лежат смещение и
// непосредственные операнды и что они значат.

use vect_disasm::{Field, FieldKind};

fn only(fields: &vect_disasm::Fields) -> Vec<Field> {
    fields.iter().copied().collect()
}

#[test]
fn a_rel32_call_is_a_branch_field_with_its_target() {
    // call rel32: e8 + 4 байта; цель — ORIGIN + 0x100.
    let code = assemble(|a| a.call(ORIGIN + 0x100));
    let dis = Disassembler::new(64).unwrap();
    let f = dis.fields(&code, ORIGIN);
    assert_eq!(f.len, 5);
    assert_eq!(
        only(&f),
        [Field { offset: 1, size: 4, kind: FieldKind::Branch, value: ORIGIN + 0x100 }]
    );
}

#[test]
fn a_short_jump_is_a_one_byte_branch_field() {
    let code = [0xEB, 0x10]; // jmp short +0x10
    let dis = Disassembler::new(64).unwrap();
    let f = dis.fields(&code, ORIGIN);
    assert_eq!(
        only(&f),
        [Field { offset: 1, size: 1, kind: FieldKind::Branch, value: ORIGIN + 0x12 }]
    );
}

#[test]
fn a_rip_relative_load_reports_the_address_it_reads() {
    // mov rax, [rip+0x20]: 48 8b 05 20 00 00 00
    let code = [0x48, 0x8B, 0x05, 0x20, 0, 0, 0];
    let dis = Disassembler::new(64).unwrap();
    let f = dis.fields(&code, ORIGIN);
    assert_eq!(
        only(&f),
        [Field { offset: 3, size: 4, kind: FieldKind::RipDisp, value: ORIGIN + 7 + 0x20 }]
    );
}

#[test]
fn an_x86_absolute_call_through_a_slot_is_an_absolute_displacement() {
    // call dword [0x00402000]: ff 15 00 20 40 00
    let code = [0xFF, 0x15, 0x00, 0x20, 0x40, 0x00];
    let dis = Disassembler::new(32).unwrap();
    let f = dis.fields(&code, 0x40_1000);
    assert_eq!(
        only(&f),
        [Field { offset: 2, size: 4, kind: FieldKind::AbsDisp, value: 0x40_2000 }]
    );
}

#[test]
fn a_register_displacement_and_an_immediate_are_both_reported() {
    // mov dword [rcx+rax*4+0x1234], 0x5678: c7 84 81 34 12 00 00 78 56 00 00
    let code = [0xC7, 0x84, 0x81, 0x34, 0x12, 0, 0, 0x78, 0x56, 0, 0];
    let dis = Disassembler::new(64).unwrap();
    let f = dis.fields(&code, ORIGIN);
    assert_eq!(
        only(&f),
        [
            Field { offset: 3, size: 4, kind: FieldKind::RegDisp { indexed: true }, value: 0x1234 },
            Field { offset: 7, size: 4, kind: FieldKind::Imm, value: 0x5678 },
        ]
    );
}

#[test]
fn a_negative_register_displacement_is_sign_extended() {
    // mov eax, [rbp-8]: 8b 45 f8
    let code = [0x8B, 0x45, 0xF8];
    let dis = Disassembler::new(64).unwrap();
    let f = dis.fields(&code, ORIGIN);
    assert_eq!(
        only(&f),
        [Field {
            offset: 2,
            size: 1,
            kind: FieldKind::RegDisp { indexed: false },
            value: (-8i64) as u64
        }]
    );
}

#[test]
fn enter_has_two_immediates_and_undecodable_bytes_have_no_fields() {
    // enter 0x20, 1: c8 20 00 01
    let dis = Disassembler::new(32).unwrap();
    let f = dis.fields(&[0xC8, 0x20, 0x00, 0x01], 0x1000);
    assert_eq!(
        only(&f),
        [
            Field { offset: 1, size: 2, kind: FieldKind::Imm, value: 0x20 },
            Field { offset: 3, size: 1, kind: FieldKind::Imm, value: 1 },
        ]
    );
    let bad = dis.fields(&[0x0F, 0xFF], 0x1000);
    assert_eq!(bad, vect_disasm::Fields::default());
    assert_eq!(dis.fields(&[], 0x1000), vect_disasm::Fields::default());
}

#[test]
fn a_mov_with_an_address_sized_immediate_reports_it_whole() {
    // mov rcx, imm64: 48 b9 + 8 байт
    let code = assemble(|a| a.mov(rcx, 0x1_4000_2000i64));
    let dis = Disassembler::new(64).unwrap();
    let f = dis.fields(&code, ORIGIN);
    assert_eq!(
        only(&f),
        [Field { offset: 2, size: 8, kind: FieldKind::Imm, value: 0x1_4000_2000 }]
    );
}

/// LST-4: смещение от базового регистра — `based_disp` (начало таблицы,
/// если это адрес образа: `mov al,[eax+6322DAC4h]`) с шириной доступа;
/// `lea`, `fs:` и `[eax]` без смещения — нет; абсолютный операнд — `mem_ref`.
#[test]
fn a_register_based_operand_reports_its_displacement_and_width() {
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.mov(al, byte_ptr(eax + 0x6322_DAC4)).expect("mov al,[eax+disp]");
    let code = a.assemble(0x40_1000).expect("encodes");
    let i = Disassembler::new(32).expect("valid bitness").decode_insn(&code, 0x40_1000);
    assert_eq!((i.based_disp, i.mem_size, i.mem_ref), (Some(0x6322_DAC4), 1, None));

    let mut a = CodeAssembler::new(32).expect("assembler");
    a.mov(ecx, dword_ptr(esi + ecx * 2 + 0x63_0000)).expect("mov ecx,[esi+ecx*2+disp]");
    let code = a.assemble(0x40_1000).expect("encodes");
    let d = Disassembler::new(32).expect("valid bitness").decode_at(&code, 0x40_1000);
    assert_eq!(d.based_disp, Some(0x63_0000), "{}", d.text);

    for build in [
        |a: &mut CodeAssembler| a.lea(eax, dword_ptr(eax + 0x6322_DAC4)),
        |a: &mut CodeAssembler| a.mov(eax, dword_ptr(eax + 0x10).fs()),
        |a: &mut CodeAssembler| a.mov(eax, dword_ptr(eax)),
        |a: &mut CodeAssembler| a.mov(eax, dword_ptr(0x40_4068)),
    ] {
        let mut a = CodeAssembler::new(32).expect("assembler");
        build(&mut a).expect("encodes");
        let code = a.assemble(0x40_1000).expect("encodes");
        let d = Disassembler::new(32).expect("valid bitness").decode_at(&code, 0x40_1000);
        assert_eq!(d.based_disp, None, "{}", d.text);
    }
}
