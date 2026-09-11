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
