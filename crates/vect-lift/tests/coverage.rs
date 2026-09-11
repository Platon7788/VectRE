//! Сколько мнемоник лифтер поднимает — числом, а не на ощупь.
//!
//! Перепись существует, чтобы расширение покрытия в A2b было измеримым: без
//! неё «стало лучше» проверяется впечатлением.

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Instruction};
use vect_ir::FuncIr;
use vect_lift::Lifter;
use vect_lift::x86::X86Lifter;

/// Инструкции, которые стадия A2 обязана поднимать.
fn covered(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let mut a = CodeAssembler::new(bits).expect("assembler");
        f(&mut a).expect(name);
        out.push((name, a.assemble(0x1000).expect("encodes")));
    };

    if bits == 64 {
        add("mov", &|a| a.mov(rbx, rax));
        add("add", &|a| a.add(rax, rcx));
        add("sub", &|a| a.sub(rax, rcx));
        add("cmp", &|a| a.cmp(rax, rcx));
        add("and", &|a| a.and(rax, rcx));
        add("or", &|a| a.or(rax, rcx));
        add("xor", &|a| a.xor(rax, rcx));
        add("test", &|a| a.test(rax, rcx));
        add("inc", &|a| a.inc(rax));
        add("dec", &|a| a.dec(rax));
        add("neg", &|a| a.neg(rax));
        add("not", &|a| a.not(rax));
        add("shl", &|a| a.shl(rax, 1u32));
        add("shr", &|a| a.shr(rax, 1u32));
        add("sar", &|a| a.sar(rax, 1u32));
        add("lea", &|a| a.lea(rax, qword_ptr(rsp + 8)));
        add("movzx", &|a| a.movzx(rax, cl));
        add("movsx", &|a| a.movsx(rax, cl));
        add("push", &|a| a.push(rax));
        add("pop", &|a| a.pop(rax));
        add("ret", &|a| a.ret());
    } else {
        add("mov", &|a| a.mov(ebx, eax));
        add("add", &|a| a.add(eax, ecx));
        add("sub", &|a| a.sub(eax, ecx));
        add("cmp", &|a| a.cmp(eax, ecx));
        add("xor", &|a| a.xor(eax, ecx));
        add("shl", &|a| a.shl(eax, 1u32));
        add("lea", &|a| a.lea(eax, dword_ptr(esp + 8)));
        add("push", &|a| a.push(eax));
        add("pop", &|a| a.pop(eax));
        add("ret", &|a| a.ret());
    }
    out
}

/// Что лифтер сделал с одной инструкцией.
///
/// Три исхода, а не два: «отказался», «поднял в операции» и «принял, но не
/// произвёл ни одной операции». Последний законен ровно для `nop` и обязан
/// быть отличим от отказа — иначе тест, названный «отказ, а не молчаливое
/// выпадение», не умеет отличить одно от другого и проходит по обоим.
#[derive(Debug, PartialEq, Eq)]
enum Lifted {
    Refused,
    Empty,
    Ops(usize),
}

fn lift_one(bits: u32, code: &[u8]) -> Lifted {
    let mut decoder = Decoder::with_ip(bits, code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    match X86Lifter::new(bits).lift(&insn, &mut ir) {
        Err(_) => Lifted::Refused,
        Ok(()) if ir.is_empty() => Lifted::Empty,
        Ok(()) => Lifted::Ops(ir.len()),
    }
}

#[test]
fn every_mnemonic_this_stage_claims_is_actually_lifted() {
    for bits in [64u32, 32] {
        let mut missing = Vec::new();
        for (name, code) in covered(bits) {
            // Ни одна мнемоника переписи не безоперационна, поэтому здесь
            // требуются именно операции: `Empty` для них — такой же провал,
            // как отказ.
            if !matches!(lift_one(bits, &code), Lifted::Ops(_)) {
                missing.push(format!("{name} ({bits}-bit)"));
            }
        }
        assert!(missing.is_empty(), "не поднимаются: {missing:?}");
    }
}

#[test]
fn an_instruction_outside_the_stage_is_refused_not_silently_dropped() {
    // Инструкция, выпавшая из VIR без отказа, превращается в анализ,
    // уверенно рассуждающий о коде, которого он не видел.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.cpuid().expect("cpuid");
    let code = a.assemble(0x1000).expect("encodes");
    assert_eq!(lift_one(64, &code), Lifted::Refused);
}

#[test]
fn a_nop_is_accepted_and_produces_nothing_which_is_not_the_same_as_refused() {
    // `nop` — единственная инструкция стадии, законно дающая ноль операций.
    // Тест закрепляет, что это отдельный исход: если однажды `nop` начнёт
    // отказываться, разница будет видна здесь, а не в чужом падении.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.nop().expect("nop");
    let code = a.assemble(0x1000).expect("encodes");
    assert_eq!(lift_one(64, &code), Lifted::Empty);
}
