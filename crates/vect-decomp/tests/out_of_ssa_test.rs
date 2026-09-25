//! Выход из SSA (DQ-1) без MSVC: классические ловушки (Briggs et al. 1998
//! «swap» и «lost copy», цикл из трёх копий, перенос значений через цикл
//! со входом из начала функции) исполняются моделью C
//! ([`c_semantics`]) против `run_ssa` на тех же состояниях. Плюс форма
//! печати: объявления без `= 0`, слияние убирает копии φ.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::abi::Abi;
use vect_decomp::high::build_high;
use vect_decomp::out_of_ssa::{c_semantics, out_of_ssa};
use vect_decomp::{
    Confidence, Signature, Structured, ValueKind, analyze_frame, build_structure, emit_c,
    eval_structure,
};
use vect_ir::{SsaFunc, Varnode};
use vect_vir_interp::Stop;
use vect_vir_interp::states::states;

type Asm = fn(&mut CodeAssembler) -> Result<(), IcedError>;

fn pipeline(ssa: &SsaFunc) -> (vect_decomp::HighFunc, Structured, Signature) {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.ret = Some(vect_decomp::Return {
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    let high = build_high(ssa, &frame, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(ssa), None, budget());
    assert!(st.done, "{:?}", st.diagnostics);
    (high.value, st.value, sig)
}

/// Модель C против SSA: EAX на n = 0..7 (RCX), остальное из состояния.
fn c_model_matches_ssa(asm: Asm, who: &str) {
    let ssa = build(64, asm);
    let (high, st, _) = pipeline(&ssa);
    let abi = Abi::for_bits(64);
    let o = out_of_ssa(&high, &st, &abi, Some(abi.ret_int), ssa.entry_addr);
    assert!(o.diagnostics.is_empty(), "{who}: {:?}", o.diagnostics);
    let c = c_semantics(&o, &abi, Some(abi.ret_int)).expect("пролог ставится");
    let eax_slot = Varnode::reg(0, 4);
    for n in 0..8u64 {
        let mut s = states()[0].clone();
        s.gp[1] = n;
        let mut m_ssa = seed_machine(&s, 64, None);
        let mut m_c = seed_machine(&s, 64, None);
        let a = m_ssa.run_ssa(&ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
        let b = eval_structure(&mut m_c, &st, &c, ssa.entry_addr, ssa.end);
        assert!(matches!(a, Ok(Stop::Left(_) | Stop::Exit)), "{who} n={n}: SSA {a:?}");
        assert_eq!(a.is_ok(), b.is_ok(), "{who} n={n}: SSA {a:?}, C {b:?}");
        let x = m_ssa.read(&eax_slot).unwrap();
        let y = m_c.read(&eax_slot).unwrap();
        assert_eq!(x, y, "{who} n={n}: eax SSA {x:#x}, модель C {y:#x}");
    }
}

fn swap(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut l = a.create_label();
    let mut done = a.create_label();
    a.mov(eax, 1)?;
    a.mov(edx, 2)?;
    a.test(ecx, ecx)?;
    a.jz(done)?;
    a.set_label(&mut l)?;
    a.mov(r8d, eax)?;
    a.mov(eax, edx)?;
    a.mov(edx, r8d)?;
    a.sub(ecx, 1)?;
    a.jnz(l)?;
    a.set_label(&mut done)?;
    a.shl(eax, 4)?;
    a.add(eax, edx)?;
    a.ret()
}

fn lost_copy(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut l = a.create_label();
    a.xor(eax, eax)?;
    a.set_label(&mut l)?;
    a.mov(edx, eax)?;
    a.add(eax, 1)?;
    a.cmp(eax, ecx)?;
    a.jb(l)?;
    a.mov(eax, edx)?;
    a.ret()
}

fn rotate3(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut l = a.create_label();
    let mut done = a.create_label();
    a.mov(eax, 1)?;
    a.mov(edx, 2)?;
    a.mov(r8d, 3)?;
    a.test(ecx, ecx)?;
    a.jz(done)?;
    a.set_label(&mut l)?;
    a.mov(r9d, eax)?;
    a.mov(eax, edx)?;
    a.mov(edx, r8d)?;
    a.mov(r8d, r9d)?;
    a.sub(ecx, 1)?;
    a.jnz(l)?;
    a.set_label(&mut done)?;
    a.imul_3(eax, eax, 100)?;
    a.imul_3(edx, edx, 10)?;
    a.add(eax, edx)?;
    a.add(eax, r8d)?;
    a.ret()
}

fn sum(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut l = a.create_label();
    let mut done = a.create_label();
    a.xor(eax, eax)?;
    a.mov(edx, 1)?;
    a.test(ecx, ecx)?;
    a.jz(done)?;
    a.set_label(&mut l)?;
    a.add(eax, edx)?;
    a.add(edx, 1)?;
    a.cmp(edx, ecx)?;
    a.jbe(l)?;
    a.set_label(&mut done)?;
    a.ret()
}

// 64-битные пересылки — настоящие копии: протяжка копий их убирает, и φ
// ссылаются друг на друга напрямую (32-битные `mov` — это `zext`, и High
// сохраняет временные машины, так что ловушки там не возникают).

fn swap64(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut l = a.create_label();
    let mut done = a.create_label();
    a.mov(eax, 1)?;
    a.mov(edx, 2)?;
    a.test(ecx, ecx)?;
    a.jz(done)?;
    a.set_label(&mut l)?;
    a.mov(r8, rax)?;
    a.mov(rax, rdx)?;
    a.mov(rdx, r8)?;
    a.sub(ecx, 1)?;
    a.jnz(l)?;
    a.set_label(&mut done)?;
    a.shl(eax, 4)?;
    a.add(eax, edx)?;
    a.ret()
}

fn lost_copy64(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut l = a.create_label();
    a.xor(eax, eax)?;
    a.set_label(&mut l)?;
    a.mov(rdx, rax)?;
    a.add(rax, 1)?;
    a.cmp(rax, rcx)?;
    a.jb(l)?;
    a.mov(rax, rdx)?;
    a.ret()
}

fn rotate3_64(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut l = a.create_label();
    let mut done = a.create_label();
    a.mov(eax, 1)?;
    a.mov(edx, 2)?;
    a.mov(r8d, 3)?;
    a.test(ecx, ecx)?;
    a.jz(done)?;
    a.set_label(&mut l)?;
    a.mov(r9, rax)?;
    a.mov(rax, rdx)?;
    a.mov(rdx, r8)?;
    a.mov(r8, r9)?;
    a.sub(ecx, 1)?;
    a.jnz(l)?;
    a.set_label(&mut done)?;
    a.imul_3(eax, eax, 100)?;
    a.imul_3(edx, edx, 10)?;
    a.add(eax, edx)?;
    a.add(eax, r8d)?;
    a.ret()
}

#[test]
fn swap_phis_keep_both_values() {
    c_model_matches_ssa(swap, "swap");
    c_model_matches_ssa(swap64, "swap64");
}

#[test]
fn a_phi_live_after_the_loop_is_not_lost() {
    c_model_matches_ssa(lost_copy, "lost copy");
    c_model_matches_ssa(lost_copy64, "lost copy64");
}

#[test]
fn a_three_cycle_of_copies_keeps_all_values() {
    c_model_matches_ssa(rotate3, "rotate3");
    c_model_matches_ssa(rotate3_64, "rotate3_64");
}

#[test]
fn loop_carried_values_get_their_entry_input() {
    c_model_matches_ssa(sum, "sum");
}

fn is_var_copy(line: &str) -> bool {
    let t = line.trim();
    let Some(body) = t.strip_suffix(';') else { return false };
    let Some((l, r)) = body.split_once(" = ") else { return false };
    let id = |s: &str| {
        !s.is_empty()
            && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    id(l) && id(r)
}

fn printed(asm: Asm) -> String {
    let ssa = build(64, asm);
    let (high, st, sig) = pipeline(&ssa);
    let d = emit_c(&high, &st, &sig, ssa.entry_addr, 64, None);
    assert!(d.diagnostics.is_empty(), "{:?}\n{}", d.diagnostics, d.text);
    d.text
}

/// Печать: объявления без `= 0`, и в сумме нет ни одной копии `a = b;` —
/// φ слиты со своими аргументами.
#[test]
fn printed_sum_has_no_zero_init_and_no_phi_copies() {
    let text = printed(sum);
    assert!(!text.contains(" = 0;"), "{text}");
    let copies: Vec<&str> = text.lines().filter(|l| is_var_copy(l)).collect();
    assert!(copies.is_empty(), "копии φ остались: {copies:?}\n{text}");
}

/// Swap через настоящие копии неустраним без временной: остаются временная
/// и две пересылки (плюс копия входного RCX в счётчик — у тестовой
/// сигнатуры нет параметров), а не рассылка по всем переменным слота.
#[test]
fn printed_swap_needs_only_a_temporary() {
    let text = printed(swap64);
    let copies = text.lines().filter(|l| is_var_copy(l)).count();
    assert!((3..=4).contains(&copies), "копий {copies}:\n{text}");
    assert!(text.contains("v0 = v1;") && text.contains("v1 = v7;"), "{text}");
}
