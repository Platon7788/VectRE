//! `signature` (B1, задача 4): параметры, возврат, соглашение, `preserved` и
//! `noreturn` на настоящем SSA из ассемблера — Win64 и x86.

mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, Convention, RBX, RCX, RDX, RSI, xmm};
use vect_decomp::frame::analyze_frame;
use vect_decomp::{
    Budget, Confidence, DiagnosticKind, Param, ParamLoc, Return, Signature, ValueKind, caller_site,
    infer_signature,
};
use vect_ir::OpCode;

/// Адрес первого `Call`/`CallInd` в функции.
fn call_addr(ssa: &vect_ir::SsaFunc) -> u64 {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .expect("в функции есть вызов")
        .addr
}

/// Win64: `lea eax, [rcx+rdx]; ret` — два подтверждённых int-параметра и целый возврат.
#[test]
fn win64_two_used_registers_are_two_confirmed_params() {
    let ssa = build(64, |a| {
        a.lea(eax, dword_ptr(rcx + rdx))?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let p = infer_signature(&ssa, &fr, &abi, &[], &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    let s = p.value;
    assert_eq!(s.convention, Convention::Win64);
    assert_eq!(s.count(), 2);
    assert!(
        s.params.iter().all(|p| p.confidence == Confidence::Confirmed && p.kind == ValueKind::Int)
    );
    assert_eq!(s.params[1].loc, ParamLoc::Reg(RDX));
    // Ширина 8, а не 4: `lea eax, [rcx+rdx]` лифтер складывает в
    // восьмибайтовой временной и пишет её в слот `IntZExt`-ом 8→8, не
    // усекая до четырёх (отдельная неточность лифтера, см. отчёт), — узкой
    // записи ядро тут не видит и отвечает шириной указателя. Четвёрку на
    // настоящей узкой записи проверяет `a_tail_call_returns_what_reaches_the_jump`.
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Hypothesis })
    );
    assert!(!s.noreturn);
    assert_eq!(s.purge, 0);
}

/// Win64: используется только r8 — rcx и rdx заполнены гипотезами, count 3, confirmed_count 3.
#[test]
fn a_gap_before_a_used_register_is_filled_with_hypotheses() {
    let ssa = build(64, |a| {
        a.mov(rax, r8)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.count(), 3);
    assert_eq!(s.confirmed_count(), 3);
    assert_eq!(s.params[0].confidence, Confidence::Hypothesis);
    assert_eq!(s.params[2].confidence, Confidence::Confirmed);
    assert_eq!(s.confidence, Confidence::Hypothesis);
}

/// Win64: xmm1 используется — параметр 1 вещественный; возврат через xmm0 — Float.
#[test]
fn xmm_registers_are_float_params_and_a_float_return() {
    let ssa = build(64, |a| {
        a.xorps(xmm1, xmm1)?;
        a.movaps(xmm0, xmm1)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.params[1].kind, ValueKind::Float);
    assert_eq!(s.params[1].loc, ParamLoc::Reg(xmm(1)));
    assert_eq!(s.ret.map(|r| r.kind), Some(ValueKind::Float));
}

/// Win64: `push rbx; mov rbx, rcx; …; pop rbx; ret` — rbx сохранён, не параметр; rcx — параметр.
#[test]
fn a_saved_register_is_preserved_and_not_a_parameter() {
    let ssa = build(64, |a| {
        a.push(rbx)?;
        a.mov(rbx, rcx)?;
        a.lea(eax, dword_ptr(rbx + 1))?;
        a.pop(rbx)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.count(), 1);
    assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
    assert!(s.preserved.contains(&RBX), "{:?}", s.preserved);
    assert!(s.preserved.contains(&RSI)); // не тронут — входное значение доходит до ret
}

/// Win64: параметр, переданный насквозь: `call g; ret` где g использует rcx — rcx подтверждён вызываемым.
#[test]
fn a_pass_through_register_is_confirmed_by_the_callee() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.call(g)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.mov(eax, ecx)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let at = call_addr(&ssa);
    let g_sig = Signature {
        convention: Convention::Win64,
        convention_confidence: Confidence::Confirmed,
        params: vec![Param {
            index: 0,
            loc: ParamLoc::Reg(RCX),
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        }],
        ret: None,
        purge: 0,
        preserved: vec![],
        noreturn: false,
        confidence: Confidence::Confirmed,
    };
    let s = infer_signature(&ssa, &fr, &abi, &[(at, &g_sig)], &[], budget()).value;
    assert_eq!(s.count(), 1);
    assert_eq!(s.params[0].confidence, Confidence::Confirmed);
}

/// x86: `mov eax, [esp+4]; ret 4` → stdcall, 1 параметр Confirmed; `ret 8` c ecx → fastcall 3 параметра.
#[test]
fn x86_conventions_follow_ret_imm_and_ecx() {
    let abi = Abi::for_bits(32);
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret_1(4)
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(
        (s.convention, s.convention_confidence),
        (Convention::Stdcall, Confidence::Confirmed)
    );
    assert_eq!(s.count(), 1);
    assert_eq!(s.purge, 4);
    assert_eq!(s.params[0].loc, ParamLoc::Stack { offset: 4 });
    assert_eq!(s.params[0].size, 4);

    let ssa = build(32, |a| {
        a.lea(eax, dword_ptr(ecx + edx))?;
        a.add(eax, dword_ptr(esp + 4))?;
        a.ret_1(4)
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.convention, Convention::Fastcall);
    assert_eq!(s.count(), 3);
    assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
    assert_eq!(s.params[1].loc, ParamLoc::Reg(RDX));
    assert_eq!(s.params[2].loc, ParamLoc::Stack { offset: 4 });

    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 8))?;
        a.ret()
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(
        (s.convention, s.convention_confidence),
        (Convention::Cdecl, Confidence::Hypothesis)
    );
    assert_eq!(s.count(), 2);
    assert_eq!(s.params[0].confidence, Confidence::Hypothesis);
    assert_eq!(s.params[1].confidence, Confidence::Confirmed);
}

/// Вызывающий: `mov ecx, 1; mov edx, 2; call g; add eax, 1; ret` — placed {0,1}, ret_used Int.
#[test]
fn a_caller_site_reports_what_it_places_and_what_it_reads() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.mov(ecx, 1)?;
        a.mov(edx, 2)?;
        a.call(g)?;
        a.add(eax, 1)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let at = call_addr(&ssa);
    let site = caller_site(&ssa, &fr, &abi, at).unwrap();
    assert_eq!(site.caller, ssa.entry_addr);
    assert_eq!(site.at, at);
    assert_eq!(site.placed, vec![(0, ValueKind::Int), (1, ValueKind::Int)]);
    assert_eq!(site.ret_used, Some(ValueKind::Int));
    assert_eq!(site.cleanup, 0);
    assert!(caller_site(&ssa, &fr, &abi, at + 1).is_none(), "по адресу без вызова — None");
    // Гипотезы от вызывающего поднимают count до 2 у функции, которая сама ничего не читает.
    let empty = build(64, |a| a.ret());
    let efr = analyze_frame(&empty, &abi, budget()).value;
    let s = infer_signature(&empty, &efr, &abi, &[], &[site], budget()).value;
    assert_eq!(s.count(), 2);
    assert_eq!(s.confirmed_count(), 0);
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed })
    );
}

/// Косвенный вызов — тоже точка вызова: `call rbx` кладёт rcx и читает eax.
#[test]
fn an_indirect_call_is_a_caller_site_too() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(ecx, 1)?;
        a.call(rbx)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let site = caller_site(&ssa, &fr, &abi, call_addr(&ssa)).unwrap();
    assert_eq!(site.placed, vec![(0, ValueKind::Int)]);
    assert_eq!(site.ret_used, None, "eax после вызова никто не читает");
}

/// noreturn: функция из одного бесконечного цикла — без Return; `mov eax, 1; ret` — нет.
#[test]
fn a_function_that_never_returns_is_noreturn() {
    let abi = Abi::for_bits(64);
    let ssa = build(64, |a| {
        let mut l = a.create_label();
        a.set_label(&mut l)?;
        a.inc(eax)?;
        a.jmp(l)
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert!(s.noreturn);
    assert!(s.ret.is_none());
    let ssa = build(64, |a| {
        a.mov(eax, 1)?;
        a.ret()
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    assert!(!infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value.noreturn);
}

/// Блок без преемников, кончающийся вызовом (`call die`, за которым ничего), —
/// тоже noreturn: доказательство в форме выхода, а не в сигнатуре цели.
#[test]
fn a_block_that_ends_in_a_call_and_goes_nowhere_is_noreturn() {
    let abi = Abi::for_bits(64);
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.call(ORIGIN + 0x1000)
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let p = infer_signature(&ssa, &fr, &abi, &[], &[], budget());
    assert!(p.value.noreturn);
    assert!(!p.done, "кадр без выхода — ответ с оговоркой");
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced));
}

/// Хвостовой вызов — это выход: `mov edx, ecx; jmp <вне>` не noreturn, а
/// сигнатура с предположенным выходом: `purge` 0 и уверенность не выше
/// гипотезы, хотя и соглашение, и единственный параметр подтверждены.
#[test]
fn a_tail_call_only_function_exits_and_its_confidence_is_capped() {
    let abi = Abi::for_bits(64);
    let ssa = build(64, |a| {
        a.mov(edx, ecx)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    assert!(fr.balanced && fr.returns.is_empty() && !fr.tails.is_empty());
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert!(!s.noreturn);
    assert_eq!(s.count(), 1);
    assert_eq!(s.params[0].confidence, Confidence::Confirmed);
    assert_eq!(s.convention_confidence, Confidence::Confirmed);
    assert_eq!(s.purge, 0);
    assert_eq!(s.confidence, Confidence::Hypothesis);
}

/// Возврат, посчитанный на хвосте: `mov eax, ecx; jmp <вне>` — int шириной 4.
#[test]
fn a_tail_call_returns_what_reaches_the_jump() {
    let abi = Abi::for_bits(64);
    let ssa = build(64, |a| {
        a.mov(eax, ecx)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Hypothesis })
    );
}

/// Исчерпанный бюджет — не паника и не пустота: `bottom` с диагностикой.
#[test]
fn an_exhausted_budget_answers_bottom_with_a_diagnostic() {
    let abi = Abi::for_bits(64);
    let ssa = build(64, |a| {
        a.lea(eax, dword_ptr(rcx + rdx))?;
        a.ret()
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let tight = Budget { ops: 1, ..budget() };
    let p = infer_signature(&ssa, &fr, &abi, &[], &[], tight);
    assert!(!p.done);
    assert_eq!(p.value, Signature::bottom(&abi));
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted));
}

#[test]
fn bottom_is_unknown_and_empty() {
    let s = Signature::bottom(&Abi::for_bits(32));
    assert_eq!(s.confidence, Confidence::Unknown);
    assert_eq!(s.convention, Convention::Unknown);
    assert!(s.params.is_empty() && s.ret.is_none() && !s.noreturn);
    // На 64 битах соглашение известно с самого начала — оно там одно.
    let s = Signature::bottom(&Abi::for_bits(64));
    assert_eq!((s.convention, s.convention_confidence), (Convention::Win64, Confidence::Confirmed));
    assert_eq!(s.confidence, Confidence::Unknown);
}
